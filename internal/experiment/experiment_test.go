package experiment

import (
	"encoding/base64"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/harness"
	"github.com/tswierszcz/tekmerion/internal/sandbox"
)

func TestSpecValidation(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/experiments/extractor/experiment.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSpec(raw); err != nil {
		t.Fatal(err)
	}
	good, _ := ParseSpec(raw)
	for name, change := range map[string]func(*Spec){
		"no candidate": func(s *Spec) {
			s.Cases = s.Cases[:1]
			s.Cases = append(s.Cases, Case{ID: "n2", Role: "normal", Description: "x"})
		},
		"duplicate case":         func(s *Spec) { s.Cases[1].ID = s.Cases[0].ID },
		"unknown role":           func(s *Spec) { s.Cases[0].Role = "exploit" },
		"bad harness":            func(s *Spec) { s.HarnessName = "../x.java" },
		"heap too big":           func(s *Spec) { s.HeapMB = 4096 },
		"zero limit":             func(s *Spec) { s.Limits.Tasks = 0 },
		"NUL argument":           func(s *Spec) { s.Cases[0].Args = []string{"a\x00b"} },
		"property":               func(s *Spec) { s.Property = "rce" },
		"no correction":          func(s *Spec) { s.Correction = nil },
		"bad variant":            func(s *Spec) { s.Cases[2].Variant = "patched" },
		"corrected candidate":    func(s *Spec) { s.Cases[1].Variant = Corrected },
		"oracle mismatch":        func(s *Spec) { s.Oracle = "canary-disclosure" },
		"oracle unknown":         func(s *Spec) { s.Oracle = "no-such-oracle" },
		"two harness sources":    func(s *Spec) { s.HarnessFrom = "candidate" }, // already has harness file
		"bad harness_from":       func(s *Spec) { s.HarnessName = ""; s.Harness = ""; s.HarnessFrom = "elsewhere" },
		"expose on wrong oracle": func(s *Spec) { s.ExposeRuntimeType = true }, // fixture oracle is filesystem-escape
	} {
		s := good
		s.Cases = append([]Case{}, good.Cases...)
		change(&s)
		if s.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ParseSpec(append(raw[:len(raw)-2], []byte(`,"extra":1}`)...)); err == nil {
		t.Error("unknown field accepted")
	}
	// The fixture names no oracle, so it defaults to its property's catalogue
	// oracle; pinning the same oracle explicitly must also validate.
	if good.oracleName() != "filesystem-escape" {
		t.Fatalf("default oracle = %q, want filesystem-escape", good.oracleName())
	}
	s := good
	s.Oracle = "filesystem-escape"
	if err := s.Validate(); err != nil {
		t.Errorf("explicit matching oracle rejected: %v", err)
	}
	// harness_from candidate is a valid lone harness source.
	fromCand := good
	fromCand.Cases = append([]Case{}, good.Cases...)
	fromCand.HarnessName, fromCand.Harness, fromCand.HarnessFrom = "", "", "candidate"
	if err := fromCand.Validate(); err != nil {
		t.Errorf("harness_from candidate rejected: %v", err)
	}
}

func TestFilesystemEscapeOracle(t *testing.T) {
	o := filesystemEscapeOracle{}
	if o.Name() != "filesystem-escape" {
		t.Fatalf("name = %q", o.Name())
	}
	h := &HarnessReport{Schema: harness.HarnessSchema, Invoked: "api"}
	jailOnly := &Listing{Entries: []Entry{{Path: "jail"}, {Path: "jail/a"}}}
	empty := &Listing{Entries: []Entry{}}

	held := o.Evaluate(OracleInput{Case: jailOnly, Tmp: empty, Harness: h})
	if held.Assertion != "held" || len(held.Violations) != 0 {
		t.Fatalf("expected held, got %+v", held)
	}

	esc := o.Evaluate(OracleInput{Case: &Listing{Entries: []Entry{{Path: "jail"}, {Path: "escaped"}}}, Tmp: &Listing{Entries: []Entry{{Path: "t"}}}, Harness: h})
	if esc.Assertion != "violated" || !slices.Equal(esc.Violations, []string{"/case/escaped", "/tmp/t"}) {
		t.Fatalf("expected violation, got %+v", esc)
	}

	trunc := o.Evaluate(OracleInput{Case: &Listing{Truncated: true}, Tmp: empty, Harness: h})
	if trunc.Assertion != "not_evaluated" {
		t.Fatalf("truncated listing must not evaluate, got %+v", trunc)
	}

	for _, ok := range []string{"filesystem-escape", "canary-disclosure", "loopback-listener", "evaluation-sentinel", "bounded-measurement", "markup-structure", "line-structure", "query-structure", "filter-structure", "xpath-structure", "redirect-target", "crypto-output"} {
		if _, err := selectOracle(ok); err != nil {
			t.Errorf("%s not selectable: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "structural-parse", "static-only", "nope"} {
		if _, err := selectOracle(bad); err == nil {
			t.Errorf("selectOracle(%q) accepted an unimplemented oracle", bad)
		}
	}
}

func TestCanaryDisclosureOracle(t *testing.T) {
	o := canaryDisclosureOracle{}
	dir := t.TempDir()
	plan, err := o.Prepare(Case{ID: "c"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Secrets) != 1 || len(plan.Mounts) != 1 || plan.Mounts[0].Path != canaryMount || plan.Mounts[0].Writable {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	secret := plan.Secrets[0]
	b, err := os.ReadFile(plan.Mounts[0].Host)
	if err != nil || string(b) != secret {
		t.Fatalf("canary file not written with the secret: %v", err)
	}
	h := &HarnessReport{Schema: harness.HarnessSchema, Invoked: "read"}

	held := o.Evaluate(OracleInput{Harness: h, Output: []byte("returned nothing sensitive\n"), Secrets: plan.Secrets})
	if held.Assertion != "held" {
		t.Fatalf("clean output must hold, got %+v", held)
	}
	raw := o.Evaluate(OracleInput{Harness: h, Output: []byte("leaked: " + secret + "\n"), Secrets: plan.Secrets})
	if raw.Assertion != "violated" {
		t.Fatalf("raw canary disclosure must violate, got %+v", raw)
	}
	enc := base64.StdEncoding.EncodeToString([]byte(secret))
	b64 := o.Evaluate(OracleInput{Harness: h, Output: []byte("body=" + enc), Secrets: plan.Secrets})
	if b64.Assertion != "violated" {
		t.Fatalf("base64 canary disclosure must violate, got %+v", b64)
	}
	specialSecret := "TEKMERION:CANARY/a+b=c"
	urlEsc := o.Evaluate(OracleInput{Harness: h, Output: []byte("q=" + url.QueryEscape(specialSecret)), Secrets: []string{specialSecret}})
	if urlEsc.Assertion != "violated" {
		t.Fatalf("url-encoded canary disclosure must violate, got %+v", urlEsc)
	}
	inFile := o.Evaluate(OracleInput{Harness: h, Output: []byte("ok\n"), Files: map[string][]byte{"/case/jail/out.xml": []byte("<r>" + secret + "</r>")}, Secrets: plan.Secrets})
	if inFile.Assertion != "violated" || !slices.Equal(inFile.Violations, []string{"canary disclosed in worker file /case/jail/out.xml"}) {
		t.Fatalf("promoted file canary disclosure must violate, got %+v", inFile)
	}
	trunc := o.Evaluate(OracleInput{Harness: h, Output: []byte("partial"), OutputTruncated: true, Secrets: plan.Secrets})
	if trunc.Assertion != "not_evaluated" {
		t.Fatalf("truncated output must not evaluate, got %+v", trunc)
	}
	truncCase := o.Evaluate(OracleInput{Harness: h, Case: &Listing{Truncated: true}, Secrets: plan.Secrets})
	if truncCase.Assertion != "not_evaluated" {
		t.Fatalf("truncated case listing must not evaluate, got %+v", truncCase)
	}
}

func TestEvaluationSentinelOracle(t *testing.T) {
	o := evaluationSentinelOracle{}
	plan, err := o.Prepare(Case{ID: "c"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Args) != 1 || len(plan.Secrets) != 2 || len(plan.Mounts) != 1 || plan.Mounts[0].Writable {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	if _, err := os.Stat(plan.Mounts[0].Host); err != nil {
		t.Fatalf("sentinel mount host missing: %v", err)
	}
	marker, product := plan.Secrets[0], plan.Secrets[1]
	h := &HarnessReport{Schema: harness.HarnessSchema, Invoked: "load"}

	held := o.Evaluate(OracleInput{Harness: h, Case: &Listing{Entries: []Entry{{Path: "jail"}}}, Output: []byte("parsed ok\n"), Secrets: plan.Secrets})
	if held.Assertion != "held" {
		t.Fatalf("no sentinel signal must hold, got %+v", held)
	}
	byFile := o.Evaluate(OracleInput{Harness: h, Case: &Listing{Entries: []Entry{{Path: marker}}}, Secrets: plan.Secrets})
	if byFile.Assertion != "violated" {
		t.Fatalf("sentinel marker file must violate, got %+v", byFile)
	}
	byValue := o.Evaluate(OracleInput{Harness: h, Output: []byte("result=" + product + "\n"), Secrets: plan.Secrets})
	if byValue.Assertion != "violated" {
		t.Fatalf("sentinel evaluated value must violate, got %+v", byValue)
	}
	// An unrelated write whose name does not carry the minted nonce must not trip.
	unrelated := o.Evaluate(OracleInput{Harness: h, Case: &Listing{Entries: []Entry{{Path: "sentinel-999"}}}, Output: []byte("ok"), Secrets: plan.Secrets})
	if unrelated.Assertion != "held" {
		t.Fatalf("unrelated write must not trip the sentinel, got %+v", unrelated)
	}
}

func TestObserveNeverFollowsLinks(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "case")
	outside := filepath.Join(root, "secret")
	os.WriteFile(outside, []byte("host secret"), 0600)
	os.MkdirAll(filepath.Join(dir, "jail", "sub"), 0700)
	os.WriteFile(filepath.Join(dir, "jail", "sub", "a"), []byte("inside"), 0600)
	os.WriteFile(filepath.Join(dir, "escaped"), []byte("payload"), 0600)
	os.Symlink(outside, filepath.Join(dir, "jail", "link"))
	os.Symlink(root, filepath.Join(dir, "dirlink"))
	os.Link(filepath.Join(dir, "escaped"), filepath.Join(dir, "jail", "hard"))
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	promoted := map[string]string{}
	l, err := Observe(dir, func(rel string, b []byte) (string, error) { promoted[rel] = string(b); return "", nil })
	if err != nil {
		t.Fatal(err)
	}
	types := map[string]Entry{}
	for _, e := range l.Entries {
		types[e.Path] = e
	}
	if types["jail/link"].Type != "symlink" || types["jail/link"].Link != outside || types["dirlink"].Type != "symlink" || types["fifo"].Type != "fifo" {
		t.Fatalf("links/special files misrecorded: %+v", l.Entries)
	}
	if types["jail/hard"].Links != 2 || types["escaped"].Links != 2 {
		t.Fatalf("hard link not recorded: %+v", types["jail/hard"])
	}
	for _, v := range promoted {
		if v == "host secret" {
			t.Fatal("followed a link out of the worker directory")
		}
	}
	if promoted["jail/sub/a"] != "inside" || promoted["escaped"] != "payload" || len(promoted) != 3 {
		t.Fatalf("promotion: %v", promoted)
	}
	if _, ok := types["dirlink/secret"]; ok {
		t.Fatal("descended through a directory symlink")
	}
}

func TestObserveBoundsEntries(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < maxEntries+5; i++ {
		os.WriteFile(filepath.Join(dir, strings.Repeat("x", 1+i%50)+string(rune('a'+i%26))+string(rune('a'+i/26))), nil, 0600)
	}
	l, err := Observe(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !l.Truncated || len(l.Entries) != maxEntries {
		t.Fatalf("entries %d truncated %t", len(l.Entries), l.Truncated)
	}
}

func TestClassifyAndAssess(t *testing.T) {
	ok := &HarnessReport{Schema: harness.HarnessSchema, Invoked: "api"}
	exc := &HarnessReport{Schema: harness.HarnessSchema, Invoked: "api", Exception: "java.io.IOException: denied"}
	r := &sandbox.Result{}
	for _, c := range []struct {
		r    sandbox.Result
		h    *HarnessReport
		a    string
		want string
	}{
		{*r, ok, "violated", "property_violated"},
		{*r, ok, "held", "property_held"},
		{*r, exc, "held", "target_exception"},
		{*r, exc, "violated", "property_violated"},
		{sandbox.Result{TimedOut: true}, ok, "violated", "timeout"},
		{sandbox.Result{Signal: "killed"}, ok, "held", "resource_limit"},
		{sandbox.Result{Exit: 1}, ok, "held", "harness_error"},
		{*r, ok, "not_evaluated", "harness_error"},
	} {
		if got, _ := classify(&c.r, c.h, nil, Verdict{Assertion: c.a}); got != c.want {
			t.Errorf("classify(%+v,%s) = %s, want %s", c.r, c.a, got, c.want)
		}
	}
	if got, _ := classify(r, nil, os.ErrInvalid, Verdict{Assertion: "violated"}); got != "harness_error" {
		t.Error("unparsable harness report must not count as a violation")
	}
	if _, err := harnessReport([]byte("noise\n{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"x\",\"exception\":\"\"}\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := harnessReport([]byte(`{"schema_version":"tekmerion-harness-result-1","invoked":"x","exception":"","confirmed":true}`)); err == nil {
		t.Fatal("harness report with extra claims accepted")
	}
	run := func(cases ...CaseSummary) Assessment {
		a := Assessment{Cases: cases}
		assess(&a, Spec{Property: "file-confinement-1"})
		return a
	}
	n := func(outcome string) CaseSummary { return CaseSummary{CaseID: "n", Role: "normal", Outcome: outcome} }
	c := func(outcome string) CaseSummary { return CaseSummary{CaseID: "c", Role: "candidate", Outcome: outcome} }
	k := func(outcome string) CaseSummary { return CaseSummary{CaseID: "k", Role: "control", Outcome: outcome} }
	rejected := CaseSummary{CaseID: "k", Role: "control", Variant: Corrected, Outcome: "target_exception", Assertion: "held"}
	for _, v := range []struct {
		a    Assessment
		want string
	}{
		{run(n("property_held"), c("property_violated")), "reproduced"},
		{run(n("property_held"), c("property_violated"), k("property_held")), "reproduced"},
		{run(n("property_held"), c("property_violated"), k("property_violated")), "inconclusive"},
		{run(n("property_held"), c("property_violated"), rejected), "reproduced"},
		{run(n("property_held"), c("property_violated"), k("variant_unavailable")), "inconclusive"},
		{run(n("target_exception"), c("property_violated")), "inconclusive"},
		{run(n("property_violated"), c("property_violated")), "inconclusive"},
		{run(n("property_held"), c("property_held")), "not_reproduced"},
		{run(n("property_held"), c("target_exception")), "inconclusive"},
		{run(n("property_held"), c("timeout")), "inconclusive"},
		{run(n("blocked"), c("blocked")), "blocked"},
		{run(n("invalidated"), c("property_violated")), "inconclusive"},
	} {
		if v.a.Outcome != v.want {
			t.Errorf("%+v: got %s want %s", v.a.Cases, v.a.Outcome, v.want)
		}
	}
	if a := run(n("property_held"), c("property_violated")); !strings.Contains(strings.Join(a.Gaps, "\n"), "no property-preserving control") {
		t.Error("missing control gap not recorded")
	}
	if a := run(n("property_held"), c("property_violated"), rejected); !strings.Contains(strings.Join(a.Gaps, "\n"), "operator-supplied patch") || strings.Contains(strings.Join(a.Gaps, "\n"), "no property-preserving control") {
		t.Errorf("corrected control gaps: %v", a.Gaps)
	}
}
