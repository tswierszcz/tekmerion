package bench

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/sourceindex"
)

// fakeExec stands in for the tekmerion binary: it creates each state
// directory and answers `report` with canned JSON.
type fakeExec struct {
	t     *testing.T
	calls []string
	// huntFails makes every Hunt task fail (a refusing gateway).
	huntFails bool
	// refuse lists candidate ids whose experiment is refused.
	refuse map[string]bool
	// validateFails makes validation fail until cleared.
	validateFails bool
	// reports maps a state dir to its `report -format json` output.
	reports map[string]string
	// rootCause maps a candidate id to its export root cause.
	rootCause map[string]string
	labels    map[string]string
}

func flagVal(args []string, name string) string {
	for i := range args {
		if args[i] == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func (f *fakeExec) Run(_ context.Context, log string, args ...string) error {
	f.calls = append(f.calls, args[0])
	_ = os.WriteFile(log, []byte(strings.Join(args, " ")+"\n"), 0o644)
	switch args[0] {
	case "recon", "hunt", "experiment", "validate":
		dir := flagVal(args, "-state")
		if args[0] == "experiment" && f.refuse[flagVal(args, "-candidate")] {
			_ = os.WriteFile(log, []byte("tekmerion: harness_from candidate: no occurrence of the Hunt candidate proposed a harness\n"), 0o644)
			return errors.New("exit status 1")
		}
		if args[0] == "validate" && f.validateFails {
			return errors.New("exit status 1")
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if args[0] == "hunt" {
			f.reports[dir] = f.huntReport()
		}
		if args[0] == "experiment" {
			id := flagVal(args, "-candidate")
			f.reports[dir] = fmt.Sprintf(`{"reproductions":[{"candidate_id":%q,"outcome":"reproduced","reason":"every candidate case violated"}]}`, id)
		}
	case "intake":
		return os.MkdirAll(flagVal(args, "-out"), 0o755)
	case "export":
		if flagVal(args, "-verify") != "" {
			return nil
		}
		dir := flagVal(args, "-out")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		var findings []map[string]string
		validated := map[string]bool{}
		for i, a := range args {
			if a == "-run" && strings.Contains(args[i+1], "val-") {
				validated[shortID(strings.TrimPrefix(filepath.Base(args[i+1]), "val-"))] = true
			}
		}
		for id, rc := range f.rootCause {
			label := "needs_validation"
			if validated[shortID(id)] {
				label = f.labels[id]
			}
			findings = append(findings, map[string]string{"candidate_id": id, "label": label, "root_cause": rc, "reproduction": "reproduced"})
		}
		b, _ := json.Marshal(map[string]any{"findings": findings, "costs": map[string]string{"settled_usd": "1.25"}})
		return os.WriteFile(filepath.Join(dir, "report.json"), b, 0o644)
	default:
		f.t.Fatalf("unexpected command %v", args)
	}
	return nil
}

func (f *fakeExec) Output(_ context.Context, args ...string) ([]byte, error) {
	r, ok := f.reports[flagVal(args, "-state")]
	if !ok {
		return nil, fmt.Errorf("no report for %v", args)
	}
	return []byte(r), nil
}

const candA = "sha256:aaaaaaaa11111111"
const candB = "sha256:bbbbbbbb22222222"

func (f *fakeExec) huntReport() string {
	if f.huntFails {
		return `{"candidates":null,"tasks":[{"id":"hunt-001","status":"failed"},{"id":"hunt-002","status":"failed"}],"coverage":[]}`
	}
	unit := func(m, st string) string {
		c, _ := json.Marshal([]string{"repo", m, "x"})
		return fmt.Sprintf(`{"canonical":%q,"status":%q}`, c, st)
	}
	return `{"candidates":[{"id":"` + candA + `"},{"id":"` + candB + `"}],"tasks":[{"id":"hunt-001","status":"completed"}],` +
		`"coverage":[` + unit("p.Backend#get(Ljava/lang/String;)V", "planned") + `,` + unit("p.Backend#add()V", "deferred") + `],"budget":{"settled_usd":"0.97"}}`
}

// fixture writes a one-library series with two CVEs on the LDAP property.
func fixture(t *testing.T) (*Series, string) {
	t.Helper()
	d := t.TempDir()
	work := filepath.Join(d, "prepared")
	must(t, os.MkdirAll(work, 0o755))
	ix := &sourceindex.Index{SchemaVersion: sourceindex.Schema, Entries: index().Entries}
	must(t, ix.Save(filepath.Join(work, "source-index.json")))
	must(t, os.MkdirAll(filepath.Join(d, "lib", "advisories"), 0o755))
	for _, id := range []string{"CVE-2099-0001", "CVE-2022-45046"} {
		must(t, os.WriteFile(filepath.Join(d, "lib", "advisories", id+".txt"), []byte("LdapBackend builds a filter from the principal name."), 0o644))
		must(t, os.WriteFile(filepath.Join(d, "lib", id+".patch"), []byte(patch), 0o644))
	}
	must(t, os.WriteFile(filepath.Join(d, "lib", "package.json"), []byte(`{
  "library": "Example LDAP backend", "coordinates": "org.example:ldap:1.0",
  "repository": "https://example.org/ldap", "commit": "0123456789abcdef0123456789abcdef01234567",
  "cves": [{"id": "CVE-2099-0001", "advisory": "advisories/CVE-2099-0001.txt"},
           {"id": "CVE-2022-45046", "advisory": "advisories/CVE-2022-45046.txt"}]}`), 0o644))
	must(t, os.WriteFile(filepath.Join(d, "series.json"), []byte(`{
  "schema_version": "tekmerion-bench-series-1",
  "ariadne": "/bin/ariadne", "hunt_model": "hunt.json", "validate_model": "val.json",
  "prices": "pricing.json", "validate_budget": "budget.json", "external_tool": "mythos",
  "confirmation_budget": {"schema_version": "tekmerion-budget-1", "currency": "USD", "limit_usd": "3.00",
    "validation_reserve_usd": "0", "reporting_reserve_usd": "0", "max_requests": 20, "max_tokens": 2000000, "wall_time_seconds": 2400},
  "libraries": [{"id": "ldap", "package": "lib/package.json", "prepared_work": "prepared",
    "cves": {"CVE-2099-0001": {"property": "ldap-filter-injection", "fix_patch": "lib/CVE-2099-0001.patch"},
             "CVE-2022-45046": {"property": "ldap-filter-injection", "fix_patch": "lib/CVE-2022-45046.patch"}}}]}`), 0o644))
	s, err := LoadSeries(filepath.Join(d, "series.json"))
	if err != nil {
		t.Fatal(err)
	}
	return s, filepath.Join(d, "out")
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newFake(t *testing.T) *fakeExec {
	return &fakeExec{t: t, refuse: map[string]bool{candB: true}, reports: map[string]string{},
		rootCause: map[string]string{candA: "src/main/java/p/Backend.java:21-21 (sha256:x)", candB: "src/main/java/p/Backend.java:45-45 (sha256:y)"},
		labels:    map[string]string{candA: "confirmed"}}
}

func count(calls []string, name string) int {
	n := 0
	for _, c := range calls {
		if c == name {
			n++
		}
	}
	return n
}

func TestRunnerPaidAndResume(t *testing.T) {
	s, out := fixture(t)
	f := newFake(t)
	f.validateFails = true
	s.Libraries[0].HuntModel = "/models/glm.json"
	r := &Runner{Series: s, Out: out, Mode: ModePaid, Exec: f}
	err := r.RunAll(context.Background())
	if log, _ := os.ReadFile(filepath.Join(out, "ldap", "CVE-2099-0001", "hunt.log")); !strings.Contains(string(log), "-model /models/glm.json") {
		t.Fatalf("library hunt_model not used: %s", log)
	}
	if err == nil || !strings.Contains(err.Error(), "unfinished") {
		t.Fatalf("a failed validation must leave the CVE unfinished, got %v", err)
	}
	// Two CVEs; the exemplar CVE-2022-45046 gets its own held-out Recon.
	if count(f.calls, "recon") != 2 || count(f.calls, "hunt") != 2 || count(f.calls, "experiment") != 4 || count(f.calls, "validate") != 2 {
		t.Fatalf("calls %v", f.calls)
	}
	var rec CVERun
	if _, err := loadRecord(filepath.Join(out, "ldap", "CVE-2022-45046", "run.json"), &rec); err != nil {
		t.Fatal(err)
	}
	if len(rec.HoldOuts) != 1 || !strings.HasSuffix(rec.Recon, "recon-holdout-CVE-2022-45046") || rec.SpecSource != "default" {
		t.Fatalf("record %+v", rec)
	}
	if rec.Candidates[1].Refused == "" || !strings.Contains(rec.Candidates[1].Refused, "proposed a harness") {
		t.Fatalf("refusal not recorded: %+v", rec.Candidates)
	}

	// Rerun: only the validations and exports are redone.
	f.validateFails = false
	f.calls = nil
	if err := r.RunAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.calls, ","); got != "validate,export,export,validate,export,export" {
		t.Fatalf("resume ran %s", got)
	}
	f.calls = nil
	if err := r.RunAll(context.Background()); err != nil || len(f.calls) != 0 {
		t.Fatalf("finished series reran %v (%v)", f.calls, err)
	}

	rep, err := BuildReport(s, out)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Totals.CVEs != 2 || rep.Totals.TProven != 2 || rep.Totals.TExtra != 2 || rep.Totals.CostUSD != "2.50" {
		t.Fatalf("totals %+v", rep.Totals)
	}
	if rep.CVEs[0].Stage != StageProven || !rep.CVEs[1].HeldOut || rep.CVEs[0].External != nil {
		t.Fatalf("rows %+v", rep.CVEs)
	}
	var md bytes.Buffer
	must(t, rep.WriteMarkdown(&md))
	for _, want := range []string{"| ldap | CVE-2099-0001 | ldap-filter-injection | proven | yes | yes | 1 | 1.25 | — | default |", "(held-out exemplar)", "experiment refused", "| ldap | not yet |"} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("markdown lacks %q:\n%s", want, md.String())
		}
	}
}

func TestRunnerStopsWhenGatewayRefuses(t *testing.T) {
	s, out := fixture(t)
	f := newFake(t)
	f.huntFails = true
	r := &Runner{Series: s, Out: out, Mode: ModePaid, Exec: f}
	err := r.RunAll(context.Background())
	if !errors.Is(err, ErrHuntRefused) {
		t.Fatalf("want ErrHuntRefused, got %v", err)
	}
	if count(f.calls, "hunt") != 1 {
		t.Fatalf("series went on after a refused Hunt: %v", f.calls)
	}
	var rec CVERun
	if _, err := loadRecord(filepath.Join(out, "ldap", "CVE-2099-0001", "run.json"), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Steps["hunt"] {
		t.Fatal("a refused Hunt must not be marked done")
	}
	// The key is fixed: the rerun redoes the Hunt from an empty directory.
	f.huntFails = false
	f.calls = nil
	if err := r.RunAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if count(f.calls, "hunt") != 2 || count(f.calls, "intake") != 1 {
		t.Fatalf("rerun calls %v", f.calls)
	}
}

func TestRunnerOfflineAndModeGuard(t *testing.T) {
	s, out := fixture(t)
	f := newFake(t)
	r := &Runner{Series: s, Out: out, Mode: ModeOffline, Exec: f, Only: []string{"ldap/CVE-2099-0001"}}
	if err := r.RunAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if count(f.calls, "experiment") != 0 || count(f.calls, "recon") != 1 || count(f.calls, "hunt") != 1 {
		t.Fatalf("offline calls %v", f.calls)
	}
	rep, err := BuildReport(s, out)
	if err != nil {
		t.Fatal(err)
	}
	if rep.CVEs[0].Stage != StageSelected || rep.CVEs[1].Stage != StageNotRun {
		t.Fatalf("offline stages %s %s", rep.CVEs[0].Stage, rep.CVEs[1].Stage)
	}
	r.Mode = ModePaid
	if err := r.RunAll(context.Background()); err == nil || !strings.Contains(err.Error(), "offline run") {
		t.Fatalf("mixing modes must be refused, got %v", err)
	}
}

func TestReportScoresExternalSARIF(t *testing.T) {
	s, out := fixture(t)
	sarif := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"mythos","rules":[{"id":"ldap","properties":{"tags":["CWE-90"]}}]}},"results":[
 {"ruleId":"ldap","message":{"text":"filter"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/main/java/p/Backend.java"},"region":{"startLine":22}}}]},
 {"ruleId":"ldap","message":{"text":"other"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/main/java/p/Other.java"},"region":{"startLine":5}}}]}]}]}`
	p := filepath.Join(filepath.Dir(out), "mythos.sarif")
	must(t, os.WriteFile(p, []byte(sarif), 0o644))
	s.Libraries[0].ExternalSARIF = p
	rep, err := BuildReport(s, out)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Totals.ExternalLocated != 2 || rep.Totals.ExternalCVEs != 2 || rep.Libraries[0].ExternalExtra != 1 || rep.CVEs[0].Stage != StageNotRun {
		t.Fatalf("report %+v / %+v", rep.Totals, rep.Libraries)
	}
}

func TestSeriesValidation(t *testing.T) {
	s, _ := fixture(t)
	dir := filepath.Dir(s.Path("series.json"))
	raw, _ := os.ReadFile(s.Path("series.json"))
	cases := map[string]struct{ from, to, want string }{
		"unknown property":  {`"property": "ldap-filter-injection", "fix_patch": "lib/CVE-2099-0001.patch"`, `"property": "nope", "fix_patch": "lib/CVE-2099-0001.patch"`, "not a catalogue property"},
		"missing organiser": {`"CVE-2022-45046": {"property": "ldap-filter-injection", "fix_patch": "lib/CVE-2022-45046.patch"}`, `"CVE-2000-0001": {"property": "ldap-filter-injection", "fix_patch": "x"}`, "no organiser entry"},
		"no prepared input": {`"prepared_work": "prepared",`, ``, "give prepared_work"},
		"no fix":            {`"fix_patch": "lib/CVE-2099-0001.patch"`, `"fix_patch": ""`, "fix_patch is required"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(dir, "bad.json")
			must(t, os.WriteFile(p, []byte(strings.Replace(string(raw), c.from, c.to, 1)), 0o644))
			if _, err := LoadSeries(p); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
		})
	}
}

func TestDefaultExperimentSpec(t *testing.T) {
	for _, prop := range []string{"markup-injection", "log-and-header-injection", "query-injection", "ldap-filter-injection", "xpath-injection", "open-redirect"} {
		s, _, err := DefaultExperimentSpec(prop, "/fix.patch")
		if err != nil {
			t.Fatalf("%s: %v", prop, err)
		}
		if s.HarnessFrom != "candidate" || s.Correction.Patch != "/fix.patch" || len(s.Cases) != 4 {
			t.Fatalf("%s: %+v", prop, s)
		}
	}
	if _, _, err := DefaultExperimentSpec("trust-verification", "/fix.patch"); err == nil {
		t.Fatal("a non-structural oracle has no default spec")
	}
}
