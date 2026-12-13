package sast

import (
	"os"
	"slices"
	"testing"
)

func load(t *testing.T) []Finding {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/sast/sample-codeql-java.sarif")
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestParseSample(t *testing.T) {
	f := load(t)
	if len(f) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(f))
	}
	cmdi := f[0]
	if cmdi.Tool != "CodeQL" || cmdi.RuleID != "java/command-line-injection" {
		t.Fatalf("unexpected first finding: %+v", cmdi)
	}
	if cmdi.Sink.Line != 634 || cmdi.Sink.Path == "" {
		t.Fatalf("bad sink: %+v", cmdi.Sink)
	}
	if len(cmdi.Flow) != 2 || cmdi.Flow[0].Line != 420 || cmdi.Flow[1].Line != 634 {
		t.Fatalf("bad flow: %+v", cmdi.Flow)
	}
}

func TestParseRejectsBadInput(t *testing.T) {
	for name, raw := range map[string]string{
		"wrong version": `{"version":"2.0.0","runs":[]}`,
		"no rule id":    `{"version":"2.1.0","runs":[{"results":[{"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a"},"region":{"startLine":1}}}]}]}]}`,
		"no location":   `{"version":"2.1.0","runs":[{"results":[{"ruleId":"r"}]}]}`,
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A valid 2.1.0 with the rule.id form and no results parses to nothing.
	f, err := Parse([]byte(`{"version":"2.1.0","runs":[{"results":[]}]}`))
	if err != nil || len(f) != 0 {
		t.Fatalf("empty run should parse to no findings: %v %+v", err, f)
	}
}

func TestMapRulesUsesCatalogue(t *testing.T) {
	m, err := MapRules(load(t))
	if err != nil {
		t.Fatal(err)
	}
	ce := m.ByProperty["command-execution"]
	if len(ce) != 1 || ce[0].RuleID != "java/command-line-injection" {
		t.Fatalf("command-line-injection did not map to command-execution: %+v", m.ByProperty)
	}
	if !slices.Equal(m.UnmappedRules, []string{"java/unused-local-variable"}) {
		t.Fatalf("unexpected unmapped rules: %v", m.UnmappedRules)
	}
}

func TestSelectUnits(t *testing.T) {
	findings := load(t)
	units := []UnitSpan{
		{UnitID: "unit-commandline", Spans: []Span{{
			Path:  "src/main/java/org/codehaus/plexus/util/cli/Commandline.java",
			Start: 600, End: 650,
		}}},
		{UnitID: "unit-other", Spans: []Span{{Path: "src/main/java/other/Thing.java", Start: 1, End: 10}}},
	}
	sel := SelectUnits(findings, units)
	if !slices.Equal(sel.Units, []string{"unit-commandline"}) {
		t.Fatalf("expected the Commandline unit selected, got %v", sel.Units)
	}
	// The unused-variable finding (StringUtils.java:10) reaches no unit.
	if len(sel.Unreached) != 1 || sel.Unreached[0].RuleID != "java/unused-local-variable" {
		t.Fatalf("unexpected unreached: %+v", sel.Unreached)
	}
}

func TestSamePathSuffix(t *testing.T) {
	cases := map[string][2]string{
		"equal":         {"a/b/C.java", "a/b/C.java"},
		"uri longer":    {"repo/src/a/b/C.java", "src/a/b/C.java"},
		"source longer": {"a/b/C.java", "x/a/b/C.java"},
	}
	for name, p := range cases {
		if !samePath(p[0], p[1]) {
			t.Errorf("%s: samePath(%q,%q) = false", name, p[0], p[1])
		}
	}
	for name, p := range map[string][2]string{
		"partial component": {"a/b/CC.java", "b/C.java"},
		"different":         {"a/b/C.java", "a/b/D.java"},
		"empty":             {"a/b/C.java", ""},
	} {
		if samePath(p[0], p[1]) {
			t.Errorf("%s: samePath(%q,%q) = true", name, p[0], p[1])
		}
	}
}

func TestMapRulesMatchesSemgrepNamespacedID(t *testing.T) {
	// Semgrep prefixes the rule id with its config path; the bare id is in
	// command-execution's sast_rules, so the namespaced id must still map.
	findings := []Finding{
		{Tool: "semgrep", RuleID: "engine.semgrep.rules.command-execution.java-command-line-injection", Sink: Loc{Path: "a/Commandline.java", Line: 10}},
		{Tool: "semgrep", RuleID: "tmp.scratch.java-command-line-injection", Sink: Loc{Path: "b.java", Line: 1}},
		{Tool: "codeql", RuleID: "java/command-line-injection", Sink: Loc{Path: "c.java", Line: 1}},
		{Tool: "x", RuleID: "something.unrelated-rule", Sink: Loc{Path: "d.java", Line: 1}},
	}
	m, err := MapRules(findings)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.ByProperty["command-execution"]) != 3 {
		t.Fatalf("expected 3 command-execution findings (2 semgrep + 1 codeql), got %d", len(m.ByProperty["command-execution"]))
	}
	if !slices.Equal(m.UnmappedRules, []string{"something.unrelated-rule"}) {
		t.Fatalf("unexpected unmapped: %v", m.UnmappedRules)
	}
}

func TestMapRulesWave1Properties(t *testing.T) {
	findings := []Finding{
		{Tool: "codeql", RuleID: "java/path-traversal-read", Sink: Loc{Path: "a/R.java", Line: 10}},
		{Tool: "codeql", RuleID: "java/xxe", Sink: Loc{Path: "a/X.java", Line: 20}},
		{Tool: "codeql", RuleID: "java/unsafe-deserialization", Sink: Loc{Path: "a/D.java", Line: 30}},
	}
	m, err := MapRules(findings)
	if err != nil {
		t.Fatal(err)
	}
	for _, prop := range []string{"file-read-confinement", "xml-external-entity", "unsafe-deserialization"} {
		if len(m.ByProperty[prop]) != 1 {
			t.Errorf("property %s got %d findings, want 1", prop, len(m.ByProperty[prop]))
		}
	}
	if len(m.UnmappedRules) != 0 {
		t.Errorf("unexpected unmapped rules: %v", m.UnmappedRules)
	}
}

func TestMarshalSARIFRoundTrip(t *testing.T) {
	in := []Finding{
		{
			Tool:    "tekmerion-checker",
			RuleID:  "java/xxe",
			Message: "variant lead",
			Sink:    Loc{Path: "src/main/java/A.java", Line: 42},
			Flow:    []Loc{{Path: "src/main/java/Entry.java", Line: 10}, {Path: "src/main/java/A.java", Line: 42}},
		},
	}
	raw, err := MarshalSARIF("tekmerion-checker", in)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Tool != "tekmerion-checker" || got[0].RuleID != "java/xxe" || got[0].Sink != in[0].Sink || len(got[0].Flow) != 2 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}

func TestLenientExternalCWE(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/sast/sample-external-cwe.sarif")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(raw); err == nil {
		t.Fatal("strict Parse accepted a file with unusable results")
	}
	f, skipped, err := Lenient(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(f) != 5 || len(skipped) != 2 {
		t.Fatalf("want 5 findings and 2 skipped, got %d and %+v", len(f), skipped)
	}
	if skipped[0].Index != 5 || skipped[0].Reason != "no location" || skipped[1].Index != 6 || skipped[1].RuleID != "" {
		t.Fatalf("unexpected skipped: %+v", skipped)
	}
	want := map[int][]string{0: {"78"}, 1: {"22"}, 2: nil, 3: {"89"}, 4: {"611", "776"}}
	for i, c := range want {
		if !slices.Equal(f[i].CWE, c) {
			t.Errorf("finding %d (%s): CWE %v, want %v", i, f[i].RuleID, f[i].CWE, c)
		}
	}
	if f[0].Sink.Path != "/work/repo/src/main/java/a/Exec.java" || f[1].Sink.Path != "src/main/java/a/My Files.java" {
		t.Errorf("uri not normalized: %q, %q", f[0].Sink.Path, f[1].Sink.Path)
	}
	if f[3].RuleID != "CWE-89" {
		t.Errorf("rule id for a CWE-only result: %q", f[3].RuleID)
	}
	// An absolute file: uri still selects the unit by path suffix.
	sel := SelectUnits(f[:1], []UnitSpan{{UnitID: "u", Spans: []Span{{Path: "src/main/java/a/Exec.java", Start: 1, End: 20}}}})
	if !slices.Equal(sel.Units, []string{"u"}) {
		t.Errorf("file: uri did not select its unit: %+v", sel)
	}

	m, err := MapRules(f)
	if err != nil {
		t.Fatal(err)
	}
	for prop, n := range map[string]int{"command-execution": 1, "file-confinement": 1, "file-read-confinement": 1, "query-injection": 1, "xml-external-entity": 1} {
		if len(m.ByProperty[prop]) != n || m.ByCWE[prop] != n {
			t.Errorf("%s: %d findings (%d by CWE), want %d", prop, len(m.ByProperty[prop]), m.ByCWE[prop], n)
		}
	}
	if !slices.Equal(m.UnmappedRules, []string{"EA-003"}) {
		t.Errorf("unmapped: %v", m.UnmappedRules)
	}
}

func TestRuleIDWinsOverCWE(t *testing.T) {
	// A catalogue rule id maps to its one property even when the result also
	// carries a CWE shared with another property.
	m, err := MapRules([]Finding{{RuleID: "java/path-traversal-read", CWE: []string{"22"}, Sink: Loc{Path: "a.java", Line: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.ByProperty["file-read-confinement"]) != 1 || len(m.ByProperty["file-confinement"]) != 0 || m.ByCWE["file-read-confinement"] != 0 {
		t.Fatalf("rule id should win: %+v", m)
	}
}

func TestCWEFromText(t *testing.T) {
	for in, want := range map[string][]string{
		"external/cwe/cwe-078":           {"78"},
		"CWE-22: Improper Limitation":    {"22"},
		"cwe_611 and CWE 776":            {"611", "776"},
		"CWE-0":                          nil,
		"owasp-a03 cwecheck performance": nil,
	} {
		set := map[string]bool{}
		cweFromText(in, set)
		if got := sortedKeys(set); !slices.Equal(got, want) {
			t.Errorf("%q: %v, want %v", in, got, want)
		}
	}
}

func TestMarshalCarriesCWE(t *testing.T) {
	raw, err := MarshalSARIF("x", []Finding{{RuleID: "EA-9", CWE: []string{"90"}, Sink: Loc{Path: "a.java", Line: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(raw)
	if err != nil || len(got) != 1 || !slices.Equal(got[0].CWE, []string{"90"}) {
		t.Fatalf("CWE did not round-trip: %v %+v", err, got)
	}
}
