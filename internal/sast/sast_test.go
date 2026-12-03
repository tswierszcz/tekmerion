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
