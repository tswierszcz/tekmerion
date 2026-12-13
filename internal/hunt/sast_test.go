package hunt

import (
	"os"
	"slices"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sast"
)

func TestUnitSpanSourceOnly(t *testing.T) {
	entry := recon.Entry{Source: &recon.Citation{Path: "a/B.java", Start: 10, End: 40}}
	u := unitSpan("unit-1", entry, nil)
	if u.UnitID != "unit-1" || len(u.Spans) != 1 {
		t.Fatalf("unexpected unit span: %+v", u)
	}
	if u.Spans[0] != (sast.Span{Path: "a/B.java", Start: 10, End: 40}) {
		t.Fatalf("entry source not turned into a span: %+v", u.Spans[0])
	}
}

func TestSelectSAST(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/sast/sample-codeql-java.sarif")
	if err != nil {
		t.Fatal(err)
	}
	property, err := recon.SelectProperty("command-execution")
	if err != nil {
		t.Fatal(err)
	}
	spans := []sast.UnitSpan{
		{UnitID: "unit-commandline", Spans: []sast.Span{{Path: "src/main/java/org/codehaus/plexus/util/cli/Commandline.java", Start: 600, End: 650}}},
		{UnitID: "unit-elsewhere", Spans: []sast.Span{{Path: "src/main/java/x/Y.java", Start: 1, End: 5}}},
	}
	units, prov, err := selectSAST(raw, "sha256:test", property, spans, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(units, []string{"unit-commandline"}) {
		t.Fatalf("expected the Commandline unit, got %v", units)
	}
	if prov.Findings != 2 || prov.PropertyHits != 1 {
		t.Fatalf("provenance counts: %+v", prov)
	}
	if !slices.Equal(prov.UnmappedRules, []string{"java/unused-local-variable"}) {
		t.Fatalf("unmapped rules: %v", prov.UnmappedRules)
	}
	if len(prov.Unreached) != 0 {
		t.Fatalf("command-line-injection sink should be reached: %+v", prov.Unreached)
	}

	// A sink that no planned unit covers is retained as unreached, not dropped.
	_, prov2, err := selectSAST(raw, "sha256:test", property, []sast.UnitSpan{
		{UnitID: "unit-elsewhere", Spans: []sast.Span{{Path: "src/main/java/x/Y.java", Start: 1, End: 5}}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(prov2.Unreached) != 1 || prov2.Unreached[0].RuleID != "java/command-line-injection" || prov2.Unreached[0].Line != 634 {
		t.Fatalf("expected the command-line-injection sink unreached: %+v", prov2.Unreached)
	}

	// OW-8b reopen-on-graph: the sink dormant on the first graph is reached by
	// a unit of a later graph and is reported as reopened, with that unit
	// selected for the wave.
	prior := &PriorSAST{RunID: "hunt-old", Property: property.ID, SAST: prov2}
	units3, prov3, err := selectSAST(raw, "sha256:test", property, spans, prior)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(units3, []string{"unit-commandline"}) || prov3.PriorRunID != "hunt-old" || prov3.PriorDormant != 1 {
		t.Fatalf("reopen run: units %v prov %+v", units3, prov3)
	}
	if len(prov3.Reopened) != 1 || prov3.Reopened[0].Line != 634 || !slices.Equal(prov3.Reopened[0].Units, []string{"unit-commandline"}) {
		t.Fatalf("expected the dormant sink reopened on unit-commandline: %+v", prov3.Reopened)
	}
	// The same unchanged graph reopens nothing.
	_, prov4, err := selectSAST(raw, "sha256:test", property, []sast.UnitSpan{
		{UnitID: "unit-elsewhere", Spans: []sast.Span{{Path: "src/main/java/x/Y.java", Start: 1, End: 5}}},
	}, prior)
	if err != nil || len(prov4.Reopened) != 0 || len(prov4.Unreached) != 1 {
		t.Fatalf("unchanged graph must keep the sink dormant: %v %+v", err, prov4)
	}
	// A prior run of another property is refused.
	if _, _, err := selectSAST(raw, "sha256:test", property, spans, &PriorSAST{RunID: "x", Property: "file-confinement"}); err == nil {
		t.Fatal("prior run of another property accepted")
	}
}

func TestSelectSASTExternalCWE(t *testing.T) {
	// An external analyser's own rule ids reach the property through CWE; its
	// unusable results are kept in the provenance, not dropped and not fatal.
	raw, err := os.ReadFile("../../testdata/sast/sample-external-cwe.sarif")
	if err != nil {
		t.Fatal(err)
	}
	property, err := recon.SelectProperty("command-execution")
	if err != nil {
		t.Fatal(err)
	}
	spans := []sast.UnitSpan{{UnitID: "unit-exec", Spans: []sast.Span{{Path: "src/main/java/a/Exec.java", Start: 1, End: 30}}}}
	units, prov, err := selectSAST(raw, "sha256:test", property, spans, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(units, []string{"unit-exec"}) || prov.PropertyHits != 1 || prov.CWEMapped != 1 {
		t.Fatalf("CWE-mapped sink did not select its unit: %v %+v", units, prov)
	}
	if prov.Findings != 5 || len(prov.Skipped) != 2 || !slices.Equal(prov.UnmappedRules, []string{"EA-003"}) {
		t.Fatalf("provenance: %+v", prov)
	}
}
