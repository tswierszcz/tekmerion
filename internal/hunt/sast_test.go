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
	units, prov, err := selectSAST(raw, "sha256:test", property, spans)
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
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(prov2.Unreached) != 1 || prov2.Unreached[0].RuleID != "java/command-line-injection" || prov2.Unreached[0].Line != 634 {
		t.Fatalf("expected the command-line-injection sink unreached: %+v", prov2.Unreached)
	}
}
