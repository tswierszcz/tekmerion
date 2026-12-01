package export

import (
	"strings"
	"testing"
)

func baseReport() *Report {
	return &Report{
		Schema:      ReportSchema,
		GeneratedAt: "2026-12-01T00:00:00Z",
		Provenance:  "control",
		Summary:     Summary{Labels: map[string]int{}, Coverage: map[string]int{}},
	}
}

func TestMarkdownSASTSection(t *testing.T) {
	r := baseReport()
	r.SAST = &SASTReport{
		SARIFSHA:         "sha256:abc",
		Findings:         2,
		PropertyFindings: 1,
		Selected:         []string{"unit-a"},
		UnmappedRules:    []string{"java/unused-local-variable"},
		Dormant:          []DormantSink{{Status: "dormant", RuleID: "java/path-injection", Path: "src/X.java", Line: 12}},
	}
	md := Markdown(r)
	for _, want := range []string{
		"## SAST provenance",
		"sha256:abc",
		"Unmapped rules",
		"java/unused-local-variable",
		"Dormant sinks",
		"java/path-injection",
		"src/X.java",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("SAST section missing %q", want)
		}
	}
}

func TestMarkdownNoSASTSection(t *testing.T) {
	if strings.Contains(Markdown(baseReport()), "## SAST provenance") {
		t.Error("SAST section rendered without SAST provenance")
	}
}
