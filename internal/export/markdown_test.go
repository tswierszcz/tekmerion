package export

import (
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/hunt"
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

func TestMarkdownIntakeSection(t *testing.T) {
	r := baseReport()
	r.Intake = &hunt.IntakeProvenance{
		CVE: "CVE-2022-42889", Goal: "confirm_cve", Stage: hunt.StageConfirmation, PackageSHA: "sha256:pkg",
		Correspondence: "structure_matched", CorrespondenceScope: "supplied_binary", Selected: []string{"u1", "u2"}, Direct: []string{},
		CallerTier: &hunt.CallerTier{Basis: hunt.CallerTierBasis, MaxHops: 3, SelectedHops: 2, Selected: []string{"u1", "u2"}},
		Gaps:       []string{"caller gap"},
	}
	md := Markdown(r)
	for _, want := range []string{"## CVE intake", "CVE-2022-42889", "**confirmation** stage", "0 unit(s) contain a patched line", "2 unit(s) cross a class 2 class hop(s)", "never shown to the model", "- caller gap"} {
		if !strings.Contains(md, want) {
			t.Errorf("confirmation section missing %q:\n%s", want, md)
		}
	}
	r.Intake = &hunt.IntakeProvenance{
		CVE: "CVE-X", Goal: "confirm_and_find_variants", Stage: hunt.StageVariantHunting, Selected: []string{"u3"},
		Variants: &hunt.VariantProvenance{
			Confirmation: hunt.Confirmation{ValidationRunID: "run-v", ExperimentRunID: "run-e", CandidateID: "sha256:0123456789abcdef", Label: "confirmed", HuntSelection: "intake"},
			SARIFSHA:     "sha256:sarif", Findings: 3, RuleIDs: []string{"cve-x-variant"}, Selected: []string{"u3"}, ExcludedConfirmed: []string{"u1"},
		},
	}
	md = Markdown(r)
	for _, want := range []string{"**variant_hunting** stage", "Gated on validation run-v", "**confirmed**", "rules cve-x-variant", "1 unit(s) planned, 1 excluded"} {
		if !strings.Contains(md, want) {
			t.Errorf("variant section missing %q:\n%s", want, md)
		}
	}
}

// TestMarkdownHeldOutExemplars: an export of a run held-out by exemplar
// ablation says so, and a normal export has no such section.
func TestMarkdownHeldOutExemplars(t *testing.T) {
	if strings.Contains(Markdown(baseReport()), "## Held-out exemplars") {
		t.Fatal("held-out section without a hold-out")
	}
	r := baseReport()
	r.HeldOutExemplars = []string{"CVE-2019-3795"}
	md := Markdown(r)
	if !strings.Contains(md, "## Held-out exemplars") || !strings.Contains(md, "CVE-2019-3795") || !strings.Contains(md, "exemplar ablation") {
		t.Fatalf("held-out exemplars not surfaced:\n%s", md)
	}
}

func TestWriteIntakeAdvisory(t *testing.T) {
	var b strings.Builder
	writeIntake(&b, &hunt.IntakeProvenance{CVE: "CVE-2023-25613", Goal: "confirm_cve", Stage: "confirmation", Selected: []string{"u1", "u2"},
		Advisory: &hunt.AdvisoryProvenance{Basis: hunt.AdvisoryBasis, Matches: []hunt.AdvisoryHit{{UnitID: "u1"}, {UnitID: "u2"}}}})
	if s := b.String(); !strings.Contains(s, "Advisory-guided (advisory-named-code, no patch): 2 unit(s)") || strings.Contains(s, "Patch-guided") {
		t.Fatalf("advisory intake rendering: %s", s)
	}
	b.Reset()
	writeIntake(&b, &hunt.IntakeProvenance{CVE: "CVE-1", Selected: []string{"u1"}, Direct: []string{"u1"}, AdvisoryShown: []string{"sha256:a"}})
	if s := b.String(); !strings.Contains(s, "Patch-guided: 1") || !strings.Contains(s, "advisory text is shown to Hunt") {
		t.Fatalf("patch intake with advisory: %s", s)
	}
}
