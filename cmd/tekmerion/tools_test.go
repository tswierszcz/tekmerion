package main

import (
	"context"
	"github.com/tswierszcz/tekmerion/internal/hunt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/sast"
	"github.com/tswierszcz/tekmerion/internal/state"
)

func TestCmdSweepDualControlAndSARIF(t *testing.T) {
	dir := t.TempDir()
	pre := filepath.Join(dir, "PreFix.java")
	fix := filepath.Join(dir, "Fixed.java")
	ctrl := filepath.Join(dir, "Control.java")
	tree := filepath.Join(dir, "src", "pkg")
	if err := os.MkdirAll(tree, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(pre, []byte("class A { void f() { new SAXReader(); } }\n"), 0o644)
	os.WriteFile(fix, []byte("class A { void f() { SAXReader.createDefault(); } }\n"), 0o644)
	os.WriteFile(ctrl, []byte("class C { void f() { SAXReader.createDefault(); } }\n"), 0o644)
	os.WriteFile(filepath.Join(tree, "Variant.java"), []byte("package pkg;\nclass Variant {\n  void parse() { new SAXReader(); }\n}\n"), 0o644)

	outSARIF := filepath.Join(dir, "leads.sarif")
	err := cmdSweep([]string{
		"-id", "java/xxe",
		"-property", "xml-external-entity",
		"-pattern", `new SAXReader\(`,
		"-prefix", pre,
		"-fix", fix,
		"-control", ctrl,
		"-target", filepath.Join(dir, "src"),
		"-out", outSARIF,
	})
	if err != nil {
		t.Fatalf("cmdSweep valid rule failed: %v", err)
	}
	raw, err := os.ReadFile(outSARIF)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := sast.Parse(raw)
	if err != nil {
		t.Fatalf("sweep SARIF failed sast.Parse: %v", err)
	}
	if len(findings) != 1 || findings[0].RuleID != "java/xxe" || findings[0].Sink.Path != "pkg/Variant.java" || findings[0].Sink.Line != 3 {
		t.Fatalf("unexpected sweep findings: %+v", findings)
	}
	m, err := sast.MapRules(findings)
	if err != nil || len(m.ByProperty["xml-external-entity"]) != 1 {
		t.Fatalf("sweep finding did not map to xml-external-entity: %v %+v", err, m)
	}

	// Dual control must reject a rule that also matches the fix.
	err = cmdSweep([]string{
		"-id", "java/xxe",
		"-property", "xml-external-entity",
		"-pattern", `SAXReader`,
		"-prefix", pre,
		"-fix", fix,
		"-target", filepath.Join(dir, "src"),
		"-out", outSARIF,
	})
	if err == nil {
		t.Fatal("over-broad rule matching fix was accepted")
	}
}

func TestCmdSemgrepValidation(t *testing.T) {
	if err := cmdSemgrep(context.Background(), []string{}); err == nil {
		t.Fatal("semgrep without flags accepted")
	}
	if err := cmdSemgrep(context.Background(), []string{"-rules", "r.yaml", "-target", ".", "-bin", "/no/such/semgrep"}); err == nil {
		t.Fatal("semgrep with missing explicit bin accepted")
	}
}

func TestCmdCorpusAndScorecard(t *testing.T) {
	if err := cmdCorpusMetrics([]string{"-dir", "../../testdata/corpus", "-format", "json"}); err != nil {
		t.Fatalf("cmdCorpusMetrics failed: %v", err)
	}
	dir := t.TempDir()
	scPath := filepath.Join(dir, "scorecard.json")
	if err := cmdScorecard([]string{"-file", scPath, "-format", "json"}); err != nil {
		t.Fatalf("cmdScorecard on absent file failed: %v", err)
	}
	if err := cmdScorecard([]string{"-file", scPath, "-observe-model", "cheap/m", "-observe-class", "file-confinement-1/filesystem-escape", "-observe-correct", "true"}); err != nil {
		t.Fatalf("cmdScorecard observe failed: %v", err)
	}
	if _, err := os.Stat(scPath); err != nil {
		t.Fatalf("expected persisted scorecard file: %v", err)
	}
	if err := cmdScorecard([]string{}); err == nil {
		t.Fatal("scorecard without -file accepted")
	}
	if err := cmdIntake([]string{}); err == nil {
		t.Fatal("intake without -spec accepted")
	}
	intakeSpec := filepath.Join(dir, "intake.json")
	if err := os.WriteFile(intakeSpec, []byte(`{
		"schema_version": "tekmerion-intake-1",
		"goal": "confirm_cve",
		"property": "xml-external-entity",
		"target": {"source": {"repository": "https://example.invalid/repo", "revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
		"cve": {"id": "CVE-2020-10683"},
		"budgets": {"confirmation": {"schema_version": "tekmerion-budget-1", "currency": "USD", "limit_usd": "2", "validation_reserve_usd": "0", "reporting_reserve_usd": "0", "max_requests": 10, "max_tokens": 50000, "wall_time_seconds": 600}}
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	intakeOut := filepath.Join(dir, "intake-out")
	if err := cmdIntake([]string{"-spec", intakeSpec, "-out", intakeOut, "-format", "json"}); err != nil {
		t.Fatalf("cmdIntake failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(intakeOut, "cve-package.json")); err != nil {
		t.Fatalf("expected cve-package.json: %v", err)
	}
	// Hunt -intake: the confirmation budget comes from the intake; a CVE
	// package without a patch is loaded, and selection later refuses it.
	in, b, err := loadIntake(intakeOut, hunt.StageConfirmation)
	if err != nil || in.CVE != "CVE-2020-10683" || in.Patch != nil || b == nil || b.MaxRequests != 10 {
		t.Fatalf("loadIntake: %+v %+v %v", in, b, err)
	}
	if err := cmdHunt(context.Background(), []string{"-recon", dir, "-work", dir, "-ariadne", "x", "-state", filepath.Join(dir, "h"), "-offline", "-intake", intakeOut, "-budget", "b.json"}); err == nil || !strings.Contains(err.Error(), "stage budget") {
		t.Fatalf("hunt -intake with -budget accepted: %v", err)
	}
	if err := cmdHunt(context.Background(), []string{"-recon", dir, "-work", dir, "-ariadne", "x", "-state", filepath.Join(dir, "h"), "-offline", "-intake", intakeOut, "-unit", "u"}); err == nil || !strings.Contains(err.Error(), "selects units itself") {
		t.Fatalf("hunt -intake with -unit accepted: %v", err)
	}
	// The variant stage needs its three flags together, and a confirm_cve
	// intake has no variant_hunting stage.
	if err := cmdHunt(context.Background(), []string{"-recon", dir, "-work", dir, "-ariadne", "x", "-state", filepath.Join(dir, "h"), "-offline", "-intake", intakeOut, "-variants"}); err == nil || !strings.Contains(err.Error(), "-variants needs") {
		t.Fatalf("hunt -variants without -confirmed accepted: %v", err)
	}
	if err := cmdHunt(context.Background(), []string{"-recon", dir, "-work", dir, "-ariadne", "x", "-state", filepath.Join(dir, "h"), "-offline", "-intake", intakeOut, "-confirmed", dir}); err == nil || !strings.Contains(err.Error(), "-variants needs") {
		t.Fatalf("hunt -confirmed without -variants accepted: %v", err)
	}
	if _, _, err := loadIntake(intakeOut, hunt.StageVariantHunting); err == nil || !strings.Contains(err.Error(), "no variant_hunting stage") {
		t.Fatalf("variant stage on a confirm_cve intake: %v", err)
	}
	if _, err := loadConfirmation(context.Background(), filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing validation state accepted")
	}
	discSpec := filepath.Join(dir, "discovery.json")
	if err := os.WriteFile(discSpec, []byte(`{
		"schema_version": "tekmerion-intake-1",
		"goal": "discovery",
		"target": {"source": {"repository": "https://example.invalid/repo", "revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
		"budgets": {"discovery": {"schema_version": "tekmerion-budget-1", "currency": "USD", "limit_usd": "2", "validation_reserve_usd": "0", "reporting_reserve_usd": "0", "max_requests": 10, "max_tokens": 50000, "wall_time_seconds": 600}}
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	discOut := filepath.Join(dir, "discovery-out")
	if err := cmdIntake([]string{"-spec", discSpec, "-out", discOut}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadIntake(discOut, hunt.StageConfirmation); err == nil || !strings.Contains(err.Error(), "no confirmation stage") {
		t.Fatalf("discovery intake accepted for confirmation: %v", err)
	}
	if err := cmdCorpusHarvest([]string{"-advisories", dir, "-format", "json"}); err != nil {
		t.Fatalf("cmdCorpusHarvest on empty dir failed: %v", err)
	}
	if err := cmdCorpusHarvest([]string{}); err == nil {
		t.Fatal("corpus-harvest without -advisories accepted")
	}
}

func TestPipelineFlagValidationAndHelpers(t *testing.T) {
	ctx := context.Background()
	if err := cmdRecon(ctx, []string{}); err == nil {
		t.Fatal("recon without required flags accepted")
	}
	if err := cmdHunt(ctx, []string{"-recon", "r", "-work", "w", "-ariadne", "a", "-state", "s", "-sast", "x", "-semgrep-rules", "y"}); err == nil {
		t.Fatal("hunt with both -sast and -semgrep-rules accepted")
	}
	if err := cmdHunt(ctx, []string{"-recon", "r", "-work", "w", "-ariadne", "a", "-state", "s", "-offline", "-workers", "9"}); err == nil {
		t.Fatal("hunt with -workers 9 accepted")
	}
	if err := cmdBenchRun(ctx, []string{"-series", "s.json", "-out", "o", "-workers", "9"}); err == nil {
		t.Fatal("bench-run with -workers 9 accepted")
	}
	if err := cmdValidate(ctx, []string{}); err == nil {
		t.Fatal("validate without -experiment accepted")
	}
	if err := cmdExport(ctx, []string{"positional"}); err == nil {
		t.Fatal("export with positional argument accepted")
	}
	if b, err := loadBudget(""); err != nil || b != nil {
		t.Fatalf("loadBudget empty: %v %v", b, err)
	}
	if b, err := loadBudget("../../testdata/budget/fixture.json"); err != nil || b == nil {
		t.Fatalf("loadBudget fixture: %v %v", b, err)
	}
	if hasPendingPaidTask([]state.Task{{Paid: true, Status: "completed"}, {Paid: false, Status: "pending"}}) {
		t.Fatal("completed paid task reported pending")
	}
	if !hasPendingPaidTask([]state.Task{{Paid: true, Status: "pending"}}) {
		t.Fatal("pending paid task not detected")
	}
}
