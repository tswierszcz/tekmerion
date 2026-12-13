package intake

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSaveLoadPatchAndPreparedBuild(t *testing.T) {
	dir := t.TempDir()
	makePreparedWork(t, filepath.Join(dir, "work"), map[string][]byte{"pkg/Demo.class": {0xCA, 0xFE, 0x01}})
	patch := "--- a/src/pkg/Demo.java\n+++ b/src/pkg/Demo.java\n@@ -1 +1 @@\n-package pkg; public class Demo {}\n+package pkg; public final class Demo {}\n"
	if err := os.WriteFile(filepath.Join(dir, "fix.diff"), []byte(patch), 0o644); err != nil {
		t.Fatal(err)
	}
	spec := Spec{
		Schema: SpecSchema, Goal: GoalConfirmCVE, Property: "file-confinement",
		Target:  TargetInput{Source: &SourceInput{Repository: "https://example.invalid/demo", Revision: strings.Repeat("a", 40), PreparedWork: "work"}},
		CVE:     &CVEInput{ID: "CVE-2024-12345", PatchFile: "fix.diff"},
		Budgets: StageBudgets{Confirmation: testBudget("1")},
	}
	raw, _ := json.Marshal(spec)
	p, err := PrepareSpec(spec, raw, dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(p.PreparedManifestSHA256, "sha256:") {
		t.Fatalf("prepared build hash not recorded: %+v", p)
	}
	out := filepath.Join(dir, "out")
	if err := Save(out, p); err != nil {
		t.Fatal(err)
	}
	got, gotPatch, err := Load(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotPatch) != patch || got.PreparedManifestSHA256 != p.PreparedManifestSHA256 || got.CVEPackage.PatchSHA256 != p.CVEPackage.PatchSHA256 {
		t.Fatalf("round trip lost data: %+v", got)
	}
	if b, err := AllowedStageBudget(got, "confirmation", false); err != nil || b.Limit != p.Budgets.Confirmation.Limit {
		t.Fatalf("confirmation budget: %v %v", b, err)
	}
	// A patch changed after intake is refused.
	if err := os.WriteFile(filepath.Join(out, PatchFileName), []byte(patch+"+x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(out); err == nil || !strings.Contains(err.Error(), "patch_sha256") {
		t.Fatalf("tampered patch accepted: %v", err)
	}
	if _, _, err := Load(dir); err == nil {
		t.Fatal("directory without intake-prepared.json accepted")
	}
}

func TestSaveLoadReproducer(t *testing.T) {
	dir := t.TempDir()
	repro := "public class Repro { public static void main(String[] a) {} }\n"
	if err := os.WriteFile(filepath.Join(dir, "Repro.java"), []byte(repro), 0o644); err != nil {
		t.Fatal(err)
	}
	spec := Spec{
		Schema: SpecSchema, Goal: GoalConfirmCVE, Property: "file-confinement",
		Target:  TargetInput{Source: &SourceInput{Repository: "https://example.invalid/demo", Revision: strings.Repeat("a", 40)}},
		CVE:     &CVEInput{ID: "CVE-2024-12345", Reproducer: "Repro.java"},
		Budgets: StageBudgets{Confirmation: testBudget("1")},
	}
	raw, _ := json.Marshal(spec)
	p, err := PrepareSpec(spec, raw, dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	if err := Save(out, p); err != nil {
		t.Fatal(err)
	}
	got, _, err := Load(out)
	if err != nil {
		t.Fatal(err)
	}
	name, src, err := LoadReproducer(out, got)
	if err != nil || name != "Repro.java" || string(src) != repro {
		t.Fatalf("reproducer round trip: %q %q %v", name, src, err)
	}
	if err := os.WriteFile(filepath.Join(out, ReproducerDir, name), []byte(repro+"//x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadReproducer(out, got); err == nil || !strings.Contains(err.Error(), "reproducer_sha256") {
		t.Fatalf("tampered reproducer accepted: %v", err)
	}
	old := *got.CVEPackage
	old.ReproducerName = ""
	if _, _, err := LoadReproducer(out, &Prepared{CVEPackage: &old}); err == nil || !strings.Contains(err.Error(), "re-run") {
		t.Fatalf("pre-storage intake: %v", err)
	}
	old.ReproducerName = "../x.java"
	if _, _, err := LoadReproducer(out, &Prepared{CVEPackage: &old}); err == nil {
		t.Fatal("path in reproducer_name accepted")
	}
	if _, _, err := LoadReproducer(out, &Prepared{}); err == nil {
		t.Fatal("intake without reproducer accepted")
	}
}

func TestPackageHashIgnoresDefaultedRetrievedAt(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "note.json"), []byte(`{"a":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	build := func(now time.Time, retrieved string) string {
		spec := Spec{
			Schema: SpecSchema, Goal: GoalConfirmCVE,
			Target:  TargetInput{Source: &SourceInput{Repository: "https://example.invalid/demo", Revision: strings.Repeat("a", 40)}},
			CVE:     &CVEInput{ID: "CVE-2024-1234", References: []ReferenceInput{{File: "note.json", RetrievedAt: retrieved}}},
			Budgets: StageBudgets{Confirmation: testBudget("1")},
		}
		raw, _ := json.Marshal(spec)
		p, err := PrepareSpec(spec, raw, dir, now)
		if err != nil {
			t.Fatal(err)
		}
		return p.CVEPackage.PackageSHA256
	}
	t1, t2 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	if a, b := build(t1, ""), build(t2, ""); a != b {
		t.Fatalf("package hash depends on the intake time: %s vs %s", a, b)
	}
	if a, b := build(t1, "2025-01-01T00:00:00Z"), build(t1, "2025-02-01T00:00:00Z"); a == b {
		t.Fatal("a stated retrieved_at must stay part of the package hash")
	}
}

func TestSaveLoadAdvisories(t *testing.T) {
	dir := t.TempDir()
	text := "An LDAP Injection vulnerability exists in the LdapIdentityBackend of Apache Kerby before 2.0.3.\n"
	if err := os.WriteFile(filepath.Join(dir, "CVE-2023-25613.txt"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	spec := Spec{
		Schema: SpecSchema, Goal: GoalConfirmCVE,
		Target:  TargetInput{Source: &SourceInput{Repository: "https://example.invalid/kerby", Revision: strings.Repeat("b", 40)}},
		CVE:     &CVEInput{ID: "CVE-2023-25613", References: []ReferenceInput{{File: "CVE-2023-25613.txt"}, {URL: "https://example.invalid/advisory"}}},
		Budgets: StageBudgets{Confirmation: testBudget("1")},
	}
	raw, _ := json.Marshal(spec)
	p, err := PrepareSpec(spec, raw, dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	if err := Save(out, p); err != nil {
		t.Fatal(err)
	}
	got, patch, err := Load(out)
	if err != nil || patch != nil {
		t.Fatalf("load: %v %q", err, patch)
	}
	docs, err := LoadAdvisories(out, got)
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 1 || string(docs[0].Text) != text || docs[0].Name != "01-CVE-2023-25613.txt" {
		t.Fatalf("advisories: %+v", docs)
	}
	// The saved text is bound to the package hash.
	if err := os.WriteFile(filepath.Join(out, AdvisoryDir, docs[0].Name), []byte(text+"the fix is in Foo.bar\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAdvisories(out, got); err == nil {
		t.Fatal("tampered advisory accepted")
	}
}
