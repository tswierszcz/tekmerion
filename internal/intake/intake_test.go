package intake

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tswierszcz/tekmerion/internal/manifest"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
	"github.com/tswierszcz/tekmerion/internal/state"
)

func testBudget(limitUSD string) *state.BudgetConfig {
	m, err := state.ParseMoney(limitUSD)
	if err != nil {
		panic(err)
	}
	return &state.BudgetConfig{
		Schema:          state.BudgetSchema,
		Currency:        "USD",
		Limit:           m,
		MaxRequests:     20,
		MaxTokens:       100000,
		WallTimeSeconds: 3600,
	}
}

func makeJAR(t *testing.T, path string, manifestVer string, classes map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	if manifestVer != "" {
		w, err := zw.Create("META-INF/MANIFEST.MF")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte("Manifest-Version: 1.0\nImplementation-Version: " + manifestVer + "\n"))
	}
	for name, body := range classes {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(body)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func makePreparedWork(t *testing.T, dir string, jarClasses map[string][]byte) {
	t.Helper()
	for _, sub := range []string{"src/pkg", "out", "bundle"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	srcBytes := []byte("package pkg; public class Demo {}\n")
	if err := os.WriteFile(filepath.Join(dir, "src/pkg/Demo.java"), srcBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	jarPath := filepath.Join(dir, "out", "demo.jar")
	makeJAR(t, jarPath, "1.0.0", jarClasses)
	jarRaw, err := os.ReadFile(jarPath)
	if err != nil {
		t.Fatal(err)
	}
	hexSum := func(b []byte) string {
		s := sha256.Sum256(b)
		return "sha256:" + hex.EncodeToString(s[:])
	}
	jarHex := hexSum(jarRaw)
	srcHex := hexSum(srcBytes)

	proj := manifest.Project{
		SchemaVersion: manifest.ProjectSchema,
		Target: manifest.Target{
			Repository:  "https://example.invalid/demo",
			Revision:    strings.Repeat("a", 40),
			SourceRoots: []sourceindex.Root{{Path: "src", Artifact: "demo.jar"}},
		},
		Build: manifest.Recipe{
			Network: manifest.NetworkNone,
			Steps:   []manifest.Step{{Name: "build", Argv: []string{"true"}}},
			Outputs: manifest.Outputs{App: "demo.jar"},
		},
		Scenario: manifest.Scenario{Roots: "api"},
	}
	projRaw, _ := json.Marshal(proj)
	ix := sourceindex.Index{SchemaVersion: sourceindex.Schema, Entries: []sourceindex.Entry{}}
	ixRaw, _ := json.Marshal(ix)
	if err := os.WriteFile(filepath.Join(dir, "source-index.json"), ixRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	treeLine := srcHex + " 100644 pkg/Demo.java\n"
	cpLine := jarHex + " demo.jar\n"
	run := manifest.Run{
		SchemaVersion:   manifest.RunSchema,
		PreparedAt:      time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		Project:         projRaw,
		ProjectOriginal: projRaw,
		ProjectSHA256:   hexSum(projRaw),
		Source: manifest.Source{
			Repository: proj.Target.Repository,
			Commit:     proj.Target.Revision,
			GitTrees:   map[string]string{".": strings.Repeat("b", 40)},
			TreeSHA256: hexSum([]byte(treeLine)),
			Files:      1,
		},
		Build: manifest.Build{Network: manifest.NetworkNone, NetworkEnforcement: "netns", Steps: []manifest.StepRun{{Name: "build", Exit: 0}}},
		Artifacts: manifest.Artifacts{
			App:             manifest.File{Path: "demo.jar", SHA256: jarHex, Size: int64(len(jarRaw))},
			Deps:            []manifest.File{},
			Classpath:       []string{"demo.jar"},
			ClasspathSHA256: hexSum([]byte(cpLine)),
		},
		SourceIndex: manifest.SourceIndex{File: manifest.File{Path: "source-index.json", SHA256: hexSum(ixRaw), Size: int64(len(ixRaw))}},
	}
	if err := run.Save(filepath.Join(dir, "run-manifest.json")); err != nil {
		t.Fatal(err)
	}
}

func TestIntakeIdentifierOnlyAndOfflineCVEPackage(t *testing.T) {
	dir := t.TempDir()
	jarPath := filepath.Join(dir, "lib.jar")
	makeJAR(t, jarPath, "2.1.0", map[string][]byte{"pkg/A.class": {0xCA, 0xFE, 0xBA, 0xBE}})

	// Identifier-only confirm_cve (binary-only => correspondence unavailable).
	spec := Spec{
		Schema:   SpecSchema,
		Goal:     GoalConfirmCVE,
		Property: "xml-external-entity",
		Target:   TargetInput{Binary: "lib.jar", Coordinates: "org.example:lib:2.1.0"},
		CVE:      &CVEInput{ID: "CVE-2020-10683"},
		Budgets:  StageBudgets{Confirmation: testBudget("2")},
	}
	raw, _ := json.Marshal(spec)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	p1, err := PrepareSpec(spec, raw, dir, now)
	if err != nil {
		t.Fatalf("PrepareSpec identifier-only: %v", err)
	}
	if p1.Correspondence.Status != CorrespondenceUnavailable || p1.Correspondence.AuthoritativeScope != "supplied_binary" {
		t.Fatalf("unexpected correspondence: %+v", p1.Correspondence)
	}
	if p1.CVEPackage == nil || !strings.HasPrefix(p1.CVEPackage.PackageSHA256, "sha256:") {
		t.Fatalf("expected hashed CVEPackage, got %+v", p1.CVEPackage)
	}
	// Deterministic package hash across timestamps.
	p2, err := PrepareSpec(spec, raw, dir, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if p1.CVEPackage.PackageSHA256 != p2.CVEPackage.PackageSHA256 {
		t.Fatalf("CVEPackage hash changed across timestamps: %s vs %s", p1.CVEPackage.PackageSHA256, p2.CVEPackage.PackageSHA256)
	}

	// Offline CVE package with local advisory, missing reference, patch,
	// reproducer, conflicting version claim, and separate budgets.
	advPath := filepath.Join(dir, "advisory.txt")
	patchPath := filepath.Join(dir, "fix.patch")
	reproPath := filepath.Join(dir, "Repro.java")
	_ = os.WriteFile(advPath, []byte("advisory details"), 0o644)
	_ = os.WriteFile(patchPath, []byte("--- a/A.java\n+++ b/A.java\n"), 0o644)
	_ = os.WriteFile(reproPath, []byte("class Repro {}"), 0o644)

	spec2 := Spec{
		Schema:   SpecSchema,
		Goal:     GoalConfirmAndFindVariants,
		Property: "xml-external-entity",
		Target: TargetInput{
			Binary:      "lib.jar",
			Coordinates: "org.example:lib:2.1.0",
			Source:      &SourceInput{Repository: "https://example.invalid/lib", Revision: strings.Repeat("c", 40)},
		},
		CVE: &CVEInput{
			ID:               "CVE-2020-10683",
			AffectedVersions: []string{"2.0.0", "2.0.1"}, // conflicts with 2.1.0
			FixCommit:        strings.Repeat("d", 40),
			PatchFile:        "fix.patch",
			Reproducer:       "Repro.java",
			References: []ReferenceInput{
				{URL: "https://example.invalid/adv", File: "advisory.txt"},
				{URL: "https://example.invalid/remote-only"},
				{File: "missing.txt"},
			},
			Notes: "default parser config",
		},
		Budgets: StageBudgets{
			Confirmation:   testBudget("2"),
			VariantHunting: testBudget("5"),
			Discovery:      testBudget("10"),
		},
	}
	raw2, _ := json.Marshal(spec2)
	prep, err := PrepareSpec(spec2, raw2, dir, now)
	if err != nil {
		t.Fatalf("PrepareSpec offline package: %v", err)
	}
	if prep.Correspondence.Status != CorrespondenceDeclared {
		t.Fatalf("expected declared correspondence, got %+v", prep.Correspondence)
	}
	if len(prep.CVEPackage.VersionConflicts) != 1 {
		t.Fatalf("expected 1 version conflict, got %+v", prep.CVEPackage.VersionConflicts)
	}
	if prep.CVEPackage.PatchSHA256 == "" || prep.CVEPackage.ReproducerSHA256 == "" {
		t.Fatalf("expected patch and reproducer hashes, got %+v", prep.CVEPackage)
	}
	if !prep.CVEPackage.References[0].Available || prep.CVEPackage.References[1].Available || prep.CVEPackage.References[2].Available {
		t.Fatalf("unexpected reference availability: %+v", prep.CVEPackage.References)
	}

	// Stage budget enforcement: confirmation failure blocks discovery by default.
	if _, err := AllowedStageBudget(prep, "confirmation", false); err != nil {
		t.Fatalf("confirmation budget should be allowed: %v", err)
	}
	if _, err := AllowedStageBudget(prep, "variant_hunting", false); err != nil {
		t.Fatalf("variant_hunting budget should be allowed: %v", err)
	}
	if _, err := AllowedStageBudget(prep, "discovery", false); err == nil {
		t.Fatal("discovery budget must be blocked when confirmation failed without explicit override")
	}
	if _, err := AllowedStageBudget(prep, "discovery", true); err != nil {
		t.Fatalf("discovery budget should be allowed after confirmation success: %v", err)
	}

	outDir := filepath.Join(dir, "out-intake")
	if err := Save(outDir, prep); err != nil {
		t.Fatalf("Save: %v", err)
	}
	for _, fn := range []string{"intake-prepared.json", "cve-package.json"} {
		if _, err := os.Stat(filepath.Join(outDir, fn)); err != nil {
			t.Fatalf("expected saved file %s: %v", fn, err)
		}
	}
}

func TestIntakeBinarySourceCorrespondence(t *testing.T) {
	dir := t.TempDir()
	workDir := filepath.Join(dir, "work")
	makePreparedWork(t, workDir, map[string][]byte{"pkg/Demo.class": {0xCA, 0xFE, 0x01}})

	// 1. Matching class bytecode (even with different JAR manifest/container metadata) => build_verified.
	matchJar := filepath.Join(dir, "supplied-match.jar")
	makeJAR(t, matchJar, "1.0.0-repacked", map[string][]byte{"pkg/Demo.class": {0xCA, 0xFE, 0x01}})
	specMatch := Spec{
		Schema: SpecSchema,
		Goal:   GoalConfirmCVE,
		Target: TargetInput{
			Binary: "supplied-match.jar",
			Source: &SourceInput{Repository: "https://example.invalid/demo", Revision: strings.Repeat("a", 40), PreparedWork: "work"},
		},
		CVE:     &CVEInput{ID: "GHSA-aaaa-bbbb-cccc"},
		Budgets: StageBudgets{Confirmation: testBudget("1")},
	}
	raw, _ := json.Marshal(specMatch)
	p, err := PrepareSpec(specMatch, raw, dir, time.Now())
	if err != nil {
		t.Fatalf("PrepareSpec match: %v", err)
	}
	if p.Correspondence.Status != CorrespondenceBuildVerified || p.Correspondence.MatchedClasses != 1 {
		t.Fatalf("expected build_verified correspondence, got %+v", p.Correspondence)
	}

	// 2. Different bytecode => conflicting (supplied binary stays authoritative).
	diffJar := filepath.Join(dir, "supplied-diff.jar")
	makeJAR(t, diffJar, "1.0.0", map[string][]byte{"pkg/Demo.class": {0xCA, 0xFE, 0x99}})
	specDiff := specMatch
	specDiff.Target.Binary = "supplied-diff.jar"
	rawDiff, _ := json.Marshal(specDiff)
	pDiff, err := PrepareSpec(specDiff, rawDiff, dir, time.Now())
	if err != nil {
		t.Fatalf("PrepareSpec diff: %v", err)
	}
	if pDiff.Correspondence.Status != CorrespondenceConflicting || pDiff.Correspondence.AuthoritativeScope != "supplied_binary" {
		t.Fatalf("expected conflicting correspondence with supplied_binary authority, got %+v", pDiff.Correspondence)
	}
	if got := pDiff.Correspondence.ConflictingClasses; len(got) != 2 || got[0] != "unparsable-prepared:pkg/Demo.class" || got[1] != "unparsable-supplied:pkg/Demo.class" {
		t.Fatalf("unexpected conflicting classes: %+v", pDiff.Correspondence.ConflictingClasses)
	}

	// 3. Expected SHA mismatch rejected.
	specBadSHA := specMatch
	specBadSHA.Target.ExpectedSHA256 = strings.Repeat("0", 64)
	rawBad, _ := json.Marshal(specBadSHA)
	if _, err := PrepareSpec(specBadSHA, rawBad, dir, time.Now()); err == nil {
		t.Fatal("expected error on expected_sha256 mismatch")
	}
}

func TestIntakeValidationRejectsInvalidGoalsAndBudgets(t *testing.T) {
	// confirm_and_find_variants without separate variant_hunting budget rejected.
	s := Spec{
		Schema:  SpecSchema,
		Goal:    GoalConfirmAndFindVariants,
		Target:  TargetInput{Binary: "x.jar"},
		CVE:     &CVEInput{ID: "CVE-2026-12345"},
		Budgets: StageBudgets{Confirmation: testBudget("2")},
	}
	if err := s.Validate(); err == nil {
		t.Fatal("confirm_and_find_variants without variant_hunting budget must fail")
	}
	// discovery without CVE succeeds when discovery budget is provided.
	d := Spec{
		Schema:  SpecSchema,
		Goal:    GoalDiscovery,
		Target:  TargetInput{Binary: "x.jar"},
		Budgets: StageBudgets{Discovery: testBudget("5")},
	}
	if err := d.Validate(); err != nil {
		t.Fatalf("valid discovery spec rejected: %v", err)
	}
}
