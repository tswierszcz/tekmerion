package experiment

import (
	"os"
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/hunt"
)

func intakeSpec(t *testing.T) Spec {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/experiments/extractor/experiment.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseSpec(raw)
	if err != nil {
		t.Fatal(err)
	}
	s.Cases = append([]Case{}, s.Cases...)
	s.HarnessName, s.Harness, s.HarnessFrom = "", "", FromIntake
	c := *s.Correction
	c.Patch, c.From = "", FromIntake
	s.Correction = &c
	return s
}

func TestIntakeSpecValidation(t *testing.T) {
	good := intakeSpec(t)
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	if !good.usesIntake() {
		t.Fatal("intake spec not recognised")
	}
	for name, change := range map[string]func(*Spec){
		"patch and from":  func(s *Spec) { s.Correction.Patch = "fix.patch" },
		"neither":         func(s *Spec) { s.Correction.From = "" },
		"bad from":        func(s *Spec) { s.Correction.From = "advisory" },
		"two harnesses":   func(s *Spec) { s.HarnessName, s.Harness = "H.java", "H.java" },
		"bad harnessfrom": func(s *Spec) { s.HarnessFrom = "advisory" },
	} {
		s := good
		c := *good.Correction
		s.Correction = &c
		change(&s)
		if s.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestIntakeSources(t *testing.T) {
	spec := intakeSpec(t)
	prop := "file-confinement"
	in := &Intake{
		CVE: "CVE-2024-1", Goal: "confirm_cve", Property: prop, PackageSHA: "sha256:pkg", PreparedSHA: "sha256:prep",
		PatchSHA: "sha256:patch", Patch: []byte("--- a/X.java\n"), ReproducerSHA: "sha256:repro", ReproducerName: "Repro.java",
		Reproducer: []byte("class Repro {}"), Gaps: []string{"g"},
	}
	hm := hunt.Manifest{PreparedSHA: "sha256:prep", Property: prop, Intake: &hunt.IntakeProvenance{CVE: "CVE-2024-1", PackageSHA: "sha256:pkg"}}
	name, src, patch, prov, err := intakeSources(in, spec, hm)
	if err != nil {
		t.Fatal(err)
	}
	if name != "Repro.java" || string(src) != "class Repro {}" || string(patch) != "--- a/X.java\n" {
		t.Fatalf("sources %q %q %q", name, src, patch)
	}
	if prov.HuntSelection != "intake" || prov.ReproducerSHA != "sha256:repro" || prov.PatchSHA != "sha256:patch" || prov.Stage != "confirmation" || len(prov.Gaps) != 2 {
		t.Fatalf("provenance %+v", prov)
	}

	// A Hunt run not selected by the intake is allowed, with a gap.
	free := hm
	free.Intake = nil
	if _, _, _, prov, err = intakeSources(in, spec, free); err != nil || prov.HuntSelection != "independent" || !strings.Contains(strings.Join(prov.Gaps, "|"), "not that this candidate") {
		t.Fatalf("independent hunt: %+v %v", prov, err)
	}
	// Only the correction from intake: the harness stays the spec's own.
	corrOnly := spec
	corrOnly.HarnessFrom, corrOnly.HarnessName, corrOnly.Harness = "", "H.java", "H.java"
	if name, src, patch, prov, err = intakeSources(in, corrOnly, hm); err != nil || name != "" || src != nil || patch == nil || prov.ReproducerSHA != "" {
		t.Fatalf("correction only: %q %v %+v %v", name, patch, prov, err)
	}

	for label, tc := range map[string]struct {
		in   func(*Intake)
		hm   func(*hunt.Manifest)
		spec func(*Spec)
		want string
	}{
		"other build":    {hm: func(m *hunt.Manifest) { m.PreparedSHA = "sha256:other" }, want: "prepared build"},
		"other property": {in: func(i *Intake) { i.Property = "command-execution" }, want: "property"},
		"other intake":   {hm: func(m *hunt.Manifest) { m.Intake.PackageSHA = "sha256:else" }, want: "selected by intake"},
		"discovery goal": {in: func(i *Intake) { i.Goal = "discovery" }, want: "confirmation stage"},
		"no reproducer":  {in: func(i *Intake) { i.Reproducer = nil }, want: "no stored reproducer"},
		"bad repro name": {in: func(i *Intake) { i.ReproducerName = "repro.sh" }, want: "Java source file name"},
		"no patch":       {in: func(i *Intake) { i.Patch = nil }, want: "no patch"},
		"spec no intake": {spec: func(s *Spec) { s.HarnessFrom, s.HarnessName, s.Harness = "", "H.java", "H.java"; s.Correction = nil }, want: "neither"},
		"binary repro":   {in: func(i *Intake) { i.Reproducer = []byte{0xff, 0xfe} }, want: "UTF-8"},
	} {
		i, m, s := *in, hm, spec
		ip := *hm.Intake
		m.Intake = &ip
		c := *spec.Correction
		s.Correction = &c
		if tc.in != nil {
			tc.in(&i)
		}
		if tc.hm != nil {
			tc.hm(&m)
		}
		if tc.spec != nil {
			tc.spec(&s)
		}
		if _, _, _, _, err := intakeSources(&i, s, m); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v (want %q)", label, err, tc.want)
		}
	}
}
