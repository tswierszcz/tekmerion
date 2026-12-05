package experiment

import (
	"fmt"
	"unicode/utf8"

	"github.com/tswierszcz/tekmerion/internal/hunt"
	"github.com/tswierszcz/tekmerion/internal/recon"
)

// Intake is the confirmation stage of a saved CVE intake as an experiment
// reads it (CVE-3): its corrective patch builds the corrected control variant
// and its supplied reproducer runs as the harness, each bound by the hash the
// CVE package records. Both remain the advisory's claims: the experiment's
// host-side oracle decides what reproduced, never the reproducer's own output.
type Intake struct {
	CVE            string
	Goal           string
	Property       string // as given to intake; empty means any
	PackageSHA     string
	PreparedSHA    string // TM1 build intake inspected; must be the Hunt run's
	PatchSHA       string
	Patch          []byte // nil when the intake has no patch
	ReproducerSHA  string
	ReproducerName string
	Reproducer     []byte // nil when the intake has no reproducer
	Gaps           []string
}

// IntakeProvenance records how a saved intake fed this experiment.
type IntakeProvenance struct {
	CVE        string `json:"cve"`
	Goal       string `json:"goal"`
	Stage      string `json:"stage"`
	PackageSHA string `json:"cve_package_sha256"`
	// HarnessSHA / PatchSHA are set when the reproducer ran as the harness
	// and the patch built the corrected variant.
	ReproducerSHA string `json:"reproducer_sha256,omitempty"`
	PatchSHA      string `json:"patch_sha256,omitempty"`
	// HuntSelection is "intake" when the candidate's Hunt run was selected by
	// this intake's patch (hunt -intake), "independent" otherwise.
	HuntSelection string   `json:"hunt_selection"`
	Gaps          []string `json:"gaps"`
}

// intakeSources checks a saved intake against the spec and the parent Hunt
// run, and returns the reproducer (harness), the patch (correction) and the
// provenance. The spec must take at least one of them from the intake, and
// the intake must have it.
func intakeSources(in *Intake, spec Spec, hm hunt.Manifest) (harnessName string, harnessSrc, patch []byte, prov *IntakeProvenance, err error) {
	if !spec.usesIntake() {
		return "", nil, nil, nil, fmt.Errorf("-intake given, but the spec takes neither harness_from nor correction.from from intake")
	}
	if in.Goal != "confirm_cve" && in.Goal != "confirm_and_find_variants" {
		return "", nil, nil, nil, fmt.Errorf("intake goal %s has no confirmation stage", in.Goal)
	}
	if in.PreparedSHA != "" && in.PreparedSHA != hm.PreparedSHA {
		return "", nil, nil, nil, fmt.Errorf("intake inspected prepared build %s, but the Hunt run is on %s", in.PreparedSHA, hm.PreparedSHA)
	}
	if in.Property != "" {
		p, perr := recon.SelectProperty(in.Property)
		if perr != nil {
			return "", nil, nil, nil, fmt.Errorf("intake property: %w", perr)
		}
		if p.ID != hm.Property {
			return "", nil, nil, nil, fmt.Errorf("intake is for property %s, but the Hunt run is for %s", p.ID, hm.Property)
		}
	}
	prov = &IntakeProvenance{CVE: in.CVE, Goal: in.Goal, Stage: "confirmation", PackageSHA: in.PackageSHA, HuntSelection: "independent", Gaps: append([]string{}, in.Gaps...)}
	switch {
	case hm.Intake == nil:
		prov.Gaps = append(prov.Gaps, "the candidate's Hunt run was not selected by this intake's patch; reproducing the reproducer's effect confirms the CVE's behaviour on this build, not that this candidate is the CVE's root cause")
	case hm.Intake.CVE != in.CVE || hm.Intake.PackageSHA != in.PackageSHA:
		return "", nil, nil, nil, fmt.Errorf("the Hunt run was selected by intake %s (package %s), not %s (package %s)", hm.Intake.CVE, hm.Intake.PackageSHA, in.CVE, in.PackageSHA)
	default:
		prov.HuntSelection = "intake"
	}
	if spec.HarnessFrom == FromIntake {
		if in.Reproducer == nil {
			return "", nil, nil, nil, fmt.Errorf("harness_from intake: intake %s has no stored reproducer", in.CVE)
		}
		if len(in.Reproducer) > 256<<10 || !utf8.Valid(in.Reproducer) {
			return "", nil, nil, nil, fmt.Errorf("harness_from intake: reproducer must be UTF-8 Java source of at most 256 KiB")
		}
		if !harnessPattern.MatchString(in.ReproducerName) {
			return "", nil, nil, nil, fmt.Errorf("harness_from intake: reproducer %q must be a Java source file name such as Harness.java", in.ReproducerName)
		}
		harnessName, harnessSrc, prov.ReproducerSHA = in.ReproducerName, in.Reproducer, in.ReproducerSHA
		prov.Gaps = append(prov.Gaps, "the harness is the advisory's supplied reproducer, run unchanged; the host-side oracle, not the reproducer's own output, decides each case")
	}
	if spec.Correction != nil && spec.Correction.From == FromIntake {
		if in.Patch == nil {
			return "", nil, nil, nil, fmt.Errorf("correction from intake: intake %s has no patch", in.CVE)
		}
		patch, prov.PatchSHA = in.Patch, in.PatchSHA
	}
	return harnessName, harnessSrc, patch, prov, nil
}
