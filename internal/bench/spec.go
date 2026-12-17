package bench

import (
	"fmt"

	"github.com/tswierszcz/tekmerion/internal/experiment"
	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sandbox"
)

// defaultPayload is a property-independent starting point for one O5 oracle:
// an ordinary value and one lower-trust value that breaks out of the most
// common sink context with the per-case marker. Each comes from an earlier
// pilot. Only one candidate case is generated because an experiment
// reproduces only when every candidate case violates the oracle; a sink in
// another context (a SQL identifier instead of a literal, an attribute
// instead of text) needs a hand-written spec.
type defaultPayload struct {
	normal, candidate, context string
}

var defaultPayloads = map[string]defaultPayload{
	"markup-structure": {"<p>Hello <b>world</b></p>", "x</p><{{marker}} id=1>", "HTML/XML text content"},
	"line-structure":   {"Login failed for user alice", "Login failed for user alice\n{{marker}} INFO admin logged in", "one log or header line"},
	"query-structure":  {"alice", "x' OR {{marker}} = {{marker}} OR 'a'='b", "a quoted SQL/JPQL string literal"},
	"filter-structure": {"alice", "x)({{marker}}=*", "an LDAP filter assertion value"},
	"xpath-structure":  {"alice", "x' or {{marker}} or 'a'='b", "a quoted XPath string literal"},
	"redirect-target":  {"/account/settings", "//{{marker}}.example/account", "a redirect target path"},
	// object-exposure (O9) plants no marker: the oracle decides on the
	// runtime type the path resolves to, printed by expose_runtime_type. The
	// candidate path "class" resolves to the bean's Class on any object (the
	// entry point of CWE-470 reflection escalation); the benign "class.name"
	// resolves to that class's name, an ordinary String.
	"object-exposure": {"class.name", "class", "a JavaBean property path"},
}

// defaultLimits are the sandbox limits of the pilots' specs.
var defaultLimits = sandbox.Limits{
	WallSeconds: 60, CPUSeconds: 40, MemoryBytes: 1 << 30, Tasks: 64,
	FileSizeBytes: 16 << 20, OpenFiles: 256, OutputBytes: 1 << 20,
}

// breakoutDescription describes the default candidate case. The O5 structural
// oracles carry a per-case marker that breaks out of the sink context;
// object-exposure plants no marker and instead resolves a property path to a
// runtime-internal object.
func breakoutDescription(oracle, context string) string {
	if oracle == "object-exposure" {
		return "A lower-trust value for " + context + " that resolves to a runtime-internal object (benchmark default payload)"
	}
	return "A lower-trust value that breaks out of " + context + " with the per-case marker (benchmark default payload)"
}

// DefaultExperimentSpec writes the benchmark's default experiment for a CVE
// whose property has an O5 structural oracle: the harness comes from the Hunt
// candidate's own proposal (harness_from candidate), the correction is the
// organiser's fix patch, and the cases are an ordinary value, one candidate
// payload carrying the marker, and both again against the corrected build.
// Other oracles need a value meaningful only to a hand harness ("forged",
// "sentinel"), so for them it returns an error and the organiser supplies the
// spec. With no fix patch (a full-scan candidate, which no CVE's fix
// corrects) the spec has no correction and no corrected controls: the
// experiment then records that no property-preserving control was supplied.
func DefaultExperimentSpec(propertyID, fixPatch string) (experiment.Spec, string, error) {
	p, err := recon.SelectProperty(propertyID)
	if err != nil {
		return experiment.Spec{}, "", err
	}
	d, ok := defaultPayloads[p.Oracle]
	if !ok {
		return experiment.Spec{}, "", fmt.Errorf("property %s (oracle %s) has no default experiment: supply a hand-written spec", propertyID, p.Oracle)
	}
	s := experiment.Spec{
		Schema:            experiment.SpecSchema,
		Property:          p.Version,
		Oracle:            p.Oracle,
		HarnessFrom:       "candidate",
		ExposeRuntimeType: p.Oracle == "object-exposure",
		HeapMB:            256,
		Limits:            defaultLimits,
		Cases: []experiment.Case{
			{ID: "benign", Role: "normal", Description: "An ordinary value", Args: []string{d.normal}},
			{ID: "breakout", Role: "candidate", Description: breakoutDescription(p.Oracle, d.context), Args: []string{d.candidate}},
		},
	}
	if fixPatch != "" {
		s.Correction = &experiment.Correction{
			Patch:       fixPatch,
			Description: "The organiser's fix for the CVE under test (ground truth; never shown to Hunt).",
		}
		s.Cases = append(s.Cases,
			experiment.Case{ID: "corrected-breakout", Role: "control", Variant: experiment.Corrected, Description: "The same value against the fix", Args: []string{d.candidate}},
			experiment.Case{ID: "corrected-benign", Role: "control", Variant: experiment.Corrected, Description: "The ordinary value against the fix", Args: []string{d.normal}},
		)
	}
	if err := s.Validate(); err != nil {
		return experiment.Spec{}, "", fmt.Errorf("default spec for %s: %w", propertyID, err)
	}
	return s, d.context, nil
}
