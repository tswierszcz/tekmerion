// Package experiment runs a checked-in harness against the original pinned
// library through its public API, in a bounded sandbox, and records a
// reproduction assessment for one Hunt candidate. The security assertion is
// evaluated by trusted host code on the terminated worker's filesystem, not by
// the harness or the target.
package experiment

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/tswierszcz/tekmerion/internal/harness"
	"github.com/tswierszcz/tekmerion/internal/jsonx"
	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sandbox"
)

const (
	SpecSchema   = "tekmerion-experiment-1"
	RunSchema    = "tekmerion-experiment-run-1"
	CaseSchema   = "tekmerion-experiment-case-1"
	AssessSchema = "tekmerion-reproduction-1"
)

// Spec declares one deterministic experiment. Every case runs the same
// harness in a fresh worker; the first harness argument is always the
// confinement directory, followed by the case arguments.
type Spec struct {
	Schema      string            `json:"schema_version"`
	Property    string            `json:"property"`
	Oracle      string            `json:"oracle,omitempty"`
	HarnessName string            `json:"harness_name,omitempty"`
	Harness     string            `json:"harness,omitempty"`
	Template    *harness.Template `json:"harness_template,omitempty"`
	// HarnessFrom "candidate" renders the harness from the Hunt candidate's own
	// proposal (OW-6b) instead of a file or an inline template; "intake" runs
	// the reproducer supplied to a saved CVE intake (experiment -intake).
	HarnessFrom string `json:"harness_from,omitempty"`
	// ExposeRuntimeType makes the rendered harness print the resolved object's
	// runtime class name instead of its toString, so the object-exposure (O9)
	// oracle can decide on that type. Only valid for the object-exposure
	// oracle; it is the lever the benchmark's default object-exposure spec
	// pulls so a Hunt candidate's own getter harness becomes evaluable without
	// a hand-written reproducer.
	ExposeRuntimeType bool `json:"expose_runtime_type,omitempty"`
	// SurfaceDisclosure forces the rendered harness to print the call's return
	// value and to extract text from it (a DOM node's text content, a drained
	// InputStream/Reader, raw bytes as UTF-8), so a canary read into the
	// returned object reaches stdout for the canary-disclosure (O2) oracle
	// even when the Hunt candidate's own harness forgot to print its result.
	// Only valid for the canary-disclosure oracle; it is the lever the
	// benchmark's default confinement spec pulls so a candidate's harness
	// becomes evaluable without a hand-written reproducer.
	SurfaceDisclosure bool `json:"surface_disclosure,omitempty"`
	// MarkupContext says where a markup-structure (O5a) target's output is
	// meant to go. Empty reads it as an HTML document; "script-element" reads
	// it embedded in an HTML <script> element, for targets whose contract is
	// script-safe output (a JSON sanitizer, a JS encoder): see o5_script.go.
	// Only valid for the markup-structure oracle.
	MarkupContext string         `json:"markup_context,omitempty"`
	HeapMB        int64          `json:"heap_mb"`
	Limits        sandbox.Limits `json:"limits"`
	Scaling       *ScalingRule   `json:"scaling,omitempty"`
	Correction    *Correction    `json:"correction,omitempty"`
	Cases         []Case         `json:"cases"`
}

// Correction is an operator-supplied patch against the prepared source tree.
// It is built into a separate corrected variant with the project's recipe.
// From "intake" takes the corrective patch of a saved CVE intake instead of a
// file (experiment -intake); exactly one of Patch and From is set.
type Correction struct {
	Patch       string `json:"patch,omitempty"`
	From        string `json:"from,omitempty"`
	Description string `json:"description"`
}

// Harness and correction source that reads a saved CVE intake.
const FromIntake = "intake"

// usesIntake reports whether the spec takes its harness or its correction
// from a saved CVE intake.
func (s Spec) usesIntake() bool {
	return s.HarnessFrom == FromIntake || (s.Correction != nil && s.Correction.From == FromIntake)
}

// Case roles: normal input, the candidate's input, and an optional
// property-preserving control. Variant is "original" (default) or
// "corrected", the build of the spec's correction. Scale is an optional
// positive input size (e.g. n, 2n, 4n) used by O7 bounded-measurement.
type Case struct {
	ID          string   `json:"id"`
	Role        string   `json:"role"`
	Variant     string   `json:"variant,omitempty"`
	Scale       int      `json:"scale,omitempty"`
	Description string   `json:"description"`
	Args        []string `json:"args"`
}

const (
	Original  = "original"
	Corrected = "corrected"
)

// VariantName returns the effective variant.
func (c Case) VariantName() string {
	if c.Variant == "" {
		return Original
	}
	return c.Variant
}

var (
	idPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	harnessPattern = regexp.MustCompile(`^[A-Z][A-Za-z0-9_]{0,63}\.java$`)
)

func ParseSpec(raw []byte) (Spec, error) {
	var s Spec
	if err := jsonx.Decode(raw, &s, false); err != nil {
		return s, err
	}
	return s, s.Validate()
}

// oracleName is the oracle the experiment evaluates for: the spec's explicit
// oracle when set, otherwise the catalogue oracle of the spec's property. A
// spec that omits the field keeps the property's default, so existing specs are
// unchanged. Validate guarantees the name resolves to an implemented oracle.
// MarkupContextScriptElement is the markup_context of output embedded in an
// HTML <script> element.
const MarkupContextScriptElement = "script-element"

// selectOracle returns the oracle the spec evaluates with: its named oracle,
// read in the spec's markup context.
func (s Spec) selectOracle() (Oracle, error) {
	o, err := selectOracle(s.oracleName())
	if err != nil {
		return nil, err
	}
	if s.MarkupContext == MarkupContextScriptElement && s.oracleName() == markupStructureOracle.name {
		return scriptElementOracle, nil
	}
	return o, nil
}

func (s Spec) oracleName() string {
	if s.Oracle != "" {
		return s.Oracle
	}
	if p, ok := recon.PropertyByVersion(s.Property); ok {
		return p.Oracle
	}
	return ""
}

func (s Spec) Validate() error {
	if s.Schema != SpecSchema || !slices.Contains(recon.PropertyVersions(), s.Property) {
		return fmt.Errorf("experiment spec must be %s and name a catalogue property version", SpecSchema)
	}
	prop, ok := recon.PropertyByVersion(s.Property)
	if !ok {
		return fmt.Errorf("experiment property %q is not in the catalogue", s.Property)
	}
	if s.Oracle != "" && s.Oracle != prop.Oracle {
		return fmt.Errorf("spec oracle %q does not match property %q oracle %q", s.Oracle, s.Property, prop.Oracle)
	}
	if _, err := selectOracle(s.oracleName()); err != nil {
		return fmt.Errorf("experiment oracle: %w", err)
	}
	if s.ExposeRuntimeType && s.oracleName() != "object-exposure" {
		return fmt.Errorf("expose_runtime_type is only for the object-exposure oracle, not %s", s.oracleName())
	}
	if s.SurfaceDisclosure && s.oracleName() != "canary-disclosure" {
		return fmt.Errorf("surface_disclosure is only for the canary-disclosure oracle, not %s", s.oracleName())
	}
	switch {
	case s.MarkupContext == "":
	case s.MarkupContext != MarkupContextScriptElement:
		return fmt.Errorf("markup_context must be empty or %q", MarkupContextScriptElement)
	case s.oracleName() != markupStructureOracle.name:
		return fmt.Errorf("markup_context is only for the markup-structure oracle, not %s", s.oracleName())
	}
	sources := 0
	if s.Template != nil {
		sources++
	}
	if s.HarnessFrom != "" {
		sources++
	}
	if s.HarnessName != "" || s.Harness != "" {
		sources++
	}
	if sources != 1 {
		return fmt.Errorf("a spec supplies exactly one of harness, harness_template or harness_from")
	}
	switch {
	case s.Template != nil:
		if err := s.Template.ValidateStructure(); err != nil {
			return err
		}
	case s.HarnessFrom != "":
		if s.HarnessFrom != "candidate" && s.HarnessFrom != FromIntake {
			return fmt.Errorf("harness_from must be candidate or intake")
		}
	case !harnessPattern.MatchString(s.HarnessName) || s.Harness == "":
		return fmt.Errorf("harness_name must be a Java source file name such as Harness.java, and harness its path")
	}
	if err := s.Limits.Validate(); err != nil {
		return err
	}
	if s.HeapMB < 16 || s.HeapMB*2<<20 > s.Limits.MemoryBytes {
		return fmt.Errorf("heap_mb must be at least 16 and at most half of the memory limit")
	}
	if len(s.Cases) < 2 || len(s.Cases) > 16 {
		return fmt.Errorf("experiment needs 2..16 cases")
	}
	seen, roles := map[string]bool{}, map[string]int{}
	for _, c := range s.Cases {
		if !idPattern.MatchString(c.ID) || seen[c.ID] {
			return fmt.Errorf("invalid or duplicate case id %q", c.ID)
		}
		seen[c.ID] = true
		switch c.Role {
		case "normal", "candidate", "control":
		default:
			return fmt.Errorf("case %s: role must be normal, candidate or control", c.ID)
		}
		roles[c.Role]++
		switch c.VariantName() {
		case Original:
		case Corrected:
			if s.Correction == nil {
				return fmt.Errorf("case %s uses the corrected variant but the spec has no correction", c.ID)
			}
		default:
			return fmt.Errorf("case %s: variant must be original or corrected", c.ID)
		}
		if c.Role != "control" && c.VariantName() == Corrected {
			return fmt.Errorf("case %s: only control cases may run on the corrected variant", c.ID)
		}
		if c.Description == "" || len(c.Description) > 1000 || len(c.Args) > 16 {
			return fmt.Errorf("case %s needs a description and at most 16 arguments", c.ID)
		}
		for _, a := range c.Args {
			if len(a) > 4096 || !utf8.ValidString(a) {
				return fmt.Errorf("case %s: arguments must be UTF-8 and at most 4096 bytes", c.ID)
			}
			for _, r := range a {
				if r == 0 {
					return fmt.Errorf("case %s: NUL in argument", c.ID)
				}
			}
		}
	}
	if s.Correction != nil {
		if (s.Correction.Patch == "") == (s.Correction.From == "") || (s.Correction.From != "" && s.Correction.From != FromIntake) {
			return fmt.Errorf("correction needs exactly one of a patch path or from: intake")
		}
		if s.Correction.Description == "" || len(s.Correction.Description) > 1000 {
			return fmt.Errorf("correction needs a description of at most 1000 bytes")
		}
	}
	if s.Scaling != nil {
		if err := s.Scaling.Validate(); err != nil {
			return err
		}
	}
	for _, c := range s.Cases {
		if c.Scale < 0 {
			return fmt.Errorf("case %s: scale must be non-negative", c.ID)
		}
	}
	if s.oracleName() == "bounded-measurement" {
		candScales := map[int]bool{}
		for _, c := range s.Cases {
			if c.Role == "candidate" && c.Scale > 0 {
				candScales[c.Scale] = true
			}
		}
		if len(candScales) < 2 {
			return fmt.Errorf("bounded-measurement requires at least 2 candidate cases with distinct positive scale values (e.g. n, 2n, 4n)")
		}
	}
	if roles["normal"] == 0 || roles["candidate"] == 0 {
		return fmt.Errorf("experiment needs at least one normal and one candidate case")
	}
	if err := s.checkMarkerPlacement(s.Template); err != nil {
		return err
	}
	return nil
}

// CheckTemplate validates that a generated harness template is compatible with
// the spec's oracle, placeholders, and case arguments.
func (s Spec) CheckTemplate(tmpl *harness.Template) error {
	return s.checkMarkerPlacement(tmpl)
}

// checkMarkerPlacement enforces where placeholders may appear and that a
// generated harness template is compatible with the spec's oracle and cases.
// Only an O5 oracle plants a marker, and only loopback-listener plants an
// endpoint, so those placeholders in any other spec would reach the target
// verbatim and are refused. A generated harness (an inline template, or the
// Hunt candidate's, checked once the run has it) cannot build a payload in
// code, so under O5 every candidate case must carry the placeholder unless the
// template passes the marker itself ({"ref":"nonce"}); under O3 a generated
// harness must either declare {"ref":"endpoint"} or read a case argument
// carrying {{endpoint}}; under unsafe-deserialization-1 a candidate harness
// must use input "sentinel-bytes" (or {"ref":"nonce"}); and under O7
// bounded-measurement a candidate harness must use scaled_int or
// measure_allocation. A checked-in harness or intake reproducer receives the
// oracle trailing argument directly and is not constrained.
func (s Spec) checkMarkerPlacement(tmpl *harness.Template) error {
	oracle := s.oracleName()
	structural := isStructuralOracle(oracle)
	for _, c := range s.Cases {
		for _, a := range c.Args {
			if !structural && strings.Contains(a, MarkerPlaceholder) {
				return fmt.Errorf("case %s: %s is only substituted for the O5 structural-parse oracles", c.ID, MarkerPlaceholder)
			}
			if oracle != "loopback-listener" && strings.Contains(a, EndpointPlaceholder) {
				return fmt.Errorf("case %s: %s is only substituted for the O3 loopback-listener oracle", c.ID, EndpointPlaceholder)
			}
		}
	}
	// A generated harness may read only case arguments every case supplies:
	// a higher index reads the oracle's own trailing arguments (the O5
	// marker, an endpoint) or nothing, so the case would test something other
	// than the spec's input and its verdict would mislead.
	if tmpl != nil {
		for _, i := range tmpl.ArgIndices() {
			for _, c := range s.Cases {
				if i >= len(c.Args) {
					return fmt.Errorf("case %s: the harness reads case argument %d but the case supplies %d (case arguments are numbered from 0)", c.ID, i, len(c.Args))
				}
			}
		}
	}
	if tmpl != nil && oracle == "loopback-listener" && !tmpl.RefersTo("endpoint") {
		read := tmpl.ArgIndices()
		readsArg0 := tmpl.Input == "raw-file" || tmpl.Input == "raw-bytes"
		for _, c := range s.Cases {
			if c.Role != "candidate" {
				continue
			}
			if !slices.ContainsFunc(c.Args, func(a string) bool { return strings.Contains(a, EndpointPlaceholder) }) {
				continue
			}
			reached := slices.ContainsFunc(read, func(i int) bool { return strings.Contains(c.Args[i], EndpointPlaceholder) }) ||
				(readsArg0 && len(c.Args) > 0 && strings.Contains(c.Args[0], EndpointPlaceholder))
			if !reached {
				return fmt.Errorf("case %s: under loopback-listener the harness neither declares {\"ref\":\"endpoint\"} nor reads a case argument carrying %s, so the loopback endpoint never reaches the target", c.ID, EndpointPlaceholder)
			}
		}
	}
	if tmpl != nil && s.HarnessFrom == "candidate" && s.Property == "unsafe-deserialization-1" && oracle == "evaluation-sentinel" {
		if tmpl.Input != "sentinel-bytes" && !tmpl.RefersTo("nonce") {
			return fmt.Errorf("under unsafe-deserialization-1 a candidate harness must use input \"sentinel-bytes\" (or {\"ref\":\"nonce\"}) so EvaluationSentinel reaches the target; got input %q", tmpl.Input)
		}
	}
	if tmpl != nil && s.HarnessFrom == "candidate" && oracle == "bounded-measurement" {
		if !tmpl.UsesScaledInt() && !tmpl.MeasureAllocation {
			return fmt.Errorf("under bounded-measurement a candidate harness must use scaled_int or measure_allocation to drive scaled cases")
		}
	}
	if !structural || tmpl == nil || tmpl.RefersTo("nonce") {
		return nil
	}
	read := tmpl.ArgIndices()
	for _, c := range s.Cases {
		if c.Role != "candidate" {
			continue
		}
		if !slices.ContainsFunc(c.Args, func(a string) bool { return strings.Contains(a, MarkerPlaceholder) }) {
			return fmt.Errorf("case %s: under %s a generated harness needs %s in a candidate case argument (or {\"ref\":\"nonce\"} in the template), or the marker never reaches the target", c.ID, oracle, MarkerPlaceholder)
		}
		if !slices.ContainsFunc(read, func(i int) bool { return strings.Contains(c.Args[i], MarkerPlaceholder) }) {
			return fmt.Errorf("case %s: under %s the harness reads no case argument that carries %s, so the marker never reaches the target", c.ID, oracle, MarkerPlaceholder)
		}
	}
	return nil
}
