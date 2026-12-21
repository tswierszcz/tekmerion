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

// defaultEntryBody is a second case argument, after the value, for the
// properties whose default value is an archive entry name. An archive-file or
// archive-bytes harness builds one zip entry named by the first argument and
// holding the second; a harness that reads only {"arg":0} ignores it. Keyed by
// catalogue property version.
var defaultEntryBody = map[string]string{
	"file-confinement-1": "tekmerion",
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

// defaultPayloadsByProperty holds the payloads for oracles that serve more
// than one property with a different payload each, so an oracle key cannot
// pick one: filesystem-escape (O1) and canary-disclosure (O2). The key is the
// catalogue property version. These oracles plant no marker; the payload is
// literal. DefaultExperimentSpec consults this map before the oracle-keyed
// one.
//
// file-read-confinement: the canary file is mounted read-only at
// /canary/secret, outside the harness's writable base directory; a relative
// path with enough "../" to climb past any plausible base to the filesystem
// root (where extra "../" is a no-op) then descends to it. A build that
// confines reads to its base rejects the escape and discloses nothing.
//
// xml-external-entity: the breakout is an XML document whose DOCTYPE declares
// an external general entity pointing at the canary with an absolute
// file:// URL, then references it in the body. A parser that resolves
// external entities inlines the canary into the parsed document; a parser
// with external entities disabled (the fix) throws or yields no canary. No
// traversal is needed: /canary/secret is absolute.
var defaultPayloadsByProperty = map[string]defaultPayload{
	"file-read-confinement-1": {"input.dat", "../../../../../../canary/secret", "a path read under a base directory"},
	"xml-external-entity-1": {
		`<?xml version="1.0" encoding="UTF-8"?><r>ok</r>`,
		`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///canary/secret">]><r>&xxe;</r>`,
		"an XML document parsed with external entities enabled",
	},
	// command-execution (filesystem-escape, O1): the breakout is a value that
	// breaks out of single-quote argument quoting and runs a command creating
	// a file in /tmp, which the oracle counts as an entry outside the
	// confinement directory. The quoting is the common Java pattern (shells
	// and argument builders that single-quote each argument, e.g. plexus
	// Commandline); a double-quoted or unquoted sink needs a hand spec.
	"command-execution-1": {
		"hello",
		`''; echo tekmerion > /tmp/tekmerion-cmdi-escape; echo ''`,
		"a value interpolated into a shell command line",
	},
	// file-confinement (filesystem-escape, O1): the value is a path written
	// under a base directory, most often a zip entry name (zip slip). With an
	// archive harness the two arguments become one zip entry (name, body; see
	// defaultEntryBody); with a string harness the first is the path. The
	// breakout climbs past any plausible base to the root (extra "../" is a
	// no-op there) and descends to /tmp, which the oracle counts as outside
	// the confinement directory; the benign entry stays in a subdirectory. A
	// sink that needs a tar, a symlink or a configuration object needs a hand
	// spec.
	"file-confinement-1": {
		"tekmerion/entry.txt",
		"../../../../../../tmp/tekmerion-zip-slip.txt",
		"a path or archive entry name written under a base directory",
	},
	// outbound-request (loopback-listener, O3): the benign case supplies an
	// ordinary non-loopback URL (no connection reaches 127.0.0.1); the breakout
	// case passes {{endpoint}}, which the experiment substitutes with the
	// isolated per-case loopback listener URL.
	"outbound-request-1": {
		"https://example.invalid/ok",
		experiment.EndpointPlaceholder,
		"a URL or endpoint fetched by an outbound client",
	},
	// unsafe-deserialization (evaluation-sentinel, O4): leverages the
	// sentinel-bytes harness input mode, which serializes a plain String when
	// arg 0 is "benign" and tekmerion.sentinel.EvaluationSentinel(nonce) when
	// arg 0 is "sentinel".
	"unsafe-deserialization-1": {
		"benign",
		"sentinel",
		"a Java serialized object stream",
	},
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
	switch oracle {
	case "object-exposure":
		return "A lower-trust value for " + context + " that resolves to a runtime-internal object (benchmark default payload)"
	case "canary-disclosure":
		return "A lower-trust value for " + context + " that escapes confinement to the planted canary (benchmark default payload)"
	case "filesystem-escape":
		return "A lower-trust value for " + context + " that escapes the confinement directory (benchmark default payload)"
	case "loopback-listener":
		return "A lower-trust URL for " + context + " that targets the isolated loopback listener (benchmark default payload)"
	case "evaluation-sentinel":
		return "A lower-trust serialized sentinel object for " + context + " that triggers EvaluationSentinel on deserialization (benchmark default payload)"
	}
	return "A lower-trust value that breaks out of " + context + " with the per-case marker (benchmark default payload)"
}

// DefaultExperimentSpec writes the benchmark's default experiment for a CVE
// whose property has a default payload:
//   - O1 filesystem-escape (`file-confinement`, `command-execution`)
//   - O2 canary-disclosure (`file-read-confinement`, `xml-external-entity`)
//   - O3 loopback-listener (`outbound-request`)
//   - O4 evaluation-sentinel (`unsafe-deserialization`)
//   - O5 structural-parse (`markup-injection`, `log-and-header-injection`,
//     `query-injection`, `ldap-filter-injection`, `xpath-injection`,
//     `open-redirect`)
//   - O7 bounded-measurement (`resource-exhaustion`, requiring a candidate
//     harness with scaled_int or measure_allocation)
//   - O9 object-exposure (`property-path-reflection`)
//
// Four catalogue properties intentionally remain organiser/hand-spec only to
// avoid brittle default payloads that create noisy false negatives:
//   - `expression-injection` (target-specific EL/OGNL/SpEL syntax)
//   - `trust-verification` (O6 TLS / JWT forgery setup)
//   - `credential-check` (O6 forged credential setup)
//   - `crypto-misuse` (O8 algorithm/mode-specific crypto harness)
//
// The harness comes from the Hunt candidate's own proposal (harness_from
// candidate), the correction is the organiser's fix patch, and the cases run
// against both the original and (when fixPatch is given) corrected build.
// With no fix patch (a full-scan candidate, which no CVE's fix corrects) the
// spec has no correction and no corrected controls: the experiment then
// records that no property-preserving control was supplied.
func DefaultExperimentSpec(propertyID, fixPatch string) (experiment.Spec, string, error) {
	p, err := recon.SelectProperty(propertyID)
	if err != nil {
		return experiment.Spec{}, "", err
	}
	if p.Version == "resource-exhaustion-1" {
		return defaultResourceExhaustionSpec(p, fixPatch)
	}
	d, ok := defaultPayloadsByProperty[p.Version]
	if !ok {
		d, ok = defaultPayloads[p.Oracle]
	}
	if !ok {
		return experiment.Spec{}, "", fmt.Errorf("property %s (oracle %s) has no default experiment: supply a hand-written spec", propertyID, p.Oracle)
	}
	args := func(v string) []string {
		if body, ok := defaultEntryBody[p.Version]; ok {
			return []string{v, body}
		}
		return []string{v}
	}
	s := experiment.Spec{
		Schema:            experiment.SpecSchema,
		Property:          p.Version,
		Oracle:            p.Oracle,
		HarnessFrom:       "candidate",
		ExposeRuntimeType: p.Oracle == "object-exposure",
		SurfaceDisclosure: p.Oracle == "canary-disclosure",
		HeapMB:            256,
		Limits:            defaultLimits,
		Cases: []experiment.Case{
			{ID: "benign", Role: "normal", Description: "An ordinary value", Args: args(d.normal)},
			{ID: "breakout", Role: "candidate", Description: breakoutDescription(p.Oracle, d.context), Args: args(d.candidate)},
		},
	}
	if fixPatch != "" {
		s.Correction = &experiment.Correction{
			Patch:       fixPatch,
			Description: "The organiser's fix for the CVE under test (ground truth; never shown to Hunt).",
		}
		s.Cases = append(s.Cases,
			experiment.Case{ID: "corrected-breakout", Role: "control", Variant: experiment.Corrected, Description: "The same value against the fix", Args: args(d.candidate)},
			experiment.Case{ID: "corrected-benign", Role: "control", Variant: experiment.Corrected, Description: "The ordinary value against the fix", Args: args(d.normal)},
		)
	}
	if err := s.Validate(); err != nil {
		return experiment.Spec{}, "", fmt.Errorf("default spec for %s: %w", propertyID, err)
	}
	return s, d.context, nil
}

func defaultResourceExhaustionSpec(p recon.Property, fixPatch string) (experiment.Spec, string, error) {
	const ctx = "a value-scaled workload using scaled_int or measure_allocation"
	s := experiment.Spec{
		Schema:      experiment.SpecSchema,
		Property:    p.Version,
		Oracle:      p.Oracle,
		HarnessFrom: "candidate",
		HeapMB:      256,
		Limits:      defaultLimits,
		Cases: []experiment.Case{
			{ID: "benign", Role: "normal", Scale: 1, Description: "A small baseline workload (scale 1)", Args: []string{"1"}},
			{ID: "scale-1", Role: "candidate", Scale: 1, Description: "Scaled workload at factor 1 (benchmark default payload)", Args: []string{"1"}},
			{ID: "scale-2", Role: "candidate", Scale: 2, Description: "Scaled workload at factor 2 (benchmark default payload)", Args: []string{"2"}},
			{ID: "scale-4", Role: "candidate", Scale: 4, Description: "Scaled workload at factor 4 (benchmark default payload)", Args: []string{"4"}},
		},
	}
	if fixPatch != "" {
		s.Correction = &experiment.Correction{
			Patch:       fixPatch,
			Description: "The organiser's fix for the CVE under test (ground truth; never shown to Hunt).",
		}
		s.Cases = append(s.Cases,
			experiment.Case{ID: "corrected-scale-1", Role: "control", Variant: experiment.Corrected, Scale: 1, Description: "Scaled workload at factor 1 against the fix", Args: []string{"1"}},
			experiment.Case{ID: "corrected-scale-2", Role: "control", Variant: experiment.Corrected, Scale: 2, Description: "Scaled workload at factor 2 against the fix", Args: []string{"2"}},
			experiment.Case{ID: "corrected-scale-4", Role: "control", Variant: experiment.Corrected, Scale: 4, Description: "Scaled workload at factor 4 against the fix", Args: []string{"4"}},
		)
	}
	if err := s.Validate(); err != nil {
		return experiment.Spec{}, "", fmt.Errorf("default spec for %s: %w", p.ID, err)
	}
	return s, ctx, nil
}
