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
	}
	return "A lower-trust value that breaks out of " + context + " with the per-case marker (benchmark default payload)"
}

// DefaultExperimentSpec writes the benchmark's default experiment for a CVE
// whose property has a default payload: the O5 structural oracles, O9
// object-exposure, and the confinement oracles canary-disclosure (O2) and
// filesystem-escape (O1) for the properties in defaultPayloadsByProperty. The
// harness comes from the Hunt candidate's own proposal (harness_from
// candidate), the correction is the organiser's fix patch, and the cases are
// an ordinary value, one candidate payload (an O5 marker, or a literal
// confinement-escape value, followed by an archive entry body for
// file-confinement), and both again against the corrected build. Oracles that
// need a value meaningful only to a hand harness ("forged", "sentinel")
// return an error and the organiser supplies the spec. With no fix patch (a full-scan candidate, which no CVE's fix
// corrects) the spec has no correction and no corrected controls: the
// experiment then records that no property-preserving control was supplied.
func DefaultExperimentSpec(propertyID, fixPatch string) (experiment.Spec, string, error) {
	p, err := recon.SelectProperty(propertyID)
	if err != nil {
		return experiment.Spec{}, "", err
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
