package validate

import (
	"slices"
	"strings"
)

// Decision is the versioned mapping from independent axes to a report label.
type Decision struct {
	Schema          string   `json:"schema_version"`
	Rules           string   `json:"rules"`
	CandidateID     string   `json:"candidate_id"`
	Label           string   `json:"label"`
	Reason          string   `json:"reason"`
	Verifier        string   `json:"verifier"`
	VerifierReason  string   `json:"verifier_reason"`
	Refuted         []string `json:"refuted_claims"`
	Unresolved      []string `json:"unresolved_facts"`
	Declared        []string `json:"declared_premises"`
	Reproduction    string   `json:"reproduction"`
	Replay          string   `json:"fresh_replay"`
	Defect          string   `json:"defect"`
	Novelty         string   `json:"novelty"`
	EvidenceClass   string   `json:"evidence_class,omitempty"`
	Disqualifiers   []string `json:"disqualifiers,omitempty"`
	OutputSHA       string   `json:"verifier_output_sha256"`
	ReplaySHA       string   `json:"replay_sha256"`
	ExperimentRunID string   `json:"experiment_run_id"`
}

// decide applies tekmerion-decision-rules-3:
//
//  1. A verifier refutation of any claim rejects the candidate, whatever the
//     experiment showed: an observed effect does not restore a refuted premise
//     such as caller control.
//  2. A property whose evidence_class is static_only has no observable
//     experiment oracle, so it can never be confirmed: a supported, reproduced
//     candidate for such a property is capped at needs_validation, naming the
//     missing observed effect. This rule only narrows a label, never widens it.
//  3. Confirmation needs every claim supported by the verifier, a reproduced
//     effect in the recorded experiment and the same result in a fresh-worker
//     replay (and an observable evidence_class).
//  4. Everything else needs validation, with each missing fact named.
//
// A user_declared claim may be supported by the declaration itself (evidence
// "declaration") when nothing supplied contradicts it. The claims that rest on
// a declaration are named in Declared and in the reason, so a confirmed label
// states the threat model it is bounded by.
//
// Revision 3 adds rule 2 (the static_only cap); EvidenceClass is set by the
// caller from the property catalogue and defaults to observable when empty.
//
// Revision 4 adds rule 5: mechanical disqualifiers that only narrow a would-be
// confirmed label. They never upgrade a label and never touch an already
// rejected or needs_validation one; each examines the candidate itself (its
// root-cause location and claim texts) or a contradiction between axes, and a
// fired disqualifier is named in Disqualifiers and the reason.
//
// Defect follows the label; novelty is never decided here.
func decide(d *Decision, c Context, o Output) {
	d.Rules, d.Verifier, d.VerifierReason, d.Novelty = Rules, o.Decision, o.Reason, "undetermined"
	d.Refuted, d.Unresolved, d.Declared = []string{}, append([]string{}, o.Unresolved...), []string{}
	for _, a := range o.Claims {
		if a.Status == "refuted" {
			d.Refuted = append(d.Refuted, a.Claim)
		}
		if a.Status == "supported" && slices.Contains(a.Evidence, DeclarationEvidence) {
			d.Declared = append(d.Declared, a.Claim)
		}
	}
	switch {
	case o.Decision == "refuted":
		d.Label, d.Defect = "rejected", "rejected"
		d.Reason = "the independent verifier refuted: " + strings.Join(d.Refuted, ", ")
		if d.Reproduction == "reproduced" {
			d.Reason += "; the reproduced effect does not restore a refuted premise"
		}
	case o.Decision == "supported" && d.Reproduction == "reproduced" && d.Replay == "reproduced" && d.EvidenceClass == "static_only":
		d.Label, d.Defect = "needs_validation", "candidate"
		d.Unresolved = append(d.Unresolved, "property evidence_class is static_only: no observable experiment oracle, so a reproduced effect cannot confirm it")
		d.Reason = "the independent verifier supported every claim, but the property has no observable oracle (evidence_class static_only); confirmation requires an observed security effect"
	case o.Decision == "supported" && d.Reproduction == "reproduced" && d.Replay == "reproduced":
		d.Label, d.Defect = "confirmed", "confirmed"
		d.Reason = "every claim was supported by the independent verifier and the effect was reproduced in the recorded experiment and in a fresh-worker replay"
		if len(d.Declared) > 0 {
			d.Reason += "; " + strings.Join(d.Declared, ", ") + " rest on the user's declared threat model, which the verifier found uncontradicted but source cannot prove"
		}
	default:
		d.Label, d.Defect = "needs_validation", "candidate"
		if d.Reproduction != "reproduced" {
			d.Unresolved = append(d.Unresolved, "recorded reproduction is "+d.Reproduction)
		}
		if d.Replay != "reproduced" {
			d.Unresolved = append(d.Unresolved, "fresh-worker replay is "+d.Replay)
		}
		d.Reason = "verifier decision " + o.Decision + "; unresolved: " + strings.Join(d.Unresolved, "; ")
	}
	disqualify(d, c)
}

// disqualify applies rule 5: mechanical checks that only narrow a would-be
// confirmed label. A hard disqualifier (the candidate is not a shipped
// vulnerability) rejects it; a soft one (the hypothesis is too weak to
// confirm) sends it to needs_validation. It never runs on a label other than
// confirmed, so it can only narrow.
func disqualify(d *Decision, c Context) {
	if d.Label != "confirmed" {
		return
	}
	var hard, soft []string
	// Reachability-aware: a sink the Recon graph reached from the public entry
	// is shipped code, whatever its path, so the test-location check is skipped.
	reached := false
	for _, st := range c.Static {
		if st.Search == "found" {
			reached = true
		}
	}
	if !reached && testOrExampleLocation(c.RootCause.Path) {
		hard = append(hard, "root-cause-in-test-or-example-code: "+c.RootCause.Path)
	}
	claims := strings.ToLower(claimText(c))
	for marker, kind := range map[string]string{
		"no security impact":  "no-security-impact",
		"not a vulnerability": "no-security-impact",
		"not a security":      "no-security-impact",
		"informational only":  "no-security-impact",
		"is benign":           "no-security-impact",
	} {
		if strings.Contains(claims, marker) {
			hard = append(hard, kind+": a claim states the behaviour has no security impact")
			break
		}
	}
	for _, marker := range []string{"caller already has", "already has filesystem authority", "caller-chosen output", "caller chooses the output", "by design", "intended powerful api", "documented powerful api"} {
		if strings.Contains(claims, marker) {
			soft = append(soft, "privilege-tautology: a claim grants the authority it then treats as the defect")
			break
		}
	}
	for _, marker := range []string{"requires a separate", "only exploitable if", "depends on another vulnerability", "pre-planted", "attacker must already control", "requires chaining"} {
		if strings.Contains(claims, marker) {
			soft = append(soft, "required-chaining: the effect needs a separate unproven precondition")
			break
		}
	}
	if hedges(claims) >= 2 {
		soft = append(soft, "hedging-language: the claims rest on uncertainty rather than source facts")
	}
	if len(hard) == 0 && len(soft) == 0 {
		return
	}
	d.Disqualifiers = append(hard, soft...)
	if len(hard) > 0 {
		d.Label, d.Defect = "rejected", "rejected"
		d.Reason = "mechanically disqualified: " + strings.Join(hard, "; ")
		return
	}
	d.Label, d.Defect = "needs_validation", "candidate"
	d.Unresolved = append(d.Unresolved, soft...)
	d.Reason = "supported and reproduced, but mechanically disqualified from confirmation: " + strings.Join(soft, "; ")
}

func claimText(c Context) string {
	var b strings.Builder
	for _, cl := range c.Claims {
		b.WriteString(cl.Text)
		b.WriteByte('\n')
	}
	return b.String()
}

// testOrExampleLocation reports whether any path segment marks the file as
// test, example or fixture code rather than shipped source. It matches whole
// segments, so names like "contest" or "latest" do not trip it.
func testOrExampleLocation(path string) bool {
	if path == "" {
		return false
	}
	markers := map[string]bool{"test": true, "tests": true, "testing": true, "testdata": true, "example": true, "examples": true, "samples": true, "fixture": true, "fixtures": true, "mock": true, "mocks": true, "benchmark": true, "benchmarks": true}
	for _, seg := range strings.Split(path, "/") {
		if markers[strings.ToLower(seg)] {
			return true
		}
	}
	return false
}

// hedges counts distinct uncertainty markers in the claim text.
func hedges(claims string) int {
	n := 0
	for _, h := range []string{"might ", "may be", "possibly", "perhaps", "unclear", "not sure", "it seems", "appears to", "could potentially"} {
		if strings.Contains(claims, h) {
			n++
		}
	}
	return n
}
