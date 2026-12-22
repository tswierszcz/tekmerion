package validate

import (
	"slices"
	"strings"
)

// Decision is the versioned mapping from independent axes to a report label.
type Decision struct {
	Schema               string   `json:"schema_version"`
	Rules                string   `json:"rules"`
	CandidateID          string   `json:"candidate_id"`
	Label                string   `json:"label"`
	Reason               string   `json:"reason"`
	Verifier             string   `json:"verifier"`
	VerifierReason       string   `json:"verifier_reason"`
	Refuted              []string `json:"refuted_claims"`
	Unresolved           []string `json:"unresolved_facts"`
	Declared             []string `json:"declared_premises"`
	Reproduction         string   `json:"reproduction"`
	Replay               string   `json:"fresh_replay"`
	Defect               string   `json:"defect"`
	Novelty              string   `json:"novelty"`
	EvidenceClass        string   `json:"evidence_class,omitempty"`
	Disqualifiers        []string `json:"disqualifiers,omitempty"`
	Contradictions       []string `json:"contradictions,omitempty"`
	SecondVerifier       string   `json:"second_verifier,omitempty"`
	SecondVerifierReason string   `json:"second_verifier_reason,omitempty"`
	SecondOutputSHA      string   `json:"second_verifier_output_sha256,omitempty"`
	VerifierDisagreement bool     `json:"verifier_disagreement,omitempty"`
	OutputSHA            string   `json:"verifier_output_sha256"`
	ReplaySHA            string   `json:"replay_sha256"`
	ExperimentRunID      string   `json:"experiment_run_id"`
}

// decide applies tekmerion-decision-rules-5 (rules 1-4 date from revision 3):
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
// Revision 5 adds rule 6: cross-axis contradiction checks between the
// verifier, the experiment, the fresh replay and the static (Ariadne) axis.
// Every contradiction found is recorded in Contradictions whatever the label,
// as audit data; one that undermines a would-be confirmed label also narrows it
// to needs_validation. Like rule 5 it never widens a label.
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
	narrow := contradictions(d, c, o)
	disqualify(d, c, narrow)
}

// decideConsensus applies decide on the primary verifier and then folds in an
// optional independent second verifier (OW-10 / R12). Consensus strictly
// narrows and never widens a label:
//   - If the second verifier refutes any claim, the candidate is rejected.
//   - If the two verifiers disagree without mechanical refutation, a would-be
//     confirmed label is capped at needs_validation and the disagreement is
//     recorded in Contradictions and Unresolved.
func decideConsensus(d *Decision, c Context, primary Output, second *Output, secondSHA string) {
	decide(d, c, primary)
	if second == nil {
		return
	}
	d.SecondVerifier = second.Decision
	d.SecondVerifierReason = second.Reason
	d.SecondOutputSHA = secondSHA

	if primary.Decision != second.Decision {
		d.VerifierDisagreement = true
		msg := "verifier-disagreement: primary verifier returned " + primary.Decision + " while second verifier returned " + second.Decision
		d.Contradictions = append(d.Contradictions, msg)
	}
	if second.Decision == "refuted" {
		for _, a := range second.Claims {
			if a.Status == "refuted" && !slices.Contains(d.Refuted, a.Claim) {
				d.Refuted = append(d.Refuted, a.Claim)
			}
		}
		if d.Label != "rejected" {
			d.Label, d.Defect = "rejected", "rejected"
			d.Reason = "the second independent verifier refuted: " + strings.Join(d.Refuted, ", ")
			if d.Reproduction == "reproduced" {
				d.Reason += "; the reproduced effect does not restore a refuted premise"
			}
		}
		return
	}
	if d.Label == "confirmed" && second.Decision != "supported" {
		note := "second independent verifier disagreed (" + second.Decision + "): " + second.Reason
		d.Label, d.Defect = "needs_validation", "candidate"
		d.Unresolved = append(d.Unresolved, note)
		d.Reason = "primary verifier supported and effect reproduced, but second verifier disagreed (" + second.Decision + "); capped at needs_validation (OW-10)"
	}
}

// contradictions applies rule 6. It records each disagreement between axes in
// d.Contradictions and returns the ones that must keep a supported, reproduced
// candidate from confirmation. It never changes the label itself: disqualify
// does, and only for a would-be confirmed one.
func contradictions(d *Decision, c Context, o Output) []string {
	var all, narrow []string
	// Static axis vs experiment: Ariadne completed a search from every
	// occurrence's public entry and proved no path, yet a harness reproduced the
	// effect. The harness reached the code another way, so the finding is at
	// most a dormant defect until a public-API path is shown. A harness
	// rendered from a template that calls a method other than those entries
	// is such a path: it compiles only against a public method of a public
	// class, so the searched entries were simply not the way in, and the
	// static result does not contradict the reproduction. A hand-written
	// harness (which may use reflection) or a rendered one entering through a
	// searched entry keeps the rule.
	if d.Reproduction == "reproduced" && len(c.Static) > 0 {
		unreached := true
		enteredBySearched := c.Experiment.GeneratedInvoked == ""
		for _, st := range c.Static {
			unreached = unreached && st.Search == "not_found"
			enteredBySearched = enteredBySearched || st.Entry == c.Experiment.GeneratedInvoked
		}
		unreached = unreached && enteredBySearched
		if unreached {
			x := "static-unreachable-but-reproduced: the Recon graph proved no path from any public entry while the harness reproduced the effect (dormant until a public-API path is shown)"
			all, narrow = append(all, x), append(narrow, x)
		}
	}
	// Recorded experiment vs fresh replay: a definite opposite result is a
	// contradiction, not a missing fact (blocked or inconclusive replays are).
	if d.Reproduction == "reproduced" && d.Replay == "not_reproduced" || d.Reproduction == "not_reproduced" && d.Replay == "reproduced" {
		x := "replay-diverges: the recorded experiment was " + d.Reproduction + " but the fresh-worker replay was " + d.Replay
		all, narrow = append(all, x), append(narrow, x)
	}
	// Verifier vs experiment: a refutation stands despite an observed effect
	// (rule 1), but the disagreement is named.
	if o.Decision == "refuted" && d.Reproduction == "reproduced" {
		all = append(all, "refuted-despite-reproduction: the verifier refuted a premise of a candidate whose effect was reproduced")
	}
	// A supported verdict that still lists unresolved facts contradicts itself.
	if o.Decision == "supported" && len(o.Unresolved) > 0 {
		x := "supported-with-unresolved-facts: the verifier supported every claim but listed unresolved facts"
		all, narrow = append(all, x), append(narrow, x)
	}
	// Evidence cited for a supported claim must agree with what was observed.
	cases := map[string]CaseEvidence{}
	for _, e := range c.Experiment.Cases {
		cases[e.ID] = e
	}
	for _, a := range o.Claims {
		if a.Status != "supported" {
			continue
		}
		for _, e := range a.Evidence {
			bad := ""
			if e == "reproduction" && d.Reproduction != "reproduced" {
				bad = "cites the reproduction, which is " + d.Reproduction
			} else if ce, ok := cases[e]; ok && ce.Role == "candidate" && ce.Assertion == "held" {
				// For O7 (bounded-measurement), individual scaled candidate runs
				// always record per-case assertion "held" while cross-case
				// scaling establishes reproduction.
				if !(c.Experiment.Oracle == "bounded-measurement" && d.Reproduction == "reproduced") {
					bad = "cites candidate case " + e + ", whose assertion held"
				}
			}
			if bad != "" {
				x := "evidence-contradicts-claim: supported claim " + a.Claim + " " + bad
				all, narrow = append(all, x), append(narrow, x)
			}
		}
	}
	d.Contradictions = all
	return narrow
}

// disqualify applies rule 5 (and the narrowing part of rule 6): mechanical
// checks that only narrow a would-be confirmed label. A hard disqualifier (the
// candidate is not a shipped vulnerability) rejects it; a soft one (the
// hypothesis is too weak to confirm, or the axes contradict each other) sends
// it to needs_validation. It never runs on a label other than confirmed, so it
// can only narrow.
func disqualify(d *Decision, c Context, contradicted []string) {
	if d.Label != "confirmed" {
		return
	}
	var hard, soft []string
	soft = append(soft, contradicted...)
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
	claims := claimTexts(c)
	noImpactMarkers := []string{
		"no security impact",
		"not a vulnerability",
		"not a security",
		"informational only",
		"is benign",
	}
	for _, marker := range noImpactMarkers {
		if anyAffirmativePhrase(claims, marker) {
			hard = append(hard, "no-security-impact: a claim states the behaviour has no security impact")
			break
		}
	}
	for _, marker := range []string{"caller already has", "already has filesystem authority", "caller-chosen output", "caller chooses the output", "by design", "intended powerful api", "documented powerful api"} {
		if anyAffirmativePhrase(claims, marker) {
			soft = append(soft, "privilege-tautology: a claim grants the authority it then treats as the defect")
			break
		}
	}
	for _, marker := range []string{"requires a separate", "only exploitable if", "depends on another vulnerability", "pre-planted", "attacker must already control", "requires chaining"} {
		if anyAffirmativePhrase(claims, marker) {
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

func claimTexts(c Context) []string {
	out := make([]string, 0, len(c.Claims))
	for _, cl := range c.Claims {
		out = append(out, strings.ToLower(cl.Text))
	}
	return out
}

// anyAffirmativePhrase reports whether any claim contains phrase on word
// boundaries without a preceding negation cue in the same clause (e.g.
// "not by design", "without a pre-planted symlink", "is not informational only").
func anyAffirmativePhrase(claims []string, phrase string) bool {
	for _, text := range claims {
		if hasAffirmativePhrase(text, phrase) {
			return true
		}
	}
	return false
}

func hasAffirmativePhrase(text, phrase string) bool {
	phrase = strings.TrimSpace(phrase)
	if phrase == "" {
		return false
	}
	for off := 0; off < len(text); {
		idx := strings.Index(text[off:], phrase)
		if idx < 0 {
			return false
		}
		start := off + idx
		end := start + len(phrase)
		off = start + 1
		if start > 0 && isWordByte(text[start-1]) {
			continue
		}
		if end < len(text) && isWordByte(text[end]) {
			continue
		}
		if precededByNegation(text[:start]) {
			continue
		}
		return true
	}
	return false
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// precededByNegation inspects up to 4 words immediately before a phrase match
// within the same clause (stopping at clause punctuation) for negation cues.
func precededByNegation(prefix string) bool {
	if i := strings.LastIndexAny(prefix, ".;:,\n!?()"); i >= 0 {
		prefix = prefix[i+1:]
	}
	words := strings.Fields(prefix)
	if len(words) > 4 {
		words = words[len(words)-4:]
	}
	neg := map[string]bool{
		"not": true, "no": true, "never": true, "neither": true, "nor": true,
		"without": true, "cannot": true, "can't": true, "doesn't": true,
		"don't": true, "isn't": true, "aren't": true, "wasn't": true,
		"weren't": true, "won't": true, "non": true,
	}
	for _, w := range words {
		w = strings.Trim(w, `"'`)
		if neg[w] {
			return true
		}
	}
	return false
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

// hedges counts distinct uncertainty markers in the claim texts on word
// boundaries without preceding negations (so "is not unclear" does not count).
func hedges(claims []string) int {
	n := 0
	for _, h := range []string{"might", "may be", "possibly", "perhaps", "unclear", "not sure", "it seems", "appears to", "could potentially"} {
		if anyAffirmativePhrase(claims, h) {
			n++
		}
	}
	return n
}
