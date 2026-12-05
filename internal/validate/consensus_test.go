package validate

import (
	"strings"
	"testing"
)

func TestDecideConsensus(t *testing.T) {
	ctx := Context{
		Claims: []Claim{{ID: "o1.principal", Text: "caller controls entry name"}},
	}
	baseDecision := func() Decision {
		return Decision{
			Schema:       DecisionSchema,
			CandidateID:  "cand-1",
			Reproduction: "reproduced",
			Replay:       "reproduced",
			OutputSHA:    "sha256:primary",
			ReplaySHA:    "sha256:replay",
		}
	}
	supported := Output{
		Decision: "supported",
		Reason:   "all claims supported",
		Claims:   []Assessment{{Claim: "o1.principal", Status: "supported"}},
	}
	unresolved := Output{
		Decision:   "unresolved",
		Reason:     "helper body missing",
		Claims:     []Assessment{{Claim: "o1.principal", Status: "unresolved"}},
		Unresolved: []string{"helper body missing"},
	}
	refuted := Output{
		Decision: "refuted",
		Reason:   "documented powerful API",
		Claims:   []Assessment{{Claim: "o1.principal", Status: "refuted"}},
	}

	// 1. Both verifiers agree on supported => confirmed, no disagreement.
	d := baseDecision()
	decideConsensus(&d, ctx, supported, &supported, "sha256:second")
	if d.Label != "confirmed" || d.VerifierDisagreement || d.SecondVerifier != "supported" || d.SecondOutputSHA != "sha256:second" {
		t.Fatalf("both supported should confirm, got %+v", d)
	}

	// 2. Primary supported, second unresolved => capped at needs_validation + disagreement recorded.
	d = baseDecision()
	decideConsensus(&d, ctx, supported, &unresolved, "sha256:second")
	if d.Label != "needs_validation" || d.Defect != "candidate" || !d.VerifierDisagreement {
		t.Fatalf("supported+unresolved must narrow to needs_validation, got %+v", d)
	}
	if len(d.Contradictions) == 0 || !strings.Contains(d.Contradictions[len(d.Contradictions)-1], "verifier-disagreement") {
		t.Fatalf("expected verifier-disagreement contradiction, got %+v", d.Contradictions)
	}

	// 3. Primary supported, second refuted => rejected.
	d = baseDecision()
	decideConsensus(&d, ctx, supported, &refuted, "sha256:second")
	if d.Label != "rejected" || d.Defect != "rejected" || !d.VerifierDisagreement || len(d.Refuted) != 1 {
		t.Fatalf("supported+refuted must reject, got %+v", d)
	}

	// 4. Primary unresolved, second supported => stays needs_validation (never widens!).
	d = baseDecision()
	decideConsensus(&d, ctx, unresolved, &supported, "sha256:second")
	if d.Label != "needs_validation" || !d.VerifierDisagreement {
		t.Fatalf("unresolved+supported must NOT widen to confirmed, got %+v", d)
	}

	// 5. Primary refuted, second supported => stays rejected (never widens!).
	d = baseDecision()
	decideConsensus(&d, ctx, refuted, &supported, "sha256:second")
	if d.Label != "rejected" || !d.VerifierDisagreement {
		t.Fatalf("refuted+supported must stay rejected, got %+v", d)
	}
}
