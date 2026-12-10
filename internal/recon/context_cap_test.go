package recon

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestContextBytesExcludesEvidence pins the cap's measured size to the
// model-facing source and API context: the Ariadne query audit log
// (ariadne_evidence) is provenance, not context the model reasons over, and
// must not count against — or crowd out — the evidence the cap bounds. On a
// wide unit's -callees closure the audit log can dwarf the source context, so
// counting it would let the audit trail decide the cap.
func TestContextBytesExcludesEvidence(t *testing.T) {
	c := Context{
		Schema:   ContextSchema,
		Property: "p",
		Entries:  []Entry{{ID: "e1", Subsystem: "web"}},
	}
	lean := contextBytes(c)

	// A model context identical but for a large audit log must measure the same.
	for i := 0; i < 1000; i++ {
		c.Evidence = append(c.Evidence, QueryEvidence{
			InvocationSHA: "sha256:" + strings.Repeat("a", 64),
			Operation:     "callees",
			RequestSHA:    "sha256:" + strings.Repeat("b", 64),
			ResponseSHA:   "sha256:" + strings.Repeat("c", 64),
			Outcome:       "result",
			Provenance:    "analysis",
		})
	}
	if got := contextBytes(c); got != lean {
		t.Fatalf("contextBytes changed with the audit log: lean=%d withEvidence=%d", lean, got)
	}

	// The audit log is real weight that the full serialization carries, so the
	// cap measurement must be strictly smaller once it is excluded.
	full, _ := json.Marshal(c)
	if len(full) <= contextBytes(c) {
		t.Fatalf("expected full serialization (%d) to exceed cap bytes (%d)", len(full), contextBytes(c))
	}

	// contextBytes must not mutate the caller's context: the evidence it
	// excludes from the measurement still belongs in the stored/sent context.
	if len(c.Evidence) != 1000 {
		t.Fatalf("contextBytes mutated Evidence: have %d records", len(c.Evidence))
	}
}
