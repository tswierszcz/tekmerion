package validate

import (
	"encoding/json"

	"github.com/tswierszcz/tekmerion/internal/recon"
)

// wireJSON renders o as the verifier writes it: every citation by the id of
// the supplied excerpt that contains it. A citation no excerpt contains keeps
// an id that resolves nowhere, so ParseOutput rejects it.
func wireJSON(o Output, c Context) []byte {
	cite := func(in []recon.Citation) []wireCitation {
		out := []wireCitation{}
		for _, q := range in {
			id := "unknown"
			for _, e := range c.Excerpts {
				if e.Path == q.Path && e.SHA == q.SHA && e.Start <= q.Start && q.End <= e.End {
					id = e.ID
					break
				}
			}
			out = append(out, wireCitation{Excerpt: id, Start: q.Start, End: q.End})
		}
		return out
	}
	w := wireOutput{Schema: o.Schema, InputIdentity: o.InputIdentity, Decision: o.Decision, Reason: o.Reason, Unresolved: o.Unresolved, Gaps: o.Gaps, Claims: []wireAssessment{}, Controls: []wireControl{}}
	for _, a := range o.Claims {
		w.Claims = append(w.Claims, wireAssessment{Claim: a.Claim, Status: a.Status, Observation: a.Observation, Citations: cite(a.Citations), Evidence: a.Evidence})
	}
	for _, v := range o.Controls {
		w.Controls = append(w.Controls, wireControl{Text: v.Text, Citations: cite(v.Citations)})
	}
	raw, _ := json.Marshal(w)
	return raw
}
