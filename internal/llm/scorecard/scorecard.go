// Package scorecard tracks, per (model, decision class), how reliably a model's
// verdicts have matched ground truth, and decides when a cheaper model may be
// trusted to short-circuit a flagship call for that class. Trust is earned, not
// assumed: a model is trusted for a class only once a Wilson 95% upper bound on
// its miss rate falls below a threshold on enough observations, and a shadow
// fraction of trusted calls still runs the full analysis to catch drift.
//
// The method follows RAPTOR's model scorecard (github.com/gadievron/raptor,
// MIT); it is re-implemented in Go. This package is the accounting and the
// decision; wiring it into the gateway's routing and feeding Observe from the
// OW-4 corpus labels is done by the caller.
package scorecard

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math"
	"os"
	"sort"
)

const Schema = "tekmerion-scorecard-1"

// Cell is one (model, class) tally. Class is a caller-composed decision class,
// for example "<property>/<oracle>".
type Cell struct {
	Correct   int `json:"correct"`
	Incorrect int `json:"incorrect"`
}

func (c Cell) total() int { return c.Correct + c.Incorrect }

// Scorecard is a persistent tally keyed by model then class. It is global on
// purpose: trust learned on one target carries to the next.
type Scorecard struct {
	Schema string                     `json:"schema_version"`
	Cells  map[string]map[string]Cell `json:"cells"`
}

// New returns an empty scorecard.
func New() *Scorecard {
	return &Scorecard{Schema: Schema, Cells: map[string]map[string]Cell{}}
}

// Observe records one verdict for (model, class) as correct or incorrect.
func (s *Scorecard) Observe(model, class string, correct bool) {
	if s.Cells == nil {
		s.Cells = map[string]map[string]Cell{}
	}
	if s.Cells[model] == nil {
		s.Cells[model] = map[string]Cell{}
	}
	c := s.Cells[model][class]
	if correct {
		c.Correct++
	} else {
		c.Incorrect++
	}
	s.Cells[model][class] = c
}

// Cell returns the tally for (model, class); the zero Cell when unseen.
func (s *Scorecard) Cell(model, class string) Cell {
	return s.Cells[model][class]
}

// Policy sets the trust bar. Defaults: a Wilson 95% (z=1.96) upper bound on the
// miss rate below 5%, and at least MinSamples observations so a tiny sample
// cannot clear the bound by luck.
type Policy struct {
	MaxMissRate float64
	Z           float64
	MinSamples  int
}

// DefaultPolicy is the trust bar RAPTOR uses: miss-rate upper bound < 5% at 95%
// confidence. At zero observed misses this needs roughly 77 clean observations.
func DefaultPolicy() Policy { return Policy{MaxMissRate: 0.05, Z: 1.96, MinSamples: 20} }

// WilsonUpperBound returns the upper end of the Wilson score interval for the
// failure proportion failures/n at confidence set by z. With no observations it
// returns 1 (no information, so no trust).
func WilsonUpperBound(failures, n int, z float64) float64 {
	if n <= 0 {
		return 1
	}
	phat := float64(failures) / float64(n)
	nf := float64(n)
	z2 := z * z
	denom := 1 + z2/nf
	centre := phat + z2/(2*nf)
	margin := z * math.Sqrt((phat*(1-phat)+z2/(4*nf))/nf)
	ub := (centre + margin) / denom
	if ub > 1 {
		return 1
	}
	return ub
}

// Trusted reports whether a cheaper model may short-circuit the flagship for
// this class: enough observations and a miss-rate upper bound below the policy.
func (s *Scorecard) Trusted(model, class string, p Policy) bool {
	c := s.Cell(model, class)
	if c.total() < p.MinSamples {
		return false
	}
	return WilsonUpperBound(c.Incorrect, c.total(), p.Z) < p.MaxMissRate
}

// Shadow decides, deterministically for a given key, whether a trusted call
// should still run the full analysis to detect drift. rate is the fraction in
// [0,1]; key should be unique per call (for example model+class+request id) so
// the choice is reproducible yet spread. rate<=0 never shadows, rate>=1 always.
func Shadow(key string, rate float64) bool {
	if rate <= 0 {
		return false
	}
	if rate >= 1 {
		return true
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	// Map the 64-bit hash into [0,1); shadow when it lands under rate.
	return float64(h.Sum64()>>11)/float64(1<<53) < rate
}

// Routing is the decision for one call: which model to send it to and whether
// this is a shadow run (the cheaper model is trusted but the flagship runs
// anyway to detect drift, so the caller should compare and record the outcome).
type Routing struct {
	Model  string
	Shadow bool
}

// Choose picks the model for a decision class. It returns the flagship when no
// cheap model is given or the cheap model has not earned trust for the class;
// otherwise it returns the cheap model, except that a shadowRate fraction of
// trusted calls still go to the flagship (Shadow=true) to catch drift.
// shadowKey (for example model+class+request id) makes the shadow choice
// deterministic and reproducible. This is the decision a multi-route gateway
// consults; it changes nothing on its own.
func (s *Scorecard) Choose(class, flagship, cheap string, p Policy, shadowRate float64, shadowKey string) Routing {
	if cheap == "" || !s.Trusted(cheap, class, p) {
		return Routing{Model: flagship, Shadow: false}
	}
	if Shadow(shadowKey, shadowRate) {
		return Routing{Model: flagship, Shadow: true}
	}
	return Routing{Model: cheap, Shadow: false}
}

// Save writes the scorecard as indented JSON. Keys are emitted in sorted order
// by json.Marshal for maps, so the file is stable across runs.
func (s *Scorecard) Save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// Load reads a scorecard, returning a new empty one when the file is absent.
func Load(path string) (*Scorecard, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return New(), nil
	}
	if err != nil {
		return nil, err
	}
	var s Scorecard
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("scorecard %s: %w", path, err)
	}
	if s.Schema != Schema {
		return nil, fmt.Errorf("scorecard %s: schema %q, want %s", path, s.Schema, Schema)
	}
	if s.Cells == nil {
		s.Cells = map[string]map[string]Cell{}
	}
	return &s, nil
}

// Classes lists the classes recorded for a model, sorted, for reporting.
func (s *Scorecard) Classes(model string) []string {
	out := make([]string, 0, len(s.Cells[model]))
	for c := range s.Cells[model] {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}
