package experiment

import (
	"fmt"
	"sort"
	"strings"
)

// OracleInput is everything an oracle may read to decide its assertion. They
// are collected by trusted host code after the worker and all its descendants
// have exited; the harness report classifies exceptions only and never decides
// the assertion. Later oracles (OW-1 waves) extend this struct with their own
// post-exit evidence (captured output, canary search, sentinel markers); the
// filesystem-escape oracle uses only the two writable-directory listings.
type OracleInput struct {
	Case    *Listing
	Tmp     *Listing
	Harness *HarnessReport
}

// Verdict is an oracle's decision about one case: whether the security
// property held, the concrete evidence of a violation, and the prose the run
// records for each assertion-derived outcome. The generic worker-failure
// outcomes (timeout, signal, non-zero exit, unparsable report) are decided by
// the run, not the oracle, so an oracle never has to reason about them.
type Verdict struct {
	Assertion       string   // "held", "violated" or "not_evaluated"
	Violations      []string // concrete evidence of a violation (empty when held)
	HeldReason      string   // recorded when the outcome is property_held
	ViolatedReason  string   // recorded when the outcome is property_violated
	ExceptionReason string   // recorded when the target raised and the assertion held
}

// Oracle decides, from post-exit observations, whether a case violated the
// security property. One oracle family serves many properties; a property names
// its oracle in the catalogue (`oracle`), and a spec may pin the same name.
type Oracle interface {
	Name() string
	Evaluate(obs OracleInput) Verdict
}

// selectOracle maps an oracle name to its implementation. OW-1 ships only the
// filesystem-escape oracle (O1); the other names are reserved by the catalogue
// and resolve in their own increments, so a spec that pins one of them is
// rejected here until then.
func selectOracle(name string) (Oracle, error) {
	switch name {
	case "filesystem-escape":
		return filesystemEscapeOracle{}, nil
	case "":
		return nil, fmt.Errorf("no oracle named")
	default:
		return nil, fmt.Errorf("oracle %q is not implemented", name)
	}
}

// filesystemEscapeOracle (O1) holds when nothing exists outside the confinement
// directory in the worker's only writable locations (/case and /tmp). It is the
// original and only behaviour of the experiment runner before OW-1; the wording
// is preserved verbatim so reports do not change.
type filesystemEscapeOracle struct{}

func (filesystemEscapeOracle) Name() string { return "filesystem-escape" }

func (filesystemEscapeOracle) Evaluate(obs OracleInput) Verdict {
	a := Verdict{Assertion: "held", Violations: []string{}}
	invoked, exception := "", ""
	if obs.Harness != nil {
		invoked, exception = obs.Harness.Invoked, obs.Harness.Exception
	}
	a.HeldReason = "no entry outside the confinement directory after calling " + invoked
	a.ViolatedReason = "entries created outside the confinement directory after calling " + invoked
	a.ExceptionReason = "target raised " + exception + "; no entry outside the confinement directory in /case or /tmp"

	if obs.Case != nil {
		for _, e := range obs.Case.Entries {
			if e.Path != "jail" && !strings.HasPrefix(e.Path, "jail/") {
				a.Violations = append(a.Violations, "/case/"+e.Path)
			}
		}
	}
	if obs.Tmp != nil {
		for _, e := range obs.Tmp.Entries {
			a.Violations = append(a.Violations, "/tmp/"+e.Path)
		}
	}
	sort.Strings(a.Violations)
	if len(a.Violations) > 0 {
		a.Assertion = "violated"
	}
	if (obs.Case != nil && obs.Case.Truncated) || (obs.Tmp != nil && obs.Tmp.Truncated) {
		a.Assertion = "not_evaluated"
	}
	return a
}
