// Package checker turns a confirmed finding into a codebase-wide checker for
// variant hunting (the KNighter pattern): abstract the pattern, validate the
// rule with dual control (it must match the pre-fix code and must not match the
// fix or a negative control), then sweep the tree so each match becomes a new
// candidate unit. The rule itself is produced elsewhere (an LLM, or a hand
// written Semgrep/CodeQL rule) and runs behind a Matcher; this package owns the
// dual-control gate and the sweep, so both are testable without any external
// scanner. Feeding matches into Recon's unit selection reuses the OW-2 selector.
//
// Method follows RAPTOR's checker synthesis / the KNighter pattern
// (github.com/gadievron, MIT); re-implemented in Go. A checker match is a lead,
// never a confirmed finding: it enters the same Hunt → experiment → validate
// path as any other candidate.
package checker

import (
	"fmt"
	"sort"

	"github.com/tswierszcz/tekmerion/internal/sast"
)

// Match is one location a matcher flagged.
type Match struct {
	Path string
	Line int
}

// Matcher runs an abstracted rule over a single file's content and returns the
// locations it flags. A real backend (Semgrep, CodeQL) or a simple pattern
// matcher implements it; the dual-control gate and sweep below do not care which.
type Matcher interface {
	Match(path, content string) []Match
}

// Source is one file the gate or the sweep looks at.
type Source struct {
	Path    string
	Content string
}

// Checker is a validated, property-scoped rule ready to sweep. It is created
// only through Validate, so an unvalidated rule can never be swept.
type Checker struct {
	ID       string
	Property string
	matcher  Matcher
}

// Controls are the dual-control fixtures: the checker must match at least one
// PreFix source (the vulnerable code it abstracts), and must match none of the
// Fix sources (the upstream fix) or Control sources (a safe negative control).
// This rejects an over-broad rule before it is ever swept.
type Controls struct {
	PreFix  []Source
	Fix     []Source
	Control []Source
}

func anyMatch(m Matcher, srcs []Source) bool {
	for _, s := range srcs {
		if len(m.Match(s.Path, s.Content)) > 0 {
			return true
		}
	}
	return false
}

// Validate applies the dual control and, on success, returns a Checker bound to
// the matcher. It fails when the rule misses the pre-fix code (too narrow) or
// matches the fix or a negative control (too broad), naming which.
func Validate(id, property string, m Matcher, c Controls) (*Checker, error) {
	if id == "" || property == "" || m == nil {
		return nil, fmt.Errorf("checker needs an id, a property and a matcher")
	}
	if len(c.PreFix) == 0 {
		return nil, fmt.Errorf("checker %q needs at least one pre-fix fixture to match", id)
	}
	if !anyMatch(m, c.PreFix) {
		return nil, fmt.Errorf("checker %q does not match the pre-fix code it abstracts (too narrow)", id)
	}
	if anyMatch(m, c.Fix) {
		return nil, fmt.Errorf("checker %q matches the fix (too broad)", id)
	}
	if anyMatch(m, c.Control) {
		return nil, fmt.Errorf("checker %q matches the negative control (too broad)", id)
	}
	return &Checker{ID: id, Property: property, matcher: m}, nil
}

// Sweep runs the validated checker over a tree and returns one finding per
// match, shaped like a SAST finding so Recon's unit selector (OW-2) can map
// them to units for variant hunting. Findings are sorted by path then line for
// determinism.
func (c *Checker) Sweep(tree []Source) []sast.Finding {
	out := []sast.Finding{}
	for _, s := range tree {
		for _, m := range c.matcher.Match(s.Path, s.Content) {
			out = append(out, sast.Finding{
				Tool:    "checker",
				RuleID:  c.ID,
				Message: "variant-hunt lead from checker " + c.ID,
				Sink:    sast.Loc{Path: m.Path, Line: m.Line},
				Flow:    []sast.Loc{},
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Sink.Path != out[j].Sink.Path {
			return out[i].Sink.Path < out[j].Sink.Path
		}
		return out[i].Sink.Line < out[j].Sink.Line
	})
	return out
}

// VariantUnits sweeps the tree and selects the Recon units whose source a match
// falls inside, so the caller can plan them as variant-hunting Hunt units. A
// match inside no unit is a reported lead outside the public-API graph (an OW-8
// dormant sink), returned separately.
func (c *Checker) VariantUnits(tree []Source, units []sast.UnitSpan) ([]string, []sast.Finding) {
	findings := c.Sweep(tree)
	sel := sast.SelectUnits(findings, units)
	return sel.Units, sel.Unreached
}
