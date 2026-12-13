package sast

import (
	"sort"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/recon"
)

// Mapping buckets findings by the catalogue property their rule maps to, and
// lists the rule ids that map to no property. Unmapped rules are a reported
// gap, never a silent drop: the catalogue's `sast_rules` is a curated mapping
// that grows one property family at a time.
//
// A finding whose rule id is not in any property's `sast_rules` falls back to
// its CWE ids: it maps to every property whose `cwe` list names one of them.
// That is how a producer with its own rule ids (an external analyser in a
// benchmark) still reaches the catalogue. A CWE can belong to more than one
// property (CWE-22 is both file write and file read confinement); the finding
// is then a lead for each, and each property's own Hunt adjudicates it.
type Mapping struct {
	ByProperty    map[string][]Finding // property id → findings whose rule (or CWE) maps to it
	ByCWE         map[string]int       // property id → how many of its findings mapped by CWE, not rule id
	UnmappedRules []string             // sorted, de-duplicated rule ids with no mapping
}

// MapRules groups findings by the property each rule belongs to, reading the
// catalogue's per-property `sast_rules`, and by CWE (`cwe`) for findings whose
// rule is not listed. A rule mapped by more than one property is an error in
// the catalogue, surfaced here rather than guessed.
func MapRules(findings []Finding) (Mapping, error) {
	props, err := recon.AllProperties()
	if err != nil {
		return Mapping{}, err
	}
	ruleToProp := map[string]string{}
	cweToProps := map[string][]string{}
	for _, p := range props {
		for _, rule := range p.SASTRules {
			if other, ok := ruleToProp[rule]; ok && other != p.ID {
				return Mapping{}, &ambiguousRuleError{rule: rule, a: other, b: p.ID}
			}
			ruleToProp[rule] = p.ID
		}
		for _, c := range p.CWE {
			cweToProps[c] = append(cweToProps[c], p.ID)
		}
	}
	m := Mapping{ByProperty: map[string][]Finding{}, ByCWE: map[string]int{}}
	unmapped := map[string]bool{}
	for _, f := range findings {
		if prop, ok := matchProperty(f.RuleID, ruleToProp); ok {
			m.ByProperty[prop] = append(m.ByProperty[prop], f)
			continue
		}
		hit := map[string]bool{}
		for _, c := range f.CWE {
			for _, prop := range cweToProps[c] {
				if !hit[prop] {
					hit[prop] = true
					m.ByProperty[prop] = append(m.ByProperty[prop], f)
					m.ByCWE[prop]++
				}
			}
		}
		if len(hit) == 0 {
			unmapped[f.RuleID] = true
		}
	}
	for rule := range unmapped {
		m.UnmappedRules = append(m.UnmappedRules, rule)
	}
	sort.Strings(m.UnmappedRules)
	return m, nil
}

// matchProperty resolves a finding's rule id to a property. It matches a
// catalogue entry exactly, or as a dot-boundary suffix of the finding's id:
// Semgrep namespaces a rule id with its config path (e.g.
// "engine.semgrep.rules.command-execution.java-command-line-injection"), so a
// catalogue entry of the bare rule id ("java-command-line-injection") still
// maps it, however the operator invoked Semgrep. CodeQL-style ids (with "/")
// carry no dotted prefix and only match exactly, so the suffix rule cannot
// over-match across producers.
func matchProperty(ruleID string, ruleToProp map[string]string) (string, bool) {
	if p, ok := ruleToProp[ruleID]; ok {
		return p, true
	}
	for entry, p := range ruleToProp {
		if strings.HasSuffix(ruleID, "."+entry) {
			return p, true
		}
	}
	return "", false
}

type ambiguousRuleError struct{ rule, a, b string }

func (e *ambiguousRuleError) Error() string {
	return "sast rule " + e.rule + " maps to both " + e.a + " and " + e.b
}

// Span is one source range a Recon unit covers: a file path and an inclusive
// 1-based line range. A unit's spans come from its entry method's source and
// the methods on its saved Ariadne witness paths.
type Span struct {
	Path  string
	Start int
	End   int
}

// UnitSpan is a Recon unit and the source ranges its entry and witness paths
// cover. The run builds these from a Recon state; the selector below is pure so
// it can be tested without one.
type UnitSpan struct {
	UnitID string
	Spans  []Span
}

// Selection is the result of matching findings to units: the units a finding's
// sink falls inside (deduplicated, sorted) and the findings whose sink is
// inside no unit. An unreached finding is not dropped — upstream records it as a
// dormant unit, because a sink outside every public-API witness path is a
// reported boundary of the Recon graph, not evidence of safety.
type Selection struct {
	Units     []string
	Unreached []Finding
}

// SelectUnits picks, for each mapped finding, the Recon units whose entry or
// witness-path source covers the finding's sink location. A finding that
// matches no unit is returned in Unreached.
func SelectUnits(findings []Finding, units []UnitSpan) Selection {
	selected := map[string]bool{}
	sel := Selection{}
	for _, f := range findings {
		hit := false
		for _, u := range units {
			for _, s := range u.Spans {
				if s.Start <= f.Sink.Line && f.Sink.Line <= s.End && samePath(s.Path, f.Sink.Path) {
					selected[u.UnitID] = true
					hit = true
				}
			}
		}
		if !hit {
			sel.Unreached = append(sel.Unreached, f)
		}
	}
	for id := range selected {
		sel.Units = append(sel.Units, id)
	}
	sort.Strings(sel.Units)
	return sel
}

// SamePath reports whether two source paths name the same file under the
// prefix-tolerant rule the selector uses (see samePath).
func SamePath(a, b string) bool { return samePath(a, b) }

// samePath matches a SARIF uri against a Recon source path. They often differ
// only by a leading directory prefix (a repository-relative uri versus a
// prepared-tree-relative path), so equality or a path-component suffix match on
// either side counts; an empty path never matches.
func samePath(a, b string) bool {
	a, b = strings.TrimPrefix(a, "./"), strings.TrimPrefix(b, "./")
	if a == "" || b == "" {
		return false
	}
	return a == b || suffixPath(a, b) || suffixPath(b, a)
}

// suffixPath reports whether long ends with short on a path-component boundary.
func suffixPath(long, short string) bool {
	if !strings.HasSuffix(long, short) {
		return false
	}
	rest := long[:len(long)-len(short)]
	return rest == "" || strings.HasSuffix(rest, "/")
}
