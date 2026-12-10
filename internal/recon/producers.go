package recon

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/jsonx"
)

// Effect-path value producers. The per-entry callee closure walks out from
// the entry, so on a wide entry its budget is spent near the entry, while the
// helper that builds the value an effect call consumes sits beside the effect,
// several hops down the witness path. Spring Data JPA 1.10.2 is the case: the
// witness reaches AbstractStringBasedJpaQuery.doCreateQuery, which passes
// QueryUtils.applySorting(query, sort, alias) to createJpaQuery and on to
// EntityManager.createQuery; applySorting is not on the path (its result is an
// argument, not a call that reaches the effect) and the closure from the entry
// never kept it, so Hunt saw the call but not the method that builds the query
// text. The producer pass takes the methods on the unit's effect witness
// paths, nearest the effect first, and keeps their application callees that
// take arguments and return a value — the shape of a method that transforms a
// value on its way to the effect — ahead of the closure; one whose return type
// is a parameter type of the next call on the path comes first.
const (
	// producerMaxPathMethods bounds the effect-path methods whose callees
	// are queried per unit (one Ariadne query each, memoised per node).
	producerMaxPathMethods = 12
	// producerMaxNodes bounds the first-hop producers kept per unit.
	producerMaxNodes = 6
	// producerSecondHopPerNode bounds the producers taken from one kept
	// first-hop producer, and producerSecondHopMax bounds them in all. The
	// second hop is the helper a producer calls to build its value (Spring
	// Data JPA: applySorting calls getOrderClause, the defective line); it
	// follows the first-hop producers so it only takes unit budget they left.
	producerSecondHopPerNode = 2
	producerSecondHopMax     = 4
)

// effectProducers returns, for one unit, at most producerMaxNodes application
// methods called by a method on the unit's effect witness paths that are not
// themselves on those paths (nor a root), are not trivial, take at least one
// argument and return a value. Path methods are visited nearest the effect
// first (the last method of every path, then the one before it, ...), so the
// helper beside the effect call outranks helpers near the entry. A query
// error records a gap and returns what was gathered.
func (a querier) effectProducers(roots []string, effect [][]string) []string {
	onPath := map[string]bool{}
	for _, r := range roots {
		onPath[r] = true
	}
	longest := 0
	for _, p := range effect {
		longest = max(longest, len(p))
		for _, id := range p {
			onPath[id] = true
		}
	}
	pathMethods := []string{}
	seen := map[string]bool{}
	for back := 0; back < longest && len(pathMethods) < producerMaxPathMethods; back++ {
		for _, p := range effect {
			if i := len(p) - 1 - back; i >= 0 && !seen[p[i]] && len(pathMethods) < producerMaxPathMethods {
				seen[p[i]] = true
				pathMethods = append(pathMethods, p[i])
			}
		}
	}
	// successors maps a path method to the next method on any effect path:
	// the call through which a produced value would travel on to the effect.
	successors := map[string][]string{}
	for _, p := range effect {
		for i := 0; i+1 < len(p); i++ {
			if !slices.Contains(successors[p[i]], p[i+1]) {
				successors[p[i]] = append(successors[p[i]], p[i+1])
			}
		}
	}
	candidates := []string{}
	from := map[string][]string{} // candidate -> path methods that call it
	for _, caller := range pathMethods {
		to, err := a.directCallees(caller)
		if err != nil {
			a.c.Gaps = append(a.c.Gaps, "effect-path producer discovery stopped early: "+err.Error())
			break
		}
		for _, id := range to {
			if onPath[id] {
				continue
			}
			if _, ok := from[id]; !ok {
				candidates = append(candidates, id)
			}
			from[id] = append(from[id], caller)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	resolve := slices.Clone(candidates)
	for _, caller := range pathMethods {
		resolve = append(resolve, successors[caller]...)
	}
	slices.Sort(resolve)
	resolve = slices.Compact(resolve)
	info, err := a.calleeMethods(fmt.Sprintf("producer-methods-%d", len(a.edgeCache)), map[string]any{"node_ids": resolve})
	if err != nil {
		a.c.Gaps = append(a.c.Gaps, "effect-path producer resolution stopped early: "+err.Error())
		return nil
	}
	// A producer whose return type is a parameter type of the call its
	// caller makes next on the path (applySorting returns the String that
	// createJpaQuery(String) takes) comes before the other producers.
	feeds := func(id string) bool {
		_, ret := descriptorTypes(info[id].descriptor)
		for _, caller := range from[id] {
			for _, next := range successors[caller] {
				params, _ := descriptorTypes(info[next].descriptor)
				if ret != "" && slices.Contains(params, ret) {
					return true
				}
			}
		}
		return false
	}
	out := []string{}
	for _, tier := range []bool{true, false} {
		for _, id := range candidates {
			if m, ok := info[id]; ok && producerShape(m) && feeds(id) == tier && len(out) < producerMaxNodes {
				out = append(out, id)
			}
		}
	}
	return append(out, a.secondHopProducers(out, onPath)...)
}

// secondHopProducers returns the value producers one hop past the kept
// first-hop producers: for each first-hop producer in order, up to
// producerSecondHopPerNode of the producer-shaped methods it calls that are
// not on an effect path, not already a first-hop producer and not already
// taken, capped at producerSecondHopMax in all. First-hop producers stop at
// the method that assembles the effect's argument (applySorting); the method
// that argument's value flows through (getOrderClause, the injection point)
// is one call further and is what Hunt needs to root the defect. Callee
// queries are memoised per node, so a producer shared across units is asked
// once. A query error records a gap and returns what was gathered.
func (a querier) secondHopProducers(first []string, onPath map[string]bool) []string {
	isFirst := map[string]bool{}
	for _, id := range first {
		isFirst[id] = true
	}
	calleesOf := map[string][]string{} // first-hop producer -> its callees, in order
	all := []string{}
	seen := map[string]bool{}
	for _, pid := range first {
		to, err := a.directCallees(pid)
		if err != nil {
			a.c.Gaps = append(a.c.Gaps, "second-hop producer discovery stopped early: "+err.Error())
			break
		}
		for _, id := range to {
			if onPath[id] || isFirst[id] {
				continue
			}
			calleesOf[pid] = append(calleesOf[pid], id)
			if !seen[id] {
				seen[id] = true
				all = append(all, id)
			}
		}
	}
	if len(all) == 0 {
		return nil
	}
	info, err := a.calleeMethods(fmt.Sprintf("producer-methods-2nd-%d", len(a.edgeCache)), map[string]any{"node_ids": all})
	if err != nil {
		a.c.Gaps = append(a.c.Gaps, "second-hop producer resolution stopped early: "+err.Error())
		return nil
	}
	out := []string{}
	taken := map[string]bool{}
	for _, pid := range first {
		perNode := 0
		for _, id := range calleesOf[pid] {
			if len(out) >= producerSecondHopMax {
				return out
			}
			if perNode >= producerSecondHopPerNode {
				break
			}
			if taken[id] {
				continue
			}
			if m, ok := info[id]; ok && producerShape(m) {
				taken[id] = true
				out = append(out, id)
				perNode++
			}
		}
	}
	return out
}

// descriptorTypes splits a JVM method descriptor into its parameter type
// descriptors and its return type descriptor ("" when malformed).
func descriptorTypes(desc string) (params []string, ret string) {
	rest, ok := strings.CutPrefix(desc, "(")
	if !ok {
		return nil, ""
	}
	for rest != "" && rest[0] != ')' {
		i := 0
		for i < len(rest) && rest[i] == '[' {
			i++
		}
		if i >= len(rest) {
			return nil, ""
		}
		if rest[i] == 'L' {
			j := strings.IndexByte(rest[i:], ';')
			if j < 0 {
				return nil, ""
			}
			i += j
		}
		params = append(params, rest[:i+1])
		rest = rest[i+1:]
	}
	ret, ok = strings.CutPrefix(rest, ")")
	if !ok {
		return nil, ""
	}
	return params, ret
}

// producerShape reports whether a resolved callee looks like a value
// producer: an application method, not trivial, not a constructor, with at
// least one parameter and a non-void return. A shape heuristic only: it does
// not show that the returned value reaches the effect.
func producerShape(m calleeMethod) bool {
	if m.external || m.trivial || strings.HasPrefix(m.name, "<") {
		return false
	}
	params, ret, ok := strings.Cut(strings.TrimPrefix(m.descriptor, "("), ")")
	return ok && strings.HasPrefix(m.descriptor, "(") && params != "" && ret != "" && ret != "V"
}

// directCallees returns a node's static callees (Ariadne `callees` edges),
// memoised per node when edgeCache is set.
func (a querier) directCallees(from string) ([]string, error) {
	if v, ok := a.edgeCache[from]; ok {
		return v, nil
	}
	raw, err := a.ask(map[string]any{"request_id": fmt.Sprintf("recon-producer-callees-%d", len(a.edgeCache)+1), "operation": "callees", "node_id": from, "limits": map[string]int{"max_records": 64}, "cursor": nil})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Records []struct {
			To string `json:"to"`
		} `json:"records"`
	}
	if err := jsonx.Decode(raw, &resp, true); err != nil {
		return nil, fmt.Errorf("callees response was unreadable")
	}
	out := []string{}
	for _, e := range resp.Records {
		if e.To != "" && e.To != from {
			out = append(out, e.To)
		}
	}
	if a.edgeCache != nil {
		a.edgeCache[from] = out
	}
	return out, nil
}
