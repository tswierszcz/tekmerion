package recon

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/jsonx"
)

// The per-entry callee closure brings the cross-class helpers an entry
// reaches — argument assembly, quoting, containment — into the unit witness.
// Those helpers are often several calls deep (plexus-utils: execute →
// getShellCommandline → Shell.getShellCommandLine → getCommandLine →
// getRawCommandLine → StringUtils.quoteAndEscape is five hops), while a plain
// breadth-first closure fills any small budget with JDK calls, getters and
// exception constructors first. So the closure explores application methods
// only, a few hops deep, and then emits by priority (see prioritize).
const (
	// calleeMaxDepth bounds the explored call depth from the entry.
	calleeMaxDepth = 6
	// calleeMaxVisit bounds the application methods whose callees are
	// queried per root (one Ariadne query each).
	calleeMaxVisit = 96
	// calleeMaxNodes bounds the methods emitted into the witness per entry.
	calleeMaxNodes = 16
)

// sanitizerHints are lower-case name fragments of methods that typically
// decide whether a lower-trust value is neutralised before an effect:
// quoting and escaping (command execution), normalisation, canonicalisation
// and containment checks (file confinement), validation in general. A match
// orders the method, and the chain to it, first; it is a naming heuristic,
// not evidence that the method sanitises anything.
var sanitizerHints = []string{"quot", "escap", "saniti", "normaliz", "canonic", "valid", "verif", "check", "filter", "encod", "clean", "safe", "allow", "deny", "contain", "resolv", "strip"}

// calleeNode is one application method reached from the root.
type calleeNode struct {
	id, class, name string
	depth           int
	parent          string // first discovered caller, for the shortest chain
	trivial         bool
}

// calleeClosure explores the root's static callees (Ariadne `callees` edges)
// breadth-first over application methods — external (library/JDK) methods are
// neither expanded nor emitted — and returns at most maxNodes of them in
// priority order, excluding the root. A query error is not fatal: it records
// a gap and returns what was gathered, so a callees hiccup never fails Recon.
func (a querier) calleeClosure(root string, maxDepth, maxVisit, maxNodes int) []string {
	nodes := map[string]*calleeNode{root: {id: root}}
	order := []string{}              // application nodes in discovery order
	callers := map[string][]string{} // application callee -> application callers
	frontier := []string{root}
	n, visited := 0, 0
	for depth := 1; depth <= maxDepth && len(frontier) > 0 && visited < maxVisit; depth++ {
		fresh := []string{}
		parents := map[string]string{}
		edges := [][2]string{}
		for _, from := range frontier {
			if visited >= maxVisit {
				break
			}
			visited++
			n++
			raw, err := a.ask(map[string]any{"request_id": fmt.Sprintf("recon-callees-%d", n), "operation": "callees", "node_id": from, "limits": map[string]int{"max_records": 64}, "cursor": nil})
			if err != nil {
				a.c.Gaps = append(a.c.Gaps, "callee-closure discovery stopped early: "+err.Error())
				return prioritize(nodes, order, callers, maxNodes)
			}
			var resp struct {
				Records []struct {
					To string `json:"to"`
				} `json:"records"`
			}
			if err := jsonx.Decode(raw, &resp, true); err != nil {
				a.c.Gaps = append(a.c.Gaps, "callee-closure response was unreadable")
				return prioritize(nodes, order, callers, maxNodes)
			}
			for _, e := range resp.Records {
				if e.To == "" || e.To == root {
					continue
				}
				edges = append(edges, [2]string{from, e.To})
				if _, known := nodes[e.To]; !known {
					if _, queued := parents[e.To]; !queued {
						parents[e.To] = from
						fresh = append(fresh, e.To)
					}
				}
			}
		}
		if len(fresh) > 0 {
			info, err := a.calleeMethods(fmt.Sprintf("callee-methods-%d", n), fresh)
			if err != nil {
				a.c.Gaps = append(a.c.Gaps, "callee-closure method resolution stopped early: "+err.Error())
				return prioritize(nodes, order, callers, maxNodes)
			}
			frontier = frontier[:0]
			for _, id := range fresh {
				m, ok := info[id]
				if !ok || m.external {
					continue
				}
				nodes[id] = &calleeNode{id: id, class: m.class, name: m.name, depth: depth, parent: parents[id], trivial: m.trivial}
				order = append(order, id)
				frontier = append(frontier, id)
			}
		} else {
			frontier = nil
		}
		for _, e := range edges {
			if _, ok := nodes[e[1]]; ok && e[1] != root {
				if _, app := nodes[e[0]]; app && !slices.Contains(callers[e[1]], e[0]) {
					callers[e[1]] = append(callers[e[1]], e[0])
				}
			}
		}
	}
	return prioritize(nodes, order, callers, maxNodes)
}

// calleeMethod is what the closure needs to know about a reached method.
type calleeMethod struct {
	class, name       string
	external, trivial bool
}

// calleeMethods resolves node ids to methods. A method whose body Ariadne
// reports as external (library or JDK, no application bytecode) is marked
// external. A method is trivial when it is a static initialiser, an exception
// constructor, or spans at most two source lines (an accessor): such methods
// are explored but emitted last.
func (a querier) calleeMethods(label string, ids []string) (map[string]calleeMethod, error) {
	records, err := a.discover("methods", label, map[string]any{"node_ids": ids}, inventoryRecords, inventoryPages)
	if err != nil {
		return nil, err
	}
	out := map[string]calleeMethod{}
	for _, raw := range records {
		var n struct {
			node
			Body string `json:"body"`
		}
		if err := jsonx.Decode(raw, &n, true); err != nil {
			return nil, err
		}
		if n.Method == nil {
			continue
		}
		m := calleeMethod{class: n.Method.Class, name: n.Method.Name, external: n.Body == "external"}
		simple := m.class[strings.LastIndexAny(m.class, ".$")+1:]
		switch {
		case m.name == "<clinit>":
			m.trivial = true
		case m.name == "<init>" && (strings.HasSuffix(simple, "Exception") || strings.HasSuffix(simple, "Error")):
			m.trivial = true
		case n.Source != nil && n.Source.LineStart != nil && n.Source.LineEnd != nil && *n.Source.LineEnd-*n.Source.LineStart <= 1:
			m.trivial = true
		}
		out[n.ID] = m
	}
	return out, nil
}

// prioritize orders the explored application methods for the witness. First
// every method whose name matches a sanitizer hint (shallowest first,
// non-trivial only), each preceded by the shortest chain of non-trivial
// callers from the root to it. Then the application callers of those hits,
// each with its own chain — a caller is where the helper is applied to a
// value. Then every other non-trivial method breadth-first, then the trivial
// ones. The root is never emitted. At most maxNodes ids are returned.
func prioritize(nodes map[string]*calleeNode, order []string, callers map[string][]string, maxNodes int) []string {
	out := []string{}
	emitted := map[string]bool{}
	emit := func(id string) {
		if len(out) >= maxNodes || emitted[id] {
			return
		}
		if n, ok := nodes[id]; ok && n.depth > 0 {
			emitted[id] = true
			out = append(out, id)
		}
	}
	chain := func(id string) {
		path := []string{}
		for p := nodes[id].parent; p != ""; p = nodes[p].parent {
			if !nodes[p].trivial {
				path = append(path, p)
			}
		}
		for i := len(path) - 1; i >= 0; i-- {
			emit(path[i])
		}
		emit(id)
	}
	// order is breadth-first, so hits come shallowest first.
	hits := []string{}
	for _, id := range order {
		if n := nodes[id]; !n.trivial && sanitizerName(n.name) {
			hits = append(hits, id)
			chain(id)
		}
	}
	for _, id := range hits {
		for _, c := range callers[id] {
			if !nodes[c].trivial {
				chain(c)
			}
		}
	}
	for _, id := range order {
		if !nodes[id].trivial {
			emit(id)
		}
	}
	for _, id := range order {
		emit(id)
	}
	return out
}

// sanitizerName reports whether a method name matches a sanitizer hint. An
// accessor name (get/set followed by an upper-case letter, as in
// getEscapeChars or setValidFamilies) never matches: it reads or stores a
// setting rather than applying it.
func sanitizerName(name string) bool {
	for _, prefix := range []string{"get", "set"} {
		if rest, ok := strings.CutPrefix(name, prefix); ok && rest != "" && rest[0] >= 'A' && rest[0] <= 'Z' {
			return false
		}
	}
	name = strings.ToLower(name)
	for _, h := range sanitizerHints {
		if strings.Contains(name, h) {
			return true
		}
	}
	return false
}
