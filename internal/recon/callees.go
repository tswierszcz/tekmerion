package recon

import (
	"fmt"
	"slices"
	"sort"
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
	expanded := map[string]bool{} // nodes whose callees were queried
	n, visited := 0, 0
explore:
	for depth := 1; depth <= maxDepth && len(frontier) > 0 && visited < maxVisit; depth++ {
		fresh := []string{}
		parents := map[string]string{}
		edges := [][2]string{}
		for _, from := range frontier {
			if visited >= maxVisit {
				break
			}
			visited++
			expanded[from] = true
			n++
			raw, err := a.ask(map[string]any{"request_id": fmt.Sprintf("recon-callees-%d", n), "operation": "callees", "node_id": from, "limits": map[string]int{"max_records": 64}, "cursor": nil})
			if err != nil {
				a.c.Gaps = append(a.c.Gaps, "callee-closure discovery stopped early: "+err.Error())
				break explore
			}
			var resp struct {
				Records []struct {
					To string `json:"to"`
				} `json:"records"`
			}
			if err := jsonx.Decode(raw, &resp, true); err != nil {
				a.c.Gaps = append(a.c.Gaps, "callee-closure response was unreadable")
				break explore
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
			info, err := a.calleeMethods(fmt.Sprintf("callee-methods-%d", n), map[string]any{"node_ids": fresh})
			if err != nil {
				a.c.Gaps = append(a.c.Gaps, "callee-closure method resolution stopped early: "+err.Error())
				break explore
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
	ctors := a.receiverConstructors(root, nodes, order)
	hitCallees := a.expandHits(root, nodes, &order, callers, expanded)
	return prioritize(nodes, order, callers, ctors, hitCallees, maxNodes)
}

// calleeEmitted returns the root's prioritised callee closure, reusing the
// cached result the delegation-target pre-pass stored for an effect-reaching
// entry so the closure is computed at most once per root.
func (a querier) calleeEmitted(root string) []string {
	if a.calleeCache != nil {
		if v, ok := a.calleeCache[root]; ok {
			return v
		}
	}
	emitted := a.calleeClosure(root, calleeMaxDepth, calleeMaxVisit, calleeMaxNodes)
	if a.calleeCache != nil {
		a.calleeCache[root] = emitted
	}
	return emitted
}

// delegationSourceCap bounds the effect-reaching entries whose callee closure
// the delegation-target pre-pass takes, keeping its Ariadne queries bounded
// regardless of how many entries reach a catalogued effect call.
const delegationSourceCap = 32

// delegationTargets finds, with the callee closure, the application methods the
// effect-reaching entries delegate their work to, and returns the API inventory
// entries among them keyed to a rank (lower is more prominent). These internal
// methods — a DOM scanner, a request handler, a style-tag processor — are where
// an effect-performing public entry does its work; ranking them lets
// selectEntries surface a sink that sits behind a delegating entry as a
// huntable unit rather than bury it below effect-less accessors.
//
// The signal is the prioritised closure the witness itself uses (calleeEmitted,
// at most calleeMaxNodes per root), not the raw breadth-first frontier: that
// curation already drops trivial accessors, constructors and static
// initialisers and puts the direct sink first, so a method's position in it is
// a meaningful rank. An entry's rank is the best (smallest) position it reaches
// across the effect entries, so the method a delegator forwards to directly
// outranks a peripheral helper. Opt-in (-callees) and bounded: it takes the
// closure of at most delegationSourceCap effect-reaching entries (in
// effect-distance then identity order), caching each for the witness step, then
// resolves the emitted nodes to methods once. Best-effort: a query error
// records a gap and yields no targets, so the pre-pass never fails Recon.
// Returns nil when callees are off or no entry reaches an effect call.
func (a querier) delegationTargets(entries []Entry, effect map[string]int) map[string]int {
	if !a.callees || len(effect) == 0 {
		return nil
	}
	inventory := make(map[string]bool, len(entries))
	for _, e := range entries {
		inventory[e.ID] = true
	}
	type effEntry struct {
		id    string
		dist  int
		roots []string
	}
	reaching := []effEntry{}
	for _, e := range entries {
		best := 0
		for _, root := range e.RootNodes {
			if v, ok := effect[root]; ok && (best == 0 || v < best) {
				best = v
			}
		}
		if best > 0 {
			reaching = append(reaching, effEntry{id: e.ID, dist: best, roots: e.RootNodes})
		}
	}
	sort.Slice(reaching, func(i, j int) bool {
		if reaching[i].dist != reaching[j].dist {
			return reaching[i].dist < reaching[j].dist
		}
		return reaching[i].id < reaching[j].id
	})
	if len(reaching) > delegationSourceCap {
		reaching = reaching[:delegationSourceCap]
	}
	// bestPos is the smallest emitted position each reached node reaches.
	bestPos := map[string]int{}
	for _, e := range reaching {
		for _, root := range e.roots {
			for pos, id := range a.calleeEmitted(root) {
				if cur, ok := bestPos[id]; !ok || pos < cur {
					bestPos[id] = pos
				}
			}
		}
	}
	if len(bestPos) == 0 {
		return map[string]int{}
	}
	nodeIDs := make([]string, 0, len(bestPos))
	for id := range bestPos {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)
	records, err := a.discover("methods", "delegation-methods", map[string]any{"node_ids": nodeIDs}, inventoryRecords, inventoryPages)
	if err != nil {
		a.c.Gaps = append(a.c.Gaps, "delegation-target discovery stopped early: "+err.Error())
		return map[string]int{}
	}
	targets := map[string]int{}
	for _, raw := range records {
		var n node
		if err := jsonx.Decode(raw, &n, true); err != nil {
			a.c.Gaps = append(a.c.Gaps, "delegation-target method resolution was unreadable")
			return map[string]int{}
		}
		if n.Method == nil {
			continue
		}
		id := stable(a.c.Repository, methodKey(n.Method.Method))
		if !inventory[id] {
			continue
		}
		if cur, ok := targets[id]; !ok || bestPos[n.ID] < cur {
			targets[id] = bestPos[n.ID]
		}
	}
	return targets
}

// Hit-expansion bounds: discovered sanitizer-named methods given an extra
// callees query, and application callees of those methods folded into the
// witness.
const (
	hitCalleeMaxHits  = 8
	hitCalleeMaxNodes = 8
)

// expandHits gives the sanitizer-named methods the breadth-first pass
// discovered but never expanded — its visit budget ran out first — one extra
// callees query each, so the helper a hit hands the value to (the method that
// actually transforms or emits it, often the defect's own body) joins the
// witness even when it sits a hop past the budget frontier. Plexus-utils put
// the quoting chain deep enough that a flat breadth-first cut reached the
// helper; AntiSamy puts the style-tag handler one call past a sanitizer-named
// dispatch method the budget discovered last, so the handler is never queried.
// Bounded and best-effort: a query error records a gap and returns what was
// gathered. It returns the new application callees in hit-then-discovery order
// for a dedicated emission tier.
func (a querier) expandHits(root string, nodes map[string]*calleeNode, order *[]string, callers map[string][]string, expanded map[string]bool) []string {
	hits := []string{}
	for _, id := range *order {
		if n := nodes[id]; !expanded[id] && !n.trivial && sanitizerName(n.name) {
			hits = append(hits, id)
			if len(hits) >= hitCalleeMaxHits {
				break
			}
		}
	}
	for i, from := range hits {
		raw, err := a.ask(map[string]any{"request_id": fmt.Sprintf("recon-hit-callees-%d", i), "operation": "callees", "node_id": from, "limits": map[string]int{"max_records": 64}, "cursor": nil})
		if err != nil {
			a.c.Gaps = append(a.c.Gaps, "callee-closure hit expansion stopped early: "+err.Error())
			break
		}
		var resp struct {
			Records []struct {
				To string `json:"to"`
			} `json:"records"`
		}
		if err := jsonx.Decode(raw, &resp, true); err != nil {
			a.c.Gaps = append(a.c.Gaps, "callee-closure hit expansion response was unreadable")
			break
		}
		fresh, seen, tos := []string{}, map[string]bool{}, []string{}
		for _, e := range resp.Records {
			if e.To == "" || e.To == root {
				continue
			}
			tos = append(tos, e.To)
			if _, known := nodes[e.To]; !known && !seen[e.To] {
				seen[e.To] = true
				fresh = append(fresh, e.To)
			}
		}
		if len(fresh) > 0 {
			info, err := a.calleeMethods(fmt.Sprintf("hit-callee-methods-%d", i), map[string]any{"node_ids": fresh})
			if err != nil {
				a.c.Gaps = append(a.c.Gaps, "callee-closure hit expansion method resolution stopped early: "+err.Error())
				break
			}
			for _, id := range fresh {
				m, ok := info[id]
				if !ok || m.external {
					continue
				}
				nodes[id] = &calleeNode{id: id, class: m.class, name: m.name, depth: nodes[from].depth + 1, parent: from, trivial: m.trivial}
				*order = append(*order, id)
			}
		}
		for _, to := range tos {
			if _, ok := nodes[to]; ok && to != root && !slices.Contains(callers[to], from) {
				callers[to] = append(callers[to], from)
			}
		}
	}
	out, seen := []string{}, map[string]bool{}
	for _, from := range hits {
		for _, id := range *order {
			if n := nodes[id]; n.parent == from && !n.trivial && !seen[id] {
				seen[id] = true
				out = append(out, id)
				if len(out) >= hitCalleeMaxNodes {
					return out
				}
			}
		}
	}
	return out
}

// Constructor context bounds: classes whose constructors are added, and
// constructors kept per class.
const (
	ctorMaxClasses  = 4
	ctorMaxPerClass = 2
)

// receiverConstructors returns the non-trivial constructors of the classes
// that own the sanitizer hits and their chains (the entry's own class
// excluded: Hunt already reads it), in first-appearance order. A helper's
// behaviour often depends on configuration its constructor sets — the quote
// delimiter BourneShell(boolean) installs decides what quoteAndEscape treats
// as pre-quoted — and a constructor is not a callee of the entry, so the
// closure never reaches it. Errors record a gap and return what was found.
func (a querier) receiverConstructors(root string, nodes map[string]*calleeNode, order []string) []string {
	rootInfo, err := a.calleeMethods("callee-root", map[string]any{"node_ids": []string{root}})
	if err != nil {
		a.c.Gaps = append(a.c.Gaps, "callee-closure constructor context skipped: "+err.Error())
		return nil
	}
	classes := []string{}
	for _, id := range hitPass(nodes, order) {
		c := nodes[id].class
		if c != "" && c != rootInfo[root].class && !slices.Contains(classes, c) && len(classes) < ctorMaxClasses {
			classes = append(classes, c)
		}
	}
	out := []string{}
	for i, class := range classes {
		info, err := a.calleeMethods(fmt.Sprintf("callee-ctors-%d", i), map[string]any{"class_prefix": class, "method_name": "<init>"})
		if err != nil {
			a.c.Gaps = append(a.c.Gaps, "callee-closure constructor context stopped early: "+err.Error())
			return out
		}
		ids := []string{}
		for id, m := range info {
			if m.class == class && m.name == "<init>" && !m.external && !m.trivial {
				ids = append(ids, id)
			}
		}
		sort.Slice(ids, func(x, y int) bool {
			if info[ids[x]].line != info[ids[y]].line {
				return info[ids[x]].line < info[ids[y]].line
			}
			return ids[x] < ids[y]
		})
		for j, id := range ids {
			if j == ctorMaxPerClass {
				break
			}
			if _, known := nodes[id]; !known {
				nodes[id] = &calleeNode{id: id, class: class, name: "<init>", depth: 1}
			}
			out = append(out, id)
		}
	}
	return out
}

// calleeMethod is what the closure needs to know about a reached method.
type calleeMethod struct {
	class, name       string
	descriptor        string
	line              int // first source line, 0 when unknown
	external, trivial bool
}

// calleeMethods resolves node ids to methods. A method is marked external
// when Ariadne reports its body as external (JDK, no bytecode) or when its
// class is not in the prepared application's source index (a dependency
// jar such as a logging or XML library: Ariadne analyses its bytecode, but
// Hunt shows no source for it, and expanding it spends the visit budget on
// library internals before the application's own deeper helpers). A method is trivial when it is a static initialiser, an exception
// constructor, or spans at most two source lines (an accessor): such methods
// are explored but emitted last.
func (a querier) calleeMethods(label string, filters map[string]any) (map[string]calleeMethod, error) {
	records, err := a.discover("methods", label, filters, inventoryRecords, inventoryPages)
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
		m := calleeMethod{class: n.Method.Class, name: n.Method.Name, descriptor: n.Method.Descriptor, external: n.Body == "external" || (a.app != nil && !a.app(n.Method.Method))}
		if n.Source != nil && n.Source.LineStart != nil {
			m.line = *n.Source.LineStart
		}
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
// callers from the root to it (hitPass). Then ctors, the constructors that
// configure those methods' classes. Then hitCallees, the application methods a
// hit hands the value to (expandHits). Then the application callers of the
// hits, each with its own chain — a caller is where the helper is applied to a
// value. Then every other non-trivial method breadth-first, then the trivial
// ones. The root is never emitted. At most maxNodes ids are returned.
func prioritize(nodes map[string]*calleeNode, order []string, callers map[string][]string, ctors, hitCallees []string, maxNodes int) []string {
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
	// A hit's delegates are emitted right after the hit itself, not in a block
	// of their own: the handler actionValidate hands a style tag to must ride
	// in with actionValidate, before a wide scanner's other sanitizer-named
	// siblings exhaust the budget.
	delegates := map[string][]string{}
	for _, id := range hitCallees {
		p := nodes[id].parent
		delegates[p] = append(delegates[p], id)
	}
	for _, id := range hitPass(nodes, order) {
		emit(id)
		for _, d := range delegates[id] {
			emit(d)
		}
	}
	for _, id := range ctors {
		emit(id)
	}
	for _, id := range hitCallees {
		emit(id)
	}
	for _, id := range order {
		if n := nodes[id]; n.trivial || !sanitizerName(n.name) {
			continue
		}
		for _, c := range callers[id] {
			if !nodes[c].trivial {
				for _, p := range chainTo(nodes, c) {
					emit(p)
				}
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

// hitPass lists, in breadth-first order, every non-trivial sanitizer-named
// method preceded by its chain from the root, without repeats.
func hitPass(nodes map[string]*calleeNode, order []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, id := range order {
		if n := nodes[id]; n.trivial || !sanitizerName(n.name) {
			continue
		}
		for _, p := range chainTo(nodes, id) {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

// chainTo returns the non-trivial callers on the shortest discovered path from
// the root to id (root excluded), then id itself.
func chainTo(nodes map[string]*calleeNode, id string) []string {
	path := []string{}
	for p := nodes[id].parent; p != ""; p = nodes[p].parent {
		if !nodes[p].trivial && nodes[p].depth > 0 {
			path = append(path, p)
		}
	}
	slices.Reverse(path)
	return append(path, id)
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
