package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/ariadne"
	"github.com/tswierszcz/tekmerion/internal/jsonx"
	"github.com/tswierszcz/tekmerion/internal/prepare"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
	"github.com/tswierszcz/tekmerion/internal/state"
)

// Inventory discovery (API roots and their methods) and path discovery are
// read to completion up to these caps, independent of the -max-pages limit
// that bounds the call facts copied into model context. Each Ariadne query
// reloads the bundle, so pages are large.
const (
	inventoryRecords = 1000
	inventoryPages   = 16
	// reachabilityBatch is the largest target batch Ariadne accepts.
	reachabilityBatch = 256
	// reachabilityEntries bounds the entries reported per target.
	reachabilityEntries = 1000
)

// CallSet names JDK or library calls by declared class prefix and method
// name. A call matches when its declared class starts with the prefix and its
// name is listed.
type CallSet struct {
	DeclaredClassPrefix string   `json:"declared_class_prefix"`
	Methods             []string `json:"methods"`
}

// ResearchScope is the part of the project's research_scope Recon reads.
// LowerTrustSources name the calls that return data from the lower-trust
// author of the declared threat model, for example an archive entry's name.
type ResearchScope struct {
	LowerTrustSources []CallSet `json:"lower_trust_sources"`
}

// researchScope parses the declared scope; an absent scope declares nothing.
func researchScope(raw json.RawMessage) (ResearchScope, error) {
	var scope ResearchScope
	if len(raw) == 0 || string(raw) == "null" {
		return scope, nil
	}
	if err := jsonx.Decode(raw, &scope, false); err != nil {
		return scope, fmt.Errorf("research_scope: %w", err)
	}
	for _, set := range scope.LowerTrustSources {
		if set.DeclaredClassPrefix == "" || len(set.Methods) == 0 || slices.Contains(set.Methods, "") {
			return scope, fmt.Errorf("research_scope: a lower-trust source needs a declared_class_prefix and method names")
		}
	}
	return scope, nil
}

// querier runs bounded Ariadne queries and records each exchange as Recon
// evidence.
type querier struct {
	ctx     context.Context
	s       *state.Store
	q       ariadne.Querier
	c       *Context
	callees bool
	// app reports whether a method belongs to the prepared application (its
	// class is in the source index); nil treats every method with bytecode
	// as application code.
	app func(sourceindex.Method) bool
	// calleeCache memoises a root node's prioritised callee closure, keyed by
	// root node id. The delegation-target pre-pass and the witness step both
	// take the closure of the effect-reaching entries, so the closure is
	// computed once per root. nil disables memoisation.
	calleeCache map[string][]string
	// edgeCache memoises a node's direct callees for the effect-path
	// producer pass, keyed by node id; nil disables memoisation.
	edgeCache map[string][]string
}

// ask sends one request and returns the raw bundle-validated response.
func (a querier) ask(body map[string]any) ([]byte, error) {
	op, _ := body["operation"].(string)
	body["schema_version"], body["analysis_id"] = ariadne.QuerySchema, a.c.AnalysisID
	request, _ := json.Marshal(body)
	art, err := a.s.Put(a.ctx, request, "application/json")
	if err != nil {
		return nil, err
	}
	result, queryErr := a.q.Query(a.ctx, request)
	evidence := QueryEvidence{Operation: op, RequestSHA: art.SHA}
	if result != nil {
		evidence.Outcome, evidence.Provenance, evidence.ValidationScope = result.Outcome, result.Provenance, result.ValidationScope
		if result.RawResponse != nil {
			art, err := a.s.Put(a.ctx, result.RawResponse, "application/json")
			if err != nil {
				return nil, err
			}
			evidence.ResponseSHA = art.SHA
		}
		if result.Dir != "" {
			raw, err := prepare.ReadFile(result.Dir, "attempt.json", 1<<20)
			if err != nil {
				return nil, err
			}
			art, err := a.s.Put(a.ctx, raw, "application/json")
			if err != nil {
				return nil, err
			}
			evidence.InvocationSHA = art.SHA
		}
		if len(result.Stderr) > 0 {
			if _, err := a.s.Put(a.ctx, result.Stderr, "text/plain"); err != nil {
				return nil, err
			}
		}
	}
	if queryErr != nil {
		evidence.Diagnostic = queryErr.Error()
		a.c.Evidence = append(a.c.Evidence, evidence)
		return nil, fmt.Errorf("unusable Ariadne %s evidence: %w", op, queryErr)
	}
	a.c.Evidence = append(a.c.Evidence, evidence)
	if result == nil || result.Outcome != ariadne.OutcomeResult || result.ValidationScope != "bundle" {
		return nil, fmt.Errorf("Recon needs bundle-validated %s evidence", op)
	}
	return result.RawResponse, nil
}

// discover pages through one discovery operation. label names the request
// ids and gaps; filters may be nil.
func (a querier) discover(op, label string, filters map[string]any, records, pages int) ([]json.RawMessage, error) {
	var out []json.RawMessage
	var cursor *string
	cursors := map[string]bool{}
	for page := 0; page < pages; page++ {
		body := map[string]any{"request_id": fmt.Sprintf("recon-%s-%d", label, page), "operation": op, "limits": map[string]int{"max_records": records}, "cursor": cursor}
		if filters != nil {
			body["filters"] = filters
		}
		raw, err := a.ask(body)
		if err != nil {
			return nil, err
		}
		var response struct {
			Records []json.RawMessage `json:"records"`
			Page    struct {
				Next      *string `json:"next_cursor"`
				Truncated bool    `json:"truncated"`
				Complete  bool    `json:"work_complete"`
			} `json:"page"`
		}
		if err := jsonx.Decode(raw, &response, true); err != nil {
			return nil, err
		}
		out = append(out, response.Records...)
		if !response.Page.Complete {
			a.c.Gaps = append(a.c.Gaps, label+" discovery stopped before work completed")
		}
		if response.Page.Next == nil {
			if response.Page.Truncated {
				a.c.Gaps = append(a.c.Gaps, label+" discovery truncated without a continuation")
			}
			break
		}
		if cursors[*response.Page.Next] {
			return nil, fmt.Errorf("Ariadne pagination repeated a cursor")
		}
		cursors[*response.Page.Next] = true
		cursor = response.Page.Next
		if page+1 == pages {
			a.c.Gaps = append(a.c.Gaps, label+" discovery deferred after page limit")
		}
	}
	return out, nil
}

// rootPaths maps each API root node that statically reaches a call in sets to
// the witness paths Ariadne reported from it, one per reached caller target;
// each path lists node IDs from the root to the method making the call. label
// names requests; noun names the call in the gap reported when none is found.
func (a querier) rootPaths(label, noun string, sets []CallSet) (map[string][][]string, error) {
	callers := map[string]bool{}
	for i, set := range sets {
		records, err := a.discover("calls", fmt.Sprintf("%s-calls-%d", label, i), map[string]any{"declared_class_prefix": set.DeclaredClassPrefix}, inventoryRecords, inventoryPages)
		if err != nil {
			return nil, err
		}
		for _, raw := range records {
			var call struct {
				Class string `json:"declared_class"`
				Name  string `json:"declared_name"`
				Site  struct {
					Caller string `json:"caller_node_id"`
				} `json:"site"`
			}
			if err := jsonx.Decode(raw, &call, true); err != nil {
				return nil, err
			}
			if strings.HasPrefix(call.Class, set.DeclaredClassPrefix) && slices.Contains(set.Methods, call.Name) && call.Site.Caller != "" {
				callers[call.Site.Caller] = true
			}
		}
	}
	paths := map[string][][]string{}
	if len(callers) == 0 {
		a.c.Gaps = append(a.c.Gaps, "no "+noun+" call was found in the bundle")
		return paths, nil
	}
	nodes := make([]string, 0, len(callers))
	for id := range callers {
		nodes = append(nodes, id)
	}
	sort.Strings(nodes)
	records, err := a.discover("methods", label+"-methods", map[string]any{"node_ids": nodes}, inventoryRecords, inventoryPages)
	if err != nil {
		return nil, err
	}
	type target struct {
		ID       string `json:"id"`
		MethodID string `json:"method_id"`
	}
	targets := []target{}
	appTargets := []target{}
	for _, raw := range records {
		var n struct {
			ID     string `json:"node_id"`
			Method *struct {
				MethodID string `json:"method_id"`
			} `json:"method"`
			Source *struct {
				SHA string `json:"source_sha256"`
			} `json:"source"`
		}
		if err := jsonx.Decode(raw, &n, true); err != nil {
			return nil, err
		}
		if n.Method != nil && n.Method.MethodID != "" && callers[n.ID] {
			t := target{n.ID, n.Method.MethodID}
			targets = append(targets, t)
			if n.Source != nil && n.Source.SHA != "" {
				appTargets = append(appTargets, t)
			}
		}
	}
	if len(appTargets) > 0 {
		targets = appTargets
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].ID < targets[j].ID })
	incomplete := false
	for start := 0; start < len(targets); start += reachabilityBatch {
		batch := targets[start:min(start+reachabilityBatch, len(targets))]
		raw, err := a.ask(map[string]any{"request_id": fmt.Sprintf("recon-%s-reach-%d", label, start/reachabilityBatch), "operation": "reachability", "roots": map[string]any{"selection": "indexed"}, "targets": batch, "limits": map[string]int{"max_entries": reachabilityEntries, "max_path_nodes": 128}})
		if err != nil {
			return nil, err
		}
		var response struct {
			Results []struct {
				TargetID  string `json:"target_id"`
				Truncated bool   `json:"entries_truncated"`
				Search    struct {
					State string `json:"state"`
				} `json:"search"`
				Entries []struct {
					Root string `json:"root_node_id"`
					Path struct {
						Nodes []string `json:"node_ids"`
					} `json:"path"`
				} `json:"entries"`
			} `json:"results"`
		}
		if err := jsonx.Decode(raw, &response, true); err != nil {
			return nil, err
		}
		if len(response.Results) != len(batch) {
			return nil, fmt.Errorf("Ariadne reachability answered %d of %d %s targets", len(response.Results), len(batch), label)
		}
		for i, result := range response.Results {
			if result.TargetID != batch[i].ID {
				return nil, fmt.Errorf("Ariadne reachability changed the %s target order", label)
			}
			if result.Truncated || (result.Search.State != "found" && result.Search.State != "not_found") {
				incomplete = true
			}
			for _, e := range result.Entries {
				if len(e.Path.Nodes) == 0 || e.Root == "" {
					continue
				}
				paths[e.Root] = append(paths[e.Root], e.Path.Nodes)
			}
		}
	}
	if incomplete {
		a.c.Gaps = append(a.c.Gaps, label+" reachability was incomplete or truncated for some targets; some entries may be missing paths they have")
	}
	return paths, nil
}

// distances maps each root to the node count of its shortest path (1 when
// the root itself makes the call).
func distances(paths map[string][][]string) map[string]int {
	if paths == nil {
		return nil
	}
	out := map[string]int{}
	for root, list := range paths {
		for _, p := range list {
			if old, ok := out[root]; !ok || len(p) < old {
				out[root] = len(p)
			}
		}
	}
	return out
}

// Witness path bounds per entry. Hunt admits at most 16 methods in total, so
// a handful of short paths is all it can use.
const (
	witnessSourcePaths = 2
	witnessEffectPaths = 4
)

// witnessPaths chooses the Ariadne paths that explain an entry's selection:
// up to witnessSourcePaths shortest paths to a lower-trust source call, then
// up to witnessEffectPaths paths to a property-effect call, preferring
// those that share the longest prefix with a chosen source path (the effect
// is reached through a method that also reaches the source), then shorter,
// then by node IDs. Paths come from all of the entry's root nodes.
func witnessPaths(roots []string, effect, sources map[string][][]string) (source, eff [][]string) {
	gather := func(m map[string][][]string) [][]string {
		var out [][]string
		for _, root := range roots {
			out = append(out, m[root]...)
		}
		return out
	}
	lexical := func(a, b []string) int { return slices.Compare(a, b) }
	source = gather(sources)
	sort.SliceStable(source, func(i, j int) bool {
		if len(source[i]) != len(source[j]) {
			return len(source[i]) < len(source[j])
		}
		return lexical(source[i], source[j]) < 0
	})
	source = slices.CompactFunc(source, slices.Equal)
	source = source[:min(len(source), witnessSourcePaths)]
	shared := func(p []string) int {
		best := 0
		for _, s := range source {
			n := 0
			for n < len(p) && n < len(s) && p[n] == s[n] {
				n++
			}
			best = max(best, n)
		}
		return best
	}
	eff = gather(effect)
	sort.SliceStable(eff, func(i, j int) bool {
		if si, sj := shared(eff[i]), shared(eff[j]); si != sj {
			return si > sj
		}
		if len(eff[i]) != len(eff[j]) {
			return len(eff[i]) < len(eff[j])
		}
		return lexical(eff[i], eff[j]) < 0
	})
	eff = slices.CompactFunc(eff, slices.Equal)
	eff = eff[:min(len(eff), witnessEffectPaths)]
	return source, eff
}

// selectEntries records each entry's shortest effect and source paths and
// orders entries for the bounded context. Without declared sources (sources
// nil) it orders by effect path, then identity. With sources it marks entries
// lacking either path as outside and orders the rest by the sum of both
// paths, then effect path, then identity, with outside entries last.
//
// When sanitizerCut (OW-3) marks roots whose paths to effect calls are all
// disconnected upon removing sanitizer-calling vertices, entries whose
// effect-reaching roots are all cut receive SanitizerCut=true and rank below
// unguarded entries. They are never excluded or marked safe.
//
// delegationTargets (opt-in -callees) maps the entries an effect-reaching entry
// delegates its work to (its callee closure) to a rank, lower meaning more
// prominent in the closure. Such an entry with no effect path of its own is
// marked DelegationTarget and, among the entries that share its ranking
// position (no effect/source path), ranks ahead of the effect-less accessors it
// would otherwise sort beside in identity order — by closure rank, then
// identity — so a sink behind a delegating public entry becomes a huntable
// unit. It never outranks an entry that has an effect or source path, and never
// rescues an entry the declared-source filter places outside.
func selectEntries(entries []Entry, effect, sources map[string]int, sanitizerCut map[string]bool, delegationTargets map[string]int) {
	shortest := func(roots []string, d map[string]int) int {
		best := 0
		for _, root := range roots {
			if v, ok := d[root]; ok && (best == 0 || v < best) {
				best = v
			}
		}
		return best
	}
	for i := range entries {
		entries[i].EffectPathNodes = shortest(entries[i].RootNodes, effect)
		if sources != nil {
			entries[i].SourcePathNodes = shortest(entries[i].RootNodes, sources)
			entries[i].outside = entries[i].EffectPathNodes == 0 || entries[i].SourcePathNodes == 0
		}
		_, isTarget := delegationTargets[entries[i].ID]
		entries[i].DelegationTarget = isTarget && entries[i].EffectPathNodes == 0
		entries[i].SanitizerCut = false
		if len(sanitizerCut) > 0 && entries[i].EffectPathNodes > 0 {
			allCut := true
			anyEffectRoot := false
			for _, root := range entries[i].RootNodes {
				if _, ok := effect[root]; ok {
					anyEffectRoot = true
					if !sanitizerCut[root] {
						allCut = false
						break
					}
				}
			}
			entries[i].SanitizerCut = anyEffectRoot && allCut
		}
	}
	key := func(e Entry) (bool, bool, int, int) {
		if sources != nil {
			return e.outside, e.SanitizerCut, e.EffectPathNodes + e.SourcePathNodes, e.EffectPathNodes
		}
		return e.EffectPathNodes == 0, e.SanitizerCut, e.EffectPathNodes, 0
	}
	sort.SliceStable(entries, func(i, j int) bool {
		oi, ci, si, ei := key(entries[i])
		oj, cj, sj, ej := key(entries[j])
		if oi != oj {
			return !oi
		}
		if ci != cj {
			return !ci
		}
		if si != sj {
			return si < sj
		}
		if ei != ej {
			return ei < ej
		}
		// Among entries that share a ranking position (typically the effect-less
		// ones), a delegation target — an internal method an effect-reaching
		// entry forwards to — ranks ahead of the accessors it would otherwise
		// sort beside in identity order, and targets order by closure rank
		// (how directly the delegator forwards to them), then identity.
		if ti, tj := entries[i].DelegationTarget, entries[j].DelegationTarget; ti != tj {
			return ti
		} else if ti && tj {
			if ri, rj := delegationTargets[entries[i].ID], delegationTargets[entries[j].ID]; ri != rj {
				return ri < rj
			}
		}
		return entries[i].ID < entries[j].ID
	})
}

// sanitizerCutForBundle evaluates the OW-3 vertex cut over the frozen,
// hash-verified Ariadne bundle graph: it finds all nodes calling property
// effect calls and all nodes calling property sanitizers, then checks which
// effect-reaching roots lose all paths to effect calls when sanitizer nodes
// are excluded. Synthetic bundles without graph datasets return nil, nil.
func sanitizerCutForBundle(bundleDir, analysisID string, property Property, effect map[string][][]string) (map[string]bool, error) {
	if len(property.Sanitizers) == 0 || len(effect) == 0 {
		return nil, nil
	}
	toMatchers := func(sets []CallSet) []ariadne.CallMatcher {
		out := make([]ariadne.CallMatcher, 0, len(sets))
		for _, s := range sets {
			out = append(out, ariadne.CallMatcher{DeclaredClassPrefix: s.DeclaredClassPrefix, Methods: s.Methods})
		}
		return out
	}
	effectRoots := make([]string, 0, len(effect))
	for root := range effect {
		effectRoots = append(effectRoots, root)
	}
	sort.Strings(effectRoots)
	cut, err := ariadne.SanitizerCutForBundle(bundleDir, analysisID, toMatchers(property.EffectCalls), toMatchers(property.Sanitizers), effectRoots)
	if err != nil {
		if err == ariadne.ErrNoGraphDatasets {
			return nil, nil
		}
		return nil, err
	}
	return cut, nil
}
