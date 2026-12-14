package recon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/tswierszcz/tekmerion/internal/ariadne"
	"github.com/tswierszcz/tekmerion/internal/jsonx"
	"github.com/tswierszcz/tekmerion/internal/manifest"
	"github.com/tswierszcz/tekmerion/internal/prepare"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
	"github.com/tswierszcz/tekmerion/internal/state"
)

type Limits struct {
	MaxEntries int `json:"max_entries"`
	MaxPages   int `json:"max_pages_per_operation"`
	MaxBytes   int `json:"max_context_bytes"`
	Lines      int `json:"max_excerpt_lines"`
	// ScanEntries > 0 turns on whole-library scan planning (scanplan.go):
	// at most this many routed entries become planned units, beyond the
	// Recon model context, ScanPerSink per effect sink, plus ScanUnrouted
	// exploration entries. Zero keeps the classic context-bounded plan.
	ScanEntries  int `json:"max_scan_entries,omitempty"`
	ScanPerSink  int `json:"scan_entries_per_sink,omitempty"`
	ScanUnrouted int `json:"scan_exploration_entries,omitempty"`
}

func DefaultLimits() Limits {
	return Limits{MaxEntries: 16, MaxPages: 4, MaxBytes: 64 << 10, Lines: 80}
}
func (l Limits) Validate() error {
	if l.MaxEntries < 1 || l.MaxEntries > 128 || l.MaxPages < 1 || l.MaxPages > 16 || l.MaxBytes < 4096 || l.MaxBytes > 1<<20 || l.Lines < 1 || l.Lines > 200 {
		return fmt.Errorf("invalid bounded Recon context limits")
	}
	if l.ScanEntries < 0 || l.ScanEntries > 4096 || l.ScanUnrouted < 0 || l.ScanUnrouted > 128 || l.ScanPerSink < 0 || l.ScanPerSink > 64 {
		return fmt.Errorf("invalid Recon scan plan limits")
	}
	if l.ScanEntries == 0 && (l.ScanPerSink != 0 || l.ScanUnrouted != 0) {
		return fmt.Errorf("scan plan limits need -scan-entries")
	}
	if l.ScanEntries > 0 && l.ScanPerSink == 0 {
		return fmt.Errorf("-scan-entries needs -scan-per-sink of at least 1")
	}
	return nil
}

// contextBytes is the serialized size the -max-context-bytes cap bounds: the
// model-facing source and API context. It excludes the Ariadne query audit log
// (Evidence / ariadne_evidence), which is provenance, not context the model
// reasons over — contextIdentity already leaves it out of the context's
// identity. On a wide unit explored with -callees the audit log dwarfs the
// source context (a per-query record, three SHA-256s each, for every bounded
// graph query — over a thousand on Spring Data JPA), so counting it would let
// the audit trail, not the source and API evidence, decide the cap and could
// abort collection whose actual model context is well within budget. Evidence
// stays in the stored and model-sent context for audit; it is only never
// counted against, or allowed to crowd out, the evidence the cap is for.
func contextBytes(c Context) int {
	c.Evidence = nil
	raw, _ := json.Marshal(c)
	return len(raw)
}

type Inventory struct {
	Context Context
	Entries []Entry
}
type node struct {
	ID     string `json:"node_id"`
	Kind   string `json:"node_kind"`
	Method *struct {
		sourceindex.Method
		InstanceID string `json:"instance_id"`
	} `json:"method"`
	Source *sourceindex.AriadneSource `json:"source"`
}

// Build queries frozen graph facts through the strict adapter and saves every
// exchanged document. Only selected, hash-verified excerpts enter model context.
func Build(ctx context.Context, s *state.Store, verified *prepare.Verified, q ariadne.Querier, limits Limits, callees bool) (*Inventory, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	r := verified.Run
	if r.Analysis == nil || r.Analysis.Roots != "api" {
		return nil, fmt.Errorf("Recon requires a prepared Ariadne bundle with api roots")
	}
	property, err := selectProperty(verified.Project.Property)
	if err != nil {
		return nil, err
	}
	scenario, _ := json.Marshal(verified.Project.Scenario)
	c := Context{Schema: ContextSchema, Property: property.ID, Repository: r.Source.Repository, Revision: r.Source.Commit, PreparedSHA: hash(verified.RawManifest), SourceSHA: r.Source.TreeSHA256, AppSHA: r.Artifacts.App.SHA256, AnalysisID: r.Analysis.AnalysisID, ScenarioSHA: hash(scenario), CatalogueSHA: hash(catalogue), PromptSHA: hash([]byte(prompt)), Entries: []Entry{}, Excerpts: []Excerpt{}, Calls: []json.RawMessage{}, Declarations: []string{}, Evidence: []QueryEvidence{}, Gaps: []string{}, NegativeSpace: append([]string{}, property.NegativeSpace...)}
	c.Gaps = append(c.Gaps, verified.Gaps...)
	if len(verified.Project.ThreatModel) > 4000 {
		return nil, fmt.Errorf("declared threat model exceeds the Recon fact cap")
	}
	if len(verified.Project.ThreatModel) > 0 && string(verified.Project.ThreatModel) != "null" {
		c.Declarations = append(c.Declarations, declarations(verified.Project.ThreatModel)...)
	} else {
		c.Gaps = append(c.Gaps, "user threat model is unspecified; no attacker authority is established")
	}
	a := querier{ctx: ctx, s: s, q: q, c: &c, callees: callees, app: func(m sourceindex.Method) bool { return verified.Index.HasClass(m.Class) }, calleeCache: map[string][]string{}, edgeCache: map[string][]string{}}
	records := map[string][]json.RawMessage{}
	roots, err := a.discover("entries", "entries", nil, inventoryRecords, inventoryPages)
	if err != nil {
		return nil, err
	}
	records["entries"] = roots
	rootIDs := []string{}
	for _, raw := range roots {
		var root struct {
			NodeID string `json:"node_id"`
		}
		if err := jsonx.Decode(raw, &root, true); err != nil {
			return nil, err
		}
		rootIDs = append(rootIDs, root.NodeID)
	}
	if len(rootIDs) > 0 {
		if records["methods"], err = a.discover("methods", "methods", map[string]any{"node_ids": rootIDs}, inventoryRecords, inventoryPages); err != nil {
			return nil, err
		}
	}
	if records["calls"], err = a.discover("calls", "calls", nil, 128, limits.MaxPages); err != nil {
		return nil, err
	}
	scope, err := researchScope(verified.Project.ResearchScope)
	if err != nil {
		return nil, err
	}
	effect, err := a.rootPaths(WitnessEffect, property.EffectNoun, property.EffectCalls)
	if err != nil {
		return nil, err
	}
	var sources map[string][][]string
	if len(scope.LowerTrustSources) > 0 {
		if sources, err = a.rootPaths(WitnessSource, "declared lower-trust source", scope.LowerTrustSources); err != nil {
			return nil, err
		}
		c.Gaps = append(c.Gaps, property.sourceGap())
	} else {
		c.Gaps = append(c.Gaps, property.effectGap())
	}
	nodes := map[string]node{}
	for _, raw := range records["methods"] {
		var n node
		if err := jsonx.Decode(raw, &n, true); err != nil {
			return nil, err
		}
		if _, exists := nodes[n.ID]; exists {
			return nil, fmt.Errorf("duplicate method node across discovery pages")
		}
		nodes[n.ID] = n
	}
	appArtifacts := map[string]string{}
	for _, f := range append([]manifest.File{r.Artifacts.App}, r.Artifacts.Deps...) {
		appArtifacts[f.Path] = f.SHA256
	}
	inventory := map[string]*Entry{}
	for _, raw := range records["entries"] {
		var root struct {
			NodeID string `json:"node_id"`
		}
		if err := jsonx.Decode(raw, &root, true); err != nil {
			return nil, err
		}
		n, ok := nodes[root.NodeID]
		if !ok || n.Method == nil {
			c.Gaps = append(c.Gaps, "API root lacks a method in bounded discovery: "+root.NodeID)
			continue
		}
		m := n.Method.Method
		id := stable(c.Repository, methodKey(m))
		if existing := inventory[id]; existing != nil {
			if existing.Method != m || existing.InstanceID != n.Method.InstanceID {
				return nil, fmt.Errorf("canonical API identity collision")
			}
			existing.RootNodes = append(existing.RootNodes, root.NodeID)
			continue
		}
		entry := &Entry{ID: id, Method: m, InstanceID: n.Method.InstanceID, RootNodes: []string{root.NodeID}, Subsystem: m.Class}
		if split := strings.LastIndexByte(m.Class, '.'); split >= 0 {
			entry.Subsystem = m.Class[:split]
		}
		location := verified.Index.Resolve(m, n.Source)
		if m.ClassSHA256 != "" && appArtifacts[location.Artifact] != "" && location.Binding == sourceindex.BindingBuildVerified && location.Path != nil && location.SourceSHA256 != nil && location.LineStart != nil && location.LineEnd != nil && len(location.Conflicts) == 0 {
			entry.Source = &Citation{Path: *location.Path, SHA: *location.SourceSHA256, Start: *location.LineStart, End: *location.LineEnd}
			entry.ArtifactSHA = appArtifacts[location.Artifact]
		} else {
			entry.SelectionReason = "exact source binding unavailable or conflicting"
		}
		inventory[id] = entry
	}
	entries := []Entry{}
	for _, entry := range inventory {
		sort.Strings(entry.RootNodes)
		entries = append(entries, *entry)
	}
	sanitizerCut, err := sanitizerCutForBundle(verified.Work+"/bundle", c.AnalysisID, property, effect)
	if err != nil {
		return nil, fmt.Errorf("sanitizer vertex cut: %w", err)
	}
	effectDist := distances(effect)
	delegationTargets := a.delegationTargets(entries, effectDist)
	selectEntries(entries, effectDist, distances(sources), sanitizerCut, delegationTargets)
	cutCount := 0
	for _, e := range entries {
		if e.SanitizerCut {
			cutCount++
		}
	}
	if cutCount > 0 {
		c.Gaps = append(c.Gaps, property.sanitizerCutGap(cutCount))
	}
	delegationCount := 0
	for _, e := range entries {
		if e.DelegationTarget {
			delegationCount++
		}
	}
	if delegationCount > 0 {
		c.Gaps = append(c.Gaps, fmt.Sprintf("delegation-target ranking (-callees): %d API entry(s) with no effect path of their own were found in the bounded callee closure of an effect-reaching entry (an internal method a delegating public entry forwards to) and ranked above effect-less entries that share their position, so a sink behind a delegating entry is a huntable unit; graph callees only, not evidence that the method runs or that data flows into it", delegationCount))
	}
	for i := range entries {
		entry := entries[i]
		if entry.outside {
			entries[i].SelectionReason = property.outsideReason()
			continue
		}
		if len(c.Entries) >= limits.MaxEntries {
			entries[i].SelectionReason = "entry context limit"
			c.DeferredCount++
			continue
		}
		var excerpt *Excerpt
		var sourceBytes []byte
		if entry.Source != nil {
			raw, err := prepare.ReadFile(verified.Work+"/src", entry.Source.Path, 2<<20)
			if err != nil {
				return nil, err
			}
			if hash(raw) != entry.Source.SHA || !utf8.Valid(raw) {
				return nil, fmt.Errorf("source excerpt changed or is not UTF-8")
			}
			sourceBytes = raw
			lines := strings.Split(string(raw), "\n")
			start, end := max(1, entry.Source.Start-min(8, limits.Lines/4)), entry.Source.End
			if start < 1 || end < start || end > len(lines) {
				return nil, fmt.Errorf("indexed source range is outside its file")
			}
			end = min(end, start+limits.Lines-1)
			excerpt = &Excerpt{Kind: "method", Citation: Citation{Path: entry.Source.Path, SHA: entry.Source.SHA, Start: start, End: end}, Text: strings.Join(lines[start-1:end], "\n")}
		}
		beforeEntries, beforeExcerpts := len(c.Entries), len(c.Excerpts)
		c.Entries = append(c.Entries, entry)
		if excerpt != nil {
			c.Excerpts = append(c.Excerpts, *excerpt)
		}
		if contextBytes(c) > limits.MaxBytes-2048 {
			c.Entries = c.Entries[:beforeEntries]
			c.Excerpts = c.Excerpts[:beforeExcerpts]
			entries[i].SelectionReason = "context byte limit"
			c.DeferredCount++
			continue
		}
		if sourceBytes != nil {
			if _, err := s.Put(ctx, sourceBytes, "text/x-java"); err != nil {
				return nil, err
			}
		}
	}
	witnessed := c.Entries
	if limits.ScanEntries > 0 {
		sinkMethod := map[string]string{}
		if nodes := sinkNodes(entries, effect); len(nodes) > 0 {
			records, err := a.discover("methods", "scan-sink-methods", map[string]any{"node_ids": nodes}, inventoryRecords, inventoryPages)
			if err != nil {
				return nil, err
			}
			for _, raw := range records {
				var n node
				if err := jsonx.Decode(raw, &n, true); err != nil {
					return nil, err
				}
				if n.Method != nil {
					sinkMethod[n.ID] = methodKey(n.Method.Method)
				}
			}
		}
		planScan(entries, effect, limits, sinkMethod)
		witnessed = append([]Entry(nil), c.Entries...)
		inContext := map[string]bool{}
		for _, e := range c.Entries {
			inContext[e.ID] = true
		}
		planned, routed, sinks := 0, 0, map[string]bool{}
		for _, e := range entries {
			if e.Scan.Tier == ScanTierRouted {
				routed++
				sinks[e.Scan.Sink] = true
			}
			if e.Scan.Planned {
				planned++
				if !inContext[e.ID] {
					witnessed = append(witnessed, e)
				}
			}
		}
		c.Gaps = append(c.Gaps, fmt.Sprintf("whole-library scan plan: %d of %d API entries are in the scan plan (%d have a static call path to the property's effect calls, grouped into %d effect sinks, at most %d entries per sink and %d in all; plus at most %d without such a path); plan entries outside this context are added as planned units that Recon did not assess, and every entry of this context stays planned; graph paths rank entries and are not evidence of a flow", planned, len(entries), routed, len(sinks), limits.ScanPerSink, limits.ScanEntries, limits.ScanUnrouted))
	}
	if err := a.addWitnesses(entries, witnessed, effect, sources); err != nil {
		return nil, err
	}
	// Retain relevant bounded calls as graph facts, without implying a complete
	// source-to-sink trace or claiming a security effect.
	classes := map[string]bool{}
	for _, entry := range c.Entries {
		classes[entry.Method.Class] = true
	}
	for _, raw := range records["calls"] {
		var call struct {
			DeclaredClass string `json:"declared_class"`
		}
		if err := jsonx.Decode(raw, &call, true); err != nil {
			return nil, err
		}
		if !classes[call.DeclaredClass] && call.DeclaredClass != "java.nio.file.Files" && call.DeclaredClass != "java.nio.file.Path" && call.DeclaredClass != "java.io.File" {
			continue
		}
		c.Calls = append(c.Calls, raw)
		if contextBytes(c) > limits.MaxBytes-1024 {
			c.Calls = c.Calls[:len(c.Calls)-1]
			c.Gaps = append(c.Gaps, "call context deferred after byte limit")
			break
		}
	}
	if err := addDocuments(ctx, s, verified, &c, limits); err != nil {
		return nil, err
	}
	// Retain frozen bundle metadata; full graph datasets/binaries remain in
	// the prepared directory under their recorded hashes.
	if raw, err := prepare.ReadFile(verified.Work, "bundle/identity.json", 16<<20); err != nil {
		return nil, err
	} else {
		if _, err := s.Put(ctx, raw, "application/json"); err != nil {
			return nil, err
		}
		var identity struct {
			Coverage struct {
				Limits []string `json:"limits"`
			} `json:"coverage"`
			FixedPoint struct {
				State   string   `json:"state"`
				Reasons []string `json:"reasons"`
			} `json:"fixed_point"`
		}
		if err := jsonx.Decode(raw, &identity, true); err != nil {
			return nil, err
		}
		for _, limit := range identity.Coverage.Limits {
			c.Gaps = append(c.Gaps, "Ariadne coverage: "+limit)
		}
		if identity.FixedPoint.State != "" && identity.FixedPoint.State != "converged" {
			c.Gaps = append(c.Gaps, "Ariadne fixed point is not converged")
		}
	}
	c.Gaps = append(c.Gaps, "full bytecode/bundle datasets remain in the prepared work directory; only selected source/query evidence is copied", "static API discovery does not establish runtime behavior or deployment authority")
	checked, err := prepare.Verify(verified.Work)
	if err != nil {
		return nil, err
	}
	if hash(checked.RawManifest) != c.PreparedSHA {
		return nil, fmt.Errorf("preparation changed during Recon context collection")
	}
	if c.DeferredCount > 0 {
		c.Gaps = append(c.Gaps, "known API entries deferred by context limits")
	}
	if len(entries) == 0 {
		c.Gaps = append(c.Gaps, "no concrete API methods were resolved; absence is not a safety conclusion")
	}
	c.Identity = contextIdentity(c)
	if contextBytes(c) > limits.MaxBytes {
		return nil, fmt.Errorf("Recon metadata exceeds context cap")
	}
	// Save the verified preparation and index as immutable evidence as well.
	bundleManifest, err := prepare.ReadFile(verified.Work, "bundle/manifest.json", 2<<20)
	if err != nil {
		return nil, err
	}
	if _, err := s.Put(ctx, bundleManifest, "application/json"); err != nil {
		return nil, err
	}
	for _, raw := range [][]byte{verified.RawManifest, verified.RawIndex, catalogue, []byte(prompt)} {
		if _, err := s.Put(ctx, raw, "application/json"); err != nil {
			return nil, err
		}
	}
	return &Inventory{Context: c, Entries: entries}, nil
}

// addWitnesses resolves the witness paths of each entry selected into the
// model context and attaches them to its inventory entry, which becomes the
// unit payload Hunt reads. The Recon model context is left unchanged.
func (a querier) addWitnesses(inventory, selected []Entry, effect, sources map[string][][]string) error {
	chosen := map[string]bool{}
	for _, e := range selected {
		chosen[e.ID] = true
	}
	type pick struct {
		source, effect [][]string
		callees        []string
	}
	picks := map[int]pick{}
	ids := map[string]bool{}
	producers := 0
	for i, e := range inventory {
		if !chosen[e.ID] {
			continue
		}
		s, f := witnessPaths(e.RootNodes, effect, sources)
		// Bounded callee closure from each root method brings cross-class
		// argument-assembly and sanitizer helpers into the witness. Opt-in
		// (-callees): it issues extra Ariadne queries, so the default Recon
		// stays query-minimal and deterministic.
		var callees []string
		if a.callees {
			seen := map[string]bool{}
			// Value producers beside the effect call come first: the
			// entry's closure spends its budget near the entry.
			for _, id := range a.effectProducers(e.RootNodes, f) {
				if !seen[id] {
					seen[id] = true
					callees = append(callees, id)
					producers++
				}
			}
			for _, root := range e.RootNodes {
				for _, id := range a.calleeEmitted(root) {
					if !seen[id] && len(callees) < calleeMaxNodes {
						seen[id] = true
						callees = append(callees, id)
					}
				}
			}
		}
		picks[i] = pick{source: s, effect: f, callees: callees}
		for _, p := range append(s, f...) {
			for _, id := range p {
				ids[id] = true
			}
		}
		for _, id := range callees {
			ids[id] = true
		}
	}
	if len(ids) == 0 {
		return nil
	}
	nodeIDs := make([]string, 0, len(ids))
	for id := range ids {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)
	records, err := a.discover("methods", "witness-methods", map[string]any{"node_ids": nodeIDs}, inventoryRecords, inventoryPages)
	if err != nil {
		return err
	}
	methods := map[string]WitnessMethod{}
	for _, raw := range records {
		var n node
		if err := jsonx.Decode(raw, &n, true); err != nil {
			return err
		}
		if n.Method != nil && ids[n.ID] {
			methods[n.ID] = WitnessMethod{Method: n.Method.Method, InstanceID: n.Method.InstanceID}
		}
	}
	unresolved := false
	resolve := func(kind string, paths [][]string) []WitnessPath {
		out := []WitnessPath{}
		for _, p := range paths {
			w := WitnessPath{Kind: kind, Methods: []WitnessMethod{}}
			for _, id := range p {
				if m, ok := methods[id]; ok {
					w.Methods = append(w.Methods, m)
				} else {
					w.Unresolved++
				}
			}
			unresolved = unresolved || w.Unresolved > 0
			out = append(out, w)
		}
		return out
	}
	for i, p := range picks {
		w := append(resolve(WitnessSource, p.source), resolve(WitnessEffect, p.effect)...)
		// The callee closure is one path of resolved cross-class methods.
		cw := WitnessPath{Kind: WitnessCallee, Methods: []WitnessMethod{}}
		for _, id := range p.callees {
			if m, ok := methods[id]; ok {
				cw.Methods = append(cw.Methods, m)
			} else {
				cw.Unresolved++
			}
		}
		if len(cw.Methods) > 0 || cw.Unresolved > 0 {
			unresolved = unresolved || cw.Unresolved > 0
			w = append(w, cw)
		}
		inventory[i].Witness = w
	}
	if a.callees && len(picks) > 0 {
		a.c.Gaps = append(a.c.Gaps, fmt.Sprintf("unit witness paths include a bounded callee closure from the entry (Ariadne callees over application methods, at most %d hops and %d explored methods, %d kept): methods whose names suggest quoting, escaping, normalisation or validation come first with the call chain to them and their callers, then the non-trivial constructors of those methods' classes (receiver configuration such as quote delimiters; at most %d classes, %d each), then the application methods those sanitiser-named methods delegate to (at most %d hits expanded, %d callees kept, for the handler a dispatch hands the value to), then other non-trivial methods breadth-first; graph callees and a naming heuristic only, not evidence that data flows through them, that they run, or that they sanitise anything", calleeMaxDepth, calleeMaxVisit, calleeMaxNodes, ctorMaxClasses, ctorMaxPerClass, hitCalleeMaxHits, hitCalleeMaxNodes))
	}
	if producers > 0 {
		a.c.Gaps = append(a.c.Gaps, fmt.Sprintf("unit callee closures start with %d effect-path value producer(s): application methods called by a method on the unit's effect witness paths (at most %d path methods, nearest the effect first; at most %d kept per unit) that are not on those paths, take arguments and return a value, such as a helper that builds the text an effect call consumes; a call-graph and signature heuristic only, not evidence that the returned value reaches the effect", producers, producerMaxPathMethods, producerMaxNodes))
	}
	if unresolved {
		a.c.Gaps = append(a.c.Gaps, "some witness path nodes have no method record; they are left out of unit witness paths")
	}
	return nil
}

// declarations splits a declared threat model into individually quotable
// statements, because Hunt accepts a user_declared fact only when its text
// equals one declaration exactly. A JSON string is one statement; an array of
// strings or an object whose values are all strings yields one statement per
// value, in document order (object keys only label the values). Any other
// shape, or an empty value, is kept verbatim as a single declaration.
func declarations(raw json.RawMessage) []string {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil && len(list) > 0 && !slices.Contains(list, "") {
		return list
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err == nil && t == json.Delim('{') {
		values := []string{}
		for d.More() {
			if _, err := d.Token(); err != nil {
				return []string{string(raw)}
			}
			t, err := d.Token()
			v, ok := t.(string)
			if err != nil || !ok || v == "" {
				return []string{string(raw)}
			}
			values = append(values, v)
		}
		if len(values) > 0 {
			return values
		}
	}
	return []string{string(raw)}
}
