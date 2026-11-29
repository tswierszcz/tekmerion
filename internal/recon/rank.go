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

// effectCalls are the JDK operations through which a file-confinement
// violation takes effect: creating, writing, renaming, deleting a file or
// changing its permissions or times. A plain java.io.File constructor or a
// read is not listed; it names or inspects a path without changing anything.
// The list is property-level, not tied to any target library.
var effectCalls = []CallSet{
	{"java.io.File", []string{"createNewFile", "delete", "mkdir", "mkdirs", "renameTo", "setExecutable", "setLastModified", "setReadOnly", "setReadable", "setWritable"}},
	{"java.io.FileOutputStream", []string{"<init>"}},
	{"java.io.FileWriter", []string{"<init>"}},
	{"java.io.RandomAccessFile", []string{"<init>"}},
	{"java.nio.file.Files", []string{"copy", "createDirectories", "createDirectory", "createFile", "createLink", "createSymbolicLink", "delete", "deleteIfExists", "move", "newBufferedWriter", "newByteChannel", "newOutputStream", "setAttribute", "setLastModifiedTime", "setOwner", "setPosixFilePermissions", "write", "writeString"}},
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

const (
	// effectGap explains the order of entries when no source is declared.
	effectGap = "API entries are ordered by the shortest static call path, found by Ariadne reachability from the indexed roots, to a method that creates, writes, renames or deletes a file or changes its permissions through java.io or java.nio.file; entries without such a path follow in identity order. No lower-trust source call is declared in research_scope, so no entry is excluded. The order only chooses which entries enter the bounded context; it is not evidence of a defect, and a missing path is not evidence of safety"
	// sourceGap explains selection when lower-trust sources are declared.
	sourceGap = "Only API entries from which Ariadne reachability finds both a static call path to a declared lower-trust source call (research_scope.lower_trust_sources) and one to a method that creates, writes, renames or deletes a file or changes its permissions through java.io or java.nio.file enter the context, ordered by the sum of both shortest path lengths, then by identity. The two paths are found separately; they do not show that source data reaches the effect. Other entries remain deferred units; a missing path is not evidence of safety"
	// outsideReason is the coverage reason of an entry the source filter excludes.
	outsideReason = "no static path from this entry to both a declared lower-trust source and a filesystem effect"
)

// querier runs bounded Ariadne queries and records each exchange as Recon
// evidence.
type querier struct {
	ctx context.Context
	s   *state.Store
	q   ariadne.Querier
	c   *Context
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

// pathDistances maps each API root node that statically reaches a call in
// sets to the node count of its shortest witness path (1 when the root itself
// makes the call). label names requests and gaps.
func (a querier) pathDistances(label string, sets []CallSet) (map[string]int, error) {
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
	distances := map[string]int{}
	if len(callers) == 0 {
		a.c.Gaps = append(a.c.Gaps, "no "+label+" call was found in the bundle")
		return distances, nil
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
	for _, raw := range records {
		var n struct {
			ID     string `json:"node_id"`
			Method *struct {
				MethodID string `json:"method_id"`
			} `json:"method"`
		}
		if err := jsonx.Decode(raw, &n, true); err != nil {
			return nil, err
		}
		if n.Method != nil && n.Method.MethodID != "" && callers[n.ID] {
			targets = append(targets, target{n.ID, n.Method.MethodID})
		}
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
				d := len(e.Path.Nodes)
				if d == 0 || e.Root == "" {
					continue
				}
				if old, ok := distances[e.Root]; !ok || d < old {
					distances[e.Root] = d
				}
			}
		}
	}
	if incomplete {
		a.c.Gaps = append(a.c.Gaps, label+" reachability was incomplete or truncated for some targets; some entries may be missing paths they have")
	}
	return distances, nil
}

// selectEntries records each entry's shortest effect and source paths and
// orders entries for the bounded context. Without declared sources (sources
// nil) it orders by effect path, then identity. With sources it marks entries
// lacking either path as outside and orders the rest by the sum of both
// paths, then effect path, then identity, with outside entries last.
func selectEntries(entries []Entry, effect, sources map[string]int) {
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
	}
	key := func(e Entry) (bool, int, int) {
		if sources != nil {
			return e.outside, e.EffectPathNodes + e.SourcePathNodes, e.EffectPathNodes
		}
		return e.EffectPathNodes == 0, e.EffectPathNodes, 0
	}
	sort.SliceStable(entries, func(i, j int) bool {
		oi, si, ei := key(entries[i])
		oj, sj, ej := key(entries[j])
		if oi != oj {
			return !oi
		}
		if si != sj {
			return si < sj
		}
		if ei != ej {
			return ei < ej
		}
		return entries[i].ID < entries[j].ID
	})
}
