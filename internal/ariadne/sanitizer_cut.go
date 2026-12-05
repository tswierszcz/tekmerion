package ariadne

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ErrNoGraphDatasets is returned when a bundle directory does not carry full
// schema-verified graph datasets (for example a synthetic metadata-only test
// fixture).
var ErrNoGraphDatasets = errors.New("bundle has no graph datasets")

// DeclaredCall is one static call site declared by a graph node.
type DeclaredCall struct {
	DeclaredClass string
	DeclaredName  string
}

// CallGraph is a read-only projection of a hash-verified Ariadne bundle's
// call graph: directed call edges (from -> to), declared calls per caller node,
// and indexed root nodes.
type CallGraph struct {
	Edges map[string][]string
	Calls map[string][]DeclaredCall
	Roots map[string]bool
}

// LoadVerifiedGraph loads and hash-verifies a frozen Ariadne bundle's graph
// datasets and returns its CallGraph projection. It returns ErrNoGraphDatasets
// when the bundle directory does not carry a real Ariadne bundle schema or
// datasets (for example a synthetic metadata-only test fixture).
func LoadVerifiedGraph(dir, analysisID string) (*CallGraph, error) {
	rawM, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoGraphDatasets
		}
		return nil, err
	}
	var head struct {
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(rawM, &head); err != nil {
		return nil, fmt.Errorf("bundle manifest: %w", err)
	}
	if head.SchemaVersion == "" {
		return nil, ErrNoGraphDatasets
	}
	b, err := LoadBundle(dir)
	if err != nil {
		return nil, err
	}
	if analysisID != "" && b.AnalysisID != analysisID {
		return nil, fmt.Errorf("bundle analysis_id %q does not match %q", b.AnalysisID, analysisID)
	}
	if sha256Of(b.RawIdentity) != b.AnalysisID {
		return nil, fmt.Errorf("bundle identity hash mismatch")
	}
	var identity struct {
		Datasets []bundleDataset `json:"datasets"`
	}
	if err := json.Unmarshal(b.RawIdentity, &identity); err != nil {
		return nil, err
	}
	if len(identity.Datasets) == 0 {
		return nil, ErrNoGraphDatasets
	}
	vb, err := verifiedDatasets(dir, b.AnalysisID, identity.Datasets)
	if err != nil {
		return nil, err
	}
	g := &CallGraph{
		Edges: map[string][]string{},
		Calls: map[string][]DeclaredCall{},
		Roots: map[string]bool{},
	}
	for id := range vb.roots {
		if s, ok := id.(string); ok && s != "" {
			g.Roots[s] = true
		}
	}
	for _, r := range vb.records {
		switch r["record_type"] {
		case "edge":
			from, _ := r["from"].(string)
			to, _ := r["to"].(string)
			if from != "" && to != "" {
				g.Edges[from] = append(g.Edges[from], to)
			}
		case "call":
			site := object(r["site"])
			caller, _ := site["caller_node_id"].(string)
			cls, _ := r["declared_class"].(string)
			name, _ := r["declared_name"].(string)
			if caller != "" && cls != "" && name != "" {
				g.Calls[caller] = append(g.Calls[caller], DeclaredCall{DeclaredClass: cls, DeclaredName: name})
			}
		}
	}
	for from := range g.Edges {
		sort.Strings(g.Edges[from])
	}
	return g, nil
}

// CallMatcher matches a declared call by class prefix and method names.
type CallMatcher struct {
	DeclaredClassPrefix string
	Methods             []string
}

// MatchingCallers returns every caller node that declares at least one call
// matching any selector in matchers.
func (g *CallGraph) MatchingCallers(matchers []CallMatcher) map[string]bool {
	out := map[string]bool{}
	if g == nil || len(matchers) == 0 {
		return out
	}
	for caller, calls := range g.Calls {
		for _, c := range calls {
			if matchDeclaredCall(c, matchers) {
				out[caller] = true
				break
			}
		}
	}
	return out
}

func matchDeclaredCall(c DeclaredCall, matchers []CallMatcher) bool {
	for _, m := range matchers {
		if m.DeclaredClassPrefix == "" || !strings.HasPrefix(c.DeclaredClass, m.DeclaredClassPrefix) {
			continue
		}
		for _, name := range m.Methods {
			if c.DeclaredName == name {
				return true
			}
		}
	}
	return false
}

// ReachableWithout performs a vertex-cut reachability search from each root in
// roots to any node in sinks while excluding all vertices in excluded. A root
// is present in the returned map iff there exists at least one path from root
// to a sink that avoids every excluded vertex (including root itself).
func (g *CallGraph) ReachableWithout(roots []string, sinks, excluded map[string]bool) map[string]bool {
	reached := map[string]bool{}
	if g == nil || len(roots) == 0 || len(sinks) == 0 {
		return reached
	}
	for _, root := range roots {
		if root == "" || excluded[root] {
			continue
		}
		if sinks[root] {
			reached[root] = true
			continue
		}
		visited := map[string]bool{root: true}
		queue := []string{root}
		found := false
		for len(queue) > 0 && !found {
			cur := queue[0]
			queue = queue[1:]
			for _, next := range g.Edges[cur] {
				if excluded[next] || visited[next] {
					continue
				}
				if sinks[next] {
					found = true
					break
				}
				visited[next] = true
				queue = append(queue, next)
			}
		}
		if found {
			reached[root] = true
		}
	}
	return reached
}

// SanitizerCutRoots returns the subset of effectRoots whose paths to sinks are
// completely disconnected once sanitizer-calling vertices are removed from the
// graph (OW-3 vertex cut). When no sanitizer vertices exist, returns an empty
// map. A cut root is a ranking signal only and never a proof of safety.
func (g *CallGraph) SanitizerCutRoots(effectRoots []string, sinks, sanitizers map[string]bool) map[string]bool {
	cut := map[string]bool{}
	if g == nil || len(effectRoots) == 0 || len(sinks) == 0 || len(sanitizers) == 0 {
		return cut
	}
	unguarded := g.ReachableWithout(effectRoots, sinks, sanitizers)
	for _, root := range effectRoots {
		if !unguarded[root] {
			cut[root] = true
		}
	}
	return cut
}
