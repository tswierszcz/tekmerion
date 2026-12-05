package ariadne

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

type graphDatasetRecord struct {
	RecordType    string `json:"record_type"`
	From          string `json:"from"`
	To            string `json:"to"`
	DeclaredClass string `json:"declared_class"`
	DeclaredName  string `json:"declared_name"`
	NodeID        string `json:"node_id"`
	Method        *struct {
		Class      string `json:"class"`
		Name       string `json:"name"`
		Descriptor string `json:"descriptor"`
	} `json:"method"`
	Site *struct {
		CallerNodeID string `json:"caller_node_id"`
	} `json:"site"`
}

func loadVerifiedIdentityDatasets(dir, analysisID string) (*verifiedBundle, []bundleDataset, error) {
	rawM, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, ErrNoGraphDatasets
		}
		return nil, nil, err
	}
	var head struct {
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(rawM, &head); err != nil {
		return nil, nil, fmt.Errorf("bundle manifest: %w", err)
	}
	if head.SchemaVersion == "" {
		return nil, nil, ErrNoGraphDatasets
	}
	b, err := LoadBundle(dir)
	if err != nil {
		return nil, nil, err
	}
	if analysisID != "" && b.AnalysisID != analysisID {
		return nil, nil, fmt.Errorf("bundle analysis_id %q does not match %q", b.AnalysisID, analysisID)
	}
	if sha256Of(b.RawIdentity) != b.AnalysisID {
		return nil, nil, fmt.Errorf("bundle identity hash mismatch")
	}
	var identity struct {
		Datasets []bundleDataset `json:"datasets"`
	}
	if err := json.Unmarshal(b.RawIdentity, &identity); err != nil {
		return nil, nil, err
	}
	if len(identity.Datasets) == 0 {
		return nil, nil, ErrNoGraphDatasets
	}
	vb, err := verifiedDatasets(dir, b.AnalysisID, identity.Datasets)
	if err != nil {
		return nil, nil, err
	}
	return vb, identity.Datasets, nil
}

func streamDatasetRecords(dir, rel string, fn func(graphDatasetRecord)) error {
	f, err := openBundleMember(dir, rel)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 256*1024)
	for {
		line, readErr := br.ReadBytes('\n')
		if len(line) == 0 && readErr == io.EOF {
			break
		}
		if readErr != nil && readErr != io.EOF {
			return readErr
		}
		var rec graphDatasetRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return err
		}
		fn(rec)
		if readErr == io.EOF {
			break
		}
	}
	return nil
}

// LoadVerifiedGraph loads and hash-verifies a frozen Ariadne bundle's graph
// datasets and returns its CallGraph projection. It returns ErrNoGraphDatasets
// when the bundle directory does not carry a real Ariadne bundle schema or
// datasets (for example a synthetic metadata-only test fixture).
func LoadVerifiedGraph(dir, analysisID string) (*CallGraph, error) {
	vb, datasets, err := loadVerifiedIdentityDatasets(dir, analysisID)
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
	for _, ds := range datasets {
		if err := streamDatasetRecords(dir, ds.Path, func(r graphDatasetRecord) {
			switch r.RecordType {
			case "edge":
				if r.From != "" && r.To != "" {
					g.Edges[r.From] = append(g.Edges[r.From], r.To)
				}
			case "call":
				if r.Site != nil && r.Site.CallerNodeID != "" && r.DeclaredClass != "" && r.DeclaredName != "" {
					g.Calls[r.Site.CallerNodeID] = append(g.Calls[r.Site.CallerNodeID], DeclaredCall{
						DeclaredClass: r.DeclaredClass,
						DeclaredName:  r.DeclaredName,
					})
				}
			}
		}); err != nil {
			return nil, err
		}
	}
	for from := range g.Edges {
		sort.Strings(g.Edges[from])
	}
	return g, nil
}

// SanitizerCutForBundle computes the OW-3 sanitizer vertex cut directly by
// streaming the hash-verified bundle datasets without retaining all calls or
// edges in heap. When no sanitizer-calling vertices exist in the bundle, it
// skips streaming edges entirely.
func SanitizerCutForBundle(dir, analysisID string, sinkMatchers, sanitizerMatchers []CallMatcher, effectRoots []string) (map[string]bool, error) {
	if len(effectRoots) == 0 || len(sinkMatchers) == 0 || len(sanitizerMatchers) == 0 {
		return map[string]bool{}, nil
	}
	_, datasets, err := loadVerifiedIdentityDatasets(dir, analysisID)
	if err != nil {
		return nil, err
	}
	sinks := map[string]bool{}
	sanitizers := map[string]bool{}
	edgeDatasets := make([]string, 0, len(datasets))
	for _, ds := range datasets {
		hasEdge := false
		if err := streamDatasetRecords(dir, ds.Path, func(r graphDatasetRecord) {
			switch r.RecordType {
			case "edge":
				hasEdge = true
			case "call":
				if r.Site == nil || r.Site.CallerNodeID == "" || r.DeclaredClass == "" || r.DeclaredName == "" {
					return
				}
				c := DeclaredCall{DeclaredClass: r.DeclaredClass, DeclaredName: r.DeclaredName}
				if matchDeclaredCall(c, sinkMatchers) {
					sinks[r.Site.CallerNodeID] = true
				}
				if matchDeclaredCall(c, sanitizerMatchers) {
					sanitizers[r.Site.CallerNodeID] = true
				}
			}
		}); err != nil {
			return nil, err
		}
		if hasEdge {
			edgeDatasets = append(edgeDatasets, ds.Path)
		}
	}
	if len(sinks) == 0 || len(sanitizers) == 0 {
		return map[string]bool{}, nil
	}
	rev := map[string][]string{}
	for _, rel := range edgeDatasets {
		if err := streamDatasetRecords(dir, rel, func(r graphDatasetRecord) {
			if r.RecordType == "edge" && r.From != "" && r.To != "" && !sanitizers[r.From] && !sanitizers[r.To] {
				rev[r.To] = append(rev[r.To], r.From)
			}
		}); err != nil {
			return nil, err
		}
	}
	unguarded := map[string]bool{}
	queue := make([]string, 0, len(sinks))
	for sink := range sinks {
		if !sanitizers[sink] {
			unguarded[sink] = true
			queue = append(queue, sink)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, prev := range rev[cur] {
			if !unguarded[prev] {
				unguarded[prev] = true
				queue = append(queue, prev)
			}
		}
	}
	cut := map[string]bool{}
	for _, root := range effectRoots {
		if !unguarded[root] {
			cut[root] = true
		}
	}
	return cut, nil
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
