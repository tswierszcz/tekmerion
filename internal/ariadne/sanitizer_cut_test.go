package ariadne

import (
	"path/filepath"
	"testing"
)

func TestSanitizerVertexCut(t *testing.T) {
	// Graph:
	//   root-guarded   -> sanitizeHelper -> sink
	//   root-bypass    -> sanitizeHelper -> sink
	//                  -> rawHelper      -> sink
	//   root-self-safe (calls both sanitizer and sink itself)
	//   root-raw       -> sink
	g := &CallGraph{
		Edges: map[string][]string{
			"root-guarded":   {"sanitizeHelper"},
			"root-bypass":    {"sanitizeHelper", "rawHelper"},
			"sanitizeHelper": {"sink"},
			"rawHelper":      {"sink"},
			"root-raw":       {"sink"},
		},
		Calls: map[string][]DeclaredCall{
			"sink":           {{DeclaredClass: "java.nio.file.Files", DeclaredName: "write"}},
			"sanitizeHelper": {{DeclaredClass: "java.nio.file.Path", DeclaredName: "normalize"}},
			"root-self-safe": {
				{DeclaredClass: "java.nio.file.Path", DeclaredName: "toRealPath"},
				{DeclaredClass: "java.nio.file.Files", DeclaredName: "write"},
			},
		},
		Roots: map[string]bool{
			"root-guarded":   true,
			"root-bypass":    true,
			"root-self-safe": true,
			"root-raw":       true,
		},
	}

	sinks := g.MatchingCallers([]CallMatcher{{DeclaredClassPrefix: "java.nio.file.Files", Methods: []string{"write"}}})
	if !sinks["sink"] || !sinks["root-self-safe"] || len(sinks) != 2 {
		t.Fatalf("unexpected sinks: %v", sinks)
	}
	sanitizers := g.MatchingCallers([]CallMatcher{{DeclaredClassPrefix: "java.nio.file.Path", Methods: []string{"normalize", "toRealPath"}}})
	if !sanitizers["sanitizeHelper"] || !sanitizers["root-self-safe"] || len(sanitizers) != 2 {
		t.Fatalf("unexpected sanitizers: %v", sanitizers)
	}

	effectRoots := []string{"root-guarded", "root-bypass", "root-self-safe", "root-raw"}
	cut := g.SanitizerCutRoots(effectRoots, sinks, sanitizers)

	if !cut["root-guarded"] {
		t.Fatal("root-guarded should be cut (only path goes through sanitizeHelper)")
	}
	if !cut["root-self-safe"] {
		t.Fatal("root-self-safe should be cut (root itself calls a sanitizer)")
	}
	if cut["root-bypass"] {
		t.Fatal("root-bypass must NOT be cut: alternate unguarded path via rawHelper exists")
	}
	if cut["root-raw"] {
		t.Fatal("root-raw must NOT be cut: direct unguarded path to sink")
	}
}

func TestLoadVerifiedGraphFromContractFixture(t *testing.T) {
	dir := filepath.Join("..", "..", "contracts", "ariadne", "v1", "fixtures", "bundle")
	b, err := LoadBundle(dir)
	if err != nil {
		t.Fatalf("LoadBundle: %v", err)
	}
	g, err := LoadVerifiedGraph(dir, b.AnalysisID)
	if err != nil {
		t.Fatalf("LoadVerifiedGraph: %v", err)
	}
	if len(g.Roots) == 0 || len(g.Edges) == 0 {
		t.Fatalf("expected non-empty roots and edges in fixture bundle, got roots=%d edges=%d", len(g.Roots), len(g.Edges))
	}
	roots := make([]string, 0, len(g.Roots))
	for r := range g.Roots {
		roots = append(roots, r)
	}
	cut, err := SanitizerCutForBundle(dir, b.AnalysisID,
		[]CallMatcher{{DeclaredClassPrefix: "java.io.File", Methods: []string{"<init>"}}},
		[]CallMatcher{{DeclaredClassPrefix: "java.nio.file.Path", Methods: []string{"normalize"}}},
		roots,
	)
	if err != nil {
		t.Fatalf("SanitizerCutForBundle: %v", err)
	}
	if cut == nil {
		t.Fatal("expected non-nil cut map")
	}
}
