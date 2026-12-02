package recon

import (
	"slices"
	"testing"
)

// calleeGraph builds the closure's bookkeeping from (id, name, depth, parent,
// trivial) rows in breadth-first order, plus caller edges.
func calleeGraph(rows []calleeNode, edges map[string][]string) (map[string]*calleeNode, []string, map[string][]string) {
	nodes := map[string]*calleeNode{"root": {id: "root"}}
	order := []string{}
	for i := range rows {
		r := rows[i]
		nodes[r.id] = &r
		order = append(order, r.id)
	}
	return nodes, order, edges
}

// TestPrioritizeSanitizerChainFirst models the plexus-utils 3.0.15
// Commandline.execute closure: the quoting helper sits five hops deep behind
// accessors, and a plain breadth-first cut keeps only the shallow methods.
func TestPrioritizeSanitizerChainFirst(t *testing.T) {
	nodes, order, callers := calleeGraph([]calleeNode{
		{id: "getWorkingDirectory", name: "getWorkingDirectory", depth: 1, parent: "root", trivial: true},
		{id: "getEnvironmentVariables", name: "getEnvironmentVariables", depth: 1, parent: "root"},
		{id: "getShellCommandline", name: "getShellCommandline", depth: 1, parent: "root"},
		{id: "exceptionInit", name: "<init>", depth: 1, parent: "root", trivial: true},
		{id: "addSystemEnvironment", name: "addSystemEnvironment", depth: 2, parent: "getEnvironmentVariables"},
		{id: "Shell.getShellCommandLine", name: "getShellCommandLine", depth: 2, parent: "getShellCommandline"},
		{id: "getArguments", name: "getArguments", depth: 2, parent: "getShellCommandline"},
		{id: "getSystemEnvVars", name: "getSystemEnvVars", depth: 3, parent: "addSystemEnvironment"},
		{id: "Shell.getCommandLine", name: "getCommandLine", depth: 3, parent: "Shell.getShellCommandLine"},
		{id: "Os.isFamily", name: "isFamily", depth: 3, parent: "getArguments"},
		{id: "getRawCommandLine", name: "getRawCommandLine", depth: 4, parent: "Shell.getCommandLine"},
		{id: "isQuotedArgumentsEnabled", name: "isQuotedArgumentsEnabled", depth: 5, parent: "getRawCommandLine", trivial: true},
		{id: "quoteAndEscape", name: "quoteAndEscape", depth: 5, parent: "getRawCommandLine"},
	}, map[string][]string{"quoteAndEscape": {"getRawCommandLine"}})

	got := prioritize(nodes, order, callers, nil, 16)
	want := []string{"getShellCommandline", "Shell.getShellCommandLine", "Shell.getCommandLine", "getRawCommandLine", "quoteAndEscape"}
	if !slices.Equal(got[:len(want)], want) {
		t.Fatalf("sanitizer chain not first: %v", got)
	}
	// Then the other non-trivial methods breadth-first, then trivial ones.
	if i, j := slices.Index(got, "getEnvironmentVariables"), slices.Index(got, "getWorkingDirectory"); i < 0 || j < 0 || i > j {
		t.Fatalf("non-trivial methods must precede trivial ones: %v", got)
	}
	if slices.Contains(got, "root") {
		t.Fatal("root emitted")
	}
	// A small budget keeps the chain, not the shallow accessors.
	if got := prioritize(nodes, order, callers, nil, 5); !slices.Equal(got, want) {
		t.Fatalf("budget 5 = %v, want %v", got, want)
	}
}

// TestPrioritizeNoHintIsBreadthFirst: without a sanitizer-named method the
// order is plain breadth-first over non-trivial methods, trivial ones last.
func TestPrioritizeNoHintIsBreadthFirst(t *testing.T) {
	nodes, order, callers := calleeGraph([]calleeNode{
		{id: "a", name: "a", depth: 1, parent: "root"},
		{id: "b", name: "getB", depth: 1, parent: "root", trivial: true},
		{id: "c", name: "c", depth: 2, parent: "a"},
	}, nil)
	if got := prioritize(nodes, order, callers, nil, 16); !slices.Equal(got, []string{"a", "c", "b"}) {
		t.Fatalf("got %v", got)
	}
}

// TestPrioritizeHitsBeforeCallers: every sanitizer-named method (with its
// chain) precedes the callers of any of them, and accessor names never count
// as hints.
func TestPrioritizeHitsBeforeCallers(t *testing.T) {
	nodes, order, callers := calleeGraph([]calleeNode{
		{id: "getExecutable", name: "getExecutable", depth: 1, parent: "root"},
		{id: "setValidFamilies", name: "setValidFamilies", depth: 1, parent: "root"},
		{id: "unifyQuotes", name: "unifyQuotes", depth: 2, parent: "getExecutable"},
		{id: "getExecutionPreamble", name: "getExecutionPreamble", depth: 2, parent: "getExecutable"},
		{id: "quoteAndEscape", name: "quoteAndEscape", depth: 3, parent: "unifyQuotes"},
	}, map[string][]string{"unifyQuotes": {"getExecutable", "getExecutionPreamble"}})
	got := prioritize(nodes, order, callers, nil, 16)
	want := []string{"getExecutable", "unifyQuotes", "quoteAndEscape", "getExecutionPreamble", "setValidFamilies"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for name, hit := range map[string]bool{"getEscapeChars": false, "setValidFamilies": false, "quoteAndEscape": true, "validatePath": true, "isValid": true, "get": false} {
		if sanitizerName(name) != hit {
			t.Errorf("sanitizerName(%q) = %v", name, !hit)
		}
	}
}

// TestPrioritizeConstructorsAfterHits: receiver constructors follow the
// sanitizer chains and precede the hits' callers and the rest.
func TestPrioritizeConstructorsAfterHits(t *testing.T) {
	nodes, order, callers := calleeGraph([]calleeNode{
		{id: "getExecutable", name: "getExecutable", depth: 1, parent: "root"},
		{id: "other", name: "other", depth: 1, parent: "root"},
		{id: "unifyQuotes", name: "unifyQuotes", depth: 2, parent: "getExecutable"},
		{id: "preamble", name: "getExecutionPreamble", depth: 2, parent: "other"},
	}, map[string][]string{"unifyQuotes": {"getExecutable", "preamble"}})
	nodes["BourneShell.<init>"] = &calleeNode{id: "BourneShell.<init>", name: "<init>", depth: 1}
	got := prioritize(nodes, order, callers, []string{"BourneShell.<init>"}, 16)
	want := []string{"getExecutable", "unifyQuotes", "BourneShell.<init>", "other", "preamble"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
