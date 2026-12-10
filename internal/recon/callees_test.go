package recon

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/ariadne"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
	"github.com/tswierszcz/tekmerion/internal/state"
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

	got := prioritize(nodes, order, callers, nil, nil, 16)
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
	if got := prioritize(nodes, order, callers, nil, nil, 5); !slices.Equal(got, want) {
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
	if got := prioritize(nodes, order, callers, nil, nil, 16); !slices.Equal(got, []string{"a", "c", "b"}) {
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
	got := prioritize(nodes, order, callers, nil, nil, 16)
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
	got := prioritize(nodes, order, callers, []string{"BourneShell.<init>"}, nil, 16)
	want := []string{"getExecutable", "unifyQuotes", "BourneShell.<init>", "other", "preamble"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// TestPrioritizeHitCalleesFollowTheirHit: the method a hit delegates to
// (expandHits surfaces it) is emitted right after that hit — before the
// constructors and the other hits' siblings — so a wide scanner's sanitizer
// surface cannot crowd it out of the budget. This is the AntiSamy shape, where
// the defective processStyleTag is a callee of the sanitizer-named
// actionValidate dispatch.
func TestPrioritizeHitCalleesFollowTheirHit(t *testing.T) {
	nodes, order, callers := calleeGraph([]calleeNode{
		{id: "actionFilter", name: "actionFilter", depth: 1, parent: "root"},
		{id: "actionValidate", name: "actionValidate", depth: 1, parent: "root"},
		{id: "other", name: "other", depth: 1, parent: "root"},
		{id: "processStyleTag", name: "processStyleTag", depth: 2, parent: "actionValidate"},
	}, nil)
	nodes["Tag.<init>"] = &calleeNode{id: "Tag.<init>", name: "<init>", depth: 1}
	got := prioritize(nodes, order, callers, []string{"Tag.<init>"}, []string{"processStyleTag"}, 16)
	want := []string{"actionFilter", "actionValidate", "processStyleTag", "Tag.<init>", "other"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	// A tight budget keeps the hit and its delegate over an unrelated hit.
	if got := prioritize(nodes, order, callers, nil, []string{"processStyleTag"}, 3); !slices.Equal(got, []string{"actionFilter", "actionValidate", "processStyleTag"}) {
		t.Fatalf("budget 3 = %v", got)
	}
}

// methodsQuerier answers every query with one fixed `methods` page.
type methodsQuerier struct{ page []byte }

func (m methodsQuerier) Query(context.Context, []byte) (*ariadne.Result, error) {
	return &ariadne.Result{Outcome: ariadne.OutcomeResult, ValidationScope: "bundle", RawResponse: m.page}, nil
}

// TestCalleeMethodsDependencyIsExternal: a dependency-jar method has bytecode
// (Ariadne body "bytecode") but no entry in the application's source index;
// the closure must treat it like a JDK method — neither expanded nor emitted —
// or library internals (slf4j, xerces in AntiSamy) fill the visit budget
// before the application's own deeper helpers are reached.
func TestCalleeMethodsDependencyIsExternal(t *testing.T) {
	page := []byte(`{"records":[
{"node_id":"n-app","node_kind":"method","body":"bytecode","method":{"class":"org.owasp.validator.html.scan.AntiSamyDOMScanner","name":"recursiveValidateTag","descriptor":"()V","class_sha256":"sha256:app","instance_id":"c-1"}},
{"node_id":"n-dep","node_kind":"method","body":"bytecode","method":{"class":"org.slf4j.helpers.Util","name":"safeGetBooleanSystemProperty","descriptor":"(Ljava/lang/String;)Z","class_sha256":"sha256:dep","instance_id":"c-2"}},
{"node_id":"n-jdk","node_kind":"method","body":"external","method":{"class":"java.lang.String","name":"trim","descriptor":"()Ljava/lang/String;","instance_id":"c-3"}}
],"page":{"next_cursor":null,"truncated":false,"work_complete":true}}`)
	s, err := state.Create(context.Background(), filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a := querier{ctx: context.Background(), s: s, q: methodsQuerier{page}, c: &Context{}, app: func(m sourceindex.Method) bool { return m.Class == "org.owasp.validator.html.scan.AntiSamyDOMScanner" }}
	got, err := a.calleeMethods("t", map[string]any{"node_ids": []string{"n-app", "n-dep", "n-jdk"}})
	if err != nil {
		t.Fatal(err)
	}
	if got["n-app"].external || !got["n-dep"].external || !got["n-jdk"].external {
		t.Fatalf("external flags: app=%v dep=%v jdk=%v", got["n-app"].external, got["n-dep"].external, got["n-jdk"].external)
	}
	a.app = nil
	if got, err = a.calleeMethods("t", map[string]any{"node_ids": []string{"n-dep"}}); err != nil || got["n-dep"].external {
		t.Fatalf("without an index a bytecode method stays application code: %v %v", got["n-dep"], err)
	}
}

// graphQuerier answers `callees` from a fixed edge map and every other
// query (method resolution) with one fixed `methods` page.
type graphQuerier struct {
	edges   map[string][]string
	methods []byte
	asked   *[]string
}

func (g graphQuerier) Query(_ context.Context, request []byte) (*ariadne.Result, error) {
	var req struct {
		Operation string `json:"operation"`
		NodeID    string `json:"node_id"`
	}
	if err := json.Unmarshal(request, &req); err != nil {
		return nil, err
	}
	raw := g.methods
	if req.Operation == "callees" {
		*g.asked = append(*g.asked, req.NodeID)
		recs := []map[string]string{}
		for _, to := range g.edges[req.NodeID] {
			recs = append(recs, map[string]string{"to": to})
		}
		raw, _ = json.Marshal(map[string]any{"records": recs, "page": map[string]any{"next_cursor": nil, "truncated": false, "work_complete": true}})
	}
	return &ariadne.Result{Outcome: ariadne.OutcomeResult, ValidationScope: "bundle", RawResponse: raw}, nil
}

// TestEffectProducersSpringDataSort models Spring Data JPA 1.10.2: the effect
// witness runs createCountQuery → NamedQuery.doCreateCountQuery →
// AbstractJpaQuery.createQuery → AbstractStringBasedJpaQuery.doCreateQuery →
// NativeJpaQuery.createJpaQuery, and doCreateQuery hands
// QueryUtils.applySorting(query, sort, alias) to createJpaQuery. applySorting is
// off the path, so only the producer pass brings it in; accessors, void
// helpers, constructors, path methods and library methods stay out, and the
// helper beside the effect comes before helpers near the entry.
func TestEffectProducersSpringDataSort(t *testing.T) {
	page := []byte(`{"records":[
{"node_id":"n-sort","node_kind":"method","body":"bytecode","method":{"class":"org.springframework.data.jpa.repository.query.QueryUtils","name":"applySorting","descriptor":"(Ljava/lang/String;Lorg/springframework/data/domain/Sort;Ljava/lang/String;)Ljava/lang/String;","class_sha256":"sha256:a","instance_id":"c-1"},"source":{"path":"Q.java","sha256":"sha256:q","line_start":215,"line_end":237}},
{"node_id":"n-getq","node_kind":"method","body":"bytecode","method":{"class":"org.springframework.data.jpa.repository.query.AbstractStringBasedJpaQuery","name":"getQuery","descriptor":"()Lorg/springframework/data/jpa/repository/query/StringQuery;","class_sha256":"sha256:a","instance_id":"c-1"},"source":{"path":"A.java","sha256":"sha256:q","line_start":90,"line_end":92}},
{"node_id":"n-hints","node_kind":"method","body":"bytecode","method":{"class":"org.springframework.data.jpa.repository.query.AbstractJpaQuery","name":"applyHints","descriptor":"(Ljavax/persistence/Query;Lorg/springframework/data/jpa/repository/query/JpaQueryMethod;)V","class_sha256":"sha256:a","instance_id":"c-1"},"source":{"path":"A.java","sha256":"sha256:q","line_start":100,"line_end":110}},
{"node_id":"n-count","node_kind":"method","body":"bytecode","method":{"class":"org.springframework.data.jpa.repository.query.QueryUtils","name":"createCountQueryFor","descriptor":"(Ljava/lang/String;)Ljava/lang/String;","class_sha256":"sha256:a","instance_id":"c-1"},"source":{"path":"Q.java","sha256":"sha256:q","line_start":300,"line_end":330}},
{"node_id":"n-init","node_kind":"method","body":"bytecode","method":{"class":"org.springframework.data.jpa.repository.query.StringQuery","name":"<init>","descriptor":"(Ljava/lang/String;)V","class_sha256":"sha256:a","instance_id":"c-1"},"source":{"path":"S.java","sha256":"sha256:q","line_start":10,"line_end":30}},
{"node_id":"n-trim","node_kind":"method","body":"bytecode","method":{"class":"org.springframework.data.jpa.repository.query.NativeJpaQuery","name":"normalise","descriptor":"(Ljava/lang/String;)Ljava/lang/String;","class_sha256":"sha256:a","instance_id":"c-1"},"source":{"path":"N.java","sha256":"sha256:q","line_start":40,"line_end":50}},
{"node_id":"p-native","node_kind":"method","body":"bytecode","method":{"class":"org.springframework.data.jpa.repository.query.NativeJpaQuery","name":"createJpaQuery","descriptor":"(Ljava/lang/String;)Ljavax/persistence/Query;","class_sha256":"sha256:a","instance_id":"c-1"},"source":{"path":"N.java","sha256":"sha256:q","line_start":60,"line_end":70}},
{"node_id":"n-lib","node_kind":"method","body":"bytecode","method":{"class":"org.springframework.util.StringUtils","name":"hasText","descriptor":"(Ljava/lang/String;)Z","class_sha256":"sha256:b","instance_id":"c-2"}}
],"page":{"next_cursor":null,"truncated":false,"work_complete":true}}`)
	edges := map[string][]string{
		"p-named":  {"n-count", "p-create"},
		"p-doq":    {"n-getq", "n-sort", "p-native", "n-hints", "n-init", "n-lib"},
		"p-native": {"n-lib", "n-trim"},
	}
	s, err := state.Create(context.Background(), filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	asked := []string{}
	a := querier{ctx: context.Background(), s: s, q: graphQuerier{edges: edges, methods: page, asked: &asked}, c: &Context{}, edgeCache: map[string][]string{},
		app: func(m sourceindex.Method) bool { return m.Class != "org.springframework.util.StringUtils" }}
	effect := [][]string{{"root", "p-named", "p-create", "p-doq", "p-native"}}
	got := a.effectProducers([]string{"root"}, effect)
	// n-trim is called nearest the effect, but applySorting's String return
	// is the parameter type of createJpaQuery, the next call on the path, so
	// it leads; the rest keep path order (nearest the effect first).
	if want := []string{"n-sort", "n-trim", "n-count"}; !slices.Equal(got, want) {
		t.Fatalf("producers %v, want %v", got, want)
	}
	// Nearest the effect first: the last path method is queried first.
	if len(asked) == 0 || asked[0] != "p-native" {
		t.Fatalf("query order %v", asked)
	}
	// Memoised per node: a second unit sharing the path asks only for its
	// own root.
	n := len(asked)
	a.effectProducers([]string{"root2"}, [][]string{{"root2", "p-doq", "p-native"}})
	if !slices.Equal(asked[n:], []string{"root2"}) {
		t.Fatalf("callees re-queried: %v", asked[n:])
	}
	if a.effectProducers([]string{"root"}, nil) != nil {
		t.Fatal("no effect path must give no producers")
	}
}

// TestEffectProducersSecondHop models the Spring Data JPA 1.10.2 wall the
// first hop left: applySorting (the kept first-hop producer) itself calls
// QueryUtils.getOrderClause — the method that appends the unchecked order
// property, the injection point — plus toJpaOrder and toExpressionRecursively.
// The second hop brings in at most producerSecondHopPerNode of a first-hop
// producer's own producer-shaped callees, after the first-hop producers, and
// skips the void helper, on-path methods and the first-hop producer itself.
func TestEffectProducersSecondHop(t *testing.T) {
	page := []byte(`{"records":[
{"node_id":"n-sort","node_kind":"method","body":"bytecode","method":{"class":"org.springframework.data.jpa.repository.query.QueryUtils","name":"applySorting","descriptor":"(Ljava/lang/String;Lorg/springframework/data/domain/Sort;Ljava/lang/String;)Ljava/lang/String;","class_sha256":"sha256:a","instance_id":"c-1"},"source":{"path":"Q.java","sha256":"sha256:q","line_start":215,"line_end":237}},
{"node_id":"p-native","node_kind":"method","body":"bytecode","method":{"class":"org.springframework.data.jpa.repository.query.NativeJpaQuery","name":"createJpaQuery","descriptor":"(Ljava/lang/String;)Ljavax/persistence/Query;","class_sha256":"sha256:a","instance_id":"c-1"},"source":{"path":"N.java","sha256":"sha256:q","line_start":60,"line_end":70}},
{"node_id":"p-order","node_kind":"method","body":"bytecode","method":{"class":"org.springframework.data.jpa.repository.query.QueryUtils","name":"getOrderClause","descriptor":"(Lorg/springframework/data/domain/Sort;Ljava/lang/String;)Ljava/lang/String;","class_sha256":"sha256:a","instance_id":"c-1"},"source":{"path":"Q.java","sha256":"sha256:q","line_start":260,"line_end":290}},
{"node_id":"p-jpaorder","node_kind":"method","body":"bytecode","method":{"class":"org.springframework.data.jpa.repository.query.QueryUtils","name":"toJpaOrder","descriptor":"(Lorg/springframework/data/domain/Sort$Order;Ljava/lang/String;)Ljava/lang/String;","class_sha256":"sha256:a","instance_id":"c-1"},"source":{"path":"Q.java","sha256":"sha256:q","line_start":292,"line_end":310}},
{"node_id":"p-expr","node_kind":"method","body":"bytecode","method":{"class":"org.springframework.data.jpa.repository.query.QueryUtils","name":"toExpressionRecursively","descriptor":"(Ljava/lang/String;)Ljava/lang/String;","class_sha256":"sha256:a","instance_id":"c-1"},"source":{"path":"Q.java","sha256":"sha256:q","line_start":312,"line_end":330}},
{"node_id":"n-void","node_kind":"method","body":"bytecode","method":{"class":"org.springframework.data.jpa.repository.query.QueryUtils","name":"assertSort","descriptor":"(Lorg/springframework/data/domain/Sort;)V","class_sha256":"sha256:a","instance_id":"c-1"},"source":{"path":"Q.java","sha256":"sha256:q","line_start":340,"line_end":350}}
],"page":{"next_cursor":null,"truncated":false,"work_complete":true}}`)
	edges := map[string][]string{
		"p-doq":  {"n-sort", "p-native"},
		"n-sort": {"n-void", "p-order", "p-jpaorder", "p-expr"},
	}
	s, err := state.Create(context.Background(), filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	asked := []string{}
	a := querier{ctx: context.Background(), s: s, q: graphQuerier{edges: edges, methods: page, asked: &asked}, c: &Context{}, edgeCache: map[string][]string{},
		app: func(sourceindex.Method) bool { return true }}
	effect := [][]string{{"root", "p-doq", "p-native"}}
	got := a.effectProducers([]string{"root"}, effect)
	// n-sort first (the first-hop producer, its String return feeds
	// createJpaQuery), then two of its producer-shaped callees in callee
	// order (producerSecondHopPerNode = 2). The void helper is dropped, and
	// p-expr falls past the per-node cap.
	if want := []string{"n-sort", "p-order", "p-jpaorder"}; !slices.Equal(got, want) {
		t.Fatalf("producers %v, want %v", got, want)
	}
	// The first-hop producer's callees are queried exactly once (the second
	// hop goes through the memoised directCallees).
	nSort := 0
	for _, id := range asked {
		if id == "n-sort" {
			nSort++
		}
	}
	if nSort != 1 {
		t.Fatalf("n-sort callees queried %d times, want 1 (asked %v)", nSort, asked)
	}
}

func TestProducerShape(t *testing.T) {
	for _, c := range []struct {
		m    calleeMethod
		want bool
	}{
		{calleeMethod{name: "applySorting", descriptor: "(Ljava/lang/String;)Ljava/lang/String;"}, true},
		{calleeMethod{name: "toArray", descriptor: "(I)[B"}, true},
		{calleeMethod{name: "getQuery", descriptor: "()Ljava/lang/String;"}, false},
		{calleeMethod{name: "bind", descriptor: "(Ljava/lang/Object;)V"}, false},
		{calleeMethod{name: "<init>", descriptor: "(Ljava/lang/String;)V"}, false},
		{calleeMethod{name: "build", descriptor: "(I)I", trivial: true}, false},
		{calleeMethod{name: "build", descriptor: "(I)I", external: true}, false},
		{calleeMethod{name: "build", descriptor: ""}, false},
	} {
		if got := producerShape(c.m); got != c.want {
			t.Errorf("producerShape(%s%s) = %v", c.m.name, c.m.descriptor, got)
		}
	}
}

func TestDescriptorTypes(t *testing.T) {
	params, ret := descriptorTypes("(Ljava/lang/String;[[IJLorg/x/Sort;Z)[Ljava/lang/String;")
	if !slices.Equal(params, []string{"Ljava/lang/String;", "[[I", "J", "Lorg/x/Sort;", "Z"}) || ret != "[Ljava/lang/String;" {
		t.Fatalf("params %v ret %q", params, ret)
	}
	for _, bad := range []string{"", "V", "(Ljava/lang/String", "([", "(I"} {
		if p, r := descriptorTypes(bad); p != nil || r != "" {
			t.Errorf("descriptorTypes(%q) = %v %q", bad, p, r)
		}
	}
}
