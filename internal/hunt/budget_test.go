package hunt

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/manifest"
	"github.com/tswierszcz/tekmerion/internal/prepare"
	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
	"github.com/tswierszcz/tekmerion/internal/state"
)

// buildClassContext writes one source file holding a single class whose entry
// method is the first line, builds a Verified over it, and returns the Hunt
// context for that entry. Each method's body is the caller-supplied source, so
// the test controls the textual reference traversal orderByReferences follows.
func buildClassContext(t *testing.T, class string, methods [][2]string) Context {
	t.Helper()
	work := t.TempDir()
	lines := []string{"package p;", "class " + class + " {"}
	for _, m := range methods {
		lines = append(lines, "  "+m[1])
	}
	lines = append(lines, "}")
	rel := filepath.Join("p", class+".java")
	full := filepath.Join(work, "src", rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	raw := []byte(strings.Join(lines, "\n"))
	if err := os.WriteFile(full, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	src := hash(raw)
	index := &sourceindex.Index{}
	var entry sourceindex.Method
	for i, m := range methods {
		p, s, ls, le := rel, src, 3+i, 3+i
		index.Entries = append(index.Entries, sourceindex.Entry{Artifact: "app.jar", Class: "p." + class, ClassSHA256: "sha-" + class, Name: m[0], Descriptor: "()V", Path: &p, LineStart: &ls, LineEnd: &le, SourceSHA256: &s, Binding: sourceindex.BindingBuildVerified})
		if i == 0 {
			entry = sourceindex.Method{Class: "p." + class, Name: m[0], Descriptor: "()V", ClassSHA256: "sha-" + class}
		}
	}
	v := &prepare.Verified{Work: work, Index: index, Run: &manifest.Run{Artifacts: manifest.Artifacts{App: manifest.File{Path: "app.jar", SHA256: "sha-app"}}}}
	s, err := state.Create(context.Background(), filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	e := recon.Entry{ID: "e", Method: entry, InstanceID: "app", ArtifactSHA: "sha-app"}
	c, err := buildContext(context.Background(), s, v, recon.Context{}, defaultProperty(t), recon.Output{Gaps: []string{}}, state.CoverageSeed{ID: "unit"}, recon.UnitPayload{Entry: e})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func names(c Context) []string {
	out := []string{}
	for _, m := range c.Methods {
		out = append(out, m.Method.Name)
	}
	return out
}

// TestNarrowClassBudgetUnchanged: a class that fits the base method budget
// contributes all of its methods and no truncation gap, so narrow units keep
// their exact context.
func TestNarrowClassBudgetUnchanged(t *testing.T) {
	methods := [][2]string{{"scan", "void scan() { a(); }"}, {"a", "void a() { b(); }"}, {"b", "void b() { }"}}
	for i := range 7 {
		methods = append(methods, [2]string{fmt.Sprintf("s%d", i), fmt.Sprintf("void s%d() { }", i)})
	}
	c := buildClassContext(t, "Narrow", methods) // 10 methods, under baseMethodBudget
	if len(c.Methods) != len(methods) {
		t.Fatalf("narrow class should contribute every method: got %d of %d (%v)", len(c.Methods), len(methods), names(c))
	}
	if slices.Contains(c.Gaps, "Hunt method limit reached") {
		t.Fatalf("narrow class must not report a method limit: %v", c.Gaps)
	}
	if names(c)[0] != "scan" {
		t.Fatalf("entry method must come first: %v", names(c))
	}
}

// TestWideClassReachesDeepSink: a wide class whose sink sits past the base
// budget by reference depth. The breadth of direct callees would fill a flat
// 16-method window before the traversal reaches the sink; the adaptive budget
// grows with the class and admits it.
func TestWideClassReachesDeepSink(t *testing.T) {
	// scan references 20 shallow siblings plus gate(); gate() references sink().
	// BFS visits the 20 siblings and gate at depth 1, so sink lands past the
	// first 16 methods but within the class's own size.
	refs := "void scan() { gate();"
	methods := [][2]string{}
	for i := range 20 {
		refs += fmt.Sprintf(" s%d();", i)
		methods = append(methods, [2]string{fmt.Sprintf("s%d", i), fmt.Sprintf("void s%d() { }", i)})
	}
	refs += " }"
	methods = append([][2]string{{"scan", refs}, {"gate", "void gate() { sink(); }"}, {"sink", "void sink() { }"}}, methods...)
	c := buildClassContext(t, "Wide", methods) // 23 methods
	if len(c.Methods) <= baseMethodBudget {
		t.Fatalf("wide class budget should exceed the base budget: got %d", len(c.Methods))
	}
	if !slices.Contains(names(c), "sink") {
		t.Fatalf("deep sink method missing from wide-class context: %v", names(c))
	}
	// The sink is only reachable through gate, so gate is in context too.
	if !slices.Contains(names(c), "gate") {
		t.Fatalf("gate missing: %v", names(c))
	}
}

// TestWideClassCeiling: a class wider than maxMethodBudget is capped at the
// ceiling and reports the method limit, so one pathological class cannot fill
// the prompt on its own.
func TestWideClassCeiling(t *testing.T) {
	refs := "void scan() {"
	methods := [][2]string{}
	for i := range maxMethodBudget + 10 {
		refs += fmt.Sprintf(" m%d();", i)
		methods = append(methods, [2]string{fmt.Sprintf("m%d", i), fmt.Sprintf("void m%d() { }", i)})
	}
	refs += " }"
	methods = append([][2]string{{"scan", refs}}, methods...)
	c := buildClassContext(t, "Huge", methods)
	if len(c.Methods) != maxMethodBudget {
		t.Fatalf("budget should cap at the ceiling %d: got %d", maxMethodBudget, len(c.Methods))
	}
	if !slices.Contains(c.Gaps, "Hunt method limit reached") {
		t.Fatalf("ceiling should report the method limit: %v", c.Gaps)
	}
}
