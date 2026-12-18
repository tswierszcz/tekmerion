package bench

import (
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/sourceindex"
)

const patch = `--- a/src/main/java/p/Backend.java
+++ b/src/main/java/p/Backend.java
@@ -20,2 +20,3 @@
     KrbIdentity get(String name) {
-        String f = String.format("(x=%s)", name);
+        String f = FilterBuilder.equal("x", name).toString();
+        // escaped
`

func ptr[T any](v T) *T { return &v }

func index() *sourceindex.Index {
	return &sourceindex.Index{Entries: []sourceindex.Entry{
		{Class: "p.Backend", Name: "get", Path: ptr("src/main/java/p/Backend.java"), LineStart: ptr(20), LineEnd: ptr(30)},
		{Class: "p.Backend", Name: "add", Path: ptr("src/main/java/p/Backend.java"), LineStart: ptr(40), LineEnd: ptr(50)},
	}}
}

func TestScoreCVE(t *testing.T) {
	results := []Result{
		{Tool: "tekmerion", ID: "c1", Label: "confirmed", Path: "repo/src/main/java/p/Backend.java", Start: 21, End: 21},
		{Tool: "tekmerion", ID: "c2", Label: "needs_validation", Path: "src/main/java/p/Backend.java", Start: 25, End: 26},
		{Tool: "tekmerion", ID: "c3", Label: "confirmed", Path: "src/main/java/p/Backend.java", Start: 45, End: 45},
		{Tool: "mythos", ID: "m1", Path: "/abs/checkout/src/main/java/p/Backend.java", Start: 28, End: 28},
		{Tool: "mythos", ID: "m2", Path: "src/main/java/p/Other.java", Start: 21, End: 21},
	}
	s, err := ScoreCVE("CVE-X", []byte(patch), index(), nil, results)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.FixMethods) != 1 || s.FixMethods[0].Name != "get" {
		t.Fatalf("fix methods: %+v", s.FixMethods)
	}
	want := map[string]string{"c1": "changed-line", "c2": "fix-method", "c3": "", "m1": "fix-method", "m2": ""}
	for _, r := range s.Results {
		if r.Basis != want[r.ID] || r.Located != (want[r.ID] != "") {
			t.Errorf("%s: located=%v basis=%q, want %q", r.ID, r.Located, r.Basis, want[r.ID])
		}
	}
	got := map[string]ToolSummary{}
	for _, ts := range s.Tools {
		got[ts.Tool] = ts
	}
	if tk := got["tekmerion"]; tk.Results != 3 || tk.Located != 2 || tk.Proven != 1 || tk.Extra != 1 {
		t.Errorf("tekmerion summary: %+v", tk)
	}
	if m := got["mythos"]; m.Results != 2 || m.Located != 1 || m.Proven != 0 || m.Extra != 1 {
		t.Errorf("mythos summary: %+v", m)
	}

	// Without an index only changed lines count, and the gap says so.
	s, err = ScoreCVE("CVE-X", []byte(patch), nil, nil, results)
	if err != nil || s.Results[1].Located || !s.Results[0].Located || !strings.Contains(strings.Join(s.Gaps, " "), "no source index") {
		t.Fatalf("no index: %+v %v", s, err)
	}
}

func TestExportResults(t *testing.T) {
	raw := `{"findings":[{"candidate_id":"sha256:abc","label":"confirmed","root_cause":"a/B.java:299-300 (sha256:00)"}]}`
	rs, err := ExportResults([]byte(raw))
	if err != nil || len(rs) != 1 || rs[0].Path != "a/B.java" || rs[0].Start != 299 || rs[0].End != 300 || rs[0].Label != "confirmed" {
		t.Fatalf("%+v %v", rs, err)
	}
	if _, err := ExportResults([]byte(`{"findings":[{"candidate_id":"x","root_cause":"nowhere"}]}`)); err == nil {
		t.Fatal("bad root_cause accepted")
	}
}

func TestScoreCVENearCaller(t *testing.T) {
	ix := index()
	ix.Entries = append(ix.Entries,
		sourceindex.Entry{Class: "p.Front", Name: "lookup", Descriptor: "(Ljava/lang/String;)V", Path: ptr("src/main/java/p/Front.java"), LineStart: ptr(10), LineEnd: ptr(20)},
		sourceindex.Entry{Class: "p.Front", Name: "other", Descriptor: "()V", Path: ptr("src/main/java/p/Front.java"), LineStart: ptr(30), LineEnd: ptr(40)},
	)
	callers := Callers{
		{Class: "p.Backend", Name: "get"}: {
			{Class: "p.Front", Name: "lookup", Descriptor: "(Ljava/lang/String;)V"},
			{Class: "p.Backend", Name: "add"}, // a same-file caller counts too
		},
		{Class: "p.Front", Name: "lookup", Descriptor: "(Ljava/lang/String;)V"}: {{Class: "p.Front", Name: "other", Descriptor: "()V"}}, // two hops: not near
	}
	results := []Result{
		{Tool: "tekmerion", ID: "fix", Label: "confirmed", Path: "src/main/java/p/Backend.java", Start: 21, End: 21},
		{Tool: "tekmerion", ID: "call", Label: "confirmed", Path: "src/main/java/p/Front.java", Start: 12, End: 12},
		{Tool: "tekmerion", ID: "add", Path: "src/main/java/p/Backend.java", Start: 45, End: 45},
		{Tool: "tekmerion", ID: "far", Label: "confirmed", Path: "src/main/java/p/Front.java", Start: 35, End: 35},
	}
	s, err := ScoreCVE("CVE-X", []byte(patch), ix, callers, results)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.FixCallers) != 2 || s.FixCallers[1].Name != "lookup" || s.FixCallers[1].Callee != "p.Backend#get" {
		t.Fatalf("fix callers: %+v", s.FixCallers)
	}
	type v struct {
		located, near bool
		basis         string
	}
	want := map[string]v{"fix": {true, true, "changed-line"}, "call": {false, true, NearBasis}, "add": {false, true, NearBasis}, "far": {false, false, ""}}
	for _, r := range s.Results {
		if got := (v{r.Located, r.Near, r.Basis}); got != want[r.ID] {
			t.Errorf("%s: %+v, want %+v", r.ID, got, want[r.ID])
		}
	}
	if tk := s.Tools[0]; tk.Located != 1 || tk.Proven != 1 || tk.Near != 3 || tk.NearProven != 2 || tk.Extra != 1 {
		t.Errorf("summary: %+v", tk)
	}
	// No graph: near equals located, and the gap says so.
	s, _ = ScoreCVE("CVE-X", []byte(patch), ix, nil, results)
	if s.Tools[0].Near != 1 || !strings.Contains(strings.Join(s.Gaps, " "), "no call graph") {
		t.Fatalf("no graph: %+v %v", s.Tools[0], s.Gaps)
	}
}

func TestFixCallersSkipStaticInitializer(t *testing.T) {
	ix := index()
	fix := []FixMethod{{Class: "p.Backend", Name: "<clinit>", Descriptor: "()V"}}
	g := Callers{{Class: "p.Backend", Name: "<clinit>", Descriptor: "()V"}: {{Class: "p.Backend", Name: "add"}}}
	if got := FixCallers(fix, ix, g); len(got) != 0 {
		t.Fatalf("static initializer expanded: %+v", got)
	}
}
