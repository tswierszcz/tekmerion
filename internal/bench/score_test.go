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
	s, err := ScoreCVE("CVE-X", []byte(patch), index(), results)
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
	s, err = ScoreCVE("CVE-X", []byte(patch), nil, results)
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
