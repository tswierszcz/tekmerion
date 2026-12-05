package hunt

import (
	"reflect"
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sast"
)

const testPatch = `From abc Mon Sep 17 00:00:00 2001
Subject: [PATCH] fix

diff --git a/src/main/java/p/Composer.java b/src/main/java/p/Composer.java
index 1..2 100644
--- a/src/main/java/p/Composer.java
+++ b/src/main/java/p/Composer.java
@@ -10,4 +10,5 @@ class Composer {
     a();
-    b();
+    c();
     d();
+    e();
     f();
@@ -40,0 +42,2 @@ class Composer {
+    g();
+    h();
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1 @@
-x
+y
diff --git a/src/main/java/p/New.java b/src/main/java/p/New.java
new file mode 100644
--- /dev/null
+++ b/src/main/java/p/New.java
@@ -0,0 +1 @@
+class New {}
`

func TestPatchChangedLines(t *testing.T) {
	got, err := PatchChangedLines([]byte(testPatch))
	if err != nil {
		t.Fatal(err)
	}
	// -b() at 11 is replaced by +c() (no extra line); +e() inserted between
	// 12 and 13 marks both; the -40,0 insertion marks 40 and 41.
	want := []PatchLines{{Path: "src/main/java/p/Composer.java", Ranges: [][2]int{{11, 13}, {40, 41}}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	// Plain diff -u headers with timestamps.
	plain := "--- a/X.java\t2024-01-01\n+++ b/X.java\t2024-01-02\n@@ -5 +5 @@\n-old\n+new\n"
	if got, err := PatchChangedLines([]byte(plain)); err != nil || len(got) != 1 || got[0].Path != "X.java" || !reflect.DeepEqual(got[0].Ranges, [][2]int{{5, 5}}) {
		t.Fatalf("plain diff: %+v %v", got, err)
	}
	for name, bad := range map[string]string{
		"no java":   "--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-x\n+y\n",
		"header":    "--- a/X.java\n+++ b/X.java\n@@ -x +1 @@\n-a\n+b\n",
		"truncated": "--- a/X.java\n+++ b/X.java\n@@ -1,3 +1,3 @@\n-a\n+b\n",
		"empty":     "",
	} {
		if _, err := PatchChangedLines([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSelectIntake(t *testing.T) {
	prop, err := recon.SelectProperty("resource-exhaustion")
	if err != nil {
		t.Fatal(err)
	}
	spans := []sast.UnitSpan{
		{UnitID: "u-composer", Spans: []sast.Span{{Path: "src/main/java/p/Composer.java", Start: 5, End: 20}}},
		{UnitID: "u-other", Spans: []sast.Span{{Path: "src/main/java/p/Other.java", Start: 1, End: 99}}},
	}
	in := &Intake{CVE: "CVE-2022-25857", Goal: "confirm_cve", Property: "resource-exhaustion", Patch: []byte(testPatch), Gaps: []string{"g"}}
	units, prov, err := selectIntake(in, prop, spans)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(units, []string{"u-composer"}) || prov.Stage != "confirmation" || prov.CVE != "CVE-2022-25857" {
		t.Fatalf("units %v prov %+v", units, prov)
	}
	// Lines 40-41 lie on no unit: reported, with a coverage-boundary gap.
	if len(prov.Unreached) != 1 || !reflect.DeepEqual(prov.Unreached[0].Ranges, [][2]int{{40, 41}}) || len(prov.Gaps) != 2 || !strings.Contains(prov.Gaps[1], "not evidence of safety") {
		t.Fatalf("unreached/gaps: %+v", prov)
	}
	// Nothing on any unit: empty selection, not an error.
	units, prov, err = selectIntake(in, prop, spans[1:])
	if err != nil || len(units) != 0 || prov.Selected == nil {
		t.Fatalf("empty selection: %v %+v %v", units, prov, err)
	}
	other := *in
	other.Property = "command-execution"
	if _, _, err := selectIntake(&other, prop, spans); err == nil || !strings.Contains(err.Error(), "Recon run is for") {
		t.Fatalf("property mismatch accepted: %v", err)
	}
	noPatch := *in
	noPatch.Patch = nil
	if _, _, err := selectIntake(&noPatch, prop, spans); err == nil {
		t.Fatal("intake without a patch accepted")
	}
}
