package hunt

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/ariadne"
	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sast"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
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
	units, prov, err := selectIntake(in, prop, spans, nil)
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
	units, prov, err = selectIntake(in, prop, spans[1:], nil)
	if err != nil || len(units) != 0 || prov.Selected == nil {
		t.Fatalf("empty selection: %v %+v %v", units, prov, err)
	}
	other := *in
	other.Property = "command-execution"
	if _, _, err := selectIntake(&other, prop, spans, nil); err == nil || !strings.Contains(err.Error(), "Recon run is for") {
		t.Fatalf("property mismatch accepted: %v", err)
	}
	noPatch := *in
	noPatch.Patch = nil
	if _, _, err := selectIntake(&noPatch, prop, spans, nil); err == nil {
		t.Fatal("intake without a patch accepted")
	}
}

func gm(class, name string) ariadne.GraphMethod {
	return ariadne.GraphMethod{Class: class, Name: name, Descriptor: "()V"}
}

func TestSelectIntakeCallerTier(t *testing.T) {
	prop, err := recon.SelectProperty("resource-exhaustion")
	if err != nil {
		t.Fatal(err)
	}
	// Lines 11-13 lie on u-composer (direct). Lines 40-41 are inside
	// Composer#register, on no unit's path. Up the graph:
	//   Composer#helper  -> register          (same class: ring 0)
	//   Registry#<init>  -> register          (ring 1)
	//   Registry#of      -> Registry#<init>   (same class: still ring 1)
	//   Facade#create    -> Registry#of       (ring 2)
	//   Api#a -> B#b -> C#c -> Facade#create  (rings 3, 4, 5: past the cap)
	path := "src/main/java/p/Composer.java"
	l38, l45, l5, l20 := 38, 45, 5, 20
	ix := &sourceindex.Index{Entries: []sourceindex.Entry{
		{Class: "p.Composer", Name: "compose", Descriptor: "()V", Path: &path, LineStart: &l5, LineEnd: &l20, Binding: sourceindex.BindingBuildVerified},
		{Class: "p.Composer", Name: "register", Descriptor: "()V", Path: &path, LineStart: &l38, LineEnd: &l45, Binding: sourceindex.BindingBuildVerified},
	}}
	register := gm("p.Composer", "register")
	graph := map[ariadne.GraphMethod][]ariadne.GraphMethod{
		register:                      {gm("p.Composer", "helper"), gm("p.Registry", "<init>")},
		gm("p.Registry", "<init>"):    {gm("p.Registry", "of")},
		gm("p.Registry", "of"):        {gm("p.Facade", "create")},
		gm("p.Facade", "create"):      {gm("p.C", "c")},
		gm("p.C", "c"):                {gm("p.B", "b")},
		gm("p.B", "b"):                {gm("p.Api", "a")},
		gm("p.Composer", "unrelated"): {gm("p.Other", "x")},
	}
	calls := 0
	g := &intakeGraph{
		Index:   ix,
		Callers: func() (map[ariadne.GraphMethod][]ariadne.GraphMethod, error) { calls++; return graph, nil },
		Classes: map[string][]string{"u-composer": {"p.Composer"}, "u-reg": {"p.X", "p.Registry"}, "u-facade": {"p.Facade"}, "u-api": {"p.Api"}, "u-other": {"p.Other"}},
	}
	in := &Intake{CVE: "CVE-X", Goal: "confirm_cve", Patch: []byte(testPatch)}
	// While lines 11-13 lie on u-composer, the direct selection stands and
	// the caller tier does not run (it is a fallback).
	direct := []sast.UnitSpan{{UnitID: "u-composer", Spans: []sast.Span{{Path: path, Start: 5, End: 20}}}}
	units, prov, err := selectIntake(in, prop, direct, g)
	if err != nil || calls != 0 || prov.CallerTier != nil || !reflect.DeepEqual(units, []string{"u-composer"}) || !strings.Contains(strings.Join(prov.Gaps, "|"), "did not run") {
		t.Fatalf("direct present: %v %+v %v", units, prov, err)
	}
	// With no unit on any patched line, the caller tier runs. The nearest
	// selecting ring wins: u-reg at 1 hop; u-facade (2) is not taken, and
	// u-composer (ring 0, the patched class) never selects.
	var spans []sast.UnitSpan
	units, prov, err = selectIntake(in, prop, spans, g)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(units, []string{"u-reg"}) || !reflect.DeepEqual(prov.Selected, units) || len(prov.Direct) != 0 {
		t.Fatalf("units %v direct %v selected %v", units, prov.Direct, prov.Selected)
	}
	ct := prov.CallerTier
	if ct == nil || calls != 1 || ct.Basis != CallerTierBasis || ct.SelectedHops != 1 || !reflect.DeepEqual(ct.Selected, []string{"u-reg"}) || len(ct.Rings) != 1 ||
		!reflect.DeepEqual(ct.Rings[0], CallerRing{Hops: 1, Classes: []string{"p.Registry"}, Methods: 2, Units: []string{"u-reg"}}) {
		t.Fatalf("caller tier %+v", ct)
	}
	// Lines 11-13 sit in Composer#compose (no callers), 40-41 in register.
	if len(ct.PatchedMethods) != 2 || ct.PatchedMethods[0].Method != gm("p.Composer", "compose") || len(ct.PatchedMethods[0].Callers) != 0 ||
		ct.PatchedMethods[1].Method != register || !reflect.DeepEqual(ct.PatchedMethods[1].Lines, [][2]int{{40, 41}}) ||
		!reflect.DeepEqual(ct.PatchedMethods[1].Callers, []ariadne.GraphMethod{gm("p.Composer", "helper"), gm("p.Registry", "<init>")}) {
		t.Fatalf("patched methods %+v", ct.PatchedMethods)
	}
	if len(ct.Unresolved) != 0 || len(ct.Gaps) != 1 || !strings.Contains(ct.Gaps[0], "1 class hop") {
		t.Fatalf("unresolved/gaps %+v", ct)
	}

	// Without u-reg the walk goes on to ring 2 (Facade).
	delete(g.Classes, "u-reg")
	_, prov, err = selectIntake(in, prop, spans, g)
	if ct = prov.CallerTier; err != nil || ct.SelectedHops != 2 || !reflect.DeepEqual(ct.Selected, []string{"u-facade"}) || len(ct.Rings) != 2 || len(ct.Rings[0].Units) != 0 {
		t.Fatalf("ring 2: %+v %v", ct, err)
	}
	// u-api sits 5 class hops up: past MaxCallerHops, so nothing is selected
	// and the boundary is a gap.
	delete(g.Classes, "u-facade")
	units, prov, err = selectIntake(in, prop, spans, g)
	if ct = prov.CallerTier; err != nil || len(units) != 0 || len(ct.Selected) != 0 || len(ct.Rings) != MaxCallerHops || !strings.Contains(ct.Gaps[0], "coverage boundary") {
		t.Fatalf("cap: %v %+v %v", units, ct, err)
	}

	// A line in no indexed method stays unresolved.
	ix.Entries = ix.Entries[:1]
	units, prov, err = selectIntake(in, prop, spans, g)
	if err != nil || len(prov.CallerTier.PatchedMethods) != 1 || len(units) != 0 || len(prov.CallerTier.Unresolved) != 1 || len(prov.CallerTier.Selected) != 0 {
		t.Fatalf("unresolved: %v %+v %v", units, prov.CallerTier, err)
	}
	// A bundle without graph datasets is a gap; a failing verification is an error.
	ix.Entries = append(ix.Entries, sourceindex.Entry{Class: "p.Composer", Name: "register", Descriptor: "()V", Path: &path, LineStart: &l38, LineEnd: &l45, Binding: sourceindex.BindingBuildVerified})
	g.Callers = func() (map[ariadne.GraphMethod][]ariadne.GraphMethod, error) { return nil, ariadne.ErrNoGraphDatasets }
	if _, prov, err = selectIntake(in, prop, spans, g); err != nil || len(prov.CallerTier.Selected) != 0 || !strings.Contains(strings.Join(prov.CallerTier.Gaps, "|"), "no verified graph datasets") {
		t.Fatalf("no graph: %+v %v", prov.CallerTier, err)
	}
	g.Callers = func() (map[ariadne.GraphMethod][]ariadne.GraphMethod, error) {
		return nil, errors.New("bundle tampered")
	}
	if _, _, err = selectIntake(in, prop, spans, g); err == nil {
		t.Fatal("graph verification failure swallowed")
	}

	// Everything reached directly: no caller tier and no note about it.
	in2 := *in
	in2.Patch = []byte("--- a/" + path + "\n+++ b/" + path + "\n@@ -11 +11 @@\n-b\n+c\n")
	if _, prov, err = selectIntake(&in2, prop, direct, g); err != nil || prov.CallerTier != nil || len(prov.Gaps) != 0 {
		t.Fatalf("direct-only: %+v %v", prov, err)
	}
}

func TestCallerTierRelaxesSameClassHops(t *testing.T) {
	// P1#fix and P2#fix are both patched (ring 0). P2#x calls both: seen first
	// from P1#fix it would be 1 hop, but it is P2's own caller, so it is ring
	// 0 and its caller Q#q is ring 1, not 2.
	p1, p2 := "src/P1.java", "src/P2.java"
	one, two := 1, 2
	ix := &sourceindex.Index{Entries: []sourceindex.Entry{
		{Class: "P1", Name: "fix", Descriptor: "()V", Path: &p1, LineStart: &one, LineEnd: &two, Binding: sourceindex.BindingBuildVerified},
		{Class: "P2", Name: "fix", Descriptor: "()V", Path: &p2, LineStart: &one, LineEnd: &two, Binding: sourceindex.BindingBuildVerified},
	}}
	graph := map[ariadne.GraphMethod][]ariadne.GraphMethod{
		gm("P1", "fix"): {gm("P2", "x")},
		gm("P2", "fix"): {gm("P2", "x")},
		gm("P2", "x"):   {gm("Q", "q")},
	}
	g := &intakeGraph{Index: ix, Callers: func() (map[ariadne.GraphMethod][]ariadne.GraphMethod, error) { return graph, nil },
		Classes: map[string][]string{"u-p2": {"P2"}, "u-q": {"Q"}}}
	ct, err := callerTier([]PatchLines{{Path: p1, Ranges: [][2]int{{1, 1}}}, {Path: p2, Ranges: [][2]int{{1, 1}}}}, g)
	if err != nil {
		t.Fatal(err)
	}
	if ct.SelectedHops != 1 || !reflect.DeepEqual(ct.Selected, []string{"u-q"}) || !reflect.DeepEqual(ct.Rings[0].Classes, []string{"Q"}) {
		t.Fatalf("%+v", ct)
	}
}
