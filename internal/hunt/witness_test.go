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

// TestWitnessMethodsJoinContext: methods on the Ariadne witness paths Recon
// recorded enter the Hunt context from other classes, ahead of the textual
// tail of the entry-class pool, while library methods without verified source
// are reported as a gap.
func TestWitnessMethodsJoinContext(t *testing.T) {
	work := t.TempDir()
	write := func(rel string, lines []string) (string, string) {
		full := filepath.Join(work, "src", rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		raw := []byte(strings.Join(lines, "\n"))
		if err := os.WriteFile(full, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return rel, hash(raw)
	}
	// Outer has the entry plus 20 sibling methods, wider than the base method
	// budget, so the adaptive budget grows to admit the whole class alongside
	// the witness methods.
	outer := []string{"package x;", "class Outer {", "  void extract() { }", "  void extractFile(String n) { new java.io.FileOutputStream(n); }"}
	for i := range 20 {
		outer = append(outer, fmt.Sprintf("  void m%d() { }", i))
	}
	outer = append(outer, "}")
	outerPath, outerSHA := write("x/Outer.java", outer)
	zipPath, zipSHA := write("y/Zip.java", []string{"package y;", "class Zip {", "  void execute() { include(entry.getName()); }", "  void include(String n) { }", "}"})
	index := &sourceindex.Index{}
	add := func(class, sha, name, desc, path, src string, line int) sourceindex.Method {
		p, s, l := path, src, line
		index.Entries = append(index.Entries, sourceindex.Entry{Artifact: "app.jar", Class: class, ClassSHA256: sha, Name: name, Descriptor: desc, Path: &p, LineStart: &l, LineEnd: &l, SourceSHA256: &s, Binding: sourceindex.BindingBuildVerified})
		return sourceindex.Method{Class: class, Name: name, Descriptor: desc, ClassSHA256: sha}
	}
	entry := add("x.Outer", "sha-outer", "extract", "()V", outerPath, outerSHA, 3)
	extractFile := add("x.Outer", "sha-outer", "extractFile", "(Ljava/lang/String;)V", outerPath, outerSHA, 4)
	for i := range 20 {
		add("x.Outer", "sha-outer", fmt.Sprintf("m%d", i), "()V", outerPath, outerSHA, 5+i)
	}
	execute := add("y.Zip", "sha-zip", "execute", "()V", zipPath, zipSHA, 3)
	include := add("y.Zip", "sha-zip", "include", "(Ljava/lang/String;)V", zipPath, zipSHA, 4)
	library := sourceindex.Method{Class: "lib.ZipFile", Name: "<init>", Descriptor: "()V", ClassSHA256: "sha-lib"}
	v := &prepare.Verified{Work: work, Index: index, Run: &manifest.Run{Artifacts: manifest.Artifacts{App: manifest.File{Path: "app.jar", SHA256: "sha-app"}}}}
	w := func(ms ...sourceindex.Method) []recon.WitnessMethod {
		out := []recon.WitnessMethod{}
		for _, m := range ms {
			out = append(out, recon.WitnessMethod{Method: m, InstanceID: "app"})
		}
		return out
	}
	e := recon.Entry{ID: "e", Method: entry, InstanceID: "app", ArtifactSHA: "sha-app", Source: &recon.Citation{Path: outerPath, SHA: outerSHA, Start: 3, End: 3}, Witness: []recon.WitnessPath{
		{Kind: recon.WitnessSource, Methods: w(entry, execute)},
		{Kind: recon.WitnessEffect, Methods: w(entry, execute, library)},
		{Kind: recon.WitnessEffect, Methods: w(entry, execute, include, extractFile)},
	}}
	s, err := state.Create(context.Background(), filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := buildContext(context.Background(), s, v, recon.Context{}, defaultProperty(t), recon.Output{Gaps: []string{}}, state.CoverageSeed{ID: "unit"}, recon.UnitPayload{Entry: e})
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, m := range c.Methods {
		names = append(names, m.Method.Class+"#"+m.Method.Name)
	}
	// The entry class has 22 methods; the witness contributes execute, include
	// and extractFile (extractFile is already an entry method, so it dedupes).
	// The adaptive budget (22 entries + witness reservation) admits all 22 entry
	// methods plus the two cross-class witness methods: 24 in all.
	if len(c.Methods) != 24 || !slices.Contains(names, "y.Zip#execute") || !slices.Contains(names, "y.Zip#include") || !slices.Contains(names, "x.Outer#extractFile") || names[0] != "x.Outer#extract" {
		t.Fatalf("witness methods missing from Hunt context: %v", names)
	}
	if !slices.Contains(c.Gaps, "witness path methods without build-verified application source are not shown: lib.ZipFile#<init>()V") {
		t.Fatalf("gaps %v", c.Gaps)
	}
	// Without witness paths the context stays within the entry class.
	e.Witness = nil
	c, err = buildContext(context.Background(), s, v, recon.Context{}, defaultProperty(t), recon.Output{Gaps: []string{}}, state.CoverageSeed{ID: "unit"}, recon.UnitPayload{Entry: e})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range c.Methods {
		if m.Method.Class != "x.Outer" {
			t.Fatalf("method outside entry class without witness: %v", m.Method)
		}
	}
	// Negative-space leads (hunt-13): only this entry's leads, lifted out of the
	// Recon observations, without Recon's path citations.
	arch := recon.Output{Gaps: []string{}, Leads: []recon.Lead{
		{Question: "q1", EntryID: "e", Status: "dark", Observation: "helper not supplied"},
		{Question: "q2", EntryID: "other", Status: "dormant", Observation: "elsewhere", Citations: []recon.Citation{{Path: "x", SHA: "y", Start: 1, End: 1}}},
		{Question: "q3", EntryID: "e", Status: "dormant", Observation: "no check", Citations: []recon.Citation{{Path: outerPath, SHA: outerSHA, Start: 3, End: 3}}},
	}}
	c, err = buildContext(context.Background(), s, v, recon.Context{}, defaultProperty(t), arch, state.CoverageSeed{ID: "unit"}, recon.UnitPayload{Entry: e})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Recon.Leads) != 0 || len(c.Leads) != 2 || c.Leads[0] != (Lead{Question: "q1", Status: "dark", Observation: "helper not supplied"}) || c.Leads[1].Question != "q3" {
		t.Fatalf("leads in Hunt context: %+v / recon %+v", c.Leads, c.Recon.Leads)
	}
	if len(arch.Leads) != 3 {
		t.Fatal("buildContext mutated the shared Recon output")
	}
}

func defaultProperty(t *testing.T) recon.Property {
	t.Helper()
	p, err := recon.SelectProperty("")
	if err != nil {
		t.Fatal(err)
	}
	return p
}
