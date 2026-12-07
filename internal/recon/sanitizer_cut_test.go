package recon

import (
	"fmt"
	"strings"
	"testing"
)

func TestSanitizerCutRanksFixedBelowVulnerable(t *testing.T) {
	// Even when the fixed (guarded) entry has a shorter static path (1 hop)
	// than the vulnerable (unguarded) entry (3 hops), the OW-3 vertex cut must
	// rank the vulnerable entry ahead of the fixed entry — and must never drop
	// or mark the fixed entry as outside/safe.
	entries := []Entry{
		{ID: "fixed", RootNodes: []string{"r-fixed"}},
		{ID: "vuln", RootNodes: []string{"r-vuln"}},
		{ID: "mixed-roots", RootNodes: []string{"r-cut-1", "r-unguarded-2"}},
		{ID: "no-effect", RootNodes: []string{"r-none"}},
	}
	effect := map[string]int{
		"r-fixed":       1,
		"r-vuln":        3,
		"r-cut-1":       1,
		"r-unguarded-2": 2,
	}
	cut := map[string]bool{
		"r-fixed": true,
		"r-cut-1": true,
	}

	selectEntries(entries, effect, nil, cut, nil)

	got := make([]string, len(entries))
	for i, e := range entries {
		got[i] = fmt.Sprintf("%s(cut=%t,eff=%d)", e.ID, e.SanitizerCut, e.EffectPathNodes)
	}
	want := "mixed-roots(cut=false,eff=1),vuln(cut=false,eff=3),fixed(cut=true,eff=1),no-effect(cut=false,eff=0)"
	if strings.Join(got, ",") != want {
		t.Fatalf("sanitizer cut order:\n got  %s\n want %s", strings.Join(got, ","), want)
	}
	if entries[2].outside {
		t.Fatal("sanitizer-cut entry must never be marked outside/excluded")
	}
}

func TestSanitizerCutWithSources(t *testing.T) {
	entries := []Entry{
		{ID: "fixed", RootNodes: []string{"r-fixed"}},
		{ID: "vuln", RootNodes: []string{"r-vuln"}},
		{ID: "outside", RootNodes: []string{"r-out"}},
	}
	effect := map[string]int{"r-fixed": 1, "r-vuln": 4, "r-out": 1}
	sources := map[string]int{"r-fixed": 1, "r-vuln": 4}
	cut := map[string]bool{"r-fixed": true}

	selectEntries(entries, effect, sources, cut, nil)
	if entries[0].ID != "vuln" || entries[0].SanitizerCut {
		t.Fatalf("expected unguarded vuln first, got %+v", entries[0])
	}
	if entries[1].ID != "fixed" || !entries[1].SanitizerCut || entries[1].outside {
		t.Fatalf("expected sanitizer-cut fixed second and not outside, got %+v", entries[1])
	}
	if entries[2].ID != "outside" || !entries[2].outside {
		t.Fatalf("expected outside entry last, got %+v", entries[2])
	}
}

func TestCatalogueSanitizersPopulatedAndValid(t *testing.T) {
	for _, id := range []string{"file-confinement", "file-read-confinement", "xml-external-entity", "unsafe-deserialization"} {
		p, err := SelectProperty(id)
		if err != nil {
			t.Fatalf("SelectProperty(%q): %v", id, err)
		}
		if len(p.Sanitizers) == 0 {
			t.Errorf("property %q should declare OW-3 sanitizers", id)
		}
	}
}
