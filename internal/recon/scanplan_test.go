package recon

import (
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/sourceindex"
)

func TestPlanScanGroupsBySinkAndKeepsExplorationQuota(t *testing.T) {
	src := &Citation{Path: "A.java", SHA: "sha256:x", Start: 1, End: 2}
	entry := func(id string, effect int, roots ...string) Entry {
		return Entry{ID: id, Method: sourceindex.Method{Class: "p.A", Name: id}, RootNodes: roots, Source: src, EffectPathNodes: effect}
	}
	// Ranked order, as selectEntries leaves it: routed first.
	entries := []Entry{
		entry("e1", 2, "r1"),
		entry("e2", 2, "r2"),
		entry("e3", 3, "r3"), // third entry of sink S (node n1 and its copy n1b)
		entry("e4", 3, "r4"), // sink T
		entry("e5", 4, "r5"), // sink U: over the routed limit
		entry("x1", 0, "q1"),
		entry("x2", 0, "q2"),
		entry("x3", 0, "q3"), // over the exploration quota
	}
	entries[6].outside = true // excluded by a declared source filter: never planned
	nosrc := entry("x4", 0, "q4")
	nosrc.Source = nil
	entries = append(entries, nosrc)
	effect := map[string][][]string{
		"r1": {{"r1", "n1"}},
		"r2": {{"r2", "n1b"}, {"r2", "m", "z"}},
		"r3": {{"r3", "k", "n1"}},
		"r4": {{"r4", "k", "t"}},
		"r5": {{"r5", "k", "j", "u"}},
	}
	// n1 and n1b are two graph nodes of one method: one sink.
	sinkMethod := map[string]string{"n1": "p.S#s()V", "n1b": "p.S#s()V", "t": "p.T#t()V"}
	planScan(entries, effect, Limits{ScanEntries: 3, ScanPerSink: 2, ScanUnrouted: 1}, sinkMethod)

	type want struct {
		planned bool
		tier    string
		sink    string
		index   int
		reason  string
	}
	wants := []want{
		{true, ScanTierRouted, "p.S#s()V", 0, "scan plan"},
		{true, ScanTierRouted, "p.S#s()V", 1, "scan plan"},
		{false, ScanTierRouted, "p.S#s()V", 2, "sink group full"},
		{true, ScanTierRouted, "p.T#t()V", 0, "scan plan"},
		{false, ScanTierRouted, "u", 0, "scan entry limit"},
		{true, ScanTierExploration, "", 0, "scan exploration"},
		{false, ScanTierExploration, "", 0, "outside the declared"},
		{false, ScanTierExploration, "", 0, "exploration quota"},
		{false, ScanTierExploration, "", 0, "source binding unavailable"},
	}
	for i, w := range wants {
		s := entries[i].Scan
		if s == nil || s.Planned != w.planned || s.Tier != w.tier || s.Sink != w.sink || s.SinkIndex != w.index || s.Rank != i || !strings.Contains(s.Reason, w.reason) {
			t.Errorf("%s: got %+v, want %+v", entries[i].ID, s, w)
		}
	}
}

func TestEffectSinkPicksShortestPathThenNodeOrder(t *testing.T) {
	e := Entry{ID: "e", RootNodes: []string{"a", "b"}}
	effect := map[string][][]string{"a": {{"a", "x", "z"}}, "b": {{"b", "y"}, {"b", "c"}}}
	if got := effectSink(&e, effect); got != "c" {
		t.Fatalf("sink %s", got)
	}
	e.DelegationTarget = true
	if got := effectSink(&Entry{ID: "d", RootNodes: []string{"q"}}, effect); got != "delegation:d" {
		t.Fatalf("delegation sink %s", got)
	}
}

func TestScanLimitsValidate(t *testing.T) {
	base := DefaultLimits()
	for _, c := range []struct {
		l  Limits
		ok bool
	}{
		{base, true},
		{Limits{MaxEntries: 16, MaxPages: 4, MaxBytes: 65536, Lines: 80, ScanEntries: 128, ScanPerSink: 2, ScanUnrouted: 4}, true},
		{Limits{MaxEntries: 16, MaxPages: 4, MaxBytes: 65536, Lines: 80, ScanEntries: 128}, false},
		{Limits{MaxEntries: 16, MaxPages: 4, MaxBytes: 65536, Lines: 80, ScanUnrouted: 4}, false},
		{Limits{MaxEntries: 16, MaxPages: 4, MaxBytes: 65536, Lines: 80, ScanEntries: 5000, ScanPerSink: 2}, false},
	} {
		if err := c.l.Validate(); (err == nil) != c.ok {
			t.Errorf("%+v: err %v", c.l, err)
		}
	}
}
