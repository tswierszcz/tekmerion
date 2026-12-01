package corpus

import (
	"math"
	"testing"
)

func TestLoadSeedCorpus(t *testing.T) {
	entries, err := Load("../../testdata/corpus")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) < 3 {
		t.Fatalf("expected at least the three seed pilots, got %d", len(entries))
	}
	tp := 0
	for _, e := range entries {
		if err := e.Validate(); err != nil {
			t.Errorf("seed entry %q invalid: %v", e.ID, err)
		}
		if e.Verdict == TruePositive {
			tp++
		}
	}
	// The three confirmed held-out pilots are true positives; later entries add
	// false positives and unknowns from the pilots' other SAST hits.
	if tp < 3 {
		t.Fatalf("expected at least 3 confirmed true positives, got %d", tp)
	}
}

func TestEntryValidate(t *testing.T) {
	base := Entry{Schema: Schema, ID: "x", Target: "t", Revision: "r", Property: "p", Unit: "u", Provenance: "pv", Verdict: TruePositive}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid entry rejected: %v", err)
	}
	for name, mut := range map[string]func(*Entry){
		"bad schema":          func(e *Entry) { e.Schema = "x" },
		"empty id":            func(e *Entry) { e.ID = "" },
		"missing provenance":  func(e *Entry) { e.Provenance = "" },
		"bad verdict":         func(e *Entry) { e.Verdict = "maybe" },
		"tp with category":    func(e *Entry) { e.FPCategory = "other" },
		"fp without category": func(e *Entry) { e.Verdict = FalsePositive },
		"fp bad category":     func(e *Entry) { e.Verdict = FalsePositive; e.FPCategory = "nope" },
	} {
		e := base
		mut(&e)
		if e.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	fp := base
	fp.Verdict = FalsePositive
	fp.FPCategory = "missing_sanitizer"
	if err := fp.Validate(); err != nil {
		t.Errorf("valid false positive rejected: %v", err)
	}
}

func sample() []Entry {
	e := func(id, prop, verdict, cat string) Entry {
		return Entry{Schema: Schema, ID: id, Target: "t", Revision: "r", Property: prop, Unit: id, Provenance: "pv", Verdict: verdict, FPCategory: cat}
	}
	return []Entry{
		e("a", "file-confinement-1", TruePositive, ""),
		e("b", "file-confinement-1", TruePositive, ""),
		e("c", "file-confinement-1", FalsePositive, "missing_sanitizer"),
		e("d", "file-confinement-1", FalsePositive, "unreachable_from_api"),
		e("u", "file-confinement-1", Unknown, ""),
		e("e", "command-execution-1", TruePositive, ""),
	}
}

func TestSummarizeFPShare(t *testing.T) {
	s := Summarize(sample())
	if s.Entries != 6 || s.ByVerdict[TruePositive] != 3 || s.ByVerdict[FalsePositive] != 2 || s.ByVerdict[Unknown] != 1 {
		t.Fatalf("bad verdict counts: %+v", s.ByVerdict)
	}
	if s.ByProperty["file-confinement-1"][FalsePositive] != 2 {
		t.Fatalf("bad per-property counts: %+v", s.ByProperty)
	}
	if math.Abs(s.FPShare["missing_sanitizer"]-0.5) > 1e-9 || math.Abs(s.FPShare["unreachable_from_api"]-0.5) > 1e-9 {
		t.Fatalf("bad fp shares: %+v", s.FPShare)
	}
}

func TestMeasurePrecisionRecall(t *testing.T) {
	// Flag one TP, one FP for file-confinement, and the TP for command-execution.
	m := Measure(sample(), []string{"a", "c", "e", "unknown-id"})
	got := map[string]PropertyMetrics{}
	for _, pm := range m {
		got[pm.Property] = pm
	}
	fc := got["file-confinement-1"]
	if fc.Positives != 2 || fc.Negatives != 2 || fc.FlaggedTP != 1 || fc.FlaggedFP != 1 {
		t.Fatalf("file-confinement counts: %+v", fc)
	}
	if math.Abs(fc.Precision-0.5) > 1e-9 || math.Abs(fc.Recall-0.5) > 1e-9 || math.Abs(fc.F1-0.5) > 1e-9 {
		t.Fatalf("file-confinement metrics: %+v", fc)
	}
	ce := got["command-execution-1"]
	if !ce.HasPrecision || ce.Precision != 1 || ce.Recall != 1 {
		t.Fatalf("command-execution metrics: %+v", ce)
	}

	// Nothing flagged: precision undefined, recall 0.
	none := Measure(sample(), nil)
	for _, pm := range none {
		if pm.HasPrecision {
			t.Errorf("%s: precision should be undefined with nothing flagged", pm.Property)
		}
	}
}
