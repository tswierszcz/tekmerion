package bench

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/recon"
)

func TestPlanWavesOneLevelPerWave(t *testing.T) {
	units := []plannedUnit{
		{id: "a0", tier: recon.ScanTierRouted, level: 0},
		{id: "a1", tier: recon.ScanTierRouted, level: 1},
		{id: "b0", tier: recon.ScanTierRouted, level: 0},
		{id: "c0", tier: recon.ScanTierRouted, level: 0},
		{id: "x", tier: recon.ScanTierExploration, level: explorationLevel},
	}
	waves := planWaves("p", units, 2)
	var got [][]string
	var levels []int
	for _, w := range waves {
		got = append(got, w.Units)
		levels = append(levels, w.Level)
	}
	want := [][]string{{"a0", "b0"}, {"c0"}, {"a1"}, {"x"}}
	if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(levels, []int{0, 0, 1, explorationLevel}) {
		t.Fatalf("waves %v levels %v", got, levels)
	}
	if waves[0].ID != "p-w01" || waves[3].ID != "p-w04" {
		t.Fatalf("wave ids %s %s", waves[0].ID, waves[3].ID)
	}
}

// Every property's level-0 waves run before any level-1 or exploration
// wave, and within a level the properties alternate in proportion to their
// plans rather than one property spending the budget first.
func TestWaveOrderInterleavesLevelsAcrossProperties(t *testing.T) {
	mk := func(id string, level, n int) WaveRun {
		return WaveRun{ID: id, Level: level, Units: make([]string, n)}
	}
	props := []PropertyScan{
		{Property: "big", Waves: []WaveRun{mk("big-w01", 0, 4), mk("big-w02", 0, 4), mk("big-w03", 0, 4), mk("big-w04", 0, 4), mk("big-w05", 1, 4), mk("big-w06", explorationLevel, 4)}},
		{Property: "small", Waves: []WaveRun{mk("small-w01", 0, 4), mk("small-w02", explorationLevel, 4)}},
		{Property: "none", Waves: []WaveRun{mk("none-w01", explorationLevel, 4)}},
	}
	got := waveOrder(props)
	want := []string{"big-w01", "small-w01", "big-w02", "big-w03", "big-w04", "big-w05", "big-w06", "small-w02", "none-w01"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("order\n got %v\nwant %v", got, want)
	}
	rec := &ScanRun{Properties: props, Order: got}
	refs := runOrder(rec)
	if len(refs) != 9 || refs[1] != (waveRef{1, 0}) || refs[8] != (waveRef{2, 0}) {
		t.Fatalf("run order %v", refs)
	}
	// A record from before scan plans has no order: property by property.
	rec.Order = nil
	if refs := runOrder(rec); refs[1] != (waveRef{0, 1}) {
		t.Fatalf("natural order %v", refs)
	}
}

type reportExec struct{ report string }

func (e reportExec) Run(context.Context, string, ...string) error { return nil }
func (e reportExec) Output(context.Context, ...string) ([]byte, error) {
	return []byte(e.report), nil
}

func TestPlannedUnitsFollowScanPlan(t *testing.T) {
	dir := t.TempDir()
	rc := filepath.Join(dir, "recon-p")
	r := &Runner{Series: &Series{ScanPlan: &DefaultScanPlan}, Exec: reportExec{`{"coverage":[{"id":"u1","status":"planned"},{"id":"u2","status":"planned"},{"id":"u3","status":"planned"},{"id":"u4","status":"deferred"}]}`}}

	// No plan file (a Recon from before scan plans): every planned unit.
	units, plan, err := r.plannedUnits(context.Background(), rc)
	if err != nil || plan != nil || len(units) != 3 {
		t.Fatalf("without plan: %v %v %v", units, plan, err)
	}

	write := func(body string) {
		if err := os.WriteFile(ScanPlanPath(rc), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"schema_version":"tekmerion-recon-scan-plan-1","property":"p","entries":40,"routed_entries":30,"routed_sinks":2,"exploration_entries":10,"units":[
		{"unit_id":"u3","tier":"routed","effect_sink":"s1","sink_index":0,"rank":0},
		{"unit_id":"u1","tier":"routed","effect_sink":"s1","sink_index":1,"rank":1},
		{"unit_id":"u2","tier":"exploration","sink_index":0,"rank":9}]}`)
	units, plan, err = r.plannedUnits(context.Background(), rc)
	if err != nil || plan == nil || plan.Sinks != 2 {
		t.Fatalf("with plan: %v %v", plan, err)
	}
	want := []plannedUnit{{"u3", recon.ScanTierRouted, 0}, {"u1", recon.ScanTierRouted, 1}, {"u2", recon.ScanTierExploration, explorationLevel}}
	if !reflect.DeepEqual(units, want) {
		t.Fatalf("units %v", units)
	}

	// A plan naming a unit its Recon did not plan is refused.
	write(`{"schema_version":"tekmerion-recon-scan-plan-1","units":[{"unit_id":"u4","tier":"routed"}]}`)
	if _, _, err := r.plannedUnits(context.Background(), rc); err == nil || !strings.Contains(err.Error(), "did not plan") {
		t.Fatalf("want refusal, got %v", err)
	}

	// scan_plan off ignores the file.
	r.Series.ScanPlan = &ScanPlanLimits{Off: true}
	if units, plan, err := r.plannedUnits(context.Background(), rc); err != nil || plan != nil || len(units) != 3 {
		t.Fatalf("off: %v %v %v", units, plan, err)
	}
}
