package bench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/recon"
)

// ScanRun is the resumable record of a library's full scan: per catalogue
// property, the Recon units planned and the Hunt waves that covered them.
// The CVE-guided runs only steer where the library is searched first; the
// scan is what makes the Tekmerion arm search the whole library, as the
// compared tool does.
type ScanRun struct {
	Schema     string          `json:"schema_version"`
	Mode       string          `json:"mode"`
	Library    string          `json:"library"`
	HuntModel  string          `json:"hunt_model,omitempty"`
	BudgetUSD  string          `json:"budget_usd"`
	Properties []PropertyScan  `json:"properties"`
	Steps      map[string]bool `json:"steps"`
	// Order is the run order of the waves across properties (wave ids):
	// waves of each property's best-ranked entry per effect sink first,
	// interleaved across properties in proportion to their plans, then
	// further entries per sink, then exploration. Empty in a record from
	// before scan plans: waves then run property by property.
	Order []string `json:"wave_order,omitempty"`
	// Exhausted says why the scan stopped before every planned unit was
	// hunted: the library budget was spent.
	Exhausted  string   `json:"exhausted,omitempty"`
	WallSecond int64    `json:"wall_seconds"`
	Errors     []string `json:"errors,omitempty"`
}

// PropertyScan is one property of the scan.
type PropertyScan struct {
	Property   string `json:"property"`
	Recon      string `json:"recon"`
	ReconError string `json:"recon_error,omitempty"`
	// Planned are the property's planned Recon units; Guided the ones a
	// CVE-guided Hunt already covered, which the waves skip.
	Planned int `json:"planned_units"`
	Guided  int `json:"guided_units"`
	// Scan plan totals (recon -scan-plan): API entries, those with a static
	// path to the property's effect calls, their distinct effect sinks, and
	// how many of the planned units are routed or exploration. Zero without
	// a plan.
	Entries      int       `json:"plan_entries,omitempty"`
	Routed       int       `json:"plan_routed_entries,omitempty"`
	Sinks        int       `json:"plan_sinks,omitempty"`
	RoutedUnits  int       `json:"plan_routed_units,omitempty"`
	ExploreUnits int       `json:"plan_exploration_units,omitempty"`
	Spec         string    `json:"experiment_spec,omitempty"`
	SpecSource   string    `json:"experiment_spec_source,omitempty"` // organiser | default
	SpecNote     string    `json:"experiment_spec_note,omitempty"`
	Waves        []WaveRun `json:"waves"`
}

// WaveRun is one Hunt over a slice of a property's units, with its
// candidates' experiments and validations and its export.
type WaveRun struct {
	ID    string   `json:"id"`
	Units []string `json:"units"`
	// Level orders the wave: 0.. the entry's index among its effect sink's
	// planned entries, exploration after every routed level.
	Level      int            `json:"level,omitempty"`
	Hunt       string         `json:"hunt,omitempty"`
	HuntReport string         `json:"hunt_report,omitempty"`
	HuntCost   string         `json:"hunt_cost_usd,omitempty"`
	Candidates []CandidateRun `json:"candidates"`
	Export     string         `json:"export,omitempty"`
	ExportRuns []string       `json:"export_runs,omitempty"`
}

const ScanRunSchema = "tekmerion-bench-scan-run-1"

// scan runs the library's full scan: for each property (the CVEs' first) its
// Recon, the plan of its units minus those the guided runs hunted, and then,
// in paid mode, Hunt waves while the library budget lasts. Offline it stops
// at the plan, which tells how many units a paid scan has to cover.
func (r *Runner) scan(ctx context.Context, l *Library, lr *LibraryRun) error {
	dir := filepath.Join(r.Out, l.ID, "scan")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	recPath := filepath.Join(dir, "scan.json")
	rec := &ScanRun{Schema: ScanRunSchema, Steps: map[string]bool{}}
	if _, err := loadRecord(recPath, rec); err != nil {
		return err
	}
	rec.Mode, rec.Library, rec.HuntModel, rec.BudgetUSD = r.Mode, l.ID, r.Series.HuntModelLabelOf(l), r.Series.Budget(l).String()
	rec.Errors, rec.Exhausted = nil, ""
	t0 := r.Now()
	save := func() error { return writeJSON(recPath, rec) }
	defer func() {
		rec.WallSecond += int64(r.Now().Sub(t0).Seconds())
		_ = save()
	}()
	fail := func(err error) error {
		rec.Errors = append(rec.Errors, err.Error())
		return err
	}
	guided, err := r.guidedUnits(l)
	if err != nil {
		return fail(err)
	}
	// Plan every property first, so an offline run (and the report) shows
	// the whole scan even when the budget later stops the waves.
	byProp := map[string]int{}
	for i, p := range rec.Properties {
		byProp[p.Property] = i
	}
	for _, prop := range ScanOrder(l) {
		if _, ok := byProp[prop]; !ok {
			rec.Properties = append(rec.Properties, PropertyScan{Property: prop})
			byProp[prop] = len(rec.Properties) - 1
		}
		ps := &rec.Properties[byProp[prop]]
		rc, err := r.recon(ctx, l, lr, prop)
		if err != nil {
			// A property whose Recon cannot be built (for example its API
			// context exceeds the cap) is recorded and skipped; the rest of
			// the scan goes on. Raise recon_max_context_bytes to include it.
			ps.ReconError = err.Error()
			ps.Planned, ps.Waves = 0, nil
			rec.Errors = append(rec.Errors, prop+" recon: "+err.Error())
			continue
		}
		ps.ReconError = ""
		ps.Recon = rc
		if err := step(rec.Steps, "plan:"+prop, "", save, func() error {
			units, plan, err := r.plannedUnits(ctx, rc)
			if err != nil {
				return err
			}
			ps.Planned, ps.Guided, ps.Waves = len(units), 0, nil
			ps.Entries, ps.Routed, ps.Sinks, ps.RoutedUnits, ps.ExploreUnits = 0, 0, 0, 0, 0
			if plan != nil {
				ps.Entries, ps.Routed, ps.Sinks = plan.Entries, plan.Routed, plan.Sinks
			}
			var todo []plannedUnit
			for _, u := range units {
				switch u.tier {
				case recon.ScanTierRouted:
					ps.RoutedUnits++
				case recon.ScanTierExploration:
					ps.ExploreUnits++
				}
				if guided[prop][u.id] {
					ps.Guided++
					continue
				}
				todo = append(todo, u)
			}
			ps.Waves = planWaves(prop, todo, r.Series.ScanWaveUnits)
			return nil
		}); err != nil {
			return fail(err)
		}
	}
	rec.Order = waveOrder(rec.Properties)
	if err := save(); err != nil {
		return fail(err)
	}
	if r.Mode == ModeOffline {
		return nil
	}
	var unfinished []string
	for _, ref := range runOrder(rec) {
		ps := &rec.Properties[ref.property]
		if err := r.scanSpec(l, dir, ps, rec.Steps, save); err != nil {
			return fail(err)
		}
		w := &ps.Waves[ref.wave]
		u, err := r.wave(ctx, l, lr, dir, ps, w, rec.Steps, save)
		if err != nil {
			if errBudget, ok := err.(budgetSpent); ok {
				rec.Exhausted = string(errBudget)
				return nil
			}
			return fail(err)
		}
		unfinished = append(unfinished, u...)
	}
	if len(unfinished) > 0 {
		return fail(fmt.Errorf("%d scan step(s) unfinished: %s", len(unfinished), strings.Join(unfinished, "; ")))
	}
	return nil
}

// budgetSpent stops the scan: the library budget cannot pay another wave.
type budgetSpent string

func (b budgetSpent) Error() string { return string(b) }

// wave runs one Hunt wave and its candidates' experiments, validations and
// export.
func (r *Runner) wave(ctx context.Context, l *Library, lr *LibraryRun, dir string, ps *PropertyScan, w *WaveRun, steps map[string]bool, save func() error) ([]string, error) {
	h := filepath.Join(dir, w.ID)
	w.Hunt, w.HuntReport = h, h+".report.json"
	if !steps["hunt:"+w.ID] {
		left, err := r.remaining(l)
		if err != nil {
			return nil, err
		}
		budget, ok := capped(*r.Series.ScanBudget, left)
		if !ok {
			return nil, budgetSpent(fmt.Sprintf("library budget spent (%s left) before wave %s", left, w.ID))
		}
		if err := step(steps, "hunt:"+w.ID, h, save, func() error {
			r.logf("%s scan: hunt %s (%d units)", l.ID, w.ID, len(w.Units))
			bp := h + ".budget.json"
			if err := writeJSON(bp, budget); err != nil {
				return err
			}
			args := []string{"hunt", "-recon", ps.Recon, "-work", lr.Work, "-ariadne", r.Series.Path(r.Series.Ariadne), "-state", h,
				"-max-units", strconv.Itoa(len(w.Units)), "-budget", bp}
			for _, u := range w.Units {
				args = append(args, "-unit", u)
			}
			cost, err := r.hunt(ctx, args, h+".log", h, w.HuntReport, l)
			w.HuntCost = cost
			return err
		}); err != nil {
			return nil, err
		}
	}
	unfinished, err := r.candidates(ctx, l, lr, l.ID+" scan "+w.ID, dir, h, w.HuntReport, ps.Spec, &w.Candidates, steps, save)
	if err != nil {
		return nil, err
	}
	x := filepath.Join(dir, w.ID+"-export")
	wsteps := waveSteps{steps: steps, id: w.ID}
	if err := r.export(ctx, l.ID+" scan "+w.ID, dir, h, x, w.Candidates, wsteps.view(), &w.ExportRuns, wsteps.save(save)); err != nil {
		return nil, err
	}
	w.Export = x
	return unfinished, nil
}

// waveSteps maps the export's "export" step to "export:<wave>" in the scan
// record, so every wave has its own export step.
type waveSteps struct {
	steps map[string]bool
	id    string
	local map[string]bool
}

func (w *waveSteps) view() map[string]bool {
	w.local = map[string]bool{"export": w.steps["export:"+w.id]}
	return w.local
}

func (w *waveSteps) save(save func() error) func() error {
	return func() error {
		w.steps["export:"+w.id] = w.local["export"]
		return save()
	}
}

// scanSpec chooses the experiment spec for a property's scan candidates: the
// organiser's, else the default without a correction (no CVE's fix corrects
// a scan candidate). Without either the candidates are recorded but not
// experimented.
func (r *Runner) scanSpec(l *Library, dir string, ps *PropertyScan, steps map[string]bool, save func() error) error {
	if steps["spec:"+ps.Property] {
		return nil
	}
	if p, ok := l.ScanExperiments[ps.Property]; ok {
		ps.Spec, ps.SpecSource = r.Series.Path(p), "organiser"
	} else if s, context, err := DefaultExperimentSpec(ps.Property, ""); err != nil {
		ps.Spec, ps.SpecSource, ps.SpecNote = "", "", err.Error()
	} else {
		ps.Spec, ps.SpecSource, ps.SpecNote = filepath.Join(dir, ps.Property+".experiment.json"), "default", "default payload for "+context+", no corrected control"
		if err := writeJSON(ps.Spec, s); err != nil {
			return err
		}
	}
	steps["spec:"+ps.Property] = true
	return save()
}

// plannedUnit is one unit the scan may hunt, with its scan-plan priority.
type plannedUnit struct {
	id    string
	tier  string
	level int
}

// ScanPlanPath is where a bench Recon writes its scan plan.
func ScanPlanPath(reconState string) string { return reconState + ".scan-plan.json" }

// plannedUnits lists the units the scan hunts for one Recon. With a scan
// plan they are the plan's units in plan order (routed by rank, then
// exploration); without one (a Recon from before scan plans, or scan_plan
// off) every planned Recon unit, in report order.
func (r *Runner) plannedUnits(ctx context.Context, rc string) ([]plannedUnit, *recon.ScanPlan, error) {
	raw, err := r.Exec.Output(ctx, "report", "-state", rc, "-format", "json")
	if err != nil {
		return nil, nil, err
	}
	var rep struct {
		Coverage []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"coverage"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, nil, fmt.Errorf("recon report: %w", err)
	}
	planned := map[string]bool{}
	var out []plannedUnit
	for _, u := range rep.Coverage {
		if u.Status == "planned" {
			planned[u.ID] = true
			out = append(out, plannedUnit{id: u.ID})
		}
	}
	sp := r.Series.ScanPlan
	if sp == nil || sp.Off {
		return out, nil, nil
	}
	pr, err := os.ReadFile(ScanPlanPath(rc))
	if errors.Is(err, os.ErrNotExist) {
		return out, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var plan recon.ScanPlan
	if err := json.Unmarshal(pr, &plan); err != nil || plan.Schema != recon.ScanPlanSchema {
		return nil, nil, fmt.Errorf("scan plan %s: not a %s document", ScanPlanPath(rc), recon.ScanPlanSchema)
	}
	out = out[:0]
	for _, u := range plan.Units {
		if !planned[u.UnitID] {
			return nil, nil, fmt.Errorf("scan plan %s lists unit %s that its Recon did not plan", ScanPlanPath(rc), u.UnitID)
		}
		level := u.SinkIndex
		if u.Tier != recon.ScanTierRouted {
			level = explorationLevel
		}
		out = append(out, plannedUnit{id: u.UnitID, tier: u.Tier, level: level})
	}
	return out, &plan, nil
}

// explorationLevel orders exploration units after every routed level.
const explorationLevel = 1 << 16

// planWaves cuts a property's units into Hunt waves of at most size units,
// one priority level per wave, best levels first and plan order within one.
func planWaves(prop string, units []plannedUnit, size int) []WaveRun {
	sorted := append([]plannedUnit(nil), units...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].level < sorted[j].level })
	var waves []WaveRun
	for i := 0; i < len(sorted); {
		end := i
		for end < len(sorted) && end-i < size && sorted[end].level == sorted[i].level {
			end++
		}
		w := WaveRun{ID: fmt.Sprintf("%s-w%02d", prop, len(waves)+1), Level: sorted[i].level}
		for _, u := range sorted[i:end] {
			w.Units = append(w.Units, u.id)
		}
		waves = append(waves, w)
		i = end
	}
	return waves
}

// waveOrder orders every planned wave of the scan: by level (each sink's
// best entry before any sink's second, exploration last), then by how far
// into its property's units of that level the wave starts (so properties
// share each level in proportion to their plans), then property order.
func waveOrder(props []PropertyScan) []string {
	type item struct {
		id    string
		level int
		frac  float64
		prop  int
		pos   int
	}
	var items []item
	for pi, p := range props {
		total, seen := map[int]int{}, map[int]int{}
		for _, w := range p.Waves {
			total[w.Level] += len(w.Units)
		}
		for wi, w := range p.Waves {
			items = append(items, item{id: w.ID, level: w.Level, frac: float64(seen[w.Level]) / float64(total[w.Level]), prop: pi, pos: wi})
			seen[w.Level] += len(w.Units)
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.level != b.level {
			return a.level < b.level
		}
		if a.frac != b.frac {
			return a.frac < b.frac
		}
		if a.prop != b.prop {
			return a.prop < b.prop
		}
		return a.pos < b.pos
	})
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.id
	}
	return out
}

type waveRef struct{ property, wave int }

// runOrder resolves the scan's wave order; a record without one (from before
// scan plans) runs its waves property by property.
func runOrder(rec *ScanRun) []waveRef {
	index := map[string]waveRef{}
	var natural []waveRef
	for pi, p := range rec.Properties {
		for wi, w := range p.Waves {
			index[w.ID] = waveRef{pi, wi}
			natural = append(natural, waveRef{pi, wi})
		}
	}
	if len(rec.Order) != len(natural) {
		return natural
	}
	out := make([]waveRef, 0, len(rec.Order))
	for _, id := range rec.Order {
		ref, ok := index[id]
		if !ok {
			return natural
		}
		out = append(out, ref)
	}
	return out
}

// guidedUnits returns, per property, the units the CVE-guided Hunts of the
// library concluded on (their coverage history); the scan does not hunt
// them again.
func (r *Runner) guidedUnits(l *Library) (map[string]map[string]bool, error) {
	out := map[string]map[string]bool{}
	for _, c := range l.pkg.CVEs {
		var rec CVERun
		ok, err := loadRecord(filepath.Join(r.Out, l.ID, c.ID, "run.json"), &rec)
		if err != nil {
			return nil, err
		}
		if !ok || !rec.Steps["hunt"] || rec.Mode != r.Mode {
			continue
		}
		raw, err := os.ReadFile(rec.HuntReport)
		if err != nil {
			continue
		}
		var hr struct {
			History []struct {
				Unit string `json:"unit_id"`
			} `json:"coverage_history"`
		}
		if json.Unmarshal(raw, &hr) != nil {
			continue
		}
		if out[rec.Property] == nil {
			out[rec.Property] = map[string]bool{}
		}
		for _, h := range hr.History {
			out[rec.Property][h.Unit] = true
		}
	}
	return out, nil
}
