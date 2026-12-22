package bench

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/sourceindex"
	"github.com/tswierszcz/tekmerion/internal/state"
)

const SeriesReportSchema = "tekmerion-bench-report-1"

// Tekmerion stages, in pipeline order: where a CVE was proven, or the stage
// at which it was lost.
const (
	StageProven     = "proven"     // located and confirmed
	StageValidate   = "validate"   // located and reproduced, not confirmed
	StageExperiment = "experiment" // located, not reproduced (or no experiment)
	StageHunt       = "hunt"       // a fix method was selected, no located candidate
	StageSelection  = "selection"  // intake selected no fix method
	StageSelected   = "selected"   // offline run: intake selected a fix method
	StageNotRun     = "not_run"
	StageError      = "error"
)

// SeriesReport is the benchmark report over a series run.
type SeriesReport struct {
	Schema       string          `json:"schema_version"`
	Mode         string          `json:"mode"`
	Tool         string          `json:"external_tool"`
	HuntModel    string          `json:"hunt_model,omitempty"`
	ReconCallees string          `json:"recon_callees,omitempty"`
	CVEs         []CVEReport     `json:"cves"`
	Libraries    []LibraryReport `json:"libraries"`
	Totals       Totals          `json:"totals"`
}

// CVEReport is one CVE's row: both tools against the organiser's fix.
type CVEReport struct {
	Library           string       `json:"library"`
	CVE               string       `json:"cve"`
	Property          string       `json:"property"`
	HuntModel         string       `json:"hunt_model,omitempty"`
	HuntModelOverride bool         `json:"hunt_model_override,omitempty"`
	HeldOut           bool         `json:"held_out_exemplar,omitempty"`
	FixMethods        []string     `json:"fix_methods"`
	FixCallers        []string     `json:"fix_callers"`
	Stage             string       `json:"tekmerion_stage"`
	T                 ToolSummary  `json:"tekmerion"`
	External          *ToolSummary `json:"external,omitempty"`
	CostUSD           string       `json:"tekmerion_cost_usd"`
	WallSeconds       int64        `json:"wall_seconds"`
	Spec              string       `json:"experiment_spec_source,omitempty"`
	Notes             []string     `json:"notes"`
	Score             *Score       `json:"score,omitempty"`
}

// LibraryReport is one library's whole search by both tools. Extras are the
// results that locate no CVE of the library: findings of the full scan, to
// be adjudicated (Tekmerion's carry their oracle and validation labels).
type LibraryReport struct {
	Library           string `json:"library"`
	HuntModel         string `json:"hunt_model,omitempty"`
	HuntModelOverride bool   `json:"hunt_model_override,omitempty"`
	ReconCallees      string `json:"recon_callees,omitempty"`
	ExternalSARIF     bool   `json:"external_sarif"`
	ExternalResult    int    `json:"external_results"`
	ExternalExtra     int    `json:"external_extra"`
	SkippedResults    int    `json:"external_skipped_results"`

	TBudgetUSD       string           `json:"tekmerion_budget_usd"`
	TCostUSD         string           `json:"tekmerion_cost_usd"`
	TResults         int              `json:"tekmerion_results"`
	TExtra           int              `json:"tekmerion_extra"`
	TExtraReproduced int              `json:"tekmerion_extra_reproduced"`
	TExtraConfirmed  int              `json:"tekmerion_extra_confirmed"`
	Scan             []PropertyReport `json:"tekmerion_scan"`
	ScanExhausted    string           `json:"tekmerion_scan_exhausted,omitempty"`
	TExtras          []Scored         `json:"tekmerion_extras"`
}

// PropertyReport is one property of the full scan: units planned by Recon,
// covered by the guided runs, hunted by the scan's waves, and candidates.
type PropertyReport struct {
	Property string `json:"property"`
	Planned  int    `json:"planned_units"`
	// Scan plan: entries with a static path to the property's effect
	// calls, their distinct effect sinks (zero without a plan).
	Routed     int    `json:"plan_routed_entries,omitempty"`
	Sinks      int    `json:"plan_sinks,omitempty"`
	Guided     int    `json:"guided_units"`
	Hunted     int    `json:"scan_hunted_units"`
	Candidates int    `json:"candidates"`
	Reproduced int    `json:"reproduced"`
	Confirmed  int    `json:"confirmed"`
	Spec       string `json:"experiment_spec_source,omitempty"`
}

// Totals sums the rows.
type Totals struct {
	CVEs            int            `json:"cves"`
	TLocated        int            `json:"tekmerion_located"`
	TProven         int            `json:"tekmerion_proven"`
	TNear           int            `json:"tekmerion_near"`
	TNearProven     int            `json:"tekmerion_near_proven"`
	TExtra          int            `json:"tekmerion_extra"`
	TExtraConfirmed int            `json:"tekmerion_extra_confirmed"`
	ExternalLocated int            `json:"external_located"`
	ExternalNear    int            `json:"external_near"`
	ExternalExtra   int            `json:"external_extra"`
	ExternalCVEs    int            `json:"external_scored_cves"`
	Stages          map[string]int `json:"tekmerion_stages"`
	CostUSD         string         `json:"tekmerion_cost_usd"`
	WallSeconds     int64          `json:"wall_seconds"`
}

// BuildReport scores every CVE of the series from the run's records in out,
// the organiser's fix patches and, where given, the external tool's SARIF.
// Offline: it runs no model and no experiment, so it can be rerun whenever
// the external results arrive.
func BuildReport(s *Series, out string) (*SeriesReport, error) {
	defaultModel := s.DefaultHuntModelLabel()
	defaultCallees := s.ReconCallees
	if defaultCallees == "" {
		defaultCallees = ReconCalleesOff
	}
	rep := &SeriesReport{Schema: SeriesReportSchema, Tool: s.Tool(), HuntModel: defaultModel, ReconCallees: defaultCallees, CVEs: []CVEReport{}, Libraries: []LibraryReport{}}
	if b, err := os.ReadFile(filepath.Join(out, "mode")); err == nil {
		rep.Mode = strings.TrimSpace(string(b))
	}
	rep.Totals.Stages = map[string]int{}
	var totalCost state.Money
	graphs := map[string]Callers{}
	for i := range s.Libraries {
		l := &s.Libraries[i]
		lr := LibraryReport{
			Library:      l.ID,
			HuntModel:    s.HuntModelLabelOf(l),
			ReconCallees: s.ReconCalleesOf(l),
			TBudgetUSD:   s.Budget(l).String(),
			Scan:         []PropertyReport{},
			TExtras:      []Scored{},
		}
		var libRec LibraryRun
		if ok, err := loadRecord(filepath.Join(out, l.ID, "library.json"), &libRec); err != nil {
			return nil, fmt.Errorf("library %s: %w", l.ID, err)
		} else if ok {
			if libRec.HuntModel != "" {
				lr.HuntModel = libRec.HuntModel
			}
			if libRec.ReconCallees != "" {
				lr.ReconCallees = libRec.ReconCallees
			}
		}
		lr.HuntModelOverride = s.HuntModelOverridden(l) || (lr.HuntModel != "" && defaultModel != "" && lr.HuntModel != defaultModel)
		var ext []Result
		if l.ExternalSARIF != "" {
			raw, err := os.ReadFile(s.Path(l.ExternalSARIF))
			if err != nil {
				return nil, fmt.Errorf("library %s: %w", l.ID, err)
			}
			rs, sk, err := SARIFResults(s.Tool(), raw)
			if err != nil {
				return nil, fmt.Errorf("library %s SARIF: %w", l.ID, err)
			}
			ext, lr.ExternalSARIF, lr.ExternalResult, lr.SkippedResults = rs, true, len(rs), len(sk)
		}
		lt, err := libraryResults(s, out, l)
		if err != nil {
			return nil, fmt.Errorf("library %s: %w", l.ID, err)
		}
		lr.TResults = len(lt.results)
		spent, err := LibrarySpent(out, l)
		if err != nil {
			return nil, fmt.Errorf("library %s: %w", l.ID, err)
		}
		lr.TCostUSD = spent.String()
		totalCost += spent
		lr.Scan, lr.ScanExhausted = lt.scan, lt.exhausted
		locatedExt, locatedT := map[string]bool{}, map[string]bool{}
		for _, c := range l.pkg.CVEs {
			o := l.CVEs[c.ID]
			if o.Skip {
				continue
			}
			row, err := cveReport(s, out, l, c.ID, o, lt, ext, graphs)
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", l.ID, c.ID, err)
			}
			if row.Score != nil {
				for _, r := range row.Score.Results {
					switch {
					case r.Tool == s.Tool() && r.Near:
						locatedExt[r.ID] = true
					case r.Tool == "tekmerion" && r.Near:
						locatedT[r.ID] = true
					}
				}
			}
			rep.CVEs = append(rep.CVEs, row)
			t := &rep.Totals
			t.CVEs++
			t.Stages[row.Stage]++
			t.TLocated += min(row.T.Located, 1)
			t.TProven += min(row.T.Proven, 1)
			t.TNear += min(row.T.Near, 1)
			t.TNearProven += min(row.T.NearProven, 1)
			if row.External != nil {
				t.ExternalCVEs++
				t.ExternalLocated += min(row.External.Located, 1)
				t.ExternalNear += min(row.External.Near, 1)
			}
			t.WallSeconds += row.WallSeconds
		}
		for _, r := range lt.results {
			if locatedT[r.ID] {
				continue
			}
			lr.TExtra++
			if lt.repro[r.ID] == "reproduced" {
				lr.TExtraReproduced++
			}
			if r.Label == "confirmed" {
				lr.TExtraConfirmed++
			}
			lr.TExtras = append(lr.TExtras, Scored{Result: r})
		}
		rep.Totals.TExtra += lr.TExtra
		rep.Totals.TExtraConfirmed += lr.TExtraConfirmed
		rep.Totals.WallSeconds += lt.scanWall
		if lr.ExternalSARIF {
			lr.ExternalExtra = lr.ExternalResult - len(locatedExt)
			rep.Totals.ExternalExtra += lr.ExternalExtra
		}
		rep.Libraries = append(rep.Libraries, lr)
	}
	rep.Totals.CostUSD = usd(totalCost.String())
	return rep, nil
}

// libResults is everything Tekmerion reported on one library: the results
// of every export (the CVE-guided runs and the scan's waves), their
// reproduction outcomes, and the scan's coverage.
type libResults struct {
	results   []Result
	repro     map[string]string
	scan      []PropertyReport
	exhausted string
	scanWall  int64
}

func libraryResults(s *Series, out string, l *Library) (libResults, error) {
	lt := libResults{repro: map[string]string{}, scan: []PropertyReport{}}
	seen := map[string]bool{}
	read := func(dir string) error {
		if dir == "" {
			return nil
		}
		raw, err := os.ReadFile(filepath.Join(dir, "report.json"))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		rs, err := ExportResults(raw)
		if err != nil {
			return err
		}
		for _, r := range rs {
			if !seen[r.ID] {
				seen[r.ID] = true
				lt.results = append(lt.results, r)
			}
		}
		var x struct {
			Findings []struct {
				ID           string `json:"candidate_id"`
				Reproduction string `json:"reproduction"`
			} `json:"findings"`
		}
		if err := json.Unmarshal(raw, &x); err != nil {
			return err
		}
		for _, f := range x.Findings {
			lt.repro[f.ID] = f.Reproduction
		}
		return nil
	}
	for _, c := range l.pkg.CVEs {
		var rec CVERun
		if _, err := loadRecord(filepath.Join(out, l.ID, c.ID, "run.json"), &rec); err != nil {
			return lt, err
		}
		if err := read(rec.Export); err != nil {
			return lt, err
		}
	}
	var sr ScanRun
	if _, err := loadRecord(filepath.Join(out, l.ID, "scan", "scan.json"), &sr); err != nil {
		return lt, err
	}
	lt.exhausted, lt.scanWall = sr.Exhausted, sr.WallSecond
	for _, p := range sr.Properties {
		pr := PropertyReport{Property: p.Property, Planned: p.Planned, Routed: p.Routed, Sinks: p.Sinks, Guided: p.Guided, Spec: p.SpecSource}
		for _, w := range p.Waves {
			if sr.Steps["hunt:"+w.ID] {
				pr.Hunted += len(w.Units)
			}
			pr.Candidates += len(w.Candidates)
			for _, cr := range w.Candidates {
				if cr.Outcome == "reproduced" {
					pr.Reproduced++
				}
			}
			if err := read(w.Export); err != nil {
				return lt, err
			}
		}
		lt.scan = append(lt.scan, pr)
	}
	// Confirmed counts need the export labels.
	label := map[string]string{}
	for _, r := range lt.results {
		label[r.ID] = r.Label
	}
	for i, p := range sr.Properties {
		for _, w := range p.Waves {
			for _, cr := range w.Candidates {
				if label[cr.ID] == "confirmed" {
					lt.scan[i].Confirmed++
				}
			}
		}
	}
	return lt, nil
}

func cveReport(s *Series, out string, l *Library, id string, o OrganiserCVE, lt libResults, ext []Result, graphs map[string]Callers) (CVEReport, error) {
	defaultModel := s.DefaultHuntModelLabel()
	row := CVEReport{Library: l.ID, CVE: id, Property: o.Property, HuntModel: s.HuntModelLabelOf(l), Stage: StageNotRun, T: ToolSummary{Tool: "tekmerion"}, CostUSD: "0", Notes: []string{}, FixMethods: []string{}, FixCallers: []string{}}
	row.HuntModelOverride = s.HuntModelOverridden(l) || (row.HuntModel != "" && defaultModel != "" && row.HuntModel != defaultModel)
	row.HeldOut = len(HoldOuts(o.Property, id)) > 0
	if o.Note != "" {
		row.Notes = append(row.Notes, o.Note)
	}
	var rec CVERun
	ok, err := loadRecord(filepath.Join(out, l.ID, id, "run.json"), &rec)
	if err != nil {
		return row, err
	}
	if ok && rec.HuntModel != "" {
		row.HuntModel = rec.HuntModel
		row.HuntModelOverride = s.HuntModelOverridden(l) || (defaultModel != "" && row.HuntModel != defaultModel)
	}
	patch, err := os.ReadFile(s.Path(o.FixPatch))
	if err != nil {
		return row, err
	}
	work := rec.Work
	if work == "" && l.PreparedWork != "" {
		work = s.Path(l.PreparedWork)
	}
	if work == "" {
		work = filepath.Join(out, l.ID, "prepared")
	}
	var ix *sourceindex.Index
	if ix, err = sourceindex.Load(filepath.Join(work, "source-index.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return row, err
	}
	g, cached := graphs[work]
	if !cached {
		if g, err = LoadCallers(work); err != nil {
			return row, err
		}
		graphs[work] = g
	}
	results := append(append([]Result(nil), lt.results...), ext...)
	score, err := ScoreCVE(id, patch, ix, g, results)
	if err != nil {
		return row, err
	}
	row.Score = &score
	for _, m := range score.FixMethods {
		row.FixMethods = append(row.FixMethods, m.Class+"#"+m.Name)
	}
	shown := map[string]bool{}
	for _, m := range score.FixCallers {
		if c := m.Class + "#" + m.Name + " → " + m.Callee; !shown[c] {
			shown[c] = true
			row.FixCallers = append(row.FixCallers, c)
		}
	}
	for _, t := range score.Tools {
		switch t.Tool {
		case "tekmerion":
			row.T = t
		case s.Tool():
			t := t
			row.External = &t
		}
	}
	if len(ext) == 0 && l.ExternalSARIF != "" {
		row.External = &ToolSummary{Tool: s.Tool()}
	}
	if !ok {
		return row, nil
	}
	var cost state.Money
	for _, v := range append([]string{rec.HuntCost}, validateCosts(rec.Candidates)...) {
		if m, err := state.ParseMoney(v); err == nil {
			cost += m
		}
	}
	row.CostUSD = cost.String()
	row.WallSeconds, row.Spec = rec.WallSecond, rec.SpecSource
	if rec.SpecNote != "" {
		row.Notes = append(row.Notes, "experiment spec: "+rec.SpecNote)
	}
	if rec.BudgetNote != "" {
		row.Notes = append(row.Notes, rec.BudgetNote)
	}
	row.Notes = append(row.Notes, rec.Errors...)
	var planned map[string]bool
	if raw, err := os.ReadFile(rec.HuntReport); err == nil {
		planned = plannedMethods(raw)
	}
	for _, c := range rec.Candidates {
		if c.Refused != "" {
			row.Notes = append(row.Notes, fmt.Sprintf("candidate %s: experiment refused: %s", shortID(c.ID), c.Refused))
		}
		if c.BudgetNote != "" {
			row.Notes = append(row.Notes, fmt.Sprintf("candidate %s: %s", shortID(c.ID), c.BudgetNote))
		}
	}
	row.Stage = stage(rec, score, lt.repro, planned)
	return row, nil
}

func validateCosts(cs []CandidateRun) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.ValidateCost)
	}
	return out
}

// stage places the CVE in the pipeline from its best located result.
func stage(rec CVERun, score Score, repro map[string]string, planned map[string]bool) string {
	selected := false
	for _, m := range score.FixMethods {
		if planned[m.Class+"#"+m.Name] {
			selected = true
		}
	}
	if rec.Mode == ModeOffline {
		if !rec.Steps["hunt"] {
			return StageError
		}
		if selected {
			return StageSelected
		}
		return StageSelection
	}
	if !rec.Steps["export"] {
		if len(rec.Errors) > 0 {
			return StageError
		}
		return StageNotRun
	}
	best := ""
	rank := map[string]int{StageExperiment: 1, StageValidate: 2, StageProven: 3}
	for _, r := range score.Results {
		if r.Tool != "tekmerion" || !r.Located {
			continue
		}
		st := StageExperiment
		switch {
		case r.Label == "confirmed":
			st = StageProven
		case repro[r.ID] == "reproduced":
			st = StageValidate
		}
		if rank[st] > rank[best] {
			best = st
		}
	}
	if best != "" {
		return best
	}
	if selected {
		return StageHunt
	}
	return StageSelection
}

// WriteMarkdown renders the report as the benchmark's metrics tables.
func (r *SeriesReport) WriteMarkdown(w io.Writer) error {
	ext := r.Tool
	p := func(format string, a ...any) { fmt.Fprintf(w, format, a...) }
	p("# Benchmark — Tekmerion vs %s\n\n", ext)
	p("Mode: %s; default Hunt model: %s; recon_callees: %s. Both tools search each whole library; the CVE list is a hint and the known ground truth. A result is *located* when it points at a line the organiser's fix changes or into a method that contains one; *proven* when located and labelled `confirmed` (reproduced by an oracle and independently validated). The *±1* columns also count a result in a direct caller of a fix method (one hop up the call graph: the call site whose argument reaches the fixed callee). Stage: where Tekmerion proved the CVE or lost it. *Extra*: results that locate no listed CVE, not even ±1 — the rest of the search, to adjudicate.\n\n", r.Mode, dash(r.HuntModel), dash(r.ReconCallees))
	p("## Listed CVEs\n\n")
	p("| Library | CVE | Property | T stage | T located | T proven | T located ±1 | T proven ±1 | T guided cost (USD) | %s located | %s located ±1 | Spec | Hunt model |\n", ext, ext)
	p("|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, c := range r.CVEs {
		e, en := "—", "—"
		if c.External != nil {
			e, en = yesNo(c.External.Located > 0), yesNo(c.External.Near > 0)
		}
		prop := c.Property
		if c.HeldOut {
			prop += " (held-out exemplar)"
		}
		p("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", c.Library, c.CVE, prop, c.Stage,
			yesNo(c.T.Located > 0), yesNo(c.T.Proven > 0), yesNo(c.T.Near > 0), yesNo(c.T.NearProven > 0), usd(c.CostUSD), e, en, dash(c.Spec), modelCell(c.HuntModel, c.HuntModelOverride))
	}
	t := r.Totals
	p("| **total** | %d | | | %d | %d | %d | %d | | %d / %d | %d / %d | | |\n\n", t.CVEs, t.TLocated, t.TProven, t.TNear, t.TNearProven, t.ExternalLocated, t.ExternalCVEs, t.ExternalNear, t.ExternalCVEs)
	stages := make([]string, 0, len(t.Stages))
	for s := range t.Stages {
		stages = append(stages, s)
	}
	sort.Strings(stages)
	p("Tekmerion stages:")
	for _, s := range stages {
		p(" %s %d;", s, t.Stages[s])
	}
	p(" wall %ds (guided runs and scans; prepare and Recon excluded).\n\n", t.WallSeconds)

	p("## Whole library\n\n")
	p("| Library | T results | T extra | T extra reproduced | T extra confirmed | T cost / budget (USD) | %s SARIF | %s results | %s extra | skipped | Hunt model | recon_callees |\n", ext, ext, ext)
	p("|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, l := range r.Libraries {
		e := "| not yet | | | "
		if l.ExternalSARIF {
			e = fmt.Sprintf("| yes | %d | %d | %d ", l.ExternalResult, l.ExternalExtra, l.SkippedResults)
		}
		p("| %s | %d | %d | %d | %d | %s / %s %s| %s | %s |\n", l.Library, l.TResults, l.TExtra, l.TExtraReproduced, l.TExtraConfirmed, usd(l.TCostUSD), usd(l.TBudgetUSD), e, modelCell(l.HuntModel, l.HuntModelOverride), dash(l.ReconCallees))
	}
	p("| **total** | | %d | | %d | %s | | | %d | | | |\n\n", t.TExtra, t.TExtraConfirmed, t.CostUSD, t.ExternalExtra)

	p("## Tekmerion full-scan coverage\n\n")
	for _, l := range r.Libraries {
		if len(l.Scan) == 0 {
			continue
		}
		p("**%s**", l.Library)
		if l.ScanExhausted != "" {
			p(" — stopped: %s", l.ScanExhausted)
		}
		p("\n\n| Property | entries with effect path | effect sinks | planned units | guided | scan hunted | candidates | reproduced | confirmed | spec |\n|---|---|---|---|---|---|---|---|---|---|\n")
		for _, s := range l.Scan {
			p("| %s | %d | %d | %d | %d | %d | %d | %d | %d | %s |\n", s.Property, s.Routed, s.Sinks, s.Planned, s.Guided, s.Hunted, s.Candidates, s.Reproduced, s.Confirmed, dash(s.Spec))
		}
		p("\n")
	}

	p("## Tekmerion extras\n\n")
	any := false
	for _, l := range r.Libraries {
		for _, x := range l.TExtras {
			any = true
			p("- %s `%s` %s:%d-%d — %s\n", l.Library, shortID(x.ID), x.Path, x.Start, x.End, dash(x.Label))
		}
	}
	if !any {
		p("None.\n")
	}

	p("\n## Notes\n\n")
	for _, c := range r.CVEs {
		if len(c.FixMethods) == 0 && len(c.Notes) == 0 {
			continue
		}
		p("- **%s %s** — fix methods: %s", c.Library, c.CVE, dash(strings.Join(c.FixMethods, ", ")))
		if len(c.FixCallers) > 0 {
			p("; one-hop callers: %s", strings.Join(c.FixCallers, ", "))
		}
		for _, n := range c.Notes {
			p("; %s", n)
		}
		p("\n")
	}
	return nil
}

// usd renders a ledger amount with cents.
func usd(s string) string {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return s
	}
	return fmt.Sprintf("%.2f", f)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func dash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func modelCell(model string, override bool) string {
	if model == "" {
		return "—"
	}
	if override {
		return model + " (override)"
	}
	return model
}
