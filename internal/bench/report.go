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
	Schema    string          `json:"schema_version"`
	Mode      string          `json:"mode"`
	Tool      string          `json:"external_tool"`
	CVEs      []CVEReport     `json:"cves"`
	Libraries []LibraryReport `json:"libraries"`
	Totals    Totals          `json:"totals"`
}

// CVEReport is one CVE's row: both tools against the organiser's fix.
type CVEReport struct {
	Library     string       `json:"library"`
	CVE         string       `json:"cve"`
	Property    string       `json:"property"`
	HeldOut     bool         `json:"held_out_exemplar,omitempty"`
	FixMethods  []string     `json:"fix_methods"`
	Stage       string       `json:"tekmerion_stage"`
	T           ToolSummary  `json:"tekmerion"`
	External    *ToolSummary `json:"external,omitempty"`
	CostUSD     string       `json:"tekmerion_cost_usd"`
	WallSeconds int64        `json:"wall_seconds"`
	Spec        string       `json:"experiment_spec_source,omitempty"`
	Notes       []string     `json:"notes"`
	Score       *Score       `json:"score,omitempty"`
}

// LibraryReport counts the external tool's results that locate no CVE of the
// library: its extras are per library, since one scan covers every CVE.
type LibraryReport struct {
	Library        string `json:"library"`
	ExternalSARIF  bool   `json:"external_sarif"`
	ExternalResult int    `json:"external_results"`
	ExternalExtra  int    `json:"external_extra"`
	SkippedResults int    `json:"external_skipped_results"`
}

// Totals sums the rows.
type Totals struct {
	CVEs            int            `json:"cves"`
	TLocated        int            `json:"tekmerion_located"`
	TProven         int            `json:"tekmerion_proven"`
	TExtra          int            `json:"tekmerion_extra"`
	ExternalLocated int            `json:"external_located"`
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
	rep := &SeriesReport{Schema: SeriesReportSchema, Tool: s.Tool(), CVEs: []CVEReport{}, Libraries: []LibraryReport{}}
	if b, err := os.ReadFile(filepath.Join(out, "mode")); err == nil {
		rep.Mode = strings.TrimSpace(string(b))
	}
	rep.Totals.Stages = map[string]int{}
	var totalCost float64
	for i := range s.Libraries {
		l := &s.Libraries[i]
		lr := LibraryReport{Library: l.ID}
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
		locatedExt := map[string]bool{}
		for _, c := range l.pkg.CVEs {
			o := l.CVEs[c.ID]
			if o.Skip {
				continue
			}
			row, err := cveReport(s, out, l, c.ID, o, ext)
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", l.ID, c.ID, err)
			}
			if row.Score != nil {
				for _, r := range row.Score.Results {
					if r.Tool == s.Tool() && r.Located {
						locatedExt[r.ID] = true
					}
				}
			}
			rep.CVEs = append(rep.CVEs, row)
			t := &rep.Totals
			t.CVEs++
			t.Stages[row.Stage]++
			t.TLocated += min(row.T.Located, 1)
			t.TProven += min(row.T.Proven, 1)
			t.TExtra += row.T.Extra
			if row.External != nil {
				t.ExternalCVEs++
				t.ExternalLocated += min(row.External.Located, 1)
			}
			t.WallSeconds += row.WallSeconds
			if f, err := strconv.ParseFloat(row.CostUSD, 64); err == nil {
				totalCost += f
			}
		}
		if lr.ExternalSARIF {
			lr.ExternalExtra = lr.ExternalResult - len(locatedExt)
			rep.Totals.ExternalExtra += lr.ExternalExtra
		}
		rep.Libraries = append(rep.Libraries, lr)
	}
	rep.Totals.CostUSD = fmt.Sprintf("%.2f", totalCost)
	return rep, nil
}

func cveReport(s *Series, out string, l *Library, id string, o OrganiserCVE, ext []Result) (CVEReport, error) {
	row := CVEReport{Library: l.ID, CVE: id, Property: o.Property, Stage: StageNotRun, T: ToolSummary{Tool: "tekmerion"}, CostUSD: "0", Notes: []string{}, FixMethods: []string{}}
	row.HeldOut = len(HoldOuts(o.Property, id)) > 0
	if o.Note != "" {
		row.Notes = append(row.Notes, o.Note)
	}
	var rec CVERun
	ok, err := loadRecord(filepath.Join(out, l.ID, id, "run.json"), &rec)
	if err != nil {
		return row, err
	}
	patch, err := os.ReadFile(s.Path(o.FixPatch))
	if err != nil {
		return row, err
	}
	work := rec.Work
	if work == "" && l.PreparedWork != "" {
		work = s.Path(l.PreparedWork)
	}
	var ix *sourceindex.Index
	if work != "" {
		if ix, err = sourceindex.Load(filepath.Join(work, "source-index.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return row, err
		}
	}
	var results []Result
	repro := map[string]string{}
	if ok && rec.Export != "" {
		raw, err := os.ReadFile(filepath.Join(rec.Export, "report.json"))
		if err != nil {
			return row, err
		}
		rs, err := ExportResults(raw)
		if err != nil {
			return row, err
		}
		results = append(results, rs...)
		var x struct {
			Findings []struct {
				ID           string `json:"candidate_id"`
				Reproduction string `json:"reproduction"`
			} `json:"findings"`
			Costs struct {
				Settled string `json:"settled_usd"`
			} `json:"costs"`
		}
		if err := json.Unmarshal(raw, &x); err != nil {
			return row, err
		}
		for _, f := range x.Findings {
			repro[f.ID] = f.Reproduction
		}
		row.CostUSD = x.Costs.Settled
	}
	results = append(results, ext...)
	score, err := ScoreCVE(id, patch, ix, results)
	if err != nil {
		return row, err
	}
	row.Score = &score
	for _, m := range score.FixMethods {
		row.FixMethods = append(row.FixMethods, m.Class+"#"+m.Name)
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
	row.WallSeconds, row.Spec = rec.WallSecond, rec.SpecSource
	if rec.SpecNote != "" {
		row.Notes = append(row.Notes, "experiment spec: "+rec.SpecNote)
	}
	row.Notes = append(row.Notes, rec.Errors...)
	var planned map[string]bool
	if raw, err := os.ReadFile(rec.HuntReport); err == nil {
		planned = plannedMethods(raw)
		if row.CostUSD == "0" {
			var hr huntReport
			if json.Unmarshal(raw, &hr) == nil && hr.Budget.Settled != "" {
				row.CostUSD = hr.Budget.Settled
			}
		}
	}
	for _, c := range rec.Candidates {
		if c.Refused != "" {
			row.Notes = append(row.Notes, fmt.Sprintf("candidate %s: experiment refused: %s", shortID(c.ID), c.Refused))
		}
	}
	row.Stage = stage(rec, score, repro, planned)
	return row, nil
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

// WriteMarkdown renders the report as the benchmark's metrics table.
func (r *SeriesReport) WriteMarkdown(w io.Writer) error {
	ext := r.Tool
	p := func(format string, a ...any) { fmt.Fprintf(w, format, a...) }
	p("# Benchmark — Tekmerion vs %s\n\n", ext)
	p("Mode: %s. A result is *located* when it points at a line the organiser's fix changes or into a method that contains one; *proven* when located and labelled `confirmed` (reproduced by an oracle and independently validated). Stage: where Tekmerion proved the CVE or lost it.\n\n", r.Mode)
	p("| Library | CVE | Property | T stage | T located | T proven | T extra | T cost (USD) | %s located | Spec |\n", ext)
	p("|---|---|---|---|---|---|---|---|---|---|\n")
	for _, c := range r.CVEs {
		e := "—"
		if c.External != nil {
			e = yesNo(c.External.Located > 0)
		}
		prop := c.Property
		if c.HeldOut {
			prop += " (held-out exemplar)"
		}
		p("| %s | %s | %s | %s | %s | %s | %d | %s | %s | %s |\n", c.Library, c.CVE, prop, c.Stage,
			yesNo(c.T.Located > 0), yesNo(c.T.Proven > 0), c.T.Extra, usd(c.CostUSD), e, dash(c.Spec))
	}
	t := r.Totals
	p("| **total** | %d | | | %d | %d | %d | %s | %d / %d | |\n\n", t.CVEs, t.TLocated, t.TProven, t.TExtra, t.CostUSD, t.ExternalLocated, t.ExternalCVEs)
	stages := make([]string, 0, len(t.Stages))
	for s := range t.Stages {
		stages = append(stages, s)
	}
	sort.Strings(stages)
	p("Tekmerion stages:")
	for _, s := range stages {
		p(" %s %d;", s, t.Stages[s])
	}
	p(" wall %ds (CVE steps; per-library prepare and Recon excluded).\n\n", t.WallSeconds)
	p("## %s per library\n\n| Library | SARIF | results | extra (locate no CVE) | skipped |\n|---|---|---|---|---|\n", ext)
	for _, l := range r.Libraries {
		if !l.ExternalSARIF {
			p("| %s | not yet | | | |\n", l.Library)
			continue
		}
		p("| %s | yes | %d | %d | %d |\n", l.Library, l.ExternalResult, l.ExternalExtra, l.SkippedResults)
	}
	p("\n## Notes\n\n")
	for _, c := range r.CVEs {
		if len(c.FixMethods) == 0 && len(c.Notes) == 0 {
			continue
		}
		p("- **%s %s** — fix methods: %s", c.Library, c.CVE, dash(strings.Join(c.FixMethods, ", ")))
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
