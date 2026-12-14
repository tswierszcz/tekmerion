package bench

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tswierszcz/tekmerion/internal/intake"
)

// Executor runs tekmerion subcommands for the series runner. Run sends the
// command's stdout and stderr to a log file; Output returns stdout.
type Executor interface {
	Run(ctx context.Context, log string, args ...string) error
	Output(ctx context.Context, args ...string) ([]byte, error)
}

// BinaryExecutor runs a tekmerion binary as a child process, so every step is
// exactly the command a person would run and leaves the same state directory.
type BinaryExecutor struct{ Bin string }

func (b BinaryExecutor) Run(ctx context.Context, log string, args ...string) error {
	f, err := os.Create(log)
	if err != nil {
		return err
	}
	defer f.Close()
	fmt.Fprintf(f, "$ tekmerion %s\n", strings.Join(args, " "))
	cmd := exec.CommandContext(ctx, b.Bin, args...)
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("tekmerion %s: %w (%s)", args[0], err, lastLine(log))
	}
	return nil
}

func (b BinaryExecutor) Output(ctx context.Context, args ...string) ([]byte, error) {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, b.Bin, args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("tekmerion %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// lastLine returns the last non-empty line of a log, for an error message.
func lastLine(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	var last string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if t := strings.TrimSpace(sc.Text()); t != "" {
			last = t
		}
	}
	return last
}

// Run modes. Offline prepares, recons and plans every CVE's Hunt with no
// model call: a free check that every package builds and that intake selects
// units. Paid runs the whole Tekmerion arm.
const (
	ModeOffline = "offline"
	ModePaid    = "paid"
)

// ErrHuntRefused aborts a series: every Hunt request of a CVE failed (the
// model gateway refused them — an exhausted key or guardrail, an outage), so
// the next CVEs would fail the same way and spend nothing useful.
var ErrHuntRefused = errors.New("every Hunt request failed")

// LibraryRun is the resumable record of one library's shared steps.
type LibraryRun struct {
	Library string            `json:"library"`
	Work    string            `json:"work"`
	Recons  map[string]string `json:"recons"` // hold-out key → Recon state dir
	Steps   map[string]bool   `json:"steps"`
}

// CVERun is the resumable record of one CVE's Tekmerion arm: what ran, where
// its state is, and how each candidate fared. bench-report reads it.
type CVERun struct {
	Schema     string          `json:"schema_version"`
	Mode       string          `json:"mode"`
	Library    string          `json:"library"`
	CVE        string          `json:"cve"`
	Property   string          `json:"property"`
	HoldOuts   []string        `json:"held_out_exemplars,omitempty"`
	Recon      string          `json:"recon,omitempty"`
	Work       string          `json:"work,omitempty"`
	Intake     string          `json:"intake,omitempty"`
	Hunt       string          `json:"hunt,omitempty"`
	HuntReport string          `json:"hunt_report,omitempty"`
	Spec       string          `json:"experiment_spec,omitempty"`
	SpecSource string          `json:"experiment_spec_source,omitempty"` // organiser | default
	SpecNote   string          `json:"experiment_spec_note,omitempty"`
	Candidates []CandidateRun  `json:"candidates"`
	Export     string          `json:"export,omitempty"`
	ExportRuns []string        `json:"export_runs,omitempty"`
	Steps      map[string]bool `json:"steps"`
	WallSecond int64           `json:"wall_seconds"`
	Errors     []string        `json:"errors,omitempty"`
}

// CandidateRun is one Hunt candidate's experiment and validation.
type CandidateRun struct {
	ID         string `json:"id"`
	Experiment string `json:"experiment,omitempty"`
	Refused    string `json:"experiment_refused,omitempty"`
	Outcome    string `json:"outcome,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Validation string `json:"validation,omitempty"`
}

const CVERunSchema = "tekmerion-bench-cve-run-1"

// Runner drives a series: per library prepare (unless given) and an offline
// Recon per hold-out set, then per CVE intake → Hunt → experiment every
// candidate → validate the reproduced ones → export. Every finished step is
// recorded, so a rerun after an interruption (or an exhausted budget)
// continues where it stopped; a step that did not finish is redone from an
// empty directory.
type Runner struct {
	Series *Series
	Out    string
	Mode   string
	Exec   Executor
	Log    io.Writer
	// Only limits the run to these libraries or library/CVE pairs.
	Only []string
	Now  func() time.Time
}

func (r *Runner) logf(format string, a ...any) {
	if r.Log != nil {
		fmt.Fprintf(r.Log, format+"\n", a...)
	}
}

func (r *Runner) selected(lib, cve string) bool {
	if len(r.Only) == 0 {
		return true
	}
	for _, o := range r.Only {
		if o == lib || o == lib+"/"+cve {
			return true
		}
	}
	return false
}

// RunAll runs every selected CVE. A CVE that fails is recorded and the series
// goes on; ErrHuntRefused stops it.
func (r *Runner) RunAll(ctx context.Context) error {
	if r.Mode != ModeOffline && r.Mode != ModePaid {
		return fmt.Errorf("mode %q must be offline or paid", r.Mode)
	}
	if r.Now == nil {
		r.Now = time.Now
	}
	// Records hold state paths; absolute ones keep bench-report and a
	// resumed run independent of the working directory.
	out, err := filepath.Abs(r.Out)
	if err != nil {
		return err
	}
	r.Out = out
	if err := os.MkdirAll(r.Out, 0o755); err != nil {
		return err
	}
	if err := r.checkMode(); err != nil {
		return err
	}
	var failed []string
	for i := range r.Series.Libraries {
		l := &r.Series.Libraries[i]
		var todo []PackageCVE
		for _, c := range l.pkg.CVEs {
			if r.selected(l.ID, c.ID) && !l.CVEs[c.ID].Skip {
				todo = append(todo, c)
			}
		}
		if len(todo) == 0 {
			continue
		}
		lr, err := r.library(ctx, l)
		if err != nil {
			r.logf("%s: %v", l.ID, err)
			failed = append(failed, l.ID)
			continue
		}
		for _, c := range todo {
			if err := r.cve(ctx, l, lr, c); err != nil {
				if errors.Is(err, ErrHuntRefused) || ctx.Err() != nil {
					return fmt.Errorf("%s/%s: %w", l.ID, c.ID, err)
				}
				r.logf("%s/%s: %v", l.ID, c.ID, err)
				failed = append(failed, l.ID+"/"+c.ID)
			}
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("unfinished: %s (rerun to continue)", strings.Join(failed, ", "))
	}
	return nil
}

// checkMode refuses to mix offline and paid records in one output directory.
func (r *Runner) checkMode() error {
	p := filepath.Join(r.Out, "mode")
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return os.WriteFile(p, []byte(r.Mode+"\n"), 0o644)
	}
	if err != nil {
		return err
	}
	if got := strings.TrimSpace(string(b)); got != r.Mode {
		return fmt.Errorf("%s holds a %s run; use another -out for a %s run", r.Out, got, r.Mode)
	}
	return nil
}

func loadRecord(path string, v any) (bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(b, v)
}

// step runs fn once: skipped when the record marks it done; otherwise dir (if
// any) is cleared first, and the record is saved after success.
func step(steps map[string]bool, name, dir string, save func() error, fn func() error) error {
	if steps[name] {
		return nil
	}
	if dir != "" {
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	}
	if err := fn(); err != nil {
		return err
	}
	steps[name] = true
	return save()
}

func holdKey(h []string) string {
	if len(h) == 0 {
		return "recon"
	}
	return "recon-holdout-" + strings.Join(h, "+")
}

func (r *Runner) library(ctx context.Context, l *Library) (*LibraryRun, error) {
	dir := filepath.Join(r.Out, l.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	recPath := filepath.Join(dir, "library.json")
	lr := &LibraryRun{Library: l.ID, Recons: map[string]string{}, Steps: map[string]bool{}}
	if _, err := loadRecord(recPath, lr); err != nil {
		return nil, err
	}
	save := func() error { return writeJSON(recPath, lr) }
	if l.PreparedWork != "" {
		lr.Work = r.Series.Path(l.PreparedWork)
	} else {
		work := filepath.Join(dir, "prepared")
		if err := step(lr.Steps, "prepare", work, save, func() error {
			r.logf("%s: prepare", l.ID)
			return r.Exec.Run(ctx, filepath.Join(dir, "prepare.log"), "prepare", "-project", r.Series.Path(l.Project),
				"-checkout", r.Series.Path(l.Checkout), "-work", work, "-ariadne", r.Series.Path(r.Series.Ariadne))
		}); err != nil {
			return nil, err
		}
		lr.Work = work
	}
	// One offline Recon per distinct hold-out set among the selected CVEs.
	sets := map[string][]string{}
	for _, c := range l.pkg.CVEs {
		o := l.CVEs[c.ID]
		if o.Skip || !r.selected(l.ID, c.ID) {
			continue
		}
		h := HoldOuts(o.Property, c.ID)
		sets[holdKey(h)] = h
	}
	keys := make([]string, 0, len(sets))
	for k := range sets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		h := sets[k]
		state := filepath.Join(dir, k)
		if err := step(lr.Steps, k, state, save, func() error {
			r.logf("%s: %s", l.ID, k)
			args := []string{"recon", "-work", lr.Work, "-ariadne", r.Series.Path(r.Series.Ariadne), "-state", state, "-offline"}
			for _, id := range h {
				args = append(args, "-hold-out-exemplar", id)
			}
			return r.Exec.Run(ctx, filepath.Join(dir, k+".log"), args...)
		}); err != nil {
			return nil, err
		}
		lr.Recons[k] = state
	}
	return lr, save()
}

func (r *Runner) cve(ctx context.Context, l *Library, lr *LibraryRun, c PackageCVE) error {
	o := l.CVEs[c.ID]
	dir := filepath.Join(r.Out, l.ID, c.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	recPath := filepath.Join(dir, "run.json")
	rec := &CVERun{Schema: CVERunSchema, Steps: map[string]bool{}}
	if _, err := loadRecord(recPath, rec); err != nil {
		return err
	}
	rec.Mode, rec.Library, rec.CVE, rec.Property = r.Mode, l.ID, c.ID, o.Property
	rec.HoldOuts = HoldOuts(o.Property, c.ID)
	rec.Work, rec.Recon = lr.Work, lr.Recons[holdKey(rec.HoldOuts)]
	rec.Errors = nil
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

	// Intake: the package's advisory text, no fix.
	in := filepath.Join(dir, "intake")
	if err := step(rec.Steps, "intake", in, save, func() error {
		r.logf("%s/%s: intake", l.ID, c.ID)
		spec := intake.Spec{
			Schema: intake.SpecSchema, Goal: intake.GoalConfirmCVE, Property: o.Property,
			Target: intake.TargetInput{Coordinates: l.pkg.Coordinates, Source: &intake.SourceInput{
				Repository: l.pkg.Repository, Revision: l.pkg.Commit, PreparedWork: lr.Work}},
			CVE:     &intake.CVEInput{ID: c.ID, References: []intake.ReferenceInput{{File: r.Series.packagePath(l, c.Advisory)}}},
			Budgets: intake.StageBudgets{Confirmation: r.Series.ConfirmationBudget},
		}
		specPath := filepath.Join(dir, "intake.json")
		if err := writeJSON(specPath, spec); err != nil {
			return err
		}
		return r.Exec.Run(ctx, filepath.Join(dir, "intake.log"), "intake", "-spec", specPath, "-out", in)
	}); err != nil {
		return fail(err)
	}
	rec.Intake = in

	// Hunt.
	h := filepath.Join(dir, "hunt")
	rec.Hunt, rec.HuntReport = h, filepath.Join(dir, "hunt.report.json")
	if err := step(rec.Steps, "hunt", h, save, func() error {
		r.logf("%s/%s: hunt (%s)", l.ID, c.ID, r.Mode)
		args := []string{"hunt", "-recon", rec.Recon, "-work", lr.Work, "-ariadne", r.Series.Path(r.Series.Ariadne), "-state", h, "-intake", in}
		if r.Mode == ModeOffline {
			args = append(args, "-offline")
		} else {
			model := r.Series.HuntModel
			if l.HuntModel != "" {
				model = l.HuntModel
			}
			args = append(args, "-model", r.Series.Path(model), "-prices", r.Series.Path(r.Series.Prices))
		}
		if err := r.Exec.Run(ctx, filepath.Join(dir, "hunt.log"), args...); err != nil {
			return err
		}
		raw, err := r.Exec.Output(ctx, "report", "-state", h, "-format", "json")
		if err != nil {
			return err
		}
		if err := os.WriteFile(rec.HuntReport, raw, 0o644); err != nil {
			return err
		}
		if r.Mode == ModePaid {
			if n, all := huntTasksFailed(raw); all {
				return fmt.Errorf("%w: all %d Hunt tasks failed, see %s (an exhausted key or guardrail?)", ErrHuntRefused, n, filepath.Join(dir, "hunt.log"))
			}
		}
		return nil
	}); err != nil {
		return fail(err)
	}
	if r.Mode == ModeOffline {
		return nil
	}

	// Experiment spec: the organiser's, else the property's default.
	if !rec.Steps["spec"] {
		if o.Experiment != "" {
			rec.Spec, rec.SpecSource = r.Series.Path(o.Experiment), "organiser"
		} else {
			s, context, err := DefaultExperimentSpec(o.Property, r.Series.Path(o.FixPatch))
			if err != nil {
				rec.Spec, rec.SpecSource, rec.SpecNote = "", "", err.Error()
			} else {
				rec.Spec, rec.SpecSource = filepath.Join(dir, "experiment.json"), "default"
				rec.SpecNote = "default payload for " + context
				if err := writeJSON(rec.Spec, s); err != nil {
					return fail(err)
				}
			}
		}
		rec.Steps["spec"] = true
		if err := save(); err != nil {
			return err
		}
	}

	ids, err := candidateIDs(rec.HuntReport)
	if err != nil {
		return fail(err)
	}
	byID := map[string]*CandidateRun{}
	for i := range rec.Candidates {
		byID[rec.Candidates[i].ID] = &rec.Candidates[i]
	}
	for _, id := range ids {
		if byID[id] == nil {
			rec.Candidates = append(rec.Candidates, CandidateRun{ID: id})
			byID[id] = &rec.Candidates[len(rec.Candidates)-1]
		}
	}
	var unfinished []string
	for i := range rec.Candidates {
		cr := &rec.Candidates[i]
		short := shortID(cr.ID)
		if rec.Spec != "" {
			e := filepath.Join(dir, "exp-"+short)
			if err := step(rec.Steps, "experiment:"+cr.ID, e, save, func() error {
				r.logf("%s/%s: experiment %s", l.ID, c.ID, short)
				cr.Experiment, cr.Refused, cr.Outcome, cr.Reason = "", "", "", ""
				if err := r.Exec.Run(ctx, e+".log", "experiment", "-hunt", h, "-work", lr.Work, "-spec", rec.Spec, "-candidate", cr.ID, "-state", e); err != nil {
					if ctx.Err() != nil {
						return err
					}
					// A refused experiment (no harness proposed, a spec the
					// candidate's harness cannot use) is a recorded outcome.
					cr.Refused = lastLine(e + ".log")
					return nil
				}
				raw, err := r.Exec.Output(ctx, "report", "-state", e, "-format", "json")
				if err != nil {
					return err
				}
				cr.Experiment = e
				cr.Outcome, cr.Reason = reproduction(raw, cr.ID)
				return nil
			}); err != nil {
				unfinished = append(unfinished, err.Error())
				continue
			}
		}
		if cr.Outcome != "reproduced" {
			continue
		}
		v := filepath.Join(dir, "val-"+short)
		if err := step(rec.Steps, "validate:"+cr.ID, v, save, func() error {
			r.logf("%s/%s: validate %s", l.ID, c.ID, short)
			if err := r.Exec.Run(ctx, v+".log", "validate", "-experiment", cr.Experiment, "-state", v,
				"-model", r.Series.Path(r.Series.ValidateModel), "-prices", r.Series.Path(r.Series.Prices),
				"-budget", r.Series.Path(r.Series.ValidateBudget)); err != nil {
				return err
			}
			cr.Validation = v
			return nil
		}); err != nil {
			unfinished = append(unfinished, err.Error())
		}
	}

	// Export whenever its inputs changed (a validation finished on a rerun).
	var runs []string
	for _, cr := range rec.Candidates {
		if cr.Experiment != "" {
			runs = append(runs, cr.Experiment)
		}
		if cr.Validation != "" {
			runs = append(runs, cr.Validation)
		}
	}
	if !equalStrings(runs, rec.ExportRuns) {
		delete(rec.Steps, "export")
	}
	x := filepath.Join(dir, "export")
	if err := step(rec.Steps, "export", x, save, func() error {
		r.logf("%s/%s: export", l.ID, c.ID)
		args := []string{"export", "-hunt", h}
		for _, run := range runs {
			args = append(args, "-run", run)
		}
		args = append(args, "-provenance", "real", "-out", x)
		if err := r.Exec.Run(ctx, filepath.Join(dir, "export.log"), args...); err != nil {
			return err
		}
		if err := r.Exec.Run(ctx, filepath.Join(dir, "export-verify.log"), "export", "-verify", x); err != nil {
			return err
		}
		rec.Export, rec.ExportRuns = x, runs
		return nil
	}); err != nil {
		return fail(err)
	}
	if len(unfinished) > 0 {
		return fail(fmt.Errorf("%d candidate step(s) unfinished: %s", len(unfinished), strings.Join(unfinished, "; ")))
	}
	return nil
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func shortID(id string) string {
	s := strings.TrimPrefix(id, "sha256:")
	if len(s) > 8 {
		s = s[:8]
	}
	return s
}

// huntReport is the part of a Hunt state report the runner reads.
type huntReport struct {
	Candidates []struct {
		ID string `json:"id"`
	} `json:"candidates"`
	Tasks []struct {
		ID     string `json:"id"`
		Stage  string `json:"stage"`
		Status string `json:"status"`
	} `json:"tasks"`
	Coverage []struct {
		Canonical string `json:"canonical"`
		Status    string `json:"status"`
	} `json:"coverage"`
	Budget struct {
		Settled string `json:"settled_usd"`
	} `json:"budget"`
}

// huntTasksFailed reports the number of semantic Hunt tasks and whether every
// one failed.
func huntTasksFailed(raw []byte) (int, bool) {
	var r huntReport
	if json.Unmarshal(raw, &r) != nil {
		return 0, false
	}
	n, failed := 0, 0
	for _, t := range r.Tasks {
		if !strings.HasPrefix(t.ID, "hunt-") {
			continue
		}
		n++
		if t.Status == "failed" {
			failed++
		}
	}
	return n, n > 0 && failed == n && len(r.Candidates) == 0
}

func candidateIDs(reportPath string) ([]string, error) {
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		return nil, err
	}
	var r huntReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("hunt report: %w", err)
	}
	var out []string
	for _, c := range r.Candidates {
		out = append(out, c.ID)
	}
	return out, nil
}

// reproduction returns the experiment's outcome for the candidate.
func reproduction(raw []byte, id string) (string, string) {
	var r struct {
		Reproductions []struct {
			CandidateID string `json:"candidate_id"`
			Outcome     string `json:"outcome"`
			Reason      string `json:"reason"`
		} `json:"reproductions"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return "unknown", "unreadable experiment report"
	}
	for _, x := range r.Reproductions {
		if x.CandidateID == id {
			return x.Outcome, x.Reason
		}
	}
	return "unknown", "no reproduction recorded"
}

// plannedMethods lists Class#name of the Hunt's selected units (neither
// blocked nor deferred): the units intake chose for this CVE.
func plannedMethods(raw []byte) map[string]bool {
	var r huntReport
	out := map[string]bool{}
	if json.Unmarshal(raw, &r) != nil {
		return out
	}
	for _, u := range r.Coverage {
		if u.Status == "blocked" || u.Status == "deferred" {
			continue
		}
		var parts []string
		if json.Unmarshal([]byte(u.Canonical), &parts) != nil || len(parts) < 2 {
			continue
		}
		m := parts[1]
		if i := strings.IndexByte(m, '('); i >= 0 {
			m = m[:i]
		}
		out[m] = true
	}
	return out
}
