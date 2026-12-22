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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tswierszcz/tekmerion/internal/intake"
	"github.com/tswierszcz/tekmerion/internal/state"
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
	Library      string `json:"library"`
	Work         string `json:"work"`
	HuntModel    string `json:"hunt_model,omitempty"`
	ReconCallees string `json:"recon_callees,omitempty"`
	// Recons maps a catalogue property to its offline Recon state: one per
	// property, shared by the CVE-guided Hunts and the full scan.
	Recons map[string]string `json:"recons"`
	Steps  map[string]bool   `json:"steps"`
}

// CVERun is the resumable record of one CVE's guided run: what ran, where
// its state is, and how each candidate fared. bench-report reads it.
type CVERun struct {
	Schema     string          `json:"schema_version"`
	Mode       string          `json:"mode"`
	Library    string          `json:"library"`
	CVE        string          `json:"cve"`
	Property   string          `json:"property"`
	HuntModel  string          `json:"hunt_model,omitempty"`
	HoldOuts   []string        `json:"held_out_exemplars,omitempty"`
	Recon      string          `json:"recon,omitempty"`
	Work       string          `json:"work,omitempty"`
	Intake     string          `json:"intake,omitempty"`
	Hunt       string          `json:"hunt,omitempty"`
	HuntReport string          `json:"hunt_report,omitempty"`
	HuntCost   string          `json:"hunt_cost_usd,omitempty"`
	Spec       string          `json:"experiment_spec,omitempty"`
	SpecSource string          `json:"experiment_spec_source,omitempty"` // organiser | default
	SpecNote   string          `json:"experiment_spec_note,omitempty"`
	Candidates []CandidateRun  `json:"candidates"`
	Export     string          `json:"export,omitempty"`
	ExportRuns []string        `json:"export_runs,omitempty"`
	Steps      map[string]bool `json:"steps"`
	WallSecond int64           `json:"wall_seconds"`
	Errors     []string        `json:"errors,omitempty"`
	// BudgetNote says why a paid step did not run: the library budget was
	// spent.
	BudgetNote string `json:"budget_note,omitempty"`
}

// CandidateRun is one Hunt candidate's experiment and validation.
type CandidateRun struct {
	ID           string `json:"id"`
	Experiment   string `json:"experiment,omitempty"`
	Refused      string `json:"experiment_refused,omitempty"`
	Outcome      string `json:"outcome,omitempty"`
	Reason       string `json:"reason,omitempty"`
	Validation   string `json:"validation,omitempty"`
	ValidateCost string `json:"validate_cost_usd,omitempty"`
	BudgetNote   string `json:"budget_note,omitempty"`
}

const CVERunSchema = "tekmerion-bench-cve-run-1"

// MinStepUSD is the least library budget a paid step is started with; below
// it the library's paid work stops and the report says so.
var MinStepUSD = state.Dollar / 4

// MaxWorkers is the upper bound for concurrent library workers in bench-run
// and concurrent unit workers in hunt.
const MaxWorkers = 8

// Runner drives a series. Per library: prepare (unless given) and one
// offline Recon per catalogue property; then each CVE's guided run (intake
// → Hunt shown the advisory → experiment every candidate → validate the
// reproduced ones → export) and the full scan (every planned Recon unit of
// every property, in Hunt waves). All paid work of a library shares its
// budget. Every finished step is recorded, so a rerun after an interruption
// (or an exhausted budget) continues where it stopped; a step that did not
// finish is redone from an empty directory.
type Runner struct {
	Series *Series
	Out    string
	Mode   string
	Exec   Executor
	Log    io.Writer
	// Only limits the run to these libraries or library/CVE pairs. A
	// library/CVE pair runs that CVE's guided run only, no full scan.
	Only []string
	// Workers bounds concurrent library runs (0 or 1: sequential; max MaxWorkers).
	Workers int
	Now     func() time.Time

	logMu sync.Mutex
}

func (r *Runner) logf(format string, a ...any) {
	if r.Log != nil {
		r.logMu.Lock()
		fmt.Fprintf(r.Log, format+"\n", a...)
		r.logMu.Unlock()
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

// scanSelected reports whether the library's full scan runs: the whole
// library is selected and the series does not skip its scan.
func (r *Runner) scanSelected(l *Library) bool {
	if l.SkipScan {
		return false
	}
	if len(r.Only) == 0 {
		return true
	}
	for _, o := range r.Only {
		if o == l.ID {
			return true
		}
	}
	return false
}

// RunAll runs every selected library. A step that fails is recorded and the
// series goes on; ErrHuntRefused cancels the shared context and stops it.
func (r *Runner) RunAll(ctx context.Context) error {
	if r.Mode != ModeOffline && r.Mode != ModePaid {
		return fmt.Errorf("mode %q must be offline or paid", r.Mode)
	}
	workers := r.Workers
	if workers == 0 {
		workers = 1
	}
	if workers < 1 || workers > MaxWorkers {
		return fmt.Errorf("workers %d must be in 1..%d", workers, MaxWorkers)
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
	type libWork struct {
		idx  int
		lib  *Library
		todo []PackageCVE
		scan bool
	}
	var work []libWork
	for i := range r.Series.Libraries {
		l := &r.Series.Libraries[i]
		var todo []PackageCVE
		for _, c := range l.pkg.CVEs {
			if r.selected(l.ID, c.ID) && !l.CVEs[c.ID].Skip {
				todo = append(todo, c)
			}
		}
		scan := r.scanSelected(l)
		if len(todo) == 0 && !scan {
			continue
		}
		work = append(work, libWork{idx: len(work), lib: l, todo: todo, scan: scan})
	}
	if len(work) == 0 {
		return nil
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu       sync.Mutex
		abortErr error
	)
	recordAbort := func(err error) {
		mu.Lock()
		if abortErr == nil || (errors.Is(err, ErrHuntRefused) && !errors.Is(abortErr, ErrHuntRefused)) {
			abortErr = err
		}
		mu.Unlock()
		cancel()
	}

	libFailed := make([][]string, len(work))
	runOne := func(item libWork) {
		if runCtx.Err() != nil {
			return
		}
		l := item.lib
		lr, err := r.library(runCtx, l)
		if err != nil {
			if runCtx.Err() != nil {
				recordAbort(fmt.Errorf("%s: %w", l.ID, err))
				return
			}
			r.logf("%s: %v", l.ID, err)
			libFailed[item.idx] = append(libFailed[item.idx], l.ID)
			return
		}
		for _, c := range item.todo {
			if runCtx.Err() != nil {
				return
			}
			if err := r.cve(runCtx, l, lr, c); err != nil {
				if errors.Is(err, ErrHuntRefused) || runCtx.Err() != nil {
					recordAbort(fmt.Errorf("%s/%s: %w", l.ID, c.ID, err))
					return
				}
				r.logf("%s/%s: %v", l.ID, c.ID, err)
				libFailed[item.idx] = append(libFailed[item.idx], l.ID+"/"+c.ID)
			}
		}
		if item.scan && runCtx.Err() == nil {
			if err := r.scan(runCtx, l, lr); err != nil {
				if errors.Is(err, ErrHuntRefused) || runCtx.Err() != nil {
					recordAbort(fmt.Errorf("%s scan: %w", l.ID, err))
					return
				}
				r.logf("%s scan: %v", l.ID, err)
				libFailed[item.idx] = append(libFailed[item.idx], l.ID+" scan")
			}
		}
	}

	pool := min(workers, len(work))
	jobs := make(chan libWork, len(work))
	for _, w := range work {
		jobs <- w
	}
	close(jobs)

	var wg sync.WaitGroup
	for range pool {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range jobs {
				if runCtx.Err() != nil {
					return
				}
				runOne(item)
			}
		}()
	}
	wg.Wait()

	if abortErr != nil {
		return abortErr
	}
	var failed []string
	for _, f := range libFailed {
		failed = append(failed, f...)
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
	lr.HuntModel = r.Series.HuntModelLabelOf(l)
	lr.ReconCallees = r.Series.ReconCalleesOf(l)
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
	return lr, save()
}

// recon returns the library's offline Recon for a property, running it once.
// It ablates every CVE of the library that is an exemplar of the property.
func (r *Runner) recon(ctx context.Context, l *Library, lr *LibraryRun, property string) (string, error) {
	dir := filepath.Join(r.Out, l.ID)
	recPath := filepath.Join(dir, "library.json")
	save := func() error { return writeJSON(recPath, lr) }
	key := "recon-" + property
	state := filepath.Join(dir, key)
	if err := step(lr.Steps, key, state, save, func() error {
		r.logf("%s: %s", l.ID, key)
		args := []string{"recon", "-work", lr.Work, "-ariadne", r.Series.Path(r.Series.Ariadne), "-state", state, "-offline", "-property", property}
		if r.Series.UseReconCallees(l, property) {
			args = append(args, "-callees")
		}
		if r.Series.ReconMaxContextBytes > 0 {
			args = append(args, "-max-context-bytes", strconv.Itoa(r.Series.ReconMaxContextBytes))
		}
		if sp := r.Series.ScanPlan; sp != nil && !sp.Off {
			args = append(args, "-scan-entries", strconv.Itoa(sp.Entries), "-scan-per-sink", strconv.Itoa(sp.PerSink), "-scan-exploration", strconv.Itoa(sp.Exploration), "-scan-plan", ScanPlanPath(state))
		}
		for _, id := range LibraryHoldOuts(l, property) {
			args = append(args, "-hold-out-exemplar", id)
		}
		return r.Exec.Run(ctx, filepath.Join(dir, key+".log"), args...)
	}); err != nil {
		return "", err
	}
	lr.Recons[property] = state
	return state, save()
}

// remaining is what is left of the library budget after every recorded
// paid step of the library.
func (r *Runner) remaining(l *Library) (state.Money, error) {
	spent, err := LibrarySpent(r.Out, l)
	if err != nil {
		return 0, err
	}
	return r.Series.Budget(l) - spent, nil
}

// LibrarySpent sums the settled cost of every Hunt and validation recorded
// for the library: the CVE-guided runs and the full scan.
func LibrarySpent(out string, l *Library) (state.Money, error) {
	var total state.Money
	add := func(s string) {
		if m, err := state.ParseMoney(s); err == nil {
			total += m
		}
	}
	for _, c := range l.pkg.CVEs {
		var rec CVERun
		if _, err := loadRecord(filepath.Join(out, l.ID, c.ID, "run.json"), &rec); err != nil {
			return 0, err
		}
		add(rec.HuntCost)
		for _, cr := range rec.Candidates {
			add(cr.ValidateCost)
		}
	}
	var sr ScanRun
	if _, err := loadRecord(filepath.Join(out, l.ID, "scan", "scan.json"), &sr); err != nil {
		return 0, err
	}
	for _, p := range sr.Properties {
		for _, w := range p.Waves {
			add(w.HuntCost)
			for _, cr := range w.Candidates {
				add(cr.ValidateCost)
			}
		}
	}
	return total, nil
}

// capped returns the budget template with its limit lowered to at most
// remaining, and whether at least MinStepUSD remains.
func capped(b state.BudgetConfig, remaining state.Money) (state.BudgetConfig, bool) {
	if remaining < MinStepUSD {
		return b, false
	}
	if b.Limit > remaining {
		b.Limit = remaining
	}
	if reserves := b.ValidationReserve + b.ReportingReserve; reserves > b.Limit {
		b.ValidationReserve, b.ReportingReserve = 0, 0
	}
	return b, true
}

// settled reads a state's settled spend from its report.
func (r *Runner) settled(ctx context.Context, dir string) string {
	raw, err := r.Exec.Output(ctx, "report", "-state", dir, "-format", "json")
	if err != nil {
		return ""
	}
	var hr huntReport
	if json.Unmarshal(raw, &hr) != nil {
		return ""
	}
	return hr.Budget.Settled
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
	rec.HuntModel = r.Series.HuntModelLabelOf(l)
	rec.HoldOuts = LibraryHoldOuts(l, o.Property)
	rec.Work = lr.Work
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
	rc, err := r.recon(ctx, l, lr, o.Property)
	if err != nil {
		return fail(err)
	}
	rec.Recon = rc

	// Intake: the package's advisory text, no fix. Its confirmation budget
	// is what the library budget still allows, so it is redone (it is free)
	// until the Hunt that spends it has run.
	in := filepath.Join(dir, "intake")
	if !rec.Steps["hunt"] {
		delete(rec.Steps, "intake")
		if r.Mode == ModePaid {
			left, err := r.remaining(l)
			if err != nil {
				return fail(err)
			}
			if _, ok := capped(*r.Series.ConfirmationBudget, left); !ok {
				rec.BudgetNote = fmt.Sprintf("library budget spent (%s left): guided Hunt not run", left)
				return nil
			}
		}
	}
	if err := step(rec.Steps, "intake", in, save, func() error {
		r.logf("%s/%s: intake", l.ID, c.ID)
		budget := *r.Series.ConfirmationBudget
		if r.Mode == ModePaid {
			left, err := r.remaining(l)
			if err != nil {
				return err
			}
			budget, _ = capped(budget, left)
		}
		spec := intake.Spec{
			Schema: intake.SpecSchema, Goal: intake.GoalConfirmCVE, Property: o.Property,
			Target: intake.TargetInput{Coordinates: l.pkg.Coordinates, Source: &intake.SourceInput{
				Repository: l.pkg.Repository, Revision: l.pkg.Commit, PreparedWork: lr.Work}},
			CVE:     &intake.CVEInput{ID: c.ID, References: []intake.ReferenceInput{{File: r.Series.packagePath(l, c.Advisory)}}},
			Budgets: intake.StageBudgets{Confirmation: &budget},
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
	rec.BudgetNote = ""

	// Hunt.
	h := filepath.Join(dir, "hunt")
	rec.Hunt, rec.HuntReport = h, filepath.Join(dir, "hunt.report.json")
	if err := step(rec.Steps, "hunt", h, save, func() error {
		r.logf("%s/%s: hunt (%s)", l.ID, c.ID, r.Mode)
		args := []string{"hunt", "-recon", rec.Recon, "-work", lr.Work, "-ariadne", r.Series.Path(r.Series.Ariadne), "-state", h, "-intake", in, "-max-units", strconv.Itoa(r.Series.guidedMaxUnits())}
		cost, err := r.hunt(ctx, args, filepath.Join(dir, "hunt.log"), h, rec.HuntReport, l)
		rec.HuntCost = cost
		return err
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

	unfinished, err := r.candidates(ctx, l, lr, l.ID+"/"+c.ID, dir, h, rec.HuntReport, rec.Spec, &rec.Candidates, rec.Steps, save)
	if err != nil {
		return fail(err)
	}
	x := filepath.Join(dir, "export")
	if err := r.export(ctx, l.ID+"/"+c.ID, dir, h, x, rec.Candidates, rec.Steps, &rec.ExportRuns, save); err != nil {
		return fail(err)
	}
	rec.Export = x
	if len(unfinished) > 0 {
		return fail(fmt.Errorf("%d candidate step(s) unfinished: %s", len(unfinished), strings.Join(unfinished, "; ")))
	}
	return nil
}

// hunt runs one Hunt (args without model flags), saves its report and
// returns its settled cost. In paid mode a Hunt whose every task failed with
// nothing spent is a refusing gateway (ErrHuntRefused).
func (r *Runner) hunt(ctx context.Context, args []string, log, h, reportPath string, l *Library) (string, error) {
	if r.Mode == ModeOffline {
		args = append(args, "-offline")
	} else {
		args = append(args, "-model", r.Series.HuntModelOf(l), "-prices", r.Series.Path(r.Series.Prices))
	}
	if r.Series.HuntWorkers > 1 {
		args = append(args, "-workers", strconv.Itoa(r.Series.HuntWorkers))
	}
	if err := r.Exec.Run(ctx, log, args...); err != nil {
		return "", err
	}
	raw, err := r.Exec.Output(ctx, "report", "-state", h, "-format", "json")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(reportPath, raw, 0o644); err != nil {
		return "", err
	}
	var hr huntReport
	_ = json.Unmarshal(raw, &hr)
	if r.Mode == ModePaid {
		if n, all := huntTasksFailed(raw); all {
			return hr.Budget.Settled, fmt.Errorf("%w: all %d Hunt tasks failed, see %s (an exhausted key or guardrail?)", ErrHuntRefused, n, log)
		}
	}
	return hr.Budget.Settled, nil
}

// candidates experiments every candidate of a Hunt report with spec (when
// there is one) and validates the reproduced ones while the library budget
// allows. It returns the candidate steps that did not finish.
func (r *Runner) candidates(ctx context.Context, l *Library, lr *LibraryRun, label, dir, h, reportPath, spec string, cands *[]CandidateRun, steps map[string]bool, save func() error) ([]string, error) {
	ids, err := candidateIDs(reportPath)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, cr := range *cands {
		have[cr.ID] = true
	}
	for _, id := range ids {
		if !have[id] {
			*cands = append(*cands, CandidateRun{ID: id})
		}
	}
	var unfinished []string
	for i := range *cands {
		cr := &(*cands)[i]
		short := shortID(cr.ID)
		if spec != "" {
			e := filepath.Join(dir, "exp-"+short)
			if err := step(steps, "experiment:"+cr.ID, e, save, func() error {
				r.logf("%s: experiment %s", label, short)
				cr.Experiment, cr.Refused, cr.Outcome, cr.Reason = "", "", "", ""
				if err := r.Exec.Run(ctx, e+".log", "experiment", "-hunt", h, "-work", lr.Work, "-spec", spec, "-candidate", cr.ID, "-state", e); err != nil {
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
		if cr.Outcome != "reproduced" || steps["validate:"+cr.ID] {
			continue
		}
		left, err := r.remaining(l)
		if err != nil {
			return nil, err
		}
		budget, ok, err := r.validateBudget(left)
		if err != nil {
			return nil, err
		}
		if !ok {
			cr.BudgetNote = fmt.Sprintf("library budget spent (%s left): not validated", left)
			_ = save()
			continue
		}
		cr.BudgetNote = ""
		v := filepath.Join(dir, "val-"+short)
		if err := step(steps, "validate:"+cr.ID, v, save, func() error {
			r.logf("%s: validate %s", label, short)
			bp := v + ".budget.json"
			if err := writeJSON(bp, budget); err != nil {
				return err
			}
			if err := r.Exec.Run(ctx, v+".log", "validate", "-experiment", cr.Experiment, "-state", v,
				"-model", r.Series.Path(r.Series.ValidateModel), "-prices", r.Series.Path(r.Series.Prices),
				"-budget", bp); err != nil {
				return err
			}
			cr.Validation = v
			cr.ValidateCost = r.settled(ctx, v)
			if cr.ValidateCost == "" {
				// Unknown spend counts as the whole budget given.
				cr.ValidateCost = budget.Limit.String()
			}
			return nil
		}); err != nil {
			unfinished = append(unfinished, err.Error())
		}
	}
	return unfinished, nil
}

// validateBudget is the series' validation budget capped by what the
// library has left.
func (r *Runner) validateBudget(left state.Money) (state.BudgetConfig, bool, error) {
	var b state.BudgetConfig
	raw, err := os.ReadFile(r.Series.Path(r.Series.ValidateBudget))
	if err != nil {
		return b, false, err
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return b, false, fmt.Errorf("validate_budget: %w", err)
	}
	b, ok := capped(b, left)
	return b, ok, nil
}

// export exports a Hunt with its experiments and validations, whenever its
// inputs changed (a validation finished on a rerun), and verifies it.
func (r *Runner) export(ctx context.Context, label, dir, h, x string, cands []CandidateRun, steps map[string]bool, exported *[]string, save func() error) error {
	var runs []string
	for _, cr := range cands {
		if cr.Experiment != "" {
			runs = append(runs, cr.Experiment)
		}
		if cr.Validation != "" {
			runs = append(runs, cr.Validation)
		}
	}
	if !equalStrings(runs, *exported) {
		delete(steps, "export")
	}
	return step(steps, "export", x, save, func() error {
		r.logf("%s: export", label)
		args := []string{"export", "-hunt", h}
		for _, run := range runs {
			args = append(args, "-run", run)
		}
		args = append(args, "-provenance", "real", "-out", x)
		if err := r.Exec.Run(ctx, x+".log", args...); err != nil {
			return err
		}
		if err := r.Exec.Run(ctx, x+"-verify.log", "export", "-verify", x); err != nil {
			return err
		}
		*exported = runs
		return nil
	})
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
		ID        string `json:"id"`
		Canonical string `json:"canonical"`
		Status    string `json:"status"`
	} `json:"coverage"`
	CoverageHistory []struct {
		UnitID string `json:"unit_id"`
		TaskID string `json:"task_id"`
	} `json:"coverage_history"`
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
	spent, _ := state.ParseMoney(r.Budget.Settled)
	return n, n > 0 && failed == n && len(r.Candidates) == 0 && spent == 0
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

// plannedMethods lists Class#name of the units the Hunt wave investigated:
// those a Hunt triage recorded (coverage history), so a unit Recon planned but
// the bounded wave left out does not count as selected. A report without
// history (older states) falls back to every unit neither blocked nor deferred.
func plannedMethods(raw []byte) map[string]bool {
	var r huntReport
	out := map[string]bool{}
	if json.Unmarshal(raw, &r) != nil {
		return out
	}
	waved := map[string]bool{}
	for _, h := range r.CoverageHistory {
		if strings.HasPrefix(h.TaskID, "triage-") {
			waved[h.UnitID] = true
		}
	}
	for _, u := range r.Coverage {
		if u.Status == "blocked" || u.Status == "deferred" {
			continue
		}
		if len(waved) > 0 && !waved[u.ID] {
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
