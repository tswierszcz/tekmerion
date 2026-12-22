package experiment

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tswierszcz/tekmerion/internal/harness"
	"github.com/tswierszcz/tekmerion/internal/hunt"
	"github.com/tswierszcz/tekmerion/internal/jsonx"
	"github.com/tswierszcz/tekmerion/internal/manifest"
	"github.com/tswierszcz/tekmerion/internal/prepare"
	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sandbox"
	"github.com/tswierszcz/tekmerion/internal/state"
)

type CaseJob struct {
	TaskID  string `json:"task_id"`
	CaseSHA string `json:"case_sha256"`
}

type Manifest struct {
	Schema             string            `json:"schema_version"`
	Mode               string            `json:"mode"`
	ParentSHA          string            `json:"parent_snapshot_sha256"`
	ParentRunID        string            `json:"parent_run_id"`
	PreparedSHA        string            `json:"prepared_manifest_sha256"`
	Work               string            `json:"prepared_work"`
	CandidateID        string            `json:"candidate_id"`
	CandidateCanonical string            `json:"candidate_canonical"`
	OccurrenceSHAs     []string          `json:"occurrence_sha256s"`
	SpecSHA            string            `json:"spec_sha256"`
	HarnessSHA         string            `json:"harness_sha256"`
	HarnessName        string            `json:"harness_name"`
	GeneratedInvoked   string            `json:"generated_invoked,omitempty"` // API a templated harness exercises
	PatchSHA           string            `json:"patch_sha256,omitempty"`
	Intake             *IntakeProvenance `json:"intake,omitempty"`
	Classpath          []string          `json:"classpath"`
	Cases              []CaseJob         `json:"cases"`
}

type Options struct {
	Hunt, Work, Spec, Candidate, State string
	// Intake is an optional saved CVE intake; a spec with harness_from intake
	// or correction.from intake takes the reproducer / patch from it.
	Intake *Intake
}

func hash(b []byte) string { v := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(v[:]) }

func put(ctx context.Context, s *state.Store, v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	a, err := s.Put(ctx, b, "application/json")
	if err != nil {
		return "", err
	}
	return a.SHA, nil
}

func decode(ctx context.Context, s *state.Store, sha string, v any) error {
	b, err := s.Get(ctx, sha)
	if err != nil {
		return err
	}
	return jsonx.Decode(b, v, false)
}

// Start creates a derived experiment run for one Hunt candidate. It runs
// nothing: the sandbox probe, the cases and the assessment are queued tasks.
func Start(ctx context.Context, o Options) error {
	if o.Hunt == "" || o.Work == "" || o.Spec == "" || o.Candidate == "" || o.State == "" {
		return fmt.Errorf("experiment requires hunt state, prepared work, spec, candidate and new state")
	}
	specRaw, err := os.ReadFile(o.Spec)
	if err != nil {
		return err
	}
	spec, err := ParseSpec(specRaw)
	if err != nil {
		return err
	}
	if spec.usesIntake() && o.Intake == nil {
		return fmt.Errorf("the spec takes its harness or correction from intake; pass -intake DIR")
	}
	var harnessSrc []byte
	switch {
	case spec.HarnessFrom == FromIntake:
		// taken from the intake once the parent Hunt run is checked
	case spec.Template != nil || spec.HarnessFrom == "candidate":
		spec.HarnessName = harness.GeneratedHarnessName + ".java" // rendered after the index is verified
	default:
		harnessPath := spec.Harness
		if !filepath.IsAbs(harnessPath) {
			harnessPath = filepath.Join(filepath.Dir(o.Spec), harnessPath)
		}
		harnessSrc, err = os.ReadFile(harnessPath)
		if err != nil {
			return err
		}
		if len(harnessSrc) > 256<<10 || !utf8.Valid(harnessSrc) {
			return fmt.Errorf("harness must be UTF-8 Java source of at most 256 KiB")
		}
	}
	parent, err := state.Open(ctx, o.Hunt)
	if err != nil {
		return err
	}
	defer parent.Close()
	snap, err := parent.Snapshot(ctx)
	if err != nil {
		return err
	}
	// A finished Hunt run is "failed" when some unit's Hunt task failed and was
	// recorded as blocked coverage; its accepted candidates remain usable.
	if snap.Run.Status != "completed" && snap.Run.Status != "failed" {
		return fmt.Errorf("experiment requires a finished Hunt run")
	}
	if err := parent.Verify(ctx, snap); err != nil {
		return err
	}
	var hm hunt.Manifest
	if err := decode(ctx, parent, snap.Run.ManifestSHA, &hm); err != nil {
		return fmt.Errorf("experiment parent must be a Hunt run: %w", err)
	}
	if hm.Schema != hunt.RunSchema {
		return fmt.Errorf("experiment parent must be a Hunt run")
	}
	runProperty, err := recon.SelectProperty(hm.Property)
	if err != nil {
		return err
	}
	if spec.Property != runProperty.Version {
		return fmt.Errorf("experiment spec property %q does not match the Hunt run property %q", spec.Property, runProperty.Version)
	}
	var intakePatch []byte
	var intakeProv *IntakeProvenance
	if o.Intake != nil {
		name, src, patch, prov, err := intakeSources(o.Intake, spec, hm)
		if err != nil {
			return err
		}
		if src != nil {
			spec.HarnessName, harnessSrc = name, src
		}
		intakePatch, intakeProv = patch, prov
	}
	mode := "checked-in-harness"
	if spec.HarnessFrom == FromIntake {
		mode = "intake-reproducer"
	}
	m := Manifest{Schema: RunSchema, Mode: mode, Intake: intakeProv, ParentRunID: snap.Run.ID, PreparedSHA: hm.PreparedSHA, CandidateID: o.Candidate, OccurrenceSHAs: []string{}, HarnessName: spec.HarnessName, Cases: []CaseJob{}}
	for _, c := range snap.Candidates {
		if c.ID == o.Candidate {
			m.CandidateCanonical = c.Canonical
		}
	}
	if m.CandidateCanonical == "" {
		return fmt.Errorf("candidate %s not found in Hunt run", o.Candidate)
	}
	for _, oc := range snap.Occurrences {
		if oc.CandidateID == o.Candidate {
			m.OccurrenceSHAs = append(m.OccurrenceSHAs, oc.PayloadSHA)
		}
	}
	v, err := prepare.Verify(o.Work)
	if err != nil {
		return err
	}
	if hash(v.RawManifest) != hm.PreparedSHA {
		return fmt.Errorf("prepared target differs from the Hunt run's preparation")
	}
	tmpl := spec.Template
	var probes *hunt.Probes
	if spec.HarnessFrom == "candidate" {
		if len(m.OccurrenceSHAs) == 0 {
			return fmt.Errorf("harness_from candidate: the candidate has no recorded occurrence")
		}
		// A candidate found from several units has one occurrence per unit,
		// and Hunt may propose the harness in only some of them: take the
		// first occurrence (in recorded order) that has one. The same
		// candidate's probes (object-exposure) ride along.
		for _, sha := range m.OccurrenceSHAs {
			var occ hunt.Occurrence
			if err := decode(ctx, parent, sha, &occ); err != nil {
				return fmt.Errorf("harness_from candidate: %w", err)
			}
			if probes == nil && occ.Hypothesis.Probes != nil {
				probes = occ.Hypothesis.Probes
			}
			if occ.Hypothesis.Harness != nil {
				tmpl = occ.Hypothesis.Harness
				break
			}
		}
		if tmpl == nil {
			return fmt.Errorf("harness_from candidate: no occurrence of the Hunt candidate proposed a harness")
		}
		if err := spec.checkMarkerPlacement(tmpl); err != nil {
			return fmt.Errorf("harness_from candidate: %w", err)
		}
	}
	// Object-exposure's default spec supplies property-agnostic placeholder
	// paths; the candidate's own probes name the paths that resolve on its
	// bean. Substitute them by case id so the benign path drives the normal
	// (and corrected-benign control) case and the breakout path the candidate
	// (and corrected-breakout) case.
	if spec.ExposeRuntimeType && probes != nil {
		spec.Cases = applyProbes(spec.Cases, probes)
	}
	// For bounded-measurement (O7) default specs whose candidate harness
	// measures thread allocation, switch the unset scaling rule to
	// amplification mode so allocated_bytes is evaluated instead of wall_ms.
	if spec.oracleName() == "bounded-measurement" && spec.Scaling == nil && tmpl != nil && tmpl.MeasureAllocation {
		spec.Scaling = &ScalingRule{Mode: "amplification"}
		if b, merr := json.Marshal(spec); merr == nil {
			specRaw = b
		}
	}
	if tmpl != nil {
		if spec.ExposeRuntimeType || spec.SurfaceDisclosure {
			// Render-time only: print the resolved object's runtime type for
			// the O9 oracle, or surface the result's text for the O2 canary
			// oracle. A copy, so a shared candidate template is not mutated.
			t := *tmpl
			t.ExposeRuntimeType = spec.ExposeRuntimeType
			t.SurfaceDisclosure = spec.SurfaceDisclosure
			tmpl = &t
		}
		source, invoked, rerr := tmpl.RenderWith(v.Index, harness.ClasspathLookup(filepath.Join(o.Work, "out"), v.Run.Artifacts.Classpath))
		if rerr != nil {
			return fmt.Errorf("harness template: %w", rerr)
		}
		harnessSrc = []byte(source)
		m.GeneratedInvoked = invoked
	}
	m.Classpath = append([]string{}, v.Run.Artifacts.Classpath...)
	for _, p := range m.Classpath {
		if filepath.IsAbs(p) || p != filepath.Clean(p) || strings.HasPrefix(p, "..") || strings.ContainsAny(p, ":\n") {
			return fmt.Errorf("unsupported classpath entry %q", p)
		}
	}
	if m.Work, err = filepath.Abs(o.Work); err != nil {
		return err
	}
	s, err := state.Create(ctx, o.State)
	if err != nil {
		return err
	}
	defer s.Close()
	for _, a := range snap.Artifacts {
		raw, err := parent.Get(ctx, a.SHA)
		if err != nil {
			return err
		}
		if _, err := s.Put(ctx, raw, a.MediaType); err != nil {
			return err
		}
	}
	if m.ParentSHA, err = put(ctx, s, snap); err != nil {
		return err
	}
	a, err := s.Put(ctx, specRaw, "application/json")
	if err != nil {
		return err
	}
	m.SpecSHA = a.SHA
	if a, err = s.Put(ctx, harnessSrc, "text/x-java"); err != nil {
		return err
	}
	m.HarnessSHA = a.SHA
	tasks := []state.TaskInput{{ID: "capabilities", Stage: "experiment-setup", InputSHA: m.SpecSHA}}
	if spec.Correction != nil {
		patch := intakePatch
		if spec.Correction.From != FromIntake {
			patchPath := spec.Correction.Patch
			if !filepath.IsAbs(patchPath) {
				patchPath = filepath.Join(filepath.Dir(o.Spec), patchPath)
			}
			if patch, err = os.ReadFile(patchPath); err != nil {
				return err
			}
		}
		if len(patch) == 0 || len(patch) > 256<<10 || !utf8.Valid(patch) {
			return fmt.Errorf("correction patch must be non-empty UTF-8 of at most 256 KiB")
		}
		if a, err = s.Put(ctx, patch, "text/x-diff"); err != nil {
			return err
		}
		m.PatchSHA = a.SHA
		tasks = append(tasks, state.TaskInput{ID: "correction", Stage: "experiment-setup", InputSHA: m.PatchSHA})
	}
	for _, c := range spec.Cases {
		sha, err := put(ctx, s, c)
		if err != nil {
			return err
		}
		job := CaseJob{TaskID: "case-" + c.ID, CaseSHA: sha}
		m.Cases = append(m.Cases, job)
		tasks = append(tasks, state.TaskInput{ID: job.TaskID, Stage: "experiment", InputSHA: sha})
	}
	tasks = append(tasks, state.TaskInput{ID: "assess", Stage: "assessment", InputSHA: m.SpecSHA})
	manifestSHA, err := put(ctx, s, m)
	if err != nil {
		return err
	}
	_, err = s.Start(ctx, manifestSHA, tasks)
	return err
}

// ParseHarnessReport extracts the tekmerion-harness-result-1 line from worker stdout.
func ParseHarnessReport(stdout []byte) (*HarnessReport, error) { return harnessReport(stdout) }

// ParseAllocatedBytes extracts the allocated_bytes metric printed by a
// measure_allocation harness.
func ParseAllocatedBytes(stdout []byte) int64 { return parseAllocatedBytes(stdout) }

// HarnessReport is the harness's own account of the call. It classifies
// exceptions only; the assertion never depends on it.
type HarnessReport struct {
	Schema    string `json:"schema_version"`
	Invoked   string `json:"invoked"`
	Exception string `json:"exception"`
}

type Observation struct {
	Schema       string         `json:"schema_version"`
	TaskID       string         `json:"task_id"`
	Attempt      int            `json:"attempt"`
	Case         Case           `json:"case"`
	Outcome      string         `json:"outcome"`
	Assertion    string         `json:"assertion"`
	Escapes      []string       `json:"entries_outside_confinement"`
	Reason       string         `json:"reason"`
	Harness      *HarnessReport `json:"harness_report,omitempty"`
	Metrics      *CaseMetrics   `json:"metrics,omitempty"`
	SandboxSHA   string         `json:"sandbox_result_sha256,omitempty"`
	Listing      *Listing       `json:"case_listing,omitempty"`
	TmpListing   *Listing       `json:"tmp_listing,omitempty"`
	TargetBefore string         `json:"prepared_manifest_before,omitempty"`
	TargetAfter  string         `json:"prepared_manifest_after,omitempty"`
}

func load(ctx context.Context, s *state.Store) (*state.Snapshot, Manifest, Spec, error) {
	var m Manifest
	var spec Spec
	snap, err := s.Snapshot(ctx)
	if err != nil {
		return nil, m, spec, err
	}
	if err := decode(ctx, s, snap.Run.ManifestSHA, &m); err != nil {
		return nil, m, spec, err
	}
	if m.Schema != RunSchema {
		return nil, m, spec, fmt.Errorf("not an experiment run")
	}
	raw, err := s.Get(ctx, m.SpecSHA)
	if err != nil {
		return nil, m, spec, err
	}
	spec, err = ParseSpec(raw)
	return snap, m, spec, err
}

func task(snap *state.Snapshot, id string) (state.Task, error) {
	for _, t := range snap.Tasks {
		if t.ID == id {
			return t, nil
		}
	}
	return state.Task{}, fmt.Errorf("missing task %s", id)
}

func completed(snap *state.Snapshot, id string) (string, bool) {
	for _, a := range snap.Attempts {
		if a.TaskID == id && a.Outcome == "completed" {
			return a.ResultSHA, true
		}
	}
	return "", false
}

func worker() string { return "experiment-" + rand.Text() }

// Resume runs the remaining tasks in order. Completed work is never rerun; an
// interrupted case reruns in a fresh scratch directory as a new attempt.
func Resume(ctx context.Context, dir string) error {
	// Sandbox mounts need absolute host paths; a relative -state would make
	// every case "blocked" before any target code ran.
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	s, err := state.Open(ctx, dir)
	if err != nil {
		return err
	}
	defer s.Close()
	snap, m, spec, err := load(ctx, s)
	if err != nil {
		return err
	}
	if snap.Run.Status != "running" {
		return nil
	}
	lease := time.Duration(spec.Limits.WallSeconds)*time.Second + 2*time.Minute
	// Worker scratch lives beside the ledger; each attempt gets a fresh directory.
	if err := os.MkdirAll(filepath.Join(dir, "scratch"), 0700); err != nil {
		return err
	}
	if t, err := task(snap, "capabilities"); err != nil {
		return err
	} else if t.Status != "completed" {
		claim, err := s.Claim(ctx, snap.Run.ID, t.ID, worker(), lease)
		if err != nil {
			return err
		}
		caps, err := sandbox.Probe(ctx, spec.Limits, filepath.Join(dir, "scratch", "capabilities-"+strconv.Itoa(claim.Number)))
		if err != nil {
			return finishErr(s, *claim, err)
		}
		sha, err := put(ctx, s, caps)
		if err != nil {
			return err
		}
		if err := s.Finish(ctx, *claim, "completed", sha, ""); err != nil {
			return err
		}
	}
	if snap, err = s.Snapshot(ctx); err != nil {
		return err
	}
	capsSHA, _ := completed(snap, "capabilities")
	var caps sandbox.Capabilities
	if err := decode(ctx, s, capsSHA, &caps); err != nil {
		return err
	}
	oracle, err := selectOracle(spec.oracleName())
	if err != nil {
		return err
	}
	var variant *VariantRecord
	if m.PatchSHA != "" {
		if variant, err = correction(ctx, s, dir, snap, m, caps); err != nil {
			return err
		}
		if snap, err = s.Snapshot(ctx); err != nil {
			return err
		}
	}
	for _, job := range m.Cases {
		t, err := task(snap, job.TaskID)
		if err != nil {
			return err
		}
		if t.Status == "completed" {
			continue
		}
		if t.Status == "failed" {
			return fmt.Errorf("experiment case %s failed; inspect its diagnostic", job.TaskID)
		}
		var c Case
		if err := decode(ctx, s, job.CaseSHA, &c); err != nil {
			return err
		}
		claim, err := s.Claim(ctx, snap.Run.ID, job.TaskID, worker(), lease)
		if err != nil {
			return err
		}
		obs, err := runCase(ctx, s, dir, m, spec, oracle, caps, variant, c, *claim)
		if err != nil {
			return finishErr(s, *claim, err)
		}
		sha, err := put(ctx, s, obs)
		if err != nil {
			return err
		}
		if err := s.Finish(ctx, *claim, "completed", sha, ""); err != nil {
			return err
		}
	}
	if snap, err = s.Snapshot(ctx); err != nil {
		return err
	}
	if t, err := task(snap, "assess"); err != nil || t.Status == "completed" {
		return err
	}
	a := Assessment{Schema: AssessSchema, CandidateID: m.CandidateID, CapabilitiesSHA: capsSHA, Defect: "candidate", Novelty: "undetermined", Cases: []CaseSummary{}}
	for _, job := range m.Cases {
		sha, ok := completed(snap, job.TaskID)
		if !ok {
			return fmt.Errorf("case %s has no completed observation", job.TaskID)
		}
		var o Observation
		if err := decode(ctx, s, sha, &o); err != nil {
			return err
		}
		a.Cases = append(a.Cases, CaseSummary{TaskID: job.TaskID, CaseID: o.Case.ID, Role: o.Case.Role, Variant: o.Case.VariantName(), Outcome: o.Outcome, Assertion: o.Assertion, Metrics: o.Metrics, ObservationSHA: sha})
	}
	assess(&a, spec)
	claim, err := s.Claim(ctx, snap.Run.ID, "assess", worker(), time.Minute)
	if err != nil {
		return err
	}
	sha, err := put(ctx, s, a)
	if err != nil {
		return err
	}
	return s.CommitReproduction(ctx, *claim, sha, state.Reproduction{TaskID: "assess", CandidateID: a.CandidateID, Outcome: a.Outcome, Reason: a.Reason, PayloadSHA: sha})
}

// finishErr retains a host-side failure as an immutable diagnostic. A
// cancelled context leaves the attempt interrupted so resume can retry it.
func finishErr(s *state.Store, c state.Claim, cause error) error {
	outcome := "failed"
	if errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
		outcome = "interrupted"
	}
	if err := s.Finish(context.Background(), c, outcome, "", cause.Error()); err != nil {
		return fmt.Errorf("%v (recording it failed: %v)", cause, err)
	}
	return cause
}

func preparedSHA(work string) (string, error) {
	v, err := prepare.Verify(work)
	if err != nil {
		return "", err
	}
	return hash(v.RawManifest), nil
}

func runCase(ctx context.Context, s *state.Store, dir string, m Manifest, spec Spec, oracle Oracle, caps sandbox.Capabilities, variant *VariantRecord, c Case, claim state.Claim) (Observation, error) {
	o := Observation{Schema: CaseSchema, TaskID: claim.TaskID, Attempt: claim.Number, Case: c, Assertion: "not_evaluated", Escapes: []string{}}
	if !caps.OK {
		failed := []string{}
		for _, v := range caps.Checks {
			if !v.OK {
				failed = append(failed, v.Name)
			}
		}
		if caps.Error != "" {
			failed = append(failed, caps.Error)
		}
		o.Outcome, o.Reason = "blocked", "sandbox capabilities not established: "+strings.Join(failed, "; ")
		return o, nil
	}
	before, err := preparedSHA(m.Work)
	o.TargetBefore = before
	if err != nil || before != m.PreparedSHA {
		o.Outcome, o.Reason = "invalidated", fmt.Sprintf("prepared target does not match the run before execution: %v", err)
		return o, nil
	}
	target, classpath := filepath.Join(m.Work, "out"), m.Classpath
	checkVariant := func() error { return nil }
	if c.VariantName() == Corrected {
		if variant == nil || variant.Variant == nil {
			reason := "no corrected variant was recorded"
			if variant != nil {
				reason = variant.Error
			}
			o.Outcome, o.Reason = "variant_unavailable", "corrected variant unavailable: "+reason
			return o, nil
		}
		target, classpath = filepath.Join(variant.Dir, "out"), variant.Variant.Artifacts.Classpath
		checkVariant = func() error { return prepare.CheckVariant(variant.Dir, variant.Variant, variant.Outputs) }
		if err := checkVariant(); err != nil {
			o.Outcome, o.Reason = "invalidated", "corrected variant does not match its record before execution: "+err.Error()
			return o, nil
		}
	}
	scratch := filepath.Join(dir, "scratch", fmt.Sprintf("%s-%d", claim.TaskID, claim.Number))
	caseDir, tmpDir := filepath.Join(scratch, "case"), filepath.Join(scratch, "tmp")
	if err := os.MkdirAll(filepath.Join(caseDir, "jail"), 0700); err != nil {
		return o, err
	}
	if err := os.Mkdir(tmpDir, 0700); err != nil {
		return o, err
	}
	harnessHost := filepath.Join(dir, "artifacts", strings.TrimPrefix(m.HarnessSHA, "sha256:"))
	if _, err := s.Get(ctx, m.HarnessSHA); err != nil {
		return o, err
	}
	cp := make([]string, len(classpath))
	for i, p := range classpath {
		if filepath.IsAbs(p) || p != filepath.Clean(p) || strings.HasPrefix(p, "..") || strings.ContainsAny(p, ":\n") {
			return o, fmt.Errorf("unsupported classpath entry %q", p)
		}
		cp[i] = "/target/" + filepath.ToSlash(p)
	}
	// The oracle plants its per-case evidence (O1 contributes nothing, so its
	// argv, classpath and mounts are unchanged) and hands back mounts, extra
	// classpath entries, extra harness arguments and the secrets Evaluate will
	// search for.
	plan, err := oracle.Prepare(c, scratch)
	if err != nil {
		return o, err
	}
	cp = append(append(append([]string{}, plan.ClasspathFirst...), cp...), plan.Classpath...)
	caseScale := c.Scale
	if caseScale <= 0 {
		caseScale = 1
	}
	argv := []string{"java", "-XX:-UsePerfData", "-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1", "-Xss1m", fmt.Sprintf("-Xmx%dm", spec.HeapMB), "-Djava.io.tmpdir=/tmp",
		fmt.Sprintf("-Dtekmerion.scale=%d", caseScale),
		"-cp", strings.Join(cp, ":"), "/harness/" + m.HarnessName, "/case/jail"}
	argv = append(argv, SubstituteEndpoint(substituteMarker(c.Args, plan.Marker), plan.Endpoint)...)
	argv = append(argv, plan.Args...)
	mounts := []sandbox.Mount{
		{Host: target, Path: "/target"},
		{Host: harnessHost, Path: "/harness/" + m.HarnessName},
		{Host: caseDir, Path: "/case", Writable: true},
	}
	mounts = append(mounts, plan.Mounts...)
	r, err := sandbox.Run(ctx, sandbox.Spec{Argv: argv, Dir: "/case", Tmp: tmpDir, Limits: spec.Limits, Mounts: mounts, Prelude: plan.Prelude})
	if err != nil {
		return o, err
	}
	inputBytes := 0
	for _, a := range c.Args {
		inputBytes += len(a)
	}
	o.Metrics = &CaseMetrics{Scale: c.Scale, DurationMS: r.DurationMS, CPUTimeMS: r.CPUTimeMS, PeakRSSBytes: r.PeakRSSBytes, InputBytes: int64(inputBytes), AllocatedBytes: parseAllocatedBytes(r.Stdout)}
	if o.SandboxSHA, err = put(ctx, s, r); err != nil {
		return o, err
	}
	after, err := preparedSHA(m.Work)
	o.TargetAfter = after
	if err != nil || after != m.PreparedSHA {
		o.Outcome, o.Reason = "invalidated", fmt.Sprintf("prepared target changed during the experiment: %v", err)
		return o, nil
	}
	if err := checkVariant(); err != nil {
		o.Outcome, o.Reason = "invalidated", "corrected variant changed during the experiment: "+err.Error()
		return o, nil
	}
	promotedFiles := map[string][]byte{}
	promote := func(prefix string) func(string, []byte) (string, error) {
		return func(rel string, b []byte) (string, error) {
			a, err := s.Put(ctx, b, "application/octet-stream")
			if err != nil {
				return "", err
			}
			promotedFiles[prefix+rel] = append([]byte(nil), b...)
			return a.SHA, nil
		}
	}
	// /case and /tmp are the only writable locations in the worker; anything
	// there outside the confinement directory is an escape.
	listing, err := Observe(caseDir, promote("/case/"))
	if err != nil {
		return o, err
	}
	tmp, err := Observe(tmpDir, promote("/tmp/"))
	if err != nil {
		return o, err
	}
	conns, err := readLoopbackLog(plan.LoopbackLog)
	if err != nil {
		return o, err
	}
	o.Listing, o.TmpListing = &listing, &tmp
	o.Harness, err = harnessReport(r.Stdout)
	v := oracle.Evaluate(OracleInput{Case: &listing, Tmp: &tmp, Harness: o.Harness, Output: r.Stdout, OutputTruncated: r.StdoutTruncated, Files: promotedFiles, Connections: conns, Secrets: plan.Secrets})
	o.Escapes, o.Assertion = v.Violations, v.Assertion
	o.Outcome, o.Reason = classify(r, o.Harness, err, v)
	return o, nil
}

// parseAllocatedBytes reads the last "tekmerion-metric allocated_bytes <n>"
// line a measure_allocation harness prints; it returns 0 when absent or when
// the platform reported -1 (no usable signal).
func parseAllocatedBytes(stdout []byte) int64 {
	const prefix = "tekmerion-metric allocated_bytes "
	var got int64
	for _, line := range bytes.Split(stdout, []byte("\n")) {
		s := strings.TrimSpace(string(line))
		if !strings.HasPrefix(s, prefix) {
			continue
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(s[len(prefix):]), 10, 64); err == nil && n > 0 {
			got = n
		}
	}
	return got
}

func harnessReport(stdout []byte) (*HarnessReport, error) {
	lines := bytes.Split(bytes.TrimSpace(stdout), []byte("\n"))
	last := lines[len(lines)-1]
	var h HarnessReport
	if err := jsonx.Decode(last, &h, false); err != nil {
		return nil, fmt.Errorf("harness report: %w", err)
	}
	if h.Schema != harness.HarnessSchema || h.Invoked == "" {
		return nil, fmt.Errorf("harness report must be %s and name the invoked API", harness.HarnessSchema)
	}
	return &h, nil
}

// classify combines the worker's termination, the harness report and the
// oracle's verdict. Any doubt about the run outranks the assertion, so the
// worker-failure outcomes are decided here; the oracle supplies the prose for
// the three assertion-derived outcomes.
func classify(r *sandbox.Result, h *HarnessReport, herr error, v Verdict) (string, string) {
	switch {
	case r.TimedOut:
		return "timeout", fmt.Sprintf("wall limit of %d s reached; assertion %s", r.Limits.WallSeconds, v.Assertion)
	case r.Signal != "":
		return "resource_limit", fmt.Sprintf("worker terminated by signal %s (memory, task or CPU limit, not distinguished); assertion %s", r.Signal, v.Assertion)
	case r.Exit != 0:
		return "harness_error", fmt.Sprintf("harness exited with status %d; assertion %s", r.Exit, v.Assertion)
	case herr != nil:
		return "harness_error", herr.Error() + "; assertion " + v.Assertion
	case v.Assertion == "not_evaluated":
		return "harness_error", "worker output exceeded the observation bounds"
	case v.Assertion == "violated":
		return "property_violated", v.ViolatedReason
	case h.Exception != "":
		return "target_exception", v.ExceptionReason
	}
	return "property_held", v.HeldReason
}

type CaseSummary struct {
	TaskID         string       `json:"task_id"`
	CaseID         string       `json:"case_id"`
	Role           string       `json:"role"`
	Variant        string       `json:"variant"`
	Outcome        string       `json:"outcome"`
	Assertion      string       `json:"assertion"`
	Metrics        *CaseMetrics `json:"metrics,omitempty"`
	ObservationSHA string       `json:"observation_sha256"`
}

type Assessment struct {
	Schema          string          `json:"schema_version"`
	CandidateID     string          `json:"candidate_id"`
	Outcome         string          `json:"reproduction"`
	Reason          string          `json:"reason"`
	Defect          string          `json:"defect"`
	Novelty         string          `json:"novelty"`
	CapabilitiesSHA string          `json:"capabilities_sha256"`
	Scaling         *ScalingVerdict `json:"scaling,omitempty"`
	Cases           []CaseSummary   `json:"cases"`
	Gaps            []string        `json:"gaps"`
}

// PendingVerificationGap is true of an experiment run and false inside the
// validation run that performs that verification, which drops it.
const PendingVerificationGap = "independent verification (RH-T5) has not run; defect remains candidate"

// applyProbes rewrites the default object-exposure cases' arguments with a
// candidate's own probe paths, keyed by case id: a "benign" case takes the
// benign path, a "breakout" case the breakout path (so benign/corrected-benign
// and breakout/corrected-breakout line up). Returns a copy; cases whose id
// mentions neither are left unchanged.
func applyProbes(cases []Case, p *hunt.Probes) []Case {
	out := append([]Case(nil), cases...)
	for i := range out {
		switch {
		case strings.Contains(out[i].ID, "benign"):
			out[i].Args = []string{p.Benign}
		case strings.Contains(out[i].ID, "breakout"):
			out[i].Args = []string{p.Breakout}
		}
	}
	return out
}

// assess derives the reproduction axis with fixed rules: every candidate case
// must violate the property while every normal and control case holds it. For
// O7 (bounded-measurement), reproduction is decided by EvaluateScaling across
// completed scaled candidate cases (a limit kill alone is never a violation).
// It never changes the defect or novelty axes.
func assess(a *Assessment, spec Spec) {
	a.Gaps = []string{
		"the assertion observes host-collected post-exit evidence for oracle " + spec.oracleName() + "; effects outside that oracle's scope are not observed",
		"the harness is checked in or rendered from a template; it is not independently reviewed in this run",
		PendingVerificationGap,
	}
	roles := map[string]bool{}
	var blocked, invalid, unclear []string
	allViolated, allHeld, othersHeld := true, true, true
	for _, c := range a.Cases {
		roles[c.Role] = true
		switch c.Outcome {
		case "blocked":
			blocked = append(blocked, c.CaseID)
		case "invalidated":
			invalid = append(invalid, c.CaseID)
		}
		// A control may preserve the property by rejecting the input, so its
		// target exception counts as holding when the assertion held.
		controlHeld := c.Role == "control" && c.Outcome == "target_exception" && c.Assertion == "held"
		if c.Role == "candidate" {
			allViolated = allViolated && c.Outcome == "property_violated"
			allHeld = allHeld && c.Outcome == "property_held"
			if c.Outcome != "property_violated" && c.Outcome != "property_held" {
				unclear = append(unclear, c.CaseID+"="+c.Outcome)
			}
		} else if c.Outcome != "property_held" && !controlHeld {
			othersHeld = false
			unclear = append(unclear, c.CaseID+"="+c.Outcome)
		}
	}
	if !roles["control"] {
		a.Gaps = append(a.Gaps, "no property-preserving control case was supplied")
	}
	for _, c := range a.Cases {
		if c.Role == "control" && c.Variant == Corrected {
			a.Gaps = append(a.Gaps, "the corrected control uses an operator-supplied patch of the same revision; the patch is recorded but not independently reviewed")
			break
		}
	}
	if spec.oracleName() == "bounded-measurement" {
		rule := ScalingRule{}
		if spec.Scaling != nil {
			rule = *spec.Scaling
		}
		sv := EvaluateScaling(a.Cases, rule)
		a.Scaling = &sv
		switch {
		case len(blocked) > 0:
			a.Outcome, a.Reason = "blocked", "sandbox capabilities were not established; no target code ran"
		case len(invalid) > 0:
			a.Outcome, a.Reason = "inconclusive", "prepared target did not match the run for cases: "+strings.Join(invalid, ", ")
		case !othersHeld:
			a.Outcome, a.Reason = "inconclusive", "mixed or unclear normal/control outcomes: "+strings.Join(unclear, ", ")
		case sv.Violated && !sv.ControlViolated:
			a.Outcome, a.Reason = "reproduced", sv.Reason
		case allHeld && othersHeld && !sv.ControlViolated:
			a.Outcome, a.Reason = "not_reproduced", sv.Reason
		default:
			if len(unclear) > 0 {
				a.Outcome, a.Reason = "inconclusive", sv.Reason+"; unclear cases: "+strings.Join(unclear, ", ")
			} else {
				a.Outcome, a.Reason = "inconclusive", sv.Reason
			}
		}
		return
	}
	switch {
	case len(blocked) > 0:
		a.Outcome, a.Reason = "blocked", "sandbox capabilities were not established; no target code ran"
	case len(invalid) > 0:
		a.Outcome, a.Reason = "inconclusive", "prepared target did not match the run for cases: "+strings.Join(invalid, ", ")
	case allViolated && othersHeld:
		a.Outcome, a.Reason = "reproduced", "every candidate case violated the "+spec.oracleName()+" oracle while every normal/control case held the property"
	case allHeld && othersHeld:
		a.Outcome, a.Reason = "not_reproduced", "every case held the property within the observed scope; the prediction was not observed"
	default:
		a.Outcome, a.Reason = "inconclusive", "mixed or unclear case outcomes: "+strings.Join(unclear, ", ")
	}
}

const VariantRecordSchema = "tekmerion-variant-record-1"

// VariantRecord is the correction task's result. A patch that does not apply
// or a failed build is recorded, not hidden: control cases on the corrected
// variant then report variant_unavailable.
type VariantRecord struct {
	Schema  string            `json:"schema_version"`
	Dir     string            `json:"dir"`
	Variant *prepare.Variant  `json:"variant,omitempty"`
	Outputs manifest.Outputs  `json:"outputs"`
	Sources map[string]string `json:"corrected_sources"`
	Error   string            `json:"error,omitempty"`
}

// correction builds the corrected variant once, outside the target sandbox,
// with the project's own recipe and network policy (as TM1 preparation).
func correction(ctx context.Context, s *state.Store, dir string, snap *state.Snapshot, m Manifest, caps sandbox.Capabilities) (*VariantRecord, error) {
	t, err := task(snap, "correction")
	if err != nil {
		return nil, err
	}
	if t.Status != "completed" {
		claim, err := s.Claim(ctx, snap.Run.ID, t.ID, worker(), 30*time.Minute)
		if err != nil {
			return nil, err
		}
		rec := VariantRecord{Schema: VariantRecordSchema, Dir: filepath.Join(dir, "variants", fmt.Sprintf("corrected-%d", claim.Number)), Sources: map[string]string{}}
		v, err := prepare.Verify(m.Work)
		switch {
		case !caps.OK:
			rec.Error = "not built: sandbox capabilities were not established"
		case err != nil || hash(v.RawManifest) != m.PreparedSHA:
			rec.Error = fmt.Sprintf("not built: prepared target does not match the run (%v)", err)
		default:
			rec.Outputs = v.Project.Build.Outputs
			patch, err := s.Get(ctx, m.PatchSHA)
			if err != nil {
				return nil, finishErr(s, *claim, err)
			}
			if err := os.MkdirAll(filepath.Dir(rec.Dir), 0700); err != nil {
				return nil, finishErr(s, *claim, err)
			}
			built, err := prepare.BuildVariant(ctx, v, patch, rec.Dir, io.Discard)
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, finishErr(s, *claim, err)
			}
			if err != nil {
				rec.Error = err.Error()
			} else {
				rec.Variant = built
				for _, f := range built.Changed {
					if !strings.HasPrefix(f.After, "sha256:") {
						continue
					}
					raw, err := prepare.ReadFile(filepath.Join(rec.Dir, "src"), f.Path, 2<<20)
					if err != nil {
						return nil, finishErr(s, *claim, err)
					}
					a, err := s.Put(ctx, raw, "text/plain")
					if err != nil || a.SHA != f.After {
						return nil, finishErr(s, *claim, fmt.Errorf("corrected source %s changed while recording (%v)", f.Path, err))
					}
					rec.Sources[f.Path] = a.SHA
				}
			}
		}
		sha, err := put(ctx, s, rec)
		if err != nil {
			return nil, err
		}
		if err := s.Finish(ctx, *claim, "completed", sha, ""); err != nil {
			return nil, err
		}
		return &rec, nil
	}
	sha, _ := completed(snap, "correction")
	var rec VariantRecord
	if err := decode(ctx, s, sha, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

const ReplaySchema = "tekmerion-replay-1"

// ReplayResult is a fresh-worker rerun of every case of a saved experiment.
type ReplayResult struct {
	Schema          string        `json:"schema_version"`
	CapabilitiesSHA string        `json:"capabilities_sha256"`
	Assessment      Assessment    `json:"assessment"`
	Cases           []CaseSummary `json:"cases"`
}

// Replay probes the sandbox again and reruns every case in fresh workers and
// fresh scratch directories under dir, saving evidence in s. s must hold the
// experiment's spec, harness and patch artifacts (a derived run copies them).
// The original experiment's observations are never read.
func Replay(ctx context.Context, s *state.Store, dir string, m Manifest, spec Spec, variant *VariantRecord, prefix string, attempt int) (*ReplayResult, error) {
	dir, err := filepath.Abs(dir) // sandbox mounts need absolute host paths
	if err != nil {
		return nil, err
	}
	scratch := filepath.Join(dir, "scratch")
	if err := os.MkdirAll(scratch, 0700); err != nil {
		return nil, err
	}
	caps, err := sandbox.Probe(ctx, spec.Limits, filepath.Join(scratch, fmt.Sprintf("%s-capabilities-%d", prefix, attempt)))
	if err != nil {
		return nil, err
	}
	r := &ReplayResult{Schema: ReplaySchema, Cases: []CaseSummary{}}
	if r.CapabilitiesSHA, err = put(ctx, s, caps); err != nil {
		return nil, err
	}
	oracle, err := selectOracle(spec.oracleName())
	if err != nil {
		return nil, err
	}
	a := Assessment{Schema: AssessSchema, CandidateID: m.CandidateID, CapabilitiesSHA: r.CapabilitiesSHA, Defect: "candidate", Novelty: "undetermined", Cases: []CaseSummary{}}
	for _, c := range spec.Cases {
		claim := state.Claim{TaskID: prefix + "-" + c.ID, Number: attempt}
		o, err := runCase(ctx, s, dir, m, spec, oracle, *caps, variant, c, claim)
		if err != nil {
			return nil, err
		}
		sha, err := put(ctx, s, o)
		if err != nil {
			return nil, err
		}
		a.Cases = append(a.Cases, CaseSummary{TaskID: claim.TaskID, CaseID: c.ID, Role: c.Role, Variant: c.VariantName(), Outcome: o.Outcome, Assertion: o.Assertion, Metrics: o.Metrics, ObservationSHA: sha})
	}
	assess(&a, spec)
	r.Assessment, r.Cases = a, a.Cases
	return r, nil
}

// Load reads a saved experiment run's snapshot, manifest and spec.
func Load(ctx context.Context, s *state.Store) (*state.Snapshot, Manifest, Spec, error) {
	return load(ctx, s)
}

// Completed returns the accepted result artifact of a task.
func Completed(snap *state.Snapshot, id string) (string, bool) { return completed(snap, id) }
