package validate

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"time"

	"github.com/tswierszcz/tekmerion/internal/experiment"
	"github.com/tswierszcz/tekmerion/internal/gateway"
	"github.com/tswierszcz/tekmerion/internal/hunt"
	"github.com/tswierszcz/tekmerion/internal/jsonx"
	"github.com/tswierszcz/tekmerion/internal/llm"
	"github.com/tswierszcz/tekmerion/internal/llm/envelope"
	"github.com/tswierszcz/tekmerion/internal/llm/scorecard"
	"github.com/tswierszcz/tekmerion/internal/pricing"
	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/state"
)

type Config recon.Config

type Manifest struct {
	Schema          string `json:"schema_version"`
	Mode            string `json:"mode"`
	ParentSHA       string `json:"parent_snapshot_sha256"`
	ParentRunID     string `json:"parent_run_id"`
	Experiment      string `json:"experiment_state"`
	CandidateID     string `json:"candidate_id"`
	ContextSHA      string `json:"context_sha256"`
	PromptSHA       string `json:"prompt_sha256"`
	InstructionsSHA string `json:"instructions_sha256"`
	Rules           string `json:"rules"`
	HasSecond       bool   `json:"has_second_verifier,omitempty"`
}

type Options struct {
	Experiment, State string
	Offline           bool
	Replay            []byte
	Model             *Config
	// Optional OW-10 second verifier (replay or paid model) for multi-model
	// consensus; disagreement narrows a would-be confirmed label to needs_validation.
	SecondReplay []byte
	SecondModel  *Config
	// Optional OW-10 scorecard cheap-route policy attached to paid verifier tasks.
	CheapModel *Config
	ShadowRate *float64
	Prices     []byte
	Budget     *state.BudgetConfig
}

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

func addUnique(list []string, seen map[string]bool, v ...string) []string {
	for _, x := range v {
		if !seen[x] {
			seen[x] = true
			list = append(list, x)
		}
	}
	return list
}

// BuildContext derives the verifier's fresh context from a completed
// experiment run. It is deterministic for the same saved state, so an
// operator can compute the input identity before preparing a replay.
func BuildContext(ctx context.Context, dir string) (Context, *state.Snapshot, error) {
	c := Context{Schema: ContextSchema, PromptSHA: hash([]byte(prompt)), Claims: []Claim{}, Static: []Static{}, Excerpts: []recon.Excerpt{}, Declarations: []string{}, Gaps: []string{}}
	s, err := state.Open(ctx, dir)
	if err != nil {
		return c, nil, err
	}
	defer s.Close()
	snap, m, spec, err := experiment.Load(ctx, s)
	if err != nil {
		return c, nil, err
	}
	if snap.Run.Status != "completed" || len(snap.Reproductions) != 1 {
		return c, nil, fmt.Errorf("validation requires a completed experiment with a reproduction assessment")
	}
	if err := s.Verify(ctx, snap); err != nil {
		return c, nil, err
	}
	c.CandidateID, c.Canonical = m.CandidateID, m.CandidateCanonical
	excerpts, gaps := map[string]bool{}, map[string]bool{}
	// This run is the independent verification; the experiment's
	// "has not run" gap would contradict its own decision.
	gaps[experiment.PendingVerificationGap] = true
	for i, sha := range m.OccurrenceSHAs {
		var o hunt.Occurrence
		if err := decode(ctx, s, sha, &o); err != nil {
			return c, nil, err
		}
		var hc hunt.Context
		if err := decode(ctx, s, o.ContextSHA, &hc); err != nil {
			return c, nil, err
		}
		h := o.Hypothesis
		if i == 0 {
			c.Repository, c.RootCause, c.Anchor, c.Declarations = hc.Repository, h.RootCause, h.Anchor, hc.Declarations
		}
		c.Claims = append(c.Claims, ClaimsFor(i, h)...)
		st := Static{Entry: hc.Entry.Method.Class + "#" + hc.Entry.Method.Name + hc.Entry.Method.Descriptor, Execution: o.Static.Execution}
		if len(o.Static.Result) > 0 {
			var axes struct {
				Resolution string `json:"resolution"`
				Search     struct {
					State string `json:"state"`
				} `json:"search"`
				Model struct {
					State string `json:"state"`
				} `json:"model"`
			}
			if err := json.Unmarshal(o.Static.Result, &axes); err != nil {
				return c, nil, err
			}
			st.Resolution, st.Search, st.Model = axes.Resolution, axes.Search.State, axes.Model.State
		}
		c.Static = append(c.Static, st)
		for _, e := range hc.Excerpts {
			key := fmt.Sprintf("%s|%s|%d|%d", e.Path, e.SHA, e.Start, e.End)
			if !excerpts[key] {
				excerpts[key] = true
				c.Excerpts = append(c.Excerpts, e)
			}
		}
		c.Gaps = addUnique(c.Gaps, gaps, hc.Gaps...)
	}
	if len(c.Claims) == 0 {
		return c, nil, fmt.Errorf("experiment candidate has no recorded occurrence")
	}
	c.Excerpts = withoutContainedExcerpts(c.Excerpts)
	for i := range c.Excerpts {
		c.Excerpts[i].ID = fmt.Sprintf("e%d", i+1) // the verifier cites by this id
	}
	r := snap.Reproductions[0]
	var a experiment.Assessment
	if err := decode(ctx, s, r.PayloadSHA, &a); err != nil {
		return c, nil, err
	}
	c.Gaps = addUnique(c.Gaps, gaps, a.Gaps...)
	harness, err := s.Get(ctx, m.HarnessSHA)
	if err != nil {
		return c, nil, err
	}
	c.Experiment = ExperimentEvidence{Reproduction: r.Outcome, Reason: r.Reason, Property: spec.Property, Oracle: spec.Oracle, Scaling: a.Scaling, HarnessName: m.HarnessName, Harness: string(harness), GeneratedInvoked: m.GeneratedInvoked, Cases: []CaseEvidence{}}
	if m.PatchSHA != "" {
		patch, err := s.Get(ctx, m.PatchSHA)
		if err != nil {
			return c, nil, err
		}
		c.Experiment.Patch = string(patch)
	}
	for _, cs := range a.Cases {
		var o experiment.Observation
		if err := decode(ctx, s, cs.ObservationSHA, &o); err != nil {
			return c, nil, err
		}
		e := CaseEvidence{ID: o.Case.ID, Role: o.Case.Role, Variant: o.Case.VariantName(), Description: o.Case.Description, Args: o.Case.Args, Outcome: o.Outcome, Assertion: o.Assertion, Escapes: o.Escapes, Metrics: cs.Metrics}
		if o.Harness != nil {
			e.Exception = o.Harness.Exception
		}
		c.Experiment.Cases = append(c.Experiment.Cases, e)
	}
	c.Gaps = addUnique(c.Gaps, gaps, "the verifier sees bounded excerpts only; cross-class and runtime behavior outside them remain unexamined")
	c.Identity = identity(c)
	if b, _ := json.Marshal(c); len(b) > 96<<10 {
		return c, nil, fmt.Errorf("verifier context exceeds 96 KiB")
	}
	return c, snap, nil
}

// withoutContainedExcerpts drops each excerpt whose lines lie wholly inside
// another excerpt of the same file and digest, keeping order. Hunt contexts
// of a wide class carry the whole class next to excerpts of its methods, and
// several occurrences repeat them; the covering excerpt already supplies
// every line a citation of a dropped one could name, so dropping them only
// keeps the same lines from filling the context budget twice. Of two equal
// ranges (already de-duplicated upstream unless their kinds differ) the
// first is kept.
func withoutContainedExcerpts(in []recon.Excerpt) []recon.Excerpt {
	out := make([]recon.Excerpt, 0, len(in))
	for i, e := range in {
		contained := false
		for j, f := range in {
			if i == j || e.Path != f.Path || e.SHA != f.SHA || f.Start > e.Start || f.End < e.End {
				continue
			}
			// f covers e; an equal range drops only the later one.
			if f.Start < e.Start || f.End > e.End || j < i {
				contained = true
				break
			}
		}
		if !contained {
			out = append(out, e)
		}
	}
	return out
}

// Start creates a derived validation run: a fresh-worker replay, one
// verifier task and a local decision. It runs nothing.
func Start(ctx context.Context, o Options) error {
	modes := 0
	for _, on := range []bool{o.Offline, o.Replay != nil, o.Model != nil} {
		if on {
			modes++
		}
	}
	if modes != 1 {
		return fmt.Errorf("select one verifier mode: offline, replay or model")
	}
	if o.SecondReplay != nil && o.SecondModel != nil {
		return fmt.Errorf("select at most one second verifier mode: second replay or second model")
	}
	if o.Offline && (o.SecondReplay != nil || o.SecondModel != nil) {
		return fmt.Errorf("second verifier cannot be combined with offline mode")
	}
	checkModelCfg := func(c *Config, label string) error {
		if c.Schema != "tekmerion-validate-model-1" || !c.AllowSourceContext || o.Budget == nil || c.Model == "" || c.Provider == "" || c.MaxAttempts < 1 || c.MaxAttempts > 5 || c.TimeoutSeconds < 1 || c.TimeoutSeconds > llm.MaxTimeoutSeconds || c.InputTokenBound <= 0 || c.MaxOutputTokens <= 0 {
			return fmt.Errorf("%s requires bounded settings, source permission and its own explicit budget", label)
		}
		if err := llm.CheckReasoning(c.MaxOutputTokens, c.ReasoningMaxTokens, c.ReasoningEffort); err != nil {
			return err
		}
		p, err := pricing.ParseSnapshot(o.Prices)
		if err != nil {
			return err
		}
		if _, _, _, err = pricing.Bound(p, c.Model, c.Provider, c.InputTokenBound, c.MaxOutputTokens, time.Now()); err != nil {
			return err
		}
		return nil
	}
	if o.Model != nil {
		if err := checkModelCfg(o.Model, "model validation"); err != nil {
			return err
		}
	}
	if o.SecondModel != nil {
		if err := checkModelCfg(o.SecondModel, "second model validation"); err != nil {
			return err
		}
	}
	if o.CheapModel != nil {
		if o.Model == nil {
			return fmt.Errorf("cheap model routing requires a flagship model configuration")
		}
		if err := checkModelCfg(o.CheapModel, "cheap model routing"); err != nil {
			return err
		}
	}
	if o.Budget != nil {
		if err := o.Budget.Validate(); err != nil {
			return err
		}
	}
	c, snap, err := BuildContext(ctx, o.Experiment)
	if err != nil {
		return err
	}
	if o.Replay != nil {
		if _, err := ParseOutput(o.Replay, c); err != nil {
			return fmt.Errorf("verifier replay: %w", err)
		}
	}
	if o.SecondReplay != nil {
		if _, err := ParseOutput(o.SecondReplay, c); err != nil {
			return fmt.Errorf("second verifier replay: %w", err)
		}
	}
	parent, err := state.Open(ctx, o.Experiment)
	if err != nil {
		return err
	}
	defer parent.Close()
	exp, err := filepath.Abs(o.Experiment)
	if err != nil {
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
	hasSecond := o.SecondReplay != nil || o.SecondModel != nil
	m := Manifest{Schema: RunSchema, Mode: "validate-offline", ParentRunID: snap.Run.ID, Experiment: exp, CandidateID: c.CandidateID, PromptSHA: hash([]byte(prompt)), Rules: Rules, HasSecond: hasSecond}
	if o.Replay != nil {
		m.Mode = "validate-replay"
	}
	if o.Model != nil {
		m.Mode = "validate-model"
	}
	if m.ParentSHA, err = put(ctx, s, snap); err != nil {
		return err
	}
	if m.ContextSHA, err = put(ctx, s, c); err != nil {
		return err
	}
	if _, err := s.Put(ctx, []byte(prompt), "text/plain"); err != nil {
		return err
	}
	a, err := s.Put(ctx, instructions, "application/json")
	if err != nil {
		return err
	}
	m.InstructionsSHA = a.SHA
	var pricesSHA string
	if o.Model != nil || o.SecondModel != nil {
		pricesArt, perr := s.Put(ctx, o.Prices, "application/json")
		if perr != nil {
			return perr
		}
		pricesSHA = pricesArt.SHA
	}
	buildModelTask := func(cfg *Config, route *gateway.RoutePolicy) (string, error) {
		b, _ := json.Marshal(c)
		if cfg.InputTokenBound < int64(len(prompt)+len(b)+256) {
			return "", fmt.Errorf("verifier token ceiling must cover context bytes plus framing")
		}
		req := llm.Request{Role: "validate", Model: cfg.Model, Provider: cfg.Provider, ExpectedModel: cfg.ExpectedModel, ExpectedProvider: cfg.ExpectedProvider, PromptRevision: PromptRevision, Messages: []llm.Message{{Role: "system", Content: prompt}, {Role: "user", Content: envelope.WrapVerbatim(envelope.Nonce(), "validate-context", string(b))}}, InputTokenBound: cfg.InputTokenBound, MaxOutputTokens: cfg.MaxOutputTokens, ReasoningMaxTokens: cfg.ReasoningMaxTokens, ReasoningEffort: cfg.ReasoningEffort, JSONOutput: true}
		if cfg.UseJSONSchema {
			req.ResponseSchema = ResponseSchema(c)
		}
		t := gateway.Task{Schema: gateway.TaskSchema, Request: req, PricingSHA: pricesSHA, MaxAttempts: cfg.MaxAttempts, TimeoutSeconds: cfg.TimeoutSeconds, Routing: route}
		raw, _ := json.Marshal(t)
		if _, err := gateway.Parse(raw); err != nil {
			return "", err
		}
		return put(ctx, s, t)
	}
	var input string
	switch {
	case o.Offline:
		input, err = put(ctx, s, Offline(c))
	case o.Replay != nil:
		a, err = s.Put(ctx, o.Replay, "application/json")
		if err == nil {
			input = a.SHA
		}
	default:
		var rp *gateway.RoutePolicy
		if o.CheapModel != nil {
			oracleName := "unknown"
			if prop, ok := recon.PropertyByVersion(c.Experiment.Property); ok && prop.Oracle != "" {
				oracleName = prop.Oracle
			}
			rp = &gateway.RoutePolicy{
				Class:                 c.Experiment.Property + "/" + oracleName,
				CheapModel:            o.CheapModel.Model,
				CheapProvider:         o.CheapModel.Provider,
				CheapExpectedModel:    o.CheapModel.ExpectedModel,
				CheapExpectedProvider: o.CheapModel.ExpectedProvider,
				ShadowRate:            o.ShadowRate,
			}
		}
		input, err = buildModelTask(o.Model, rp)
	}
	if err != nil {
		return err
	}
	tasks := []state.TaskInput{
		{ID: "replay", Stage: "experiment", InputSHA: m.ContextSHA},
		{ID: "validate", Stage: "validate", InputSHA: input, Paid: o.Model != nil},
	}
	if hasSecond {
		var input2 string
		if o.SecondReplay != nil {
			a2, err := s.Put(ctx, o.SecondReplay, "application/json")
			if err != nil {
				return err
			}
			input2 = a2.SHA
		} else {
			input2, err = buildModelTask(o.SecondModel, nil)
			if err != nil {
				return err
			}
		}
		tasks = append(tasks, state.TaskInput{ID: "validate-2", Stage: "validate", InputSHA: input2, Paid: o.SecondModel != nil})
	}
	tasks = append(tasks, state.TaskInput{ID: "decide", Stage: "decision", InputSHA: m.ContextSHA})
	manifestSHA, err := put(ctx, s, m)
	if err != nil {
		return err
	}
	if o.Budget != nil {
		_, err = s.StartBudget(ctx, manifestSHA, tasks, *o.Budget)
	} else {
		_, err = s.Start(ctx, manifestSHA, tasks)
	}
	return err
}

func load(ctx context.Context, s *state.Store) (*state.Snapshot, Manifest, Context, error) {
	var m Manifest
	var c Context
	snap, err := s.Snapshot(ctx)
	if err != nil {
		return nil, m, c, err
	}
	if err := decode(ctx, s, snap.Run.ManifestSHA, &m); err != nil {
		return nil, m, c, err
	}
	if m.Schema != RunSchema || m.PromptSHA != hash([]byte(prompt)) || m.Rules != Rules {
		return nil, m, c, fmt.Errorf("validation protocol changed or wrong run")
	}
	if err := decode(ctx, s, m.ContextSHA, &c); err != nil {
		return nil, m, c, err
	}
	if c.Identity != identity(c) {
		return nil, m, c, fmt.Errorf("saved verifier context mismatch")
	}
	return snap, m, c, nil
}

func task(snap *state.Snapshot, id string) (state.Task, error) {
	for _, t := range snap.Tasks {
		if t.ID == id {
			return t, nil
		}
	}
	return state.Task{}, fmt.Errorf("missing task %s", id)
}

func worker() string { return "validate-" + rand.Text() }

// verifierRaw returns the accepted verifier output of a completed task.
func verifierRaw(ctx context.Context, s *state.Store, t state.Task, sha string) ([]byte, string, error) {
	raw, err := s.Get(ctx, sha)
	if err != nil {
		return nil, "", err
	}
	if !t.Paid {
		return raw, sha, nil
	}
	var ex gateway.Execution
	if err := jsonx.Decode(raw, &ex, false); err != nil {
		return nil, "", err
	}
	if ex.Result == nil {
		return nil, "", fmt.Errorf("missing saved verifier model result")
	}
	return []byte(ex.Result.Content), sha, nil
}

// Resume runs the replay, the verifier (plus optional second verifier) and the
// decision. Completed work is never repeated; a paid verifier needs a provider
// only while unfinished.
func Resume(ctx context.Context, dir string, provider llm.Provider) error {
	return ResumeWithScorecard(ctx, dir, provider, nil, scorecard.DefaultPolicy())
}

// ResumeWithScorecard runs validation like Resume while enabling optional OW-10
// scorecard routing on paid verifier tasks that declare a RoutePolicy.
func ResumeWithScorecard(ctx context.Context, dir string, provider llm.Provider, sc *scorecard.Scorecard, policy scorecard.Policy) error {
	s, err := state.Open(ctx, dir)
	if err != nil {
		return err
	}
	defer s.Close()
	snap, m, c, err := load(ctx, s)
	if err != nil {
		return err
	}
	if snap.Run.Status != "running" {
		return nil
	}
	var parent state.Snapshot
	if err := decode(ctx, s, m.ParentSHA, &parent); err != nil {
		return err
	}
	var em experiment.Manifest
	if err := decode(ctx, s, parent.Run.ManifestSHA, &em); err != nil {
		return err
	}
	if t, err := task(snap, "replay"); err != nil {
		return err
	} else if t.Status != "completed" {
		raw, err := s.Get(ctx, em.SpecSHA)
		if err != nil {
			return err
		}
		spec, err := experiment.ParseSpec(raw)
		if err != nil {
			return err
		}
		var variant *experiment.VariantRecord
		if sha, ok := experiment.Completed(&parent, "correction"); ok {
			variant = &experiment.VariantRecord{}
			if err := decode(ctx, s, sha, variant); err != nil {
				return err
			}
		}
		lease := time.Duration(int64(len(spec.Cases)+2)*spec.Limits.WallSeconds)*time.Second + 5*time.Minute
		claim, err := s.Claim(ctx, snap.Run.ID, "replay", worker(), lease)
		if err != nil {
			return err
		}
		r, err := experiment.Replay(ctx, s, dir, em, spec, variant, "replay", claim.Number)
		if err != nil {
			outcome := "failed"
			if ctx.Err() != nil {
				outcome = "interrupted"
			}
			if e := s.Finish(context.Background(), *claim, outcome, "", err.Error()); e != nil {
				return fmt.Errorf("%v (recording it failed: %v)", err, e)
			}
			return err
		}
		sha, err := put(ctx, s, r)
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
	runVerifierTask := func(taskID string, useScorecard bool) (state.Task, error) {
		vt, err := task(snap, taskID)
		if err != nil {
			return vt, err
		}
		if vt.Status == "failed" {
			return vt, fmt.Errorf("verifier task %s failed; inspect its diagnostic", taskID)
		}
		if vt.Status != "completed" {
			if vt.Paid {
				if provider == nil {
					return vt, fmt.Errorf("unfinished paid verifier %s needs a model provider", taskID)
				}
				var useSC *scorecard.Scorecard
				if useScorecard {
					useSC = sc
				}
				if _, err := gateway.ExecuteRouted(ctx, s, vt.ID, provider, useSC, policy, func(content string) error { _, err := ParseOutput([]byte(content), c); return err }); err != nil {
					return vt, err
				}
			} else {
				claim, err := s.Claim(ctx, snap.Run.ID, vt.ID, worker(), time.Minute)
				if err != nil {
					return vt, err
				}
				raw, err := s.Get(ctx, vt.InputSHA)
				if err != nil {
					return vt, err
				}
				if _, err := ParseOutput(raw, c); err != nil {
					if e := s.Finish(ctx, *claim, "failed", vt.InputSHA, err.Error()); e != nil {
						return vt, e
					}
					return vt, err
				}
				if err := s.Finish(ctx, *claim, "completed", vt.InputSHA, ""); err != nil {
					return vt, err
				}
			}
			if snap, err = s.Snapshot(ctx); err != nil {
				return vt, err
			}
			vt, err = task(snap, taskID)
		}
		return vt, err
	}
	vt, err := runVerifierTask("validate", true)
	if err != nil {
		return err
	}
	var vt2 *state.Task
	if m.HasSecond {
		t2, err := runVerifierTask("validate-2", false)
		if err != nil {
			return err
		}
		vt2 = &t2
	}
	if t, err := task(snap, "decide"); err != nil || t.Status == "completed" {
		return err
	}
	outSHA, ok := experiment.Completed(snap, "validate")
	if !ok {
		return fmt.Errorf("verifier has no accepted output")
	}
	raw, outSHA, err := verifierRaw(ctx, s, vt, outSHA)
	if err != nil {
		return err
	}
	o, err := ParseOutput(raw, c)
	if err != nil {
		return err
	}
	var o2 *Output
	var out2SHA string
	if vt2 != nil {
		sha2, ok := experiment.Completed(snap, "validate-2")
		if !ok {
			return fmt.Errorf("second verifier has no accepted output")
		}
		raw2, resolved2, err := verifierRaw(ctx, s, *vt2, sha2)
		if err != nil {
			return err
		}
		parsed2, err := ParseOutput(raw2, c)
		if err != nil {
			return err
		}
		o2, out2SHA = &parsed2, resolved2
	}
	replaySHA, _ := experiment.Completed(snap, "replay")
	var rr experiment.ReplayResult
	if err := decode(ctx, s, replaySHA, &rr); err != nil {
		return err
	}
	d := Decision{Schema: DecisionSchema, CandidateID: c.CandidateID, Reproduction: c.Experiment.Reproduction, Replay: rr.Assessment.Outcome, OutputSHA: outSHA, ReplaySHA: replaySHA, ExperimentRunID: m.ParentRunID}
	if prop, ok := recon.PropertyByVersion(c.Experiment.Property); ok {
		d.EvidenceClass = prop.EvidenceClass
	}
	decideConsensus(&d, c, o, o2, out2SHA)
	claim, err := s.Claim(ctx, snap.Run.ID, "decide", worker(), time.Minute)
	if err != nil {
		return err
	}
	sha, err := put(ctx, s, d)
	if err != nil {
		return err
	}
	return s.CommitDecision(ctx, *claim, sha, state.Decision{TaskID: "decide", CandidateID: d.CandidateID, Label: d.Label, Verifier: d.Verifier, Rules: d.Rules, Reason: d.Reason, PayloadSHA: sha})
}

// ClaimsFor splits occurrence i's hypothesis into the claim ids a verifier
// must assess: principal, resource, controlled input, each condition,
// mechanism and effect.
func ClaimsFor(i int, h hunt.Candidate) []Claim {
	p := "o" + strconv.Itoa(i+1) + "."
	fact := func(id string, f recon.Fact) Claim {
		return Claim{ID: p + id, Text: f.Text + " (origin: " + f.Origin + ")", Origin: f.Origin}
	}
	out := []Claim{fact("principal", h.Principal), fact("resource", h.Resource), fact("controlled_input", h.ControlledInput)}
	for k, f := range h.Conditions {
		out = append(out, fact("condition-"+strconv.Itoa(k+1), f))
	}
	return append(out, Claim{ID: p + "mechanism", Text: h.Invariant + " — " + h.Mechanism + " (" + h.MechanismKey + ")"}, Claim{ID: p + "effect", Text: h.Prediction})
}

// Summary is the saved outcome of one validation run.
type Summary struct {
	Manifest    Manifest
	Context     Context
	Output      *Output
	OutputSHA   string
	Decision    *Decision
	DecisionSHA string
	Replay      *experiment.ReplayResult
	ReplaySHA   string
}

// Summarize reads a validation run's saved results; missing parts stay nil.
func Summarize(ctx context.Context, s *state.Store) (*state.Snapshot, *Summary, error) {
	snap, m, c, err := load(ctx, s)
	if err != nil {
		return nil, nil, err
	}
	r := &Summary{Manifest: m, Context: c}
	if sha, ok := experiment.Completed(snap, "replay"); ok {
		r.Replay, r.ReplaySHA = &experiment.ReplayResult{}, sha
		if err := decode(ctx, s, sha, r.Replay); err != nil {
			return nil, nil, err
		}
	}
	if sha, ok := experiment.Completed(snap, "validate"); ok {
		vt, err := task(snap, "validate")
		if err != nil {
			return nil, nil, err
		}
		raw, outSHA, err := verifierRaw(ctx, s, vt, sha)
		if err != nil {
			return nil, nil, err
		}
		o, err := ParseOutput(raw, c)
		if err != nil {
			return nil, nil, err
		}
		r.Output, r.OutputSHA = &o, outSHA
	}
	if len(snap.Decisions) == 1 {
		r.Decision, r.DecisionSHA = &Decision{}, snap.Decisions[0].PayloadSHA
		if err := decode(ctx, s, r.DecisionSHA, r.Decision); err != nil {
			return nil, nil, err
		}
	}
	return snap, r, nil
}
