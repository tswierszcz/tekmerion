package hunt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tswierszcz/tekmerion/internal/gateway"
	"github.com/tswierszcz/tekmerion/internal/llm"
	"github.com/tswierszcz/tekmerion/internal/llm/envelope"
	"github.com/tswierszcz/tekmerion/internal/pricing"
	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
	"github.com/tswierszcz/tekmerion/internal/state"
)

func syntheticPrices(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/pricing/snapshot.json")
	if err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	p["retrieved_at"] = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	p["valid_until"] = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	out, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// buildSyntheticWave creates a real SQLite Hunt state with n paid units without
// needing an external Ariadne binary, returning the state dir and per-request
// conservative cost bound.
func buildSyntheticWave(t *testing.T, n int, budget state.BudgetConfig) (string, state.Money) {
	t.Helper()
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "hunt")
	s, err := state.Create(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	pricesRaw := syntheticPrices(t)
	snapPrices, err := pricing.ParseSnapshot(pricesRaw)
	if err != nil {
		t.Fatal(err)
	}
	const (
		model    = "example/model"
		provider = "example-provider"
		inBound  = int64(32768)
		outBound = int64(4096)
	)
	boundCost, _, _, err := pricing.Bound(snapPrices, model, provider, inBound, outBound, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pricesArt, err := s.Put(ctx, pricesRaw, "application/json")
	if err != nil {
		t.Fatal(err)
	}
	prop := fcProperty()
	prompt := promptFor(prop)
	if _, err := s.Put(ctx, []byte(prompt), "text/plain"); err != nil {
		t.Fatal(err)
	}

	var seeds []state.CoverageSeed
	var jobs []Job
	tasks := []state.TaskInput{}
	for i := 1; i <= n; i++ {
		text := fmt.Sprintf("    Files.write(target%d, body);", i)
		cit := recon.Citation{Path: fmt.Sprintf("src/Write%d.java", i), SHA: hash([]byte(text)), Start: 20, End: 20}
		canon, _ := json.Marshal([]string{"example", fmt.Sprintf("fx.Write%d#write()V", i), prop.ID})
		uid := hash(canon)
		payloadArt, err := s.Put(ctx, []byte(fmt.Sprintf(`{"unit":%d}`, i)), "application/json")
		if err != nil {
			t.Fatal(err)
		}
		seed := state.CoverageSeed{
			ID:             uid,
			Canonical:      string(canon),
			SourceIdentity: hash([]byte(fmt.Sprintf("src-%d", i))),
			PayloadSHA:     payloadArt.SHA,
			Status:         "planned",
			Reason:         "planned unit",
		}
		seeds = append(seeds, seed)

		method := Method{
			ID:         fmt.Sprintf("write-%d", i),
			Method:     sourceindex.Method{Class: fmt.Sprintf("fx.Write%d", i), Name: "write", Descriptor: "()V", ClassSHA256: hash([]byte(fmt.Sprintf("class-%d", i)))},
			InstanceID: "app",
			Source:     cit,
		}
		c := Context{
			Schema:       ContextSchema,
			Property:     prop.ID,
			Repository:   "example",
			Unit:         seed,
			Entry:        recon.Entry{ID: fmt.Sprintf("entry-%d", i), Source: &cit},
			PromptSHA:    hash([]byte(prompt)),
			Methods:      []Method{method},
			Excerpts:     []recon.Excerpt{{ID: "e1", Citation: cit, Text: text}},
			Declarations: []string{"caller may choose a relative name"},
			Gaps:         []string{"runtime unexamined"},
		}
		c.Identity = identity(c)
		csha, err := put(ctx, s, c)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(c)
		req := llm.Request{
			Role:            "hunt",
			Model:           model,
			Provider:        provider,
			PromptRevision:  PromptRevision,
			Messages:        []llm.Message{{Role: "system", Content: prompt}, {Role: "user", Content: envelope.WrapVerbatim(envelope.Nonce(), "hunt-context", string(b))}},
			InputTokenBound: inBound,
			MaxOutputTokens: outBound,
			JSONOutput:      true,
		}
		gt := gateway.Task{Schema: gateway.TaskSchema, Request: req, PricingSHA: pricesArt.SHA, MaxAttempts: 2, TimeoutSeconds: 10}
		inputSHA, err := put(ctx, s, gt)
		if err != nil {
			t.Fatal(err)
		}
		taskID := fmt.Sprintf("hunt-%03d", i)
		triageID := fmt.Sprintf("triage-%03d", i)
		jobs = append(jobs, Job{TaskID: taskID, TriageID: triageID, ContextSHA: csha})
		tasks = append(tasks,
			state.TaskInput{ID: taskID, Stage: "hunt", InputSHA: inputSHA, Paid: true},
			state.TaskInput{ID: triageID, Stage: "triage", InputSHA: csha},
		)
	}
	seedsSHA, err := put(ctx, s, seeds)
	if err != nil {
		t.Fatal(err)
	}
	allTasks := append([]state.TaskInput{{ID: "coverage", Stage: "coverage", InputSHA: seedsSHA}}, tasks...)
	m := Manifest{
		Schema:        RunSchema,
		Mode:          "hunt-model",
		Property:      prop.ID,
		ParentSHA:     hash([]byte("parent")),
		ParentRunID:   "recon-1",
		PreparedSHA:   hash([]byte("prepared")),
		PromptSHA:     hash([]byte(prompt)),
		Work:          "",
		Binary:        "",
		SeedsSHA:      seedsSHA,
		Jobs:          jobs,
		DeferredUnits: []string{},
	}
	msha, err := put(ctx, s, m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.StartBudget(ctx, msha, allTasks, budget); err != nil {
		t.Fatal(err)
	}
	return dir, boundCost
}

type concurrentProvider struct {
	mu          sync.Mutex
	calls       int
	inFlight    atomic.Int32
	maxInFlight atomic.Int32
	cost        state.Money
	tokens      int64
	failUnit    string
	onCall      func(ctx context.Context, c Context)
}

func (p *concurrentProvider) Complete(ctx context.Context, r llm.Request) (*llm.Result, error) {
	cur := p.inFlight.Add(1)
	defer p.inFlight.Add(-1)
	for {
		prev := p.maxInFlight.Load()
		if cur <= prev || p.maxInFlight.CompareAndSwap(prev, cur) {
			break
		}
	}
	inner, ok := envelope.Unwrap(r.Messages[1].Content)
	if !ok {
		return nil, errors.New("hunt user message is not enveloped")
	}
	var c Context
	if err := json.Unmarshal([]byte(inner), &c); err != nil {
		return nil, err
	}
	if p.onCall != nil {
		p.onCall(ctx, c)
	}
	p.mu.Lock()
	p.calls++
	id := fmt.Sprintf("conc-%d", p.calls)
	p.mu.Unlock()

	cost := p.cost
	tokens := p.tokens
	if tokens == 0 {
		tokens = 100
	}
	if p.failUnit != "" && c.Entry.ID == p.failUnit {
		return &llm.Result{
			HTTPStatus:   200,
			RawResponse:  []byte(`{"choices":[{"finish_reason":"length"}]}`),
			ID:           id,
			Model:        r.Model,
			Provider:     r.Provider,
			FinishReason: "length",
			Cost:         &cost,
			Tokens:       &tokens,
		}, fmt.Errorf("model completion did not finish normally")
	}
	o := resultFor(c)
	raw, err := MarshalWire(o, c)
	if err != nil {
		return nil, err
	}
	return &llm.Result{
		HTTPStatus:  200,
		RawResponse: raw,
		ID:          id,
		Model:       r.Model,
		Provider:    r.Provider,
		Content:     string(raw),
		Cost:        &cost,
		Tokens:      &tokens,
	}, nil
}

func TestResumeWorkersConcurrent(t *testing.T) {
	ctx := context.Background()
	budget := state.BudgetConfig{Schema: state.BudgetSchema, Currency: "USD", Limit: 50 * state.Dollar, MaxRequests: 100, MaxTokens: 100_000_000, WallTimeSeconds: 300}
	dir, _ := buildSyntheticWave(t, 6, budget)

	gate := make(chan struct{})
	var arrived atomic.Int32
	provider := &concurrentProvider{
		onCall: func(ctx context.Context, _ Context) {
			if arrived.Add(1) == 4 {
				close(gate)
			}
			select {
			case <-gate:
			case <-time.After(2 * time.Second):
			case <-ctx.Done():
			}
		},
	}
	if err := ResumeWorkers(ctx, dir, provider, nil, 4); err != nil {
		t.Fatalf("ResumeWorkers failed: %v", err)
	}
	if provider.maxInFlight.Load() < 2 {
		t.Fatalf("expected concurrent Hunt calls, maxInFlight=%d", provider.maxInFlight.Load())
	}
	s, snap, _ := openRun(t, ctx, dir)
	if snap.Run.Status != "completed" || len(snap.CoverageHistory) != 6 || len(snap.Candidates) != 6 {
		t.Fatalf("unexpected final state: status=%s history=%d candidates=%d", snap.Run.Status, len(snap.CoverageHistory), len(snap.Candidates))
	}
	if err := s.Verify(ctx, snap); err != nil {
		t.Fatal(err)
	}
	// Rerun is an idempotent no-op.
	if err := ResumeWorkers(ctx, dir, provider, nil, 4); err != nil || provider.calls != 6 {
		t.Fatalf("rerun made extra calls: err=%v calls=%d", err, provider.calls)
	}
}

func TestResumeWorkersPessimisticBudgetWaitAndHalt(t *testing.T) {
	ctx := context.Background()

	t.Run("waits for settlement without over-admitting", func(t *testing.T) {
		probeBudget := state.BudgetConfig{Schema: state.BudgetSchema, Currency: "USD", Limit: 50 * state.Dollar, MaxRequests: 100, MaxTokens: 100_000_000, WallTimeSeconds: 300}
		_, bound := buildSyntheticWave(t, 1, probeBudget)
		// Allow at most 2 concurrent conservative reservations, while actual
		// settled cost is bound/10 so all 6 units fit once prior calls settle.
		tight := state.BudgetConfig{Schema: state.BudgetSchema, Currency: "USD", Limit: 2*bound + bound/5, MaxRequests: 100, MaxTokens: 100_000_000, WallTimeSeconds: 300}
		dir, _ := buildSyntheticWave(t, 6, tight)
		provider := &concurrentProvider{
			cost: bound / 10,
			onCall: func(_ context.Context, _ Context) {
				time.Sleep(15 * time.Millisecond)
			},
		}
		if err := ResumeWorkers(ctx, dir, provider, nil, 4); err != nil {
			t.Fatalf("wave should wait for settlements and complete, got: %v", err)
		}
		if provider.maxInFlight.Load() > 2 {
			t.Fatalf("pessimistic budget over-admitted: maxInFlight=%d, want <= 2", provider.maxInFlight.Load())
		}
		s, snap, _ := openRun(t, ctx, dir)
		if snap.Run.Status != "completed" || len(snap.CoverageHistory) != 6 {
			t.Fatalf("expected all 6 units completed, status=%s history=%d", snap.Run.Status, len(snap.CoverageHistory))
		}
		if err := s.Verify(ctx, snap); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("halts cleanly on mid-wave budget exhaustion and is resumable", func(t *testing.T) {
		probeBudget := state.BudgetConfig{Schema: state.BudgetSchema, Currency: "USD", Limit: 50 * state.Dollar, MaxRequests: 100, MaxTokens: 100_000_000, WallTimeSeconds: 300}
		_, bound := buildSyntheticWave(t, 1, probeBudget)
		// Limit allows 2 settled units at full bound, leaving bound/2 (< bound).
		limited := state.BudgetConfig{Schema: state.BudgetSchema, Currency: "USD", Limit: 2*bound + bound/2, MaxRequests: 100, MaxTokens: 100_000_000, WallTimeSeconds: 300}
		dir, _ := buildSyntheticWave(t, 5, limited)
		provider := &concurrentProvider{
			cost: bound,
			onCall: func(_ context.Context, _ Context) {
				time.Sleep(15 * time.Millisecond)
			},
		}
		err := ResumeWorkers(ctx, dir, provider, nil, 4)
		if !errors.Is(err, state.ErrBudget) {
			t.Fatalf("expected state.ErrBudget, got %v", err)
		}
		if provider.maxInFlight.Load() > 2 {
			t.Fatalf("pessimistic budget over-admitted: maxInFlight=%d, want <= 2", provider.maxInFlight.Load())
		}
		s, snap, _ := openRun(t, ctx, dir)
		if len(snap.CoverageHistory) != 2 || snap.Budget.Requests != 2 || snap.Budget.Available < 0 {
			t.Fatalf("unexpected post-exhaustion state: history=%d requests=%d available=%s", len(snap.CoverageHistory), snap.Budget.Requests, snap.Budget.Available)
		}
		if err := s.Verify(ctx, snap); err != nil {
			t.Fatal(err)
		}
		// Resuming an exhausted wave makes zero further calls.
		callsBefore := provider.calls
		if err := ResumeWorkers(ctx, dir, provider, nil, 4); !errors.Is(err, state.ErrBudget) || provider.calls != callsBefore {
			t.Fatalf("resume bypassed exhausted budget: err=%v calls=%d->%d", err, callsBefore, provider.calls)
		}
	})
}

func TestResumeWorkersFailedUnitAndValidation(t *testing.T) {
	ctx := context.Background()
	budget := state.BudgetConfig{Schema: state.BudgetSchema, Currency: "USD", Limit: 50 * state.Dollar, MaxRequests: 100, MaxTokens: 100_000_000, WallTimeSeconds: 300}
	dir, _ := buildSyntheticWave(t, 4, budget)

	for _, w := range []int{-1, MaxWorkers + 1} {
		if err := ResumeWorkers(ctx, dir, nil, nil, w); err == nil {
			t.Errorf("workers=%d accepted", w)
		}
	}

	provider := &concurrentProvider{failUnit: "entry-2"}
	if err := ResumeWorkers(ctx, dir, provider, nil, 4); err != nil {
		t.Fatalf("single failed unit stopped concurrent wave: %v", err)
	}
	s, snap, _ := openRun(t, ctx, dir)
	if snap.Run.Status != "failed" || len(snap.CoverageHistory) != 4 {
		t.Fatalf("status=%s history=%d", snap.Run.Status, len(snap.CoverageHistory))
	}
	blocked := 0
	for _, ev := range snap.CoverageHistory {
		if ev.Status == "blocked" {
			blocked++
		}
	}
	if blocked != 1 {
		t.Fatalf("expected 1 blocked unit, got %d", blocked)
	}
	if err := s.Verify(ctx, snap); err != nil {
		t.Fatal(err)
	}
}
