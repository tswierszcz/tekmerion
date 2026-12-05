package gateway

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/tswierszcz/tekmerion/internal/llm"
	"github.com/tswierszcz/tekmerion/internal/llm/scorecard"
	"github.com/tswierszcz/tekmerion/internal/state"
)

type captureProvider struct {
	gotModel    string
	gotProvider string
}

func (c *captureProvider) Complete(_ context.Context, req llm.Request) (*llm.Result, error) {
	c.gotModel, c.gotProvider = req.Model, req.Provider
	cost := state.Money(1000)
	tokens := int64(100)
	return &llm.Result{
		ID:       "gen-" + req.Model,
		Model:    req.Model,
		Provider: req.Provider,
		Content:  `{"ok":true}`,
		Cost:     &cost,
		Tokens:   &tokens,
	}, nil
}

func setupRoutedStore(t *testing.T, rp *RoutePolicy) (*state.Store, string) {
	t.Helper()
	ctx := context.Background()
	s, err := state.Create(ctx, filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	now := time.Now().UTC()
	snap := map[string]any{
		"schema_version": "tekmerion-pricing-1",
		"source":         "test",
		"currency":       "USD",
		"retrieved_at":   now.Format(time.RFC3339),
		"valid_until":    now.Add(time.Hour).Format(time.RFC3339),
		"routes": []map[string]any{
			{
				"model":                           "flagship/model",
				"provider":                        "flagship-prov",
				"input_usd_per_token":             "0.00001",
				"output_usd_per_token":            "0.00003",
				"request_usd":                     "0",
				"all_billable_dimensions_bounded": true,
				"reasoning_included_in_output":    true,
			},
			{
				"model":                           "cheap/model",
				"provider":                        "cheap-prov",
				"input_usd_per_token":             "0.000001",
				"output_usd_per_token":            "0.000002",
				"request_usd":                     "0",
				"all_billable_dimensions_bounded": true,
				"reasoning_included_in_output":    true,
			},
		},
	}
	priceBytes, _ := json.Marshal(snap)
	priceArt, err := s.Put(ctx, priceBytes, "application/json")
	if err != nil {
		t.Fatal(err)
	}
	task := Task{
		Schema: TaskSchema,
		Request: llm.Request{
			Role:            "validate",
			Model:           "flagship/model",
			Provider:        "flagship-prov",
			PromptRevision:  "v1",
			Messages:        []llm.Message{{Role: "user", Content: "hi"}},
			InputTokenBound: 1000,
			MaxOutputTokens: 200,
			JSONOutput:      true,
		},
		PricingSHA:     priceArt.SHA,
		MaxAttempts:    1,
		TimeoutSeconds: 30,
		Routing:        rp,
	}
	taskBytes, _ := json.Marshal(task)
	taskArt, err := s.Put(ctx, taskBytes, "application/json")
	if err != nil {
		t.Fatal(err)
	}
	limit, _ := state.ParseMoney("5")
	budget := state.BudgetConfig{
		Schema:          state.BudgetSchema,
		Currency:        "USD",
		Limit:           limit,
		MaxRequests:     10,
		MaxTokens:       50000,
		WallTimeSeconds: 600,
	}
	if _, err := s.StartBudget(ctx, taskArt.SHA, []state.TaskInput{{ID: "t1", Stage: "validate", InputSHA: taskArt.SHA, Paid: true}}, budget); err != nil {
		t.Fatal(err)
	}
	return s, "t1"
}

func TestExecuteRoutedScorecardDecisions(t *testing.T) {
	ctx := context.Background()
	zero := 0.0
	one := 1.0
	class := "file-confinement-1/filesystem-escape"

	// 1. Untrusted cheap model (only 10 clean obs < 77 required) => flagship.
	scUntrusted := scorecard.New()
	for i := 0; i < 10; i++ {
		scUntrusted.Observe("cheap/model", class, true)
	}
	s1, id1 := setupRoutedStore(t, &RoutePolicy{Class: class, CheapModel: "cheap/model", CheapProvider: "cheap-prov", ShadowRate: &zero})
	p1 := &captureProvider{}
	if _, err := ExecuteRouted(ctx, s1, id1, p1, scUntrusted, scorecard.DefaultPolicy(), nil); err != nil {
		t.Fatalf("ExecuteRouted untrusted: %v", err)
	}
	if p1.gotModel != "flagship/model" || p1.gotProvider != "flagship-prov" {
		t.Fatalf("untrusted cheap model routed to %s/%s, want flagship", p1.gotModel, p1.gotProvider)
	}

	// 2. Trusted cheap model (80 clean obs => Wilson 95% UB < 0.05) with shadow=0 => cheap.
	scTrusted := scorecard.New()
	for i := 0; i < 80; i++ {
		scTrusted.Observe("cheap/model", class, true)
	}
	s2, id2 := setupRoutedStore(t, &RoutePolicy{Class: class, CheapModel: "cheap/model", CheapProvider: "cheap-prov", ShadowRate: &zero})
	p2 := &captureProvider{}
	if _, err := ExecuteRouted(ctx, s2, id2, p2, scTrusted, scorecard.DefaultPolicy(), nil); err != nil {
		t.Fatalf("ExecuteRouted trusted: %v", err)
	}
	if p2.gotModel != "cheap/model" || p2.gotProvider != "cheap-prov" {
		t.Fatalf("trusted cheap model routed to %s/%s, want cheap", p2.gotModel, p2.gotProvider)
	}
	// Verify Execution evidence saved the exact RoutingRecord.
	snap2, err := s2.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rawExec, err := s2.Get(ctx, snap2.Attempts[0].ResultSHA)
	if err != nil {
		t.Fatal(err)
	}
	var ex Execution
	if err := json.Unmarshal(rawExec, &ex); err != nil {
		t.Fatal(err)
	}
	if ex.Routing == nil || !ex.Routing.CheapTrusted || ex.Routing.Shadow || ex.Routing.SelectedModel != "cheap/model" {
		t.Fatalf("unexpected routing evidence: %+v", ex.Routing)
	}

	// 3. Trusted cheap model with shadow=1.0 => routes to flagship with Shadow=true.
	s3, id3 := setupRoutedStore(t, &RoutePolicy{Class: class, CheapModel: "cheap/model", CheapProvider: "cheap-prov", ShadowRate: &one})
	p3 := &captureProvider{}
	if _, err := ExecuteRouted(ctx, s3, id3, p3, scTrusted, scorecard.DefaultPolicy(), nil); err != nil {
		t.Fatalf("ExecuteRouted shadow: %v", err)
	}
	if p3.gotModel != "flagship/model" {
		t.Fatalf("shadow call routed to %s, want flagship", p3.gotModel)
	}
	snap3, _ := s3.Snapshot(ctx)
	rawExec3, _ := s3.Get(ctx, snap3.Attempts[0].ResultSHA)
	var ex3 Execution
	_ = json.Unmarshal(rawExec3, &ex3)
	if ex3.Routing == nil || !ex3.Routing.CheapTrusted || !ex3.Routing.Shadow || ex3.Routing.SelectedModel != "flagship/model" {
		t.Fatalf("unexpected shadow routing evidence: %+v", ex3.Routing)
	}
}
