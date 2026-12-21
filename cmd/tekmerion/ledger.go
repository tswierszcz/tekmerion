package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/tswierszcz/tekmerion/internal/audit"
	"github.com/tswierszcz/tekmerion/internal/experiment"
	"github.com/tswierszcz/tekmerion/internal/gateway"
	"github.com/tswierszcz/tekmerion/internal/hunt"
	"github.com/tswierszcz/tekmerion/internal/jsonx"
	"github.com/tswierszcz/tekmerion/internal/llm"
	"github.com/tswierszcz/tekmerion/internal/openrouter"
	"github.com/tswierszcz/tekmerion/internal/pricing"
	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/state"
	"github.com/tswierszcz/tekmerion/internal/validate"
)

func cmdAudit(ctx context.Context, command string, args []string) error {
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	dir := fs.String("state", "", "persistent fixture audit directory")
	var fixture *bool
	var contractDir, format, budgetFile *string
	if command == "audit" {
		budgetFile = fs.String("budget", "", "optional tekmerion-budget-1 JSON configuration")
		fixture = fs.Bool("fixture", false, "explicitly replay the pinned contract fixtures")
		contractDir = fs.String("contract", "contracts/ariadne/v1", "pinned Ariadne contract directory")
	}
	if command == "report" {
		format = fs.String("format", "markdown", "markdown or json")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" || fs.NArg() != 0 {
		return fmt.Errorf("%s requires -state DIR and no positional arguments", command)
	}
	switch command {
	case "audit":
		if !*fixture {
			return fmt.Errorf("only explicit -fixture audits are implemented")
		}
		budget, err := loadBudget(*budgetFile)
		if err != nil {
			return err
		}
		if err := audit.StartFixtureBudget(ctx, *dir, *contractDir, budget); err != nil {
			return err
		}
		if err := resumeRun(ctx, *dir); err != nil {
			return err
		}
	case "resume":
		if err := resumeRun(ctx, *dir); err != nil {
			return err
		}
	case "report":
		raw, err := audit.Report(ctx, *dir, *format)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(raw)
		return err
	}
	snapshot, err := audit.Status(ctx, *dir)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(raw))
	return nil
}

func cmdEstimate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("estimate", flag.ContinueOnError)
	planFile := fs.String("plan", "", "finite workload plan")
	pricesFile := fs.String("prices", "", "normalized offline pricing snapshot")
	budgetFile := fs.String("budget", "", "optional budget to check")
	stateDir := fs.String("state", "", "append forecast and inputs to an existing run")
	at := fs.String("at", "", "explicit RFC3339 estimate timestamp; default current UTC time")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *planFile == "" || *pricesFile == "" || fs.NArg() != 0 {
		return fmt.Errorf("estimate requires -plan FILE and -prices FILE")
	}
	now := time.Now().UTC()
	if *at != "" {
		var err error
		now, err = time.Parse(time.RFC3339, *at)
		if err != nil {
			return err
		}
	}
	planRaw, err := os.ReadFile(*planFile)
	if err != nil {
		return err
	}
	priceRaw, err := os.ReadFile(*pricesFile)
	if err != nil {
		return err
	}
	var budget *state.BudgetConfig
	var store *state.Store
	var snapshot *state.Snapshot
	if *stateDir != "" {
		store, err = state.Open(ctx, *stateDir)
		if err != nil {
			return err
		}
		defer store.Close()
		snapshot, err = store.Snapshot(ctx)
		if err != nil {
			return err
		}
		if snapshot.Budget != nil {
			budget = &snapshot.Budget.Config
		}
	}
	if parsed, err := loadBudget(*budgetFile); err != nil {
		return err
	} else if parsed != nil {
		if budget != nil && *budget != *parsed {
			return fmt.Errorf("estimate budget differs from immutable run budget")
		}
		budget = parsed
	}
	if snapshot != nil {
		plan, err := pricing.ParsePlan(planRaw)
		if err != nil {
			return err
		}
		if plan.TargetIdentity != snapshot.Run.ManifestSHA {
			return fmt.Errorf("saved forecast target_identity must equal the run manifest_sha256")
		}
	}
	estimate, err := pricing.Build(planRaw, priceRaw, now, budget)
	if err != nil {
		return err
	}
	report, err := json.MarshalIndent(estimate, "", "  ")
	if err != nil {
		return err
	}
	report = append(report, '\n')
	if store != nil {
		planArtifact, err := store.Put(ctx, planRaw, "application/json")
		if err != nil {
			return err
		}
		priceArtifact, err := store.Put(ctx, priceRaw, "application/json")
		if err != nil {
			return err
		}
		reportArtifact, err := store.Put(ctx, report, "application/json")
		if err != nil {
			return err
		}
		if err := store.AddForecast(ctx, snapshot.Run.ID, reportArtifact.SHA, planArtifact.SHA, priceArtifact.SHA); err != nil {
			return err
		}
	}
	_, err = os.Stdout.Write(report)
	return err
}

func cmdInfer(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("infer", flag.ContinueOnError)
	requestFile := fs.String("request", "", "explicit role/model/provider/messages JSON; sends a paid request")
	pricesFile := fs.String("prices", "", "saved normalized pricing snapshot")
	budgetFile := fs.String("budget", "", "immutable run budget")
	dir := fs.String("state", "", "new run state directory")
	attempts := fs.Int("attempts", 1, "maximum attempts including retries (1..5)")
	timeout := fs.Int("timeout-seconds", 30, fmt.Sprintf("deadline per request (1..%d seconds)", llm.MaxTimeoutSeconds))
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *requestFile == "" || *pricesFile == "" || *budgetFile == "" || *dir == "" || fs.NArg() != 0 {
		return fmt.Errorf("infer requires -request, -prices, -budget and a new -state directory")
	}
	requestRaw, err := os.ReadFile(*requestFile)
	if err != nil {
		return err
	}
	var request llm.Request
	if err := jsonx.Decode(requestRaw, &request, false); err != nil {
		return err
	}
	if err := request.Validate(); err != nil {
		return err
	}
	priceRaw, err := os.ReadFile(*pricesFile)
	if err != nil {
		return err
	}
	prices, err := pricing.ParseSnapshot(priceRaw)
	if err != nil {
		return err
	}
	if _, _, _, err := pricing.Bound(prices, request.Model, request.Provider, request.InputTokenBound, request.MaxOutputTokens, time.Now()); err != nil {
		return err
	}
	budget, err := loadBudget(*budgetFile)
	if err != nil {
		return err
	}
	task := gateway.Task{Schema: gateway.TaskSchema, Request: request, PricingSHA: pricing.Hash(priceRaw), MaxAttempts: *attempts, TimeoutSeconds: *timeout}
	taskRaw, err := json.Marshal(task)
	if err != nil {
		return err
	}
	if _, err := gateway.Parse(taskRaw); err != nil {
		return err
	}
	client, err := openrouter.New(openrouter.Config{
		Endpoint: os.Getenv("OPENROUTER_ENDPOINT"),
		APIKey:   os.Getenv("OPENROUTER_API_KEY"),
		Timeout:  time.Duration(*timeout) * time.Second,
	})
	if err != nil {
		return err
	}
	if err := client.Check(request); err != nil {
		return err
	}
	store, err := state.Create(ctx, *dir)
	if err != nil {
		return err
	}
	defer store.Close()
	if _, err := store.Put(ctx, priceRaw, "application/json"); err != nil {
		return err
	}
	requestArtifact, err := store.Put(ctx, requestRaw, "application/json")
	if err != nil {
		return err
	}
	taskArtifact, err := store.Put(ctx, taskRaw, "application/json")
	if err != nil {
		return err
	}
	manifest := gateway.Manifest{Schema: gateway.RunSchema, Mode: "model", TaskID: request.Role, RequestSHA: requestArtifact.SHA, PricingSHA: task.PricingSHA, Budget: *budget}
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	a, err := store.Put(ctx, manifestRaw, "application/json")
	if err != nil {
		return err
	}
	if _, err := store.StartBudget(ctx, a.SHA, []state.TaskInput{{ID: request.Role, Stage: request.Role, InputSHA: taskArtifact.SHA, Paid: true}}, *budget); err != nil {
		return err
	}
	result, err := gateway.Execute(ctx, store, request.Role, client, nil)
	if err != nil {
		return err
	}
	output, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(output))
	return nil
}

func resumeRun(ctx context.Context, dir string) error {
	store, err := state.Open(ctx, dir)
	if err != nil {
		return err
	}
	snap, err := store.Snapshot(ctx)
	if err != nil {
		store.Close()
		return err
	}
	raw, err := store.Get(ctx, snap.Run.ManifestSHA)
	if err != nil {
		store.Close()
		return err
	}
	var kind struct {
		Schema string `json:"schema_version"`
	}
	if err := jsonx.Decode(raw, &kind, true); err != nil {
		store.Close()
		return err
	}
	switch kind.Schema {
	case validate.RunSchema:
		needsModel := hasPendingPaidTask(snap.Tasks)
		store.Close()
		provider, err := optionalOpenRouter(needsModel, llm.MaxTimeoutSeconds)
		if err != nil {
			return err
		}
		return validate.Resume(ctx, dir, provider)
	case experiment.RunSchema:
		store.Close()
		return experiment.Resume(ctx, dir)
	case hunt.RunSchema:
		needsModel := hasPendingPaidTask(snap.Tasks)
		store.Close()
		provider, err := optionalOpenRouter(needsModel, llm.MaxTimeoutSeconds)
		if err != nil {
			return err
		}
		return hunt.Resume(ctx, dir, provider, nil)
	case recon.RunSchema:
		var manifest recon.Manifest
		if err := jsonx.Decode(raw, &manifest, false); err != nil {
			store.Close()
			return err
		}
		needsModel := false
		for _, task := range snap.Tasks {
			if task.ID == "recon" && task.Status != "completed" && task.Status != "failed" {
				needsModel = manifest.Mode == "recon-model"
			}
		}
		store.Close()
		provider, err := optionalOpenRouter(needsModel, llm.MaxTimeoutSeconds)
		if err != nil {
			return err
		}
		return recon.Resume(ctx, dir, provider)
	}
	if kind.Schema != gateway.RunSchema {
		store.Close()
		return audit.ResumeFixture(ctx, dir)
	}
	defer store.Close()
	if snap.Run.Status == "completed" {
		return nil
	}
	var manifest gateway.Manifest
	if err := jsonx.Decode(raw, &manifest, false); err != nil {
		return err
	}
	if snap.Run.Status == "failed" {
		return fmt.Errorf("model run failed; inspect status/report for retained evidence")
	}
	var task gateway.Task
	for _, queued := range snap.Tasks {
		if queued.ID == manifest.TaskID {
			raw, err := store.Get(ctx, queued.InputSHA)
			if err != nil {
				return err
			}
			task, err = gateway.Parse(raw)
			if err != nil {
				return err
			}
		}
	}
	if task.TimeoutSeconds == 0 {
		return fmt.Errorf("model task missing from saved run")
	}
	provider, err := optionalOpenRouter(true, task.TimeoutSeconds)
	if err != nil {
		return err
	}
	_, err = gateway.Execute(ctx, store, manifest.TaskID, provider, nil)
	return err
}
