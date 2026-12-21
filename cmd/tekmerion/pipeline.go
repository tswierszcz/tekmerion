package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"path/filepath"

	"github.com/tswierszcz/tekmerion/internal/ariadne"
	"github.com/tswierszcz/tekmerion/internal/experiment"
	"github.com/tswierszcz/tekmerion/internal/export"
	"github.com/tswierszcz/tekmerion/internal/hunt"
	"github.com/tswierszcz/tekmerion/internal/intake"
	"github.com/tswierszcz/tekmerion/internal/jsonx"
	"github.com/tswierszcz/tekmerion/internal/llm"
	"github.com/tswierszcz/tekmerion/internal/llm/scorecard"
	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sast"
	"github.com/tswierszcz/tekmerion/internal/semgrep"
	"github.com/tswierszcz/tekmerion/internal/state"
	"github.com/tswierszcz/tekmerion/internal/validate"
	"os"
)

func cmdRecon(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("recon", flag.ContinueOnError)
	work := fs.String("work", "", "TM1 prepared work directory with api roots")
	binary := fs.String("ariadne", "", "Ariadne query binary")
	dir := fs.String("state", "", "new Recon state directory")
	offline := fs.Bool("offline", false, "deterministic inventory baseline; no model calls")
	callees := fs.Bool("callees", false, "add a bounded Ariadne callee closure per entry to the unit witness (cross-class helpers); extra graph queries")
	replay := fs.String("replay", "", "saved Recon response JSON to validate locally")
	model := fs.String("model", "", "tekmerion-recon-model-1 config; explicitly sends source context")
	prices := fs.String("prices", "", "normalized model pricing snapshot")
	budget := fs.String("budget", "", "optional local or required model run budget")
	var holdOut multiFlag
	fs.Var(&holdOut, "hold-out-exemplar", "catalogue exemplar CVE id of the selected property to remove from Hunt prompts, for a held-out pilot on that CVE (repeatable); recorded in Recon provenance")
	property := fs.String("property", "", "catalogue property id to Recon instead of the one the prepared project declares (recorded in the Recon manifest)")
	limits := recon.DefaultLimits()
	fs.IntVar(&limits.MaxEntries, "max-entries", limits.MaxEntries, "maximum entry methods in Recon context")
	fs.IntVar(&limits.MaxPages, "max-pages", limits.MaxPages, "maximum discovery pages per operation")
	fs.IntVar(&limits.MaxBytes, "max-context-bytes", limits.MaxBytes, "serialized source/API context cap")
	fs.IntVar(&limits.ScanEntries, "scan-entries", 0, "whole-library scan plan: plan up to N API entries with a static path to the property's effect calls as units, beyond the Recon context (0: off)")
	fs.IntVar(&limits.ScanPerSink, "scan-per-sink", 0, "with -scan-entries: at most N planned entries per effect sink (the method making the effect call)")
	fs.IntVar(&limits.ScanUnrouted, "scan-exploration", 0, "with -scan-entries: also plan up to N entries without a path to the property's effect calls, in rank order")
	scanPlan := fs.String("scan-plan", "", "with -scan-entries: write the ordered scan plan JSON to this file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *work == "" || *binary == "" || *dir == "" || fs.NArg() != 0 {
		return fmt.Errorf("recon requires -work, -ariadne and new -state directory")
	}
	options := recon.Options{
		Work: *work, State: *dir, Limits: limits, Offline: *offline, CalleeContext: *callees, HoldOutExemplars: holdOut, Property: *property, ScanPlan: *scanPlan,
		Querier: &ariadne.CLI{Binary: *binary, Bundle: filepath.Join(*work, "bundle"), Evidence: ariadne.Recorder{Root: filepath.Join(*dir, "ariadne-invocations")}},
	}
	var err error
	if options.Replay, err = readOptional(*replay); err != nil {
		return err
	}
	if options.Budget, err = loadBudget(*budget); err != nil {
		return err
	}
	var provider llm.Provider
	if *model != "" {
		if options.Model, options.Prices, provider, err = loadModelStage[recon.Config](*model, *prices, "Recon"); err != nil {
			return err
		}
	}
	if err := recon.Start(ctx, options); err != nil {
		return err
	}
	if err := recon.Resume(ctx, *dir, provider); err != nil {
		return err
	}
	return cmdAudit(ctx, "status", []string{"-state", *dir})
}

func cmdHunt(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("hunt", flag.ContinueOnError)
	parent := fs.String("recon", "", "completed Recon state directory")
	work := fs.String("work", "", "same prepared input used by Recon")
	binary := fs.String("ariadne", "", "Ariadne binary")
	dir := fs.String("state", "", "new derived Hunt state directory")
	offline := fs.Bool("offline", false, "prepare bounded tasks; no semantic Hunt or model calls")
	replay := fs.String("replay", "", "tekmerion-hunt-replay-1 outputs keyed by unit ID")
	model := fs.String("model", "", "tekmerion-hunt-model-1 config; explicitly sends source context")
	prices := fs.String("prices", "", "normalized model pricing snapshot")
	budget := fs.String("budget", "", "explicit budget for this derived Hunt run")
	maxUnits := fs.Int("max-units", 8, "maximum planned units in this wave (1..64)")
	workers := fs.Int("workers", 1, "concurrent Hunt units in this wave (1..8)")
	sarif := fs.String("sast", "", "SARIF 2.1.0 file; plans the units whose source a mapped sink hits (shape A)")
	semgrepRules := fs.String("semgrep-rules", "", "local Semgrep rule file/dir; scans prepared src/ offline and feeds the SAST selector (mutually exclusive with -sast)")
	semgrepBin := fs.String("semgrep-bin", "", "explicit Semgrep binary path for -semgrep-rules")
	reopen := fs.String("reopen", "", "earlier -sast Hunt state; its dormant sinks this Recon graph now reaches are reported as reopened (needs -sast)")
	intakeDir := fs.String("intake", "", "saved intake (tekmerion intake -out DIR) with goal confirm_cve or confirm_and_find_variants: its patch (or, without one, the code its saved advisory text names) selects the units, the advisory is shown to Hunt, and its confirmation budget applies")
	variants := fs.Bool("variants", false, "with -intake: the variant_hunting stage (goal confirm_and_find_variants, its variant_hunting budget); needs -confirmed and -variant-sarif")
	confirmed := fs.String("confirmed", "", "with -variants: validation state that confirmed a candidate from an experiment run with this -intake")
	variantSARIF := fs.String("variant-sarif", "", "with -variants: SARIF 2.1.0 variant leads (tekmerion sweep, semgrep); the units they fall inside are planned, minus the confirmed candidate's")
	var units multiFlag
	fs.Var(&units, "unit", "planned Recon unit ID to Hunt (repeatable); other planned units are deferred")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *parent == "" || *work == "" || *binary == "" || *dir == "" || fs.NArg() != 0 {
		return fmt.Errorf("hunt requires -recon, -work, -ariadne and new -state")
	}
	if *workers < 1 || *workers > hunt.MaxWorkers {
		return fmt.Errorf("hunt -workers must be in 1..%d", hunt.MaxWorkers)
	}
	if *sarif != "" && *semgrepRules != "" {
		return fmt.Errorf("hunt accepts at most one of -sast and -semgrep-rules")
	}
	if *intakeDir != "" && (*sarif != "" || *semgrepRules != "" || *reopen != "" || len(units) > 0) {
		return fmt.Errorf("-intake selects units itself; it excludes -sast, -semgrep-rules, -unit and -reopen")
	}
	if *intakeDir != "" && *budget != "" {
		return fmt.Errorf("-intake supplies the stage budget; do not also pass -budget")
	}
	if *variants != (*confirmed != "") || *variants != (*variantSARIF != "") || (*variants && *intakeDir == "") {
		return fmt.Errorf("-variants needs -intake, -confirmed and -variant-sarif, and they need -variants")
	}
	o := hunt.Options{Recon: *parent, Work: *work, State: *dir, Binary: *binary, MaxUnits: *maxUnits, Units: units, Offline: *offline}
	var err error
	if o.SAST, err = readOptional(*sarif); err != nil {
		return err
	}
	if *semgrepRules != "" {
		findings, err := semgrep.Run(ctx, *semgrepBin, *semgrepRules, filepath.Join(*work, "src"))
		if err != nil {
			return err
		}
		if o.SAST, err = sast.MarshalSARIF("semgrep", findings); err != nil {
			return err
		}
	}
	if *reopen != "" {
		if o.Prior, err = hunt.LoadPriorSAST(ctx, *reopen); err != nil {
			return err
		}
	}
	if o.Replay, err = readOptional(*replay); err != nil {
		return err
	}
	if o.Budget, err = loadBudget(*budget); err != nil {
		return err
	}
	if *intakeDir != "" {
		stage := hunt.StageConfirmation
		if *variants {
			stage = hunt.StageVariantHunting
		}
		if o.Intake, o.Budget, err = loadIntake(*intakeDir, stage); err != nil {
			return err
		}
		if *variants {
			if o.Intake.Confirmation, err = loadConfirmation(ctx, *confirmed); err != nil {
				return fmt.Errorf("-confirmed: %w", err)
			}
			if o.Intake.VariantSARIF, err = os.ReadFile(*variantSARIF); err != nil {
				return err
			}
		}
	}
	var provider llm.Provider
	if *model != "" {
		if o.Model, o.Prices, provider, err = loadModelStage[hunt.Config](*model, *prices, "Hunt"); err != nil {
			return err
		}
	}
	if err := hunt.Start(ctx, o); err != nil {
		return err
	}
	if err := hunt.ResumeWorkers(ctx, *dir, provider, nil, *workers); err != nil {
		return err
	}
	return cmdAudit(ctx, "status", []string{"-state", *dir})
}

func cmdExperiment(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("experiment", flag.ContinueOnError)
	parent := fs.String("hunt", "", "completed Hunt state directory")
	work := fs.String("work", "", "same prepared input used by Hunt")
	spec := fs.String("spec", "", "tekmerion-experiment-1 spec with a checked-in or templated harness")
	candidate := fs.String("candidate", "", "candidate ID from the Hunt run")
	dir := fs.String("state", "", "new derived experiment state directory")
	intakeDir := fs.String("intake", "", "saved intake (tekmerion intake -out DIR) with goal confirm_cve or confirm_and_find_variants: a spec with harness_from intake runs its reproducer, correction.from intake builds its patch")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("experiment takes no positional arguments")
	}
	o := experiment.Options{Hunt: *parent, Work: *work, Spec: *spec, Candidate: *candidate, State: *dir}
	if *intakeDir != "" {
		in, err := loadExperimentIntake(*intakeDir)
		if err != nil {
			return fmt.Errorf("-intake: %w", err)
		}
		o.Intake = in
	}
	if err := experiment.Start(ctx, o); err != nil {
		return err
	}
	if err := experiment.Resume(ctx, *dir); err != nil {
		return err
	}
	return cmdAudit(ctx, "status", []string{"-state", *dir})
}

func cmdValidate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	parent := fs.String("experiment", "", "completed experiment state directory")
	dir := fs.String("state", "", "new derived validation state directory")
	printContext := fs.Bool("print-context", false, "print the verifier context (with its input_identity) and exit")
	offline := fs.Bool("offline", false, "no independent review; replay and decision still run")
	replay := fs.String("replay", "", "recorded tekmerion-validate-result-1 output")
	model := fs.String("model", "", "tekmerion-validate-model-1 config; explicitly sends source context")
	secondReplay := fs.String("second-replay", "", "optional OW-10 second verifier replay JSON for multi-model consensus")
	secondModel := fs.String("second-model", "", "optional OW-10 second tekmerion-validate-model-1 config for multi-model consensus")
	cheapModel := fs.String("cheap-model", "", "optional OW-10 cheaper tekmerion-validate-model-1 config routed via -scorecard")
	scorecardPath := fs.String("scorecard", "", "optional OW-10 scorecard JSON file for cheap-model routing")
	shadowRate := fs.Float64("shadow-rate", -1, "optional OW-10 shadow rate in [0,1] (default 0.05)")
	prices := fs.String("prices", "", "normalized model pricing snapshot")
	budget := fs.String("budget", "", "explicit budget for this validation run")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *parent == "" || fs.NArg() != 0 {
		return fmt.Errorf("validate requires -experiment and no positional arguments")
	}
	if *printContext {
		c, _, err := validate.BuildContext(ctx, *parent)
		if err != nil {
			return err
		}
		raw, err := json.MarshalIndent(c, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(raw))
		return nil
	}
	if *dir == "" {
		return fmt.Errorf("validate requires -state NEW_DIR")
	}
	o := validate.Options{Experiment: *parent, State: *dir, Offline: *offline}
	var err error
	if o.Replay, err = readOptional(*replay); err != nil {
		return err
	}
	if o.SecondReplay, err = readOptional(*secondReplay); err != nil {
		return err
	}
	if o.Budget, err = loadBudget(*budget); err != nil {
		return err
	}
	var provider llm.Provider
	if *model != "" {
		if o.Model, o.Prices, provider, err = loadModelStage[validate.Config](*model, *prices, "validation"); err != nil {
			return err
		}
	}
	if *secondModel != "" {
		var p2 llm.Provider
		var prices2 []byte
		if o.SecondModel, prices2, p2, err = loadModelStage[validate.Config](*secondModel, *prices, "second validation"); err != nil {
			return err
		}
		if o.Prices == nil {
			o.Prices = prices2
		}
		if provider == nil {
			provider = p2
		}
	}
	if *cheapModel != "" {
		raw, err := os.ReadFile(*cheapModel)
		if err != nil {
			return err
		}
		var cfg validate.Config
		if err := jsonx.Decode(raw, &cfg, false); err != nil {
			return err
		}
		o.CheapModel = &cfg
	}
	if *shadowRate >= 0 {
		r := *shadowRate
		o.ShadowRate = &r
	}
	var sc *scorecard.Scorecard
	if *scorecardPath != "" {
		if sc, err = scorecard.Load(*scorecardPath); err != nil {
			return err
		}
	}
	if err := validate.Start(ctx, o); err != nil {
		return err
	}
	if err := validate.ResumeWithScorecard(ctx, *dir, provider, sc, scorecard.DefaultPolicy()); err != nil {
		return err
	}
	return cmdAudit(ctx, "status", []string{"-state", *dir})
}

func cmdExport(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	huntDir := fs.String("hunt", "", "completed Hunt state directory (candidates and coverage)")
	var runs multiFlag
	fs.Var(&runs, "run", "experiment or validation state derived from the Hunt run (repeatable)")
	out := fs.String("out", "", "new export directory")
	provenance := fs.String("provenance", "", "control or real")
	at := fs.String("generated-at", "", "RFC3339 generation time (default: latest included run)")
	verify := fs.String("verify", "", "verify an existing export directory and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("export takes no positional arguments")
	}
	if *verify != "" {
		if err := export.Verify(*verify); err != nil {
			return err
		}
		fmt.Println("export verified:", *verify)
		return nil
	}
	if err := export.Export(ctx, export.Options{Hunt: *huntDir, Runs: runs, Out: *out, Provenance: *provenance, GeneratedAt: *at}); err != nil {
		return err
	}
	fmt.Println("export written and verified:", *out)
	return nil
}

// loadIntake turns a saved intake into Hunt's input for one stage
// (confirmation or variant_hunting) and that stage's budget from the intake.
func loadIntake(dir, stage string) (*hunt.Intake, *state.BudgetConfig, error) {
	p, patch, err := intake.Load(dir)
	if err != nil {
		return nil, nil, err
	}
	if p.Goal != intake.GoalConfirmCVE && p.Goal != intake.GoalConfirmAndFindVariants {
		return nil, nil, fmt.Errorf("intake goal %s has no confirmation stage; -intake needs confirm_cve or confirm_and_find_variants", p.Goal)
	}
	if p.CVEPackage == nil {
		return nil, nil, fmt.Errorf("intake has no CVE package")
	}
	if stage == hunt.StageVariantHunting && p.Goal != intake.GoalConfirmAndFindVariants {
		return nil, nil, fmt.Errorf("intake goal %s has no variant_hunting stage; -variants needs confirm_and_find_variants", p.Goal)
	}
	// The variant budget opens only after confirmation; loadConfirmation and
	// Hunt check that a validation actually confirmed this intake.
	b, err := intake.AllowedStageBudget(p, stage, stage == hunt.StageVariantHunting)
	if err != nil {
		return nil, nil, err
	}
	docs, err := intake.LoadAdvisories(dir, p)
	if err != nil {
		return nil, nil, err
	}
	var advisory []hunt.AdvisoryText
	for _, d := range docs {
		advisory = append(advisory, hunt.AdvisoryText{Name: d.Name, SHA256: d.SHA256, Text: d.Text})
	}
	return &hunt.Intake{
		Advisory:            advisory,
		CVE:                 p.CVEPackage.ID,
		Goal:                p.Goal,
		Property:            p.Property,
		PackageSHA:          p.CVEPackage.PackageSHA256,
		PatchSHA:            p.CVEPackage.PatchSHA256,
		PreparedSHA:         p.PreparedManifestSHA256,
		Correspondence:      p.Correspondence.Status,
		CorrespondenceScope: p.Correspondence.AuthoritativeScope,
		Gaps:                p.Gaps,
		Patch:               patch,
		Stage:               stage,
	}, b, nil
}

// loadConfirmation reads the gate for variant hunting from a validation
// state: its decision, and the experiment it validated (archived in the
// validation state), which must have been fed from a CVE intake. The
// confirmed candidate's occurrence units are returned for exclusion.
func loadConfirmation(ctx context.Context, dir string) (*hunt.Confirmation, error) {
	s, err := state.Open(ctx, dir)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	snap, err := s.Snapshot(ctx)
	if err == nil {
		err = s.Verify(ctx, snap)
	}
	if err != nil {
		return nil, err
	}
	_, sum, err := validate.Summarize(ctx, s)
	if err != nil {
		return nil, fmt.Errorf("cannot read validation run %s: %w", dir, err)
	}
	if sum.Decision == nil {
		return nil, fmt.Errorf("validation %s has no decision yet", snap.Run.ID)
	}
	parent := &state.Snapshot{}
	if err := getJSON(ctx, s, sum.Manifest.ParentSHA, parent); err != nil {
		return nil, err
	}
	var em experiment.Manifest
	if err := getJSON(ctx, s, parent.Run.ManifestSHA, &em); err != nil {
		return nil, err
	}
	if em.Schema != experiment.RunSchema {
		return nil, fmt.Errorf("validation %s does not derive from an experiment run", snap.Run.ID)
	}
	if em.Intake == nil {
		return nil, fmt.Errorf("experiment %s was not fed from a CVE intake (experiment -intake), so it confirms no intake", parent.Run.ID)
	}
	c := &hunt.Confirmation{
		ValidationRunID: snap.Run.ID, ExperimentRunID: parent.Run.ID, HuntRunID: em.ParentRunID,
		CandidateID: sum.Decision.CandidateID, Label: sum.Decision.Label,
		CVE: em.Intake.CVE, PackageSHA: em.Intake.PackageSHA, PreparedSHA: em.PreparedSHA,
		HuntSelection: em.Intake.HuntSelection, ConfirmedUnits: []string{},
	}
	seen := map[string]bool{}
	for _, sha := range em.OccurrenceSHAs {
		var occ hunt.Occurrence
		if err := getJSON(ctx, s, sha, &occ); err != nil {
			return nil, fmt.Errorf("confirmed candidate occurrence: %w", err)
		}
		if !seen[occ.UnitID] {
			seen[occ.UnitID] = true
			c.ConfirmedUnits = append(c.ConfirmedUnits, occ.UnitID)
		}
	}
	return c, nil
}

// getJSON reads and strictly decodes one stored artifact.
func getJSON(ctx context.Context, s *state.Store, sha string, v any) error {
	b, err := s.Get(ctx, sha)
	if err != nil {
		return err
	}
	return jsonx.Decode(b, v, false)
}

// loadExperimentIntake turns a saved intake into the experiment's corrected
// control (the patch) and harness (the supplied reproducer), each checked
// against the CVE package's hash. Either may be absent; the spec decides
// which it needs.
func loadExperimentIntake(dir string) (*experiment.Intake, error) {
	p, patch, err := intake.Load(dir)
	if err != nil {
		return nil, err
	}
	if p.CVEPackage == nil {
		return nil, fmt.Errorf("intake has no CVE package")
	}
	in := &experiment.Intake{
		CVE: p.CVEPackage.ID, Goal: p.Goal, Property: p.Property,
		PackageSHA: p.CVEPackage.PackageSHA256, PreparedSHA: p.PreparedManifestSHA256,
		PatchSHA: p.CVEPackage.PatchSHA256, Patch: patch, Gaps: p.Gaps,
	}
	if p.CVEPackage.ReproducerSHA256 != "" {
		name, src, err := intake.LoadReproducer(dir, p)
		if err != nil {
			return nil, err
		}
		in.ReproducerSHA, in.ReproducerName, in.Reproducer = p.CVEPackage.ReproducerSHA256, name, src
	}
	return in, nil
}
