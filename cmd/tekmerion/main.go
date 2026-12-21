package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/tswierszcz/tekmerion/internal/jsonx"
	"github.com/tswierszcz/tekmerion/internal/llm"
	"github.com/tswierszcz/tekmerion/internal/manifest"
	"github.com/tswierszcz/tekmerion/internal/openrouter"
	"github.com/tswierszcz/tekmerion/internal/prepare"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
	"github.com/tswierszcz/tekmerion/internal/state"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var err error
	switch os.Args[1] {
	case "audit", "resume", "status", "report":
		err = cmdAudit(ctx, os.Args[1], os.Args[2:])
	case "hunt":
		err = cmdHunt(ctx, os.Args[2:])
	case "experiment":
		err = cmdExperiment(ctx, os.Args[2:])
	case "validate":
		err = cmdValidate(ctx, os.Args[2:])
	case "export":
		err = cmdExport(ctx, os.Args[2:])
	case "recon":
		err = cmdRecon(ctx, os.Args[2:])
	case "infer":
		err = cmdInfer(ctx, os.Args[2:])
	case "estimate":
		err = cmdEstimate(ctx, os.Args[2:])
	case "prepare":
		err = cmdPrepare(ctx, os.Args[2:])
	case "intake":
		err = cmdIntake(os.Args[2:])
	case "locate":
		err = cmdLocate(os.Args[2:])
	case "corpus-metrics":
		err = cmdCorpusMetrics(os.Args[2:])
	case "corpus-harvest":
		err = cmdCorpusHarvest(os.Args[2:])
	case "scorecard":
		err = cmdScorecard(os.Args[2:])
	case "semgrep":
		err = cmdSemgrep(ctx, os.Args[2:])
	case "sweep":
		err = cmdSweep(os.Args[2:])
	case "sast-map":
		err = cmdSASTMap(os.Args[2:])
	case "bench-score":
		err = cmdBenchScore(os.Args[2:])
	case "bench-run":
		err = cmdBenchRun(ctx, os.Args[2:])
	case "bench-report":
		err = cmdBenchReport(os.Args[2:])
	case "bench-spec":
		err = cmdBenchSpec(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tekmerion:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  tekmerion export -hunt HUNT_STATE [-run EXPERIMENT_OR_VALIDATION_STATE ...] -provenance control|real -out NEW_DIR [-generated-at RFC3339]
  tekmerion export -verify DIR
  tekmerion validate -experiment EXPERIMENT_STATE (-print-context | -state NEW_DIR (-offline | -replay FILE | -model FILE -prices FILE -budget FILE) [-second-replay FILE | -second-model FILE] [-scorecard FILE -cheap-model FILE [-shadow-rate F]])
  tekmerion experiment -hunt HUNT_STATE -work DIR -spec FILE -candidate ID -state NEW_DIR [-intake INTAKE_DIR]
  tekmerion hunt -recon RECON_STATE -work DIR -ariadne BIN -state NEW_DIR [-sast SARIF | -semgrep-rules PATH | -unit ID ... | -intake DIR] (-offline | -replay FILE | -model FILE -prices FILE -budget FILE)
  tekmerion recon -work DIR -ariadne BIN -state NEW_DIR [-property ID] [-hold-out-exemplar CVE ...] (-offline | -replay FILE | -model FILE -prices FILE -budget FILE)
  tekmerion infer -request FILE -prices FILE -budget FILE -state NEW_DIR [-attempts N] [-timeout-seconds N]
  tekmerion estimate -plan FILE -prices FILE [-budget FILE] [-state DIR] [-at RFC3339]
  tekmerion prepare -project FILE -checkout DIR -work DIR [-ariadne BIN] [-allow-network] [-sources auto|always|never]
  tekmerion intake  -spec FILE [-out DIR] [-format text|json]
  tekmerion locate  -work DIR CLASS NAME DESCRIPTOR
  tekmerion semgrep -rules PATH -target DIR [-bin PATH] [-out SARIF]
  tekmerion sweep   -id RULE_ID -property PROP -pattern REGEX -prefix FILE ... [-fix FILE ...] [-control FILE ...] -target DIR [-out SARIF]
  tekmerion sast-map -sarif FILE [-format text|json]
  tekmerion bench-score -cve ID -patch FILE [-work DIR] [-export DIR] [-sarif FILE -tool NAME] [-format text|json]
  tekmerion bench-run -series FILE -out DIR [-offline] [-only LIB[/CVE] ...]
  tekmerion bench-report -series FILE -out DIR [-format markdown|json]
  tekmerion bench-spec -property ID [-fix PATCH]
  tekmerion corpus-metrics [-dir testdata/corpus] [-flagged FILE] [-format text|json]
  tekmerion corpus-harvest -advisories DIR [-property PROP] [-limit N] [-format text|json]
  tekmerion scorecard -file PATH [-observe-model M -observe-class C -observe-correct true|false] [-format text|json]
  tekmerion audit   -fixture -state NEW_DIR [-contract DIR] [-budget FILE]
  tekmerion resume  -state DIR
  tekmerion status  -state DIR
  tekmerion report  -state DIR [-format markdown|json]`)
	os.Exit(2)
}

func cmdPrepare(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("prepare", flag.ExitOnError)
	project := fs.String("project", "", "project manifest (tekmerion-project-1)")
	checkout := fs.String("checkout", "", "existing git checkout containing the target revision")
	work := fs.String("work", "", "work directory to create; must not exist")
	bin := fs.String("ariadne", "", "ariadne binary; omit to skip research index")
	allowNet := fs.Bool("allow-network", false, "allow a recipe that declares network \"allowed\"")
	sources := fs.String("sources", "auto", "pass -sources to research index: auto, always or never")
	_ = fs.Parse(args)
	if *project == "" || *checkout == "" || *work == "" || fs.NArg() > 0 {
		fs.Usage()
		os.Exit(2)
	}
	p, raw, err := manifest.LoadProject(*project)
	if err != nil {
		return err
	}
	res, err := prepare.Prepare(ctx, prepare.Options{Project: p, ProjectRaw: raw, Checkout: *checkout, Work: *work,
		AllowNetwork: *allowNet, Ariadne: *bin, Sources: *sources, Stderr: os.Stderr})
	if err != nil {
		return err
	}
	r := res.Run
	fmt.Printf("commit      %s\nsource      %s (%d files)\napp         %s %s\nclasspath   %s (%d jars)\nsource map  %d of %d methods located\n",
		r.Source.Commit, r.Source.TreeSHA256, r.Source.Files, r.Artifacts.App.SHA256, r.Artifacts.App.Path,
		r.Artifacts.ClasspathSHA256, len(r.Artifacts.Classpath), r.SourceIndex.Located, r.SourceIndex.Methods)
	if r.Analysis != nil {
		fmt.Printf("analysis    %s\n", r.Analysis.AnalysisID)
	}
	fmt.Printf("manifest    %s\n", filepath.Join(res.Work, "run-manifest.json"))
	return nil
}

func cmdLocate(args []string) error {
	fs := flag.NewFlagSet("locate", flag.ExitOnError)
	work := fs.String("work", "", "prepared work directory")
	_ = fs.Parse(args)
	if *work == "" || fs.NArg() != 3 {
		fs.Usage()
		os.Exit(2)
	}
	ix, err := sourceindex.Load(filepath.Join(*work, "source-index.json"))
	if err != nil {
		return err
	}
	loc := ix.Resolve(sourceindex.Method{Class: fs.Arg(0), Name: fs.Arg(1), Descriptor: fs.Arg(2)}, nil)
	b, _ := json.MarshalIndent(loc, "", "  ")
	fmt.Println(string(b))
	return nil
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func readOptional(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	return os.ReadFile(path)
}

func loadBudget(path string) (*state.BudgetConfig, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	v, err := state.ParseBudget(raw)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func loadModelStage[T any](modelPath, pricesPath, stage string) (*T, []byte, llm.Provider, error) {
	raw, err := os.ReadFile(modelPath)
	if err != nil {
		return nil, nil, nil, err
	}
	var cfg T
	if err := jsonx.Decode(raw, &cfg, false); err != nil {
		return nil, nil, nil, err
	}
	if pricesPath == "" {
		return nil, nil, nil, fmt.Errorf("model %s requires -prices", stage)
	}
	priceRaw, err := os.ReadFile(pricesPath)
	if err != nil {
		return nil, nil, nil, err
	}
	provider, err := optionalOpenRouter(true, llm.MaxTimeoutSeconds)
	if err != nil {
		return nil, nil, nil, err
	}
	return &cfg, priceRaw, provider, nil
}

func hasPendingPaidTask(tasks []state.Task) bool {
	for _, t := range tasks {
		if t.Paid && t.Status != "completed" && t.Status != "failed" {
			return true
		}
	}
	return false
}

func optionalOpenRouter(needed bool, timeoutSeconds int) (llm.Provider, error) {
	if !needed {
		return nil, nil
	}
	return openrouter.New(openrouter.Config{
		Endpoint: os.Getenv("OPENROUTER_ENDPOINT"),
		APIKey:   os.Getenv("OPENROUTER_API_KEY"),
		Timeout:  time.Duration(timeoutSeconds) * time.Second,
	})
}
