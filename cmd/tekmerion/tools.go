package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tswierszcz/tekmerion/internal/checker"
	"github.com/tswierszcz/tekmerion/internal/corpus"
	"github.com/tswierszcz/tekmerion/internal/intake"
	"github.com/tswierszcz/tekmerion/internal/jsonx"
	"github.com/tswierszcz/tekmerion/internal/llm/scorecard"
	"github.com/tswierszcz/tekmerion/internal/sast"
	"github.com/tswierszcz/tekmerion/internal/semgrep"
)

func cmdScorecard(args []string) error {
	fs := flag.NewFlagSet("scorecard", flag.ContinueOnError)
	file := fs.String("file", "", "scorecard JSON file (an absent file is an empty scorecard)")
	observeModel := fs.String("observe-model", "", "record one observation for this model (requires -observe-class and -observe-correct)")
	observeClass := fs.String("observe-class", "", "decision class for -observe-model (e.g. file-confinement-1/filesystem-escape)")
	observeCorrect := fs.String("observe-correct", "", "true or false for -observe-model")
	format := fs.String("format", "text", "text or json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file == "" {
		return fmt.Errorf("scorecard requires -file")
	}
	sc, err := scorecard.Load(*file)
	if err != nil {
		return err
	}
	if *observeModel != "" || *observeClass != "" || *observeCorrect != "" {
		if *observeModel == "" || *observeClass == "" || (*observeCorrect != "true" && *observeCorrect != "false") {
			return fmt.Errorf("scorecard observation requires -observe-model, -observe-class and -observe-correct=true|false")
		}
		sc.Observe(*observeModel, *observeClass, *observeCorrect == "true")
		if err := sc.Save(*file); err != nil {
			return err
		}
	}
	p := scorecard.DefaultPolicy()
	if *format == "json" {
		b, _ := json.MarshalIndent(sc, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	models := make([]string, 0, len(sc.Cells))
	for m := range sc.Cells {
		models = append(models, m)
	}
	sort.Strings(models)
	fmt.Printf("scorecard %s (trust bar: miss-rate 95%% upper bound < %.0f%%, min %d obs)\n", *file, 100*p.MaxMissRate, p.MinSamples)
	for _, m := range models {
		for _, class := range sc.Classes(m) {
			c := sc.Cell(m, class)
			n := c.Correct + c.Incorrect
			ub := scorecard.WilsonUpperBound(c.Incorrect, n, p.Z)
			trust := "no"
			if sc.Trusted(m, class, p) {
				trust = "YES"
			}
			fmt.Printf("  %-20s %-32s correct=%d incorrect=%d miss<=%.3f trusted=%s\n", m, class, c.Correct, c.Incorrect, ub, trust)
		}
	}
	return nil
}

func cmdCorpusMetrics(args []string) error {
	fs := flag.NewFlagSet("corpus-metrics", flag.ContinueOnError)
	dir := fs.String("dir", "testdata/corpus", "directory of corpus entry JSON files")
	flagged := fs.String("flagged", "", "optional JSON array of corpus entry ids the tool flagged, for precision/recall")
	format := fs.String("format", "text", "text or json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	entries, err := corpus.Load(*dir)
	if err != nil {
		return err
	}
	summary := corpus.Summarize(entries)
	var metrics []corpus.PropertyMetrics
	if *flagged != "" {
		raw, err := os.ReadFile(*flagged)
		if err != nil {
			return err
		}
		var ids []string
		if err := jsonx.Decode(raw, &ids, false); err != nil {
			return fmt.Errorf("flagged file must be a JSON array of ids: %w", err)
		}
		metrics = corpus.Measure(entries, ids)
	}
	if *format == "json" {
		out := map[string]any{"summary": summary}
		if metrics != nil {
			out["metrics"] = metrics
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	fmt.Printf("corpus: %d entries (%d true_positive, %d false_positive, %d unknown)\n", summary.Entries, summary.ByVerdict[corpus.TruePositive], summary.ByVerdict[corpus.FalsePositive], summary.ByVerdict[corpus.Unknown])
	props := make([]string, 0, len(summary.ByProperty))
	for p := range summary.ByProperty {
		props = append(props, p)
	}
	sort.Strings(props)
	for _, p := range props {
		v := summary.ByProperty[p]
		fmt.Printf("  %-24s tp=%d fp=%d unknown=%d\n", p, v[corpus.TruePositive], v[corpus.FalsePositive], v[corpus.Unknown])
	}
	if len(summary.FPByCategory) > 0 {
		fmt.Println("false-positive categories (share of all FPs):")
		cats := make([]string, 0, len(summary.FPByCategory))
		for c := range summary.FPByCategory {
			cats = append(cats, c)
		}
		sort.Strings(cats)
		for _, c := range cats {
			fmt.Printf("  %-24s %d (%.1f%%)\n", c, summary.FPByCategory[c], 100*summary.FPShare[c])
		}
	}
	for _, m := range metrics {
		prec, rec, f1 := "n/a", "n/a", "n/a"
		if m.HasPrecision {
			prec = fmt.Sprintf("%.4f", m.Precision)
		}
		if m.HasRecall {
			rec = fmt.Sprintf("%.4f", m.Recall)
		}
		if m.HasPrecision && m.HasRecall {
			f1 = fmt.Sprintf("%.4f", m.F1)
		}
		fmt.Printf("metrics %-24s precision=%s recall=%s f1=%s (flagged tp=%d fp=%d of pos=%d neg=%d)\n", m.Property, prec, rec, f1, m.FlaggedTP, m.FlaggedFP, m.Positives, m.Negatives)
	}
	return nil
}

// cmdSemgrep runs the local Semgrep CLI offline against a rule file/directory
// and emits normalized SARIF 2.1.0 ready for `tekmerion hunt -sast`.
func cmdSemgrep(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("semgrep", flag.ContinueOnError)
	rules := fs.String("rules", "", "Semgrep rule file or directory (e.g. engine/semgrep/rules)")
	target := fs.String("target", "", "source directory to scan")
	bin := fs.String("bin", "", "explicit Semgrep binary path (defaults to $SEMGREP_BIN or PATH)")
	out := fs.String("out", "", "optional output path for SARIF 2.1.0 (defaults to stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *rules == "" || *target == "" || fs.NArg() != 0 {
		return fmt.Errorf("semgrep requires -rules and -target")
	}
	findings, err := semgrep.Run(ctx, *bin, *rules, *target)
	if err != nil {
		return err
	}
	raw, err := sast.MarshalSARIF("semgrep", findings)
	if err != nil {
		return err
	}
	return writeOrPrint(*out, raw)
}

// cmdSweep validates a synthesized regex checker against dual-control fixtures
// (must match -prefix; must not match -fix or -control), sweeps .java files
// under -target, and emits SARIF 2.1.0 leads for `tekmerion hunt -sast`.
func cmdSweep(args []string) error {
	fs := flag.NewFlagSet("sweep", flag.ContinueOnError)
	id := fs.String("id", "", "checker rule id (use a catalogue sast_rules id to feed hunt -sast)")
	property := fs.String("property", "", "catalogue property id")
	pattern := fs.String("pattern", "", "per-line regular expression to validate and sweep")
	target := fs.String("target", "", "source directory to sweep (.java files)")
	out := fs.String("out", "", "optional output path for SARIF 2.1.0 (defaults to stdout)")
	var preFix, fixFiles, controlFiles multiFlag
	fs.Var(&preFix, "prefix", "vulnerable pre-fix source file the checker must match (repeatable)")
	fs.Var(&fixFiles, "fix", "fixed source file the checker must not match (repeatable)")
	fs.Var(&controlFiles, "control", "safe negative-control source file the checker must not match (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id == "" || *property == "" || *pattern == "" || *target == "" || len(preFix) == 0 || fs.NArg() != 0 {
		return fmt.Errorf("sweep requires -id, -property, -pattern, -target and at least one -prefix file")
	}
	matcher, err := checker.NewRegexMatcher(*pattern)
	if err != nil {
		return fmt.Errorf("invalid -pattern: %w", err)
	}
	readSources := func(paths []string) ([]checker.Source, error) {
		out := make([]checker.Source, 0, len(paths))
		for _, p := range paths {
			b, err := os.ReadFile(p)
			if err != nil {
				return nil, err
			}
			out = append(out, checker.Source{Path: filepath.ToSlash(p), Content: string(b)})
		}
		return out, nil
	}
	pre, err := readSources(preFix)
	if err != nil {
		return err
	}
	fix, err := readSources(fixFiles)
	if err != nil {
		return err
	}
	ctrl, err := readSources(controlFiles)
	if err != nil {
		return err
	}
	chk, err := checker.Validate(*id, *property, matcher, checker.Controls{PreFix: pre, Fix: fix, Control: ctrl})
	if err != nil {
		return err
	}
	tree, err := readJavaTree(*target)
	if err != nil {
		return err
	}
	findings := chk.Sweep(tree)
	raw, err := sast.MarshalSARIF("tekmerion-checker", findings)
	if err != nil {
		return err
	}
	return writeOrPrint(*out, raw)
}

func readJavaTree(root string) ([]checker.Source, error) {
	out := []checker.Source{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".java") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			rel = p
		}
		out = append(out, checker.Source{Path: filepath.ToSlash(rel), Content: string(b)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func writeOrPrint(outPath string, raw []byte) error {
	if outPath != "" {
		return os.WriteFile(outPath, raw, 0o644)
	}
	_, err := os.Stdout.Write(raw)
	return err
}

// cmdCorpusHarvest scans a local GitHub Advisory Database (OSV JSON) checkout
// for Maven advisories matching catalogued CWEs that carry a GitHub fix commit.
func cmdCorpusHarvest(args []string) error {
	fs := flag.NewFlagSet("corpus-harvest", flag.ContinueOnError)
	advisories := fs.String("advisories", "", "local directory of OSV JSON advisories (e.g. github/advisory-database)")
	property := fs.String("property", "", "optional catalogue property id filter")
	limit := fs.Int("limit", 0, "optional maximum number of candidates to print (0 = all)")
	format := fs.String("format", "text", "text or json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *advisories == "" || fs.NArg() != 0 {
		return fmt.Errorf("corpus-harvest requires -advisories DIR")
	}
	rep, err := corpus.Harvest(*advisories, *property, *limit)
	if err != nil {
		return err
	}
	if *format == "json" {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	fmt.Printf("harvested %d Maven candidates (scanned %d advisories)\n", len(rep.Candidates), rep.Scanned)
	for _, c := range rep.Candidates {
		id := c.GHSAID
		if c.CVE != "" {
			id += " (" + c.CVE + ")"
		}
		fmt.Printf("  %-34s %-38s props=%s fix=%s/commit/%s\n", id, c.Package, strings.Join(c.Properties, ","), c.Repository, c.FixCommit)
	}
	return nil
}

// cmdIntake validates a tekmerion-intake-1 manifest (discovery, confirm_cve or
// confirm_and_find_variants), inspects supplied binary/source correspondence,
// builds a content-addressed CVE evidence package, and optionally saves it.
func cmdIntake(args []string) error {
	fs := flag.NewFlagSet("intake", flag.ContinueOnError)
	spec := fs.String("spec", "", "tekmerion-intake-1 JSON manifest")
	outDir := fs.String("out", "", "optional output directory for intake-prepared.json and cve-package.json")
	format := fs.String("format", "text", "text or json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *spec == "" || fs.NArg() != 0 {
		return fmt.Errorf("intake requires -spec FILE")
	}
	prep, err := intake.Prepare(*spec, time.Now().UTC())
	if err != nil {
		return err
	}
	if *outDir != "" {
		if err := intake.Save(*outDir, prep); err != nil {
			return err
		}
	}
	if *format == "json" {
		b, err := json.MarshalIndent(prep, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	fmt.Printf("intake goal=%s property=%s correspondence=%s (%s)\n", prep.Goal, prep.Property, prep.Correspondence.Status, prep.Correspondence.AuthoritativeScope)
	if prep.Binary != nil {
		fmt.Printf("  binary       %s (%s, %d classes)\n", prep.Binary.Path, prep.Binary.SHA256, prep.Binary.ClassCount)
	}
	if prep.CVEPackage != nil {
		fmt.Printf("  cve package  %s (%s, %d references)\n", prep.CVEPackage.ID, prep.CVEPackage.PackageSHA256, len(prep.CVEPackage.References))
	}
	for _, g := range prep.Gaps {
		fmt.Printf("  gap          %s\n", g)
	}
	return nil
}
