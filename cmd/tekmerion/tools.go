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

	"github.com/tswierszcz/tekmerion/internal/bench"
	"github.com/tswierszcz/tekmerion/internal/checker"
	"github.com/tswierszcz/tekmerion/internal/corpus"
	"github.com/tswierszcz/tekmerion/internal/intake"
	"github.com/tswierszcz/tekmerion/internal/jsonx"
	"github.com/tswierszcz/tekmerion/internal/llm/scorecard"
	"github.com/tswierszcz/tekmerion/internal/sast"
	"github.com/tswierszcz/tekmerion/internal/semgrep"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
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

// sastMapReport is `tekmerion sast-map`'s JSON output: how a SARIF file's
// results split over catalogue properties before any Hunt runs.
type sastMapReport struct {
	Findings      int                `json:"findings"`
	Properties    []sastMapProperty  `json:"properties"`
	UnmappedRules []sastMapRuleCount `json:"unmapped_rules"`
	Skipped       []sast.Skipped     `json:"skipped_results"`
}

type sastMapProperty struct {
	Property  string `json:"property"`
	Findings  int    `json:"findings"`
	CWEMapped int    `json:"cwe_mapped"`
}

type sastMapRuleCount struct {
	RuleID   string `json:"rule_id"`
	Findings int    `json:"findings"`
}

// cmdSASTMap reads a SARIF file offline (no model, no Recon state) and reports
// which catalogue properties its results map to, by rule id or CWE, which rule
// ids map to none and which results were unusable. Each listed property is one
// `tekmerion hunt -sast` wave; unmapped and skipped results are the hand-triage
// list. It is the intake step for an external analyser's findings.
func cmdSASTMap(args []string) error {
	fs := flag.NewFlagSet("sast-map", flag.ContinueOnError)
	in := fs.String("sarif", "", "SARIF 2.1.0 file")
	format := fs.String("format", "text", "text or json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" || fs.NArg() != 0 || (*format != "text" && *format != "json") {
		return fmt.Errorf("sast-map requires -sarif FILE and -format text|json")
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	findings, skipped, err := sast.Lenient(raw)
	if err != nil {
		return err
	}
	m, err := sast.MapRules(findings)
	if err != nil {
		return err
	}
	rep := sastMapReport{Findings: len(findings), Properties: []sastMapProperty{}, UnmappedRules: []sastMapRuleCount{}, Skipped: skipped}
	for prop, hits := range m.ByProperty {
		rep.Properties = append(rep.Properties, sastMapProperty{Property: prop, Findings: len(hits), CWEMapped: m.ByCWE[prop]})
	}
	sort.Slice(rep.Properties, func(i, j int) bool { return rep.Properties[i].Property < rep.Properties[j].Property })
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.RuleID]++
	}
	for _, r := range m.UnmappedRules {
		rep.UnmappedRules = append(rep.UnmappedRules, sastMapRuleCount{RuleID: r, Findings: counts[r]})
	}
	if *format == "json" {
		out, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(out))
		return nil
	}
	fmt.Printf("findings %d, skipped %d\n", rep.Findings, len(rep.Skipped))
	for _, p := range rep.Properties {
		fmt.Printf("property %-26s findings=%d by_cwe=%d\n", p.Property, p.Findings, p.CWEMapped)
	}
	for _, r := range rep.UnmappedRules {
		fmt.Printf("unmapped %s findings=%d\n", r.RuleID, r.Findings)
	}
	for _, s := range rep.Skipped {
		fmt.Printf("skipped  run=%d result=%d rule=%q: %s\n", s.Run, s.Index, s.RuleID, s.Reason)
	}
	return nil
}

// cmdBenchScore scores tool results for one CVE against the organiser's fix
// patch: Tekmerion's export (-export DIR) and/or an external tool's SARIF
// (-sarif FILE, named by -tool). Method boundaries come from the prepared
// source index (-work). Offline; no model.
func cmdBenchScore(args []string) error {
	fs := flag.NewFlagSet("bench-score", flag.ContinueOnError)
	cve := fs.String("cve", "", "CVE id being scored")
	patchFile := fs.String("patch", "", "fix patch (unified diff, pre-fix → fix) kept by the organiser")
	work := fs.String("work", "", "prepared work directory (its source-index.json gives method boundaries)")
	exportDir := fs.String("export", "", "Tekmerion export directory (report.json)")
	sarifFile := fs.String("sarif", "", "external tool SARIF 2.1.0")
	tool := fs.String("tool", "external", "name of the -sarif tool")
	format := fs.String("format", "text", "text or json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cve == "" || *patchFile == "" || (*exportDir == "" && *sarifFile == "") || fs.NArg() != 0 || (*format != "text" && *format != "json") {
		return fmt.Errorf("bench-score requires -cve, -patch, at least one of -export and -sarif, and -format text|json")
	}
	patch, err := os.ReadFile(*patchFile)
	if err != nil {
		return err
	}
	var ix *sourceindex.Index
	if *work != "" {
		if ix, err = sourceindex.Load(filepath.Join(*work, "source-index.json")); err != nil {
			return err
		}
	}
	var results []bench.Result
	var skipped []sast.Skipped
	if *exportDir != "" {
		raw, err := os.ReadFile(filepath.Join(*exportDir, "report.json"))
		if err != nil {
			return err
		}
		rs, err := bench.ExportResults(raw)
		if err != nil {
			return err
		}
		results = append(results, rs...)
	}
	if *sarifFile != "" {
		raw, err := os.ReadFile(*sarifFile)
		if err != nil {
			return err
		}
		rs, sk, err := bench.SARIFResults(*tool, raw)
		if err != nil {
			return err
		}
		results, skipped = append(results, rs...), sk
	}
	var callers bench.Callers
	if *work != "" {
		if callers, err = bench.LoadCallers(*work); err != nil {
			return err
		}
	}
	score, err := bench.ScoreCVE(*cve, patch, ix, callers, results)
	if err != nil {
		return err
	}
	for _, s := range skipped {
		score.Gaps = append(score.Gaps, fmt.Sprintf("%s result %d of run %d (%q) unusable: %s", *tool, s.Index, s.Run, s.RuleID, s.Reason))
	}
	if *format == "json" {
		out, err := json.MarshalIndent(score, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(out))
		return nil
	}
	fmt.Printf("%s: %d fix method(s)\n", score.CVE, len(score.FixMethods))
	for _, m := range score.FixMethods {
		fmt.Printf("  fix-method %s#%s %s:%d-%d\n", m.Class, m.Name, m.Path, m.Start, m.End)
	}
	for _, m := range score.FixCallers {
		fmt.Printf("  fix-caller %s#%s %s:%d-%d -> %s\n", m.Class, m.Name, m.Path, m.Start, m.End, m.Callee)
	}
	for _, t := range score.Tools {
		fmt.Printf("tool %-12s results=%d located=%d proven=%d near=%d near_proven=%d extra=%d\n", t.Tool, t.Results, t.Located, t.Proven, t.Near, t.NearProven, t.Extra)
	}
	for _, r := range score.Results {
		verdict := "extra"
		if r.Located {
			verdict = "located(" + r.Basis + ")"
		} else if r.Near {
			verdict = "near(" + r.Basis + ")"
		}
		fmt.Printf("  %-12s %-16.16s %-22s %s:%d-%d %s %s\n", r.Tool, r.ID, verdict, r.Path, r.Start, r.End, r.Label, r.Method)
	}
	for _, g := range score.Gaps {
		fmt.Printf("gap %s\n", g)
	}
	return nil
}
