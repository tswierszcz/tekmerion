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

	"github.com/tswierszcz/tekmerion/internal/checker"
	"github.com/tswierszcz/tekmerion/internal/corpus"
	"github.com/tswierszcz/tekmerion/internal/sast"
	"github.com/tswierszcz/tekmerion/internal/semgrep"
)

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
