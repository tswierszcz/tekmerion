package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/bench"
)

// cmdBenchRun runs the Tekmerion arm of a benchmark series (tekmerion-bench-
// series-1): per library prepare, one offline Recon per property, each CVE's
// guided run (intake → Hunt → experiment → validate → export) and the full
// scan of every property in Hunt waves, all within the library budget; each
// step a child tekmerion process with its own log. A rerun continues from the
// last finished step.
func cmdBenchRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("bench-run", flag.ContinueOnError)
	seriesPath := fs.String("series", "", "tekmerion-bench-series-1 file")
	out := fs.String("out", "", "output directory (created; reused to resume)")
	offline := fs.Bool("offline", false, "no model calls: prepare, Recon per property, intake and an offline Hunt plan per CVE, and the full-scan plan")
	workers := fs.Int("workers", 1, "concurrent libraries to run in parallel (1..8)")
	var only multiFlag
	fs.Var(&only, "only", "library id (guided runs and full scan) or library/CVE (that guided run only) to run (repeatable; default all)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *seriesPath == "" || *out == "" || fs.NArg() != 0 {
		return fmt.Errorf("bench-run requires -series FILE -out DIR")
	}
	if *workers < 1 || *workers > bench.MaxWorkers {
		return fmt.Errorf("bench-run -workers must be in 1..%d", bench.MaxWorkers)
	}
	s, err := bench.LoadSeries(*seriesPath)
	if err != nil {
		return err
	}
	bin, err := os.Executable()
	if err != nil {
		return err
	}
	mode := bench.ModePaid
	if *offline {
		mode = bench.ModeOffline
	}
	r := &bench.Runner{Series: s, Out: *out, Mode: mode, Exec: bench.BinaryExecutor{Bin: bin}, Log: os.Stderr, Only: only, Workers: *workers}
	return r.RunAll(ctx)
}

// cmdBenchReport scores a series run against the organiser's fixes and the
// external tool's SARIF and prints the metrics table (or JSON). Offline.
func cmdBenchReport(args []string) error {
	fs := flag.NewFlagSet("bench-report", flag.ContinueOnError)
	seriesPath := fs.String("series", "", "tekmerion-bench-series-1 file")
	out := fs.String("out", "", "bench-run output directory")
	format := fs.String("format", "markdown", "markdown or json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *seriesPath == "" || *out == "" || fs.NArg() != 0 || (*format != "markdown" && *format != "json") {
		return fmt.Errorf("bench-report requires -series FILE -out DIR and -format markdown|json")
	}
	s, err := bench.LoadSeries(*seriesPath)
	if err != nil {
		return err
	}
	rep, err := bench.BuildReport(s, *out)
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
	return rep.WriteMarkdown(os.Stdout)
}

// cmdBenchSpec prints the default experiment spec bench-run would use for a
// property, as a starting point for a hand-written one.
func cmdBenchSpec(args []string) error {
	fs := flag.NewFlagSet("bench-spec", flag.ContinueOnError)
	property := fs.String("property", "", "catalogue property id")
	fix := fs.String("fix", "", "organiser's fix patch (the corrected-control build); omit for a full-scan spec with no corrected control")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *property == "" || fs.NArg() != 0 {
		return fmt.Errorf("bench-spec requires -property ID [-fix PATCH]")
	}
	s, context, err := bench.DefaultExperimentSpec(*property, *fix)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "default payload for %s; edit the cases if the sink is in another context\n", strings.TrimSpace(context))
	fmt.Println(string(b))
	return nil
}
