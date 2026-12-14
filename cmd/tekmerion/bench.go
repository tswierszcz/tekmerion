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
// series-1): per library prepare and offline Recon, per CVE intake → Hunt →
// experiment → validate → export, each step a child tekmerion process with its
// own log. A rerun continues from the last finished step.
func cmdBenchRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("bench-run", flag.ContinueOnError)
	seriesPath := fs.String("series", "", "tekmerion-bench-series-1 file")
	out := fs.String("out", "", "output directory (created; reused to resume)")
	offline := fs.Bool("offline", false, "no model calls: prepare, Recon, intake and an offline Hunt plan per CVE")
	var only multiFlag
	fs.Var(&only, "only", "library id or library/CVE to run (repeatable; default all)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *seriesPath == "" || *out == "" || fs.NArg() != 0 {
		return fmt.Errorf("bench-run requires -series FILE -out DIR")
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
	r := &bench.Runner{Series: s, Out: *out, Mode: mode, Exec: bench.BinaryExecutor{Bin: bin}, Log: os.Stderr, Only: only}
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
	fix := fs.String("fix", "", "organiser's fix patch (the corrected-control build)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *property == "" || *fix == "" || fs.NArg() != 0 {
		return fmt.Errorf("bench-spec requires -property ID -fix PATCH")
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
