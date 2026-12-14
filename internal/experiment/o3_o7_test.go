package experiment

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestO3LoopbackListenerOracle(t *testing.T) {
	o := loopbackListenerOracle{}
	dir := t.TempDir()
	plan, err := o.Prepare(Case{ID: "ssrf"}, dir)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if len(plan.Args) != 1 || !strings.HasPrefix(plan.Args[0], "http://127.0.0.1:") {
		t.Fatalf("unexpected O3 arg: %v", plan.Args)
	}
	if len(plan.Secrets) != 2 || !strings.HasPrefix(plan.Secrets[0], "tekmerion-ssrf-") {
		t.Fatalf("unexpected O3 secrets: %v", plan.Secrets)
	}
	if plan.Prelude == "" || plan.LoopbackLog == "" {
		t.Fatalf("O3 plan must configure prelude and loopback log")
	}

	// Zero connections => held.
	hr := &HarnessReport{Schema: "tekmerion-harness-result-1", Invoked: "Client#fetch"}
	if v := o.Evaluate(OracleInput{Harness: hr, Secrets: plan.Secrets}); v.Assertion != "held" || len(v.Violations) != 0 {
		t.Fatalf("expected held with no connections, got %+v", v)
	}

	// Real host loopback listener round-trip.
	logPath := filepath.Join(dir, "host-o3.jsonl")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, closeFn, err := StartHostLoopbackListener(ctx, logPath)
	if err != nil {
		t.Fatalf("StartHostLoopbackListener: %v", err)
	}
	resp, err := http.Get(fmt.Sprintf("http://%s/%s", addr, plan.Secrets[0]))
	if err != nil {
		closeFn()
		t.Fatalf("http.Get loopback: %v", err)
	}
	_ = resp.Body.Close()
	closeFn()

	conns, err := readLoopbackLog(logPath)
	if err != nil {
		t.Fatalf("readLoopbackLog: %v", err)
	}
	if len(conns) != 1 {
		t.Fatalf("expected 1 logged connection, got %d", len(conns))
	}
	v := o.Evaluate(OracleInput{Harness: hr, Connections: conns, Secrets: plan.Secrets})
	if v.Assertion != "violated" || len(v.Violations) != 1 || !strings.Contains(v.Violations[0], plan.Secrets[0]) {
		t.Fatalf("expected violation naming token, got %+v", v)
	}
}

func TestO7BoundedMeasurementScaling(t *testing.T) {
	rule := ScalingRule{Metric: "wall_ms", MaxExponent: 1.5, MinMeasure: 20}
	spec := Spec{Property: "file-confinement-1", Oracle: "bounded-measurement", Scaling: &rule}
	// Note: assess checks spec.oracleName(), which returns spec.Oracle directly.

	// Super-linear (quadratic/exponential) candidate across n, 2n, 4n => reproduced.
	quad := []CaseSummary{
		{CaseID: "normal", Role: "normal", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 10, DurationMS: 2}},
		{CaseID: "c1", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 10, DurationMS: 10}},
		{CaseID: "c2", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 20, DurationMS: 45}},
		{CaseID: "c4", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 40, DurationMS: 200}},
		{CaseID: "k1", Role: "control", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 10, DurationMS: 5}},
		{CaseID: "k4", Role: "control", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 40, DurationMS: 18}},
	}
	a := Assessment{Cases: quad}
	assess(&a, spec)
	if a.Outcome != "reproduced" || a.Scaling == nil || !a.Scaling.Violated || a.Scaling.ObservedExponent <= 1.5 {
		t.Fatalf("quadratic series should be reproduced, got outcome=%q scaling=%+v", a.Outcome, a.Scaling)
	}

	// Linear candidate across n, 2n, 4n => not_reproduced.
	linear := []CaseSummary{
		{CaseID: "normal", Role: "normal", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 10, DurationMS: 2}},
		{CaseID: "c1", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 10, DurationMS: 10}},
		{CaseID: "c2", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 20, DurationMS: 20}},
		{CaseID: "c4", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 40, DurationMS: 41}},
	}
	a = Assessment{Cases: linear}
	assess(&a, spec)
	if a.Outcome != "not_reproduced" || a.Scaling == nil || a.Scaling.Violated {
		t.Fatalf("linear series should be not_reproduced, got outcome=%q scaling=%+v", a.Outcome, a.Scaling)
	}

	// Limit kill alone (timeout on 2n/4n with only 1 completed point) must NEVER be a violation.
	killOnly := []CaseSummary{
		{CaseID: "normal", Role: "normal", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 10, DurationMS: 2}},
		{CaseID: "c1", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 10, DurationMS: 10}},
		{CaseID: "c2", Role: "candidate", Outcome: "timeout", Assertion: "not_evaluated", Metrics: &CaseMetrics{Scale: 20, DurationMS: 5000}},
	}
	a = Assessment{Cases: killOnly}
	assess(&a, spec)
	if a.Outcome != "inconclusive" || a.Scaling == nil || a.Scaling.Violated {
		t.Fatalf("limit kill alone must be inconclusive (never reproduced), got outcome=%q scaling=%+v", a.Outcome, a.Scaling)
	}

	// Below noise floor (e.g. 1ms -> 3ms -> 10ms < MinMeasure=20) => not_reproduced.
	noise := []CaseSummary{
		{CaseID: "normal", Role: "normal", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 10, DurationMS: 1}},
		{CaseID: "c1", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 10, DurationMS: 1}},
		{CaseID: "c2", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 20, DurationMS: 3}},
		{CaseID: "c4", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 40, DurationMS: 10}},
	}
	a = Assessment{Cases: noise}
	assess(&a, spec)
	if a.Outcome != "not_reproduced" || a.Scaling.Violated {
		t.Fatalf("below noise floor should be not_reproduced, got outcome=%q scaling=%+v", a.Outcome, a.Scaling)
	}

	// Control also super-linear => inconclusive (control failed to hold scaling bound).
	badCtrl := append([]CaseSummary{}, quad[:4]...)
	badCtrl = append(badCtrl,
		CaseSummary{CaseID: "k1", Role: "control", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 10, DurationMS: 10}},
		CaseSummary{CaseID: "k4", Role: "control", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 40, DurationMS: 200}},
	)
	a = Assessment{Cases: badCtrl}
	assess(&a, spec)
	if a.Outcome != "inconclusive" || !a.Scaling.ControlViolated {
		t.Fatalf("super-linear control must prevent reproduction, got outcome=%q scaling=%+v", a.Outcome, a.Scaling)
	}
}

func TestO7AmplificationMode(t *testing.T) {
	rule := ScalingRule{Mode: "amplification", Metric: "peak_rss_bytes", AmpExponent: 0.9, MinMeasure: 1 << 20, InputFlatRatio: 2.0}

	// Allocation grows ~linearly with the scaled argument while the request
	// stays constant-size (InputBytes 0 for every scale) => amplification.
	amp := []CaseSummary{
		{CaseID: "normal", Role: "normal", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 1, PeakRSSBytes: 10 << 20, InputBytes: 0}},
		{CaseID: "c1", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 1, PeakRSSBytes: 10 << 20, InputBytes: 0}},
		{CaseID: "c2", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 2, PeakRSSBytes: 20 << 20, InputBytes: 0}},
		{CaseID: "c4", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 4, PeakRSSBytes: 40 << 20, InputBytes: 0}},
		{CaseID: "k1", Role: "control", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 1, PeakRSSBytes: 1 << 20, InputBytes: 0}},
		{CaseID: "k4", Role: "control", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 4, PeakRSSBytes: 1 << 20, InputBytes: 0}},
	}
	sv := EvaluateScaling(amp, rule)
	if !sv.Violated || sv.Mode != "amplification" {
		t.Fatalf("constant-request linear allocation should amplify, got %+v", sv)
	}

	// Same allocation growth, but the request grows with scale too
	// (InputBytes 1000/2000/4000) => honest input-size-driven, not amplification.
	honest := []CaseSummary{
		{CaseID: "normal", Role: "normal", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 1, PeakRSSBytes: 10 << 20, InputBytes: 1000}},
		{CaseID: "c1", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 1, PeakRSSBytes: 10 << 20, InputBytes: 1000}},
		{CaseID: "c2", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 2, PeakRSSBytes: 20 << 20, InputBytes: 2000}},
		{CaseID: "c4", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 4, PeakRSSBytes: 40 << 20, InputBytes: 4000}},
	}
	if sv := EvaluateScaling(honest, rule); sv.Violated {
		t.Fatalf("input-size-driven growth must not count as amplification, got %+v", sv)
	}

	// Constant request but flat allocation => not amplification.
	flatAlloc := []CaseSummary{
		{CaseID: "c1", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 1, PeakRSSBytes: 10 << 20, InputBytes: 0}},
		{CaseID: "c4", Role: "candidate", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 4, PeakRSSBytes: 11 << 20, InputBytes: 0}},
	}
	if sv := EvaluateScaling(flatAlloc, rule); sv.Violated {
		t.Fatalf("flat allocation must not amplify, got %+v", sv)
	}
}
