package experiment

import (
	"fmt"
	"math"
	"sort"
)

// CaseMetrics captures host-observed timing and memory measurements for one
// worker execution, used by the O7 bounded-measurement oracle.
type CaseMetrics struct {
	Scale        int   `json:"scale,omitempty"`
	DurationMS   int64 `json:"duration_ms"`
	CPUTimeMS    int64 `json:"cpu_time_ms,omitempty"`
	PeakRSSBytes int64 `json:"peak_rss_bytes,omitempty"`
	// InputBytes is the caller-supplied request size for this case (the bytes
	// of the materialised case arguments). Amplification mode uses it to tell
	// a value-driven blow-up (request stays constant-size while allocation
	// grows) from honest input-size-driven O(n) work (request grows too).
	InputBytes int64 `json:"input_bytes,omitempty"`
	// AllocatedBytes is the calling thread's allocation across the call under
	// test, reported by a measure_allocation harness. It is the amplification
	// oracle's default metric because the sandbox's peak_rss is a constant
	// committed-memory figure that does not track per-call allocation.
	AllocatedBytes int64 `json:"allocated_bytes,omitempty"`
}

// ScalingRule configures the O7 bounded-measurement growth bound across scaled
// cases (e.g. sizes n, 2n, 4n).
type ScalingRule struct {
	// Mode selects the decision rule: "growth" (default) flags super-linear
	// growth of Metric across scales; "amplification" flags allocation that
	// grows with the scaled argument value while the request stays
	// constant-size (a small input forcing large allocation).
	Mode string `json:"mode,omitempty"`
	// Metric selects which host measurement is evaluated: "wall_ms" (default
	// in growth mode), "cpu_ms", or "peak_rss_bytes" (default in amplification
	// mode).
	Metric string `json:"metric,omitempty"`
	// MaxExponent is the maximum permitted log-log growth exponent
	// ln(m2/m1)/ln(s2/s1). Linear growth is ~1.0, quadratic ~2.0, exponential >> 2.
	// Defaults to 1.5 when omitted. Growth mode only.
	MaxExponent float64 `json:"max_exponent,omitempty"`
	// AmpExponent is the minimum allocation-growth exponent that, combined with
	// a constant-size request, counts as amplification (default 0.9, i.e.
	// roughly linear or worse in the argument value). Amplification mode only.
	AmpExponent float64 `json:"amp_exponent,omitempty"`
	// InputFlatRatio caps how much the request size may vary across scales for
	// amplification to apply: max(InputBytes)/min(InputBytes) must be <= this
	// (default 2.0). A request that grows with scale is honest O(n), not
	// amplification. Amplification mode only.
	InputFlatRatio float64 `json:"input_flat_ratio,omitempty"`
	// MinMeasure is the noise floor that the largest candidate scale must reach
	// before a violation counts (default 20 ms for time metrics, 1 MiB for
	// peak_rss_bytes).
	MinMeasure int64 `json:"min_measure,omitempty"`
}

func (r ScalingRule) Normalized() ScalingRule {
	out := r
	if out.Mode == "" {
		out.Mode = "growth"
	}
	if out.Metric == "" {
		if out.Mode == "amplification" {
			out.Metric = "allocated_bytes"
		} else {
			out.Metric = "wall_ms"
		}
	}
	if out.MaxExponent == 0 {
		out.MaxExponent = 1.5
	}
	if out.AmpExponent == 0 {
		out.AmpExponent = 0.9
	}
	if out.InputFlatRatio == 0 {
		out.InputFlatRatio = 2.0
	}
	if out.MinMeasure == 0 {
		if out.Metric == "peak_rss_bytes" || out.Metric == "allocated_bytes" {
			out.MinMeasure = 1 << 20
		} else {
			out.MinMeasure = 20
		}
	}
	return out
}

func (r ScalingRule) Validate() error {
	switch r.Mode {
	case "", "growth", "amplification":
	default:
		return fmt.Errorf("scaling mode %q must be growth or amplification", r.Mode)
	}
	switch r.Metric {
	case "", "wall_ms", "cpu_ms", "peak_rss_bytes", "allocated_bytes":
	default:
		return fmt.Errorf("scaling metric %q must be wall_ms, cpu_ms, peak_rss_bytes or allocated_bytes", r.Metric)
	}
	if r.MaxExponent < 0 || r.MaxExponent > 20 {
		return fmt.Errorf("scaling max_exponent must be in (0, 20]")
	}
	if r.AmpExponent < 0 || r.AmpExponent > 20 {
		return fmt.Errorf("scaling amp_exponent must be in (0, 20]")
	}
	if r.InputFlatRatio < 0 {
		return fmt.Errorf("scaling input_flat_ratio must be non-negative")
	}
	if r.MinMeasure < 0 {
		return fmt.Errorf("scaling min_measure must be non-negative")
	}
	return nil
}

// ScalingVerdict records the host-evaluated O7 scaling decision across cases.
type ScalingVerdict struct {
	Mode              string  `json:"mode,omitempty"`
	Metric            string  `json:"metric"`
	MaxExponent       float64 `json:"max_exponent"`
	MinMeasure        int64   `json:"min_measure"`
	ObservedExponent  float64 `json:"observed_exponent"`
	FinalStepExponent float64 `json:"final_step_exponent"`
	MaxObserved       int64   `json:"max_observed"`
	CandidatePoints   int     `json:"candidate_points"`
	ControlViolated   bool    `json:"control_violated"`
	Violated          bool    `json:"violated"`
	Reason            string  `json:"reason"`
}

// boundedMeasurementOracle (O7) evaluates resource-exhaustion properties via
// host-observed wall/CPU/peak-memory scaling across sizes n, 2n, 4n.
// Per-case Evaluate always holds on clean completion (a single timeout or
// signal kill is classified as timeout/resource_limit by classify, never as a
// violation on its own); cross-case growth is evaluated in EvaluateScaling.
type boundedMeasurementOracle struct{}

func (boundedMeasurementOracle) Name() string { return "bounded-measurement" }

func (boundedMeasurementOracle) Prepare(Case, string) (OraclePlan, error) {
	return OraclePlan{}, nil
}

func (boundedMeasurementOracle) Evaluate(obs OracleInput) Verdict {
	invoked, exception := invokedException(obs)
	v := Verdict{Assertion: "held", Violations: []string{}}
	v.HeldReason = "case completed within sandbox limits after calling " + invoked + " (scaling evaluated across sizes)"
	v.ViolatedReason = "scaling growth exceeded the declared bound after calling " + invoked
	v.ExceptionReason = "target raised " + exception + " within sandbox limits"
	if obs.OutputTruncated {
		v.Assertion = "not_evaluated"
	}
	return v
}

type scalePoint struct {
	scale   int
	measure int64
}

func metricValue(m *CaseMetrics, metric string) int64 {
	if m == nil {
		return 0
	}
	switch metric {
	case "cpu_ms":
		return m.CPUTimeMS
	case "peak_rss_bytes":
		return m.PeakRSSBytes
	case "allocated_bytes":
		return m.AllocatedBytes
	default:
		return m.DurationMS
	}
}

func scalingSeries(cases []CaseSummary, role, metric string) []scalePoint {
	byScale := map[int]int64{}
	for _, c := range cases {
		if c.Role != role || c.Metrics == nil || c.Metrics.Scale <= 0 {
			continue
		}
		// Only completed executions count as measured points; a limit kill
		// alone is never treated as a scaling violation.
		if c.Outcome != "property_held" && !(role == "control" && c.Outcome == "target_exception" && c.Assertion == "held") {
			continue
		}
		v := metricValue(c.Metrics, metric)
		if prev, ok := byScale[c.Metrics.Scale]; !ok || v > prev {
			byScale[c.Metrics.Scale] = v
		}
	}
	pts := make([]scalePoint, 0, len(byScale))
	for s, m := range byScale {
		pts = append(pts, scalePoint{scale: s, measure: m})
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i].scale < pts[j].scale })
	return pts
}

func logExponent(p1, p2 scalePoint) float64 {
	if p2.scale <= p1.scale {
		return 0
	}
	m1 := max(p1.measure, int64(1))
	m2 := max(p2.measure, int64(1))
	return math.Log(float64(m2)/float64(m1)) / math.Log(float64(p2.scale)/float64(p1.scale))
}

func seriesExceeds(pts []scalePoint, rule ScalingRule) (overall, finalStep float64, maxObs int64, exceeded bool) {
	if len(pts) < 2 {
		return 0, 0, 0, false
	}
	first := pts[0]
	prev := pts[len(pts)-2]
	last := pts[len(pts)-1]
	overall = logExponent(first, last)
	finalStep = logExponent(prev, last)
	maxObs = last.measure
	exceeded = last.measure >= rule.MinMeasure && last.measure > first.measure && overall > rule.MaxExponent && finalStep > rule.MaxExponent
	return overall, finalStep, maxObs, exceeded
}

// EvaluateScaling applies O7's cross-case scaling decision rule. It requires
// at least two completed candidate points at distinct positive scales (typically
// n, 2n, 4n), checks both overall and final-step exponents against MaxExponent,
// enforces the MinMeasure noise floor, and verifies any scaled control series
// stays within the bound. A limit kill alone never violates the rule.
func EvaluateScaling(cases []CaseSummary, rawRule ScalingRule) ScalingVerdict {
	rule := rawRule.Normalized()
	if rule.Mode == "amplification" {
		return evaluateAmplification(cases, rule)
	}
	sv := ScalingVerdict{
		Mode:        rule.Mode,
		Metric:      rule.Metric,
		MaxExponent: rule.MaxExponent,
		MinMeasure:  rule.MinMeasure,
	}
	candPts := scalingSeries(cases, "candidate", rule.Metric)
	sv.CandidatePoints = len(candPts)
	if len(candPts) < 2 {
		sv.Reason = fmt.Sprintf("insufficient completed scaled candidate points (%d; need at least 2 distinct scales — a limit kill alone is not a violation)", len(candPts))
		return sv
	}
	overall, finalStep, maxObs, exceeded := seriesExceeds(candPts, rule)
	sv.ObservedExponent = math.Round(overall*1000) / 1000
	sv.FinalStepExponent = math.Round(finalStep*1000) / 1000
	sv.MaxObserved = maxObs

	ctrlPts := scalingSeries(cases, "control", rule.Metric)
	if _, _, _, ctrlBad := seriesExceeds(ctrlPts, rule); ctrlBad {
		sv.ControlViolated = true
	}

	if exceeded && !sv.ControlViolated {
		sv.Violated = true
		sv.Reason = fmt.Sprintf("%s grew super-linearly across %d candidate scales (exponent %.2f, final step %.2f > bound %.2f; peak %d >= floor %d)",
			rule.Metric, len(candPts), sv.ObservedExponent, sv.FinalStepExponent, rule.MaxExponent, maxObs, rule.MinMeasure)
		return sv
	}
	if sv.ControlViolated {
		sv.Reason = fmt.Sprintf("control cases also exceeded scaling bound %.2f on %s", rule.MaxExponent, rule.Metric)
		return sv
	}
	sv.Reason = fmt.Sprintf("%s stayed within bound %.2f across %d candidate scales (exponent %.2f, final step %.2f, peak %d)",
		rule.Metric, rule.MaxExponent, len(candPts), sv.ObservedExponent, sv.FinalStepExponent, maxObs)
	return sv
}

// inputSeries returns the per-scale request size (CaseMetrics.InputBytes) for a
// role, using the same completion filter as scalingSeries so only measured
// cases count. When several cases share a scale the largest input is kept.
func inputSeries(cases []CaseSummary, role string) []scalePoint {
	byScale := map[int]int64{}
	for _, c := range cases {
		if c.Role != role || c.Metrics == nil || c.Metrics.Scale <= 0 {
			continue
		}
		if c.Outcome != "property_held" && !(role == "control" && c.Outcome == "target_exception" && c.Assertion == "held") {
			continue
		}
		v := c.Metrics.InputBytes
		if prev, seen := byScale[c.Metrics.Scale]; !seen || v > prev {
			byScale[c.Metrics.Scale] = v
		}
	}
	pts := make([]scalePoint, 0, len(byScale))
	for s, m := range byScale {
		pts = append(pts, scalePoint{scale: s, measure: m})
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i].scale < pts[j].scale })
	return pts
}

// inputFlat reports whether the request size stays within ratio across the
// scaled points: all-zero inputs are flat (a value-driven workload carries no
// per-case payload), a zero-to-nonzero jump is not, otherwise max/min <= ratio.
func inputFlat(pts []scalePoint, ratio float64) (bool, float64) {
	if len(pts) < 2 {
		return false, 0
	}
	minV, maxV := pts[0].measure, pts[0].measure
	for _, p := range pts {
		if p.measure < minV {
			minV = p.measure
		}
		if p.measure > maxV {
			maxV = p.measure
		}
	}
	if maxV == 0 {
		return true, 1
	}
	if minV == 0 {
		return false, math.Inf(1)
	}
	r := float64(maxV) / float64(minV)
	return r <= ratio, r
}

// candidateExponents returns the overall and final-step log-log exponents and
// the largest observed measure for a metric series.
func candidateExponents(pts []scalePoint) (overall, finalStep float64, maxObs int64) {
	if len(pts) < 2 {
		return 0, 0, 0
	}
	overall = logExponent(pts[0], pts[len(pts)-1])
	finalStep = logExponent(pts[len(pts)-2], pts[len(pts)-1])
	return overall, finalStep, pts[len(pts)-1].measure
}

// seriesAmplifies reports whether a metric series grows with scale at or above
// the amplification exponent and clears the noise floor.
func seriesAmplifies(pts []scalePoint, rule ScalingRule) bool {
	if len(pts) < 2 {
		return false
	}
	overall, finalStep, maxObs := candidateExponents(pts)
	return maxObs >= rule.MinMeasure && pts[len(pts)-1].measure > pts[0].measure &&
		overall >= rule.AmpExponent && finalStep >= rule.AmpExponent
}

// evaluateAmplification implements amplification mode: allocation grows with the
// scaled argument value (metric exponent >= AmpExponent) while the request stays
// constant-size (input flat within InputFlatRatio), and any scaled control does
// not itself amplify.
func evaluateAmplification(cases []CaseSummary, rule ScalingRule) ScalingVerdict {
	sv := ScalingVerdict{
		Mode:        rule.Mode,
		Metric:      rule.Metric,
		MaxExponent: rule.AmpExponent,
		MinMeasure:  rule.MinMeasure,
	}
	candPts := scalingSeries(cases, "candidate", rule.Metric)
	sv.CandidatePoints = len(candPts)
	if len(candPts) < 2 {
		sv.Reason = fmt.Sprintf("insufficient completed scaled candidate points (%d; need at least 2 distinct scales)", len(candPts))
		return sv
	}
	overall, finalStep, maxObs := candidateExponents(candPts)
	sv.ObservedExponent = math.Round(overall*1000) / 1000
	sv.FinalStepExponent = math.Round(finalStep*1000) / 1000
	sv.MaxObserved = maxObs

	flat, ratio := inputFlat(inputSeries(cases, "candidate"), rule.InputFlatRatio)
	grows := seriesAmplifies(candPts, rule)

	ctrlFlat, _ := inputFlat(inputSeries(cases, "control"), rule.InputFlatRatio)
	if ctrlFlat && seriesAmplifies(scalingSeries(cases, "control", rule.Metric), rule) {
		sv.ControlViolated = true
	}

	switch {
	case grows && flat && !sv.ControlViolated:
		sv.Violated = true
		sv.Reason = fmt.Sprintf("%s grew with the scaled argument (exponent %.2f, final step %.2f >= %.2f; peak %d >= floor %d) while the request stayed constant-size (input ratio %.2f <= %.2f)",
			rule.Metric, sv.ObservedExponent, sv.FinalStepExponent, rule.AmpExponent, maxObs, rule.MinMeasure, ratio, rule.InputFlatRatio)
	case sv.ControlViolated:
		sv.Reason = fmt.Sprintf("a constant-size control also amplified %s, so the growth is not specific to the candidate", rule.Metric)
	case grows && !flat:
		sv.Reason = fmt.Sprintf("%s grew (exponent %.2f) but the request also grew with scale (input ratio %.2f > %.2f): input-size-driven, not amplification",
			rule.Metric, sv.ObservedExponent, ratio, rule.InputFlatRatio)
	default:
		sv.Reason = fmt.Sprintf("%s did not amplify across %d candidate scales (exponent %.2f, final step %.2f, peak %d)",
			rule.Metric, len(candPts), sv.ObservedExponent, sv.FinalStepExponent, maxObs)
	}
	return sv
}
