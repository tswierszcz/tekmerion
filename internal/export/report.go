// Package export builds the final research report from saved, verified
// state: a versioned report.json, a report.md rendered from the same data,
// and an evidence/ tree of hash-checked artifacts and reproducers. It reads
// ledgers only; it never runs target code or contacts a model.
package export

import (
	"github.com/tswierszcz/tekmerion/internal/experiment"
	"github.com/tswierszcz/tekmerion/internal/hunt"
)

const (
	ReportSchema = "tekmerion-report-1"
	IndexSchema  = "tekmerion-evidence-index-1"
	ExportSchema = "tekmerion-export-1"
)

type RunRef struct {
	Kind        string `json:"kind"`
	RunID       string `json:"run_id"`
	Status      string `json:"status"`
	Mode        string `json:"mode"`
	SnapshotSHA string `json:"state_snapshot_sha256"`
	Source      string `json:"source"`
}

type Target struct {
	Repository  string `json:"repository"`
	Revision    string `json:"revision"`
	PreparedSHA string `json:"prepared_manifest_sha256"`
	SourceTree  string `json:"source_tree_sha256"`
	App         string `json:"app_sha256"`
	AnalysisID  string `json:"analysis_id"`
}

type Spend struct {
	RunID       string `json:"run_id"`
	Kind        string `json:"kind"`
	Limit       string `json:"limit_usd"`
	Settled     string `json:"settled_usd"`
	Outstanding string `json:"outstanding_usd"`
	Requests    int64  `json:"requests"`
	Tokens      int64  `json:"tokens"`
}

type Costs struct {
	Settled     string  `json:"settled_usd"`
	Outstanding string  `json:"outstanding_usd"`
	Requests    int64   `json:"requests"`
	Runs        []Spend `json:"runs"`
	Note        string  `json:"note"`
}

type Summary struct {
	Candidates     int            `json:"candidates"`
	Defects        int            `json:"defects"` // candidates that are not a call site of another`
	Labels         map[string]int `json:"labels"`
	Unvalidated    int            `json:"unvalidated"`
	Unexperimented int            `json:"unexperimented"`
	CoverageUnits  int            `json:"coverage_units"`
	Coverage       map[string]int `json:"coverage"`
	Completion     string         `json:"completion"`
}

type Claim struct {
	ID       string `json:"id"`
	Text     string `json:"text"`
	Verifier string `json:"verifier_status"`
	Note     string `json:"verifier_observation,omitempty"`
}

type Occurrence struct {
	Unit       string `json:"unit_id"`
	Entry      string `json:"api_entry"`
	Static     string `json:"static_execution"`
	Resolution string `json:"resolution,omitempty"`
	Search     string `json:"search,omitempty"`
	Model      string `json:"model,omitempty"`
	Evidence   string `json:"evidence"`
}

type Case struct {
	ID        string   `json:"id"`
	Role      string   `json:"role"`
	Variant   string   `json:"variant"`
	Args      []string `json:"args"`
	Outcome   string   `json:"outcome"`
	Assertion string   `json:"assertion"`
	Escapes   []string `json:"entries_outside_confinement"`
	Exception string   `json:"harness_exception,omitempty"`
	Evidence  string   `json:"evidence"`
}

type Reproduction struct {
	ExperimentRun string   `json:"experiment_run_id"`
	Outcome       string   `json:"outcome"`
	Reason        string   `json:"reason"`
	Cases         []Case   `json:"cases"`
	Reproducer    string   `json:"reproducer"`
	Commands      []string `json:"commands"`
	Harness       string   `json:"harness_sha256"`
	Spec          string   `json:"spec_sha256"`
	Patch         string   `json:"correction_patch_sha256,omitempty"`
	// Intake is set when the experiment took its harness or correction from a
	// saved CVE intake (experiment -intake).
	Intake *experiment.IntakeProvenance `json:"intake,omitempty"`
	Gaps   []string                     `json:"gaps"`
}

type Review struct {
	ValidationRun  string   `json:"validation_run_id"`
	Mode           string   `json:"mode"`
	Label          string   `json:"label"`
	Verifier       string   `json:"verifier"`
	Replay         string   `json:"fresh_replay"`
	Reason         string   `json:"reason"`
	Rules          string   `json:"rules"`
	Controls       []string `json:"controls"`
	Unresolved     []string `json:"unresolved_facts"`
	Disqualifiers  []string `json:"disqualifiers,omitempty"`
	Contradictions []string `json:"contradictions,omitempty"`
	Evidence       string   `json:"evidence"`
}

type Finding struct {
	ID           string         `json:"candidate_id"`
	Canonical    string         `json:"canonical"`
	Origin       string         `json:"origin"`
	Label        string         `json:"label"`
	Reason       string         `json:"decision_reason"`
	Defect       string         `json:"defect"`
	Static       string         `json:"static"`
	Reproduction string         `json:"reproduction"`
	Replay       string         `json:"fresh_replay"`
	Novelty      string         `json:"novelty"`
	Property     string         `json:"property"`
	CWE          []string       `json:"cwe,omitempty"`
	OWASP        string         `json:"owasp,omitempty"`
	Mechanism    string         `json:"mechanism"`
	RootCause    string         `json:"root_cause"`
	Anchor       string         `json:"root_cause_anchor"`
	Invariant    string         `json:"invariant"`
	Prediction   string         `json:"prediction"`
	Claims       []Claim        `json:"prerequisites"`
	Occurrences  []Occurrence   `json:"occurrences"`
	Experiments  []Reproduction `json:"reproductions"`
	Reviews      []Review       `json:"reviews"`
	Unresolved   []string       `json:"unresolved_facts"`
	Evidence     string         `json:"evidence_dir"`
	// CallSiteOf names the candidate whose defect this one reaches through
	// calls from its anchor (hunt.CallSiteOf): the same defect reported at a
	// call site. Empty for a defect's own finding.
	CallSiteOf string `json:"call_site_of,omitempty"`
}

type Unit struct {
	ID      string `json:"unit_id"`
	Initial string `json:"initial"`
	Current string `json:"current"`
	Reason  string `json:"reason"`
}

type Report struct {
	Schema      string      `json:"schema_version"`
	GeneratedAt string      `json:"generated_at"`
	Provenance  string      `json:"provenance"`
	Runs        []RunRef    `json:"runs"`
	Target      Target      `json:"target"`
	Summary     Summary     `json:"summary"`
	Findings    []Finding   `json:"findings"`
	Coverage    []Unit      `json:"coverage"`
	Costs       Costs       `json:"costs"`
	SAST        *SASTReport `json:"sast,omitempty"`
	// Intake is the Hunt run's CVE intake provenance (hunt -intake): the
	// stage, and how the patch, the caller tier or variant leads selected units.
	Intake *hunt.IntakeProvenance `json:"intake,omitempty"`
	// HeldOutExemplars are the catalogue exemplar CVE ids of the property that
	// this run ablated from its Hunt prompt (recon -hold-out-exemplar), so a
	// reader can tell a pilot on an exemplar CVE was held-out by ablation.
	HeldOutExemplars []string `json:"held_out_exemplars,omitempty"`
	Dark             *Dark    `json:"dark,omitempty"`
	Leads            []Lead   `json:"negative_space_leads,omitempty"`
	Gaps             []string `json:"gaps"`
	Limits           []string `json:"limits"`
}

// SASTReport records how a SARIF file drove this run's unit selection and which
// mapped sinks reached no public-API unit. A dormant sink is a reported
// boundary of the Recon graph, not a confirmed finding and not evidence of
// safety; it is reopened when the graph changes.
type SASTReport struct {
	SARIFSHA         string        `json:"sarif_sha256"`
	Findings         int           `json:"findings"`
	PropertyFindings int           `json:"property_findings"`
	Selected         []string      `json:"selected_unit_ids"`
	UnmappedRules    []string      `json:"unmapped_rules,omitempty"`
	Dormant          []DormantSink `json:"dormant,omitempty"`
	PriorRunID       string        `json:"prior_hunt_run_id,omitempty"`
	PriorDormant     int           `json:"prior_dormant,omitempty"`
	Reopened         []Reopened    `json:"reopened,omitempty"`
}

// Reopened is a sink that was dormant in the prior Hunt run named by
// PriorRunID and that this run's Recon graph now reaches; its units were
// planned in this wave.
type Reopened struct {
	Status string   `json:"status"` // always "reopened"
	RuleID string   `json:"rule_id"`
	Path   string   `json:"path"`
	Line   int      `json:"line"`
	Units  []string `json:"unit_ids"`
}

// Lead is a Recon negative-space lead (OW-11): a control that should exist on
// an entry's path but may be absent. It is exported apart from findings and
// coverage and never counted as either.
type Lead struct {
	Status      string   `json:"status"` // dormant or dark
	EntryID     string   `json:"entry_id"`
	Question    string   `json:"question"`
	Observation string   `json:"observation"`
	Citations   []string `json:"citations"`
}

// Dark marks the run's property as having dark coverage: no implemented
// experiment oracle can observe its effect, so no unit of it can be confirmed.
// It is a reported limit of the tooling, not evidence of safety.
type Dark struct {
	Status   string `json:"status"` // always "dark"
	Property string `json:"property"`
	Oracle   string `json:"oracle,omitempty"`
	Reason   string `json:"reason"`
}

// DormantSink is a mapped SARIF sink that no planned unit's source covers.
type DormantSink struct {
	Status string `json:"status"` // always "dormant"
	RuleID string `json:"rule_id"`
	Path   string `json:"path"`
	Line   int    `json:"line"`
}
