// Package recon builds bounded source/API context and validates architecture
// observations before seeding persistent, still-unchecked research coverage.
package recon

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/sourceindex"
)

const ContextSchema = "tekmerion-recon-context-1"
const ResultSchema = "tekmerion-recon-result-1"
const RunSchema = "tekmerion-recon-run-1"
const PromptRevision = "recon-4"

//go:embed catalogue.json
var catalogue []byte

//go:embed prompt.txt
var prompt string

func hash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}
func stable(values ...string) string        { raw, _ := json.Marshal(values); return hash(raw) }
func methodKey(m sourceindex.Method) string { return m.Class + "#" + m.Name + m.Descriptor }

type Citation struct {
	Path  string `json:"path"`
	SHA   string `json:"sha256"`
	Start int    `json:"line_start"`
	End   int    `json:"line_end"`
}
type Excerpt struct {
	// ID names the excerpt where a model cites it by id (validate); empty,
	// and omitted, everywhere else.
	ID   string `json:"id,omitempty"`
	Kind string `json:"kind"`
	Citation
	Text string `json:"text"`
}
type Entry struct {
	ID              string             `json:"entry_id"`
	Method          sourceindex.Method `json:"method"`
	InstanceID      string             `json:"instance_id"`
	ArtifactSHA     string             `json:"artifact_sha256"`
	Subsystem       string             `json:"subsystem"`
	RootNodes       []string           `json:"root_node_ids"`
	Source          *Citation          `json:"source"`
	SelectionReason string             `json:"selection_reason,omitempty"`
	// EffectPathNodes is the node count of the shortest static call path
	// from this entry to one of the property's effect calls (1: the entry makes the
	// call itself); 0 when none was found. It orders entries, nothing more.
	EffectPathNodes int `json:"effect_path_nodes,omitempty"`
	// SourcePathNodes is the same for a declared lower-trust source call.
	SourcePathNodes int `json:"source_path_nodes,omitempty"`
	// SanitizerCut (OW-3) is true when every static path from this entry's
	// effect-reaching roots to catalogued effect calls passes through a node
	// declaring a catalogued sanitizer call. It is a ranking signal only, never
	// a proof of safety.
	SanitizerCut bool `json:"sanitizer_cut,omitempty"`
	// DelegationTarget (opt-in -callees) is true when this entry has no effect
	// path of its own yet appears in the bounded callee closure of an
	// effect-reaching entry: an internal method a delegating public entry
	// forwards its work to (a DOM scanner, a request handler). Such a method is
	// where the effect actually happens, so it is ranked as a huntable unit
	// above effect-less accessors rather than buried in identity order below
	// them. It is a ranking signal only, never a claim that the method is
	// reached at runtime or that data flows into it.
	DelegationTarget bool `json:"delegation_target,omitempty"`
	// Witness holds the Ariadne call paths behind the selection, resolved to
	// methods. Only units carry it (the Recon model context does not); Hunt
	// uses it to admit the cross-class methods on those paths.
	Witness []WitnessPath `json:"witness_paths,omitempty"`
	// Scan is the whole-library scan selection (Limits.ScanEntries > 0); nil
	// otherwise, so a Recon without a scan plan is unchanged byte for byte.
	Scan *ScanSelection `json:"scan,omitempty"`
	// outside marks an entry the declared-source filter excludes.
	outside bool
}

// WitnessPath is one static call path Ariadne reported from an entry's root,
// ending in the method that makes a property-effect or lower-trust source
// call. Methods lists the path in order; a node without a method record is
// left out and counted in Unresolved. A path is graph evidence only: it does
// not show that data flows along it or that the call is reached at runtime.
type WitnessPath struct {
	Kind       string          `json:"kind"`
	Methods    []WitnessMethod `json:"methods"`
	Unresolved int             `json:"unresolved_nodes,omitempty"`
}
type WitnessMethod struct {
	Method     sourceindex.Method `json:"method"`
	InstanceID string             `json:"instance_id"`
}

const (
	// WitnessEffect marks a path to one of the selected property's catalogued
	// effect calls (effect_calls), whatever the property: file, process,
	// network, markup, log or query.
	WitnessEffect = "property-effect"
	WitnessSource = "lower-trust-source"
	// WitnessCallee holds a bounded closure of the methods the entry statically
	// calls (Ariadne callees, breadth-first to a small depth). It brings
	// cross-class helpers that assemble or sanitize the arguments — the quoting,
	// escaping or containment logic that often lives in a different class than
	// the sink — into Hunt's context. It is graph callees, not data flow.
	WitnessCallee = "callee-closure"
)

type QueryEvidence struct {
	InvocationSHA   string `json:"invocation_sha256,omitempty"`
	Operation       string `json:"operation"`
	RequestSHA      string `json:"request_sha256"`
	ResponseSHA     string `json:"response_sha256,omitempty"`
	Outcome         string `json:"outcome"`
	Provenance      string `json:"provenance"`
	ValidationScope string `json:"validation_scope"`
	Diagnostic      string `json:"diagnostic,omitempty"`
}
type Context struct {
	Identity      string            `json:"input_identity"`
	Schema        string            `json:"schema_version"`
	Property      string            `json:"property"`
	Repository    string            `json:"repository"`
	Revision      string            `json:"revision"`
	PreparedSHA   string            `json:"prepared_manifest_sha256"`
	SourceSHA     string            `json:"source_tree_sha256"`
	AppSHA        string            `json:"app_sha256"`
	AnalysisID    string            `json:"analysis_id"`
	ScenarioSHA   string            `json:"scenario_sha256"`
	CatalogueSHA  string            `json:"catalogue_sha256"`
	PromptSHA     string            `json:"prompt_sha256"`
	Entries       []Entry           `json:"entries"`
	Excerpts      []Excerpt         `json:"excerpts"`
	Calls         []json.RawMessage `json:"calls"`
	Declarations  []string          `json:"user_declarations"`
	Evidence      []QueryEvidence   `json:"ariadne_evidence"`
	DeferredCount int               `json:"deferred_entries"`
	Gaps          []string          `json:"gaps"`
	// NegativeSpace carries the property's catalogue "architectural negative
	// space" questions (OW-11, A06): controls that should exist on the path but
	// may be absent. The model may answer them with negative_space_leads.
	NegativeSpace []string `json:"negative_space_questions"`
}
type Fact struct {
	Text      string     `json:"text"`
	Origin    string     `json:"origin"`
	Citations []Citation `json:"citations"`
}
type Proposal struct {
	EntryID    string     `json:"entry_id"`
	PropertyID string     `json:"property_id"`
	Status     string     `json:"status"`
	Reason     string     `json:"reason"`
	Citations  []Citation `json:"citations"`
}

// Lead is a Recon answer to one negative-space question for one entry (OW-11).
// It is a lead for Hunt and the report, never coverage and never a finding:
//   - dormant: the cited path shows where the control should be and it appears
//     absent; a latent design weakness until Hunt shows a lower-trust caller
//     reaches the effect through it.
//   - dark: the supplied context cannot show whether the control exists (it may
//     lie outside the excerpts); an unchecked boundary, not evidence of safety.
type Lead struct {
	Question    string     `json:"question"`
	EntryID     string     `json:"entry_id"`
	Status      string     `json:"status"`
	Observation string     `json:"observation"`
	Citations   []Citation `json:"citations"`
}

// MaxLeads bounds negative_space_leads in one Recon output.
const MaxLeads = 64

type Output struct {
	InputIdentity   string     `json:"input_identity"`
	Schema          string     `json:"schema_version"`
	Summary         string     `json:"summary"`
	Principals      []Fact     `json:"principals"`
	Resources       []Fact     `json:"resources"`
	Inputs          []Fact     `json:"inputs"`
	Transformations []Fact     `json:"transformations"`
	Controls        []Fact     `json:"controls"`
	Assumptions     []Fact     `json:"assumptions"`
	Coverage        []Proposal `json:"coverage"`
	Gaps            []string   `json:"gaps"`
	Leads           []Lead     `json:"negative_space_leads,omitempty"`
}

func checkCitation(c Citation, context Context) error {
	if c.Start < 1 || c.End < c.Start {
		return fmt.Errorf("invalid citation range")
	}
	for _, e := range context.Excerpts {
		if c.Path == e.Path && c.SHA == e.SHA && c.Start >= e.Start && c.End <= e.End {
			return nil
		}
	}
	return fmt.Errorf("citation is outside saved source excerpts: %s", c.Path)
}
func (o Output) Validate(context Context) error {
	if o.InputIdentity != context.Identity || context.Identity != contextIdentity(context) {
		return fmt.Errorf("Recon output belongs to a different source/API context")
	}
	if o.Schema != ResultSchema || strings.TrimSpace(o.Summary) == "" || len(o.Summary) > 12000 || len(strings.Fields(o.Summary)) > 1000 {
		return fmt.Errorf("Recon output needs its version and a summary of at most 1000 words")
	}
	entries := map[string]Entry{}
	for _, entry := range context.Entries {
		entries[entry.ID] = entry
	}
	for _, group := range [][]Fact{o.Principals, o.Resources, o.Inputs, o.Transformations, o.Controls, o.Assumptions} {
		for _, fact := range group {
			if strings.TrimSpace(fact.Text) == "" || len(fact.Text) > 4000 {
				return fmt.Errorf("empty or oversized Recon fact")
			}
			if fact.Origin == "user_declared" {
				found := false
				for _, d := range context.Declarations {
					found = found || d == fact.Text
				}
				if !found {
					return fmt.Errorf("model broadened or invented a declared assumption (a user_declared fact must copy a supplied declaration verbatim): %.120q", fact.Text)
				}
			} else if fact.Origin != "model_inferred" {
				return fmt.Errorf("unsupported fact origin %q in Recon (only model_inferred or user_declared)", fact.Origin)
			}
			if fact.Origin == "model_inferred" && len(fact.Citations) == 0 {
				return fmt.Errorf("model fact lacks source citations")
			}
			for _, c := range fact.Citations {
				if err := checkCitation(c, context); err != nil {
					return err
				}
			}
		}
	}
	for _, declaration := range context.Declarations {
		retained := false
		for _, a := range o.Assumptions {
			retained = retained || a.Origin == "user_declared" && a.Text == declaration
		}
		if !retained {
			return fmt.Errorf("Recon omitted a user-declared assumption")
		}
	}
	for _, gap := range context.Gaps {
		retained := false
		for _, known := range o.Gaps {
			retained = retained || gap == known
		}
		if !retained {
			return fmt.Errorf("Recon omitted a known input/analysis gap")
		}
	}
	seen := map[string]bool{}
	for _, p := range o.Coverage {
		entry, ok := entries[p.EntryID]
		if !ok || p.PropertyID != context.Property || seen[p.EntryID] {
			return fmt.Errorf("unknown or duplicate coverage selector/property")
		}
		seen[p.EntryID] = true
		if p.Status != "planned" && p.Status != "blocked" && p.Status != "deferred" && p.Status != "out_of_scope" {
			return fmt.Errorf("Recon cannot mark work checked or accept a finding")
		}
		if p.Status != "planned" && strings.TrimSpace(p.Reason) == "" {
			return fmt.Errorf("non-planned coverage needs a reason")
		}
		if entry.Source == nil {
			if p.Status != "blocked" {
				return fmt.Errorf("entry without source must remain blocked")
			}
		} else {
			cited := false
			for _, c := range p.Citations {
				if err := checkCitation(c, context); err != nil {
					return err
				}
				cited = cited || c.Path == entry.Source.Path && c.SHA == entry.Source.SHA && c.End >= entry.Source.Start && c.Start <= entry.Source.End
			}
			if !cited {
				return fmt.Errorf("coverage omits its entry source")
			}
		}
	}
	if len(seen) != len(entries) {
		return fmt.Errorf("Recon omitted supplied API surfaces")
	}
	for _, gap := range o.Gaps {
		if strings.TrimSpace(gap) == "" {
			return fmt.Errorf("empty Recon gap")
		}
	}
	return validateLeads(o.Leads, context, entries)
}

// validateLeads checks negative-space leads: each answers a supplied question
// verbatim for a supplied entry, once; dormant needs a citation showing where
// the control should be; all citations lie inside supplied excerpts.
func validateLeads(leads []Lead, context Context, entries map[string]Entry) error {
	if len(leads) > MaxLeads {
		return fmt.Errorf("too many negative-space leads (max %d)", MaxLeads)
	}
	questions := map[string]bool{}
	for _, q := range context.NegativeSpace {
		questions[q] = true
	}
	seen := map[string]bool{}
	for _, l := range leads {
		if !questions[l.Question] {
			return fmt.Errorf("negative-space lead does not repeat a supplied question verbatim")
		}
		if _, ok := entries[l.EntryID]; !ok {
			return fmt.Errorf("negative-space lead names an unknown entry")
		}
		key := l.Question + "\x00" + l.EntryID
		if seen[key] {
			return fmt.Errorf("duplicate negative-space lead")
		}
		seen[key] = true
		if l.Status != "dormant" && l.Status != "dark" {
			return fmt.Errorf("negative-space lead status must be dormant or dark")
		}
		if strings.TrimSpace(l.Observation) == "" || len(l.Observation) > 4000 {
			return fmt.Errorf("negative-space lead needs a bounded observation")
		}
		if l.Status == "dormant" && len(l.Citations) == 0 {
			return fmt.Errorf("dormant negative-space lead needs citations")
		}
		for _, c := range l.Citations {
			if err := checkCitation(c, context); err != nil {
				return err
			}
		}
	}
	return nil
}

// Context identity excludes invocation timing/paths and the preparation's
// presentation bytes, but includes all source/API content admitted to prompts.
func contextIdentity(c Context) string {
	semantic := struct {
		Property, Repository, Revision, Source, App, Analysis, Scenario, Catalogue, Prompt string
		Entries                                                                            []Entry
		Excerpts                                                                           []Excerpt
		Calls                                                                              []json.RawMessage
		Declarations, Gaps                                                                 []string
		Deferred                                                                           int
		NegativeSpace                                                                      []string
	}{c.Property, c.Repository, c.Revision, c.SourceSHA, c.AppSHA, c.AnalysisID, c.ScenarioSHA, c.CatalogueSHA, c.PromptSHA, c.Entries, c.Excerpts, c.Calls, c.Declarations, c.Gaps, c.DeferredCount, c.NegativeSpace}
	raw, _ := json.Marshal(semantic)
	return hash(raw)
}
