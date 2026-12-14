package recon

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/tswierszcz/tekmerion/internal/jsonx"
)

// DefaultProperty is investigated when a project names none, so existing
// file-confinement manifests keep working unchanged.
const DefaultProperty = "file-confinement"

// Property is one catalogue entry: the invariant Recon seeds coverage for, the
// JDK sink calls whose static reachability orders entries, the lower-trust
// boundary, and the vocabulary and wording the property contributes to Hunt.
// It is data, not a claim: selecting a property never asserts the target is
// affected by it.
type Property struct {
	ID            string    `json:"id"`
	Version       string    `json:"version"`
	Boundary      string    `json:"boundary"`
	Invariant     string    `json:"invariant"`
	UnitNoun      string    `json:"unit_noun"`
	EffectPhrase  string    `json:"effect_phrase"`
	EffectNoun    string    `json:"effect_noun"`
	MechanismKeys []string  `json:"mechanism_keys"`
	EffectCalls   []CallSet `json:"effect_calls"`
	Questions     []string  `json:"questions"`
	Status        string    `json:"status"`

	// NegativeSpace (OW-11) lists the "architectural negative space" questions
	// for this property: controls that should exist on the path but may be
	// absent (A06). Recon (recon-3) supplies them in its model context as
	// negative_space_questions and the model may answer them with dormant/dark
	// negative_space_leads. A lead never seeds coverage and never on its own
	// establishes a defect.
	NegativeSpace []string `json:"negative_space,omitempty"`

	// Catalogue schema 3 (OW-0) adds optional classification and future-increment
	// fields. None of them enters canonicalUnit, so adding or changing them never
	// alters an existing unit identity; they are labels and planning data, never a
	// claim that the target is affected. Fields other than the classification
	// labels are populated by later increments (sanitizers OW-3, sast_rules OW-2,
	// exemplars OW-7, default_sources).
	CWE            []string   `json:"cwe,omitempty"`
	OWASP          string     `json:"owasp,omitempty"`
	Oracle         string     `json:"oracle,omitempty"`
	EvidenceClass  string     `json:"evidence_class,omitempty"`
	Sanitizers     []CallSet  `json:"sanitizers,omitempty"`
	SASTRules      []string   `json:"sast_rules,omitempty"`
	DefaultSources []CallSet  `json:"default_sources,omitempty"`
	Exemplars      []Exemplar `json:"exemplars,omitempty"`
}

// Exemplar is a bounded hypothesis → evidence → verdict chain from a public CVE,
// consumed by Hunt (OW-7). It is documentation, not a selector or a claim.
type Exemplar struct {
	CVE       string `json:"cve"`
	Sink      string `json:"sink"`
	Mechanism string `json:"mechanism"`
	Note      string `json:"note"`
}

// knownOracles are the oracle names OW-0 pins. A catalogue property names the
// experiment oracle itself (O5 is six oracles, one per parser), so an
// experiment spec can default to it; the unimplemented ones are named so a
// catalogue typo is caught now, while their implementation lands later.
var knownOracles = []string{
	"filesystem-escape",     // O1
	"canary-disclosure",     // O2
	"loopback-listener",     // O3
	"evaluation-sentinel",   // O4
	"markup-structure",      // O5a
	"line-structure",        // O5b
	"query-structure",       // O5c
	"filter-structure",      // O5d
	"xpath-structure",       // O5e
	"redirect-target",       // O5f
	"forgery-acceptance",    // O6
	"credential-acceptance", // O6 (A07 credential-check)
	"bounded-measurement",   // O7
	"crypto-output",         // O8 (observable crypto misuse)
	"static-only",           // O8 (no observable effect)
	"object-exposure",       // O9 (property-path reflection, A01)
}

type catalogueDoc struct {
	Schema             string          `json:"schema_version"`
	Revision           string          `json:"revision"`
	Properties         []Property      `json:"properties"`
	InstructionSources json.RawMessage `json:"instruction_sources"`
}

// selectProperty returns the catalogue property with this id, or the default
// when id is empty. It rejects an unknown id and a property missing the fields
// Recon and Hunt depend on, so a malformed catalogue fails loudly rather than
// silently seeding nothing.
// PropertyVersions lists the version string of every catalogue property, so
// other packages (for example experiment specs) can check that a declared
// property version is one the harness knows.
func PropertyVersions() []string {
	var doc catalogueDoc
	if err := jsonx.Decode(catalogue, &doc, false); err != nil {
		return nil
	}
	out := make([]string, 0, len(doc.Properties))
	for _, p := range doc.Properties {
		out = append(out, p.Version)
	}
	return out
}

// SelectProperty exposes the catalogue property with this id (empty selects
// the default) to other packages, so Hunt can read its unit noun, mechanism
// vocabulary and identity tokens without re-embedding the catalogue.
func SelectProperty(id string) (Property, error) { return selectProperty(id) }

// AllProperties returns every validated catalogue property, so a consumer (for
// example the SAST rule mapper) can read their ids, versions and sast_rules
// without re-embedding the catalogue.
func AllProperties() ([]Property, error) {
	var doc catalogueDoc
	if err := jsonx.Decode(catalogue, &doc, false); err != nil {
		return nil, fmt.Errorf("property catalogue: %w", err)
	}
	out := make([]Property, 0, len(doc.Properties))
	for _, raw := range doc.Properties {
		p, err := selectProperty(raw.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// PropertyByVersion returns the catalogue property whose Version equals v, so a
// package holding only a property version (for example an experiment spec) can
// read that property's catalogue oracle and labels. It validates the property
// through selectProperty, so a malformed entry is reported rather than returned.
func PropertyByVersion(v string) (Property, bool) {
	var doc catalogueDoc
	if err := jsonx.Decode(catalogue, &doc, false); err != nil {
		return Property{}, false
	}
	for _, raw := range doc.Properties {
		if raw.Version != v {
			continue
		}
		p, err := selectProperty(raw.ID)
		if err != nil {
			return Property{}, false
		}
		return p, true
	}
	return Property{}, false
}

func selectProperty(id string) (Property, error) {
	var doc catalogueDoc
	if err := jsonx.Decode(catalogue, &doc, false); err != nil {
		return Property{}, fmt.Errorf("property catalogue: %w", err)
	}
	if id == "" {
		id = DefaultProperty
	}
	for _, p := range doc.Properties {
		if p.ID != id {
			continue
		}
		if p.Version == "" || p.Boundary == "" || p.Invariant == "" || p.UnitNoun == "" || p.EffectPhrase == "" || p.EffectNoun == "" || len(p.EffectCalls) == 0 || len(p.MechanismKeys) == 0 {
			return Property{}, fmt.Errorf("catalogue property %q is missing required fields", id)
		}
		for _, set := range p.EffectCalls {
			if set.DeclaredClassPrefix == "" || len(set.Methods) == 0 || slices.Contains(set.Methods, "") {
				return Property{}, fmt.Errorf("catalogue property %q has an invalid effect call set", id)
			}
		}
		for _, set := range p.Sanitizers {
			if set.DeclaredClassPrefix == "" || len(set.Methods) == 0 || slices.Contains(set.Methods, "") {
				return Property{}, fmt.Errorf("catalogue property %q has an invalid sanitizer call set", id)
			}
		}
		if slices.Contains(p.MechanismKeys, "") || !slices.Contains(p.MechanismKeys, "other") {
			return Property{}, fmt.Errorf("catalogue property %q needs non-empty mechanism keys including \"other\"", id)
		}
		if p.Oracle != "" && !slices.Contains(knownOracles, p.Oracle) {
			return Property{}, fmt.Errorf("catalogue property %q names unknown oracle %q", id, p.Oracle)
		}
		if p.EvidenceClass != "" && p.EvidenceClass != "observable" && p.EvidenceClass != "static_only" {
			return Property{}, fmt.Errorf("catalogue property %q has invalid evidence_class %q", id, p.EvidenceClass)
		}
		if slices.Contains(p.NegativeSpace, "") {
			return Property{}, fmt.Errorf("catalogue property %q has an empty negative_space entry", id)
		}
		for _, e := range p.Exemplars {
			if e.CVE == "" || e.Sink == "" || e.Mechanism == "" || e.Note == "" {
				return Property{}, fmt.Errorf("catalogue property %q has an incomplete exemplar", id)
			}
			if !slices.Contains(p.MechanismKeys, e.Mechanism) {
				return Property{}, fmt.Errorf("catalogue property %q exemplar names mechanism %q outside its mechanism keys", id, e.Mechanism)
			}
		}
		return p, nil
	}
	return Property{}, fmt.Errorf("property %q is not in the catalogue", id)
}

// effectGap explains entry order when no lower-trust source is declared.
func (p Property) effectGap() string {
	return "API entries are ordered by the shortest static call path, found by Ariadne reachability from the indexed roots, to a method that " + p.EffectPhrase + "; entries without such a path follow in identity order. No lower-trust source call is declared in research_scope, so no entry is excluded. The order only chooses which entries enter the bounded context; it is not evidence of a defect, and a missing path is not evidence of safety"
}

// sourceGap explains selection when lower-trust sources are declared.
func (p Property) sourceGap() string {
	return "Only API entries from which Ariadne reachability finds both a static call path to a declared lower-trust source call (research_scope.lower_trust_sources) and one to a method that " + p.EffectPhrase + " enter the context, ordered by the sum of both shortest path lengths, then by identity. The two paths are found separately; they do not show that source data reaches the effect. Other entries remain deferred units; a missing path is not evidence of safety"
}

// outsideReason is the coverage reason of an entry the source filter excludes.
func (p Property) outsideReason() string {
	return "no static path from this entry to both a declared lower-trust source and a " + p.EffectNoun
}

// sanitizerCutGap explains the OW-3 vertex-cut ranking signal.
func (p Property) sanitizerCutGap(cutEntries int) string {
	return fmt.Sprintf("OW-3 sanitizer vertex cut: %d API entry(s) lost all static paths to %s calls when nodes calling catalogued sanitizers were removed from the Ariadne graph; they are ranked below unguarded entries, never dropped or marked safe (a sanitizer call on a path is not proof of effective sanitization)", cutEntries, p.EffectNoun)
}

// SelectHeldOut returns the catalogue property with this id minus the
// exemplars whose CVE ids are held out. A held-out pilot on a CVE that is
// itself an exemplar of the property must not show the model that CVE's chain,
// so Recon records the ablated ids in its run manifest (never in the model
// context, where the id itself would name the answer) and every later stage
// renders the property through this function. Exemplars never enter
// canonicalUnit, so holding one out never changes a unit identity. An id that
// is not an exemplar of the property, or a repeated id, is rejected: a typo
// must not silently leave the answer in the prompt.
func SelectHeldOut(id string, heldOut []string) (Property, error) {
	p, err := selectProperty(id)
	if err != nil || len(heldOut) == 0 {
		return p, err
	}
	drop := map[string]bool{}
	for _, cve := range heldOut {
		if drop[cve] {
			return Property{}, fmt.Errorf("held-out exemplar %q named twice", cve)
		}
		if !slices.ContainsFunc(p.Exemplars, func(e Exemplar) bool { return e.CVE == cve }) {
			return Property{}, fmt.Errorf("held-out exemplar %q is not an exemplar of property %q", cve, p.ID)
		}
		drop[cve] = true
	}
	kept := []Exemplar{}
	for _, e := range p.Exemplars {
		if !drop[e.CVE] {
			kept = append(kept, e)
		}
	}
	p.Exemplars = kept
	return p, nil
}

// normalizeHeldOut validates held-out ids against the property and returns
// them sorted, so equal requests record equal manifests.
func normalizeHeldOut(id string, heldOut []string) ([]string, error) {
	if len(heldOut) == 0 {
		return nil, nil
	}
	if _, err := SelectHeldOut(id, heldOut); err != nil {
		return nil, err
	}
	out := slices.Clone(heldOut)
	slices.Sort(out)
	return out, nil
}
