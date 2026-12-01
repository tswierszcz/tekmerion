package hunt

import (
	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sast"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
)

// SASTProvenance records how a SARIF file drove this Hunt wave's unit selection
// (shape A). It is audit data, not a finding: SAST only chose which planned
// units to investigate first. Unreached findings are retained here so a sink
// with no public-API path is visible, not silently dropped (its promotion to a
// dormant unit is OW-8).
type SASTProvenance struct {
	SARIFSHA      string             `json:"sarif_sha256"`
	Findings      int                `json:"findings"`
	PropertyHits  int                `json:"property_findings"`
	Selected      []string           `json:"selected_unit_ids"`
	UnmappedRules []string           `json:"unmapped_rules,omitempty"`
	Unreached     []UnreachedFinding `json:"unreached,omitempty"`
}

// UnreachedFinding is a mapped SARIF sink that no planned unit's source covers.
type UnreachedFinding struct {
	RuleID string `json:"rule_id"`
	Path   string `json:"path"`
	Line   int    `json:"line"`
}

// unitSpan turns one planned unit into the source ranges its entry method and
// its saved Ariadne witness-path methods cover, so a SARIF sink location inside
// any of them selects the unit. Witness methods are resolved through the
// prepared source index; only build-verified source contributes a span.
func unitSpan(id string, entry recon.Entry, ix *sourceindex.Index) sast.UnitSpan {
	u := sast.UnitSpan{UnitID: id}
	if entry.Source != nil {
		u.Spans = append(u.Spans, sast.Span{Path: entry.Source.Path, Start: entry.Source.Start, End: entry.Source.End})
	}
	for _, wp := range entry.Witness {
		for _, wm := range wp.Methods {
			loc := ix.Resolve(wm.Method, nil)
			if loc.Binding == sourceindex.BindingBuildVerified && loc.Path != nil && loc.LineStart != nil && loc.LineEnd != nil {
				u.Spans = append(u.Spans, sast.Span{Path: *loc.Path, Start: *loc.LineStart, End: *loc.LineEnd})
			}
		}
	}
	return u
}

// selectSAST parses the SARIF, keeps only findings whose rule maps to this run's
// property, selects the planned units their sinks fall inside, and returns the
// selected unit ids plus provenance (including unmapped rules and unreached
// sinks). The caller uses the ids as the unit filter for the wave.
func selectSAST(raw []byte, sarifSHA string, property recon.Property, spans []sast.UnitSpan) ([]string, SASTProvenance, error) {
	findings, err := sast.Parse(raw)
	if err != nil {
		return nil, SASTProvenance{}, err
	}
	mapping, err := sast.MapRules(findings)
	if err != nil {
		return nil, SASTProvenance{}, err
	}
	hits := mapping.ByProperty[property.ID]
	sel := sast.SelectUnits(hits, spans)
	prov := SASTProvenance{
		SARIFSHA:      sarifSHA,
		Findings:      len(findings),
		PropertyHits:  len(hits),
		Selected:      sel.Units,
		UnmappedRules: mapping.UnmappedRules,
	}
	for _, f := range sel.Unreached {
		prov.Unreached = append(prov.Unreached, UnreachedFinding{RuleID: f.RuleID, Path: f.Sink.Path, Line: f.Sink.Line})
	}
	return sel.Units, prov, nil
}
