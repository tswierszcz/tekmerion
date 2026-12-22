package hunt

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"

	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sast"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
	"github.com/tswierszcz/tekmerion/internal/state"
)

// SASTProvenance records how a SARIF file drove this Hunt wave's unit selection
// (shape A). It is audit data, not a finding: SAST only chose which planned
// units to investigate first. Unreached findings are retained here so a sink
// with no public-API path is visible as dormant, not silently dropped.
//
// When the wave is told about a prior Hunt run (OW-8b reopen-on-graph), every
// sink that was dormant there and that this run's Recon graph now reaches is
// listed in Reopened with the units it selected: the graph changed, so the
// dormant boundary is reopened and those units are planned in this wave.
type SASTProvenance struct {
	SARIFSHA      string             `json:"sarif_sha256"`
	Findings      int                `json:"findings"`
	PropertyHits  int                `json:"property_findings"`
	CWEMapped     int                `json:"cwe_mapped_findings,omitempty"`
	Skipped       []sast.Skipped     `json:"skipped_results,omitempty"`
	Selected      []string           `json:"selected_unit_ids"`
	UnmappedRules []string           `json:"unmapped_rules,omitempty"`
	Unreached     []UnreachedFinding `json:"unreached,omitempty"`
	PriorRunID    string             `json:"prior_hunt_run_id,omitempty"`
	PriorDormant  int                `json:"prior_dormant,omitempty"`
	Reopened      []ReopenedFinding  `json:"reopened,omitempty"`
}

// ReopenedFinding is a sink that was dormant in the prior Hunt run and that a
// planned unit of this run's Recon graph now covers.
type ReopenedFinding struct {
	RuleID string   `json:"rule_id"`
	Path   string   `json:"path"`
	Line   int      `json:"line"`
	Units  []string `json:"unit_ids"`
}

// PriorSAST is the SAST provenance of an earlier Hunt run, used to report which
// of its dormant sinks a later Recon graph reopens.
type PriorSAST struct {
	RunID    string
	Property string
	SAST     SASTProvenance
}

// LoadPriorSAST reads the SAST provenance of a completed-or-not, verified Hunt
// state directory. It fails when that run was not driven by a SARIF file, since
// it then recorded no dormant sinks to reopen.
func LoadPriorSAST(ctx context.Context, dir string) (*PriorSAST, error) {
	s, err := state.Open(ctx, dir)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	snap, err := s.Snapshot(ctx)
	if err == nil {
		err = s.Verify(ctx, snap)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	raw, err := s.Get(ctx, snap.Run.ManifestSHA)
	if err != nil {
		return nil, err
	}
	var kind struct {
		Schema string `json:"schema_version"`
	}
	if err := json.Unmarshal(raw, &kind); err != nil || kind.Schema != RunSchema {
		return nil, fmt.Errorf("%s is not a Hunt run state", dir)
	}
	var m Manifest
	if err := decode(ctx, s, snap.Run.ManifestSHA, &m); err != nil {
		return nil, err
	}
	if m.SAST == nil {
		return nil, fmt.Errorf("%s: prior Hunt run has no SAST provenance (it was not run with -sast)", dir)
	}
	return &PriorSAST{RunID: snap.Run.ID, Property: m.Property, SAST: *m.SAST}, nil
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
func selectSAST(raw []byte, sarifSHA string, property recon.Property, spans []sast.UnitSpan, prior *PriorSAST) ([]string, SASTProvenance, error) {
	// Lenient: a third-party file with a few unusable results (no location,
	// no rule or CWE id) still drives the wave; every skipped result is kept
	// in the provenance with its reason.
	findings, skipped, err := sast.Lenient(raw)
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
		CWEMapped:     mapping.ByCWE[property.ID],
		Skipped:       skipped,
		Selected:      sel.Units,
		UnmappedRules: mapping.UnmappedRules,
	}
	for _, f := range sel.Unreached {
		prov.Unreached = append(prov.Unreached, UnreachedFinding{RuleID: f.RuleID, Path: f.Sink.Path, Line: f.Sink.Line})
	}
	if prior != nil {
		if prior.Property != property.ID {
			return nil, SASTProvenance{}, fmt.Errorf("prior Hunt run is for property %s, not %s", prior.Property, property.ID)
		}
		prov.PriorRunID, prov.PriorDormant = prior.RunID, len(prior.SAST.Unreached)
		prov.Reopened = reopened(prior.SAST.Unreached, hits, spans)
	}
	return sel.Units, prov, nil
}

// reopened matches each prior dormant sink to this run's mapped findings by
// rule, path and line (a re-run of the same scan; a new scan whose line moved
// does not match and stays reported as dormant there and here) and keeps those
// that a planned unit of the current graph now covers.
func reopened(prior []UnreachedFinding, hits []sast.Finding, spans []sast.UnitSpan) []ReopenedFinding {
	var out []ReopenedFinding
	for _, p := range prior {
		for _, f := range hits {
			if f.RuleID != p.RuleID || f.Sink.Path != p.Path || f.Sink.Line != p.Line {
				continue
			}
			if sel := sast.SelectUnits([]sast.Finding{f}, spans); len(sel.Units) > 0 {
				out = append(out, ReopenedFinding{RuleID: p.RuleID, Path: p.Path, Line: p.Line, Units: sel.Units})
			}
			break
		}
	}
	return out
}

// plannedUnits builds, for every planned Recon unit, the source spans of its
// entry and build-verified witness-path methods (for the SAST and intake
// selectors) and the classes of those methods (for the intake caller tier).
// It also returns the prepared source index the spans were resolved through.
func plannedUnits(ctx context.Context, s *state.Store, work string, coverage []state.CoverageUnit) ([]sast.UnitSpan, map[string][]string, map[string][]string, *sourceindex.Index, error) {
	p, err := loadUnitPool(ctx, s, work, coverage, false)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return p.Spans, p.Classes, p.Methods, p.Index, nil
}

// unitPool is the set of Recon units a selector may choose from: their source
// spans, the classes and method names of each unit's entry and witness methods,
// its entry method, and which units lie outside the Recon context (deferred
// units, offered only to the advisory selector).
type unitPool struct {
	Spans   []sast.UnitSpan
	Classes map[string][]string // unit id → classes of its entry and witness methods
	Methods map[string][]string // unit id → names of its entry and witness methods
	Entries map[string]sourceindex.Method
	Outside map[string]bool // unit id → deferred by Recon (outside its context)
	// Paths is each unit's static call-path length to the property's effect
	// call as Recon measured it (1: the entry makes the call; 0: none found).
	Paths map[string]int
	Index *sourceindex.Index
}

// loadUnitPool reads the planned units and, with withDeferred, also the
// deferred units whose entry has build-verified source (a blocked unit has
// none and stays out).
func loadUnitPool(ctx context.Context, s *state.Store, work string, coverage []state.CoverageUnit, withDeferred bool) (*unitPool, error) {
	ix, err := sourceindex.Load(filepath.Join(work, "source-index.json"))
	if err != nil {
		return nil, err
	}
	p := &unitPool{Spans: []sast.UnitSpan{}, Classes: map[string][]string{}, Methods: map[string][]string{}, Entries: map[string]sourceindex.Method{}, Outside: map[string]bool{}, Paths: map[string]int{}, Index: ix}
	for _, u := range coverage {
		outside := u.Status == "deferred"
		if u.Status != "planned" && !(withDeferred && outside) {
			continue
		}
		var unit recon.UnitPayload
		if err := decode(ctx, s, u.PayloadSHA, &unit); err != nil {
			return nil, err
		}
		if outside && unit.Entry.Source == nil {
			continue
		}
		p.Spans = append(p.Spans, unitSpan(u.ID, unit.Entry, ix))
		p.Classes[u.ID] = unitClasses(unit.Entry)
		p.Methods[u.ID] = unitMethods(unit.Entry)
		p.Entries[u.ID] = unit.Entry.Method
		p.Paths[u.ID] = unit.Entry.EffectPathNodes
		if outside {
			p.Outside[u.ID] = true
		}
	}
	return p, nil
}

// unitMethods lists, sorted and de-duplicated, the names of a unit's entry
// method and of every method on its saved witness paths.
func unitMethods(e recon.Entry) []string {
	set := map[string]bool{e.Method.Name: true}
	for _, wp := range e.Witness {
		for _, wm := range wp.Methods {
			set[wm.Method.Name] = true
		}
	}
	out := make([]string, 0, len(set))
	for m := range set {
		if m != "" {
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

// unitClasses lists, sorted and de-duplicated, the classes of a unit's entry
// method and of every method on its saved witness paths: the classes whose
// code Hunt's context for that unit admits.
func unitClasses(e recon.Entry) []string {
	set := map[string]bool{e.Method.Class: true}
	for _, wp := range e.Witness {
		for _, wm := range wp.Methods {
			set[wm.Method.Class] = true
		}
	}
	out := make([]string, 0, len(set))
	for c := range set {
		if c != "" {
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}
