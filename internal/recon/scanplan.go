package recon

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
)

// Scan planning (opt-in, Limits.ScanEntries > 0) decides which API entries
// become planned Hunt units for a whole-library scan, independently of which
// entries fit the Recon model context. The model context stays bounded by
// MaxEntries and MaxBytes; the plan is not. An entry is
//
//   - routed when Ariadne found a static call path from it to one of the
//     property's catalogued effect calls (or, with -callees, it is a
//     delegation target of such an entry), and it is not excluded by a
//     declared lower-trust source filter;
//   - exploration otherwise.
//
// Routed entries are planned in Recon rank order, at most ScanPerSink per
// effect sink (the application method that makes the effect call, the last
// node of the entry's shortest effect path) and at most ScanEntries in all:
// hundreds of public entries often funnel into a handful of sinks, and a sink
// reviewed from two entries is better spent budget than the same sink from
// twenty. Exploration entries keep a small quota (ScanUnrouted) because a
// property's catalogue effect calls do not describe every defect of its class
// (value-driven allocation, for instance, has no single effect call), but an
// entry with no path to the property's effect is the least likely place for
// it. A graph path is a ranking signal only, never evidence of a flow.
type ScanSelection struct {
	Planned bool   `json:"planned"`
	Tier    string `json:"tier"`
	// Sink is the effect-calling method (its method key, or the Ariadne
	// node when the method is unresolved) that groups routed entries; empty
	// for exploration entries.
	Sink string `json:"effect_sink,omitempty"`
	// SinkIndex is the entry's position among the routed entries of its
	// sink, in rank order (0 = the sink's best-ranked entry).
	SinkIndex int `json:"sink_index"`
	// Rank is the entry's position in Recon rank order.
	Rank   int    `json:"rank"`
	Reason string `json:"reason"`
}

const (
	ScanTierRouted      = "routed"
	ScanTierExploration = "exploration"
)

// planScan marks every entry with a scan selection. entries are in Recon rank
// order (selectEntries).
// sinkMethod maps an effect sink node to its method key, so the context
// copies of one method share a group; nodes it cannot map group by node.
func planScan(entries []Entry, effect map[string][][]string, limits Limits, sinkMethod map[string]string) {
	perSink := map[string]int{}
	routed, unrouted := 0, 0
	for i := range entries {
		e := &entries[i]
		sel := &ScanSelection{Rank: i}
		e.Scan = sel
		if e.Source == nil {
			// Blocked in the projection whatever the plan says.
			sel.Tier, sel.Reason = ScanTierExploration, "exact source binding unavailable"
			continue
		}
		if e.outside {
			sel.Tier, sel.Reason = ScanTierExploration, "outside the declared lower-trust source scope"
			continue
		}
		if e.EffectPathNodes > 0 || e.DelegationTarget {
			sel.Tier = ScanTierRouted
			sel.Sink = effectSink(e, effect)
			if m, ok := sinkMethod[sel.Sink]; ok {
				sel.Sink = m
			}
			sel.SinkIndex = perSink[sel.Sink]
			perSink[sel.Sink]++
			switch {
			case sel.SinkIndex >= limits.ScanPerSink:
				sel.Reason = fmt.Sprintf("scan sink group full: %d better-ranked entries already planned for the same effect-calling method", limits.ScanPerSink)
			case routed >= limits.ScanEntries:
				sel.Reason = fmt.Sprintf("scan entry limit (%d routed entries planned)", limits.ScanEntries)
			default:
				routed++
				sel.Planned = true
				sel.Reason = fmt.Sprintf("scan plan: static call path of %d node(s) to the property's effect call; ranked %d, entry %d of its effect sink; a graph path is a ranking signal, not evidence of a flow; Recon made no assessment of this entry", max(e.EffectPathNodes, 1), i+1, sel.SinkIndex+1)
				if e.DelegationTarget && e.EffectPathNodes == 0 {
					sel.Reason = fmt.Sprintf("scan plan: delegation target of an effect-reaching entry; ranked %d; Recon made no assessment of this entry", i+1)
				}
			}
			continue
		}
		sel.Tier = ScanTierExploration
		if unrouted >= limits.ScanUnrouted {
			sel.Reason = fmt.Sprintf("no static call path to the property's effect calls; scan exploration quota (%d) spent on better-ranked entries", limits.ScanUnrouted)
			continue
		}
		unrouted++
		sel.Planned = true
		sel.Reason = fmt.Sprintf("scan exploration: no static call path to the property's effect calls was found; one of %d exploration entries planned in rank order; Recon made no assessment of this entry", limits.ScanUnrouted)
	}
}

// effectSink is the node that groups an entry's effect paths: the last node
// (the effect-calling method) of its shortest effect path over all of its
// roots, ties broken by node IDs. A delegation target without a path of its
// own is its own group.
func effectSink(e *Entry, effect map[string][][]string) string {
	var best []string
	for _, root := range e.RootNodes {
		for _, p := range effect[root] {
			if len(p) == 0 {
				continue
			}
			if best == nil || len(p) < len(best) || (len(p) == len(best) && slices.Compare(p, best) < 0) {
				best = p
			}
		}
	}
	if best == nil {
		return "delegation:" + e.ID
	}
	return best[len(best)-1]
}

// ScanPlan is the ordered list of a scan Recon's planned units, written
// beside the Recon state (-scan-plan) for a scan driver to order its Hunt
// waves by. It mirrors the unit payloads; it is a ranking aid, not evidence.
type ScanPlan struct {
	Schema   string         `json:"schema_version"`
	Property string         `json:"property"`
	Limits   Limits         `json:"limits"`
	Units    []ScanPlanUnit `json:"units"`
	// Totals over the whole inventory, planned or not.
	Entries     int `json:"entries"`
	Routed      int `json:"routed_entries"`
	Sinks       int `json:"routed_sinks"`
	Exploration int `json:"exploration_entries"`
}

type ScanPlanUnit struct {
	UnitID          string `json:"unit_id"`
	EntryID         string `json:"entry_id"`
	Method          string `json:"method"`
	Tier            string `json:"tier"`
	Sink            string `json:"effect_sink,omitempty"`
	SinkIndex       int    `json:"sink_index"`
	Rank            int    `json:"rank"`
	EffectPathNodes int    `json:"effect_path_nodes,omitempty"`
}

const ScanPlanSchema = "tekmerion-recon-scan-plan-1"

// BuildScanPlan lists the planned scan units of an inventory in rank order.
func BuildScanPlan(c Context, inventory []Entry, limits Limits) (ScanPlan, error) {
	property, err := selectProperty(c.Property)
	if err != nil {
		return ScanPlan{}, err
	}
	plan := ScanPlan{Schema: ScanPlanSchema, Property: c.Property, Limits: limits, Units: []ScanPlanUnit{}, Entries: len(inventory)}
	sinks := map[string]bool{}
	ordered := append([]Entry(nil), inventory...)
	slices.SortStableFunc(ordered, func(a, b Entry) int { return scanRank(a) - scanRank(b) })
	for _, e := range ordered {
		if e.Scan == nil {
			continue
		}
		if e.Scan.Tier == ScanTierRouted {
			plan.Routed++
			if e.Scan.Sink != "" {
				sinks[e.Scan.Sink] = true
			}
		} else {
			plan.Exploration++
		}
		if !e.Scan.Planned {
			continue
		}
		id, _ := canonicalUnit(c, e, property)
		u := ScanPlanUnit{UnitID: id, EntryID: e.ID, Method: methodKey(e.Method), Tier: e.Scan.Tier, Sink: e.Scan.Sink, SinkIndex: e.Scan.SinkIndex, Rank: e.Scan.Rank, EffectPathNodes: e.EffectPathNodes}
		plan.Units = append(plan.Units, u)
	}
	plan.Sinks = len(sinks)
	return plan, nil
}

func scanRank(e Entry) int {
	if e.Scan == nil {
		return 1 << 30
	}
	return e.Scan.Rank
}

// WriteScanPlan writes plan as indented JSON.
func WriteScanPlan(path string, plan ScanPlan) error {
	raw, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}

// sinkNodes lists the effect sink nodes of the routed entries.
func sinkNodes(entries []Entry, effect map[string][][]string) []string {
	seen := map[string]bool{}
	var out []string
	for i := range entries {
		if entries[i].EffectPathNodes == 0 {
			continue
		}
		n := effectSink(&entries[i], effect)
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}
