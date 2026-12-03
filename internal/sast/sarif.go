// Package sast ingests third-party static-analysis output (SARIF 2.1.0) and
// turns it into candidate selectors for Tekmerion's own pipeline: it maps a
// finding's rule to a catalogue property and a finding's sink location to a
// Recon unit (shape A of the SAST-candidate integration). It never decides a
// finding is real — SAST supplies discovery leads; Hunt, experiment and
// independent validation remain the only path to a confirmed finding.
package sast

import (
	"encoding/json"
	"fmt"

	"github.com/tswierszcz/tekmerion/internal/jsonx"
)

// Bounds keep a hostile or oversized SARIF file from exhausting memory. They
// are generous for real CodeQL/Semgrep output and small enough to fail loudly
// on a pathological file.
const (
	maxResults   = 50000
	maxFlowSteps = 512
	maxString    = 16384
)

// Loc is one physical source location: a repository-relative path and a 1-based
// start line. Column and end are not used by the unit selector.
type Loc struct {
	Path string `json:"path"`
	Line int    `json:"line"`
}

// Finding is one normalized SARIF result: the tool that produced it, its rule
// id, the human message, the sink location and, when present, the dataflow
// steps (source → sink) that Hunt can read as an extra witness.
type Finding struct {
	Tool    string `json:"tool"`
	RuleID  string `json:"rule_id"`
	Message string `json:"message"`
	Sink    Loc    `json:"sink"`
	Flow    []Loc  `json:"flow,omitempty"`
}

// The SARIF 2.1.0 subset Tekmerion reads. Unknown fields are ignored (SARIF has
// many), so decoding allows them; the shapes below name only what the selector
// needs.
type sarifDoc struct {
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool struct {
		Driver struct {
			Name string `json:"name"`
		} `json:"driver"`
	} `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifResult struct {
	RuleID string `json:"ruleId"`
	Rule   struct {
		ID string `json:"id"`
	} `json:"rule"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Locations []sarifLocation `json:"locations"`
	CodeFlows []struct {
		ThreadFlows []struct {
			Locations []struct {
				Location sarifLocation `json:"location"`
			} `json:"locations"`
		} `json:"threadFlows"`
	} `json:"codeFlows"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region struct {
			StartLine int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
}

func (l sarifLocation) loc() (Loc, bool) {
	uri := l.PhysicalLocation.ArtifactLocation.URI
	line := l.PhysicalLocation.Region.StartLine
	if uri == "" || line <= 0 {
		return Loc{}, false
	}
	return Loc{Path: uri, Line: line}, true
}

func bounded(s string) string {
	if len(s) > maxString {
		return s[:maxString]
	}
	return s
}

// Parse reads SARIF 2.1.0 bytes into normalized findings. It tolerates the many
// SARIF fields Tekmerion ignores, but requires a 2.1.x version, a rule id and a
// usable sink location on every result, so malformed producer output fails
// rather than silently dropping leads.
func Parse(raw []byte) ([]Finding, error) {
	var doc sarifDoc
	if err := jsonx.Decode(raw, &doc, true); err != nil {
		return nil, fmt.Errorf("sarif: %w", err)
	}
	if len(doc.Version) < 3 || doc.Version[:3] != "2.1" {
		return nil, fmt.Errorf("sarif: version %q is not 2.1.x", doc.Version)
	}
	out := []Finding{}
	for _, run := range doc.Runs {
		tool := run.Tool.Driver.Name
		for _, r := range run.Results {
			if len(out) >= maxResults {
				return nil, fmt.Errorf("sarif: more than %d results", maxResults)
			}
			id := r.RuleID
			if id == "" {
				id = r.Rule.ID
			}
			if id == "" {
				return nil, fmt.Errorf("sarif: a result has no rule id")
			}
			if len(r.Locations) == 0 {
				return nil, fmt.Errorf("sarif: result %q has no location", id)
			}
			sink, ok := r.Locations[0].loc()
			if !ok {
				return nil, fmt.Errorf("sarif: result %q has no usable sink location", id)
			}
			f := Finding{Tool: tool, RuleID: id, Message: bounded(r.Message.Text), Sink: sink, Flow: []Loc{}}
			for _, cf := range r.CodeFlows {
				for _, tf := range cf.ThreadFlows {
					for _, step := range tf.Locations {
						if len(f.Flow) >= maxFlowSteps {
							break
						}
						if l, ok := step.Location.loc(); ok {
							f.Flow = append(f.Flow, l)
						}
					}
				}
			}
			out = append(out, f)
		}
	}
	return out, nil
}

// MarshalSARIF encodes normalized findings into a minimal SARIF 2.1.0 document
// that round-trips cleanly through Parse and can be passed directly to
// `tekmerion hunt -sast`.
func MarshalSARIF(tool string, findings []Finding) ([]byte, error) {
	if tool == "" {
		tool = "tekmerion"
	}
	run := sarifRun{Results: make([]sarifResult, 0, len(findings))}
	run.Tool.Driver.Name = tool
	for _, f := range findings {
		if f.RuleID == "" || f.Sink.Path == "" || f.Sink.Line <= 0 {
			return nil, fmt.Errorf("sarif marshal: finding requires rule_id, sink path and positive line")
		}
		var loc sarifLocation
		loc.PhysicalLocation.ArtifactLocation.URI = f.Sink.Path
		loc.PhysicalLocation.Region.StartLine = f.Sink.Line
		r := sarifResult{RuleID: f.RuleID, Locations: []sarifLocation{loc}}
		r.Message.Text = bounded(f.Message)
		if len(f.Flow) > 0 {
			steps := make([]struct {
				Location sarifLocation `json:"location"`
			}, 0, len(f.Flow))
			for _, st := range f.Flow {
				if st.Path == "" || st.Line <= 0 {
					continue
				}
				var sl sarifLocation
				sl.PhysicalLocation.ArtifactLocation.URI = st.Path
				sl.PhysicalLocation.Region.StartLine = st.Line
				steps = append(steps, struct {
					Location sarifLocation `json:"location"`
				}{Location: sl})
			}
			if len(steps) > 0 {
				r.CodeFlows = append(r.CodeFlows, struct {
					ThreadFlows []struct {
						Locations []struct {
							Location sarifLocation `json:"location"`
						} `json:"locations"`
					} `json:"threadFlows"`
				}{
					ThreadFlows: []struct {
						Locations []struct {
							Location sarifLocation `json:"location"`
						} `json:"locations"`
					}{{Locations: steps}},
				})
			}
		}
		run.Results = append(run.Results, r)
	}
	doc := sarifDoc{Version: "2.1.0", Runs: []sarifRun{run}}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
