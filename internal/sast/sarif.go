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
	"net/url"
	"regexp"
	"sort"
	"strings"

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
// id, the CWE ids the producer attached to the result or its rule, the human
// message, the sink location and, when present, the dataflow steps (source →
// sink) that Hunt can read as an extra witness.
type Finding struct {
	Tool    string   `json:"tool"`
	RuleID  string   `json:"rule_id"`
	CWE     []string `json:"cwe,omitempty"`
	Message string   `json:"message"`
	Sink    Loc      `json:"sink"`
	Flow    []Loc    `json:"flow,omitempty"`
}

// Skipped is a SARIF result Lenient could not turn into a Finding, kept so a
// third-party file with a few unusable results is reported, never silently
// shortened. Index is the result's position in its run.
type Skipped struct {
	Tool   string `json:"tool,omitempty"`
	Run    int    `json:"run"`
	Index  int    `json:"index"`
	RuleID string `json:"rule_id,omitempty"`
	Reason string `json:"reason"`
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
			Name  string      `json:"name"`
			Rules []sarifRule `json:"rules,omitempty"`
		} `json:"driver"`
	} `json:"tool"`
	Results []sarifResult `json:"results"`
}

// sarifRule is a reportingDescriptor: the CWE ids a producer attaches to a rule
// live in its property tags (CodeQL "external/cwe/cwe-078", Semgrep
// "CWE-78: ...") or in relationships to a CWE taxonomy.
type sarifRule struct {
	ID            string          `json:"id"`
	Properties    json.RawMessage `json:"properties,omitempty"`
	Relationships []sarifRelation `json:"relationships,omitempty"`
}

type sarifRelation struct {
	Target sarifTaxon `json:"target"`
}

// sarifTaxon is a reportingDescriptorReference into a taxonomy such as CWE.
type sarifTaxon struct {
	ID            string `json:"id"`
	ToolComponent struct {
		Name string `json:"name"`
	} `json:"toolComponent"`
}

type sarifResult struct {
	RuleID    string `json:"ruleId"`
	RuleIndex *int   `json:"ruleIndex,omitempty"`
	Rule      struct {
		ID    string `json:"id"`
		Index *int   `json:"index,omitempty"`
	} `json:"rule"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	Taxa       []sarifTaxon    `json:"taxa,omitempty"`
	Properties json.RawMessage `json:"properties,omitempty"`
	CodeFlows  []sarifCodeFlow `json:"codeFlows"`
}

type sarifCodeFlow struct {
	ThreadFlows []sarifThreadFlow `json:"threadFlows"`
}

type sarifThreadFlow struct {
	Locations []sarifFlowStep `json:"locations"`
}

type sarifFlowStep struct {
	Location sarifLocation `json:"location"`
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
	uri := normalizeURI(l.PhysicalLocation.ArtifactLocation.URI)
	line := l.PhysicalLocation.Region.StartLine
	if uri == "" || line <= 0 {
		return Loc{}, false
	}
	return Loc{Path: uri, Line: line}, true
}

// normalizeURI turns a SARIF artifact uri into a slash path the selector's
// suffix match can compare: a file: scheme is dropped and percent-escapes are
// decoded. A relative uri (with or without a uriBaseId) is kept as is; the
// selector matches it as a path suffix.
func normalizeURI(uri string) string {
	if rest, ok := strings.CutPrefix(uri, "file://"); ok {
		uri = rest
	} else if rest, ok := strings.CutPrefix(uri, "file:"); ok {
		uri = rest
	}
	if dec, err := url.PathUnescape(uri); err == nil {
		uri = dec
	}
	return uri
}

func bounded(s string) string {
	if len(s) > maxString {
		return s[:maxString]
	}
	return s
}

// cweRE finds a CWE id in a tag or label: "CWE-78", "cwe_078",
// "external/cwe/cwe-078", "CWE-22: Improper Limitation ...".
var cweRE = regexp.MustCompile(`(?i)\bcwe[-_/ :]?0*([1-9][0-9]{0,4})\b`)

// cweFromText adds every CWE id named in s to set.
func cweFromText(s string, set map[string]bool) {
	for _, m := range cweRE.FindAllStringSubmatch(s, -1) {
		set[m[1]] = true
	}
}

// cweFromTaxon adds a taxon reference's id when it points into a CWE taxonomy
// ("78" or "CWE-78" under toolComponent "CWE").
func cweFromTaxon(t sarifTaxon, set map[string]bool) {
	if !strings.EqualFold(t.ToolComponent.Name, "cwe") {
		cweFromText(t.ID, set)
		return
	}
	id := strings.TrimLeft(strings.TrimPrefix(strings.ToUpper(t.ID), "CWE-"), "0")
	if id != "" && strings.Trim(id, "0123456789") == "" && len(id) <= 5 {
		set[id] = true
	}
}

// cweFromProperties reads the property-bag forms producers use for CWE ids:
// "tags": [...] and "cwe" / "cwes" as a string, number or array of either.
func cweFromProperties(raw json.RawMessage, set map[string]bool) {
	if len(raw) == 0 {
		return
	}
	var bag map[string]json.RawMessage
	if json.Unmarshal(raw, &bag) != nil {
		return
	}
	for key, v := range bag {
		switch strings.ToLower(key) {
		case "tags":
			var tags []string
			if json.Unmarshal(v, &tags) == nil {
				for _, t := range tags {
					cweFromText(t, set)
				}
			}
		case "cwe", "cwes", "cwe_ids", "cweids":
			var many []json.RawMessage
			if json.Unmarshal(v, &many) != nil {
				many = []json.RawMessage{v}
			}
			for _, one := range many {
				var n json.Number
				var str string
				if json.Unmarshal(one, &str) == nil {
					if strings.Trim(str, "0123456789") == "" {
						str = "CWE-" + str
					}
					cweFromText(str, set)
				} else if json.Unmarshal(one, &n) == nil {
					cweFromText("CWE-"+n.String(), set)
				}
			}
		}
	}
}

func sortedKeys(set map[string]bool) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) < len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

// Parse reads SARIF 2.1.0 bytes into normalized findings. It tolerates the many
// SARIF fields Tekmerion ignores, but requires a 2.1.x version, a rule id (or a
// CWE id) and a usable sink location on every result, so malformed producer
// output fails rather than silently dropping leads.
func Parse(raw []byte) ([]Finding, error) {
	findings, skipped, err := Lenient(raw)
	if err != nil {
		return nil, err
	}
	if len(skipped) > 0 {
		s := skipped[0]
		return nil, fmt.Errorf("sarif: result %d of run %d (%q): %s", s.Index, s.Run, s.RuleID, s.Reason)
	}
	return findings, nil
}

// Lenient reads SARIF 2.1.0 bytes like Parse, but a result it cannot use (no
// rule id and no CWE, no usable sink location) is returned in skipped with the
// reason instead of failing the file. It is for third-party producers whose
// output Tekmerion adjudicates (a benchmark arm, an external analyser): one
// unusable result must not discard the rest, and none may vanish unreported.
// A wrong version, malformed JSON or more than maxResults results still fail.
func Lenient(raw []byte) (findings []Finding, skipped []Skipped, err error) {
	var doc sarifDoc
	if err := jsonx.Decode(raw, &doc, true); err != nil {
		return nil, nil, fmt.Errorf("sarif: %w", err)
	}
	if len(doc.Version) < 3 || doc.Version[:3] != "2.1" {
		return nil, nil, fmt.Errorf("sarif: version %q is not 2.1.x", doc.Version)
	}
	findings, skipped = []Finding{}, []Skipped{}
	total := 0
	for ri, run := range doc.Runs {
		tool := run.Tool.Driver.Name
		rules := run.Tool.Driver.Rules
		byID := map[string]int{}
		for i, r := range rules {
			if _, dup := byID[r.ID]; !dup && r.ID != "" {
				byID[r.ID] = i
			}
		}
		for i, r := range run.Results {
			if total++; total > maxResults {
				return nil, nil, fmt.Errorf("sarif: more than %d results", maxResults)
			}
			id := r.RuleID
			if id == "" {
				id = r.Rule.ID
			}
			// The rule descriptor: by index when given and in range, else by id.
			desc := -1
			for _, ix := range []*int{r.RuleIndex, r.Rule.Index} {
				if desc < 0 && ix != nil && *ix >= 0 && *ix < len(rules) {
					desc = *ix
				}
			}
			if desc < 0 {
				if ix, ok := byID[id]; ok {
					desc = ix
				}
			}
			if id == "" && desc >= 0 {
				id = rules[desc].ID
			}
			cwes := map[string]bool{}
			if desc >= 0 {
				cweFromProperties(rules[desc].Properties, cwes)
				for _, rel := range rules[desc].Relationships {
					cweFromTaxon(rel.Target, cwes)
				}
			}
			for _, t := range r.Taxa {
				cweFromTaxon(t, cwes)
			}
			cweFromProperties(r.Properties, cwes)
			cwe := sortedKeys(cwes)
			if id == "" && len(cwe) > 0 {
				id = "CWE-" + strings.Join(cwe, ",CWE-")
			}
			skip := func(reason string) {
				skipped = append(skipped, Skipped{Tool: tool, Run: ri, Index: i, RuleID: id, Reason: reason})
			}
			if id == "" {
				skip("no rule id and no CWE id")
				continue
			}
			if len(r.Locations) == 0 {
				skip("no location")
				continue
			}
			sink, ok := r.Locations[0].loc()
			if !ok {
				skip("no usable sink location (artifact uri and positive start line)")
				continue
			}
			f := Finding{Tool: tool, RuleID: bounded(id), CWE: cwe, Message: bounded(r.Message.Text), Sink: sink, Flow: []Loc{}}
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
			findings = append(findings, f)
		}
	}
	return findings, skipped, nil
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
			steps := make([]sarifFlowStep, 0, len(f.Flow))
			for _, st := range f.Flow {
				if st.Path == "" || st.Line <= 0 {
					continue
				}
				var sl sarifLocation
				sl.PhysicalLocation.ArtifactLocation.URI = st.Path
				sl.PhysicalLocation.Region.StartLine = st.Line
				steps = append(steps, sarifFlowStep{Location: sl})
			}
			if len(steps) > 0 {
				r.CodeFlows = append(r.CodeFlows, sarifCodeFlow{ThreadFlows: []sarifThreadFlow{{Locations: steps}}})
			}
		}
		if len(f.CWE) > 0 {
			for _, c := range f.CWE {
				r.Taxa = append(r.Taxa, sarifTaxon{ID: c})
				r.Taxa[len(r.Taxa)-1].ToolComponent.Name = "CWE"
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
