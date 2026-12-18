// Package bench scores tool results against a known fix: the benchmark's
// ground truth is the organiser's corrective patch per CVE, which neither tool
// sees. A result is "located" when it points into the code the fix changes —
// a changed line, or a method that contains one. Scoring reads only the patch,
// the prepared source index (for method boundaries) and each tool's output; it
// runs no model and decides nothing about exploitability.
//
// Beside that strict rule the scorer keeps a second, looser column: a result
// "near" the fix lies in a direct caller of a fix method (one hop up the
// prepared Ariadne call graph). It credits a finding at the call site whose
// argument reaches a fixed callee (the fix hardens getOrderClause, the
// candidate sits in createCountQuery). Near never changes Located; both
// columns are reported side by side.
package bench

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"

	"github.com/tswierszcz/tekmerion/internal/ariadne"
	"github.com/tswierszcz/tekmerion/internal/export"
	"github.com/tswierszcz/tekmerion/internal/hunt"
	"github.com/tswierszcz/tekmerion/internal/sast"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
)

// Result is one tool result to score: where it points and, for Tekmerion, the
// label validation gave it.
type Result struct {
	Tool   string `json:"tool"`
	ID     string `json:"id"`
	Label  string `json:"label,omitempty"`
	RuleID string `json:"rule_id,omitempty"`
	Path   string `json:"path"`
	Start  int    `json:"line_start"`
	End    int    `json:"line_end"`
}

// FixMethod is a source method that contains at least one line the fix changes.
type FixMethod struct {
	Class      string `json:"class"`
	Name       string `json:"name"`
	Descriptor string `json:"descriptor,omitempty"`
	Path       string `json:"path"`
	Start      int    `json:"line_start"`
	End        int    `json:"line_end"`
}

// CallerMethod is a source method with a direct call edge into a fix method.
type CallerMethod struct {
	FixMethod
	Callee string `json:"callee"` // the fix method it calls, Class#name
}

// Callers is the method-level reverse call graph (ariadne.MethodCallers). A
// nil graph disables the near column.
type Callers map[ariadne.GraphMethod][]ariadne.GraphMethod

// NearBasis is the Basis of a result that lies in a direct caller of a fix
// method but not in the fix itself.
const NearBasis = "fix-caller"

// Scored is a result with its verdict against the fix.
type Scored struct {
	Result
	Located bool `json:"located"`
	// Near: located, or in a direct caller of a fix method (one hop).
	Near   bool   `json:"near"`
	Basis  string `json:"basis,omitempty"`  // changed-line | fix-method | fix-caller
	Method string `json:"method,omitempty"` // the fix method it lies in (or calls), Class#name
}

// ToolSummary aggregates one tool's results for one CVE.
type ToolSummary struct {
	Tool    string `json:"tool"`
	Results int    `json:"results"`
	Located int    `json:"located"`
	// Proven: a located result labelled confirmed (Tekmerion: reproduced by
	// an oracle and independently validated).
	Proven int `json:"proven"`
	// Near/NearProven: as Located/Proven, also counting results in a direct
	// caller of a fix method.
	Near       int `json:"near"`
	NearProven int `json:"near_proven"`
	// Extra: results neither located nor near.
	Extra int `json:"extra"`
}

// Score is the scoring of all results for one CVE.
type Score struct {
	CVE          string            `json:"cve"`
	ChangedLines []hunt.PatchLines `json:"changed_lines"`
	FixMethods   []FixMethod       `json:"fix_methods"`
	FixCallers   []CallerMethod    `json:"fix_callers"`
	Tools        []ToolSummary     `json:"tools"`
	Results      []Scored          `json:"results"`
	Gaps         []string          `json:"gaps"`
}

// FixMethods resolves the methods of the prepared source index that contain a
// changed line of the patch.
func FixMethods(changed []hunt.PatchLines, ix *sourceindex.Index) []FixMethod {
	seen := map[string]bool{}
	var out []FixMethod
	if ix == nil {
		return out
	}
	for _, e := range ix.Entries {
		if e.Path == nil || e.LineStart == nil || e.LineEnd == nil {
			continue
		}
		for _, pl := range changed {
			if !sast.SamePath(*e.Path, pl.Path) || !overlapsAny(*e.LineStart, *e.LineEnd, pl.Ranges) {
				continue
			}
			key := e.Class + "#" + e.Name + e.Descriptor
			if !seen[key] {
				seen[key] = true
				out = append(out, FixMethod{Class: e.Class, Name: e.Name, Descriptor: e.Descriptor, Path: *e.Path, Start: *e.LineStart, End: *e.LineEnd})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Start < out[j].Start
	})
	return out
}

// FixCallers resolves, through the source index, the direct callers of the
// fix methods that are not fix methods themselves. Static initializers are not
// expanded.
func FixCallers(fix []FixMethod, ix *sourceindex.Index, g Callers) []CallerMethod {
	out := []CallerMethod{}
	if ix == nil || g == nil {
		return out
	}
	spans := map[ariadne.GraphMethod]sourceindex.Entry{}
	for _, e := range ix.Entries {
		if e.Path != nil && e.LineStart != nil && e.LineEnd != nil {
			spans[ariadne.GraphMethod{Class: e.Class, Name: e.Name, Descriptor: e.Descriptor}] = e
		}
	}
	isFix := map[ariadne.GraphMethod]bool{}
	for _, f := range fix {
		isFix[ariadne.GraphMethod{Class: f.Class, Name: f.Name, Descriptor: f.Descriptor}] = true
	}
	seen := map[ariadne.GraphMethod]bool{}
	for _, f := range fix {
		if f.Name == "<clinit>" {
			// Every reader of a static field has an init edge into the
			// static initializer: no data reaches the fix through it.
			continue
		}
		for _, c := range g[ariadne.GraphMethod{Class: f.Class, Name: f.Name, Descriptor: f.Descriptor}] {
			e, ok := spans[c]
			if !ok || isFix[c] || seen[c] {
				continue
			}
			seen[c] = true
			out = append(out, CallerMethod{
				FixMethod: FixMethod{Class: c.Class, Name: c.Name, Descriptor: c.Descriptor, Path: *e.Path, Start: *e.LineStart, End: *e.LineEnd},
				Callee:    f.Class + "#" + f.Name,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Start < out[j].Start
	})
	return out
}

// LoadCallers reads the reverse call graph of a prepared work directory's
// Ariadne bundle. A work directory without a bundle or graph datasets gives a
// nil graph (the near column then equals located), not an error.
func LoadCallers(work string) (Callers, error) {
	if work == "" {
		return nil, nil
	}
	g, err := ariadne.MethodCallers(filepath.Join(work, "bundle"), "")
	if errors.Is(err, ariadne.ErrNoGraphDatasets) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("call graph of %s: %w", work, err)
	}
	return Callers(g), nil
}

func overlapsAny(a, b int, ranges [][2]int) bool {
	for _, r := range ranges {
		if a <= r[1] && r[0] <= b {
			return true
		}
	}
	return false
}

// ScoreCVE scores every result against the patch: located on a changed line,
// else inside a fix method (a method containing a changed line); else near
// when inside a direct caller of a fix method (needs callers); else extra.
func ScoreCVE(cve string, patch []byte, ix *sourceindex.Index, callers Callers, results []Result) (Score, error) {
	changed, err := hunt.PatchChangedLines(patch)
	if err != nil {
		return Score{}, err
	}
	s := Score{CVE: cve, ChangedLines: changed, FixMethods: FixMethods(changed, ix), Tools: []ToolSummary{}, Results: []Scored{}, Gaps: []string{}}
	if s.FixMethods == nil {
		s.FixMethods = []FixMethod{}
	}
	s.FixCallers = FixCallers(s.FixMethods, ix, callers)
	if callers == nil {
		s.Gaps = append(s.Gaps, "no call graph: the near (one-hop caller) column equals located")
	}
	if len(changed) == 0 {
		s.Gaps = append(s.Gaps, "the patch changes no pre-fix Java line: nothing can be located")
	}
	if ix == nil {
		s.Gaps = append(s.Gaps, "no source index: only exact changed-line matches count")
	} else if len(s.FixMethods) == 0 && len(changed) > 0 {
		s.Gaps = append(s.Gaps, "no indexed method contains a changed line (fix outside method bodies or outside the prepared source): only changed-line matches count")
	}
	byTool := map[string]*ToolSummary{}
	var order []string
	for _, r := range results {
		sc := Scored{Result: r}
		end := r.End
		if end < r.Start {
			end = r.Start
		}
		for _, pl := range changed {
			if sast.SamePath(r.Path, pl.Path) && overlapsAny(r.Start, end, pl.Ranges) {
				sc.Located, sc.Basis = true, "changed-line"
				break
			}
		}
		for _, m := range s.FixMethods {
			if sast.SamePath(r.Path, m.Path) && r.Start <= m.End && m.Start <= end {
				sc.Method = m.Class + "#" + m.Name
				if !sc.Located {
					sc.Located, sc.Basis = true, "fix-method"
				}
				break
			}
		}
		sc.Near = sc.Located
		if !sc.Near {
			for _, m := range s.FixCallers {
				if sast.SamePath(r.Path, m.Path) && r.Start <= m.End && m.Start <= end {
					sc.Near, sc.Basis, sc.Method = true, NearBasis, m.Callee
					break
				}
			}
		}
		t := byTool[r.Tool]
		if t == nil {
			t = &ToolSummary{Tool: r.Tool}
			byTool[r.Tool] = t
			order = append(order, r.Tool)
		}
		t.Results++
		confirmed := r.Label == "confirmed"
		if sc.Located {
			t.Located++
			if confirmed {
				t.Proven++
			}
		}
		if sc.Near {
			t.Near++
			if confirmed {
				t.NearProven++
			}
		} else {
			t.Extra++
		}
		s.Results = append(s.Results, sc)
	}
	for _, tool := range order {
		s.Tools = append(s.Tools, *byTool[tool])
	}
	return s, nil
}

// rootCauseRE parses an export root_cause: "path:start-end (sha256:...)".
var rootCauseRE = regexp.MustCompile(`^(.+):([0-9]+)-([0-9]+)(?: \(.*\))?$`)

// ExportResults reads a Tekmerion export report.json into results: one per
// finding, at its root cause, with its label.
func ExportResults(raw []byte) ([]Result, error) {
	var r export.Report
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("export report: %w", err)
	}
	var out []Result
	for _, f := range r.Findings {
		m := rootCauseRE.FindStringSubmatch(f.RootCause)
		if m == nil {
			return nil, fmt.Errorf("finding %s: root_cause %q is not path:start-end", f.ID, f.RootCause)
		}
		a, _ := strconv.Atoi(m[2])
		b, _ := strconv.Atoi(m[3])
		out = append(out, Result{Tool: "tekmerion", ID: f.ID, Label: f.Label, Path: m[1], Start: a, End: b})
	}
	return out, nil
}

// SARIFResults reads a SARIF file (leniently: unusable results are returned
// apart) into results at each sink location, under the given tool name.
func SARIFResults(tool string, raw []byte) ([]Result, []sast.Skipped, error) {
	findings, skipped, err := sast.Lenient(raw)
	if err != nil {
		return nil, nil, err
	}
	var out []Result
	for i, f := range findings {
		out = append(out, Result{Tool: tool, ID: fmt.Sprintf("%s-%d", tool, i+1), RuleID: f.RuleID, Path: f.Sink.Path, Start: f.Sink.Line, End: f.Sink.Line})
	}
	return out, skipped, nil
}
