package hunt

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/ariadne"
	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sast"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
)

// Intake is the confirmation stage of a CVE intake (tekmerion intake): the
// corrective patch selects the planned Recon units whose entry or witness-path
// source contains a line the patch changes. The patch is advisory material:
// it steers which units are investigated, never what Hunt may claim.
type Intake struct {
	CVE                 string
	Goal                string
	Property            string // as given to intake; empty means any
	PackageSHA          string
	PatchSHA            string
	PreparedSHA         string // TM1 build intake inspected; must be this run's
	Correspondence      string
	CorrespondenceScope string
	Gaps                []string
	Patch               []byte
	// Stage is StageConfirmation (default) or StageVariantHunting. A variant
	// stage needs Confirmation (evidence the CVE was confirmed on this build)
	// and VariantSARIF (variant leads, e.g. from tekmerion sweep or semgrep).
	Stage        string
	Confirmation *Confirmation
	VariantSARIF []byte
	// Advisory holds the saved advisory reference texts. Without a Patch, a
	// confirmation stage selects units by the code the advisory names
	// (selectAdvisory); with or without a patch, the text is shown to Hunt
	// as untrusted context.
	Advisory []AdvisoryText
}

// Intake stages.
const (
	StageConfirmation   = "confirmation"
	StageVariantHunting = "variant_hunting"
)

// Confirmation is the evidence that gates variant hunting: a completed
// validation whose decision confirmed a candidate, reproduced by an
// experiment fed from the same intake (experiment -intake). The CLI loads it
// from the validation state; Hunt checks it against the intake.
type Confirmation struct {
	ValidationRunID string `json:"validation_run_id"`
	ExperimentRunID string `json:"experiment_run_id"`
	HuntRunID       string `json:"hunt_run_id"`
	CandidateID     string `json:"candidate_id"`
	Label           string `json:"label"`
	CVE             string `json:"cve"`
	PackageSHA      string `json:"cve_package_sha256"`
	PreparedSHA     string `json:"prepared_manifest_sha256"`
	HuntSelection   string `json:"hunt_selection"`
	// ConfirmedUnits are the units of the confirmed candidate's occurrences;
	// variant hunting excludes them, since they are the finding itself.
	ConfirmedUnits []string `json:"confirmed_unit_ids"`
}

// VariantProvenance records how a variant-hunting stage selected its units.
type VariantProvenance struct {
	Confirmation      Confirmation       `json:"confirmation"`
	SARIFSHA          string             `json:"sarif_sha256"`
	Findings          int                `json:"findings"`
	RuleIDs           []string           `json:"rule_ids"`
	Selected          []string           `json:"selected_unit_ids"`
	ExcludedConfirmed []string           `json:"excluded_confirmed_unit_ids"`
	Unreached         []UnreachedFinding `json:"unreached,omitempty"`
}

// IntakeProvenance records how an intake selected this run's units.
type IntakeProvenance struct {
	CVE                 string       `json:"cve"`
	Goal                string       `json:"goal"`
	Stage               string       `json:"stage"`
	PackageSHA          string       `json:"cve_package_sha256"`
	PatchSHA            string       `json:"patch_sha256"`
	Correspondence      string       `json:"correspondence"`
	CorrespondenceScope string       `json:"correspondence_scope"`
	ChangedLines        []PatchLines `json:"changed_lines"`
	Selected            []string     `json:"selected_unit_ids"`
	Unreached           []PatchLines `json:"unreached,omitempty"`
	// Direct lists the units a changed line lies on (entry or witness-path
	// source). Selected is Direct plus CallerTier.Selected: the units run.
	Direct     []string    `json:"direct_unit_ids"`
	CallerTier *CallerTier `json:"caller_tier,omitempty"`
	// Variants is set in the variant_hunting stage instead of patch selection.
	Variants *VariantProvenance `json:"variants,omitempty"`
	// Advisory is set when the advisory text, not a patch, selected the units.
	Advisory *AdvisoryProvenance `json:"advisory,omitempty"`
	// AdvisoryShown lists the advisory texts placed in every Hunt context of
	// the run (any stage), by hash.
	AdvisoryShown []string `json:"advisory_shown_sha256,omitempty"`
	Gaps          []string `json:"gaps"`
}

// CallerTierBasis labels the second, weaker intake selection tier.
const CallerTierBasis = "patched-method-caller-class"

// MaxCallerHops bounds how many class boundaries the caller tier walks up
// from a patched method before it gives up.
const MaxCallerHops = 3

// CallerTier is the second intake selection tier, for fixes that change code
// no entry-to-sink witness path crosses, typically configuration or
// registration (Text4Shell's fix edits which lookups a factory registers). For
// the changed lines the direct tier left unreached, and only when the direct
// tier selected no unit at all, it resolves the enclosing
// build-verified methods and walks their callers up the hash-verified Ariadne
// graph in class hops: a caller in the same class as its callee costs no hop
// (constructor and overload delegation stay one step), a caller in another
// class costs one. Ring k holds the classes first reached at k hops (the
// patched methods' own classes are ring 0 and never select). The tier selects
// the planned units whose entry or witness path crosses a class of the
// nearest ring that selects any unit, up to MaxCallerHops. That is graph
// proximity to the fix, not a patched line on the unit's path; the basis and
// the ring say so wherever the selection is reported.
type CallerTier struct {
	Basis          string          `json:"basis"`
	MaxHops        int             `json:"max_hops"`
	PatchedMethods []PatchedMethod `json:"patched_methods"`
	Rings          []CallerRing    `json:"rings"`
	SelectedHops   int             `json:"selected_hops,omitempty"`
	Selected       []string        `json:"selected_unit_ids"`
	Unresolved     []PatchLines    `json:"unresolved,omitempty"`
	Gaps           []string        `json:"gaps,omitempty"`
}

// PatchedMethod is a build-verified method enclosing an unreached changed
// line, with its direct callers in the verified graph.
type PatchedMethod struct {
	Method  ariadne.GraphMethod   `json:"method"`
	Path    string                `json:"path"`
	Lines   [][2]int              `json:"changed_lines"`
	Callers []ariadne.GraphMethod `json:"callers"`
}

// CallerRing is the set of classes first reached k class hops up from the
// patched methods, the methods of those classes on the walk, and the planned
// units crossing them.
type CallerRing struct {
	Hops    int      `json:"hops"`
	Classes []string `json:"classes"`
	Methods int      `json:"methods"`
	Units   []string `json:"unit_ids"`
}

// callerGraph returns the method-level reverse call graph; the run uses
// ariadne.MethodCallers on the prepared bundle.
type callerGraph func() (map[ariadne.GraphMethod][]ariadne.GraphMethod, error)

// intakeGraph is what the caller tier reads besides the unit spans: the
// prepared source index, the graph and each planned unit's classes. A nil
// intakeGraph disables the tier.
type intakeGraph struct {
	Index   *sourceindex.Index
	Callers callerGraph
	Classes map[string][]string // unit id → classes of its entry and witness methods
	Methods map[string][]string // unit id → names of its entry and witness methods
	// Entries and Outside serve the advisory selector: each unit's entry
	// method, and the deferred units it may promote by a named method.
	Entries map[string]sourceindex.Method
	Outside map[string]bool
	Paths   map[string]int
}

// PatchLines is a set of pre-fix source lines of one file, as ranges.
type PatchLines struct {
	Path   string   `json:"path"`
	Ranges [][2]int `json:"ranges"`
}

// PatchChangedLines reads a unified diff (git format-patch, git diff or plain
// diff -u) and returns, per changed Java file, the pre-fix lines the patch
// removes or replaces, plus the two lines around each pure insertion. Line
// numbers are those of the original (vulnerable) file, which is what the
// prepared build and Recon spans describe. New and non-Java files are skipped.
func PatchChangedLines(patch []byte) ([]PatchLines, error) {
	byFile := map[string]map[int]bool{}
	var file string
	var old, oldLeft, newLeft int
	inHunk := false
	// removed is true inside a change block that already removed a line, so
	// its added lines replace it rather than being a pure insertion.
	removed := false
	sc := bufio.NewScanner(bytes.NewReader(patch))
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		if inHunk && (oldLeft > 0 || newLeft > 0) {
			switch {
			case strings.HasPrefix(line, " ") || line == "":
				old++
				oldLeft--
				newLeft--
				removed = false
			case strings.HasPrefix(line, "-"):
				if file != "" {
					byFile[file][old] = true
				}
				old++
				oldLeft--
				removed = true
			case strings.HasPrefix(line, "+"):
				if file != "" && !removed {
					if old > 1 {
						byFile[file][old-1] = true
					}
					byFile[file][old] = true
				}
				newLeft--
			case strings.HasPrefix(line, `\`):
			default:
				return nil, fmt.Errorf("malformed hunk line %q", line)
			}
			continue
		}
		inHunk = false
		switch {
		case strings.HasPrefix(line, "--- "):
			file = patchPath(strings.TrimPrefix(line, "--- "))
			if file != "" && strings.HasSuffix(file, ".java") {
				if byFile[file] == nil {
					byFile[file] = map[int]bool{}
				}
			} else {
				file = ""
			}
		case strings.HasPrefix(line, "@@ "):
			o, ol, nl, err := parseHunkHeader(line)
			if err != nil {
				return nil, err
			}
			old, oldLeft, newLeft, inHunk, removed = o, ol, nl, true, false
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if inHunk && (oldLeft > 0 || newLeft > 0) {
		return nil, fmt.Errorf("truncated hunk in patch")
	}
	var out []PatchLines
	for path, lines := range byFile {
		if len(lines) == 0 {
			continue
		}
		nums := make([]int, 0, len(lines))
		for n := range lines {
			nums = append(nums, n)
		}
		out = append(out, PatchLines{Path: path, Ranges: toRanges(nums)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	if len(out) == 0 {
		return nil, fmt.Errorf("patch changes no existing Java source line")
	}
	return out, nil
}

// patchPath strips the a/ prefix and any tab-separated timestamp from a
// "--- " header; /dev/null (a new file) has no pre-fix lines.
func patchPath(s string) string {
	if i := strings.IndexByte(s, '\t'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if s == "/dev/null" {
		return ""
	}
	return strings.TrimPrefix(s, "a/")
}

func parseHunkHeader(line string) (old, oldLen, newLen int, err error) {
	f := strings.Fields(line)
	if len(f) < 3 || !strings.HasPrefix(f[1], "-") || !strings.HasPrefix(f[2], "+") {
		return 0, 0, 0, fmt.Errorf("malformed hunk header %q", line)
	}
	parse := func(s string) (int, int, error) {
		start, n, found := strings.Cut(s[1:], ",")
		a, err := strconv.Atoi(start)
		if err != nil {
			return 0, 0, err
		}
		l := 1
		if found {
			if l, err = strconv.Atoi(n); err != nil {
				return 0, 0, err
			}
		}
		return a, l, nil
	}
	o, ol, err := parse(f[1])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("malformed hunk header %q", line)
	}
	_, nl, err := parse(f[2])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("malformed hunk header %q", line)
	}
	if ol == 0 {
		// A pure insertion: -N,0 names the line after which it goes.
		o++
	}
	return o, ol, nl, nil
}

func toRanges(nums []int) [][2]int {
	sort.Ints(nums)
	var r [][2]int
	for _, n := range nums {
		if n < 1 {
			continue
		}
		if len(r) > 0 && r[len(r)-1][1]+1 >= n {
			r[len(r)-1][1] = n
			continue
		}
		r = append(r, [2]int{n, n})
	}
	return r
}

// selectIntake matches the patch's changed lines to planned unit spans.
func selectIntake(in *Intake, property recon.Property, spans []sast.UnitSpan, g *intakeGraph) ([]string, IntakeProvenance, error) {
	if in.Property != "" {
		p, err := recon.SelectProperty(in.Property)
		if err != nil {
			return nil, IntakeProvenance{}, fmt.Errorf("intake property: %w", err)
		}
		if p.ID != property.ID {
			return nil, IntakeProvenance{}, fmt.Errorf("intake is for property %s, but the Recon run is for %s", p.ID, property.ID)
		}
	}
	switch in.Stage {
	case "", StageConfirmation:
	case StageVariantHunting:
		return selectVariants(in, spans)
	default:
		return nil, IntakeProvenance{}, fmt.Errorf("unknown intake stage %q", in.Stage)
	}
	if in.Patch == nil {
		var ids []string
		for _, sp := range spans {
			ids = append(ids, sp.UnitID)
		}
		u := advisoryUnits{IDs: ids}
		if g != nil {
			u.Classes, u.Methods, u.Entries, u.Outside, u.Paths = g.Classes, g.Methods, g.Entries, g.Outside, g.Paths
		}
		return selectAdvisory(in, u)
	}
	changed, err := PatchChangedLines(in.Patch)
	if err != nil {
		return nil, IntakeProvenance{}, err
	}
	var findings []sast.Finding
	for _, pl := range changed {
		for _, r := range pl.Ranges {
			for n := r[0]; n <= r[1]; n++ {
				findings = append(findings, sast.Finding{Tool: "intake", RuleID: in.CVE, Sink: sast.Loc{Path: pl.Path, Line: n}})
			}
		}
	}
	sel := sast.SelectUnits(findings, spans)
	unreached := map[string][]int{}
	for _, f := range sel.Unreached {
		unreached[f.Sink.Path] = append(unreached[f.Sink.Path], f.Sink.Line)
	}
	prov := IntakeProvenance{
		CVE: in.CVE, Goal: in.Goal, Stage: StageConfirmation,
		PackageSHA: in.PackageSHA, PatchSHA: in.PatchSHA,
		Correspondence: in.Correspondence, CorrespondenceScope: in.CorrespondenceScope,
		ChangedLines: changed, Direct: sel.Units, Gaps: append([]string{}, in.Gaps...),
	}
	if prov.Direct == nil {
		prov.Direct = []string{}
	}
	paths := make([]string, 0, len(unreached))
	for p := range unreached {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		prov.Unreached = append(prov.Unreached, PatchLines{Path: p, Ranges: toRanges(unreached[p])})
	}
	if len(prov.Unreached) > 0 {
		prov.Gaps = append(prov.Gaps, "some patched lines lie on no planned unit's entry or witness path; the fix may guard code this Recon graph does not reach from a public entry, which is a coverage boundary, not evidence of safety")
		// The caller tier is a fallback: when a patched line already lies on
		// a unit's path, those units are the precise selection and graph
		// proximity would only dilute the wave.
		if g != nil && len(prov.Direct) > 0 {
			prov.Gaps = append(prov.Gaps, "the caller tier ("+CallerTierBasis+") did not run because the direct tier selected units; the unreached lines' callers were not followed")
		}
		if g != nil && len(prov.Direct) == 0 {
			tier, err := callerTier(prov.Unreached, g)
			if err != nil {
				return nil, IntakeProvenance{}, err
			}
			prov.CallerTier = tier
		}
	}
	all := map[string]bool{}
	for _, u := range prov.Direct {
		all[u] = true
	}
	if prov.CallerTier != nil {
		for _, u := range prov.CallerTier.Selected {
			all[u] = true
		}
	}
	prov.Selected = sortedKeys(all)
	return prov.Selected, prov, nil
}

// callerTier runs the second selection tier on the lines the direct tier
// left unreached. A line inside no build-verified method (a field or
// annotation change, an unindexed file) stays unresolved.
func callerTier(unreached []PatchLines, g *intakeGraph) (*CallerTier, error) {
	t := &CallerTier{Basis: CallerTierBasis, MaxHops: MaxCallerHops, PatchedMethods: []PatchedMethod{}, Rings: []CallerRing{}, Selected: []string{}}
	byMethod := map[ariadne.GraphMethod]*PatchedMethod{}
	var order []ariadne.GraphMethod
	lines := map[ariadne.GraphMethod][]int{}
	unresolved := map[string][]int{}
	for _, pl := range unreached {
		for _, r := range pl.Ranges {
			for n := r[0]; n <= r[1]; n++ {
				hit := false
				for _, e := range g.Index.Entries {
					if e.Binding != sourceindex.BindingBuildVerified || e.Path == nil || e.LineStart == nil || e.LineEnd == nil {
						continue
					}
					if n < *e.LineStart || n > *e.LineEnd || !sast.SamePath(*e.Path, pl.Path) {
						continue
					}
					hit = true
					m := ariadne.GraphMethod{Class: e.Class, Name: e.Name, Descriptor: e.Descriptor}
					if byMethod[m] == nil {
						byMethod[m] = &PatchedMethod{Method: m, Path: *e.Path, Callers: []ariadne.GraphMethod{}}
						order = append(order, m)
					}
					lines[m] = append(lines[m], n)
				}
				if !hit {
					unresolved[pl.Path] = append(unresolved[pl.Path], n)
				}
			}
		}
	}
	for _, p := range sortedKeys(unresolved) {
		t.Unresolved = append(t.Unresolved, PatchLines{Path: p, Ranges: toRanges(unresolved[p])})
	}
	if len(t.Unresolved) > 0 {
		t.Gaps = append(t.Gaps, "some unreached patched lines lie in no build-verified method (a field, annotation or unindexed change), so the caller tier cannot place them")
	}
	if len(order) == 0 {
		return t, nil
	}
	callers, err := g.Callers()
	if errors.Is(err, ariadne.ErrNoGraphDatasets) {
		t.Gaps = append(t.Gaps, "the prepared Ariadne bundle has no verified graph datasets, so the caller tier found no callers")
		callers, err = nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("intake caller tier: %w", err)
	}
	for _, m := range order {
		pm := byMethod[m]
		pm.Lines = toRanges(lines[m])
		pm.Callers = sortedMethods(callers[m])
		t.PatchedMethods = append(t.PatchedMethods, *pm)
	}
	sort.Slice(t.PatchedMethods, func(i, j int) bool { return methodLess(t.PatchedMethods[i].Method, t.PatchedMethods[j].Method) })

	// 0-1 breadth-first walk up the reverse graph, in class hops.
	dist := map[ariadne.GraphMethod]int{}
	var cur []ariadne.GraphMethod
	for _, m := range order {
		dist[m] = 0
		cur = append(cur, m)
	}
	classHop := map[string]int{}
	for hop := 0; hop <= MaxCallerHops && len(cur) > 0; hop++ {
		// Close the ring over same-class callers (no hop), collecting the
		// cross-class callers as the next ring's frontier.
		var next []ariadne.GraphMethod
		closed := map[ariadne.GraphMethod]bool{}
		for i := 0; i < len(cur); i++ {
			m := cur[i]
			if dist[m] != hop || closed[m] {
				continue // reached more cheaply in an earlier ring, or already closed
			}
			closed[m] = true
			if _, ok := classHop[m.Class]; !ok {
				classHop[m.Class] = hop
			}
			for _, c := range callers[m] {
				cost := hop + 1
				if c.Class == m.Class {
					cost = hop
				}
				if d, ok := dist[c]; (ok && d <= cost) || cost > MaxCallerHops {
					continue
				}
				dist[c] = cost
				if cost == hop {
					cur = append(cur, c)
				} else {
					next = append(next, c)
				}
			}
		}
		if hop > 0 {
			ring := CallerRing{Hops: hop, Classes: []string{}, Units: []string{}}
			classes := map[string]bool{}
			for m := range closed {
				if classHop[m.Class] == hop {
					classes[m.Class] = true
					ring.Methods++
				}
			}
			ring.Classes = sortedKeys(classes)
			for _, unit := range sortedKeys(g.Classes) {
				for _, c := range g.Classes[unit] {
					if classes[c] {
						ring.Units = append(ring.Units, unit)
						break
					}
				}
			}
			t.Rings = append(t.Rings, ring)
			if len(ring.Units) > 0 {
				t.SelectedHops, t.Selected = hop, ring.Units
				break
			}
		}
		cur = next
	}
	switch {
	case len(t.Selected) > 0:
		t.Gaps = append(t.Gaps, fmt.Sprintf("caller-tier units cross a class %d class hop(s) up the call graph from a patched method; that is graph proximity to the fix, weaker than a patched line on the unit's own path", t.SelectedHops))
	case len(t.Rings) == 0:
		t.Gaps = append(t.Gaps, "no patched method has a caller in another class in the verified graph")
	default:
		t.Gaps = append(t.Gaps, fmt.Sprintf("no planned unit crosses a class within %d class hops of a patched method's callers; this Recon graph may not reach the fix from a public entry, which is a coverage boundary, not evidence of safety", MaxCallerHops))
	}
	return t, nil
}

func sortedMethods(ms []ariadne.GraphMethod) []ariadne.GraphMethod {
	out := append([]ariadne.GraphMethod{}, ms...)
	sort.Slice(out, func(i, j int) bool { return methodLess(out[i], out[j]) })
	return out
}

func methodLess(a, b ariadne.GraphMethod) bool {
	if a.Class != b.Class {
		return a.Class < b.Class
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.Descriptor < b.Descriptor
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// selectVariants is the variant_hunting stage (CVE-4): gated on a confirmed
// validation of this intake on this build, it plans the units a variant lead
// (a SARIF finding from a dual-control-validated checker, tekmerion sweep, or
// a Semgrep rule written from the fix) falls inside, minus the confirmed
// candidate's own units. Every finding counts whatever its rule id: the leads
// are specific to this CVE, not catalogue rules. The patch does not select.
func selectVariants(in *Intake, spans []sast.UnitSpan) ([]string, IntakeProvenance, error) {
	c := in.Confirmation
	if in.Goal != "confirm_and_find_variants" {
		return nil, IntakeProvenance{}, fmt.Errorf("intake goal %s has no variant_hunting stage; it needs confirm_and_find_variants", in.Goal)
	}
	if c == nil {
		return nil, IntakeProvenance{}, fmt.Errorf("variant hunting is gated on confirmation: supply the confirmed validation run")
	}
	if c.Label != "confirmed" {
		return nil, IntakeProvenance{}, fmt.Errorf("validation %s labelled candidate %s %q, not confirmed: variant hunting stays closed", c.ValidationRunID, c.CandidateID, c.Label)
	}
	if c.CVE != in.CVE || c.PackageSHA != in.PackageSHA {
		return nil, IntakeProvenance{}, fmt.Errorf("validation %s confirmed intake %s (package %s), not %s (package %s)", c.ValidationRunID, c.CVE, c.PackageSHA, in.CVE, in.PackageSHA)
	}
	if in.PreparedSHA != "" && c.PreparedSHA != in.PreparedSHA {
		return nil, IntakeProvenance{}, fmt.Errorf("the confirmation ran on prepared build %s, but intake inspected %s", c.PreparedSHA, in.PreparedSHA)
	}
	if in.VariantSARIF == nil {
		return nil, IntakeProvenance{}, fmt.Errorf("variant hunting needs variant leads as SARIF (tekmerion sweep or semgrep)")
	}
	findings, err := sast.Parse(in.VariantSARIF)
	if err != nil {
		return nil, IntakeProvenance{}, fmt.Errorf("variant SARIF: %w", err)
	}
	sel := sast.SelectUnits(findings, spans)
	confirmed := map[string]bool{}
	for _, u := range c.ConfirmedUnits {
		confirmed[u] = true
	}
	v := &VariantProvenance{Confirmation: *c, SARIFSHA: hash(in.VariantSARIF), Findings: len(findings), RuleIDs: []string{}, Selected: []string{}, ExcludedConfirmed: []string{}}
	rules := map[string]bool{}
	for _, f := range findings {
		rules[f.RuleID] = true
	}
	v.RuleIDs = sortedKeys(rules)
	for _, u := range sel.Units {
		if confirmed[u] {
			v.ExcludedConfirmed = append(v.ExcludedConfirmed, u)
		} else {
			v.Selected = append(v.Selected, u)
		}
	}
	for _, f := range sel.Unreached {
		v.Unreached = append(v.Unreached, UnreachedFinding{RuleID: f.RuleID, Path: f.Sink.Path, Line: f.Sink.Line})
	}
	prov := IntakeProvenance{
		CVE: in.CVE, Goal: in.Goal, Stage: StageVariantHunting,
		PackageSHA: in.PackageSHA, PatchSHA: in.PatchSHA,
		Correspondence: in.Correspondence, CorrespondenceScope: in.CorrespondenceScope,
		ChangedLines: []PatchLines{}, Selected: v.Selected, Direct: []string{}, Variants: v,
		Gaps: append([]string{}, in.Gaps...),
	}
	prov.Gaps = append(prov.Gaps, "variant units are leads from a checker or rule written from the confirmed finding; each must be hunted, reproduced and validated on its own, and the confirmation does not carry over")
	if c.HuntSelection != "intake" {
		prov.Gaps = append(prov.Gaps, "the confirmed candidate came from a Hunt run not selected by this intake's patch")
	}
	if len(v.Unreached) > 0 {
		prov.Gaps = append(prov.Gaps, fmt.Sprintf("%d variant lead(s) lie on no planned unit's entry or witness path (dormant: a Recon graph boundary, not evidence of safety)", len(v.Unreached)))
	}
	if len(findings) == 0 {
		prov.Gaps = append(prov.Gaps, "the variant SARIF has no findings: the checker found no variant on this build, which bounds this checker, not the codebase")
	}
	return v.Selected, prov, nil
}
