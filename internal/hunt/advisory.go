package hunt

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Advisory-guided intake selection: a confirm_cve intake that carries the
// published advisory text but no corrective patch (a benchmark gives a tool the
// CVE id and its advisory, never the fix). The advisory steers which planned
// units Hunt investigates and is shown to Hunt as untrusted context; it never
// becomes evidence. Experiment and independent validation still decide.

// AdvisoryBasis labels advisory-guided selection wherever it is reported.
const AdvisoryBasis = "advisory-named-code"

// MaxAdvisoryContextBytes bounds the advisory text placed in each Hunt context.
const MaxAdvisoryContextBytes = 16 << 10

// AdvisoryText is one advisory reference as Hunt receives it.
type AdvisoryText struct {
	Name   string
	SHA256 string
	Text   []byte
}

// AdvisoryContext is the advisory as it appears in a Hunt context: the CVE id
// and the reference texts (bounded). It is an untrusted claim about the
// target: it orients the investigation and is never citable.
type AdvisoryContext struct {
	CVE        string   `json:"cve"`
	Text       string   `json:"text"`
	SourceSHAs []string `json:"source_sha256"`
	Truncated  bool     `json:"truncated,omitempty"`
}

// AdvisoryProvenance records how advisory text selected the units.
type AdvisoryProvenance struct {
	Basis      string         `json:"basis"`
	SourceSHAs []string       `json:"source_sha256"`
	Matches    []AdvisoryHit  `json:"matches"`
	Fallback   bool           `json:"fallback_all_planned,omitempty"`
	Terms      int            `json:"identifier_terms"`
	Scores     map[string]int `json:"unit_scores,omitempty"`
}

// AdvisoryHit is one unit and the advisory identifiers that named its code.
type AdvisoryHit struct {
	UnitID  string   `json:"unit_id"`
	Classes []string `json:"classes,omitempty"`
	Methods []string `json:"methods,omitempty"`
}

// advisoryContext joins the advisory texts for the Hunt context, bounded.
func advisoryContext(cve string, docs []AdvisoryText) *AdvisoryContext {
	if len(docs) == 0 {
		return nil
	}
	a := &AdvisoryContext{CVE: cve, SourceSHAs: []string{}}
	var b strings.Builder
	for i, d := range docs {
		if i > 0 {
			b.WriteString("\n\n")
		}
		b.Write(d.Text)
		a.SourceSHAs = append(a.SourceSHAs, d.SHA256)
	}
	text := strings.ToValidUTF8(b.String(), "�")
	if len(text) > MaxAdvisoryContextBytes {
		cut := MaxAdvisoryContextBytes
		for cut > 0 && !utf8Start(text[cut]) {
			cut--
		}
		text, a.Truncated = text[:cut], true
	}
	a.Text = text
	return a
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

var (
	identRE = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`)
	// callRE finds name( and Class.name / Class#name / Class::name forms.
	callRE      = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)
	qualifiedRE = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*(?:\.|#|::)([a-z_$][A-Za-z0-9_$]*)`)
)

// advisoryTerms extracts the identifiers an advisory names. A class matches by
// its simple name (any token). A method name matches only when the text marks
// it as code — followed by "(", qualified as Class.name/Class#name, or written
// in camelCase — so plain English words ("search", "load") never select a
// unit whose method happens to share them.
func advisoryTerms(text string) (tokens map[string]bool, methods map[string]bool) {
	tokens, methods = map[string]bool{}, map[string]bool{}
	for _, t := range identRE.FindAllString(text, -1) {
		tokens[t] = true
		if isCamel(t) {
			methods[t] = true
		}
	}
	for _, m := range callRE.FindAllStringSubmatch(text, -1) {
		methods[m[1]] = true
	}
	for _, m := range qualifiedRE.FindAllStringSubmatch(text, -1) {
		methods[m[1]] = true
	}
	return tokens, methods
}

// isCamel reports a lower-camel identifier: lowercase first rune, an uppercase
// rune later (getIdentity, doGetIdentity).
func isCamel(s string) bool {
	if s == "" || !unicode.IsLower(rune(s[0])) {
		return false
	}
	return strings.IndexFunc(s[1:], unicode.IsUpper) >= 0
}

// simpleName returns a binary class name's simple name: the part after the
// last '.' and, for a nested class, after the last '$' (anonymous classes,
// numeric, never match).
func simpleName(class string) string {
	if i := strings.LastIndexByte(class, '.'); i >= 0 {
		class = class[i+1:]
	}
	if i := strings.LastIndexByte(class, '$'); i >= 0 {
		class = class[i+1:]
	}
	return class
}

// selectAdvisory selects the planned units whose entry or witness-path code the
// advisory names: a class of the unit (entry or witness) whose simple name
// appears in the text, or a method of the unit named as code. Units are scored
// (class 2, method 1) for the report; all units with a match are selected.
// When the advisory names no planned unit's code, every planned unit is
// selected and the fallback is recorded: the advisory then only informs Hunt.
func selectAdvisory(in *Intake, unitIDs []string, classes, methods map[string][]string) ([]string, IntakeProvenance, error) {
	if len(in.Advisory) == 0 {
		return nil, IntakeProvenance{}, fmt.Errorf("intake %s has no patch_file and no saved advisory text: unit selection needs the corrective patch or the advisory", in.CVE)
	}
	var b strings.Builder
	prov := AdvisoryProvenance{Basis: AdvisoryBasis, SourceSHAs: []string{}, Matches: []AdvisoryHit{}, Scores: map[string]int{}}
	for _, d := range in.Advisory {
		b.Write(d.Text)
		b.WriteByte('\n')
		prov.SourceSHAs = append(prov.SourceSHAs, d.SHA256)
	}
	tokens, named := advisoryTerms(b.String())
	prov.Terms = len(tokens)
	ids := append([]string(nil), unitIDs...)
	sort.Strings(ids)
	var selected []string
	for _, id := range ids {
		hit := AdvisoryHit{UnitID: id}
		for _, c := range classes[id] {
			if n := simpleName(c); n != "" && tokens[n] && !anonymous(n) {
				hit.Classes = appendUnique(hit.Classes, n)
			}
		}
		for _, m := range methods[id] {
			if named[m] && !strings.HasPrefix(m, "<") {
				hit.Methods = appendUnique(hit.Methods, m)
			}
		}
		if score := 2*len(hit.Classes) + len(hit.Methods); score > 0 {
			prov.Scores[id] = score
			prov.Matches = append(prov.Matches, hit)
			selected = append(selected, id)
		}
	}
	gaps := append([]string{}, in.Gaps...)
	gaps = append(gaps, "units were selected by code names in the advisory text ("+AdvisoryBasis+"), not by a corrective patch: the advisory is an unverified claim and may name the wrong class, or code no planned unit reaches")
	if len(selected) == 0 {
		prov.Fallback = true
		selected = ids
		gaps = append(gaps, "the advisory names no class or method of any planned unit; every planned unit is selected and the advisory only informs Hunt")
	}
	if selected == nil {
		selected = []string{}
	}
	return selected, IntakeProvenance{
		CVE: in.CVE, Goal: in.Goal, Stage: StageConfirmation,
		PackageSHA: in.PackageSHA, Correspondence: in.Correspondence, CorrespondenceScope: in.CorrespondenceScope,
		ChangedLines: []PatchLines{}, Selected: selected, Direct: selected, Advisory: &prov, Gaps: gaps,
	}, nil
}

func anonymous(n string) bool { return strings.Trim(n, "0123456789") == "" }

func appendUnique(xs []string, x string) []string {
	for _, y := range xs {
		if y == x {
			return xs
		}
	}
	return append(xs, x)
}

// withAdvisory places the advisory in a built Hunt context and re-derives its
// identity, so the advisory text is part of what the model's result is bound to.
func withAdvisory(c *Context, a *AdvisoryContext) {
	c.Advisory = a
	c.Gaps = append(c.Gaps, "the advisory is a published claim about this target, shown to orient the investigation; it is unverified and never evidence")
	if a.Truncated {
		c.Gaps = append(c.Gaps, fmt.Sprintf("advisory text truncated to %d KiB in the Hunt context", MaxAdvisoryContextBytes>>10))
	}
	c.Identity = identity(*c)
}
