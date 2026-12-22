package hunt

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/tswierszcz/tekmerion/internal/sourceindex"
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
	Score   int      `json:"score,omitempty"`
	// Promoted marks a unit Recon deferred (outside its bounded context) that
	// the advisory selected by naming one of its methods.
	Promoted bool `json:"outside_recon_context,omitempty"`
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

// Advisory match weights. A method the advisory names as code is far more
// specific than a class name (an advisory names the product's main class in
// passing, "Spark", "Validator"), and the unit whose own entry method is named
// is the most direct target of all.
const (
	advisoryEntryMethod   = 8
	advisoryWitnessMethod = 3
	advisoryEntryClass    = 2
	advisoryWitnessClass  = 1
)

// advisoryUnits is the pool the advisory selector ranks: unit ids, the classes
// and method names of each unit's entry and witness methods, each entry
// method, which units Recon deferred (outside its context) and each unit's
// static call-path length to the property's effect call.
type advisoryUnits struct {
	IDs     []string
	Classes map[string][]string
	Methods map[string][]string
	Entries map[string]sourceindex.Method
	Outside map[string]bool
	Paths   map[string]int
}

// selectAdvisory ranks the units for an advisory-guided confirmation. First
// the units whose entry or witness-path code the advisory names, by how
// directly it names them: the unit's own entry method (8), another method on
// its witness paths (3 each), its entry class (2), another class on its
// witness paths (1 each). A unit Recon deferred (outside its bounded context)
// is taken only when the advisory names one of its methods as code, never for
// a class name alone, and is reported as promoted. Then every remaining planned
// unit, nearest the property's effect call first (Recon's static path length;
// no path last): an advisory that names little or no code must not leave the
// bounded wave to unit-id order. Ties keep planned before deferred, then id.
// When the advisory names no unit's code the fallback is recorded: the
// advisory then only informs Hunt.
func selectAdvisory(in *Intake, u advisoryUnits) ([]string, IntakeProvenance, error) {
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
	ids := append([]string(nil), u.IDs...)
	sort.Strings(ids)
	var matched, rest []string
	for _, id := range ids {
		entry := u.Entries[id]
		hit := AdvisoryHit{UnitID: id, Promoted: u.Outside[id]}
		score := 0
		for _, c := range u.Classes[id] {
			if n := simpleName(c); n != "" && tokens[n] && !anonymous(n) {
				hit.Classes = appendUnique(hit.Classes, n)
				if c == entry.Class {
					score += advisoryEntryClass
				} else {
					score += advisoryWitnessClass
				}
			}
		}
		methodHit := false
		for _, m := range u.Methods[id] {
			if named[m] && !strings.HasPrefix(m, "<") {
				hit.Methods = appendUnique(hit.Methods, m)
				methodHit = true
				if m == entry.Name {
					score += advisoryEntryMethod
				} else {
					score += advisoryWitnessMethod
				}
			}
		}
		if score == 0 || (u.Outside[id] && !methodHit) {
			if !u.Outside[id] {
				rest = append(rest, id)
			}
			continue
		}
		hit.Score = score
		prov.Scores[id] = score
		prov.Matches = append(prov.Matches, hit)
		matched = append(matched, id)
	}
	sort.SliceStable(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if prov.Scores[a] != prov.Scores[b] {
			return prov.Scores[a] > prov.Scores[b]
		}
		return !u.Outside[a] && u.Outside[b]
	})
	sort.SliceStable(prov.Matches, func(i, j int) bool {
		return rankOf(matched, prov.Matches[i].UnitID) < rankOf(matched, prov.Matches[j].UnitID)
	})
	sort.SliceStable(rest, func(i, j int) bool { return pathRank(u.Paths[rest[i]]) < pathRank(u.Paths[rest[j]]) })
	gaps := append([]string{}, in.Gaps...)
	gaps = append(gaps, "units were selected by code names in the advisory text ("+AdvisoryBasis+"), not by a corrective patch: the advisory is an unverified claim and may name the wrong class, or code no planned unit reaches")
	for _, h := range prov.Matches {
		if h.Promoted {
			gaps = append(gaps, "units outside the bounded Recon context were promoted because the advisory names their methods as code; Recon did not assess them")
			break
		}
	}
	if len(rest) > 0 {
		gaps = append(gaps, "after the advisory-named units, the remaining planned units follow by static call-path length to the property's effect call (a ranking signal, not evidence of a flow); a bounded wave may stop before them")
	}
	if len(matched) == 0 {
		prov.Fallback = true
		gaps = append(gaps, "the advisory names no class or method of any planned unit; every planned unit is selected and the advisory only informs Hunt")
	}
	selected := append(append([]string{}, matched...), rest...)
	direct := append([]string{}, matched...)
	if prov.Fallback {
		direct = selected
	}
	return selected, IntakeProvenance{
		CVE: in.CVE, Goal: in.Goal, Stage: StageConfirmation,
		PackageSHA: in.PackageSHA, Correspondence: in.Correspondence, CorrespondenceScope: in.CorrespondenceScope,
		ChangedLines: []PatchLines{}, Selected: selected, Direct: direct, Advisory: &prov, Gaps: gaps,
	}, nil
}

// pathRank orders static call-path lengths: shorter first, no path (0) last.
func pathRank(n int) int {
	if n <= 0 {
		return 1 << 30
	}
	return n
}

func rankOf(xs []string, x string) int {
	for i, y := range xs {
		if y == x {
			return i
		}
	}
	return len(xs)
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
