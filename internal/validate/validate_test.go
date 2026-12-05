package validate

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/recon"
)

func testContext() Context {
	q := recon.Citation{Path: "fx/A.java", SHA: hash([]byte("a")), Start: 10, End: 20}
	c := Context{Schema: ContextSchema, PromptSHA: hash([]byte(prompt)), CandidateID: "sha256:c", Canonical: "cause", RootCause: q, Anchor: "write",
		Claims:     []Claim{{ID: "o1.principal", Text: "caller"}, {ID: "o1.effect", Text: "file outside"}},
		Static:     []Static{},
		Experiment: ExperimentEvidence{Reproduction: "reproduced", Cases: []CaseEvidence{{ID: "traversal"}}},
		Excerpts:   []recon.Excerpt{{ID: "e1", Kind: "method", Citation: recon.Citation{Path: q.Path, SHA: q.SHA, Start: 5, End: 25}, Text: "..."}},
		Gaps:       []string{"bounded"}, Declarations: []string{}}
	c.Identity = identity(c)
	return c
}

func supportedOutput(c Context) Output {
	o := Output{Schema: ResultSchema, InputIdentity: c.Identity, Decision: "supported", Reason: "test", Controls: []Control{{Text: "no containment", Citations: []recon.Citation{c.RootCause}}}, Unresolved: []string{}, Gaps: c.Gaps}
	for _, cl := range c.Claims {
		o.Claims = append(o.Claims, Assessment{Claim: cl.ID, Status: "supported", Observation: "seen", Citations: []recon.Citation{c.RootCause}, Evidence: []string{"traversal"}})
	}
	return o
}

func clone(o Output) Output {
	raw, _ := json.Marshal(o)
	var v Output
	_ = json.Unmarshal(raw, &v)
	return v
}

func TestOutputValidation(t *testing.T) {
	c := testContext()
	good := supportedOutput(c)
	if err := good.Validate(c); err != nil {
		t.Fatal(err)
	}
	if err := Offline(c).Validate(c); err != nil {
		t.Fatal("offline output invalid: ", err)
	}
	for name, change := range map[string]func(*Output){
		"stale context":      func(o *Output) { o.InputIdentity = "x" },
		"missing claim":      func(o *Output) { o.Claims = o.Claims[:1] },
		"unknown claim":      func(o *Output) { o.Claims[0].Claim = "o1.severity" },
		"repeated claim":     func(o *Output) { o.Claims[1] = o.Claims[0] },
		"uncited support":    func(o *Output) { o.Claims[0].Citations, o.Claims[0].Evidence = nil, nil },
		"invented citation":  func(o *Output) { o.Claims[0].Citations[0].End = 99 },
		"unknown evidence":   func(o *Output) { o.Claims[0].Evidence = []string{"case-imaginary"} },
		"inconsistent":       func(o *Output) { o.Claims[0].Status = "unresolved" },
		"refuted no refute":  func(o *Output) { o.Decision = "refuted" },
		"unresolved no fact": func(o *Output) { o.Decision = "unresolved"; o.Claims[0].Status = "unresolved" },
		"unresolved+refuted": func(o *Output) {
			o.Decision = "unresolved"
			o.Claims[0].Status = "refuted"
			o.Claims[1].Status = "unresolved"
			o.Unresolved = []string{"x"}
		},
		"label from verifier": func(o *Output) { o.Decision = "confirmed" },
		"uncited control":     func(o *Output) { o.Controls[0].Citations = nil },
		"dropped gap":         func(o *Output) { o.Gaps = nil },
	} {
		o := clone(good)
		change(&o)
		if o.Validate(c) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	raw := wireJSON(good, c)
	extra := strings.Replace(string(raw), `"decision":`, `"severity":"high","decision":`, 1)
	if _, err := ParseOutput([]byte(extra), c); err == nil {
		t.Error("extra severity field accepted")
	}
	newCandidate := strings.Replace(string(raw), `"decision":`, `"candidates":[],"decision":`, 1)
	if _, err := ParseOutput([]byte(newCandidate), c); err == nil {
		t.Error("verifier-originated candidate accepted")
	}
}

func TestDecisionRules(t *testing.T) {
	c := testContext()
	sup := supportedOutput(c)
	ref := clone(sup)
	ref.Decision, ref.Claims[0].Status = "refuted", "refuted"
	unr := Offline(c)
	for _, v := range []struct {
		o            Output
		repro, rerun string
		label        string
	}{
		{sup, "reproduced", "reproduced", "confirmed"},
		{sup, "reproduced", "inconclusive", "needs_validation"},
		{sup, "not_reproduced", "not_reproduced", "needs_validation"},
		{sup, "blocked", "reproduced", "needs_validation"},
		{ref, "reproduced", "reproduced", "rejected"},
		{ref, "not_reproduced", "not_reproduced", "rejected"},
		{unr, "reproduced", "reproduced", "needs_validation"},
	} {
		d := Decision{Reproduction: v.repro, Replay: v.rerun}
		decide(&d, Context{}, v.o)
		if d.Label != v.label || d.Rules != Rules || d.Novelty != "undetermined" {
			t.Errorf("%s/%s/%s: got %s", v.o.Decision, v.repro, v.rerun, d.Label)
		}
		if d.Label == "needs_validation" && (len(d.Unresolved) == 0 || d.Defect != "candidate") {
			t.Errorf("needs_validation without exact unresolved facts: %+v", d)
		}
		if d.Label == "rejected" && (len(d.Refuted) == 0 || d.Defect != "rejected") {
			t.Errorf("rejected without refuted claims: %+v", d)
		}
	}
	d := Decision{Reproduction: "reproduced", Replay: "reproduced"}
	decide(&d, Context{}, ref)
	if !strings.Contains(d.Reason, "does not restore a refuted premise") {
		t.Error("rejection despite reproduction not explained")
	}

	// A static_only property cannot be confirmed even when supported and
	// reproduced: it is capped at needs_validation with the missing effect named.
	st := Decision{Reproduction: "reproduced", Replay: "reproduced", EvidenceClass: "static_only"}
	decide(&st, Context{}, sup)
	if st.Label != "needs_validation" || st.Defect != "candidate" {
		t.Fatalf("static_only not capped: %+v", st)
	}
	if !strings.Contains(strings.Join(st.Unresolved, " "), "static_only") {
		t.Errorf("static_only cap did not name the missing observable oracle: %+v", st.Unresolved)
	}
	// An observable property with the same inputs still confirms.
	ob := Decision{Reproduction: "reproduced", Replay: "reproduced", EvidenceClass: "observable"}
	decide(&ob, Context{}, sup)
	if ob.Label != "confirmed" {
		t.Fatalf("observable property should confirm: %+v", ob)
	}
}

// jsonKeys lists the JSON member names of a struct type in declaration order.
func jsonKeys(t *testing.T, v any) string {
	t.Helper()
	typ := reflect.TypeOf(v)
	keys := []string{}
	for i := 0; i < typ.NumField(); i++ {
		keys = append(keys, strings.Split(typ.Field(i).Tag.Get("json"), ",")[0])
	}
	return strings.Join(keys, ", ")
}
func TestPromptListsExactResultKeys(t *testing.T) {
	for name, want := range map[string]string{
		"output":   "top-level keys are exactly " + jsonKeys(t, Output{}) + " and nothing else",
		"control":  "Each control has exactly " + jsonKeys(t, Control{}) + ".",
		"citation": "Each citation has exactly excerpt, line_start and line_end:",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt does not state the %s keys: %q", name, want)
		}
	}
	// Assessment keys are described inline with their meaning; check each name and order.
	if got := jsonKeys(t, Assessment{}); got != "claim, status, observation, citations, evidence" {
		t.Errorf("assessment keys changed to %q; update the prompt", got)
	}
	if !strings.Contains(prompt, "Each assessment has exactly claim (the claim id), status (supported, refuted or unresolved), observation (a string), citations and evidence") {
		t.Error("prompt does not state the assessment keys")
	}
}
func TestEchoedVerifierInputFieldsRejected(t *testing.T) {
	c := testContext()
	raw := wireJSON(supportedOutput(c), c)
	if _, err := ParseOutput(raw, c); err != nil {
		t.Fatal(err)
	}
	for _, echo := range []string{`"candidate_id":"sha256:c"`, `"candidate_canonical":"cause"`, `"repository":"example"`} {
		bad := []byte(strings.TrimSuffix(string(raw), "}") + "," + echo + "}")
		if _, err := ParseOutput(bad, c); err == nil {
			t.Errorf("accepted echoed top-level field %s", echo)
		}
	}
}
func TestPromptPinsClaimIDs(t *testing.T) {
	for _, want := range []string{"copied verbatim from that entry's id", "Never invent, rename, merge or split claim ids", "exactly as many assessments as claims_to_assess has entries"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt lacks claim-id rule %q", want)
		}
	}
	c := testContext()
	o := supportedOutput(c)
	o.Claims = append(o.Claims, Assessment{Claim: "archive_author_chain", Status: "supported", Observation: "extra", Citations: []recon.Citation{c.RootCause}, Evidence: []string{"traversal"}})
	if err := o.Validate(c); err == nil {
		t.Fatal("accepted an invented claim id")
	}
}

// TestDeclaredClaims: a user_declared claim may rest on the declaration when
// nothing contradicts it; the evidence id is refused for any other claim or
// status, and a confirmed decision names the declared premises.
func TestDeclaredClaims(t *testing.T) {
	c := testContext()
	c.Declarations = []string{"caller"}
	c.Claims[0].Origin = "user_declared"
	c.Identity = identity(c)
	good := supportedOutput(c)
	good.Claims[0].Citations, good.Claims[0].Evidence = nil, []string{DeclarationEvidence}
	if err := good.Validate(c); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Output){
		"declaration on inferred claim": func(o *Output) { o.Claims[1].Evidence = []string{DeclarationEvidence} },
		"declaration refutes": func(o *Output) {
			o.Decision, o.Claims[0].Status = "refuted", "refuted"
		},
		"declared claim without evidence": func(o *Output) { o.Claims[0].Evidence = nil },
	} {
		o := clone(good)
		change(&o)
		if o.Validate(c) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	d := Decision{Reproduction: "reproduced", Replay: "reproduced"}
	decide(&d, c, good)
	if d.Label != "confirmed" || len(d.Declared) != 1 || d.Declared[0] != "o1.principal" || !strings.Contains(d.Reason, "o1.principal rest on the user's declared threat model") {
		t.Fatalf("declared premise not named: %+v", d)
	}
	d = Decision{Reproduction: "reproduced", Replay: "reproduced"}
	decide(&d, c, supportedOutput(c))
	if len(d.Declared) != 0 || strings.Contains(d.Reason, "declared threat model") {
		t.Fatalf("cited support reported as declared: %+v", d)
	}
}

// TestCitedRanges uses the excerpt layout from the plexus-archiver pilot,
// where the verifier spanned adjacent excerpts across unsupplied lines.
func TestCitedRanges(t *testing.T) {
	ex := func(a, b int) recon.Excerpt {
		return recon.Excerpt{Kind: "method", Citation: recon.Citation{Path: "A.java", SHA: "sha256:a", Start: a, End: b}}
	}
	c := Context{Excerpts: []recon.Excerpt{ex(128, 135), ex(137, 144), ex(162, 175), ex(175, 179), ex(180, 220)}}
	q := func(a, b int) recon.Citation {
		return recon.Citation{Path: "A.java", SHA: "sha256:a", Start: a, End: b}
	}
	for _, tc := range []struct {
		cite recon.Citation
		ok   bool
	}{
		{q(128, 135), true},  // one excerpt
		{q(130, 133), true},  // inside one excerpt
		{q(162, 220), true},  // overlapping and touching excerpts, every line supplied
		{q(128, 144), false}, // line 136 was never supplied
		{q(137, 179), false}, // lines 145-161 were never supplied
		{q(220, 221), false}, // runs past the last excerpt
		{recon.Citation{Path: "A.java", SHA: "sha256:b", Start: 128, End: 130}, false}, // other file bytes
		{recon.Citation{Path: "A.java", SHA: "a", Start: 128, End: 130}, false},        // sha256: prefix dropped
	} {
		if err := cited(tc.cite, c); (err == nil) != tc.ok {
			t.Errorf("cited(%d-%d %s) = %v, want ok=%v", tc.cite.Start, tc.cite.End, tc.cite.SHA, err, tc.ok)
		}
	}
	if err := cited(recon.Citation{Path: "A.java", SHA: "a", Start: 128, End: 130}, c); err == nil || !strings.Contains(err.Error(), "sha256: prefix") {
		t.Errorf("dropped prefix not explained: %v", err)
	}
	if err := cited(q(128, 144), c); err == nil || !strings.Contains(err.Error(), "line 136 was not supplied") {
		t.Errorf("gap not explained: %v", err)
	}
}

// TestCitationsByExcerptID: the verifier cites an excerpt by id and lines;
// ParseOutput resolves path and hash from the context and rejects an unknown
// id or a range outside that one excerpt.
func TestCitationsByExcerptID(t *testing.T) {
	c := testContext()
	o, err := ParseOutput(wireJSON(supportedOutput(c), c), c)
	if err != nil {
		t.Fatal(err)
	}
	q := o.Claims[0].Citations[0]
	if q.Path != c.Excerpts[0].Path || q.SHA != c.Excerpts[0].SHA {
		t.Fatalf("citation not resolved from excerpt: %+v", q)
	}
	good := string(wireJSON(supportedOutput(c), c))
	for name, bad := range map[string]string{
		"unknown id":  strings.Replace(good, `"excerpt":"e1"`, `"excerpt":"e9"`, 1),
		"copied path": strings.Replace(good, `"excerpt":"e1"`, `"path":"A.java"`, 1),
	} {
		if bad == good {
			t.Fatalf("%s: mutation did not apply", name)
		}
		if _, err := ParseOutput([]byte(bad), c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Excerpt e1 spans lines 5-25.
	if _, err := (wireOutput{Claims: []wireAssessment{{Claim: "x", Citations: []wireCitation{{Excerpt: "e1", Start: 1, End: 30}}}}}).resolve(c); err == nil || !strings.Contains(err.Error(), "outside excerpt range") {
		t.Errorf("range past the excerpt not explained: %v", err)
	}
}

// TestDisqualifiers: rule 5 only narrows a would-be confirmed label. Each
// disqualifier has a fixture; a clean candidate still confirms, and a
// non-confirmed label is never touched.
func TestDisqualifiers(t *testing.T) {
	tc := testContext()
	sup := supportedOutput(tc)
	ref := clone(sup)
	ref.Decision, ref.Claims[0].Status = "refuted", "refuted"
	base := func() Context {
		return Context{RootCause: recon.Citation{Path: "src/main/java/fx/A.java"}, Claims: []Claim{{ID: "o1.effect", Text: "writes a file outside the directory"}}}
	}
	confirm := func(c Context) Decision {
		d := Decision{Reproduction: "reproduced", Replay: "reproduced"}
		decide(&d, c, sup)
		return d
	}
	// A clean candidate confirms.
	if d := confirm(base()); d.Label != "confirmed" || len(d.Disqualifiers) != 0 {
		t.Fatalf("clean candidate not confirmed: %+v", d)
	}
	// Hard disqualifiers reject.
	for name, mutate := range map[string]func(*Context){
		"test location":    func(c *Context) { c.RootCause.Path = "src/test/java/fx/ATest.java" },
		"example location": func(c *Context) { c.RootCause.Path = "examples/demo/Main.java" },
		"no security impact": func(c *Context) {
			c.Claims = append(c.Claims, Claim{ID: "x", Text: "this is informational only and not a vulnerability"})
		},
	} {
		c := base()
		mutate(&c)
		d := confirm(c)
		if d.Label != "rejected" || len(d.Disqualifiers) == 0 {
			t.Errorf("%s: want rejected, got %+v", name, d)
		}
	}
	// Reachability-aware: a reached sink keeps its label despite a test path.
	c := base()
	c.RootCause.Path = "src/test/java/fx/ATest.java"
	c.Static = []Static{{Entry: "fx.A#run", Search: "found"}}
	if d := confirm(c); d.Label != "confirmed" {
		t.Errorf("reached sink in a test path must stay confirmed: %+v", d)
	}
	// Soft disqualifiers cap at needs_validation.
	for name, text := range map[string]string{
		"privilege tautology": "the caller-chosen output file is written, by design",
		"required chaining":   "the write only exploitable if a pre-planted symlink exists",
		"hedging":             "the name might be attacker controlled and it appears to escape",
	} {
		c := base()
		c.Claims = append(c.Claims, Claim{ID: "c", Text: text})
		d := confirm(c)
		if d.Label != "needs_validation" || len(d.Disqualifiers) == 0 {
			t.Errorf("%s: want needs_validation, got %+v", name, d)
		}
	}
	// Negated phrases must not trigger false disqualifications.
	for name, text := range map[string]string{
		"negated by design":           "writing outside the jail is not by design",
		"negated pre-planted":         "escape succeeds without any pre-planted symlink",
		"negated informational only":  "this traversal is not informational only",
		"negated hedges":              "the behaviour is not unclear and it never appears to sanitize",
		"non-word boundary substring": "almighty parser bypasses containment",
	} {
		c := base()
		c.Claims = append(c.Claims, Claim{ID: "c", Text: text})
		if d := confirm(c); d.Label != "confirmed" || len(d.Disqualifiers) != 0 {
			t.Errorf("%s falsely disqualified: %+v", name, d)
		}
	}
	// A disqualifier never upgrades a non-confirmed label.
	rej := Decision{Reproduction: "reproduced", Replay: "reproduced"}
	decide(&rej, base(), ref)
	if rej.Label != "rejected" || len(rej.Disqualifiers) != 0 {
		t.Errorf("disqualifier touched a rejected label: %+v", rej)
	}
}

func TestContradictions(t *testing.T) {
	tc := testContext()
	sup := supportedOutput(tc)
	base := func() Context {
		return Context{RootCause: recon.Citation{Path: "src/main/java/fx/A.java"}, Claims: []Claim{{ID: "o1.effect", Text: "writes a file outside the directory"}},
			Experiment: ExperimentEvidence{Cases: []CaseEvidence{{ID: "traversal", Role: "candidate", Assertion: "violated"}}}}
	}
	run := func(c Context, o Output, repro, replay string) Decision {
		d := Decision{Reproduction: repro, Replay: replay}
		decide(&d, c, o)
		return d
	}
	if d := run(base(), sup, "reproduced", "reproduced"); d.Label != "confirmed" || len(d.Contradictions) != 0 {
		t.Fatalf("consistent axes not confirmed: %+v", d)
	}
	// Narrowing contradictions cap a would-be confirmed label.
	for name, f := range map[string]func(*Context, *Output) (string, string){
		"static unreachable": func(c *Context, o *Output) (string, string) {
			c.Static = []Static{{Entry: "fx.A#a", Search: "not_found"}, {Entry: "fx.B#b", Search: "not_found"}}
			return "reproduced", "reproduced"
		},
		"supported with unresolved": func(c *Context, o *Output) (string, string) {
			o.Unresolved = []string{"whether the name is caller controlled"}
			return "reproduced", "reproduced"
		},
		"held case cited": func(c *Context, o *Output) (string, string) {
			c.Experiment.Cases[0].Assertion = "held"
			return "reproduced", "reproduced"
		},
	} {
		c, o := base(), clone(sup)
		repro, replay := f(&c, &o)
		d := run(c, o, repro, replay)
		if d.Label != "needs_validation" || len(d.Contradictions) == 0 || len(d.Disqualifiers) != len(d.Contradictions) {
			t.Errorf("%s: want needs_validation naming the contradiction, got %+v", name, d)
		}
	}
	// One reached entry is enough: no static contradiction.
	c := base()
	c.Static = []Static{{Entry: "fx.A#a", Search: "not_found"}, {Entry: "fx.B#b", Search: "found"}}
	if d := run(c, sup, "reproduced", "reproduced"); d.Label != "confirmed" || len(d.Contradictions) != 0 {
		t.Errorf("a reached entry must not contradict: %+v", d)
	}
	// Recorded-only contradictions on labels that are not confirmed.
	if d := run(base(), sup, "reproduced", "not_reproduced"); d.Label != "needs_validation" || len(d.Contradictions) != 1 || len(d.Disqualifiers) != 0 {
		t.Errorf("replay divergence: %+v", d)
	}
	ref := clone(sup)
	ref.Decision, ref.Claims[0].Status = "refuted", "refuted"
	if d := run(base(), ref, "reproduced", "reproduced"); d.Label != "rejected" || len(d.Contradictions) != 1 {
		t.Errorf("refuted despite reproduction: %+v", d)
	}
	// Never widens: a refuted candidate with every contradiction stays rejected.
	c = base()
	c.Static = []Static{{Entry: "fx.A#a", Search: "not_found"}}
	if d := run(c, ref, "reproduced", "not_reproduced"); d.Label != "rejected" {
		t.Errorf("contradiction widened a rejected label: %+v", d)
	}
	// O7 (bounded-measurement): individual scaled candidate cases always record
	// per-case assertion "held" while cross-case scaling decides reproduction.
	// Citing those candidate cases must confirm when reproduced, and still
	// contradict when not reproduced.
	o7 := base()
	o7.Experiment.Oracle = "bounded-measurement"
	o7.Experiment.Cases = []CaseEvidence{
		{ID: "scale-60", Role: "candidate", Outcome: "property_held", Assertion: "held"},
		{ID: "scale-120", Role: "candidate", Outcome: "property_held", Assertion: "held"},
		{ID: "scale-240", Role: "candidate", Outcome: "property_held", Assertion: "held"},
	}
	o7Sup := clone(sup)
	o7Sup.Claims[0].Evidence = []string{"scale-60", "scale-120", "scale-240", "reproduction"}
	if d := run(o7, o7Sup, "reproduced", "reproduced"); d.Label != "confirmed" || len(d.Contradictions) != 0 {
		t.Errorf("O7 bounded-measurement should confirm when reproduced: %+v", d)
	}
	if d := run(o7, o7Sup, "not_reproduced", "not_reproduced"); d.Label != "needs_validation" || len(d.Contradictions) == 0 {
		t.Errorf("O7 bounded-measurement must still flag contradiction when not reproduced: %+v", d)
	}
}
