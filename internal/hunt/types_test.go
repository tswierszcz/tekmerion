package hunt

import (
	"encoding/json"
	"fmt"
	"github.com/tswierszcz/tekmerion/internal/harness"
	"reflect"
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
	"github.com/tswierszcz/tekmerion/internal/state"
)

func testContext() Context {
	text := "    Files.write(target, body);"
	citation := recon.Citation{Path: "src/Write.java", SHA: hash([]byte(text)), Start: 20, End: 20}
	method := Method{ID: "write", Method: sourceindex.Method{Class: "fx.Write", Name: "write", Descriptor: "()V", ClassSHA256: hash([]byte("class"))}, InstanceID: "app", Source: citation}
	c := Context{Schema: ContextSchema, Property: "file-confinement", Repository: "example", Unit: state.CoverageSeed{ID: hash([]byte("unit"))}, Entry: recon.Entry{ID: "entry", Source: &citation}, PromptSHA: hash([]byte(promptFor(fcProperty()))), Methods: []Method{method}, Excerpts: []recon.Excerpt{{ID: "e1", Citation: citation, Text: text}}, Declarations: []string{"caller may choose a relative name"}, Gaps: []string{"runtime unexamined"}}
	c.Identity = identity(c)
	return c
}
func candidateFor(c Context, m Method, id string) Candidate {
	fact := recon.Fact{Text: "source-derived hypothesis; authority remains unestablished", Origin: "model_inferred", Citations: []recon.Citation{m.Source}}
	// Tests deliberately supply synthetic hypotheses, not vulnerability decisions.
	anchor, _ := citationText(m.Source, c)
	if len(anchor) > 512 {
		anchor = strings.TrimSpace(strings.Split(anchor, "\n")[0])
	}
	return Candidate{LocalID: id, EntryID: c.Entry.ID, TargetID: m.ID, MechanismKey: "missing-containment", RootCause: m.Source, Anchor: anchor, Principal: fact, Resource: fact, ControlledInput: fact, Conditions: []recon.Fact{fact}, Invariant: "A configured directory confines file writes", Mechanism: "Test hypothesis of missing containment at the write", Prediction: "A caller-supplied parent component would create a file outside the configured directory if all prerequisites hold", Experiment: "In a disposable directory invoke the original API once with a normal name and once with ../probe; assert paths and collect resulting files", Controls: "Caller validation and documented powerful API semantics have not been ruled out", Counterarguments: "The caller may already have filesystem authority; this requires independent examination"}
}
func resultFor(c Context) Output {
	return Output{Schema: ResultSchema, InputIdentity: c.Identity, Conclusion: "candidates", Reason: "Source-grounded hypothesis awaiting independent validation", Candidates: []Candidate{candidateFor(c, c.Methods[0], "one")}, Gaps: c.Gaps}
}
func cloneOutput(o Output) Output {
	raw, _ := json.Marshal(o)
	var v Output
	_ = json.Unmarshal(raw, &v)
	return v
}
func TestValidateGroundingAndAuthority(t *testing.T) {
	c := testContext()
	good := resultFor(c)
	if err := good.Validate(c); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		change func(*Output)
	}{
		{"stale context", func(o *Output) { o.InputIdentity = "wrong" }},
		{"unknown target", func(o *Output) { o.Candidates[0].TargetID = "imaginary" }},
		{"unknown entry", func(o *Output) { o.Candidates[0].EntryID = "imaginary" }},
		{"hallucinated source", func(o *Output) { o.Candidates[0].RootCause.SHA = hash([]byte("wrong")) }},
		{"outside range", func(o *Output) { o.Candidates[0].Principal.Citations[0].End = 999 }},
		{"invented anchor", func(o *Output) { o.Candidates[0].Anchor = "not present" }},
		{"invented authority", func(o *Output) { o.Candidates[0].Principal.Origin = "user_declared" }},
		{"experimental authority", func(o *Output) { o.Candidates[0].Principal.Origin = "experimentally_checked" }},
		{"missing gaps", func(o *Output) { o.Gaps = nil }},
		{"duplicate cause", func(o *Output) { v := o.Candidates[0]; v.LocalID = "two"; o.Candidates = append(o.Candidates, v) }},
		{"confirmation", func(o *Output) { o.Conclusion = "confirmed" }},
		{"no checks", func(o *Output) { o.Conclusion = "no_candidate"; o.Candidates = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := cloneOutput(good)
			tc.change(&o)
			if err := o.Validate(c); err == nil {
				t.Fatal("accepted invalid grounded output")
			}
		})
	}
	raw, _ := MarshalWire(good, c)
	raw = []byte(strings.TrimSuffix(string(raw), "}") + `,"confirmed":true}`)
	if _, err := ParseOutput(raw, c); err == nil {
		t.Fatal("accepted fabricated decision field")
	}
	c.Entry.ID = "different entry"
	c.Identity = identity(c)
	v := good.Candidates[0]
	v.EntryID = c.Entry.ID
	id, _ := fingerprint(c, v, fcProperty())
	original, _ := fingerprint(testContext(), good.Candidates[0], fcProperty())
	if id != original {
		t.Fatal("entry path changed root cause identity")
	}
	v.MechanismKey = "link-resolution"
	different, _ := fingerprint(c, v, fcProperty())
	if different == id {
		t.Fatal("different mechanisms were collapsed")
	}
}
func TestAnchorWordingSharesIdentity(t *testing.T) {
	text := "    void process(String name) {\n      File file = new File(outputDir,  name);\n      copy(in, file);\n      log(name);\n      copy(in, file);\n    }"
	citation := recon.Citation{Path: "src/Unpack.java", SHA: hash([]byte(text)), Start: 10, End: 15}
	c := testContext()
	c.Methods[0].Source = citation
	c.Excerpts = []recon.Excerpt{{ID: "e1", Citation: citation, Text: text}}
	c.Identity = identity(c)
	v := candidateFor(c, c.Methods[0], "one")
	ids := map[string]string{}
	for _, anchor := range []string{"new File(outputDir,  name)", "File file = new File(outputDir,  name);", "file = new"} {
		v.Anchor = anchor
		o := resultFor(c)
		o.Candidates = []Candidate{v}
		if err := o.Validate(c); err != nil {
			t.Fatalf("%q: %v", anchor, err)
		}
		id, canonical := fingerprint(c, v, fcProperty())
		if !strings.Contains(canonical, `"File file = new File(outputDir, name);"`) {
			t.Fatalf("%q: anchor not widened to its normalized line: %s", anchor, canonical)
		}
		ids[id] = anchor
	}
	if len(ids) != 1 {
		t.Fatalf("anchor wording split one root cause: %v", ids)
	}
	v.Anchor = "log(name);"
	if other, _ := fingerprint(c, v, fcProperty()); ids[other] != "" {
		t.Fatal("different statements were collapsed")
	}
	// A two-line anchor widens to both complete lines.
	v.Anchor = "name);\n      copy(in, file);\n      log"
	if _, canonical := fingerprint(c, v, fcProperty()); !strings.Contains(canonical, `"File file = new File(outputDir, name); copy(in, file); log(name);"`) {
		t.Fatalf("multi-line anchor: %s", canonical)
	}
}
func TestAnchorStatement(t *testing.T) {
	cases := []struct{ method, anchor, want string }{
		// Any substring of one statement widens to that statement, whitespace collapsed.
		{"  File f = new File(dir,   name);\n  copy(f);", "new File(dir,", "File f = new File(dir, name);"},
		{"  File f = new File(dir,   name);\n  copy(f);", "f = new File(dir,   name);", "File f = new File(dir, name);"},
		// An anchor spanning lines widens to all of them.
		{"  a();\n  b();\n  c();", "a();\n  b", "a(); b();"},
		// Identical lines elsewhere in the method keep a 1-based ordinal; the
		// anchor itself is unique only through the trailing space.
		{"  write(out); \n  write(out);", "out); ", "write(out);#1"},
		{"  write(out);\n  write(out); ", "out); ", "write(out);#2"},
		// An anchor that is not found is kept as given.
		{"  a();", "missing", "missing"},
	}
	for _, tc := range cases {
		if got := anchorStatement(tc.method, tc.anchor); got != tc.want {
			t.Errorf("anchorStatement(%q, %q) = %q, want %q", tc.method, tc.anchor, got, tc.want)
		}
	}
}
func TestNoCandidateRequiresEntrySourceReview(t *testing.T) {
	c := testContext()
	o := Output{Schema: ResultSchema, InputIdentity: c.Identity, Conclusion: "no_candidate", Reason: "Only the supplied source was examined", Gaps: c.Gaps, Checks: []Check{{Invariant: "confined writes", Method: "source-review", Observation: "No candidate in this bounded excerpt", Citations: []recon.Citation{c.Methods[0].Source}}}}
	if err := o.Validate(c); err != nil {
		t.Fatal(err)
	}
	o.Checks[0].Method = "graph-found"
	if err := o.Validate(c); err == nil {
		t.Fatal("graph was treated as source review")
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
		"output": "top-level keys are exactly " + jsonKeys(t, Output{}) + " and nothing else",
		"check":  "Each check has exactly " + jsonKeys(t, Check{}) + ".",
		// harness and probes are optional candidate fields (OW-6b; O9 probes)
		// described separately, so the required-key sentence lists the keys
		// before them.
		"candidate": "Each candidate has exactly " + jsonKeys(t, Candidate{}) + ". All but harness and probes are required",
		"fact":      "Each fact has exactly text, origin (user_declared or model_inferred), citations.",
		"citation":  "Each citation has exactly excerpt, line_start and line_end:",
	} {
		if !strings.Contains(promptFor(fcProperty()), want) {
			t.Errorf("prompt does not state the %s keys: %q", name, want)
		}
	}
	if k := jsonKeys(t, Candidate{}); !strings.HasSuffix(k, ", harness, probes") {
		t.Errorf("optional harness/probes fields moved in Candidate: %q", k)
	}
	for _, want := range []string{"harness has exactly input, setup and call", "harness has exactly input, setup and call", `{"ref":"dest"}`} {
		if !strings.Contains(promptFor(fcProperty()), want) {
			t.Errorf("prompt lacks harness description %q", want)
		}
	}
	if got := jsonKeys(t, recon.Fact{}); got != "text, origin, citations" {
		t.Errorf("fact keys changed to %q; update the prompt", got)
	}
}
func TestEchoedInputFieldsRejected(t *testing.T) {
	c := testContext()
	raw, err := MarshalWire(resultFor(c), c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseOutput(raw, c); err != nil {
		t.Fatal(err)
	}
	for _, echo := range []string{`"entry_id":"entry"`, `"target_id":"write"`, `"property_id":"file-confinement"`} {
		bad := []byte(strings.TrimSuffix(string(raw), "}") + "," + echo + "}")
		if _, err := ParseOutput(bad, c); err == nil {
			t.Errorf("accepted echoed top-level field %s", echo)
		}
	}
}
func TestOrderByReferencesPutsCalleesFirst(t *testing.T) {
	const outer = "z.ZipUtil"
	file := "ZipUtil.java"
	e := func(class, name, desc string, start, end int) sourceindex.Entry {
		return sourceindex.Entry{Class: class, Name: name, Descriptor: desc, Path: &file, LineStart: &start, LineEnd: &end}
	}
	bodies := map[string]string{
		outer + "#unpack(Ljava/io/InputStream;Ljava/io/File;)V":                      "unpack(is, dir, IDENTITY, null);",
		outer + "#unpack(Ljava/io/InputStream;Ljava/io/File;LNameMapper;LCharset;)V": "log(\"a, b\");\niterate(is, new Unpacker(dir, mapper), charset);",
		outer + "#iterate(Ljava/io/InputStream;LZipEntryCallback;LCharset;)V":        "while (e != null) { action.process(in, e); }\n// iterate( in a comment still counts\nnew ZipEntryCallback() { };",
		outer + "$Unpacker#<init>(Ljava/io/File;LNameMapper;)V":                      "this.dir = dir;",
		outer + "$Unpacker#process(Ljava/io/InputStream;Ljava/util/zip/ZipEntry;)V":  "File f = new File(dir, mapper.map(e.getName()));\ncopy(in, f);",
		outer + "#copy(Ljava/io/InputStream;Ljava/io/File;)V":                        "",
		outer + "$Unwraper#process(Ljava/io/InputStream;Ljava/util/zip/ZipEntry;)V":  "",
		outer + "$7#process(Ljava/io/InputStream;Ljava/util/zip/ZipEntry;)V":         "",
		outer + "$3#process(Ljava/io/InputStream;Ljava/util/zip/ZipEntry;)V":         "",
	}
	entries := []sourceindex.Entry{
		e(outer, "unpack", "(Ljava/io/InputStream;Ljava/io/File;)V", 10, 11),
		e(outer, "unpack", "(Ljava/io/InputStream;Ljava/io/File;LNameMapper;LCharset;)V", 20, 22),
		e(outer, "unpack", "(Ljava/io/File;Ljava/io/File;)V", 30, 31),
		e(outer, "iterate", "(Ljava/io/InputStream;LZipEntryCallback;LCharset;)V", 40, 60),
		e(outer, "iterate", "(Ljava/io/File;LZipEntryCallback;)V", 70, 71),
		e(outer, "copy", "(Ljava/io/InputStream;Ljava/io/File;)V", 80, 81),
		e(outer, "aardvark", "()V", 90, 91),
		e(outer+"$Unpacker", "<init>", "(Ljava/io/File;LNameMapper;)V", 100, 102),
		e(outer+"$Unpacker", "process", "(Ljava/io/InputStream;Ljava/util/zip/ZipEntry;)V", 103, 110),
		e(outer+"$Unwraper", "process", "(Ljava/io/InputStream;Ljava/util/zip/ZipEntry;)V", 120, 125),
		e(outer+"$7", "process", "(Ljava/io/InputStream;Ljava/util/zip/ZipEntry;)V", 200, 205),
		e(outer+"$3", "process", "(Ljava/io/InputStream;Ljava/util/zip/ZipEntry;)V", 50, 55),
	}
	body := func(x sourceindex.Entry) (string, bool) {
		b, ok := bodies[x.Class+"#"+x.Name+x.Descriptor]
		return b, ok
	}
	got := []string{}
	for _, x := range orderByReferences(entries, outer, "unpack", "(Ljava/io/InputStream;Ljava/io/File;)V", body) {
		got = append(got, strings.TrimPrefix(x.Class, outer)+"#"+x.Name+"/"+fmt.Sprint(descriptorArity(x.Descriptor)))
	}
	want := []string{
		"#unpack/2",
		// unpack(is, dir, IDENTITY, null) has four arguments: only that overload
		"#unpack/4",
		// iterate(..., new Unpacker(...), charset): the three-argument iterate and the Unpacker constructor
		"#iterate/3", "$Unpacker#<init>/2",
		// action.process(in, e): only activated classes. Unpacker is already active; $3 becomes
		// active because it is declared inside iterate's lines. $7 and $Unwraper never do.
		// iterate( in a comment adds nothing new.
		"$Unpacker#process/2", "$3#process/2",
		// copy(in, f) from Unpacker.process
		"#copy/2",
		// everything else: entry class first, then nested, by name/descriptor
		"#aardvark/0", "#iterate/2", "#unpack/2",
		"$7#process/2", "$Unwraper#process/2",
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("order\n got %v\nwant %v", got, want)
	}
}
func TestArityHelpers(t *testing.T) {
	for d, want := range map[string]int{"()V": 0, "(I)V": 1, "(Ljava/io/File;[BI)Z": 3, "([[Ljava/lang/String;J)V": 2} {
		if got := descriptorArity(d); got != want {
			t.Errorf("descriptorArity(%s) = %d, want %d", d, got, want)
		}
	}
	for text, want := range map[string]int{"f()": 0, "f( )": 0, "f(a)": 1, "f(a, g(b, c), \"x,y\", ',')": 4, "f(new int[]{1, 2}, m.get(k))": 2, "f(a, b": -1} {
		if got := callArity(text, strings.Index(text, "(")); got != want {
			t.Errorf("callArity(%q) = %d, want %d", text, got, want)
		}
	}
}

// The model once returned counterarguments as an array, and after a broad
// "fields are strings" rule it also flattened facts into strings. The prompt
// must name exactly the string fields and keep facts as objects.
func TestPromptNarrativeFieldsAreStrings(t *testing.T) {
	fields := "invariant, suspected_mechanism, prediction, experiment, existing_controls and counterarguments"
	if !strings.Contains(promptFor(fcProperty()), "Only these six narrative fields are plain JSON strings: "+fields+" (never an array or object") || !strings.Contains(promptFor(fcProperty()), "principal, resource and controlled_input stay fact objects") {
		t.Fatal("prompt does not state that narrative candidate fields are strings")
	}
	types := map[string]bool{}
	ct := reflect.TypeOf(Candidate{})
	for i := 0; i < ct.NumField(); i++ {
		name, _, _ := strings.Cut(ct.Field(i).Tag.Get("json"), ",")
		types[name] = ct.Field(i).Type.Kind() == reflect.String
	}
	for _, f := range strings.Split(strings.ReplaceAll(fields, " and ", ", "), ", ") {
		if !types[f] {
			t.Errorf("candidate field %s is not a string in the schema", f)
		}
	}
}

// TestPromptForbidsUnknownConditions: a condition must be a falsifiable claim
// about the code, and uncertainties must go to counterarguments. A condition
// phrased as "unknown" is refuted once evidence resolves it, which the
// decision rules then mislabel as a rejection (plexus-archiver, 2026-11-30).
func TestPromptForbidsUnknownConditions(t *testing.T) {
	for _, want := range []string{
		"Each condition is a falsifiable claim about the code or its behaviour that must hold for the mechanism",
		"A condition must never state that something is unknown, unexamined, unavailable or not supplied",
		"Unknown controls or authority stay explicit counterarguments, never conditions.",
	} {
		if !strings.Contains(promptFor(fcProperty()), want) {
			t.Errorf("prompt missing conditions rule: %q", want)
		}
	}
	if strings.Contains(promptFor(fcProperty()), "counterarguments/conditions") {
		t.Error("prompt still routes unknowns into conditions")
	}
}

// fcProperty is the file-confinement catalogue property for test assertions.
func fcProperty() recon.Property {
	p, err := recon.SelectProperty("")
	if err != nil {
		panic(err)
	}
	return p
}

func TestExemplarSectionInPrompt(t *testing.T) {
	p, err := recon.SelectProperty("command-execution")
	if err != nil {
		t.Fatal(err)
	}
	prompt := promptFor(p)
	for _, want := range []string{"Illustrative chains", "CVE-2017-1000487", "never citable", "shell-metacharacter"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("hunt prompt missing %q", want)
		}
	}
	// A property with no exemplars adds no section.
	bare := recon.Property{UnitNoun: "thing", MechanismKeys: []string{"other"}}
	if exemplarSection(bare) != "" {
		t.Error("exemplar section rendered without exemplars")
	}
	if PromptRevision != "hunt-17" {
		t.Errorf("prompt revision: %s", PromptRevision)
	}
}

// TestCitationsByExcerptID: Hunt cites saved excerpts by id; ParseOutput
// resolves path and hash, and rejects an unknown id, a range outside that one
// excerpt and a copied path/hash citation.
func TestCitationsByExcerptID(t *testing.T) {
	c := testContext()
	raw, err := MarshalWire(resultFor(c), c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"excerpt":"e1"`) || strings.Contains(string(raw), `"sha256"`) {
		t.Fatalf("wire form still copies hashes: %s", raw)
	}
	o, err := ParseOutput(raw, c)
	if err != nil {
		t.Fatal(err)
	}
	if o.Candidates[0].RootCause != c.Methods[0].Source {
		t.Fatalf("root cause not resolved: %+v", o.Candidates[0].RootCause)
	}
	good := string(raw)
	e := c.Excerpts[0]
	legacy, _ := json.Marshal(resultFor(c))
	for name, bad := range map[string]string{
		"unknown id":    strings.Replace(good, `"excerpt":"e1"`, `"excerpt":"e9"`, 1),
		"outside range": strings.Replace(good, fmt.Sprintf(`"excerpt":"e1","line_end":%d`, e.End), fmt.Sprintf(`"excerpt":"e1","line_end":%d`, e.End+50), 1),
		"copied path":   string(legacy),
	} {
		if bad == good {
			t.Fatalf("%s: mutation did not apply", name)
		}
		if _, err := ParseOutput([]byte(bad), c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	stray := resultFor(c)
	stray.Candidates[0].Principal.Citations = []recon.Citation{{Path: "Other.java", SHA: "sha256:x", Start: 1, End: 2}}
	if _, err := MarshalWire(stray, c); err == nil {
		t.Error("MarshalWire accepted a citation outside every excerpt")
	}
}

// TestCandidateHarnessProposal: a candidate may carry an optional harness
// template; Hunt checks its structure and rejects a malformed one.
func TestCandidateHarnessProposal(t *testing.T) {
	c := testContext()
	good := resultFor(c)
	good.Candidates[0].Harness = &harness.Template{
		Input: "archive-file",
		Setup: harness.Setup{Class: "fx.research.Extractor"},
		Call:  harness.Call{Method: "extract"},
	}
	if err := good.Validate(c); err != nil {
		t.Fatalf("valid harness proposal rejected: %v", err)
	}
	bad := resultFor(c)
	bad.Candidates[0].Harness = &harness.Template{Input: "nonsense", Setup: harness.Setup{Class: "fx.research.Extractor"}, Call: harness.Call{Method: "extract"}}
	if err := bad.Validate(c); err == nil {
		t.Fatal("malformed harness proposal accepted")
	}
	// It round-trips through the wire form and the strict decoder.
	raw, err := MarshalWire(good, c)
	if err != nil {
		t.Fatal(err)
	}
	o, err := ParseOutput(raw, c)
	if err != nil {
		t.Fatal(err)
	}
	if o.Candidates[0].Harness == nil || o.Candidates[0].Harness.Setup.Class != "fx.research.Extractor" {
		t.Fatalf("harness proposal lost in round-trip: %+v", o.Candidates[0].Harness)
	}
	// An empty harness object emitted by a structured-output provider normalizes to nil.
	emptyH := resultFor(c)
	emptyH.Candidates[0].Harness = &harness.Template{}
	if err := emptyH.Validate(c); err != nil {
		t.Fatalf("empty harness object rejected: %v", err)
	}
	if emptyH.Candidates[0].Harness != nil {
		t.Fatalf("empty harness object was not normalized to nil: %+v", emptyH.Candidates[0].Harness)
	}
	// ResponseSchema pins input_identity and entry_id as single-value enums.
	sch := ResponseSchema(fcProperty(), c)
	var doc map[string]any
	if err := json.Unmarshal(sch.Schema, &doc); err != nil {
		t.Fatalf("unmarshal response schema: %v", err)
	}
	props := doc["properties"].(map[string]any)
	idEnum := props["input_identity"].(map[string]any)["enum"].([]any)
	if len(idEnum) != 1 || idEnum[0] != c.Identity {
		t.Fatalf("unexpected input_identity enum: %v", idEnum)
	}
	candProps := props["candidates"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
	entryEnum := candProps["entry_id"].(map[string]any)["enum"].([]any)
	if len(entryEnum) != 1 || entryEnum[0] != c.Entry.ID {
		t.Fatalf("unexpected entry_id enum: %v", entryEnum)
	}
}

// o9Context builds an object-exposure (property-path-reflection) context whose
// candidate carries the probes that oracle requires.
func o9Context(t *testing.T) (Context, Output) {
	t.Helper()
	p, err := recon.SelectProperty("property-path-reflection")
	if err != nil {
		t.Fatal(err)
	}
	text := "        return getNestedProperty(bean, name);"
	cit := recon.Citation{Path: "src/PropertyUtilsBean.java", SHA: hash([]byte(text)), Start: 811, End: 811}
	m := Method{ID: "getProperty", Method: sourceindex.Method{Class: "o.a.c.b.PropertyUtilsBean", Name: "getProperty", Descriptor: "(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/Object;", ClassSHA256: hash([]byte("class"))}, InstanceID: "app", Source: cit}
	c := Context{Schema: ContextSchema, Property: "property-path-reflection", Repository: "example", Unit: state.CoverageSeed{ID: hash([]byte("u"))}, Entry: recon.Entry{ID: "entry", Source: &cit}, PromptSHA: hash([]byte(promptFor(p))), Methods: []Method{m}, Excerpts: []recon.Excerpt{{ID: "e1", Citation: cit, Text: text}}, Declarations: []string{"the property path comes from a less trusted caller"}, Gaps: []string{}}
	c.Identity = identity(c)
	cand := candidateFor(c, m, "one")
	cand.MechanismKey = "class-metadata-exposure"
	cand.Probes = &Probes{Benign: "name", Breakout: "class.classLoader"}
	o := Output{Schema: ResultSchema, InputIdentity: c.Identity, Conclusion: "candidates", Reason: "object-exposure hypothesis", Candidates: []Candidate{cand}, Gaps: c.Gaps}
	return c, o
}

func TestObjectExposureProbes(t *testing.T) {
	c, good := o9Context(t)
	if err := good.Validate(c); err != nil {
		t.Fatalf("valid object-exposure probes rejected: %v", err)
	}
	// Round-trips through the wire form and the strict decoder.
	raw, err := MarshalWire(good, c)
	if err != nil {
		t.Fatal(err)
	}
	o, err := ParseOutput(raw, c)
	if err != nil {
		t.Fatal(err)
	}
	if o.Candidates[0].Probes == nil || o.Candidates[0].Probes.Breakout != "class.classLoader" {
		t.Fatalf("probes lost in round-trip: %+v", o.Candidates[0].Probes)
	}
	// Missing probes on object-exposure is rejected.
	noProbes := cloneOutput(good)
	noProbes.Candidates[0].Probes = nil
	if noProbes.Validate(c) == nil {
		t.Fatal("object-exposure candidate without probes accepted")
	}
	// Identical benign and breakout is rejected.
	same := cloneOutput(good)
	same.Candidates[0].Probes = &Probes{Benign: "class", Breakout: "class"}
	if same.Validate(c) == nil {
		t.Fatal("identical probes accepted")
	}
	// Probes on a non-object-exposure property are rejected.
	fc := testContext()
	withProbes := resultFor(fc)
	withProbes.Candidates[0].Probes = &Probes{Benign: "a", Breakout: "b"}
	if withProbes.Validate(fc) == nil {
		t.Fatal("probes on a non-object-exposure property accepted")
	}
	// ResponseSchema marks probes required for object-exposure.
	sch := ResponseSchema(c.mustProperty(t), c)
	var doc map[string]any
	if err := json.Unmarshal(sch.Schema, &doc); err != nil {
		t.Fatal(err)
	}
	req := doc["properties"].(map[string]any)["candidates"].(map[string]any)["items"].(map[string]any)["required"].([]any)
	found := false
	for _, k := range req {
		found = found || k == "probes"
	}
	if !found {
		t.Fatalf("object-exposure schema does not require probes: %v", req)
	}
}

func (c Context) mustProperty(t *testing.T) recon.Property {
	t.Helper()
	p, err := recon.SelectProperty(c.Property)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
