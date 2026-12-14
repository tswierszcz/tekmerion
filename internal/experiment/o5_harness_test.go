package experiment

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/harness"
	"github.com/tswierszcz/tekmerion/internal/sandbox"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
)

func TestSubstituteMarker(t *testing.T) {
	args := []string{"<{{marker}}>", "plain", "{{marker}}={{marker}}"}
	got := substituteMarker(args, "tkm0123456789abcdef")
	want := []string{"<tkm0123456789abcdef>", "plain", "tkm0123456789abcdef=tkm0123456789abcdef"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("substituteMarker = %q, want %q", got, want)
	}
	if args[0] != "<{{marker}}>" {
		t.Fatal("substituteMarker modified the spec's arguments in place")
	}
	if got := substituteMarker(args, ""); strings.Join(got, "|") != strings.Join(args, "|") {
		t.Fatalf("no marker must leave arguments unchanged, got %q", got)
	}
	plan, err := markupStructureOracle.Prepare(Case{ID: "c"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if plan.Marker == "" || plan.Marker != plan.Args[0] {
		t.Fatalf("O5 plan must expose its marker, got %+v", plan)
	}
	for _, o := range []Oracle{filesystemEscapeOracle{}, canaryDisclosureOracle{}, evaluationSentinelOracle{}} {
		p, err := o.Prepare(Case{ID: "c"}, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if p.Marker != "" {
			t.Fatalf("%s must not plant an O5 marker", o.Name())
		}
	}
}

func TestMarkerPlacementValidation(t *testing.T) {
	arg0 := 0
	tmplArg := &harness.Template{Input: "string", Setup: harness.Setup{Class: "fx.Page", Static: true}, Call: harness.Call{Method: "render", Args: []harness.Value{{Arg: &arg0}}}}
	tmplNonce := &harness.Template{Input: "string", Setup: harness.Setup{Class: "fx.Page", Static: true}, Call: harness.Call{Method: "element", Args: []harness.Value{{Ref: "nonce"}}}}
	base := func(prop string, tmpl *harness.Template, candArg string) Spec {
		s := Spec{Schema: SpecSchema, Property: prop, Template: tmpl, HeapMB: 64,
			Limits: sandbox.Limits{WallSeconds: 10, CPUSeconds: 10, MemoryBytes: 256 << 20, Tasks: 64, FileSizeBytes: 1 << 20, OpenFiles: 64, OutputBytes: 1 << 20},
			Cases: []Case{
				{ID: "normal", Role: "normal", Description: "plain text", Args: []string{"hello"}},
				{ID: "cand", Role: "candidate", Description: "tag breakout", Args: []string{candArg}},
			}}
		if tmpl == nil {
			s.HarnessName, s.Harness = "Harness.java", "harness/Harness.java"
		}
		return s
	}
	for name, tc := range map[string]struct {
		spec Spec
		err  string
	}{
		"O5 template with placeholder":     {base("markup-injection-1", tmplArg, "<{{marker}}>"), ""},
		"O5 template without placeholder":  {base("markup-injection-1", tmplArg, "<b>"), "needs {{marker}}"},
		"O5 template passing nonce":        {base("markup-injection-1", tmplNonce, "x"), ""},
		"O5 checked-in harness, no marker": {base("query-injection-1", nil, "x' OR 1=1 --"), ""},
		"placeholder outside O5":           {base("expression-injection-1", nil, "{{marker}}"), "only substituted for the O5"},
		"template reads an argument the cases lack": {func() Spec {
			one := 1
			t := &harness.Template{Input: "string", Setup: harness.Setup{Class: "fx.Page", Static: true}, Call: harness.Call{Method: "render", Args: []harness.Value{{Arg: &one}}}}
			return base("ldap-filter-injection-1", t, "x)({{marker}}=*")
		}(), "reads case argument 1 but the case supplies 1"},
		"marker in an argument the template ignores": {func() Spec {
			s := base("ldap-filter-injection-1", tmplArg, "x")
			for i := range s.Cases {
				s.Cases[i].Args = append(s.Cases[i].Args, "x)({{marker}}=*")
			}
			return s
		}(), "reads no case argument that carries"},
		"placeholder in a non-O5 normal case": {func() Spec {
			s := base("command-execution-1", nil, "x")
			s.Cases[0].Args = []string{"{{marker}}"}
			return s
		}(), "only substituted for the O5"},
	} {
		if err := tc.spec.checkMarkerPlacement(tc.spec.Template); (err == nil) != (tc.err == "") || (err != nil && !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.err)
		}
	}
	// Validate runs the same check for an inline template.
	if err := base("log-and-header-injection-1", tmplArg, "no marker").Validate(); err == nil || !strings.Contains(err.Error(), MarkerPlaceholder) {
		t.Errorf("Validate accepted an O5 template spec without the placeholder: %v", err)
	}
}

// TestGeneratedO5HarnessAgainstRealJava is the W3-2 end-to-end check without a
// sandbox: a harness template (as Hunt proposes it) renders to Java, javac
// compiles the target stub, and the run substitutes the per-case marker into
// the spec's case argument. Under O5a the weak target violates and the
// encoding target holds, for the same template and the same case argument.
func TestGeneratedO5HarnessAgainstRealJava(t *testing.T) {
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not on PATH")
	}
	for name, tc := range map[string]struct {
		body string
		want string
	}{
		"weak": {`return "<p>" + s + "</p>";`, "violated"},
		"safe": {`return "<p>" + s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") + "</p>";`, "held"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			cls := filepath.Join(dir, "cls")
			stub := filepath.Join(dir, "Page.java")
			src := "package fx;\npublic class Page {\n    public static String render(String s) {\n        " + tc.body + "\n    }\n}\n"
			if err := os.WriteFile(stub, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := compileSentinel(stub, cls); err != nil {
				t.Skipf("no Java compiler: %v", err)
			}
			arg0 := 0
			tmpl := harness.Template{Input: "string", Setup: harness.Setup{Class: "fx.Page", Static: true},
				Call: harness.Call{Method: "render", Args: []harness.Value{{Arg: &arg0}}, PrintResult: true}}
			index := &sourceindex.Index{SchemaVersion: sourceindex.Schema, Entries: []sourceindex.Entry{
				{Class: "fx.Page", Name: "render", Descriptor: "(Ljava/lang/String;)Ljava/lang/String;", Binding: sourceindex.BindingBuildVerified},
			}}
			hsrc, _, err := tmpl.Render(index)
			if err != nil {
				t.Fatal(err)
			}
			hpath := filepath.Join(dir, harness.GeneratedHarnessName+".java")
			if err := os.WriteFile(hpath, []byte(hsrc), 0o600); err != nil {
				t.Fatal(err)
			}

			o := markupStructureOracle
			plan, err := o.Prepare(Case{ID: "cand"}, dir)
			if err != nil {
				t.Fatal(err)
			}
			spec := Case{ID: "cand", Role: "candidate", Args: []string{"x</p><{{marker}} id=1>"}}
			argv := append([]string{"-cp", cls, hpath, dir}, substituteMarker(spec.Args, plan.Marker)...)
			argv = append(argv, plan.Args...)
			out, err := exec.Command(java, argv...).CombinedOutput()
			if err != nil {
				t.Fatalf("java: %v\n%s", err, out)
			}
			hr, err := harnessReport(out)
			if err != nil {
				t.Fatalf("harness report: %v\n%s", err, out)
			}
			if v := o.Evaluate(OracleInput{Harness: hr, Output: out, Secrets: plan.Secrets}); v.Assertion != tc.want {
				t.Fatalf("want %s, got %+v\nout=%s", tc.want, v, out)
			}
		})
	}
}
