package experiment

import (
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/sandbox"
)

func TestScriptElementStructure(t *testing.T) {
	const m = "tkm0123456789abcdef"
	cases := []struct {
		name     string
		out      string
		violated bool
	}{
		{"plain JSON", `["hello"]`, false},
		{"markup in a string is data", `["<b>x</b><img src=x>"]`, false},
		{"escaped end tag", `["<\/script><` + m + `>"]`, false},
		// CVE-2020-13973: json-sanitizer before the fix left "<!--" and
		// "<script" in string literals.
		{"comment then script swallows the page end tag", `["<!--<script>"]`, true},
		{"upper case and space", `["<!--<SCRIPT >"]`, true},
		{"after the fix", `["\u003c!--\u003cscript>"]`, false},
		{"comment alone keeps the end tag", `["<!--"]`, false},
		{"script alone keeps the end tag", `["<script>"]`, false},
		{"double escape closed by -->", `["<!--<script>-->"]`, false},
		{"double escape ended by an inner end tag", `["<!--<script></script>"]`, false},
		{"script prefix is not a script tag", `["<!--<scripts>"]`, false},
		{"early end tag then marker element", `["</script><` + m + ` id=1>"]`, true},
		{"early end tag, marker only as text", `["</script>` + m + `"]`, false},
		{"slash end tag form", `["</SCRIPT/><` + m + `>"]`, true},
	}
	for _, c := range cases {
		s, a := scriptElementStructure([]byte(c.out+"\n"), m)
		if len(a) != 0 {
			t.Errorf("%s: unexpected ambiguity %v", c.name, a)
		}
		if got := len(s) > 0; got != c.violated {
			t.Errorf("%s: %q violated=%v, want %v (%v)", c.name, c.out, got, c.violated, s)
		}
	}
}

func TestScriptDataEnd(t *testing.T) {
	for in, want := range map[string]int{
		"x</script>":                       1,
		"x</scriptx>":                      -1,
		"<!--x</script>":                   5,
		"<!--<script>x</script>y":          -1,
		"<!--<script>x</script>y</script>": 23,
		"<!-- -->x</script>":               9,
	} {
		if got := scriptDataEnd(in); got != want {
			t.Errorf("scriptDataEnd(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestSpecMarkupContext(t *testing.T) {
	base := func(prop string) Spec {
		return Spec{Schema: SpecSchema, Property: prop, HarnessFrom: "candidate", HeapMB: 64,
			Limits: sandbox.Limits{WallSeconds: 10, CPUSeconds: 10, MemoryBytes: 256 << 20, Tasks: 64, FileSizeBytes: 1 << 20, OpenFiles: 64, OutputBytes: 1 << 20}, Cases: []Case{{ID: "benign", Role: "normal", Description: "ordinary", Args: []string{"a"}}, {ID: "breakout", Role: "candidate", Description: "breakout", Args: []string{"b"}}}}
	}
	s := base("markup-injection-1")
	s.MarkupContext = MarkupContextScriptElement
	if err := s.Validate(); err != nil {
		t.Fatalf("script-element context on markup-injection rejected: %v", err)
	}
	o, err := s.selectOracle()
	if err != nil {
		t.Fatal(err)
	}
	if so, ok := o.(structuralOracle); !ok || so.parse == nil || so.held != scriptElementOracle.held {
		t.Fatalf("script-element spec must select the script-element oracle, got %#v", o)
	}
	s.MarkupContext = ""
	if o, _ := s.selectOracle(); o.(structuralOracle).held != markupStructureOracle.held {
		t.Fatal("no markup context must select the plain markup-structure oracle")
	}
	s.MarkupContext = "attribute"
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "markup_context") {
		t.Fatalf("unknown markup_context accepted: %v", err)
	}
	l := base("log-and-header-injection-1")
	l.MarkupContext = MarkupContextScriptElement
	if err := l.Validate(); err == nil || !strings.Contains(err.Error(), "markup-structure") {
		t.Fatalf("markup_context on another oracle accepted: %v", err)
	}
}
