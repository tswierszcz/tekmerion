package experiment

import "testing"

func TestJSTemplateLiteralStructure(t *testing.T) {
	const m = markerPrefix + "0123456789abcdef"
	for _, c := range []struct {
		name, out string
		violated  bool
	}{
		// jte CVE-2025-23026: the escaper before the fix left ` and $ alone.
		{"backtick ends the literal", "` + " + m + " + `", true},
		{"interpolation", "${" + m + "}", true},
		{"interpolation with nested braces", "${ {a: " + m + "} }", true},
		// After the fix: \` and \$ (javaScriptBlock), \x60 and \x24
		// (javaScriptAttribute).
		{"escaped backtick", "\\` + " + m + " + \\`", false},
		{"escaped dollar", "\\${" + m + "}", false},
		{"hex escapes", "\\x60 + " + m + " + \\x60", false},
		{"plain text", "Hello " + m + " world", false},
		{"dollar without brace", "$" + m, false},
		// Code that keeps the marker inside a string or comment holds.
		{"marker in a code string", "` + '" + m + "' + `", false},
		{"marker in a double-quoted string", "` + \"" + m + "\" + `", false},
		{"marker in a line comment", "` // " + m + "\n`", false},
		{"marker in a block comment", "` /* " + m + " */ `", false},
		{"marker in nested template text", "` + `" + m + "` + `", false},
		{"marker in nested interpolation", "` + `${" + m + "}` + `", true},
		{"back in template text after interpolation", "${1} " + m, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			v, _ := jsTemplateLiteralStructure([]byte(c.out), m)
			if (len(v) > 0) != c.violated {
				t.Fatalf("%q: violations %v, want violated=%v", c.out, v, c.violated)
			}
		})
	}
}

func TestRecordedText(t *testing.T) {
	doc := "tekmerion-recorded writeContent: ` + tkm1\n" +
		"tekmerion-recorded writeContent:  + `\n" +
		"tekmerion-recorded writeContent: line one\n" +
		"line two\n"
	if got := recordedText([]byte(doc)); got != "` + tkm1 + `line one\nline two\n" {
		t.Fatalf("recorded text %q", got)
	}
	if got := recordedText([]byte("plain output")); got != "plain output" {
		t.Fatalf("plain %q", got)
	}
	// A recorder-captured breakout is found through the reconstruction.
	const m = markerPrefix + "fedcba9876543210"
	split := "tekmerion-recorded writeContent: `\ntekmerion-recorded writeContent:  + " + m + " + \ntekmerion-recorded writeContent: `\n"
	if v, _ := jsTemplateLiteralStructure([]byte(split), m); len(v) == 0 {
		t.Fatal("breakout split across recorded chunks not found")
	}
}

func TestSpecJSTemplateLiteralContext(t *testing.T) {
	s := Spec{Oracle: "markup-structure", MarkupContext: MarkupContextJSTemplateLiteral}
	o, err := s.selectOracle()
	if err != nil {
		t.Fatal(err)
	}
	if so, ok := o.(structuralOracle); !ok || so.held != jsTemplateLiteralOracle.held {
		t.Fatalf("oracle %#v", o)
	}
}
