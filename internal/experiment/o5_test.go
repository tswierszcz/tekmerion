package experiment

import (
	"strings"
	"testing"
)

const m = "tkm0123456789abcdef"

func TestMarkupStructure(t *testing.T) {
	for _, tc := range []struct {
		doc  string
		want int // structural occurrences
	}{
		{"<p>hello " + m + "</p>", 0},
		{"<p>&lt;" + m + "&gt;</p>", 0},
		{"<p title=\"&quot; " + m + "=1\">x</p>", 0},
		{"<p title='\" " + m + "=1'>x</p>", 0},
		{"<!-- <" + m + "> -->", 0},
		{"<script>var a='<" + m + ">';</script>", 0},
		{"<textarea><" + m + "></textarea>", 0},
		{"<" + m + ">", 1},
		{"<p>x</p><" + strings.ToUpper(m) + " a=1>", 1},
		{"</" + m + ">", 1},
		{"<p title=\"x\" " + m + "=1>y</p>", 1},
		{"<p title=x " + m + ">y</p>", 1},
		{"<img src=x " + m + "=alert(1)/>", 1},
		{"<" + m + " " + m + "=1>", 2},
		{"<" + m, 0}, // eof-in-tag: never emitted
		{"a < " + m + " > b", 0},
		{"<script></script><" + m + ">", 1},
		// classic "in select" insertion mode: style is ignored, so its
		// content is markup; script still switches to raw text.
		{"<select><style><" + m + "></style></select>", 1},
		{"<select><option><style><img " + m + "=1></style>", 1},
		{"<select><script><" + m + "></script></select>", 0},
		{"<select></select><style><" + m + "></style>", 0},
		{"<select><select><style><" + m + "></style>", 0}, // nested select closes the first
		{"<select><input><style><" + m + "></style>", 0},  // input closes select
		{"<select><textarea><" + m + "></textarea>", 0},   // textarea closes select, then RCDATA
		{"<select><style></style><textarea><" + m + "></textarea>", 0},
		// Real AntiSamy clean output for CVE-2022-29577's payload with the
		// marker as the smuggled attribute: 1.6.6.1 (DOM, USE_XHTML=false)
		// keeps the input tag inside style, 1.6.7 drops it.
		{"<select>\n  <style>k {\n}\n<input/" + m + "=alert(1)></style>\n</select>", 1},
		{"<select>\n  <style>k {\n}\n</style>\n</select>", 0},
	} {
		got, amb := markupStructure([]byte(tc.doc), m)
		if len(got) != tc.want || len(amb) != 0 {
			t.Errorf("%q: got %v (amb %v), want %d", tc.doc, got, amb, tc.want)
		}
	}
}

func TestLineStructure(t *testing.T) {
	for _, tc := range []struct {
		doc  string
		want int
	}{
		{"INFO user=" + m + " logged in\n", 0},
		{m + " first line\n", 0},
		{"INFO user=x\\r\\n" + m + " forged\n", 0},
		{"INFO user=x\n" + m + " forged\n", 1},
		{"INFO user=x\r" + m + " forged", 1},
		{"INFO user=x\r\n  " + m + ": forged", 1},
		{"Set-Cookie: a=x " + m + "=1", 1},
		{"Location: /x\u0085" + m, 1},
		{"a\n" + m + "\nb\n\t" + m, 2},
	} {
		got, _ := lineStructure([]byte(tc.doc), m)
		if len(got) != tc.want {
			t.Errorf("%q: got %v, want %d", tc.doc, got, tc.want)
		}
	}
}

func TestQueryStructure(t *testing.T) {
	for _, tc := range []struct {
		q          string
		structural bool
		ambiguous  bool
	}{
		{"SELECT * FROM t WHERE name = 'x'' OR " + m + "=" + m + " --'", false, false},
		{"SELECT * FROM t WHERE name = 'x' OR " + m + "=" + m + " --'", true, false},
		{"SELECT * FROM t WHERE name = ?", false, false},
		{"SELECT \"" + m + "\" FROM t", false, false},
		{"SELECT `" + m + "` FROM t", false, false},
		{"SELECT [" + m + "] FROM t", false, false},
		{"SELECT 1 -- " + m, false, false},
		{"SELECT 1 /* " + m + " */", false, false},
		{"SELECT $q$ " + m + " $q$", false, false},
		{"SELECT * FROM t ORDER BY " + m, true, false},
		{"SELECT * FROM t WHERE a = 1 OR " + strings.ToUpper(m) + " = 1", true, false},
		// \' closes the literal under standard SQL but not under backslash
		// escaping: the reading depends on the dialect.
		{"SELECT * FROM t WHERE name = 'x\\' OR " + m + "=1 -- '", false, true},
		// '' keeps it literal under both readings.
		{"SELECT * FROM t WHERE name = 'x\\'' OR " + m + "=1 -- '", false, true},
		{"SELECT * FROM t WHERE name = 'unterminated " + m, false, false},
	} {
		got, amb := queryStructure([]byte(tc.q), m)
		if (len(got) > 0) != tc.structural || (len(amb) > 0) != tc.ambiguous {
			t.Errorf("%q: structural %v ambiguous %v, want %v %v", tc.q, got, amb, tc.structural, tc.ambiguous)
		}
	}
}

func TestFilterStructure(t *testing.T) {
	for _, tc := range []struct {
		f    string
		want int // structural occurrences
	}{
		// The marker as an assertion value holds, whatever it looks like.
		{"(uid=" + m + ")", 0},
		{"(uid=" + m + "=x)", 0},
		{"(&(objectClass=person)(cn=" + m + "*))", 0},
		{"(uid=x\\29\\28" + m + "=\\2a)", 0},
		{"(uid=x(" + m + "=y)", 0},
		// A backslash consumes the next two characters: "\\)(" is not a valid
		// hex escape, so a filter parser rejects it rather than splitting.
		{"(description=a\\)(" + m + "=*)", 0},
		// Breakout: the value closed with ")" and opened a new item.
		{"(uid=x)(" + m + "=*)", 1},
		{"(&(uid=*)(|(" + m + "=*)))", 1},
		{"(&(uid=x)(!(" + m + "~=y)))", 1},
		{"(uid=x)(" + m + ">=1)", 1},
		{"(uid=x)(cn:" + m + ":=y)", 1},
		{"(uid=x)(" + strings.ToUpper(m) + "=*)", 1},
		// Not a filter item: prose, DNs, an attribute section without a type.
		{"cn=" + m + ",dc=example,dc=org", 0},
		{"see (" + m + ") above", 0},
		{"( " + m + "=x)", 0},
		{"(" + m, 0},
	} {
		got, amb := filterStructure([]byte(tc.f), m)
		if len(got) != tc.want || len(amb) != 0 {
			t.Errorf("%q: structural %v ambiguous %v, want %d", tc.f, got, amb, tc.want)
		}
	}
}

func TestXPathStructure(t *testing.T) {
	for _, tc := range []struct {
		q          string
		structural bool
	}{
		// Inside a literal, in either quote style, holds.
		{"//user[name='" + m + "']", false},
		{"//user[name=\"" + m + "' or 1=1\"]", false},
		{"//user[name=concat('x', \"'\", '" + m + "')]", false},
		{"//user[name='x'] (: " + m + " :)", false},
		{"//user[name='x'] (: a (: " + m + " :) b :)", false},
		{"//user[name='unterminated " + m, false},
		// Breakout: the value closed its literal and the marker is a token.
		{"//user[name='x' or " + m + " or 'a'='a']", true},
		{"//user[name='x'] | //" + m, true},
		{"//user[name='x' or count(" + m + ")>0]", true},
		{"//user[name='x' or $" + m + "]", true},
		{"//user[name='x' or " + strings.ToUpper(m) + "-y]", true},
		{"//" + m + "/a", true},
		// A doubled quote keeps the value literal under XPath 2.0+ (one
		// quote) and under XPath 1.0 (two adjacent literals) alike.
		{"//user[name='x'' or " + m + " or ''a']", false},
		{"//user[name=\"x\"\" or " + m + " or \"\"a\"]", false},
	} {
		got, amb := xpathStructure([]byte(tc.q), m)
		if (len(got) > 0) != tc.structural || len(amb) != 0 {
			t.Errorf("%q: structural %v ambiguous %v, want %v", tc.q, got, amb, tc.structural)
		}
	}
}

func TestRedirectTarget(t *testing.T) {
	for _, tc := range []struct {
		doc        string
		structural bool
		ambiguous  bool
	}{
		// Same origin: relative paths, the marker in a path, query or fragment.
		{"Location: /home?next=" + m, false, false},
		{"Location: https://app.example/" + m + "/x", false, false},
		{"Location: https://app.example/?u=https://" + m + ".example", false, false},
		{"Location: " + m + ".example/x", false, false},
		{"Location: /" + m + ".example", false, false},
		{"Location: https://app.example#//" + m, false, false},
		// Not a navigation to a host.
		{"Location: javascript:" + m, false, false},
		{"Location: data:text/html," + m, false, false},
		// Not a Location line.
		{"X-Next: //" + m + ".example", false, false},
		{"see //" + m + ".example", false, false},
		// The marker chose the host.
		{"Location: https://" + m + ".example/", true, false},
		{"location:   http://" + m + ".example:8443/x", true, false},
		{"Location: //" + m + ".example", true, false},
		{"Location: /\\" + m + ".example", true, false},
		{"Location: \\\\" + m + ".example", true, false},
		{"Location: https:///\\" + m + ".example", true, false},
		{"Location: https://app.example@" + m + ".example/", true, false},
		{"Location: /\t/" + m + ".example", true, false},
		{"Location: HTTPS://" + strings.ToUpper(m) + ".EXAMPLE", true, false},
		{"Location: https://%74km" + m[3:] + ".example", true, false},
		{"Location: \x01 //" + m + ".example\r", true, false},
		// "https:host": a host only from a page on another scheme.
		{"Location: https:" + m + ".example", false, true},
	} {
		got, amb := redirectTarget([]byte(tc.doc), m)
		if (len(got) > 0) != tc.structural || (len(amb) > 0) != tc.ambiguous {
			t.Errorf("%q: structural %v ambiguous %v, want %v %v", tc.doc, got, amb, tc.structural, tc.ambiguous)
		}
	}
}

func TestStructuralOracles(t *testing.T) {
	report := `{"schema_version":"tekmerion-harness-result-1","invoked":"org.example.Api#render","exception":""}`
	for _, name := range []string{"markup-structure", "line-structure", "query-structure", "filter-structure", "xpath-structure", "redirect-target"} {
		o, err := selectOracle(name)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := o.Prepare(Case{ID: "c"}, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Args) != 1 || len(plan.Secrets) != 1 || plan.Args[0] != plan.Secrets[0] || !strings.HasPrefix(plan.Args[0], markerPrefix) || len(plan.Args[0]) != len(m) {
			t.Fatalf("%s plan %+v", name, plan)
		}
		if !OracleImplemented(name) {
			t.Fatalf("%s not implemented", name)
		}
	}
	mk := markupStructureOracle
	in := func(out string, files map[string][]byte) OracleInput {
		return OracleInput{Output: []byte(out + "\n" + report + "\n"), Files: files, Secrets: []string{m}, Harness: &HarnessReport{Invoked: "org.example.Api#render"}}
	}
	if v := mk.Evaluate(in("<p>&lt;"+m+"&gt;</p>", nil)); v.Assertion != "held" || len(v.Violations) != 0 {
		t.Fatalf("escaped markup: %+v", v)
	}
	v := mk.Evaluate(in("<p><"+m+"></p>", nil))
	if v.Assertion != "violated" || len(v.Violations) != 1 || !strings.Contains(v.Violations[0], "worker output") {
		t.Fatalf("raw markup: %+v", v)
	}
	// A promoted file is parsed too.
	v = lineStructureOracle.Evaluate(in("ok", map[string][]byte{"/case/app.log": []byte("INFO a\n" + m + " forged\n")}))
	if v.Assertion != "violated" || !strings.Contains(v.Violations[0], "/case/app.log") {
		t.Fatalf("log file: %+v", v)
	}
	// The harness-result line never counts, even when the exception message
	// echoes the payload unescaped.
	echo := `{"schema_version":"tekmerion-harness-result-1","invoked":"org.example.Api#render","exception":"java.lang.IllegalArgumentException: <` + m + `>"}`
	if v := mk.Evaluate(OracleInput{Output: []byte("<p>ok</p>\n" + echo + "\n"), Secrets: []string{m}}); v.Assertion != "held" {
		t.Fatalf("harness line counted: %+v", v)
	}
	// A dialect-dependent query is not evaluated; a truncated capture with
	// no violation is not evaluated; a missing marker is not evaluated.
	if v := queryStructureOracle.Evaluate(in("SELECT 1 FROM t WHERE a = 'x\\' OR "+m+"=1 -- '", nil)); v.Assertion != "not_evaluated" || !strings.Contains(v.HeldReason, "dialect") {
		t.Fatalf("ambiguous query: %+v", v)
	}
	// An LDAP breakout violates; the same value escaped holds.
	if v := filterStructureOracle.Evaluate(in("(&(objectClass=person)(uid=x)("+m+"=*))", nil)); v.Assertion != "violated" || !strings.Contains(v.ViolatedReason, "LDAP") {
		t.Fatalf("ldap breakout: %+v", v)
	}
	if v := filterStructureOracle.Evaluate(in("(&(objectClass=person)(uid=x\\29\\28"+m+"=\\2a))", nil)); v.Assertion != "held" {
		t.Fatalf("ldap escaped: %+v", v)
	}
	// An XPath breakout violates; the same value with doubled quotes holds.
	if v := xpathStructureOracle.Evaluate(in("//user[name='x' or "+m+" or 'a'='a']", nil)); v.Assertion != "violated" || !strings.Contains(v.ViolatedReason, "XPath") {
		t.Fatalf("xpath breakout: %+v", v)
	}
	if v := xpathStructureOracle.Evaluate(in("//user[name='x'' or "+m+" or ''a']", nil)); v.Assertion != "held" {
		t.Fatalf("xpath doubled quotes: %+v", v)
	}
	// A redirect to the marker host violates; a scheme-only one is not
	// evaluated, with the redirect-specific reason.
	if v := redirectTargetOracle.Evaluate(in("Location: //"+m+".example/", nil)); v.Assertion != "violated" || !strings.Contains(v.ViolatedReason, "origin") {
		t.Fatalf("redirect: %+v", v)
	}
	if v := redirectTargetOracle.Evaluate(in("Location: https:"+m+".example", nil)); v.Assertion != "not_evaluated" || !strings.Contains(v.HeldReason, "scheme of the page") {
		t.Fatalf("ambiguous redirect: %+v", v)
	}
	tr := in("<p>ok</p>", nil)
	tr.OutputTruncated = true
	if v := mk.Evaluate(tr); v.Assertion != "not_evaluated" {
		t.Fatalf("truncated: %+v", v)
	}
	if v := mk.Evaluate(OracleInput{Output: []byte("<" + m + ">")}); v.Assertion != "not_evaluated" {
		t.Fatalf("no marker: %+v", v)
	}
}

func TestWithoutHarnessReport(t *testing.T) {
	report := `{"schema_version":"tekmerion-harness-result-1","invoked":"a.B#c","exception":""}`
	if got := string(withoutHarnessReport([]byte("x\ny\n" + report + "\n"))); got != "x\ny\n" {
		t.Fatalf("got %q", got)
	}
	if got := string(withoutHarnessReport([]byte(report))); got != "" {
		t.Fatalf("report only: %q", got)
	}
	if got := string(withoutHarnessReport([]byte("x\n{not json}\n"))); got != "x\n{not json}\n" {
		t.Fatalf("non-report kept: %q", got)
	}
}
