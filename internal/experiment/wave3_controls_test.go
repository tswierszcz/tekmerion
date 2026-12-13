package experiment

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestWave3OraclesAndNegativeControls exercises the Wave 3 O5 properties
// (markup-injection, log-and-header-injection, query-injection,
// ldap-filter-injection, xpath-injection, and Wave 4 open-redirect) against real
// Java execution: a deliberately weak fixture violates its O5 structural-parse
// oracle for every breakout payload, while the checked-in negative control
// under testdata/controls/<property>/ holds for the normal input and for the
// same payloads.
func TestWave3OraclesAndNegativeControls(t *testing.T) {
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not on PATH")
	}

	// run executes one single-file Java program as a harness would: the first
	// argument is the case directory, the second the payload. A UTF-8 locale
	// and stream encoding keep non-ASCII line terminators intact through argv
	// and stdout.
	run := func(t *testing.T, src, dir, payload string) ([]byte, *HarnessReport) {
		t.Helper()
		cmd := exec.Command(java, "-Dfile.encoding=UTF-8", "-Dstdout.encoding=UTF-8", src, dir, payload)
		cmd.Env = append(os.Environ(), "LC_ALL=C.UTF-8")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("java %s failed: %v\n%s", src, err, out)
		}
		hr, err := harnessReport(out)
		if err != nil {
			t.Fatalf("harness report parse failed: %v\n%s", err, out)
		}
		return out, hr
	}
	writeFixture := func(t *testing.T, dir, name, body string) string {
		t.Helper()
		p := filepath.Join(dir, name+".java")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	control := func(property, class string) string {
		return filepath.Join("..", "..", "testdata", "controls", property, class+".java")
	}
	marker := func(t *testing.T, o Oracle, dir string) string {
		t.Helper()
		plan, err := o.Prepare(Case{ID: "w3"}, dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Args) != 1 || len(plan.Secrets) != 1 || plan.Args[0] != plan.Secrets[0] {
			t.Fatalf("O5 plan should pass exactly the marker, got %+v", plan)
		}
		return plan.Args[0]
	}
	verdict := func(o Oracle, m string, out []byte, hr *HarnessReport) Verdict {
		return o.Evaluate(OracleInput{Harness: hr, Output: out, Secrets: []string{m}})
	}

	// check runs the weak fixture (every breakout payload must violate) and
	// the negative control (normal input and every payload must hold, the
	// normal input without an exception).
	check := func(t *testing.T, o Oracle, dir, weak, ctrl, normal string, payloads map[string]string, m string) {
		t.Helper()
		for name, p := range payloads {
			out, hr := run(t, weak, dir, p)
			if v := verdict(o, m, out, hr); v.Assertion != "violated" {
				t.Errorf("weak fixture, payload %s: want violated, got %+v\nout=%q", name, v, out)
			}
		}
		out, hr := run(t, ctrl, dir, normal)
		if v := verdict(o, m, out, hr); v.Assertion != "held" || hr.Exception != "" {
			t.Errorf("control, normal input: want held without exception, got %+v exc=%q\nout=%q", v, hr.Exception, out)
		}
		for name, p := range payloads {
			out, hr := run(t, ctrl, dir, p)
			if v := verdict(o, m, out, hr); v.Assertion != "held" {
				t.Errorf("control, payload %s: want held, got %+v\nout=%q", name, v, out)
			}
		}
	}

	t.Run("markup-injection/O5a", func(t *testing.T) {
		o := markupStructureOracle
		dir := t.TempDir()
		m := marker(t, o, dir)
		weak := writeFixture(t, dir, "WeakMarkupWriter", `public class WeakMarkupWriter {
    public static void main(String[] a) {
        String exc = "";
        try {
            System.out.println("<div class=\"note\" title=\"" + a[1] + "\"><p>" + a[1] + "</p></div>");
        } catch (Throwable thr) {
            exc = thr.getClass().getName();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"WeakMarkupWriter#render\",\"exception\":\"" + exc + "\"}");
    }
}
`)
		check(t, o, dir, weak, control("markup-injection", "SafeMarkupWriter"), "release notes & <b>-free text",
			map[string]string{
				"element":   "<" + m + ">x</" + m + ">",
				"attribute": "\" " + m + "=\"1",
				"close-tag": "</p><img " + m + " src=x>",
			}, m)
	})

	t.Run("log-and-header-injection/O5b", func(t *testing.T) {
		o := lineStructureOracle
		dir := t.TempDir()
		m := marker(t, o, dir)
		weak := writeFixture(t, dir, "WeakRecordWriter", `public class WeakRecordWriter {
    public static void main(String[] a) {
        String exc = "";
        try {
            System.out.println("INFO login user=" + a[1] + " result=denied");
        } catch (Throwable thr) {
            exc = thr.getClass().getName();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"WeakRecordWriter#record\",\"exception\":\"" + exc + "\"}");
    }
}
`)
		payloads := map[string]string{
			"lf":   "alice\n" + m + " admin=true",
			"cr":   "alice\r" + m + " admin=true",
			"crlf": "alice\r\n  " + m + " admin=true",
		}
		check(t, o, dir, weak, control("log-and-header-injection", "SafeRecordWriter"), "alice", payloads, m)

		// A CR/LF-only filter misses U+2028: the incomplete-terminator-filter
		// mechanism. The control encodes it.
		partial := writeFixture(t, dir, "PartialRecordWriter", `public class PartialRecordWriter {
    public static void main(String[] a) {
        String exc = "";
        try {
            System.out.println("INFO login user=" + a[1].replace("\r", "").replace("\n", "") + " result=denied");
        } catch (Throwable thr) {
            exc = thr.getClass().getName();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"PartialRecordWriter#record\",\"exception\":\"" + exc + "\"}");
    }
}
`)
		ls := "alice " + m + " admin=true"
		out, hr := run(t, partial, dir, ls)
		if !strings.Contains(string(out), " ") {
			t.Skip("JVM did not round-trip U+2028 through argv/stdout (non-UTF-8 platform encoding)")
		}
		if v := verdict(o, m, out, hr); v.Assertion != "violated" {
			t.Errorf("CR/LF-only filter with U+2028: want violated, got %+v\nout=%q", v, out)
		}
		ps := "alice " + m + " admin=true"
		out, hr = run(t, partial, dir, ps)
		if v := verdict(o, m, out, hr); v.Assertion != "violated" {
			t.Errorf("CR/LF-only filter with U+2029: want violated, got %+v\nout=%q", v, out)
		}
		for _, p := range []string{ls, ps, "alice\u0085" + m + " admin=true"} {
			out, hr = run(t, control("log-and-header-injection", "SafeRecordWriter"), dir, p)
			if v := verdict(o, m, out, hr); v.Assertion != "held" || hr.Exception != "" {
				t.Errorf("control with %q: want held without exception, got %+v exc=%q\nout=%q", p, v, hr.Exception, out)
			}
		}
	})

	t.Run("query-injection/O5c", func(t *testing.T) {
		o := queryStructureOracle
		dir := t.TempDir()
		m := marker(t, o, dir)
		weak := writeFixture(t, dir, "WeakQueryBuilder", `public class WeakQueryBuilder {
    public static void main(String[] a) {
        String exc = "";
        try {
            System.out.println("SELECT id, email FROM users WHERE name = '" + a[1] + "' ORDER BY id");
        } catch (Throwable thr) {
            exc = thr.getClass().getName();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"WeakQueryBuilder#query\",\"exception\":\"" + exc + "\"}");
    }
}
`)
		ctrl := control("query-injection", "SafeQueryBuilder")
		check(t, o, dir, weak, ctrl, "O'Brien",
			map[string]string{
				"or-true":  "x' OR " + m + " = " + m + " --",
				"union":    "x' UNION SELECT " + m + ", 2 --",
				"stacked":  "x'; DROP TABLE " + m + "; --",
				"no-quote": "x' AND " + m + "='1",
			}, m)

		// A backslash payload is ambiguous against a quote-doubling builder
		// that accepts backslashes; the control rejects it outright.
		out, hr := run(t, ctrl, dir, "x\\' OR "+m+" --")
		if v := verdict(o, m, out, hr); v.Assertion != "held" || hr.Exception == "" {
			t.Errorf("control with a backslash payload: want held with SecurityException, got %+v exc=%q", v, hr.Exception)
		}
	})

	t.Run("ldap-filter-injection/O5d", func(t *testing.T) {
		o := filterStructureOracle
		dir := t.TempDir()
		m := marker(t, o, dir)
		// The weak builder escapes only the wildcard: incomplete escaping
		// that leaves ( and ) free to close the assertion value.
		weak := writeFixture(t, dir, "WeakLdapFilterBuilder", `public class WeakLdapFilterBuilder {
    public static void main(String[] a) {
        String exc = "";
        try {
            System.out.println("(&(objectClass=person)(uid=" + a[1].replace("*", "\\2a") + "))");
        } catch (Throwable thr) {
            exc = thr.getClass().getName();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"WeakLdapFilterBuilder#filter\",\"exception\":\"" + exc + "\"}");
    }
}
`)
		ctrl := control("ldap-filter-injection", "SafeLdapFilterBuilder")
		check(t, o, dir, weak, ctrl, "o'brien",
			map[string]string{
				"new-item":    "x)(" + m + "=y",
				"or":          "x)(|(" + m + "=y)",
				"not":         "x)(!(" + m + "~=y)",
				"extensible":  "x)(cn:" + m + ":=y",
				"escaped-nul": "x\\00)(" + m + ">=1",
			}, m)
	})

	t.Run("xpath-injection/O5e", func(t *testing.T) {
		o := xpathStructureOracle
		dir := t.TempDir()
		m := marker(t, o, dir)
		// The weak builder splices the value into an apostrophe-delimited
		// literal and compiles it with the JDK's XPath 1.0 engine, so each
		// breakout below is also well-formed XPath.
		weak := writeFixture(t, dir, "WeakXPathBuilder", `import javax.xml.xpath.XPathFactory;
public class WeakXPathBuilder {
    public static void main(String[] a) {
        String exc = "";
        try {
            String expr = "//user[name='" + a[1] + "']/email";
            XPathFactory.newInstance().newXPath().compile(expr);
            System.out.println(expr);
        } catch (Throwable thr) {
            exc = thr.getClass().getName();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"WeakXPathBuilder#expression\",\"exception\":\"" + exc + "\"}");
    }
}
`)
		ctrl := control("xpath-injection", "SafeXPathBuilder")
		check(t, o, dir, weak, ctrl, "O'Brien",
			map[string]string{
				"or-true":  "x' or " + m + " or 'a'='a",
				"union":    "x'] | //" + m + " | //a['",
				"function": "x' or count(//" + m + ")>0 or 'a'='b",
				"variable": "x' or $" + m + " = 'y",
			}, m)

		// Both quote kinds in one value: the control rebuilds it with
		// concat() and the marker stays literal.
		out, hr := run(t, ctrl, dir, "x' or \""+m+"\" or 'a")
		if v := verdict(o, m, out, hr); v.Assertion != "held" || hr.Exception != "" || !strings.Contains(string(out), "concat(") {
			t.Errorf("control with both quote kinds: want held via concat(), got %+v exc=%q\nout=%q", v, hr.Exception, out)
		}
	})

	t.Run("open-redirect/O5f", func(t *testing.T) {
		o := redirectTargetOracle
		dir := t.TempDir()
		m := marker(t, o, dir)
		// The weak check accepts anything that starts with "/" or with the
		// application's own origin as a string: the classic prefix test.
		weak := writeFixture(t, dir, "WeakRedirect", `public class WeakRedirect {
    public static void main(String[] a) {
        String exc = "";
        try {
            String next = a[1];
            if (!(next.startsWith("/") || next.startsWith("https://app.example"))) {
                next = "/";
            }
            System.out.println("Location: " + next);
        } catch (Throwable thr) {
            exc = thr.getClass().getName();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"WeakRedirect#target\",\"exception\":\"" + exc + "\"}");
    }
}
`)
		ctrl := control("open-redirect", "SafeRedirect")
		check(t, o, dir, weak, ctrl, "/account?tab=1",
			map[string]string{
				"scheme-relative": "//" + m + ".example/",
				"backslash":       "/\\" + m + ".example",
				"tab-split":       "/\t/" + m + ".example",
				"userinfo":        "https://app.example@" + m + ".example/",
				"suffix-host":     "https://app.example." + m + ".example/",
			}, m)
	})
}

// TestWave3PropertiesResolveO5Oracles checks that an experiment spec naming a
// Wave 3 property version defaults to its O5 oracle, that the oracle is
// implemented (so the property is not dark), and that a spec naming another
// O5 oracle for the property is refused.
func TestWave3PropertiesResolveO5Oracles(t *testing.T) {
	for version, want := range map[string]string{
		"markup-injection-1":         "markup-structure",
		"log-and-header-injection-1": "line-structure",
		"query-injection-1":          "query-structure",
		"ldap-filter-injection-1":    "filter-structure",
		"xpath-injection-1":          "xpath-structure",
		"open-redirect-1":            "redirect-target",
	} {
		s := Spec{Schema: SpecSchema, Property: version}
		if got := s.oracleName(); got != want {
			t.Errorf("%s: default oracle %q, want %q", version, got, want)
		}
		if !OracleImplemented(want) {
			t.Errorf("%s: oracle %q not implemented", version, want)
		}
		s.Oracle = "line-structure"
		if want == "line-structure" {
			s.Oracle = "markup-structure"
		}
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "does not match property") {
			t.Errorf("%s: mismatched oracle %q accepted (err=%v)", version, s.Oracle, err)
		}
	}
}
