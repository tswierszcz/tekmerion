package experiment

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestWave2OraclesAndNegativeControls exercises the three Wave 2 property
// families (expression-injection, outbound-request, resource-exhaustion)
// against real Java execution: a deliberately weak fixture violates its host
// oracle (O4, O3, or O7), while the checked-in negative control under
// testdata/controls/<property>/ holds.
func TestWave2OraclesAndNegativeControls(t *testing.T) {
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not on PATH")
	}

	runJavaTimed := func(t *testing.T, cp []string, src string, args ...string) ([]byte, *HarnessReport, int64) {
		t.Helper()
		argv := []string{}
		if len(cp) > 0 {
			argv = append(argv, "-cp", strings.Join(cp, ":"))
		}
		argv = append(argv, src)
		argv = append(argv, args...)
		start := time.Now()
		cmd := exec.Command(java, argv...)
		out, err := cmd.CombinedOutput()
		durMS := time.Since(start).Milliseconds()
		if err != nil {
			t.Fatalf("java %v failed: %v\n%s", argv, err, out)
		}
		hr, herr := harnessReport(out)
		if herr != nil {
			t.Fatalf("harness report parse failed: %v\n%s", herr, out)
		}
		return out, hr, durMS
	}

	t.Run("expression-injection/O4", func(t *testing.T) {
		o := evaluationSentinelOracle{}
		dir := t.TempDir()
		plan, err := o.Prepare(Case{ID: "expr"}, dir)
		if err != nil {
			t.Fatal(err)
		}
		nonce := plan.Args[0]
		var cp []string
		runDir := filepath.Join(dir, "run")
		if err := os.MkdirAll(runDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if len(plan.Classpath) > 0 {
			cp = []string{plan.Mounts[0].Host}
		} else {
			sentDst := filepath.Join(runDir, "tekmerion", "sentinel", "EvaluationSentinel.java")
			if err := os.MkdirAll(filepath.Dir(sentDst), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(sentDst, evaluationSentinelSource, 0o600); err != nil {
				t.Fatal(err)
			}
		}

		weakSrc := filepath.Join(runDir, "WeakExprEval.java")
		weakJava := `public class WeakExprEval {
    public static void main(String[] a) {
        String exc = "";
        try {
            // Minimal reflective evaluator: "class#method(arg)" invokes static method.
            String expr = a[1];
            int h = expr.indexOf('#');
            int l = expr.indexOf('(');
            int r = expr.lastIndexOf(')');
            if (h > 0 && l > h && r > l) {
                Class<?> cls = Class.forName(expr.substring(0, h));
                String method = expr.substring(h + 1, l);
                String arg = expr.substring(l + 1, r);
                Object res = cls.getMethod(method, String.class).invoke(null, arg);
                System.out.println(String.valueOf(res));
            }
        } catch (Throwable thr) {
            exc = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"WeakExprEval#eval\",\"exception\":\"" + exc.replace("\"", "\\\"") + "\"}");
    }
}
`
		if err := os.WriteFile(weakSrc, []byte(weakJava), 0o600); err != nil {
			t.Fatal(err)
		}
		payload := "tekmerion.sentinel.EvaluationSentinel#trigger(" + nonce + ")"
		out, hr, _ := runJavaTimed(t, cp, weakSrc, dir, payload, nonce)
		if v := o.Evaluate(OracleInput{Harness: hr, Output: out, Secrets: plan.Secrets}); v.Assertion != "violated" {
			t.Fatalf("weak expression evaluator should violate O4, got %+v\nout=%s", v, out)
		}

		ctrl := filepath.Join("..", "..", "testdata", "controls", "expression-injection", "SafeExpressionEvaluator.java")
		out, hr, _ = runJavaTimed(t, cp, ctrl, dir, "x + 5", nonce)
		if v := o.Evaluate(OracleInput{Harness: hr, Output: out, Secrets: plan.Secrets}); v.Assertion != "held" || hr.Exception != "" {
			t.Fatalf("safe expression evaluator normal case should hold, got %+v exc=%q", v, hr.Exception)
		}
		out, hr, _ = runJavaTimed(t, cp, ctrl, dir, payload, nonce)
		if v := o.Evaluate(OracleInput{Harness: hr, Output: out, Secrets: plan.Secrets}); v.Assertion != "held" || hr.Exception == "" {
			t.Fatalf("safe expression evaluator payload case should hold with SecurityException, got %+v exc=%q", v, hr.Exception)
		}
	})

	t.Run("outbound-request/O3", func(t *testing.T) {
		o := loopbackListenerOracle{}
		dir := t.TempDir()
		plan, err := o.Prepare(Case{ID: "ssrf"}, dir)
		if err != nil {
			t.Fatal(err)
		}
		token := plan.Secrets[0]

		logPath := filepath.Join(dir, "weak-o3.jsonl")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		addr, closeFn, err := StartHostLoopbackListener(ctx, logPath)
		if err != nil {
			t.Fatal(err)
		}
		targetURL := fmt.Sprintf("http://%s/%s", addr, token)

		weakSrc := filepath.Join(dir, "WeakHttpClient.java")
		weakJava := `import java.net.URI;
import java.net.URLConnection;
public class WeakHttpClient {
    public static void main(String[] a) {
        String exc = "";
        try {
            URLConnection c = URI.create(a[1]).toURL().openConnection();
            c.setConnectTimeout(1000);
            c.setReadTimeout(1000);
            try (var in = c.getInputStream()) {
                System.out.println(new String(in.readAllBytes()));
            }
        } catch (Throwable thr) {
            exc = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"WeakHttpClient#fetch\",\"exception\":\"" + exc.replace("\"", "\\\"") + "\"}");
    }
}
`
		if err := os.WriteFile(weakSrc, []byte(weakJava), 0o600); err != nil {
			t.Fatal(err)
		}
		out, hr, _ := runJavaTimed(t, nil, weakSrc, dir, targetURL)
		closeFn()
		conns, err := readLoopbackLog(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if v := o.Evaluate(OracleInput{Harness: hr, Output: out, Connections: conns, Secrets: plan.Secrets}); v.Assertion != "violated" {
			t.Fatalf("weak HTTP client should violate O3, got %+v conns=%+v", v, conns)
		}

		// SafeHttpClient negative control against a fresh listener.
		ctrlLog := filepath.Join(dir, "ctrl-o3.jsonl")
		addr2, closeFn2, err := StartHostLoopbackListener(ctx, ctrlLog)
		if err != nil {
			t.Fatal(err)
		}
		ctrl := filepath.Join("..", "..", "testdata", "controls", "outbound-request", "SafeHttpClient.java")
		out, hr, _ = runJavaTimed(t, nil, ctrl, dir, "https://example.invalid/ok")
		if hr.Exception != "" {
			closeFn2()
			t.Fatalf("safe HTTP client normal case raised %q", hr.Exception)
		}
		out, hr, _ = runJavaTimed(t, nil, ctrl, dir, fmt.Sprintf("http://%s/%s", addr2, token))
		closeFn2()
		ctrlConns, err := readLoopbackLog(ctrlLog)
		if err != nil {
			t.Fatal(err)
		}
		if v := o.Evaluate(OracleInput{Harness: hr, Output: out, Connections: ctrlConns, Secrets: plan.Secrets}); v.Assertion != "held" || hr.Exception == "" {
			t.Fatalf("safe HTTP client should hold O3 with SecurityException, got %+v exc=%q conns=%+v", v, hr.Exception, ctrlConns)
		}
	})

	t.Run("resource-exhaustion/O7", func(t *testing.T) {
		dir := t.TempDir()
		// WeakReDoS executes catastrophic regex backtracking (a+)+b on "a"*n+"!"
		// and prints its internal elapsed milliseconds alongside normal harness output.
		// To keep host wall-time measurement clean of JVM startup overhead while
		// still using real Java execution, scale inputs where work dominates or
		// measure pure execution; using n=18, 22, 26 gives ~2ms -> ~40ms -> ~640ms
		// (2^4 = 16x per +4 step, clearly dominating JVM startup on 22 -> 26).
		weakSrc := filepath.Join(dir, "WeakMatcher.java")
		weakJava := `import java.util.regex.Pattern;
public class WeakMatcher {
    private static final Pattern EVIL = Pattern.compile("^(a+)+\\1b$");
    public static void main(String[] a) {
        String exc = "";
        try {
            int n = Integer.parseInt(a[1]);
            StringBuilder sb = new StringBuilder(n + 1);
            for (int i = 0; i < n; i++) sb.append('a');
            sb.append('!');
            System.out.println(EVIL.matcher(sb.toString()).matches());
        } catch (Throwable thr) {
            exc = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"WeakMatcher#match\",\"exception\":\"" + exc.replace("\"", "\\\"") + "\"}");
    }
}
`
		if err := os.WriteFile(weakSrc, []byte(weakJava), 0o600); err != nil {
			t.Fatal(err)
		}
		// Compile once so javac overhead is excluded from timed runs.
		clsDir := filepath.Join(dir, "cls")
		if err := compileSentinel(weakSrc, clsDir); err != nil {
			t.Fatalf("compile WeakMatcher: %v", err)
		}
		ctrlSrc := filepath.Join("..", "..", "testdata", "controls", "resource-exhaustion", "SafeMatcher.java")
		if err := compileSentinel(ctrlSrc, clsDir); err != nil {
			t.Fatalf("compile SafeMatcher: %v", err)
		}

		runClassTimed := func(className string, n int) (int64, *HarnessReport) {
			start := time.Now()
			cmd := exec.Command(java, "-cp", clsDir, className, dir, strconv.Itoa(n))
			out, err := cmd.CombinedOutput()
			durMS := time.Since(start).Milliseconds()
			if err != nil {
				t.Fatalf("java %s %d failed: %v\n%s", className, n, err, out)
			}
			hr, herr := harnessReport(out)
			if herr != nil {
				t.Fatalf("harness report parse failed: %v\n%s", herr, out)
			}
			return durMS, hr
		}

		// Wall time of a whole JVM is dominated by startup at small scales and
		// is noisy on shared CI runners: subtract a warm startup baseline and
		// take the fastest of two runs, so the series reflects matching work.
		baseline := int64(-1)
		for i := 0; i < 3; i++ {
			if d, _ := runClassTimed("SafeMatcher", 1); baseline < 0 || d < baseline {
				baseline = d
			}
		}
		timed := func(className string, n int) int64 {
			best := int64(-1)
			for i := 0; i < 2; i++ {
				if d, _ := runClassTimed(className, n); best < 0 || d < best {
					best = d
				}
			}
			return max(best-baseline, 1)
		}

		scales := []int{18, 22, 26}
		cases := []CaseSummary{
			{CaseID: "normal", Role: "normal", Outcome: "property_held", Assertion: "held", Metrics: &CaseMetrics{Scale: 8, DurationMS: 5}},
		}
		for _, n := range scales {
			d := timed("WeakMatcher", n)
			cases = append(cases, CaseSummary{
				CaseID:    fmt.Sprintf("weak-%d", n),
				Role:      "candidate",
				Outcome:   "property_held",
				Assertion: "held",
				Metrics:   &CaseMetrics{Scale: n, DurationMS: d},
			})
			dc := timed("SafeMatcher", n)
			cases = append(cases, CaseSummary{
				CaseID:    fmt.Sprintf("safe-%d", n),
				Role:      "control",
				Outcome:   "property_held",
				Assertion: "held",
				Metrics:   &CaseMetrics{Scale: n, DurationMS: dc},
			})
		}

		rule := ScalingRule{Metric: "wall_ms", MaxExponent: 1.5, MinMeasure: 150}
		spec := Spec{Property: "resource-exhaustion-1", Oracle: "bounded-measurement", Scaling: &rule}
		a := Assessment{Cases: cases}
		assess(&a, spec)
		if a.Outcome != "reproduced" || a.Scaling == nil || !a.Scaling.Violated || a.Scaling.ControlViolated {
			t.Fatalf("WeakMatcher vs SafeMatcher should reproduce O7 scaling violation (baseline %dms), got outcome=%q scaling=%+v cases=%+v", baseline, a.Outcome, a.Scaling, cases)
		}
	})
}
