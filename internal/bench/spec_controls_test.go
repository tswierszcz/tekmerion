package bench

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

	"github.com/tswierszcz/tekmerion/internal/experiment"
	"github.com/tswierszcz/tekmerion/internal/harness"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
)

func compileJava(t *testing.T, cp []string, outDir string, files ...string) {
	t.Helper()
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	args := []string{"-d", outDir}
	if len(cp) > 0 {
		args = append(args, "-cp", strings.Join(cp, ":"))
	}
	args = append(args, files...)
	var cmd *exec.Cmd
	if javac, err := exec.LookPath("javac"); err == nil {
		cmd = exec.Command(javac, args...)
	} else if java, err := exec.LookPath("java"); err == nil {
		cmd = exec.Command(java, append([]string{"-m", "jdk.compiler/com.sun.tools.javac.Main"}, args...)...)
	} else {
		t.Skip("javac/java not available")
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("javac %v failed: %v\n%s", args, err, out)
	}
}

func renderHarnessFile(t *testing.T, dir string, tmpl harness.Template, class, method, desc string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ix := &sourceindex.Index{
		SchemaVersion: sourceindex.Schema,
		Entries: []sourceindex.Entry{{
			Class:      class,
			Name:       method,
			Descriptor: desc,
			Binding:    sourceindex.BindingBuildVerified,
		}},
	}
	src, _, err := tmpl.Render(ix)
	if err != nil {
		t.Fatalf("render harness for %s#%s: %v", class, method, err)
	}
	path := filepath.Join(dir, harness.GeneratedHarnessName+".java")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestDefaultSpecsRealJavaControls confirms that each PB-3 default spec
// (outbound-request O3, unsafe-deserialization O4, resource-exhaustion O7)
// drives a rendered candidate harness to produce a violation on a weak fixture
// and holds on the corresponding testdata/controls/<property>/ control.
func TestDefaultSpecsRealJavaControls(t *testing.T) {
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not on PATH")
	}

	t.Run("outbound-request/O3", func(t *testing.T) {
		spec, _, err := DefaultExperimentSpec("outbound-request", "")
		if err != nil {
			t.Fatal(err)
		}
		o, err := experiment.OracleFor(spec.Oracle)
		if err != nil {
			t.Fatal(err)
		}
		zero := 0
		dir := t.TempDir()

		weakSrc := filepath.Join(dir, "WeakHttpClient.java")
		weakJava := `import java.net.URI;
import java.net.URLConnection;
public class WeakHttpClient {
    public static String fetch(String rawUrl) throws Exception {
        URLConnection c = URI.create(rawUrl).toURL().openConnection();
        c.setConnectTimeout(1000);
        c.setReadTimeout(1000);
        try (var in = c.getInputStream()) {
            return new String(in.readAllBytes());
        }
    }
}
`
		must(t, os.WriteFile(weakSrc, []byte(weakJava), 0o600))
		ctrlSrc := filepath.Join("..", "..", "testdata", "controls", "outbound-request", "SafeHttpClient.java")

		runTarget := func(name, targetSrc, className string) (benignAssertion, breakoutAssertion string) {
			sub := filepath.Join(dir, name)
			cls := filepath.Join(sub, "cls")
			tmpl := harness.Template{
				Input: "string",
				Setup: harness.Setup{Class: className, Static: true},
				Call:  harness.Call{Method: "fetch", Descriptor: "(Ljava/lang/String;)Ljava/lang/String;", Args: []harness.Value{{Arg: &zero}}},
			}
			if err := spec.CheckTemplate(&tmpl); err != nil {
				t.Fatalf("%s CheckTemplate: %v", name, err)
			}
			hFile := renderHarnessFile(t, sub, tmpl, className, "fetch", "(Ljava/lang/String;)Ljava/lang/String;")
			compileJava(t, nil, cls, targetSrc, hFile)

			for _, c := range spec.Cases {
				caseDir := filepath.Join(sub, c.ID)
				must(t, os.MkdirAll(caseDir, 0o700))
				plan, err := o.Prepare(c, caseDir)
				if err != nil {
					t.Fatal(err)
				}
				logPath := filepath.Join(caseDir, "host-o3.jsonl")
				ctx, cancel := context.WithCancel(context.Background())
				addr, closeFn, err := experiment.StartHostLoopbackListener(ctx, logPath)
				if err != nil {
					cancel()
					t.Fatal(err)
				}
				hostEndpoint := fmt.Sprintf("http://%s/%s", addr, plan.Secrets[0])
				args := experiment.SubstituteEndpoint(c.Args, hostEndpoint)
				argv := append([]string{"-cp", cls, harness.GeneratedHarnessName, caseDir}, args...)
				argv = append(argv, hostEndpoint)
				out, err := exec.Command(java, argv...).CombinedOutput()
				closeFn()
				cancel()
				if err != nil {
					t.Fatalf("%s %s java failed: %v\n%s", name, c.ID, err, out)
				}
				hr, err := experiment.ParseHarnessReport(out)
				if err != nil {
					t.Fatalf("%s %s harness report: %v\n%s", name, c.ID, err, out)
				}
				conns, err := experiment.ReadLoopbackLog(logPath)
				if err != nil {
					t.Fatal(err)
				}
				v := o.Evaluate(experiment.OracleInput{Harness: hr, Output: out, Connections: conns, Secrets: plan.Secrets})
				if c.Role == "normal" {
					benignAssertion = v.Assertion
				} else {
					breakoutAssertion = v.Assertion
				}
			}
			return benignAssertion, breakoutAssertion
		}

		wb, wc := runTarget("weak", weakSrc, "WeakHttpClient")
		if wb != "held" || wc != "violated" {
			t.Fatalf("weak outbound-request: benign=%s breakout=%s, want held/violated", wb, wc)
		}
		sb, sc := runTarget("safe", ctrlSrc, "SafeHttpClient")
		if sb != "held" || sc != "held" {
			t.Fatalf("SafeHttpClient control: benign=%s breakout=%s, want held/held", sb, sc)
		}
	})

	t.Run("unsafe-deserialization/O4", func(t *testing.T) {
		spec, _, err := DefaultExperimentSpec("unsafe-deserialization", "")
		if err != nil {
			t.Fatal(err)
		}
		o, err := experiment.OracleFor(spec.Oracle)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()

		weakSrc := filepath.Join(dir, "WeakDeserializer.java")
		weakJava := `import java.io.InputStream;
import java.io.ObjectInputStream;
public final class WeakDeserializer {
    public static Object deserialize(InputStream in) throws Exception {
        try (ObjectInputStream ois = new ObjectInputStream(in)) {
            return ois.readObject();
        }
    }
}
`
		must(t, os.WriteFile(weakSrc, []byte(weakJava), 0o600))
		ctrlSrc := filepath.Join("..", "..", "testdata", "controls", "unsafe-deserialization", "SafeDeserializer.java")

		runTarget := func(name, targetSrc, className string) (benignAssertion, breakoutAssertion string) {
			sub := filepath.Join(dir, name)
			cls := filepath.Join(sub, "cls")
			tmpl := harness.Template{
				Input: "sentinel-bytes",
				Setup: harness.Setup{Class: className, Static: true},
				Call:  harness.Call{Method: "deserialize", Descriptor: "(Ljava/io/InputStream;)Ljava/lang/Object;", Args: []harness.Value{{Ref: "input"}}},
			}
			if err := spec.CheckTemplate(&tmpl); err != nil {
				t.Fatalf("%s CheckTemplate: %v", name, err)
			}
			hFile := renderHarnessFile(t, sub, tmpl, className, "deserialize", "(Ljava/io/InputStream;)Ljava/lang/Object;")

			for _, c := range spec.Cases {
				caseDir := filepath.Join(sub, c.ID)
				must(t, os.MkdirAll(caseDir, 0o700))
				plan, err := o.Prepare(c, caseDir)
				if err != nil {
					t.Fatal(err)
				}
				sentinelCP := plan.Mounts[0].Host
				compileJava(t, []string{sentinelCP}, cls, targetSrc, hFile)

				argv := append([]string{"-cp", cls + ":" + sentinelCP, harness.GeneratedHarnessName, caseDir}, c.Args...)
				argv = append(argv, plan.Args...)
				out, err := exec.Command(java, argv...).CombinedOutput()
				if err != nil {
					t.Fatalf("%s %s java failed: %v\n%s", name, c.ID, err, out)
				}
				hr, err := experiment.ParseHarnessReport(out)
				if err != nil {
					t.Fatalf("%s %s harness report: %v\n%s", name, c.ID, err, out)
				}
				v := o.Evaluate(experiment.OracleInput{Harness: hr, Output: out, Secrets: plan.Secrets})
				if c.Role == "normal" {
					benignAssertion = v.Assertion
				} else {
					breakoutAssertion = v.Assertion
				}
			}
			return benignAssertion, breakoutAssertion
		}

		wb, wc := runTarget("weak", weakSrc, "WeakDeserializer")
		if wb != "held" || wc != "violated" {
			t.Fatalf("weak unsafe-deserialization: benign=%s breakout=%s, want held/violated", wb, wc)
		}
		sb, sc := runTarget("safe", ctrlSrc, "SafeDeserializer")
		if sb != "held" || sc != "held" {
			t.Fatalf("SafeDeserializer control: benign=%s breakout=%s, want held/held", sb, sc)
		}
	})

	t.Run("resource-exhaustion/O7", func(t *testing.T) {
		spec, _, err := DefaultExperimentSpec("resource-exhaustion", "")
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()

		// Sub-check 1: amplification mode via scaled_int + measure_allocation
		// using the exact default spec scales (1, 2, 4).
		weakAllocSrc := filepath.Join(dir, "WeakAllocator.java")
		must(t, os.WriteFile(weakAllocSrc, []byte(`public class WeakAllocator {
    public static int alloc(int n) {
        byte[] buf = new byte[n];
        return buf.length;
    }
}
`), 0o600))
		safeAllocSrc := filepath.Join(dir, "SafeAllocator.java")
		must(t, os.WriteFile(safeAllocSrc, []byte(`public class SafeAllocator {
    public static int alloc(int n) {
        if (n > 65536) throw new IllegalArgumentException("limit exceeded");
        byte[] buf = new byte[n];
        return buf.length;
    }
}
`), 0o600))

		base := int64(2 << 20) // 2 MiB * scale -> 2, 4, 8 MiB
		runAlloc := func(name, targetSrc, className string) experiment.ScalingVerdict {
			sub := filepath.Join(dir, name)
			cls := filepath.Join(sub, "cls")
			tmpl := harness.Template{
				Input:             "string",
				MeasureAllocation: true,
				Setup:             harness.Setup{Class: className, Static: true},
				Call:              harness.Call{Method: "alloc", Descriptor: "(I)I", Args: []harness.Value{{ScaledInt: &base}}},
			}
			if err := spec.CheckTemplate(&tmpl); err != nil {
				t.Fatalf("%s CheckTemplate: %v", name, err)
			}
			hFile := renderHarnessFile(t, sub, tmpl, className, "alloc", "(I)I")
			compileJava(t, nil, cls, targetSrc, hFile)

			var summaries []experiment.CaseSummary
			for _, c := range spec.Cases {
				caseDir := filepath.Join(sub, c.ID)
				must(t, os.MkdirAll(caseDir, 0o700))
				scale := max(c.Scale, 1)
				argv := append([]string{fmt.Sprintf("-Dtekmerion.scale=%d", scale), "-cp", cls, harness.GeneratedHarnessName, caseDir}, c.Args...)
				out, err := exec.Command(java, argv...).CombinedOutput()
				if err != nil {
					t.Fatalf("%s %s java failed: %v\n%s", name, c.ID, err, out)
				}
				hr, err := experiment.ParseHarnessReport(out)
				if err != nil {
					t.Fatalf("%s %s harness report: %v\n%s", name, c.ID, err, out)
				}
				outcome := "property_held"
				if hr.Exception != "" {
					outcome = "target_exception"
				}
				inBytes := int64(0)
				for _, a := range c.Args {
					inBytes += int64(len(a))
				}
				summaries = append(summaries, experiment.CaseSummary{
					CaseID:    c.ID,
					Role:      c.Role,
					Outcome:   outcome,
					Assertion: "held",
					Metrics: &experiment.CaseMetrics{
						Scale:          c.Scale,
						InputBytes:     inBytes,
						AllocatedBytes: experiment.ParseAllocatedBytes(out),
					},
				})
			}
			return experiment.EvaluateScaling(summaries, experiment.ScalingRule{Mode: "amplification"})
		}

		if sv := runAlloc("weak-alloc", weakAllocSrc, "WeakAllocator"); !sv.Violated {
			t.Fatalf("WeakAllocator should violate O7 amplification: %+v", sv)
		}
		if sv := runAlloc("safe-alloc", safeAllocSrc, "SafeAllocator"); sv.Violated {
			t.Fatalf("SafeAllocator should hold O7 amplification: %+v", sv)
		}

		// Sub-check 2: SafeMatcher negative control from testdata/controls/resource-exhaustion/
		// driven by a scaled_int generated harness holds O7 growth mode.
		ctrlSrc := filepath.Join("..", "..", "testdata", "controls", "resource-exhaustion", "SafeMatcher.java")
		ctrlSub := filepath.Join(dir, "safe-matcher")
		ctrlCls := filepath.Join(ctrlSub, "cls")
		matchBase := int64(1000)
		ctrlTmpl := harness.Template{
			Input: "string",
			Setup: harness.Setup{Class: "SafeMatcher", Static: true},
			Call:  harness.Call{Method: "match", Descriptor: "(I)Z", Args: []harness.Value{{ScaledInt: &matchBase}}},
		}
		if err := spec.CheckTemplate(&ctrlTmpl); err != nil {
			t.Fatalf("SafeMatcher CheckTemplate: %v", err)
		}
		ctrlH := renderHarnessFile(t, ctrlSub, ctrlTmpl, "SafeMatcher", "match", "(I)Z")
		compileJava(t, nil, ctrlCls, ctrlSrc, ctrlH)

		var safeSummaries []experiment.CaseSummary
		for _, c := range spec.Cases {
			caseDir := filepath.Join(ctrlSub, c.ID)
			must(t, os.MkdirAll(caseDir, 0o700))
			scale := max(c.Scale, 1)
			start := time.Now()
			argv := append([]string{"-Dtekmerion.scale=" + strconv.Itoa(scale), "-cp", ctrlCls, harness.GeneratedHarnessName, caseDir}, c.Args...)
			out, err := exec.Command(java, argv...).CombinedOutput()
			dur := max(time.Since(start).Milliseconds(), 1)
			if err != nil {
				t.Fatalf("SafeMatcher %s failed: %v\n%s", c.ID, err, out)
			}
			if _, err := experiment.ParseHarnessReport(out); err != nil {
				t.Fatalf("SafeMatcher %s report: %v\n%s", c.ID, err, out)
			}
			safeSummaries = append(safeSummaries, experiment.CaseSummary{
				CaseID:    c.ID,
				Role:      c.Role,
				Outcome:   "property_held",
				Assertion: "held",
				Metrics:   &experiment.CaseMetrics{Scale: c.Scale, DurationMS: dur},
			})
		}
		if sv := experiment.EvaluateScaling(safeSummaries, experiment.ScalingRule{}); sv.Violated {
			t.Fatalf("SafeMatcher control violated O7 growth: %+v", sv)
		}
	})
}
