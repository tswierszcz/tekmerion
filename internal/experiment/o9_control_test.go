package experiment

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestO9OracleAndNegativeControl runs a real vulnerable property-path fixture
// (reaching an enum's class loader, as Commons BeanUtils did before 1.11.0)
// and the checked-in SafeProperties control through the O9 object-exposure
// oracle: the vulnerable resolution violates, every safe resolution holds.
func TestO9OracleAndNegativeControl(t *testing.T) {
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not on PATH")
	}
	work := t.TempDir()
	run := func(t *testing.T, src string, args ...string) ([]byte, *HarnessReport) {
		t.Helper()
		out, err := exec.Command(java, append([]string{src}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("java %s %v failed: %v\n%s", src, args, err, out)
		}
		hr, err := harnessReport(out)
		if err != nil {
			t.Fatalf("harness report parse failed: %v\n%s", err, out)
		}
		return out, hr
	}
	vuln := filepath.Join(work, "VulnProperties.java")
	if err := os.WriteFile(vuln, []byte(vulnPropertyFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"declaringClass", "declaringClass.classLoader"} {
		out, hr := run(t, vuln, path)
		if v := (objectExposureOracle{}).Evaluate(OracleInput{Output: out, Harness: hr}); v.Assertion != "violated" {
			t.Errorf("vuln %s: want violated, got %+v\n%s", path, v, out)
		} else {
			t.Logf("vuln %s: %v", path, v.Violations)
		}
	}
	ctrl := filepath.Join("..", "..", "testdata", "controls", "property-path-reflection", "SafeProperties.java")
	for _, mode := range []string{"name", "nested", "class-attempt"} {
		out, hr := run(t, ctrl, mode)
		if v := (objectExposureOracle{}).Evaluate(OracleInput{Output: out, Harness: hr}); v.Assertion != "held" {
			t.Errorf("control %s: want held, got %+v\n%s", mode, v, out)
		}
	}
}

// vulnPropertyFixture resolves a caller-supplied property path against an enum
// with no allow-list and no class-property suppression, printing the runtime
// type the path reached — the pre-1.11.0 Commons BeanUtils behaviour in
// miniature. "declaredClass" reaches java.lang.Class; "declaredClass.classLoader"
// reaches the class loader.
const vulnPropertyFixture = `import java.lang.reflect.Method;

public class VulnProperties {
    enum Color { RED, GREEN }

    static Object resolve(Object bean, String path) throws Exception {
        Object cur = bean;
        for (String step : path.split("\\.")) {
            String getter = "get" + Character.toUpperCase(step.charAt(0)) + step.substring(1);
            Method m = cur.getClass().getMethod(getter);
            cur = m.invoke(cur);
        }
        return cur;
    }

    public static void main(String[] a) {
        String exc = "";
        try {
            Object res = resolve(Color.RED, a[0]);
            if (res != null) System.out.println(res.getClass().getName());
        } catch (Throwable t) {
            exc = t.getClass().getName() + ": " + t.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"getProperty\",\"exception\":"
            + (exc.isEmpty() ? "null" : "\"" + exc + "\"") + "}");
    }
}
`
