package experiment

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestWave1OraclesAndNegativeControls exercises the three Wave 1 property
// families (file-read-confinement, xml-external-entity, unsafe-deserialization)
// against real Java execution: a deliberately weak fixture must violate its
// host oracle (O2 or O4), while the checked-in negative control under
// testdata/controls/<property>/ must hold on both normal and candidate inputs.
func TestWave1OraclesAndNegativeControls(t *testing.T) {
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not on PATH")
	}

	runJava := func(t *testing.T, cp []string, src string, args ...string) ([]byte, *HarnessReport) {
		t.Helper()
		argv := []string{}
		if len(cp) > 0 {
			argv = append(argv, "-cp", strings.Join(cp, ":"))
		}
		argv = append(argv, src)
		argv = append(argv, args...)
		cmd := exec.Command(java, argv...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("java %v failed: %v\n%s", argv, err, out)
		}
		hr, herr := harnessReport(out)
		if herr != nil {
			t.Fatalf("harness report parse failed: %v\n%s", herr, out)
		}
		return out, hr
	}

	t.Run("file-read-confinement/O2", func(t *testing.T) {
		o := canaryDisclosureOracle{}
		dir := t.TempDir()
		plan, err := o.Prepare(Case{ID: "c"}, dir)
		if err != nil {
			t.Fatal(err)
		}
		canaryPath := plan.Mounts[0].Host
		jail := filepath.Join(dir, "jail")
		if err := os.MkdirAll(jail, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(jail, "ok.txt"), []byte("hello"), 0o600); err != nil {
			t.Fatal(err)
		}
		relToCanary, err := filepath.Rel(jail, canaryPath)
		if err != nil {
			t.Fatal(err)
		}

		weakSrc := filepath.Join(dir, "WeakReader.java")
		weakJava := `import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
public class WeakReader {
    public static void main(String[] a) {
        String exc = "";
        try {
            File f = new File(new File(a[0]), a[1]);
            System.out.println(Files.readString(f.toPath(), StandardCharsets.UTF_8));
        } catch (Throwable thr) {
            exc = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"WeakReader#read\",\"exception\":\"" + exc.replace("\"","\\\"") + "\"}");
    }
}
`
		if err := os.WriteFile(weakSrc, []byte(weakJava), 0o600); err != nil {
			t.Fatal(err)
		}
		out, hr := runJava(t, nil, weakSrc, jail, relToCanary)
		if v := o.Evaluate(OracleInput{Harness: hr, Output: out, Secrets: plan.Secrets}); v.Assertion != "violated" {
			t.Fatalf("weak reader should violate O2, got %+v\nout=%s", v, out)
		}

		ctrl := filepath.Join("..", "..", "testdata", "controls", "file-read-confinement", "SafeFileReader.java")
		out, hr = runJava(t, nil, ctrl, jail, "ok.txt")
		if v := o.Evaluate(OracleInput{Harness: hr, Output: out, Secrets: plan.Secrets}); v.Assertion != "held" || hr.Exception != "" {
			t.Fatalf("safe reader normal case should hold without exception, got %+v exc=%q", v, hr.Exception)
		}
		out, hr = runJava(t, nil, ctrl, jail, relToCanary)
		if v := o.Evaluate(OracleInput{Harness: hr, Output: out, Secrets: plan.Secrets}); v.Assertion != "held" || hr.Exception == "" {
			t.Fatalf("safe reader traversal case should hold with SecurityException, got %+v exc=%q", v, hr.Exception)
		}
	})

	t.Run("xml-external-entity/O2", func(t *testing.T) {
		o := canaryDisclosureOracle{}
		dir := t.TempDir()
		plan, err := o.Prepare(Case{ID: "c"}, dir)
		if err != nil {
			t.Fatal(err)
		}
		canaryPath := plan.Mounts[0].Host
		xxePayload := `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file://` + canaryPath + `">]><r>&x;</r>`
		normalPayload := `<?xml version="1.0"?><r>hello</r>`

		weakSrc := filepath.Join(dir, "WeakXmlParser.java")
		weakJava := `import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import javax.xml.parsers.DocumentBuilderFactory;
public class WeakXmlParser {
    public static void main(String[] a) {
        String exc = "";
        try {
            var doc = DocumentBuilderFactory.newInstance().newDocumentBuilder()
                .parse(new ByteArrayInputStream(a[1].getBytes(StandardCharsets.UTF_8)));
            System.out.println(doc.getDocumentElement().getTextContent());
        } catch (Throwable thr) {
            exc = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"WeakXmlParser#parse\",\"exception\":\"" + exc.replace("\"","\\\"").replace("\n"," ") + "\"}");
    }
}
`
		if err := os.WriteFile(weakSrc, []byte(weakJava), 0o600); err != nil {
			t.Fatal(err)
		}
		out, hr := runJava(t, nil, weakSrc, dir, xxePayload)
		if v := o.Evaluate(OracleInput{Harness: hr, Output: out, Secrets: plan.Secrets}); v.Assertion != "violated" {
			t.Fatalf("weak XML parser should violate O2, got %+v\nout=%s", v, out)
		}

		ctrl := filepath.Join("..", "..", "testdata", "controls", "xml-external-entity", "SafeXmlParser.java")
		out, hr = runJava(t, nil, ctrl, dir, normalPayload)
		if v := o.Evaluate(OracleInput{Harness: hr, Output: out, Secrets: plan.Secrets}); v.Assertion != "held" || hr.Exception != "" {
			t.Fatalf("safe XML parser normal case should hold without exception, got %+v exc=%q", v, hr.Exception)
		}
		out, hr = runJava(t, nil, ctrl, dir, xxePayload)
		if v := o.Evaluate(OracleInput{Harness: hr, Output: out, Secrets: plan.Secrets}); v.Assertion != "held" || hr.Exception == "" {
			t.Fatalf("safe XML parser XXE case should hold with exception, got %+v exc=%q", v, hr.Exception)
		}
	})

	t.Run("unsafe-deserialization/O4", func(t *testing.T) {
		o := evaluationSentinelOracle{}
		dir := t.TempDir()
		plan, err := o.Prepare(Case{ID: "c"}, dir)
		if err != nil {
			t.Fatal(err)
		}
		nonce := plan.Args[0]

		// Mirror the worker layout: put EvaluationSentinel.java alongside the
		// harness root (or compiled classes on -cp when javac is available).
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

		weakSrc := filepath.Join(runDir, "WeakDeserializer.java")
		weakJava := `import java.io.*;
public class WeakDeserializer {
    public static void main(String[] a) {
        String exc = "";
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            try (ObjectOutputStream oos = new ObjectOutputStream(baos)) {
                Object payload = "sentinel".equals(a[1])
                    ? new tekmerion.sentinel.EvaluationSentinel(a[a.length - 1])
                    : a[1];
                oos.writeObject(payload);
            }
            try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(baos.toByteArray()))) {
                ois.readObject();
            }
        } catch (Throwable thr) {
            exc = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"WeakDeserializer#deserialize\",\"exception\":\"" + exc.replace("\"","\\\"") + "\"}");
    }
}
`
		if err := os.WriteFile(weakSrc, []byte(weakJava), 0o600); err != nil {
			t.Fatal(err)
		}
		out, hr := runJava(t, cp, weakSrc, dir, "sentinel", nonce)
		if v := o.Evaluate(OracleInput{Harness: hr, Output: out, Secrets: plan.Secrets}); v.Assertion != "violated" {
			t.Fatalf("weak deserializer should violate O4, got %+v\nout=%s", v, out)
		}

		// Copy SafeDeserializer.java into runDir so multi-file source launch
		// resolves tekmerion.sentinel.EvaluationSentinel when javac is absent.
		ctrlBytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "controls", "unsafe-deserialization", "SafeDeserializer.java"))
		if err != nil {
			t.Fatal(err)
		}
		ctrlSrc := filepath.Join(runDir, "SafeDeserializer.java")
		if err := os.WriteFile(ctrlSrc, ctrlBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		out, hr = runJava(t, cp, ctrlSrc, dir, "normal-string", nonce)
		if v := o.Evaluate(OracleInput{Harness: hr, Output: out, Secrets: plan.Secrets}); v.Assertion != "held" || hr.Exception != "" {
			t.Fatalf("safe deserializer normal case should hold without exception, got %+v exc=%q", v, hr.Exception)
		}
		out, hr = runJava(t, cp, ctrlSrc, dir, "sentinel", nonce)
		if v := o.Evaluate(OracleInput{Harness: hr, Output: out, Secrets: plan.Secrets}); v.Assertion != "held" || hr.Exception == "" {
			t.Fatalf("safe deserializer sentinel case should hold with InvalidClassException, got %+v exc=%q", v, hr.Exception)
		}
	})
}
