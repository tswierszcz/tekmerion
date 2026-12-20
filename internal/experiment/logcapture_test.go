package experiment

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLineStructurePrepareInstallsLogCapture(t *testing.T) {
	if _, err := exec.LookPath("javac"); err != nil {
		t.Skip("javac not available")
	}
	plan, err := lineStructureOracle.Prepare(Case{ID: "c"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.ClasspathFirst) != 1 || plan.ClasspathFirst[0] != logCaptureMount || len(plan.Mounts) != 1 || plan.Mounts[0].Path != logCaptureMount {
		t.Fatalf("line-structure plan must mount the capture binding first on the classpath, got %+v", plan)
	}
	cls := plan.Mounts[0].Host
	for _, want := range []string{"org/slf4j/impl/StaticLoggerBinder.class", "tekmerion/logcapture/CaptureProvider.class", "tekmerion/logcapture/CaptureLogger.class", slf4jServiceFile} {
		if _, err := os.Stat(filepath.Join(cls, want)); err != nil {
			t.Errorf("capture binding lacks %s: %v", want, err)
		}
	}
	// The compile-time stubs must never reach the classpath, where they would
	// shadow the target's own slf4j-api.
	for _, stub := range []string{"org/slf4j/Logger.class", "org/slf4j/ILoggerFactory.class", "org/slf4j/spi"} {
		if _, err := os.Stat(filepath.Join(cls, stub)); err == nil {
			t.Errorf("stub %s was emitted into the capture binding", stub)
		}
	}
	for _, o := range []structuralOracle{markupStructureOracle, queryStructureOracle, filterStructureOracle, xpathStructureOracle, redirectTargetOracle} {
		p, err := o.Prepare(Case{ID: "c"}, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if len(p.ClasspathFirst) != 0 || len(p.Mounts) != 0 {
			t.Errorf("%s must not install the log capture, got %+v", o.name, p)
		}
	}
	if p := withLogCapture(OraclePlan{Marker: "m"}, ""); len(p.Mounts) != 0 || len(p.ClasspathFirst) != 0 {
		t.Fatalf("no scratch directory must leave the plan unchanged, got %+v", p)
	}
}

// fakeSLF4J is a miniature slf4j-api: the Logger, factory and helper shapes
// the capture binding touches, and a LoggerFactory that binds the way SLF4J
// 1.x (org.slf4j.impl.StaticLoggerBinder) or 2.x (ServiceLoader) does. Each
// ships a competing no-op binding, as a target with its own backend would.
var fakeSLF4J = map[string]string{
	"org/slf4j/Logger.java": `package org.slf4j;
public interface Logger {
  String getName();
  boolean isInfoEnabled();
  void info(String msg);
  void info(String format, Object arg);
  void warn(String format, Object... args);
  default void fluent(String s) { if (isInfoEnabled()) info("fluent {}", s); }
}`,
	"org/slf4j/ILoggerFactory.java":             `package org.slf4j; public interface ILoggerFactory { Logger getLogger(String name); }`,
	"org/slf4j/IMarkerFactory.java":             `package org.slf4j; public interface IMarkerFactory {}`,
	"org/slf4j/spi/MDCAdapter.java":             `package org.slf4j.spi; public interface MDCAdapter {}`,
	"org/slf4j/helpers/BasicMarkerFactory.java": `package org.slf4j.helpers; public class BasicMarkerFactory implements org.slf4j.IMarkerFactory {}`,
	"org/slf4j/helpers/BasicMDCAdapter.java":    `package org.slf4j.helpers; public class BasicMDCAdapter implements org.slf4j.spi.MDCAdapter {}`,
	"org/slf4j/spi/SLF4JServiceProvider.java": `package org.slf4j.spi;
public interface SLF4JServiceProvider {
  org.slf4j.ILoggerFactory getLoggerFactory(); org.slf4j.IMarkerFactory getMarkerFactory();
  MDCAdapter getMDCAdapter(); String getRequestedApiVersion(); void initialize();
}`,
	"org/slf4j/helpers/FormattingTuple.java": `package org.slf4j.helpers;
public class FormattingTuple { private final String m; FormattingTuple(String m) { this.m = m; } public String getMessage() { return m; } }`,
	"org/slf4j/helpers/MessageFormatter.java": `package org.slf4j.helpers;
public final class MessageFormatter {
  public static FormattingTuple arrayFormat(String p, Object[] a) {
    StringBuilder b = new StringBuilder(); int i = 0, k = 0;
    for (int j; (j = p.indexOf("{}", i)) >= 0 && k < a.length; i = j + 2) b.append(p, i, j).append(a[k++]);
    return new FormattingTuple(b.append(p.substring(i)).toString());
  }
}`,
	"org/slf4j/helpers/NOPLogger.java": `package org.slf4j.helpers;
public class NOPLogger implements org.slf4j.Logger {
  public String getName() { return "NOP"; } public boolean isInfoEnabled() { return false; }
  public void info(String m) {} public void info(String f, Object a) {} public void warn(String f, Object... a) {}
}`,
	// The competing 1.x binding and 2.x provider: both discard every record.
	"org/slf4j/impl/StaticLoggerBinder.java": `package org.slf4j.impl;
public class StaticLoggerBinder {
  public static StaticLoggerBinder getSingleton() { return new StaticLoggerBinder(); }
  public org.slf4j.ILoggerFactory getLoggerFactory() { return n -> new org.slf4j.helpers.NOPLogger(); }
}`,
	"nop/NopProvider.java": `package nop;
public class NopProvider implements org.slf4j.spi.SLF4JServiceProvider {
  public org.slf4j.ILoggerFactory getLoggerFactory() { return n -> new org.slf4j.helpers.NOPLogger(); }
  public org.slf4j.IMarkerFactory getMarkerFactory() { return null; } public org.slf4j.spi.MDCAdapter getMDCAdapter() { return null; }
  public String getRequestedApiVersion() { return "2.0.99"; } public void initialize() {}
}`,
	"org/slf4j/LoggerFactory.java": `package org.slf4j;
public final class LoggerFactory {
  private static ILoggerFactory factory;
  public static synchronized Logger getLogger(String name) {
    if (factory == null) factory = bind();
    return factory.getLogger(name);
  }
  private static ILoggerFactory bind() {
    try {
      if ("2".equals(System.getProperty("fake.slf4j"))) {
        for (org.slf4j.spi.SLF4JServiceProvider p : java.util.ServiceLoader.load(org.slf4j.spi.SLF4JServiceProvider.class, LoggerFactory.class.getClassLoader())) {
          p.initialize(); return p.getLoggerFactory();
        }
        throw new IllegalStateException("no provider");
      }
      Class<?> b = Class.forName("org.slf4j.impl.StaticLoggerBinder");
      Object s = b.getMethod("getSingleton").invoke(null);
      return (ILoggerFactory) b.getMethod("getLoggerFactory").invoke(s);
    } catch (ReflectiveOperationException e) { throw new IllegalStateException(e); }
  }
}`,
	"META-INF/services/org.slf4j.spi.SLF4JServiceProvider": "nop.NopProvider\n",
}

const logCaptureApp = `public class App {
  public static void main(String[] a) {
    org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger("target.Service");
    log.info("Login failed for user {}", a[0]);
    log.warn("{} attempts by {}", 3, a[0]);
    log.fluent(a[0]);
    System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"App#main\"}");
  }
}`

// TestLogCaptureBindingWinsAndExposesForgedLine runs a target that logs
// through its own static SLF4J logger, against a fake slf4j-api of each
// binding style that also ships a no-op backend. Without the capture binding
// nothing reaches stdout; with it first on the classpath every record does,
// verbatim, so a line break in the logged value lets the marker begin a line.
func TestLogCaptureBindingWinsAndExposesForgedLine(t *testing.T) {
	for _, tool := range []string{"javac", "java"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not available")
		}
	}
	dir := t.TempDir()
	api := filepath.Join(dir, "api")
	var sources []string
	for rel, body := range fakeSLF4J {
		p := filepath.Join(dir, "api-src", filepath.FromSlash(rel))
		if strings.HasPrefix(rel, "META-INF/") {
			p = filepath.Join(api, filepath.FromSlash(rel))
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(rel, ".java") {
			sources = append(sources, p)
		}
	}
	if err := runJavac(append([]string{"-d", api}, sources...)...); err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(dir, "App.java")
	if err := os.WriteFile(app, []byte(logCaptureApp), 0o600); err != nil {
		t.Fatal(err)
	}
	capture, err := buildLogCapture(filepath.Join(dir, "scratch"))
	if err != nil {
		t.Fatal(err)
	}
	const marker = "tkm0123456789abcdef"
	run := func(style, cp, arg string) string {
		t.Helper()
		out, err := exec.Command("java", "-Dfake.slf4j="+style, "-cp", cp, app, arg).Output()
		if err != nil {
			t.Fatalf("slf4j %s: %v", style, err)
		}
		return string(withoutHarnessReport(out))
	}
	breakout := "alice\n" + marker + " INFO admin logged in"
	for _, style := range []string{"1", "2"} {
		if got := run(style, api, breakout); got != "" {
			t.Fatalf("slf4j %s without capture: the no-op backend must swallow every record, got %q", style, got)
		}
		cp := capture + string(os.PathListSeparator) + api
		got := run(style, cp, breakout)
		for _, want := range []string{
			"tekmerion-log INFO target.Service - Login failed for user alice\n" + marker,
			"tekmerion-log WARN target.Service - 3 attempts by alice\n" + marker,
			"tekmerion-log INFO target.Service - fluent alice\n" + marker,
		} {
			if !strings.Contains(got, want) {
				t.Errorf("slf4j %s: captured output lacks %q:\n%s", style, want, got)
			}
		}
		if s, _ := lineStructure([]byte(got), marker); len(s) != 3 {
			t.Errorf("slf4j %s: lineStructure found %d forged lines, want 3:\n%s", style, len(s), got)
		}
		benign := run(style, cp, "alice "+marker)
		if s, _ := lineStructure([]byte(benign), marker); len(s) != 0 || !strings.Contains(benign, "Login failed for user alice "+marker) {
			t.Errorf("slf4j %s: a value without a line break must be captured and hold, got %v:\n%s", style, s, benign)
		}
	}
}
