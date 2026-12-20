package experiment

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/sandbox"
)

// The line-structure oracle observes log records, but a target that logs
// through its own static SLF4J logger writes them wherever its binding says —
// and when the prepared classpath has slf4j-api and no binding, SLF4J falls
// back to a no-op logger and the record is never written at all. So the
// oracle installs a capture binding of its own: a small SLF4J binding,
// compiled on the host, first on the worker classpath, that prints every
// record verbatim on stdout ("tekmerion-log LEVEL logger - message"), the way
// a plain console pattern layout writes it. A line break the target logged
// without encoding then begins a new output line, where lineStructure finds
// the marker.
//
// One binary serves SLF4J 1.x (org.slf4j.impl.StaticLoggerBinder, the first
// on the classpath wins) and 2.x (a META-INF/services SLF4JServiceProvider,
// the first found wins); its Logger is a java.lang.reflect.Proxy of the
// target's own org.slf4j.Logger, so no slf4j-api version is compiled in. It is
// compiled against minimal stubs (logcapture/stub) that javac reads with
// -implicit:none, so the stubs never reach the classpath. Commons Logging and
// Log4j 1 calls reach it too when the target ships jcl-over-slf4j or
// log4j-over-slf4j. Without slf4j-api on the classpath the binding is inert.

//go:embed logcapture
var logCaptureFS embed.FS

const logCaptureMount = "/logcapture"

const slf4jServiceFile = "META-INF/services/org.slf4j.spi.SLF4JServiceProvider"

// buildLogCapture compiles the capture binding under dir and returns the
// class directory to mount at logCaptureMount.
func buildLogCapture(dir string) (string, error) {
	src := filepath.Join(dir, "logcapture-src")
	cls := filepath.Join(dir, "logcapture-classes")
	var sources []string
	err := fs.WalkDir(logCaptureFS, "logcapture", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := logCaptureFS.ReadFile(p)
		if err != nil {
			return err
		}
		dst := filepath.Join(src, filepath.FromSlash(strings.TrimPrefix(p, "logcapture/")))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(dst, b, 0o444); err != nil {
			return err
		}
		if strings.HasPrefix(p, "logcapture/src/") {
			sources = append(sources, dst)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Join(cls, filepath.Dir(filepath.FromSlash(slf4jServiceFile))), 0o700); err != nil {
		return "", err
	}
	args := append([]string{"--release", "17", "-implicit:none", "-sourcepath", filepath.Join(src, "stub"), "-d", cls}, sources...)
	if err := runJavac(args...); err != nil {
		return "", fmt.Errorf("compile log-capture binding: %w", err)
	}
	if err := os.WriteFile(filepath.Join(cls, filepath.FromSlash(slf4jServiceFile)), []byte("tekmerion.logcapture.CaptureProvider\n"), 0o444); err != nil {
		return "", err
	}
	return cls, nil
}

// withLogCapture adds the capture binding to plan. A host without a Java
// compiler, or a Prepare call without a scratch directory, leaves the plan
// as it was: records the target writes through a parameter the harness
// controls (a recorder, a Writer) are still observed.
func withLogCapture(plan OraclePlan, dir string) OraclePlan {
	if dir == "" {
		return plan
	}
	cls, err := buildLogCapture(dir)
	if err != nil {
		return plan
	}
	plan.Mounts = append(plan.Mounts, sandbox.Mount{Host: cls, Path: logCaptureMount})
	plan.ClasspathFirst = append(plan.ClasspathFirst, logCaptureMount)
	return plan
}
