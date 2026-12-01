package semgrep

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestBinaryResolution(t *testing.T) {
	if Binary("/no/such/semgrep/binary") != "" {
		t.Error("non-existent explicit path resolved")
	}
	// A real executable path resolves.
	exe := filepath.Join(t.TempDir(), "semgrep")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if Binary(exe) != exe {
		t.Errorf("explicit executable path did not resolve: %q", Binary(exe))
	}
	if !Available(exe) {
		t.Error("Available false for a real executable")
	}
}

func TestRunMissingBinary(t *testing.T) {
	_, err := Run(context.Background(), "/no/such/semgrep", "rule.yaml", ".")
	if err == nil {
		t.Fatal("Run with no binary should error")
	}
}

// TestRunReal exercises the real Semgrep CLI when one is available
// (SEMGREP_BIN or on PATH), mirroring how the Ariadne integration tests gate on
// a real build. It confirms a Java Runtime.exec rule produces a finding the
// normalized parser accepts.
func TestRunReal(t *testing.T) {
	if !Available("") {
		t.Skip("no semgrep binary (set SEMGREP_BIN to run)")
	}
	dir := t.TempDir()
	rule := filepath.Join(dir, "exec.yaml")
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rule, []byte(`rules:
  - id: java-runtime-exec
    languages: [java]
    severity: ERROR
    message: Runtime.exec with a caller value
    patterns:
      - pattern: Runtime.getRuntime().exec(...)
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "A.java"), []byte("class A {\n  void r(String c) throws Exception {\n    Runtime.getRuntime().exec(c);\n  }\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings, err := Run(context.Background(), "", rule, src)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Sink.Line != 3 || filepath.Base(f.Sink.Path) != "A.java" {
		t.Fatalf("unexpected finding location: %+v", f.Sink)
	}
	if f.RuleID == "" {
		t.Error("finding has no rule id")
	}
}
