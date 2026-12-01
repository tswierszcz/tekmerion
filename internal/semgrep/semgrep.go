// Package semgrep runs the Semgrep CLI as a SARIF producer and returns its
// results in Tekmerion's normalized form. Semgrep is one more source of
// candidate leads: its findings flow through the same OW-2 path (rule → property
// mapping and location → unit selection) as any other SARIF, and a selected
// unit is still investigated by Hunt, experiment and independent validation.
// Running Semgrep needs only the CLI binary (offline, local rules); no account
// or registry login is required.
package semgrep

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"

	"github.com/tswierszcz/tekmerion/internal/sast"
)

// Binary resolves the Semgrep binary to use. An explicit path, when given, is
// used exclusively (no fallback), so a caller that names a binary never
// silently runs a different one; it returns "" when that path is not an
// executable. With no explicit path it tries $SEMGREP_BIN, then "semgrep" on
// PATH. It returns "" when nothing resolves.
func Binary(explicit string) string {
	if explicit != "" {
		return resolve(explicit)
	}
	if env := os.Getenv("SEMGREP_BIN"); env != "" {
		return resolve(env)
	}
	return resolve("semgrep")
}

func resolve(c string) string {
	if p, err := exec.LookPath(c); err == nil {
		return p
	}
	if fi, err := os.Stat(c); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
		return c
	}
	return ""
}

// Available reports whether a usable Semgrep binary resolves.
func Available(explicit string) bool { return Binary(explicit) != "" }

// Run executes `semgrep --config rulePath --sarif --quiet targetDir` and parses
// the SARIF into normalized findings. rulePath is a local rule file or
// directory; targetDir is the tree to scan. It never contacts the network
// (--metrics off) and fails loudly on a non-zero exit with stderr attached.
func Run(ctx context.Context, bin, rulePath, targetDir string) ([]sast.Finding, error) {
	resolved := Binary(bin)
	if resolved == "" {
		return nil, fmt.Errorf("semgrep binary not found")
	}
	cmd := exec.CommandContext(ctx, resolved,
		"--config", rulePath,
		"--sarif", "--quiet",
		"--metrics", "off",
		"--disable-version-check",
		targetDir,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("semgrep: %w: %s", err, trim(stderr.String()))
	}
	findings, err := sast.Parse(stdout.Bytes())
	if err != nil {
		return nil, fmt.Errorf("semgrep SARIF: %w", err)
	}
	return findings, nil
}

func trim(s string) string {
	const max = 2000
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}
