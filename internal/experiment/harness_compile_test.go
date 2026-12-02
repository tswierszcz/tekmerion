package experiment

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestRenderedHarnessCompilesAndRuns proves a templated harness is valid Java:
// it renders against a stub class, compiles it with javac and runs it with the
// single-file source launcher, then checks the harness-result line. Skipped
// when no JDK is on PATH.
func TestRenderedHarnessCompilesAndRuns(t *testing.T) {
	javac, err := exec.LookPath("javac")
	if err != nil {
		t.Skip("javac not on PATH")
	}
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not on PATH")
	}
	dir := t.TempDir()
	stub := `package fx;
import java.io.File;
public class Probe {
    private File dest;
    public Probe() {}
    public void configure(File d) { this.dest = d; }
    public String run() { return dest == null ? "none" : dest.getName(); }
}
`
	if err := os.MkdirAll(filepath.Join(dir, "fx"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fx", "Probe.java"), []byte(stub), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(javac, "-d", dir, filepath.Join(dir, "fx", "Probe.java")).CombinedOutput(); err != nil {
		t.Fatalf("stub javac: %v\n%s", err, out)
	}

	tmpl := Template{
		Input: "string",
		Setup: Setup{Class: "fx.Probe", Calls: []SetupCall{{Method: "configure", Args: []Value{{Ref: "dest"}}}}},
		Call:  Call{Method: "run", Then: []Step{{Method: "isEmpty"}}},
	}
	src, invoked, err := tmpl.Render(idx(
		[3]string{"fx.Probe", "<init>", "()V"},
		[3]string{"fx.Probe", "run", "()Ljava/lang/String;"},
	))
	if err != nil {
		t.Fatal(err)
	}
	if invoked != "fx.Probe#run()Ljava/lang/String;" {
		t.Fatalf("invoked = %q", invoked)
	}
	harness := filepath.Join(dir, generatedHarnessName+".java")
	if err := os.WriteFile(harness, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	// Single-file source launch, as the sandbox runs it.
	cmd := exec.Command(java, "-cp", dir, harness, dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run rendered harness: %v\n%s\n--- source ---\n%s", err, out, src)
	}
	last := ""
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		last = line
	}
	var report struct {
		Schema  string `json:"schema_version"`
		Invoked string `json:"invoked"`
	}
	if err := json.Unmarshal([]byte(last), &report); err != nil {
		t.Fatalf("harness line not JSON: %q (%v)", last, err)
	}
	if report.Schema != HarnessSchema || report.Invoked != invoked {
		t.Fatalf("report %+v, want schema %s invoked %s", report, HarnessSchema, invoked)
	}
}
