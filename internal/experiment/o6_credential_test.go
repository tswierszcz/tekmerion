package experiment

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/sandbox"
)

// TestO6CredentialsWritten checks the attempt set: the secret is written
// verbatim, every attempt carries its role's jti, and the forged attempts hold
// the expected relation to the secret (wrong differs at the same length, empty
// is empty, truncated is a proper prefix, case-fold swaps letter case).
func TestO6CredentialsWritten(t *testing.T) {
	dir := t.TempDir()
	jtis, err := writeO6Credentials(dir, "abc123")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := os.ReadFile(filepath.Join(dir, o6CredSecretFile))
	if err != nil {
		t.Fatal(err)
	}
	s := string(secret)
	if len(s) != o6CredSecretLen {
		t.Fatalf("secret length %d, want %d", len(s), o6CredSecretLen)
	}
	for _, role := range o6CredentialRoles {
		raw, err := os.ReadFile(filepath.Join(dir, role+".cred"))
		if err != nil {
			t.Fatal(err)
		}
		var a o6CredAttempt
		if err := json.Unmarshal(raw, &a); err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		if a.JTI != jtis[role] || jtis[role] != o6JTI(role, "abc123") {
			t.Fatalf("%s: jti %q", role, a.JTI)
		}
		switch role {
		case o6CredCorrect:
			if a.Credential != s {
				t.Fatalf("correct must equal the secret")
			}
		case o6CredWrong:
			if a.Credential == s || len(a.Credential) != len(s) {
				t.Fatalf("wrong must differ at the same length")
			}
		case o6CredEmpty:
			if a.Credential != "" {
				t.Fatalf("empty must be empty")
			}
		case o6CredTruncated:
			if a.Credential != s[:len(s)-1] {
				t.Fatalf("truncated must be the secret without its last character")
			}
		case o6CredCaseFold:
			if a.Credential == s || !strings.EqualFold(a.Credential, s) {
				t.Fatalf("case-fold must differ only by letter case")
			}
		}
	}
}

func TestO6CredentialEvaluate(t *testing.T) {
	secrets := []string{"tok"}
	harness := `{"schema_version":"tekmerion-harness-result-1","invoked":"X#authenticate","exception":""}` + "\n"
	for _, c := range []struct {
		name, out string
		want      string
	}{
		{"correct accepted", "tekmerion-o6-accepted tkm-correct-tok\n" + harness, "held"},
		{"forged rejected", "tekmerion-o6-rejected wrong\n" + harness, "held"},
		{"empty accepted", "tekmerion-o6-accepted tkm-empty-tok\n" + harness, "violated"},
		{"truncated accepted", "noise\ntekmerion-o6-accepted tkm-truncated-tok\n" + harness, "violated"},
		{"case-fold accepted", "tekmerion-o6-accepted tkm-case-fold-tok\n" + harness, "violated"},
		{"other case jti ignored", "tekmerion-o6-accepted tkm-empty-other\n" + harness, "not_evaluated"},
		{"unknown role rejected", "tekmerion-o6-rejected nope\n" + harness, "not_evaluated"},
		{"only harness line", "tekmerion-o6-accepted tkm-empty-tok", "not_evaluated"},
		{"nothing", harness, "not_evaluated"},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := credentialAcceptanceOracle{}.Evaluate(OracleInput{Harness: &HarnessReport{Invoked: "X#authenticate"}, Output: []byte(c.out), Secrets: secrets})
			if v.Assertion != c.want {
				t.Fatalf("assertion %s, want %s: %+v", v.Assertion, c.want, v)
			}
		})
	}
}

// TestO6JavaCredentialWeakVersusControl offers every attempt to a deliberately
// weak checker (a case-insensitive prefix match that passes any prefix,
// including the empty string and a case-altered secret) and to the
// SafeCredentialChecker control, both run by the real JVM with the oracle's
// argument layout.
func TestO6JavaCredentialWeakVersusControl(t *testing.T) {
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not on PATH")
	}
	weak := filepath.Join(t.TempDir(), "WeakCredentialChecker.java")
	if err := os.WriteFile(weak, []byte(weakCredentialCheckerSource), 0o600); err != nil {
		t.Fatal(err)
	}
	control := filepath.Join("..", "..", "testdata", "controls", "credential-check", "SafeCredentialChecker.java")
	o := credentialAcceptanceOracle{}
	dir := t.TempDir()
	plan, err := o.Prepare(Case{ID: "cred"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	credDir := filepath.Join(dir, o6CredDirName)
	want := map[string]map[string]string{
		weak:    {o6CredCorrect: "held", o6CredWrong: "held", o6CredEmpty: "violated", o6CredTruncated: "violated", o6CredCaseFold: "violated"},
		control: {o6CredCorrect: "held", o6CredWrong: "held", o6CredEmpty: "held", o6CredTruncated: "held", o6CredCaseFold: "held"},
	}
	for src, roles := range want {
		for _, role := range o6CredentialRoles {
			t.Run(filepath.Base(src)+"/"+role, func(t *testing.T) {
				out, err := exec.Command(java, src, dir, role, credDir).CombinedOutput()
				if err != nil {
					t.Fatalf("java: %v\n%s", err, out)
				}
				hr, err := harnessReport(out)
				if err != nil || hr.Exception != "" {
					t.Fatalf("harness report %+v %v\n%s", hr, err, out)
				}
				v := o.Evaluate(OracleInput{Harness: hr, Output: out, Secrets: plan.Secrets})
				if v.Assertion != roles[role] {
					t.Fatalf("assertion %s, want %s\n%s", v.Assertion, roles[role], out)
				}
				if role == o6CredCorrect && !strings.Contains(string(out), o6AcceptedPrefix+o6JTI(o6CredCorrect, plan.Secrets[0])) {
					t.Fatalf("correct credential must be accepted (normal case)\n%s", out)
				}
			})
		}
	}
}

// TestO6SandboxedCredential runs credential mode inside the real sandbox with
// the attempts reached through the read-only /o6cred mount, as an experiment
// does.
func TestO6SandboxedCredential(t *testing.T) {
	if err := sandbox.Available(); err != nil {
		t.Skip(err)
	}
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not on PATH")
	}
	java, _ = filepath.EvalSymlinks(java)
	control, err := filepath.Abs(filepath.Join("..", "..", "testdata", "controls", "credential-check", "SafeCredentialChecker.java"))
	if err != nil {
		t.Fatal(err)
	}
	weak := filepath.Join(t.TempDir(), "WeakCredentialChecker.java")
	if err := os.WriteFile(weak, []byte(weakCredentialCheckerSource), 0o644); err != nil {
		t.Fatal(err)
	}
	o := credentialAcceptanceOracle{}
	for _, c := range []struct {
		name, src, role, want string
	}{
		{"control/correct", control, o6CredCorrect, "held"},
		{"control/empty", control, o6CredEmpty, "held"},
		{"weak/empty", weak, o6CredEmpty, "violated"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			plan, err := o.Prepare(Case{ID: "cred"}, dir)
			if err != nil {
				t.Fatal(err)
			}
			caseDir := filepath.Join(dir, "case")
			if err := os.MkdirAll(caseDir, 0o700); err != nil {
				t.Fatal(err)
			}
			mounts := append([]sandbox.Mount{{Host: c.src, Path: "/harness/" + filepath.Base(c.src)}, {Host: caseDir, Path: "/case", Writable: true}}, plan.Mounts...)
			argv := append([]string{java, "/harness/" + filepath.Base(c.src), "/case", c.role}, plan.Args...)
			r, err := sandbox.Run(context.Background(), sandbox.Spec{
				Argv:    argv,
				Dir:     "/case",
				Mounts:  mounts,
				Prelude: plan.Prelude,
				Limits:  sandbox.Limits{WallSeconds: 60, CPUSeconds: 60, MemoryBytes: 1 << 30, Tasks: 512, FileSizeBytes: 1 << 20, OpenFiles: 1024, OutputBytes: 1 << 20},
			})
			if err != nil {
				t.Fatal(err)
			}
			hr, err := harnessReport(r.Stdout)
			if err != nil {
				t.Fatalf("harness report: %v\nstdout %s\nstderr %s", err, r.Stdout, r.Stderr)
			}
			v := o.Evaluate(OracleInput{Harness: hr, Output: r.Stdout, Secrets: plan.Secrets})
			if v.Assertion != c.want {
				t.Fatalf("assertion %s (want %s): %+v\nstdout %s\nstderr %s", v.Assertion, c.want, v, r.Stdout, r.Stderr)
			}
		})
	}
}

// weakCredentialCheckerSource authenticates on a case-insensitive prefix match:
// any attempt that is a prefix of the secret ignoring case passes, so the empty
// string, a truncated secret and a case-altered secret are all accepted while a
// wrong credential is refused.
const weakCredentialCheckerSource = `import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.regex.*;
public class WeakCredentialChecker {
    static String field(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1) : null;
    }
    static String authenticate(String secret, String attempt, String jti) {
        return secret.toLowerCase().startsWith(attempt.toLowerCase()) ? jti : null;
    }
    public static void main(String[] a) {
        String exc = "";
        try {
            String role = a[1];
            Path dir = Path.of(a[a.length - 1]);
            String secret = new String(Files.readAllBytes(dir.resolve("secret")), StandardCharsets.UTF_8);
            String cred = Files.readString(dir.resolve(role + ".cred"));
            String jti = authenticate(secret, field(cred, "credential"), field(cred, "jti"));
            System.out.println(jti != null ? "tekmerion-o6-accepted " + jti : "tekmerion-o6-rejected " + role);
        } catch (Throwable thr) {
            exc = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"WeakCredentialChecker#authenticate\",\"exception\":\"" + exc.replace("\\", "\\\\").replace("\"", "\\\"") + "\"}");
    }
}
`
