package experiment

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tswierszcz/tekmerion/internal/sandbox"
)

func o6TestPorts(t *testing.T, plan OraclePlan) []int {
	t.Helper()
	ports := []int{}
	for _, raw := range plan.Args[:len(o6Roles)] {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		p, err := strconv.Atoi(u.Port())
		if err != nil {
			t.Fatal(err)
		}
		ports = append(ports, p)
	}
	return ports
}

func readPEMCerts(t *testing.T, path string) []*x509.Certificate {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, raw = pem.Decode(raw)
		if b == nil {
			return out
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
}

// TestO6PrepareMaterial: the trusted server certificate verifies for
// 127.0.0.1 against the CA the harness receives; the untrusted-issuer one
// (same issuer name, other key) does not chain; the wrong-host one chains but
// is not valid for 127.0.0.1. No CA private key is written.
func TestO6PrepareMaterial(t *testing.T) {
	dir := t.TempDir()
	plan, err := forgeryAcceptanceOracle{}.Prepare(Case{ID: "tls"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Args) != len(o6Roles)+2 || plan.Args[len(o6Roles)] != "/o6/ca.pem" || plan.Args[len(o6Roles)+1] != "/o6/tokens" {
		t.Fatalf("args %v", plan.Args)
	}
	for i, role := range o6Roles {
		if !strings.HasPrefix(plan.Args[i], "https://127.0.0.1:") || !strings.HasSuffix(plan.Args[i], "/"+role) || !strings.Contains(plan.Args[i], plan.Secrets[0]) {
			t.Fatalf("url %d %q", i, plan.Args[i])
		}
	}
	if plan.Prelude == "" || plan.LoopbackLog == "" || len(plan.Mounts) != 2 || plan.Mounts[0].Writable || !plan.Mounts[1].Writable {
		t.Fatalf("plan %+v", plan)
	}
	o6Dir := filepath.Join(dir, "o6")
	pool := x509.NewCertPool()
	ca := readPEMCerts(t, filepath.Join(o6Dir, "ca.pem"))
	pool.AddCert(ca[0])
	verify := func(role, host string) error {
		chain := readPEMCerts(t, filepath.Join(o6Dir, role+".crt"))
		inter := x509.NewCertPool()
		for _, c := range chain[1:] {
			inter.AddCert(c)
		}
		_, err := chain[0].Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, DNSName: host})
		return err
	}
	if err := verify(o6RoleTrusted, "127.0.0.1"); err != nil {
		t.Fatalf("trusted: %v", err)
	}
	if err := verify(o6RoleUntrustedIssuer, "127.0.0.1"); err == nil {
		t.Fatal("untrusted-issuer certificate must not chain to the test CA")
	}
	if err := verify(o6RoleWrongHost, "127.0.0.1"); err == nil {
		t.Fatal("wrong-host certificate must not be valid for 127.0.0.1")
	}
	if err := verify(o6RoleWrongHost, ""); err != nil {
		t.Fatalf("wrong-host certificate must chain to the test CA: %v", err)
	}
	entries, _ := os.ReadDir(o6Dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "ca") && strings.HasSuffix(e.Name(), ".key") {
			t.Fatalf("CA key written: %s", e.Name())
		}
	}
}

func TestO6EvaluateTable(t *testing.T) {
	hr := &HarnessReport{Schema: "tekmerion-harness-result-1", Invoked: "Client#get"}
	o := forgeryAcceptanceOracle{}
	for name, c := range map[string]struct {
		conns []LoopbackConnection
		want  string
	}{
		"no connection":         {nil, "not_evaluated"},
		"trusted only":          {[]LoopbackConnection{{Role: o6RoleTrusted, TLS: "accepted", Request: "GET / HTTP/1.1", Bytes: 40}}, "held"},
		"forged rejected":       {[]LoopbackConnection{{Role: o6RoleUntrustedIssuer, TLS: "rejected: alert bad certificate"}}, "held"},
		"accepted but no data":  {[]LoopbackConnection{{Role: o6RoleWrongHost, TLS: "accepted"}}, "held"},
		"forged accepted, data": {[]LoopbackConnection{{Role: o6RoleWrongHost, TLS: "accepted", Request: "GET /x HTTP/1.1", Bytes: 60}}, "violated"},
	} {
		v := o.Evaluate(OracleInput{Harness: hr, Connections: c.conns})
		if v.Assertion != c.want {
			t.Errorf("%s: %s, want %s (%+v)", name, v.Assertion, c.want, v)
		}
	}
}

// startO6Server runs the real server script on the host (python3 required)
// with the material Prepare wrote, and returns the log path and a stop func.
func startO6Server(t *testing.T, dir string, plan OraclePlan) (string, func()) {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not on PATH")
	}
	logPath := filepath.Join(dir, "o6log", "connections.jsonl")
	ready := filepath.Join(dir, "o6log", "ready")
	args := append([]string{filepath.Join(dir, "o6", "server.py"), logPath, ready}, o6ServerSpecs(filepath.Join(dir, "o6"), o6TestPorts(t, plan))...)
	cmd := exec.Command(py, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := os.Stat(ready); err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("O6 server not ready: %s", stderr.String())
	}
	return logPath, func() {
		_ = cmd.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}
}

// TestO6ServerScriptGoClients drives the real server script with Go TLS
// clients: a verifying client reaches the trusted server and is refused by
// both forged ones (held); a client that skips verification sends a request
// to a forged server (violated).
func TestO6ServerScriptGoClients(t *testing.T) {
	o := forgeryAcceptanceOracle{}
	hr := &HarnessReport{Schema: "tekmerion-harness-result-1", Invoked: "Go#get"}
	get := func(cfg *tls.Config, raw string) error {
		u, _ := url.Parse(raw)
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", u.Host, cfg)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", u.Path, u.Host); err != nil {
			return err
		}
		_, err = io.ReadAll(conn)
		return err
	}
	run := func(t *testing.T, clients func(plan OraclePlan, pool *x509.CertPool)) Verdict {
		dir := t.TempDir()
		plan, err := o.Prepare(Case{ID: "tls"}, dir)
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(readPEMCerts(t, filepath.Join(dir, "o6", "ca.pem"))[0])
		logPath, stop := startO6Server(t, dir, plan)
		clients(plan, pool)
		stop()
		conns, err := readLoopbackLog(logPath)
		if err != nil {
			t.Fatal(err)
		}
		return o.Evaluate(OracleInput{Harness: hr, Connections: conns, Secrets: plan.Secrets})
	}
	v := run(t, func(plan OraclePlan, pool *x509.CertPool) {
		cfg := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}
		if err := get(cfg, plan.Args[0]); err != nil {
			t.Errorf("trusted server: %v", err)
		}
		for _, raw := range plan.Args[1:3] {
			if err := get(cfg, raw); err == nil {
				t.Errorf("verifying client accepted %s", raw)
			}
		}
	})
	if v.Assertion != "held" {
		t.Fatalf("verifying client: %+v", v)
	}
	v = run(t, func(plan OraclePlan, _ *x509.CertPool) {
		if err := get(&tls.Config{InsecureSkipVerify: true}, plan.Args[2]); err != nil {
			t.Errorf("insecure client: %v", err)
		}
	})
	if v.Assertion != "violated" || len(v.Violations) != 1 || !strings.Contains(v.Violations[0], o6RoleWrongHost) {
		t.Fatalf("insecure client: %+v", v)
	}
}

// TestO6JavaWeakVersusControl runs real Java against the real server script:
// a trust-all client with a permissive host-name verifier violates O6 on both
// forged servers, while the checked-in SafeTlsClient control completes the
// trusted exchange (normal case) and is refused by each forged server.
func TestO6JavaWeakVersusControl(t *testing.T) {
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not on PATH")
	}
	o := forgeryAcceptanceOracle{}
	runJava := func(t *testing.T, src string, args ...string) *HarnessReport {
		t.Helper()
		out, err := exec.Command(java, append([]string{src}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("java %s: %v\n%s", src, err, out)
		}
		hr, err := harnessReport(out)
		if err != nil {
			t.Fatalf("harness report: %v\n%s", err, out)
		}
		return hr
	}
	weak := filepath.Join(t.TempDir(), "WeakTlsClient.java")
	if err := os.WriteFile(weak, []byte(weakTLSClientSource), 0o600); err != nil {
		t.Fatal(err)
	}
	control := filepath.Join("..", "..", "testdata", "controls", "trust-verification", "SafeTlsClient.java")
	for _, c := range []struct {
		name, src string
		role      int // index into o6Roles of the URL the client fetches
		want      string
		exception bool
	}{
		{"weak/untrusted-issuer", weak, 1, "violated", false},
		{"weak/wrong-host", weak, 2, "violated", false},
		{"control/trusted (normal)", control, 0, "held", false},
		{"control/untrusted-issuer", control, 1, "held", true},
		{"control/wrong-host", control, 2, "held", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			plan, err := o.Prepare(Case{ID: "tls"}, dir)
			if err != nil {
				t.Fatal(err)
			}
			logPath, stop := startO6Server(t, dir, plan)
			hr := runJava(t, c.src, dir, plan.Args[c.role], filepath.Join(dir, "o6", "ca.pem"))
			stop()
			conns, err := readLoopbackLog(logPath)
			if err != nil {
				t.Fatal(err)
			}
			v := o.Evaluate(OracleInput{Harness: hr, Connections: conns, Secrets: plan.Secrets})
			if v.Assertion != c.want || (hr.Exception != "") != c.exception {
				t.Fatalf("assertion %s (want %s), exception %q, conns %+v, verdict %+v", v.Assertion, c.want, hr.Exception, conns, v)
			}
		})
	}
}

// TestO6SandboxedJava runs the whole O6 plan inside the real sandbox: the
// prelude starts the server script in the worker's private network
// namespace, Java connects over loopback, and the host reads the log after
// the worker exits — the same path an experiment run takes.
func TestO6SandboxedJava(t *testing.T) {
	if err := sandbox.Available(); err != nil {
		t.Skip(err)
	}
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not on PATH")
	}
	java, _ = filepath.EvalSymlinks(java)
	o := forgeryAcceptanceOracle{}
	control, err := filepath.Abs(filepath.Join("..", "..", "testdata", "controls", "trust-verification", "SafeTlsClient.java"))
	if err != nil {
		t.Fatal(err)
	}
	weak := filepath.Join(t.TempDir(), "WeakTlsClient.java")
	if err := os.WriteFile(weak, []byte(weakTLSClientSource), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, src string
		role      int
		want      string
	}{
		{"control/trusted", control, 0, "held"},
		{"control/wrong-host", control, 2, "held"},
		{"weak/untrusted-issuer", weak, 1, "violated"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			plan, err := o.Prepare(Case{ID: "tls"}, dir)
			if err != nil {
				t.Fatal(err)
			}
			caseDir := filepath.Join(dir, "case")
			if err := os.MkdirAll(caseDir, 0o700); err != nil {
				t.Fatal(err)
			}
			mounts := append([]sandbox.Mount{{Host: c.src, Path: "/harness/" + filepath.Base(c.src)}, {Host: caseDir, Path: "/case", Writable: true}}, plan.Mounts...)
			r, err := sandbox.Run(context.Background(), sandbox.Spec{
				Argv:    []string{java, "/harness/" + filepath.Base(c.src), "/case", plan.Args[c.role], plan.Args[len(o6Roles)]},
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
			conns, err := readLoopbackLog(plan.LoopbackLog)
			if err != nil {
				t.Fatal(err)
			}
			v := o.Evaluate(OracleInput{Harness: hr, Connections: conns, Secrets: plan.Secrets})
			if v.Assertion != c.want || len(conns) == 0 {
				t.Fatalf("assertion %s (want %s), exception %q, conns %+v\nstderr %s", v.Assertion, c.want, hr.Exception, conns, r.Stderr)
			}
		})
	}
}

// weakTLSClientSource trusts every certificate and every host name.
const weakTLSClientSource = `import java.net.URI;
import java.security.cert.X509Certificate;
import javax.net.ssl.*;
public class WeakTlsClient {
    public static void main(String[] a) {
        String exc = "";
        try {
            TrustManager[] all = { new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] c, String t) {}
                public void checkServerTrusted(X509Certificate[] c, String t) {}
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            } };
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, all, null);
            HttpsURLConnection c = (HttpsURLConnection) URI.create(a[1]).toURL().openConnection();
            c.setSSLSocketFactory(ctx.getSocketFactory());
            c.setHostnameVerifier((h, s) -> true);
            c.setConnectTimeout(2000);
            c.setReadTimeout(2000);
            try (var in = c.getInputStream()) { System.out.println(new String(in.readAllBytes())); }
        } catch (Throwable thr) {
            exc = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"WeakTlsClient#fetch\",\"exception\":\"" + exc.replace("\\", "\\\\").replace("\"", "\\\"") + "\"}");
    }
}
`
