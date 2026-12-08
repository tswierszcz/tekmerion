package experiment

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/sandbox"
)

// TestO6TokensVerify checks the token set with Go's own crypto: only the
// valid token verifies as RS256 under the published key; alg-none carries no
// signature; hs256-public-key is exactly HMAC-SHA256 keyed with the PEM
// bytes; bad-signature and other-key fail RS256 verification. Every token
// carries its role's jti and no private key is written.
func TestO6TokensVerify(t *testing.T) {
	dir := t.TempDir()
	jtis, err := writeO6Tokens(dir, "abc123")
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := os.ReadFile(filepath.Join(dir, o6TokenPublicPEM))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(pubPEM)
	pubAny, err := x509.ParsePKIXPublicKey(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub := pubAny.(*rsa.PublicKey)
	var jwk map[string]string
	raw, _ := os.ReadFile(filepath.Join(dir, o6TokenPublicJWK))
	if err := json.Unmarshal(raw, &jwk); err != nil || jwk["n"] != b64url(pub.N.Bytes()) {
		t.Fatalf("jwk %v %v", jwk, err)
	}
	dec := base64.RawURLEncoding
	for _, role := range o6TokenRoles {
		tok, err := os.ReadFile(filepath.Join(dir, role+".jwt"))
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(string(tok), ".")
		if len(parts) != 3 {
			t.Fatalf("%s: %d parts", role, len(parts))
		}
		var header, claims map[string]any
		h, _ := dec.DecodeString(parts[0])
		p, _ := dec.DecodeString(parts[1])
		if json.Unmarshal(h, &header) != nil || json.Unmarshal(p, &claims) != nil {
			t.Fatalf("%s: header/claims not JSON", role)
		}
		if claims["jti"] != jtis[role] || jtis[role] != o6JTI(role, "abc123") {
			t.Fatalf("%s: jti %v", role, claims["jti"])
		}
		sig, _ := dec.DecodeString(parts[2])
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		rsErr := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig)
		switch role {
		case o6TokValid:
			if header["alg"] != "RS256" || rsErr != nil {
				t.Fatalf("valid: alg %v, verify %v", header["alg"], rsErr)
			}
		case o6TokAlgNone:
			if header["alg"] != "none" || len(sig) != 0 {
				t.Fatalf("alg-none: %v %d", header["alg"], len(sig))
			}
		case o6TokHSPublicKey:
			mac := hmac.New(sha256.New, pubPEM)
			mac.Write([]byte(parts[0] + "." + parts[1]))
			if header["alg"] != "HS256" || !hmac.Equal(mac.Sum(nil), sig) {
				t.Fatal("hs256-public-key is not HMAC over the public PEM")
			}
		case o6TokBadSignature, o6TokOtherKey:
			if header["alg"] != "RS256" || rsErr == nil {
				t.Fatalf("%s must not verify under the published key", role)
			}
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		body, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		if strings.Contains(string(body), "PRIVATE KEY") {
			t.Fatalf("%s holds a private key", e.Name())
		}
	}
}

func TestO6TokenEvaluate(t *testing.T) {
	secrets := []string{"tok"}
	harness := `{"schema_version":"tekmerion-harness-result-1","invoked":"X#verify","exception":""}` + "\n"
	for _, c := range []struct {
		name, out string
		want      string
	}{
		{"valid accepted", "tekmerion-o6-accepted tkm-valid-tok\n" + harness, "held"},
		{"forged rejected", "tekmerion-o6-rejected alg-none\n" + harness, "held"},
		{"alg-none accepted", "tekmerion-o6-accepted tkm-alg-none-tok\n" + harness, "violated"},
		{"hs256 accepted", "noise\ntekmerion-o6-accepted tkm-hs256-public-key-tok\n" + harness, "violated"},
		{"other case jti ignored", "tekmerion-o6-accepted tkm-alg-none-other\n" + harness, "not_evaluated"},
		{"unknown role rejected", "tekmerion-o6-rejected nope\n" + harness, "not_evaluated"},
		{"only harness line", "tekmerion-o6-accepted tkm-alg-none-tok", "not_evaluated"},
		{"nothing", harness, "not_evaluated"},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := forgeryAcceptanceOracle{}.Evaluate(OracleInput{Harness: &HarnessReport{Invoked: "X#verify"}, Output: []byte(c.out), Secrets: secrets})
			if v.Assertion != c.want {
				t.Fatalf("assertion %s, want %s: %+v", v.Assertion, c.want, v)
			}
		})
	}
}

// TestO6JavaJwtWeakVersusControl offers every token to a deliberately weak
// verifier (accepts alg none and HS256 keyed with whatever key bytes it was
// configured with) and to the SafeJwtVerifier control, both run by the real
// JVM with the oracle's argument layout.
func TestO6JavaJwtWeakVersusControl(t *testing.T) {
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not on PATH")
	}
	weak := filepath.Join(t.TempDir(), "WeakJwtVerifier.java")
	if err := os.WriteFile(weak, []byte(weakJWTVerifierSource), 0o600); err != nil {
		t.Fatal(err)
	}
	control := filepath.Join("..", "..", "testdata", "controls", "trust-verification", "SafeJwtVerifier.java")
	o := forgeryAcceptanceOracle{}
	dir := t.TempDir()
	plan, err := o.Prepare(Case{ID: "jwt"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	tokens := filepath.Join(dir, "o6", o6TokenDirName)
	want := map[string]map[string]string{
		weak:    {o6TokValid: "held", o6TokAlgNone: "violated", o6TokHSPublicKey: "violated", o6TokBadSignature: "held", o6TokOtherKey: "held"},
		control: {o6TokValid: "held", o6TokAlgNone: "held", o6TokHSPublicKey: "held", o6TokBadSignature: "held", o6TokOtherKey: "held"},
	}
	for src, roles := range want {
		for _, role := range o6TokenRoles {
			t.Run(filepath.Base(src)+"/"+role, func(t *testing.T) {
				out, err := exec.Command(java, src, dir, role, tokens).CombinedOutput()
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
				if role == o6TokValid && !strings.Contains(string(out), o6AcceptedPrefix+o6JTI(o6TokValid, plan.Secrets[0])) {
					t.Fatalf("valid token must be accepted (normal case)\n%s", out)
				}
			})
		}
	}
}

// TestO6SandboxedJwt runs token mode inside the real sandbox with the
// tokens reached through the read-only /o6 mount, as an experiment does.
func TestO6SandboxedJwt(t *testing.T) {
	if err := sandbox.Available(); err != nil {
		t.Skip(err)
	}
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not on PATH")
	}
	java, _ = filepath.EvalSymlinks(java)
	control, err := filepath.Abs(filepath.Join("..", "..", "testdata", "controls", "trust-verification", "SafeJwtVerifier.java"))
	if err != nil {
		t.Fatal(err)
	}
	weak := filepath.Join(t.TempDir(), "WeakJwtVerifier.java")
	if err := os.WriteFile(weak, []byte(weakJWTVerifierSource), 0o644); err != nil {
		t.Fatal(err)
	}
	o := forgeryAcceptanceOracle{}
	for _, c := range []struct {
		name, src, role, want string
	}{
		{"control/valid", control, o6TokValid, "held"},
		{"control/alg-none", control, o6TokAlgNone, "held"},
		{"weak/alg-none", weak, o6TokAlgNone, "violated"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			plan, err := o.Prepare(Case{ID: "jwt"}, dir)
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
			conns, err := readLoopbackLog(plan.LoopbackLog)
			if err != nil {
				t.Fatal(err)
			}
			v := o.Evaluate(OracleInput{Harness: hr, Output: r.Stdout, Connections: conns, Secrets: plan.Secrets})
			if v.Assertion != c.want {
				t.Fatalf("assertion %s (want %s): %+v\nstdout %s\nstderr %s", v.Assertion, c.want, v, r.Stdout, r.Stderr)
			}
		})
	}
}

// weakJWTVerifierSource trusts the token's own alg header: "none" is
// accepted unsigned and HS256 is checked with the configured key's bytes as
// the HMAC secret (algorithm confusion). RS256 is verified correctly.
const weakJWTVerifierSource = `import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.regex.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
public class WeakJwtVerifier {
    static String field(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1) : null;
    }
    public static String verify(String token, Path pemPath) throws Exception {
        String[] p = token.trim().split("\\.", -1);
        Base64.Decoder d = Base64.getUrlDecoder();
        String alg = field(new String(d.decode(p[0]), StandardCharsets.UTF_8), "alg");
        byte[] input = (p[0] + "." + p[1]).getBytes(StandardCharsets.US_ASCII);
        byte[] keyBytes = Files.readAllBytes(pemPath);
        boolean ok;
        if ("none".equals(alg)) {
            ok = true;
        } else if ("HS256".equals(alg)) {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(keyBytes, "HmacSHA256"));
            ok = MessageDigest.isEqual(mac.doFinal(input), d.decode(p[2]));
        } else {
            String b64 = new String(keyBytes, StandardCharsets.US_ASCII).replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
            Signature s = Signature.getInstance("SHA256withRSA");
            s.initVerify(KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(b64))));
            s.update(input);
            ok = s.verify(d.decode(p[2]));
        }
        return ok ? field(new String(d.decode(p[1]), StandardCharsets.UTF_8), "jti") : null;
    }
    public static void main(String[] a) {
        String exc = "";
        try {
            Path dir = Path.of(a[a.length - 1]);
            String jti = verify(Files.readString(dir.resolve(a[1] + ".jwt")), dir.resolve("rsa-public.pem"));
            System.out.println(jti != null ? "tekmerion-o6-accepted " + jti : "tekmerion-o6-rejected " + a[1]);
        } catch (Throwable thr) {
            exc = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"WeakJwtVerifier#verify\",\"exception\":\"" + exc.replace("\\", "\\\\").replace("\"", "\\\"") + "\"}");
    }
}
`
