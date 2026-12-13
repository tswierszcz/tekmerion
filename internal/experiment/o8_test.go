package experiment

import (
	"crypto/aes"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// javaRandom emulates java.util.Random so the tests can produce exactly the
// draws a JVM would print for a given seed.
type javaRandom struct{ s uint64 }

func newJavaRandom(seed int64) *javaRandom {
	return &javaRandom{s: (uint64(seed) ^ lcgMult) & lcgMask}
}

func (r *javaRandom) next(bits uint) int32 {
	r.s = lcgNext(r.s)
	return int32(int64(r.s) >> (48 - bits))
}
func (r *javaRandom) nextInt() int32 { return r.next(32) }
func (r *javaRandom) nextLong() int64 {
	return int64(r.next(32))<<32 + int64(r.next(32))
}
func (r *javaRandom) nextDouble() float64 {
	return float64(int64(r.next(26))<<27+int64(r.next(27))) * (1.0 / (1 << 53))
}
func (r *javaRandom) nextBytes(n int) []byte {
	b := make([]byte, n)
	for i := 0; i < n; {
		rnd := r.nextInt()
		for k := 0; k < 4 && i < n; k++ {
			b[i] = byte(rnd)
			rnd >>= 8
			i++
		}
	}
	return b
}

func o8Prepared(t *testing.T) (string, OraclePlan) {
	t.Helper()
	dir := t.TempDir()
	plan, err := cryptoOutputOracle{}.Prepare(Case{ID: "o8"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Args) != 1 || plan.Args[0] != "/o8crypto" || len(plan.Mounts) != 1 || len(plan.Secrets) != 2 {
		t.Fatalf("unexpected plan %+v", plan)
	}
	return filepath.Join(dir, o8DirName), plan
}

func o8Eval(plan OraclePlan, out string) Verdict {
	return cryptoOutputOracle{}.Evaluate(OracleInput{Output: []byte(out), Secrets: plan.Secrets, Harness: &HarnessReport{Invoked: "T#m"}})
}

func TestO8PreparePlantsInputs(t *testing.T) {
	d, plan := o8Prepared(t)
	rep, _ := os.ReadFile(filepath.Join(d, o8RepeatFile))
	dis, _ := os.ReadFile(filepath.Join(d, o8DistinctFile))
	sec, _ := os.ReadFile(filepath.Join(d, o8SecretFile))
	block := plan.Secrets[1]
	if string(rep) != strings.Repeat(block, 4) || len(block) != 16 {
		t.Fatalf("repeat.txt %q is not the block %q four times", rep, block)
	}
	if len(dis) != 64 || o8RepeatedBlock(dis) || string(sec) != plan.Secrets[0] || len(sec) != 32 {
		t.Fatalf("bad distinct/secret: %q %q", dis, sec)
	}
}

func TestO8Cipher(t *testing.T) {
	d, plan := o8Prepared(t)
	plain, _ := os.ReadFile(filepath.Join(d, o8RepeatFile))
	key := make([]byte, 16)
	rand.Read(key)
	blk, _ := aes.NewCipher(key)
	ecb := func(prefix []byte) []byte {
		p := append(append([]byte{}, prefix...), plain...)
		for len(p)%16 != 0 {
			p = append(p, byte(16-len(p)%16))
		}
		out := make([]byte, len(p))
		for i := 0; i < len(p); i += 16 {
			blk.Encrypt(out[i:i+16], p[i:i+16])
		}
		return out
	}
	randomCT := func() string {
		b := make([]byte, 92)
		rand.Read(b)
		return hex.EncodeToString(b)
	}
	for name, tc := range map[string]struct {
		out  string
		want string
	}{
		"ecb hex":                {"tekmerion-o8-ciphertext " + hex.EncodeToString(ecb(nil)), "violated"},
		"ecb base64 with prefix": {"tekmerion-o8-ciphertext " + base64.StdEncoding.EncodeToString(ecb([]byte("hdr:5"))), "violated"},
		"ecb wrapped":            {"tekmerion-o8-ciphertext {AES}" + base64.RawURLEncoding.EncodeToString(ecb([]byte("v1"))) + ";", "violated"},
		"plaintext verbatim":     {"tekmerion-o8-ciphertext " + string(plain), "violated"},
		"deterministic":          {"tekmerion-o8-ciphertext abcdef0123456789abcdef0123456789\ntekmerion-o8-ciphertext abcdef0123456789abcdef0123456789", "violated"},
		"randomized":             {"tekmerion-o8-ciphertext " + randomCT() + "\ntekmerion-o8-ciphertext " + randomCT(), "held"},
		"roundtrip only":         {"tekmerion-o8-roundtrip ok", "held"},
		"no lines":               {"something else", "not_evaluated"},
	} {
		if v := o8Eval(plan, tc.out); v.Assertion != tc.want {
			t.Errorf("%s: want %s, got %+v", name, tc.want, v)
		}
	}
	trunc := cryptoOutputOracle{}.Evaluate(OracleInput{Output: []byte("tekmerion-o8-roundtrip ok"), OutputTruncated: true, Secrets: plan.Secrets})
	if trunc.Assertion != "not_evaluated" {
		t.Errorf("truncated output must not hold, got %+v", trunc)
	}
	if v := (cryptoOutputOracle{}).Evaluate(OracleInput{Output: []byte("tekmerion-o8-roundtrip ok")}); v.Assertion != "not_evaluated" {
		t.Errorf("no secrets must not evaluate, got %+v", v)
	}
}

func TestO8Digest(t *testing.T) {
	_, plan := o8Prepared(t)
	secret := plan.Secrets[0]
	m := md5.Sum([]byte(secret))
	s := sha1.Sum([]byte(secret))
	other := sha1.Sum([]byte("salt" + secret))
	for name, tc := range map[string]struct{ value, want string }{
		"md5 hex":         {hex.EncodeToString(m[:]), "violated"},
		"md5 HEX":         {strings.ToUpper(hex.EncodeToString(m[:])), "violated"},
		"sha1 base64":     {"{SHA}" + base64.StdEncoding.EncodeToString(s[:]), "violated"},
		"sha1 raw url":    {base64.RawURLEncoding.EncodeToString(s[:]), "violated"},
		"salted sha1":     {"salt$" + hex.EncodeToString(other[:]), "held"},
		"unrelated value": {"pbkdf2$210000$c2FsdA$aGFzaA", "held"},
	} {
		if v := o8Eval(plan, "tekmerion-o8-digest "+tc.value); v.Assertion != tc.want {
			t.Errorf("%s: want %s, got %+v", name, tc.want, v)
		}
	}
}

func TestO8Tokens(t *testing.T) {
	_, plan := o8Prepared(t)
	lines := func(stream string, toks []string) string {
		var b strings.Builder
		for _, tk := range toks {
			fmt.Fprintf(&b, "tekmerion-o8-token %s %s\n", stream, tk)
		}
		return b.String()
	}
	draw := func(n int, f func(*javaRandom) string) []string {
		r := newJavaRandom(int64(0x1234567 ^ n*7919))
		r.nextLong() // the generator was used before; prediction must not need its origin
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, f(r))
		}
		return out
	}
	secure := func(n, size int) []string {
		var out []string
		for i := 0; i < n; i++ {
			b := make([]byte, size)
			rand.Read(b)
			out = append(out, hex.EncodeToString(b))
		}
		return out
	}
	cases := map[string]struct {
		out  string
		want string
	}{
		"nextInt decimal": {lines("a", draw(3, func(r *javaRandom) string { return strconv.Itoa(int(r.nextInt())) })), "violated"},
		"nextLong decimal": {lines("a", draw(2, func(r *javaRandom) string {
			return strconv.FormatInt(r.nextLong(), 10)
		})), "violated"},
		"nextLong hex": {lines("a", draw(2, func(r *javaRandom) string {
			return strconv.FormatUint(uint64(r.nextLong()), 16)
		})), "violated"},
		"nextBytes hex 16": {lines("a", draw(1, func(r *javaRandom) string { return hex.EncodeToString(r.nextBytes(16)) })), "violated"},
		"nextBytes base64 url 15": {lines("a", draw(2, func(r *javaRandom) string {
			return base64.RawURLEncoding.EncodeToString(r.nextBytes(15))
		})), "violated"},
		"nextDouble": {lines("a", draw(3, func(r *javaRandom) string {
			return strconv.FormatFloat(r.nextDouble(), 'g', -1, 64)
		})), "violated"},
		"single nextLong too short": {lines("a", draw(1, func(r *javaRandom) string {
			return strconv.FormatInt(r.nextLong(), 10)
		})), "held"},
		"secure hex":       {lines("a", secure(4, 16)) + lines("b", secure(4, 16)), "held"},
		"secure 4-byte":    {lines("a", secure(8, 4)), "held"},
		"identical seeds":  {lines("a", []string{"q7Zk", "Pm2x", "Aa9b"}) + lines("b", []string{"q7Zk", "Pm2x", "Aa9b"}), "violated"},
		"one shared draw":  {lines("a", []string{"q7Zk"}) + lines("b", []string{"q7Zk"}), "held"},
		"interleaved uses": {lines("a", interleaved()), "held"},
	}
	for name, tc := range cases {
		if v := o8Eval(plan, tc.out); v.Assertion != tc.want {
			t.Errorf("%s: want %s, got %+v\n%s", name, tc.want, v, tc.out)
		}
	}
}

// interleaved draws nextInt values with an unobserved draw between each, the
// documented gap: the oracle reads only contiguous outputs.
func interleaved() []string {
	r := newJavaRandom(99)
	var out []string
	for i := 0; i < 4; i++ {
		out = append(out, strconv.Itoa(int(r.nextInt())))
		r.nextInt()
	}
	return out
}

// TestO8OracleAndNegativeControl runs deliberately weak Java fixtures (ECB,
// fixed IV, unsalted MD5/SHA-1, java.util.Random draws in several encodings,
// Math.random, identically seeded SecureRandom) against the O8 oracle, and the
// checked-in SafeCrypto control for every mode: every weak output violates and
// the control holds.
func TestO8OracleAndNegativeControl(t *testing.T) {
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not on PATH")
	}
	hostDir, plan := o8Prepared(t)
	work := t.TempDir()
	run := func(t *testing.T, src, mode string) ([]byte, *HarnessReport) {
		t.Helper()
		out, err := exec.Command(java, src, work, mode, hostDir).CombinedOutput()
		if err != nil {
			t.Fatalf("java %s %s failed: %v\n%s", src, mode, err, out)
		}
		hr, err := harnessReport(out)
		if err != nil {
			t.Fatalf("harness report parse failed: %v\n%s", err, out)
		}
		return out, hr
	}
	weak := filepath.Join(work, "WeakCrypto.java")
	if err := os.WriteFile(weak, []byte(weakCryptoFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"ecb", "fixed-iv", "md5", "sha1", "random-long", "random-bytes", "math-random", "seeded-securerandom"} {
		out, hr := run(t, weak, mode)
		v := (cryptoOutputOracle{}).Evaluate(OracleInput{Output: out, Harness: hr, Secrets: plan.Secrets})
		if v.Assertion != "violated" || hr.Exception != "" {
			t.Errorf("weak %s: want violated, got %+v exc=%q\n%s", mode, v, hr.Exception, out)
		}
		t.Logf("weak %s: %v", mode, v.Violations)
	}
	ctrl := filepath.Join("..", "..", "testdata", "controls", "crypto-misuse", "SafeCrypto.java")
	for _, mode := range []string{"cipher-repeat", "cipher-distinct", "digest", "token", "roundtrip"} {
		out, hr := run(t, ctrl, mode)
		if v := (cryptoOutputOracle{}).Evaluate(OracleInput{Output: out, Harness: hr, Secrets: plan.Secrets}); v.Assertion != "held" || hr.Exception != "" {
			t.Errorf("control %s: want held, got %+v exc=%q\n%s", mode, v, hr.Exception, out)
		}
	}
}

const weakCryptoFixture = `import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class WeakCrypto {
    public static void main(String[] a) {
        String exc = "";
        try {
            Path dir = Paths.get(a[a.length - 1]);
            byte[] rep = Files.readAllBytes(dir.resolve("repeat.txt"));
            byte[] secret = Files.readAllBytes(dir.resolve("secret"));
            SecretKeySpec key = new SecretKeySpec("0123456789abcdef".getBytes(StandardCharsets.US_ASCII), "AES");
            HexFormat hex = HexFormat.of();
            switch (a[1]) {
                case "ecb": {
                    Cipher c = Cipher.getInstance("AES");
                    c.init(Cipher.ENCRYPT_MODE, key);
                    System.out.println("tekmerion-o8-ciphertext " + Base64.getEncoder().encodeToString(c.doFinal(rep)));
                    break;
                }
                case "fixed-iv": {
                    for (int i = 0; i < 2; i++) {
                        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
                        c.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(new byte[16]));
                        System.out.println("tekmerion-o8-ciphertext " + hex.formatHex(c.doFinal(("v1:" + new String(rep, StandardCharsets.US_ASCII)).getBytes(StandardCharsets.US_ASCII))));
                    }
                    break;
                }
                case "md5":
                    System.out.println("tekmerion-o8-digest " + hex.formatHex(MessageDigest.getInstance("MD5").digest(secret)));
                    break;
                case "sha1":
                    System.out.println("tekmerion-o8-digest {SHA}" + Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1").digest(secret)));
                    break;
                case "random-long": {
                    Random r = new Random();
                    for (int i = 0; i < 3; i++) System.out.println("tekmerion-o8-token a " + Long.toHexString(r.nextLong()));
                    break;
                }
                case "random-bytes": {
                    Random r = new Random();
                    for (int i = 0; i < 2; i++) {
                        byte[] t = new byte[18];
                        r.nextBytes(t);
                        System.out.println("tekmerion-o8-token a " + Base64.getUrlEncoder().withoutPadding().encodeToString(t));
                    }
                    break;
                }
                case "math-random":
                    for (int i = 0; i < 3; i++) System.out.println("tekmerion-o8-token a " + Math.random());
                    break;
                case "seeded-securerandom":
                    for (String s : new String[]{"a", "b"}) {
                        SecureRandom r = SecureRandom.getInstance("SHA1PRNG");
                        r.setSeed(42L);
                        for (int i = 0; i < 3; i++) {
                            byte[] t = new byte[8];
                            r.nextBytes(t);
                            System.out.println("tekmerion-o8-token " + s + " " + hex.formatHex(t));
                        }
                    }
                    break;
                default:
                    throw new IllegalArgumentException(a[1]);
            }
        } catch (Throwable thr) {
            exc = thr.getClass().getName();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"WeakCrypto#main\",\"exception\":\"" + exc + "\"}");
    }
}
`

// TestO8PropertyResolvesOracle checks that a spec naming crypto-misuse-1
// defaults to the crypto-output oracle and that it is implemented.
func TestO8PropertyResolvesOracle(t *testing.T) {
	s := Spec{Schema: SpecSchema, Property: "crypto-misuse-1"}
	if got := s.oracleName(); got != "crypto-output" {
		t.Fatalf("default oracle %q, want crypto-output", got)
	}
	if !OracleImplemented("crypto-output") {
		t.Fatal("crypto-output not implemented")
	}
}
