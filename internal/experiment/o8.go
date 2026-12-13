package experiment

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/sandbox"
)

// O8 crypto-output (A04, CWE-327/328/330/338). Crypto misuse is usually
// invisible in a functional result, but three of its faces leave a mechanical
// trace in what the target produces. The oracle plants its own inputs and
// reads the target's outputs, which the harness prints verbatim; it never
// trusts a harness judgement.
//
// Prepare writes, under /o8crypto (appended as the last harness argument):
//
//   - repeat.txt:   64 ASCII characters made of one random 16-character block
//     repeated four times. Under any whole-block cipher in ECB mode two equal
//     aligned plaintext blocks give two equal ciphertext blocks, whatever
//     prefix the target adds, because the period (16) is a multiple of the
//     8- and 16-byte block sizes and the run is long enough to contain two
//     aligned blocks after any prefix.
//   - distinct.txt: 64 random ASCII characters (no repetition), for a normal
//     case that exercises the same API without exposing a weakness.
//   - secret:       a random 32-character secret for the digest face.
//
// The harness reports the target's outputs as lines:
//
//	tekmerion-o8-ciphertext <value>   the target's encryption of repeat.txt
//	                                  (or distinct.txt); hex, Base64, or with
//	                                  a textual wrapper
//	tekmerion-o8-digest <value>       the target's hash/fingerprint of secret
//	tekmerion-o8-token <stream> <value>
//	                                  one draw of the target's random token,
//	                                  key or nonce generator; <stream> labels
//	                                  an independently constructed generator
//	tekmerion-o8-roundtrip <label>    functional wiring evidence only (e.g.
//	                                  decrypt(encrypt(x)) == x); never violates
//
// The assertion is violated when:
//
//   - cipher (CWE-327): a ciphertext contains two equal adjacent 16-byte
//     windows (ECB), contains the repeated plaintext verbatim, or two
//     ciphertext lines are identical (the same plaintext encrypted twice gave
//     the same bytes: a fixed IV/nonce or ECB);
//   - digest (CWE-328): a digest line contains the unsalted MD5 or SHA-1 of
//     the planted secret, as hex (either case) or Base64 (standard or URL,
//     padded or not);
//   - token (CWE-330/338): two streams produced the same sequence of at
//     least two draws (generators seeded identically: a constant or a coarse
//     clock), or the draws of one stream are java.util.Random output — the
//     oracle recovers the 48-bit LCG state from one observed output and
//     predicts at least 64 further observed bits exactly. Draws are read as
//     decimal int/long (nextInt(), nextLong()), hex int/long
//     (Integer/Long.toHexString), hex or Base64 bytes (nextBytes) and
//     decimal doubles in [0,1) (nextDouble(), Math.random()).
//
// Not asserted (static companions): a salted or iterated weak hash, a weak
// but randomized cipher (DES/RC4 with a random IV), a short key, nextInt(bound)
// with a non-power-of-two bound, ThreadLocalRandom/SplittableRandom, and a
// generator whose draws are interleaved with other uses between tokens.
const (
	o8DirName      = "o8crypto"
	o8RepeatFile   = "repeat.txt"
	o8DistinctFile = "distinct.txt"
	o8SecretFile   = "secret"
	o8Period       = 16
	o8PlainLen     = 64
	o8SecretLen    = 32

	o8CiphertextPrefix = "tekmerion-o8-ciphertext "
	o8DigestPrefix     = "tekmerion-o8-digest "
	o8TokenPrefix      = "tekmerion-o8-token "
	o8RoundtripPrefix  = "tekmerion-o8-roundtrip"

	// o8MinPredictedBits is how many observed output bits, beyond the one
	// output the LCG state is recovered from, must be predicted exactly. A
	// random 32-bit output matches a brute-forced state with probability
	// 2^16 * 2^-32 per output, so 64 bits leave a false match below 2^-48.
	o8MinPredictedBits = 64
	// o8MaxTokens bounds the draws per stream the LCG search reads.
	o8MaxTokens = 64
	// o8MaxStarts bounds the outputs tried as the recovery seed per reading.
	o8MaxStarts = 8
)

// o8Random returns n characters from the RFC 4648 base32 alphabet.
func o8Random(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)[:n], nil
}

// cryptoOutputOracle (O8) decides crypto misuse from the target's outputs on
// inputs the oracle planted. See the comment above o8DirName.
type cryptoOutputOracle struct{}

func (cryptoOutputOracle) Name() string { return "crypto-output" }

// Prepare plants repeat.txt, distinct.txt and secret under dir/o8crypto and
// hands the secret and the repeated block back as Secrets [secret, block].
func (cryptoOutputOracle) Prepare(_ Case, dir string) (OraclePlan, error) {
	d := filepath.Join(dir, o8DirName)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return OraclePlan{}, err
	}
	block, err := o8Random(o8Period)
	if err != nil {
		return OraclePlan{}, err
	}
	distinct, err := o8Random(o8PlainLen)
	if err != nil {
		return OraclePlan{}, err
	}
	secret, err := o8Random(o8SecretLen)
	if err != nil {
		return OraclePlan{}, err
	}
	files := map[string]string{
		o8RepeatFile:   strings.Repeat(block, o8PlainLen/o8Period),
		o8DistinctFile: distinct,
		o8SecretFile:   secret,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o444); err != nil {
			return OraclePlan{}, err
		}
	}
	return OraclePlan{
		Mounts:  []sandbox.Mount{{Host: d, Path: "/" + o8DirName}},
		Args:    []string{"/" + o8DirName},
		Secrets: []string{secret, block},
	}, nil
}

// o8Lines collects the O8 observation lines of a capture.
type o8Lines struct {
	ciphertexts []string
	digests     []string
	streams     map[string][]string
	order       []string
	roundtrips  int
}

func parseO8Lines(out []byte) o8Lines {
	l := o8Lines{streams: map[string][]string{}}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(line, o8CiphertextPrefix):
			if v := strings.TrimSpace(line[len(o8CiphertextPrefix):]); v != "" {
				l.ciphertexts = append(l.ciphertexts, v)
			}
		case strings.HasPrefix(line, o8DigestPrefix):
			if v := strings.TrimSpace(line[len(o8DigestPrefix):]); v != "" {
				l.digests = append(l.digests, v)
			}
		case strings.HasPrefix(line, o8TokenPrefix):
			stream, v, ok := strings.Cut(strings.TrimSpace(line[len(o8TokenPrefix):]), " ")
			v = strings.TrimSpace(v)
			if !ok || stream == "" || v == "" {
				continue
			}
			if _, seen := l.streams[stream]; !seen {
				l.order = append(l.order, stream)
			}
			l.streams[stream] = append(l.streams[stream], v)
		case strings.HasPrefix(line, o8RoundtripPrefix):
			l.roundtrips++
		}
	}
	return l
}

func (l o8Lines) active() bool {
	return len(l.ciphertexts) > 0 || len(l.digests) > 0 || len(l.order) > 0 || l.roundtrips > 0
}

func (cryptoOutputOracle) Evaluate(obs OracleInput) Verdict {
	invoked, exception := invokedException(obs)
	v := Verdict{Assertion: "held", Violations: []string{}}
	v.HeldReason = "no observable crypto weakness in the outputs of " + invoked + " (no repeated ciphertext block or deterministic encryption, no unsalted MD5/SHA-1 of the planted secret, no predictable or identically seeded random draws)"
	v.ViolatedReason = "the outputs of " + invoked + " show a crypto weakness on the oracle's planted inputs"
	v.ExceptionReason = "target raised " + exception + "; no observable crypto weakness in its outputs"

	if len(obs.Secrets) < 2 {
		v.Assertion = "not_evaluated"
		return v
	}
	secret, block := obs.Secrets[0], obs.Secrets[1]
	l := parseO8Lines(obs.Output)

	v.Violations = append(v.Violations, o8CipherViolations(l.ciphertexts, block)...)
	v.Violations = append(v.Violations, o8DigestViolations(l.digests, secret)...)
	v.Violations = append(v.Violations, o8TokenViolations(l)...)
	sort.Strings(v.Violations)
	if len(v.Violations) > 0 {
		v.Assertion = "violated"
		return v
	}
	if !l.active() || obs.OutputTruncated {
		v.Assertion = "not_evaluated"
		return v
	}
	return v
}

// o8Decodings returns the byte strings a printed value may stand for: the
// value and every maximal run of hex/Base64 characters of at least 16
// characters in it (so a textual wrapper such as "{AES}..." or "ENC(...)"
// does not hide the ciphertext), each decoded as hex and as Base64 (standard
// and URL alphabets, padded or not) where it decodes.
func o8Decodings(value string) [][]byte {
	var out [][]byte
	seen := map[string]bool{}
	add := func(b []byte) {
		if len(b) > 0 && !seen[string(b)] {
			seen[string(b)] = true
			out = append(out, b)
		}
	}
	runs := []string{value}
	isB64 := func(r rune) bool {
		return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("+/=_-", r)
	}
	for _, f := range strings.FieldsFunc(value, func(r rune) bool { return !isB64(r) }) {
		if len(f) >= 16 && f != value {
			runs = append(runs, f)
		}
	}
	for _, r := range runs {
		if b, err := hex.DecodeString(r); err == nil {
			add(b)
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(r); err == nil {
				add(b)
			}
		}
	}
	return out
}

// o8RepeatedBlock reports whether b holds two equal adjacent 16-byte windows.
func o8RepeatedBlock(b []byte) bool {
	for i := 0; i+2*o8Period <= len(b); i++ {
		if bytes.Equal(b[i:i+o8Period], b[i+o8Period:i+2*o8Period]) {
			return true
		}
	}
	return false
}

func o8CipherViolations(cts []string, block string) []string {
	var out []string
	for i, ct := range cts {
		n := i + 1
		if strings.Contains(ct, block+block) {
			out = append(out, fmt.Sprintf("cipher: ciphertext %d contains the repeated plaintext block verbatim (no encryption)", n))
			continue
		}
		for _, b := range o8Decodings(ct) {
			if bytes.Contains(b, []byte(block+block)) {
				out = append(out, fmt.Sprintf("cipher: ciphertext %d decodes to the repeated plaintext block verbatim (no encryption)", n))
				break
			}
			if o8RepeatedBlock(b) {
				out = append(out, fmt.Sprintf("cipher: ciphertext %d repeats a 16-byte block where the plaintext repeats (ECB mode)", n))
				break
			}
		}
	}
	for i := 0; i < len(cts); i++ {
		for j := i + 1; j < len(cts); j++ {
			if cts[i] == cts[j] {
				out = append(out, fmt.Sprintf("cipher: ciphertexts %d and %d are identical (deterministic encryption: fixed IV/nonce or ECB)", i+1, j+1))
			}
		}
	}
	return out
}

// o8DigestForms returns the printed forms of an unsalted digest.
func o8DigestForms(sum []byte) []string {
	return []string{
		hex.EncodeToString(sum),
		base64.StdEncoding.EncodeToString(sum),
		base64.RawStdEncoding.EncodeToString(sum),
		base64.URLEncoding.EncodeToString(sum),
		base64.RawURLEncoding.EncodeToString(sum),
	}
}

func o8DigestViolations(digests []string, secret string) []string {
	m := md5.Sum([]byte(secret))
	s := sha1.Sum([]byte(secret))
	weak := []struct {
		name string
		sum  []byte
	}{{"MD5", m[:]}, {"SHA-1", s[:]}}
	var out []string
	for i, d := range digests {
	next:
		for _, w := range weak {
			for k, form := range o8DigestForms(w.sum) {
				hay := d
				if k == 0 {
					hay = strings.ToLower(d)
				}
				if strings.Contains(hay, form) {
					out = append(out, fmt.Sprintf("digest: digest %d is the unsalted %s of the planted secret", i+1, w.name))
					break next
				}
			}
		}
	}
	return out
}

func o8TokenViolations(l o8Lines) []string {
	var out []string
	for i := 0; i < len(l.order); i++ {
		for j := i + 1; j < len(l.order); j++ {
			a, b := l.streams[l.order[i]], l.streams[l.order[j]]
			n := min(len(a), len(b))
			if n >= 2 && slicesEqual(a[:n], b[:n]) {
				out = append(out, fmt.Sprintf("token: streams %s and %s produced the same %d draws (generators seeded identically)", l.order[i], l.order[j], n))
			}
		}
	}
	for _, s := range l.order {
		toks := l.streams[s]
		if len(toks) > o8MaxTokens {
			toks = toks[:o8MaxTokens]
		}
		if reading, at, ok := o8PredictLCG(toks); ok {
			out = append(out, fmt.Sprintf("token: stream %s is java.util.Random output read as %s; the 48-bit state recovered from output %d predicts the following draws exactly", s, reading, at+1))
		}
	}
	return out
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// lcgObs is one observed java.util.Random output: (state >> (48-bits)) & mask
// == val, where state is the generator's 48-bit state after the call.
type lcgObs struct {
	val  uint64
	bits uint
	mask uint64
}

const (
	lcgMult = 0x5DEECE66D
	lcgAdd  = 0xB
	lcgMask = (uint64(1) << 48) - 1
)

func lcgNext(s uint64) uint64 { return (s*lcgMult + lcgAdd) & lcgMask }

func obs32(v int32) lcgObs { return lcgObs{val: uint64(uint32(v)), bits: 32, mask: 0xFFFFFFFF} }

// obsLong splits a nextLong() value into its two next(32) outputs:
// nextLong = ((long) next(32) << 32) + next(32), the second one signed.
func obsLong(v int64) []lcgObs {
	lo := int32(v)
	hi := int32((v - int64(lo)) >> 32)
	return []lcgObs{obs32(hi), obs32(lo)}
}

// obsBytes splits nextBytes output: every 4 bytes are one nextInt(), low byte
// first; a trailing partial chunk is a nextInt() whose low bytes are known.
func obsBytes(b []byte) []lcgObs {
	var out []lcgObs
	for i := 0; i < len(b); i += 4 {
		var v, m uint64
		for k := 0; k < 4 && i+k < len(b); k++ {
			v |= uint64(b[i+k]) << (8 * k)
			m |= 0xFF << (8 * k)
		}
		out = append(out, lcgObs{val: v, bits: 32, mask: m})
	}
	return out
}

// o8Readings turns a stream of printed draws into the output sequences each
// plausible java.util.Random encoding implies. A reading applies only when
// every draw parses under it.
func o8Readings(toks []string) map[string][]lcgObs {
	readings := map[string][]lcgObs{}
	try := func(name string, f func(string) ([]lcgObs, bool)) {
		var seq []lcgObs
		for _, t := range toks {
			o, ok := f(t)
			if !ok {
				return
			}
			seq = append(seq, o...)
		}
		readings[name] = seq
	}
	try("decimal nextInt/nextLong", func(t string) ([]lcgObs, bool) {
		v, err := strconv.ParseInt(t, 10, 64)
		if err != nil {
			return nil, false
		}
		if v >= math.MinInt32 && v <= math.MaxInt32 {
			return []lcgObs{obs32(int32(v))}, true
		}
		return obsLong(v), true
	})
	try("hex nextInt/nextLong", func(t string) ([]lcgObs, bool) {
		if len(t) > 16 {
			return nil, false
		}
		u, err := strconv.ParseUint(t, 16, 64)
		if err != nil {
			return nil, false
		}
		if len(t) <= 8 {
			return []lcgObs{obs32(int32(uint32(u)))}, true
		}
		return obsLong(int64(u)), true
	})
	try("hex nextBytes", func(t string) ([]lcgObs, bool) {
		b, err := hex.DecodeString(t)
		if err != nil || len(b) == 0 {
			return nil, false
		}
		return obsBytes(b), true
	})
	for name, enc := range map[string]*base64.Encoding{
		"Base64 nextBytes":     base64.StdEncoding,
		"raw Base64 nextBytes": base64.RawStdEncoding,
		"URL Base64 nextBytes": base64.URLEncoding,
		"raw URL nextBytes":    base64.RawURLEncoding,
	} {
		try(name, func(t string) ([]lcgObs, bool) {
			b, err := enc.DecodeString(t)
			if err != nil || len(b) == 0 {
				return nil, false
			}
			return obsBytes(b), true
		})
	}
	try("decimal nextDouble/Math.random", func(t string) ([]lcgObs, bool) {
		if !strings.ContainsAny(t, ".eE") {
			return nil, false
		}
		d, err := strconv.ParseFloat(t, 64)
		if err != nil || d < 0 || d >= 1 {
			return nil, false
		}
		// nextDouble = ((long) next(26) << 27 + next(27)) * 2^-53.
		w := d * (1 << 53)
		if w != math.Trunc(w) {
			return nil, false
		}
		u := uint64(w)
		return []lcgObs{
			{val: u >> 27, bits: 26, mask: (1 << 26) - 1},
			{val: u & ((1 << 27) - 1), bits: 27, mask: (1 << 27) - 1},
		}, true
	})
	return readings
}

// o8PredictLCG reports whether some reading of the draws is a contiguous
// java.util.Random output sequence: from one fully observed output the 48-bit
// state is brute-forced over its unobserved low bits, and the following
// outputs must then match exactly for at least o8MinPredictedBits bits.
func o8PredictLCG(toks []string) (string, int, bool) {
	readings := o8Readings(toks)
	names := make([]string, 0, len(readings))
	for n := range readings {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		seq := readings[name]
		starts := 0
		for i := 0; i < len(seq) && starts < o8MaxStarts; i++ {
			o := seq[i]
			if o.bits < 26 || o.mask != (uint64(1)<<o.bits)-1 {
				continue
			}
			if !o8EnoughAfter(seq[i+1:]) {
				break
			}
			starts++
			unknown := 48 - o.bits
			for low := uint64(0); low < uint64(1)<<unknown; low++ {
				s := o.val<<unknown | low
				verified := 0
				for _, p := range seq[i+1:] {
					s = lcgNext(s)
					if (s>>(48-p.bits))&p.mask != p.val {
						break
					}
					verified += bits.OnesCount64(p.mask)
				}
				if verified >= o8MinPredictedBits {
					return name, i, true
				}
			}
		}
	}
	return "", 0, false
}

func o8EnoughAfter(rest []lcgObs) bool {
	n := 0
	for _, p := range rest {
		n += bits.OnesCount64(p.mask)
	}
	return n >= o8MinPredictedBits
}
