package scorecard

import (
	"math"
	"path/filepath"
	"testing"
)

func TestWilsonUpperBound(t *testing.T) {
	if got := WilsonUpperBound(0, 0, 1.96); got != 1 {
		t.Fatalf("no observations should give 1, got %v", got)
	}
	// 0 failures in 20 is still well above 5% (small sample), so not trustworthy.
	if ub := WilsonUpperBound(0, 20, 1.96); ub <= 0.05 {
		t.Fatalf("20 clean obs should not clear 5%%: %v", ub)
	}
	// 0 failures in 100 clears 5%.
	if ub := WilsonUpperBound(0, 100, 1.96); ub >= 0.05 {
		t.Fatalf("100 clean obs should clear 5%%: %v", ub)
	}
	// Monotonic: more failures raises the bound.
	if WilsonUpperBound(5, 100, 1.96) <= WilsonUpperBound(1, 100, 1.96) {
		t.Fatal("more failures must not lower the bound")
	}
}

func TestTrustThreshold(t *testing.T) {
	s := New()
	p := DefaultPolicy()
	// Below MinSamples: never trusted even if all correct.
	for range 10 {
		s.Observe("haiku", "file-confinement/filesystem-escape", true)
	}
	if s.Trusted("haiku", "file-confinement/filesystem-escape", p) {
		t.Fatal("trusted below MinSamples")
	}
	// Accumulate clean observations until trust is earned; it should take
	// roughly 77 at the default bar, never fewer than ~70.
	s2 := New()
	n := 0
	for !s2.Trusted("haiku", "c", p) {
		s2.Observe("haiku", "c", true)
		n++
		if n > 200 {
			t.Fatal("trust never earned on a clean stream")
		}
	}
	if n < 70 {
		t.Fatalf("trust earned too cheaply after %d clean obs", n)
	}
	// One miss after trust drops it back below the bar.
	s2.Observe("haiku", "c", false)
	if s2.Trusted("haiku", "c", p) {
		t.Fatalf("a fresh miss should revoke trust at %d obs", n)
	}
}

func TestShadowDeterministicAndRate(t *testing.T) {
	if Shadow("k", 0) || !Shadow("k", 1) {
		t.Fatal("rate 0 must never shadow; rate 1 must always")
	}
	// Deterministic for a given key.
	if Shadow("req-42", 0.5) != Shadow("req-42", 0.5) {
		t.Fatal("shadow not deterministic for a key")
	}
	// Roughly the requested fraction over many distinct keys.
	hits := 0
	const N = 20000
	for i := range N {
		if Shadow("req-"+itoa(i), 0.05) {
			hits++
		}
	}
	frac := float64(hits) / float64(N)
	if math.Abs(frac-0.05) > 0.01 {
		t.Fatalf("shadow fraction %.4f far from 0.05", frac)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	s := New()
	s.Observe("m", "c1", true)
	s.Observe("m", "c1", false)
	s.Observe("m", "c2", true)
	path := filepath.Join(t.TempDir(), "sc.json")
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c := got.Cell("m", "c1"); c.Correct != 1 || c.Incorrect != 1 {
		t.Fatalf("round-trip lost c1: %+v", c)
	}
	// Absent file loads an empty scorecard, not an error.
	empty, err := Load(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil || empty.Cell("x", "y").total() != 0 {
		t.Fatalf("absent file should load empty: %v", err)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	n := len(b)
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	return string(b[n:])
}

func TestChooseRouting(t *testing.T) {
	s := New()
	p := DefaultPolicy()
	// No cheap model: always flagship.
	if r := s.Choose("c", "opus", "", p, 0.05, "k"); r.Model != "opus" || r.Shadow {
		t.Fatalf("no cheap route should be flagship: %+v", r)
	}
	// Cheap not yet trusted: flagship.
	if r := s.Choose("c", "opus", "haiku", p, 0.05, "k"); r.Model != "opus" {
		t.Fatalf("untrusted cheap should fall back to flagship: %+v", r)
	}
	// Earn trust for haiku on class c.
	for !s.Trusted("haiku", "c", p) {
		s.Observe("haiku", "c", true)
	}
	// With shadow rate 0, a trusted cheap model is always used.
	if r := s.Choose("c", "opus", "haiku", p, 0, "k"); r.Model != "haiku" || r.Shadow {
		t.Fatalf("trusted cheap with no shadow should be used: %+v", r)
	}
	// With shadow rate 1, every trusted call shadows on the flagship.
	if r := s.Choose("c", "opus", "haiku", p, 1, "k"); r.Model != "opus" || !r.Shadow {
		t.Fatalf("shadow rate 1 should run the flagship as a shadow: %+v", r)
	}
}
