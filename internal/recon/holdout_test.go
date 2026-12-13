package recon

import (
	"slices"
	"strings"
	"testing"
)

// TestSelectHeldOut: a held-out exemplar is dropped from the property, the
// others stay, and an id that is not an exemplar of the selected property (a
// typo, or another property's exemplar) or a repeated id is rejected.
func TestSelectHeldOut(t *testing.T) {
	full, err := selectProperty("crypto-misuse")
	if err != nil {
		t.Fatal(err)
	}
	p, err := SelectHeldOut("crypto-misuse", []string{"CVE-2019-3795"})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Exemplars) != len(full.Exemplars)-1 || slices.ContainsFunc(p.Exemplars, func(e Exemplar) bool { return e.CVE == "CVE-2019-3795" }) {
		t.Fatalf("held-out exemplar still present: %+v", p.Exemplars)
	}
	if !slices.ContainsFunc(p.Exemplars, func(e Exemplar) bool { return e.CVE == "CVE-2019-16303" }) {
		t.Fatal("non-held-out exemplar dropped")
	}
	again, _ := selectProperty("crypto-misuse")
	if len(again.Exemplars) != len(full.Exemplars) {
		t.Fatal("hold-out mutated the catalogue")
	}
	if none, err := SelectHeldOut("crypto-misuse", nil); err != nil || len(none.Exemplars) != len(full.Exemplars) {
		t.Fatalf("empty hold-out changed the property: %v", err)
	}
	for _, bad := range [][]string{{"CVE-0000-0000"}, {"CVE-2018-1002200"}, {"CVE-2019-3795", "CVE-2019-3795"}} {
		if _, err := SelectHeldOut("crypto-misuse", bad); err == nil || !strings.Contains(err.Error(), "held-out exemplar") {
			t.Errorf("hold-out %v accepted: %v", bad, err)
		}
	}
	got, err := normalizeHeldOut("crypto-misuse", []string{"CVE-2019-3795", "CVE-2019-16303"})
	if err != nil || !slices.Equal(got, []string{"CVE-2019-16303", "CVE-2019-3795"}) {
		t.Fatalf("normalized hold-out: %v %v", got, err)
	}
}

// TestHeldOutKeepsUnitIdentity: exemplars never enter canonicalUnit, so a run
// with every exemplar held out plans exactly the units a normal run plans.
func TestHeldOutKeepsUnitIdentity(t *testing.T) {
	all, err := AllProperties()
	if err != nil {
		t.Fatal(err)
	}
	c := Context{Repository: "example", ScenarioSHA: hash([]byte("scenario"))}
	entry := Entry{Subsystem: "fx"}
	entry.Method.Class, entry.Method.Name, entry.Method.Descriptor = "fx.A", "m", "()V"
	for _, full := range all {
		if len(full.Exemplars) == 0 {
			continue
		}
		ids := []string{}
		for _, e := range full.Exemplars {
			ids = append(ids, e.CVE)
		}
		ablated, err := SelectHeldOut(full.ID, ids)
		if err != nil {
			t.Fatal(err)
		}
		if len(ablated.Exemplars) != 0 {
			t.Fatalf("%s: exemplars left after holding out all", full.ID)
		}
		a, ra := canonicalUnit(c, entry, full)
		b, rb := canonicalUnit(c, entry, ablated)
		if a != b || ra != rb {
			t.Errorf("%s: hold-out changed unit identity", full.ID)
		}
	}
}
