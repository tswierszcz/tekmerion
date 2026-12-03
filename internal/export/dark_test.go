package export

import (
	"testing"

	"github.com/tswierszcz/tekmerion/internal/recon"
)

func TestDarkCoverage(t *testing.T) {
	for name, tc := range map[string]struct {
		p    recon.Property
		dark bool
	}{
		"implemented observable":   {recon.Property{ID: "a", Oracle: "filesystem-escape", EvidenceClass: "observable"}, false},
		"static_only":              {recon.Property{ID: "b", Oracle: "filesystem-escape", EvidenceClass: "static_only"}, true},
		"no oracle":                {recon.Property{ID: "c"}, true},
		"oracle not implemented":   {recon.Property{ID: "d", Oracle: "loopback-listener"}, true},
		"implemented, empty class": {recon.Property{ID: "e", Oracle: "canary-disclosure"}, false},
	} {
		d := darkCoverage(tc.p)
		if (d != nil) != tc.dark {
			t.Errorf("%s: dark=%v, got %+v", name, tc.dark, d)
		}
		if d != nil && (d.Status != "dark" || d.Property != tc.p.ID || d.Reason == "") {
			t.Errorf("%s: malformed %+v", name, d)
		}
	}
	// Every catalogue property shipped today is observable with an implemented oracle.
	for _, id := range []string{"file-confinement", "command-execution"} {
		p, err := recon.SelectProperty(id)
		if err != nil {
			t.Fatal(err)
		}
		if d := darkCoverage(p); d != nil {
			t.Errorf("%s unexpectedly dark: %+v", id, d)
		}
	}
}
