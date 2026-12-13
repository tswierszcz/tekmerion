package export

import (
	"strings"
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
		"oracle not implemented":   {recon.Property{ID: "d", Oracle: "static-only"}, true},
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
	for _, id := range []string{
		"file-confinement", "command-execution",
		"file-read-confinement", "xml-external-entity", "unsafe-deserialization",
		"expression-injection", "outbound-request", "resource-exhaustion",
		"markup-injection", "log-and-header-injection", "query-injection",
		"ldap-filter-injection", "xpath-injection", "open-redirect",
		"crypto-misuse",
	} {
		p, err := recon.SelectProperty(id)
		if err != nil {
			t.Fatal(err)
		}
		if d := darkCoverage(p); d != nil {
			t.Errorf("%s unexpectedly dark: %+v", id, d)
		}
	}
}

func TestNegativeSpaceLeadsRenderedApartFromCoverage(t *testing.T) {
	r := &Report{Findings: []Finding{}, Coverage: []Unit{}, Gaps: []string{}, Summary: Summary{Coverage: map[string]int{}},
		Leads: []Lead{{Status: "dormant", EntryID: "fx.A#run()V", Question: "Is there a containment check?", Observation: "none before the write", Citations: []string{"src/A.java:10-12"}}}}
	md := Markdown(r)
	if !strings.Contains(md, "## Negative-space leads") || !strings.Contains(md, "| dormant | fx.A#run()V |") {
		t.Fatalf("lead section missing:\n%s", md)
	}
	if len(r.Coverage) != 0 || len(r.Findings) != 0 {
		t.Fatal("a lead must not become coverage or a finding")
	}
}
