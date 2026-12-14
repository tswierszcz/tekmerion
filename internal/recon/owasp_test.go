package recon

import (
	"slices"
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/jsonx"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
)

// TestPropertyIdentityTokensFrozen guards the OW-0 promise that adding schema-3
// classification fields never changes an existing unit identity. canonicalUnit
// derives a unit id only from the property's Boundary and Version (plus
// repository, method, subsystem and scenario); freezing those two tokens for
// the shipped properties makes any accidental change to them fail here.
func TestPropertyIdentityTokensFrozen(t *testing.T) {
	for _, want := range []struct{ id, boundary, version string }{
		{"file-confinement", "caller-controlled-input=>filesystem-scope", "file-confinement-1"},
		{"command-execution", "caller-controlled-input=>process-execution-scope", "command-execution-1"},
	} {
		p, err := selectProperty(want.id)
		if err != nil {
			t.Fatalf("selectProperty(%q): %v", want.id, err)
		}
		if p.Boundary != want.boundary || p.Version != want.version {
			t.Fatalf("%s identity tokens changed: boundary=%q version=%q", want.id, p.Boundary, p.Version)
		}
	}
}

// TestCatalogueClassificationConsistent checks every catalogue property's
// schema-3 labels: a non-empty CWE list, an OWASP id that exists in the pinned
// map, a known oracle and a valid evidence class. selectProperty already
// enforces the oracle/evidence-class enums; this also ties the owasp id to the
// pinned category list, which selectProperty does not load.
func TestCatalogueClassificationConsistent(t *testing.T) {
	var doc catalogueDoc
	if err := jsonx.Decode(catalogue, &doc, false); err != nil {
		t.Fatal(err)
	}
	if len(doc.Properties) == 0 {
		t.Fatal("catalogue has no properties")
	}
	for _, raw := range doc.Properties {
		p, err := selectProperty(raw.ID)
		if err != nil {
			t.Fatalf("selectProperty(%q): %v", raw.ID, err)
		}
		if len(p.CWE) == 0 {
			t.Errorf("property %q has no cwe", p.ID)
		}
		if _, ok := OWASPTitle(p.OWASP); !ok {
			t.Errorf("property %q owasp id %q not in the pinned map", p.ID, p.OWASP)
		}
		if p.Oracle == "" {
			t.Errorf("property %q names no oracle", p.ID)
		}
		if p.EvidenceClass == "" {
			t.Errorf("property %q names no evidence_class", p.ID)
		}
	}
}

func TestOWASPCategoriesPinned(t *testing.T) {
	cats, err := OWASPCategories()
	if err != nil {
		t.Fatal(err)
	}
	if len(cats) != 10 {
		t.Fatalf("expected 10 OWASP categories, got %d", len(cats))
	}
	if title, ok := OWASPTitle("A05"); !ok || title != "Injection" {
		t.Fatalf("A05 title = %q, ok=%v", title, ok)
	}
	if _, ok := OWASPTitle("A99"); ok {
		t.Fatal("unknown OWASP id reported as known")
	}
	if _, ok := OWASPTitle(""); ok {
		t.Fatal("empty OWASP id reported as known")
	}
}

// TestClassificationFieldsOutOfCanonicalUnit changes every schema-3 label on a
// property value and confirms the unit id is unchanged: identity must depend on
// Boundary and Version alone, never on the new fields.
func TestClassificationFieldsOutOfCanonicalUnit(t *testing.T) {
	p, err := selectProperty("")
	if err != nil {
		t.Fatal(err)
	}
	c := Context{Repository: "https://example.invalid/repo", ScenarioSHA: hash([]byte("scenario"))}
	entry := Entry{Method: sourceindex.Method{Class: "example.API", Name: "write", Descriptor: "(Ljava/lang/String;)V"}, Subsystem: "example"}
	base, refs := canonicalUnit(c, entry, p)

	p.CWE = []string{"999"}
	p.OWASP = "A10"
	p.Oracle = "canary-disclosure"
	p.EvidenceClass = "static_only"
	p.SASTRules = []string{"some/rule"}
	p.Sanitizers = []CallSet{{DeclaredClassPrefix: "x", Methods: []string{"y"}}}
	got, again := canonicalUnit(c, entry, p)
	if got != base || !slices.Equal([]string{refs}, []string{again}) {
		t.Fatal("schema-3 classification fields leaked into the unit identity")
	}
}

func TestNegativeSpacePresentAndValidated(t *testing.T) {
	// Every shipped property documents its A06 negative-space angle.
	for _, id := range []string{
		"file-confinement", "command-execution",
		"file-read-confinement", "xml-external-entity", "unsafe-deserialization",
		"expression-injection", "outbound-request", "resource-exhaustion",
		"markup-injection", "log-and-header-injection", "query-injection",
		"ldap-filter-injection", "xpath-injection", "open-redirect",
		"crypto-misuse",
	} {
		p, err := selectProperty(id)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.NegativeSpace) == 0 {
			t.Errorf("property %q has no negative_space entries", id)
		}
		for _, q := range p.NegativeSpace {
			if q == "" {
				t.Errorf("property %q has an empty negative_space entry", id)
			}
		}
	}
}

func TestWave1PropertiesCatalogued(t *testing.T) {
	want := map[string]struct{ version, owasp, oracle string }{
		"file-read-confinement":    {"file-read-confinement-1", "A01", "canary-disclosure"},
		"xml-external-entity":      {"xml-external-entity-1", "A05", "canary-disclosure"},
		"unsafe-deserialization":   {"unsafe-deserialization-1", "A08", "evaluation-sentinel"},
		"expression-injection":     {"expression-injection-1", "A05", "evaluation-sentinel"},
		"outbound-request":         {"outbound-request-1", "A01", "loopback-listener"},
		"resource-exhaustion":      {"resource-exhaustion-1", "A10", "bounded-measurement"},
		"markup-injection":         {"markup-injection-1", "A05", "markup-structure"},
		"log-and-header-injection": {"log-and-header-injection-1", "A09", "line-structure"},
		"query-injection":          {"query-injection-1", "A05", "query-structure"},
		"ldap-filter-injection":    {"ldap-filter-injection-1", "A05", "filter-structure"},
		"xpath-injection":          {"xpath-injection-1", "A05", "xpath-structure"},
		"open-redirect":            {"open-redirect-1", "A01", "redirect-target"},
		"crypto-misuse":            {"crypto-misuse-1", "A04", "crypto-output"},
		"property-path-reflection": {"property-path-reflection-1", "A01", "object-exposure"},
	}
	// noPublicExemplar names properties whose catalogue status records why no
	// public CVE can serve as an exemplar; every other property needs one.
	noPublicExemplar := map[string]bool{"xpath-injection": true}
	for id, w := range want {
		p, err := selectProperty(id)
		if err != nil {
			t.Fatalf("selectProperty(%q): %v", id, err)
		}
		if p.Version != w.version || p.OWASP != w.owasp || p.Oracle != w.oracle || p.EvidenceClass != "observable" {
			t.Errorf("%s mismatch: got version=%q owasp=%q oracle=%q class=%q", id, p.Version, p.OWASP, p.Oracle, p.EvidenceClass)
		}
		if len(p.SASTRules) == 0 || len(p.EffectCalls) == 0 {
			t.Errorf("%s missing sast_rules/effect_calls", id)
		}
		switch {
		case noPublicExemplar[id] && (len(p.Exemplars) != 0 || !strings.Contains(p.Status, "No exemplar")):
			t.Errorf("%s: exemplar exemption needs no exemplars and a status saying why", id)
		case !noPublicExemplar[id] && len(p.Exemplars) == 0:
			t.Errorf("%s missing exemplars", id)
		}
	}
}
