package hunt

import (
	"slices"
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/sourceindex"
	"github.com/tswierszcz/tekmerion/internal/state"
)

func TestAdvisoryTerms(t *testing.T) {
	tokens, methods := advisoryTerms("An LDAP Injection in LdapIdentityBackend.doGetIdentity of org.apache.kerby; " +
		"search() builds the filter and getIdentity is public. Users should search and load safely.")
	for _, c := range []string{"LdapIdentityBackend", "LDAP", "kerby"} {
		if !tokens[c] {
			t.Errorf("token %s missing", c)
		}
	}
	for _, m := range []string{"doGetIdentity", "search", "getIdentity"} {
		if !methods[m] {
			t.Errorf("method %s not marked as code", m)
		}
	}
	// "load" appears only as an English word: never a method term.
	if methods["load"] || methods["should"] {
		t.Errorf("plain words taken as methods: %v", methods)
	}
}

func TestSelectAdvisory(t *testing.T) {
	in := &Intake{CVE: "CVE-2023-25613", Advisory: []AdvisoryText{{SHA256: "sha256:x", Text: []byte("LDAP injection in the LdapIdentityBackend of Apache Kerby (doGetIdentity).")}}}
	ids := []string{"u-dn", "u-get", "u-other", "u-witness"}
	classes := map[string][]string{
		"u-get":     {"org.apache.kerby.kerberos.kdc.identitybackend.LdapIdentityBackend"},
		"u-dn":      {"org.apache.kerby.kerberos.kdc.identitybackend.LdapIdentityBackend$Helper"},
		"u-witness": {"org.apache.kerby.Front", "org.apache.kerby.kerberos.kdc.identitybackend.LdapIdentityBackend"},
		"u-other":   {"org.apache.kerby.Other"},
	}
	methods := map[string][]string{"u-get": {"doGetIdentity", "getIdentity"}, "u-witness": {"lookup"}, "u-other": {"search"}, "u-dn": {"toDn"}}
	entries := map[string]sourceindex.Method{
		"u-get":     {Class: "org.apache.kerby.kerberos.kdc.identitybackend.LdapIdentityBackend", Name: "getIdentity"},
		"u-dn":      {Class: "org.apache.kerby.kerberos.kdc.identitybackend.LdapIdentityBackend$Helper", Name: "toDn"},
		"u-witness": {Class: "org.apache.kerby.Front", Name: "lookup"},
		"u-other":   {Class: "org.apache.kerby.Other", Name: "search"},
	}
	units := advisoryUnits{IDs: ids, Classes: classes, Methods: methods, Entries: entries, Paths: map[string]int{"u-dn": 0, "u-other": 2}}
	sel, prov, err := selectAdvisory(in, units)
	if err != nil {
		t.Fatal(err)
	}
	// Named units first, then the rest of the plan nearest the effect call
	// (u-other has a 2-node path, u-dn none).
	if !slices.Equal(sel, []string{"u-get", "u-witness", "u-other", "u-dn"}) || !slices.Equal(prov.Direct, []string{"u-get", "u-witness"}) {
		t.Fatalf("selected %v direct %v", sel, prov.Direct)
	}
	a := prov.Advisory
	// u-get: entry class (2) + witness method doGetIdentity (3); u-witness:
	// LdapIdentityBackend on its witness path (1).
	if a == nil || a.Fallback || a.Scores["u-get"] != 5 || a.Scores["u-witness"] != 1 || !slices.Equal(prov.Selected, sel) {
		t.Fatalf("provenance: %+v %+v", prov, a)
	}
	if !strings.Contains(strings.Join(prov.Gaps, "\n"), AdvisoryBasis) {
		t.Errorf("basis not stated in gaps: %v", prov.Gaps)
	}

	// An advisory naming no unit's code selects every planned unit.
	in.Advisory[0].Text = []byte("A remote attacker can read arbitrary entries.")
	sel, prov, err = selectAdvisory(in, units)
	if err != nil || !slices.Equal(sel, []string{"u-other", "u-dn", "u-get", "u-witness"}) || !prov.Advisory.Fallback {
		t.Fatalf("fallback: %v %+v %v", sel, prov.Advisory, err)
	}

	// Neither patch nor advisory: refused.
	if _, _, err := selectAdvisory(&Intake{CVE: "CVE-1"}, units); err == nil {
		t.Fatal("intake without patch or advisory accepted")
	}
}

// TestSelectAdvisoryRanksAndPromotes covers the bench20 losses: an advisory
// naming Validator.getValidDirectoryPath (ESAPI CVE-2022-23457) must put the
// deferred DefaultValidator#getValidDirectoryPath unit first, ahead of planned
// units that only share a class name, and never promote a deferred unit for a
// class name alone.
func TestSelectAdvisoryRanksAndPromotes(t *testing.T) {
	in := &Intake{CVE: "CVE-2022-23457", Advisory: []AdvisoryText{{SHA256: "sha256:x", Text: []byte(
		"Path traversal in the OWASP Enterprise Security API. The default implementation of `Validator.getValidDirectoryPath(String, String, File, boolean)` may incorrectly treat the tested input string as a child of the specified parent directory.")}}}
	ids := []string{"p-validator", "p-date", "p-other", "d-dir", "d-validator-class", "d-dir-iface"}
	entries := map[string]sourceindex.Method{
		"p-validator":       {Class: "org.owasp.esapi.Validator", Name: "isValidInput"},
		"p-date":            {Class: "org.owasp.esapi.reference.DefaultValidator", Name: "getValidDate"},
		"p-other":           {Class: "org.owasp.esapi.waf.Rule", Name: "check"},
		"d-dir":             {Class: "org.owasp.esapi.reference.DefaultValidator", Name: "getValidDirectoryPath"},
		"d-validator-class": {Class: "org.owasp.esapi.Validator", Name: "getValidDate"},
		"d-dir-iface":       {Class: "org.owasp.esapi.Validator", Name: "getValidDirectoryPath"},
	}
	classes, methods := map[string][]string{}, map[string][]string{}
	for id, e := range entries {
		classes[id], methods[id] = []string{e.Class}, []string{e.Name}
	}
	outside := map[string]bool{"d-dir": true, "d-validator-class": true, "d-dir-iface": true}
	units := advisoryUnits{IDs: ids, Classes: classes, Methods: methods, Entries: entries, Outside: outside, Paths: map[string]int{"p-other": 1, "p-date": 3}}
	sel, prov, err := selectAdvisory(in, units)
	if err != nil {
		t.Fatal(err)
	}
	// d-dir-iface: entry method 8 + entry class Validator 2; d-dir: entry
	// method 8; p-validator: class only (planned) 2. d-validator-class is a
	// deferred class-only match: never promoted. Then the planned rest by path.
	if !slices.Equal(sel, []string{"d-dir-iface", "d-dir", "p-validator", "p-other", "p-date"}) {
		t.Fatalf("ranked selection %v (scores %v)", sel, prov.Advisory.Scores)
	}
	if prov.Advisory.Fallback || !prov.Advisory.Matches[0].Promoted || prov.Advisory.Matches[2].Promoted || prov.Advisory.Matches[0].Score != 10 {
		t.Fatalf("provenance %+v", prov.Advisory.Matches)
	}
	if !strings.Contains(strings.Join(prov.Gaps, "\n"), "promoted") {
		t.Errorf("promotion not stated in gaps: %v", prov.Gaps)
	}

	// Fallback never selects deferred units.
	in.Advisory[0].Text = []byte("A remote attacker can read arbitrary files.")
	sel, prov, err = selectAdvisory(in, units)
	if err != nil || !prov.Advisory.Fallback || !slices.Equal(sel, []string{"p-other", "p-date", "p-validator"}) {
		t.Fatalf("fallback %v %+v %v", sel, prov.Advisory, err)
	}
}

func TestPromoteAndRankedCoverage(t *testing.T) {
	cov := []state.CoverageUnit{
		{CoverageSeed: state.CoverageSeed{ID: "a", Status: "planned"}},
		{CoverageSeed: state.CoverageSeed{ID: "b", Status: "deferred", Reason: "outside selected Recon context"}},
		{CoverageSeed: state.CoverageSeed{ID: "c", Status: "deferred", Reason: "outside selected Recon context"}},
		{CoverageSeed: state.CoverageSeed{ID: "d", Status: "planned"}},
	}
	promote(cov, []string{"c", "d"}, map[string]bool{"b": true, "c": true})
	if cov[1].Status != "deferred" || cov[2].Status != "planned" || cov[2].Reason != PromotedReason || cov[3].Reason != "" {
		t.Fatalf("promote: %+v", cov)
	}
	var got []string
	for _, u := range rankedCoverage(cov, []string{"c", "d"}) {
		got = append(got, u.ID)
	}
	if !slices.Equal(got, []string{"c", "d", "a", "b"}) {
		t.Fatalf("ranked coverage %v", got)
	}
}

func TestAdvisoryContext(t *testing.T) {
	if advisoryContext("CVE-1", nil) != nil {
		t.Fatal("context without advisory")
	}
	big := strings.Repeat("é", MaxAdvisoryContextBytes)
	a := advisoryContext("CVE-1", []AdvisoryText{{SHA256: "sha256:a", Text: []byte("first")}, {SHA256: "sha256:b", Text: []byte(big)}})
	if !a.Truncated || len(a.Text) > MaxAdvisoryContextBytes || !strings.HasPrefix(a.Text, "first\n\n") || len(a.SourceSHAs) != 2 {
		t.Fatalf("bounded context: truncated=%v len=%d", a.Truncated, len(a.Text))
	}
	if !strings.HasSuffix(a.Text, "é") {
		t.Error("truncation split a UTF-8 rune")
	}

	c := testContext()
	before := c.Identity
	withAdvisory(&c, a)
	if c.Identity == before || c.Identity != identity(c) || c.Advisory != a {
		t.Fatal("advisory not bound into the context identity")
	}
	if !strings.Contains(promptFor(defaultProperty(t)), "advisory, when present") {
		t.Error("prompt does not describe the advisory")
	}
}
