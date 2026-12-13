package hunt

import (
	"slices"
	"strings"
	"testing"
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
	sel, prov, err := selectAdvisory(in, ids, classes, methods)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sel, []string{"u-get", "u-witness"}) {
		t.Fatalf("selected %v", sel)
	}
	a := prov.Advisory
	if a == nil || a.Fallback || a.Scores["u-get"] != 3 || a.Scores["u-witness"] != 2 || !slices.Equal(prov.Selected, sel) {
		t.Fatalf("provenance: %+v %+v", prov, a)
	}
	if !strings.Contains(strings.Join(prov.Gaps, "\n"), AdvisoryBasis) {
		t.Errorf("basis not stated in gaps: %v", prov.Gaps)
	}

	// An advisory naming no unit's code selects every planned unit.
	in.Advisory[0].Text = []byte("A remote attacker can read arbitrary entries.")
	sel, prov, err = selectAdvisory(in, ids, classes, methods)
	if err != nil || !slices.Equal(sel, []string{"u-dn", "u-get", "u-other", "u-witness"}) || !prov.Advisory.Fallback {
		t.Fatalf("fallback: %v %+v %v", sel, prov.Advisory, err)
	}

	// Neither patch nor advisory: refused.
	if _, _, err := selectAdvisory(&Intake{CVE: "CVE-1"}, ids, classes, methods); err == nil {
		t.Fatal("intake without patch or advisory accepted")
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
