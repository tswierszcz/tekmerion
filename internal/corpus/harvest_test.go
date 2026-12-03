package corpus

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestHarvestMavenAdvisories(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Known pilot advisory: dom4j XXE (CWE-611) with fix commit.
	write("advisories/GHSA-dom4j.json", `{
	  "id": "GHSA-xxxx-dom4-jxxe",
	  "aliases": ["CVE-2020-10683"],
	  "summary": "XXE in dom4j",
	  "database_specific": {"cwe_ids": ["CWE-611"]},
	  "affected": [{"package": {"ecosystem": "Maven", "name": "org.dom4j:dom4j"}, "ranges": [{"events": [{"fixed": "2.1.3"}]}]}],
	  "references": [{"type": "WEB", "url": "https://github.com/dom4j/dom4j/commit/a8228522a99a02146106672a34c104adbda5c658"}]
	}`)
	// Known pilot advisory: plexus-utils cmdi (CWE-078 with leading zero).
	write("advisories/GHSA-plexus.json", `{
	  "id": "GHSA-aaaa-plex-cmdi",
	  "aliases": ["CVE-2017-1000487"],
	  "summary": "Command injection in plexus-utils",
	  "database_specific": {"cwe_ids": ["CWE-078"]},
	  "affected": [{"package": {"ecosystem": "Maven", "name": "org.codehaus.plexus:plexus-utils"}, "ranges": [{"events": [{"fixed": "3.0.16"}]}]}],
	  "references": [{"type": "FIX", "url": "https://github.com/codehaus-plexus/plexus-utils/commit/b38a1b3a4352303e4312b2bb601a0d7ec6e28f3d"}]
	}`)
	// Non-Maven ecosystem must be skipped.
	write("advisories/GHSA-npm.json", `{
	  "id": "GHSA-npm1-0000-0000",
	  "database_specific": {"cwe_ids": ["CWE-611"]},
	  "affected": [{"package": {"ecosystem": "npm", "name": "foo"}}],
	  "references": [{"type": "FIX", "url": "https://github.com/a/b/commit/1234567"}]
	}`)
	// Missing GitHub fix commit must be skipped.
	write("advisories/GHSA-nofix.json", `{
	  "id": "GHSA-nofx-0000-0000",
	  "database_specific": {"cwe_ids": ["CWE-502"]},
	  "affected": [{"package": {"ecosystem": "Maven", "name": "a:b"}}],
	  "references": [{"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-0001"}]
	}`)

	rep, err := Harvest(dir, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Schema != HarvestSchema || rep.Scanned != 4 || len(rep.Candidates) != 2 {
		t.Fatalf("unexpected harvest report: %+v", rep)
	}
	if rep.Candidates[0].CVE != "CVE-2017-1000487" || !slices.Equal(rep.Candidates[0].Properties, []string{"command-execution"}) {
		t.Fatalf("first candidate mismatch: %+v", rep.Candidates[0])
	}
	if rep.Candidates[1].CVE != "CVE-2020-10683" || !slices.Equal(rep.Candidates[1].Properties, []string{"xml-external-entity"}) {
		t.Fatalf("second candidate mismatch: %+v", rep.Candidates[1])
	}

	filtered, err := Harvest(dir, "xml-external-entity", 0)
	if err != nil || len(filtered.Candidates) != 1 || filtered.Candidates[0].CVE != "CVE-2020-10683" {
		t.Fatalf("property filter failed: %v %+v", err, filtered)
	}
	if _, err := Harvest(dir, "no-such-property", 0); err == nil {
		t.Fatal("unknown property filter accepted")
	}
}
