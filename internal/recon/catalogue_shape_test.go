package recon

import (
	"encoding/json"
	"testing"
)

// TestCatalogueEveryPropertyLoads guards the catalogue's shape: every object
// that looks like a property (it has an "id" and a "boundary") must sit in the
// top-level "properties" array and load through selectProperty. A property
// spliced into another array (instruction_sources) parses as valid JSON but is
// invisible to Recon, Hunt and experiments.
func TestCatalogueEveryPropertyLoads(t *testing.T) {
	var doc interface{}
	if err := json.Unmarshal(catalogue, &doc); err != nil {
		t.Fatal(err)
	}
	var walk func(v interface{}, path string, out map[string]string)
	walk = func(v interface{}, path string, out map[string]string) {
		switch x := v.(type) {
		case map[string]interface{}:
			id, okID := x["id"].(string)
			if _, okB := x["boundary"]; okID && okB {
				out[id] = path
			}
			for k, c := range x {
				walk(c, path+"."+k, out)
			}
		case []interface{}:
			for _, c := range x {
				walk(c, path+"[]", out)
			}
		}
	}
	found := map[string]string{}
	walk(doc, "$", found)
	if len(found) == 0 {
		t.Fatal("no properties found")
	}
	for id, path := range found {
		if path != "$.properties[]" {
			t.Errorf("property %q sits at %s, not in the top-level properties array", id, path)
		}
		if _, err := selectProperty(id); err != nil {
			t.Errorf("property %q does not load: %v", id, err)
		}
	}
	for _, id := range []string{"trust-verification", "query-injection", "file-confinement"} {
		if _, ok := found[id]; !ok {
			t.Errorf("property %q missing", id)
		}
	}
}
