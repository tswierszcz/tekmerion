package recon

import (
	_ "embed"
	"fmt"

	"github.com/tswierszcz/tekmerion/internal/jsonx"
)

//go:embed owasp.json
var owaspMap []byte

// OWASPCategory is one pinned OWASP Top 10 class: an id (for example "A05") and
// its title. The id is a reporting label a property may carry; the CWE ids on
// the property remain the primary classification key.
type OWASPCategory struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

type owaspDoc struct {
	Schema     string          `json:"schema_version"`
	Source     string          `json:"source"`
	Revision   string          `json:"revision"`
	Note       string          `json:"note"`
	Categories []OWASPCategory `json:"categories"`
}

// OWASPCategories returns the pinned category list. The export reads it to turn
// a property's `owasp` id into an id+title label without hardcoding the list.
func OWASPCategories() ([]OWASPCategory, error) {
	var doc owaspDoc
	if err := jsonx.Decode(owaspMap, &doc, false); err != nil {
		return nil, fmt.Errorf("owasp map: %w", err)
	}
	if len(doc.Categories) == 0 {
		return nil, fmt.Errorf("owasp map has no categories")
	}
	seen := map[string]bool{}
	for _, c := range doc.Categories {
		if c.ID == "" || c.Title == "" {
			return nil, fmt.Errorf("owasp map has an empty category id or title")
		}
		if seen[c.ID] {
			return nil, fmt.Errorf("owasp map has duplicate category %q", c.ID)
		}
		seen[c.ID] = true
	}
	return doc.Categories, nil
}

// OWASPTitle returns the title for a pinned category id, or ok=false when the id
// is not in the map. An empty id returns ok=false.
func OWASPTitle(id string) (string, bool) {
	if id == "" {
		return "", false
	}
	cats, err := OWASPCategories()
	if err != nil {
		return "", false
	}
	for _, c := range cats {
		if c.ID == id {
			return c.Title, true
		}
	}
	return "", false
}
