// Package corpus holds Tekmerion's labelled evaluation corpus: one entry per
// investigated (target, revision, property, unit), each with a human-assigned
// ground-truth verdict. It is the fixed label set OW-4 measures the pipeline
// against, so a later change to a selector, prompt or oracle can report a
// precision/recall delta rather than an opinion. Entries are data, never a
// claim produced by the tool; a label records a reviewer's judgment about a
// known case.
package corpus

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/jsonx"
)

const Schema = "tekmerion-corpus-entry-1"

// Verdict is the reviewer's ground truth for one unit.
const (
	TruePositive  = "true_positive"  // a real, reachable defect of this property
	FalsePositive = "false_positive" // flagged-looking but not a defect of this property
	Unknown       = "unknown"        // deliberately unlabelled; excluded from precision/recall
)

// FPCategories is the closed set of reasons a false positive is a false
// positive. It mirrors Tekmerion's own rejection axes (and the OW-8 validate
// disqualifiers), so metrics can say which category dominates and the plan can
// pivot toward it. A false_positive entry must name exactly one.
var FPCategories = []string{
	"missing_sanitizer",    // the path is guarded by a correct check the analysis did not model
	"unreachable_from_api", // the sink is not reachable from the public API surface
	"test_or_example",      // the code is test, example or documentation code
	"intended_api",         // a documented, intentionally powerful API; the threat model does not grant the premise
	"no_security_effect",   // a real bug with no observable security effect for this property
	"other",
}

// Entry is one labelled unit. Target/Revision/Property/Unit identify what was
// investigated; Verdict and (for false positives) FPCategory are the label;
// Provenance records where the label came from (a confirmed pilot, a hand
// review, a harvested advisory) so a reader can audit it.
type Entry struct {
	Schema     string `json:"schema_version"`
	ID         string `json:"id"`
	Target     string `json:"target"`
	Revision   string `json:"revision"`
	Property   string `json:"property"`
	Unit       string `json:"unit"`
	Verdict    string `json:"verdict"`
	FPCategory string `json:"fp_category,omitempty"`
	CVE        string `json:"cve,omitempty"`
	Provenance string `json:"provenance"`
	Note       string `json:"note,omitempty"`
}

func validCategory(c string) bool {
	for _, k := range FPCategories {
		if k == c {
			return true
		}
	}
	return false
}

// Validate checks one entry's shape and the verdict/category coupling.
func (e Entry) Validate() error {
	if e.Schema != Schema {
		return fmt.Errorf("entry %q: schema must be %s", e.ID, Schema)
	}
	for name, v := range map[string]string{"id": e.ID, "target": e.Target, "revision": e.Revision, "property": e.Property, "unit": e.Unit, "provenance": e.Provenance} {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("entry %q: %s is required", e.ID, name)
		}
	}
	switch e.Verdict {
	case TruePositive, Unknown:
		if e.FPCategory != "" {
			return fmt.Errorf("entry %q: only a false_positive carries an fp_category", e.ID)
		}
	case FalsePositive:
		if !validCategory(e.FPCategory) {
			return fmt.Errorf("entry %q: false_positive needs an fp_category from the closed set", e.ID)
		}
	default:
		return fmt.Errorf("entry %q: verdict must be true_positive, false_positive or unknown", e.ID)
	}
	return nil
}

// Load reads every *.json entry under dir, validates each, and rejects a
// duplicate id so corpus replay can match by id. The returned entries are
// sorted by id for deterministic metrics.
func Load(dir string) ([]Entry, error) {
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	out := make([]Entry, 0, len(names))
	seen := map[string]bool{}
	for _, name := range names {
		raw, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		var e Entry
		if err := jsonx.Decode(raw, &e, false); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(name), err)
		}
		if err := e.Validate(); err != nil {
			return nil, err
		}
		if seen[e.ID] {
			return nil, fmt.Errorf("duplicate corpus entry id %q", e.ID)
		}
		seen[e.ID] = true
		out = append(out, e)
	}
	return out, nil
}
