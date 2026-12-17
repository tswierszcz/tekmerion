package experiment

import (
	"testing"

	"github.com/tswierszcz/tekmerion/internal/hunt"
)

// TestApplyProbes maps a candidate's benign/breakout paths onto the default
// object-exposure cases by id, including the guided corrected controls, and
// leaves other args and other cases untouched.
func TestApplyProbes(t *testing.T) {
	cases := []Case{
		{ID: "benign", Role: "normal", Args: []string{"class.name"}},
		{ID: "breakout", Role: "candidate", Args: []string{"class"}},
		{ID: "corrected-breakout", Role: "control", Args: []string{"class"}},
		{ID: "corrected-benign", Role: "control", Args: []string{"class.name"}},
		{ID: "other", Role: "normal", Args: []string{"keep"}},
	}
	got := applyProbes(cases, &hunt.Probes{Benign: "value", Breakout: "declaringClass.classLoader"})
	want := map[string]string{
		"benign":             "value",
		"breakout":           "declaringClass.classLoader",
		"corrected-breakout": "declaringClass.classLoader",
		"corrected-benign":   "value",
		"other":              "keep",
	}
	for _, c := range got {
		if len(c.Args) != 1 || c.Args[0] != want[c.ID] {
			t.Errorf("case %s args = %v, want %q", c.ID, c.Args, want[c.ID])
		}
	}
	// The input slice is not mutated.
	if cases[0].Args[0] != "class.name" {
		t.Error("applyProbes mutated the input cases")
	}
}
