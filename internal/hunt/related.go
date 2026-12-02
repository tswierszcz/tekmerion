package hunt

import (
	"encoding/json"

	"github.com/tswierszcz/tekmerion/internal/sourceindex"
)

// callSiteHops bounds how many method bodies CallSiteOf follows from the
// anchor before giving up.
const callSiteHops = 3

// SameDefectClass reports whether two candidate canonicals describe the same
// kind of defect: same repository, property boundary, property version and
// mechanism key. Only the target method, path and anchor may differ.
func SameDefectClass(a, b string) bool {
	var x, y []string
	if json.Unmarshal([]byte(a), &x) != nil || json.Unmarshal([]byte(b), &y) != nil || len(x) != 7 || len(y) != 7 {
		return false
	}
	return x[0] == y[0] && x[4] == y[4] && x[5] == y[5] && x[6] == y[6]
}

// CallSiteOf reports whether a candidate anchored at anchor, in the Hunt
// context c, reaches the method target through calls: a name called in the
// anchor names a context method whose body calls the next, and so on, within
// callSiteHops bodies, ending at target. Such a candidate is the call site of
// the defect in target — the same defect reported where it is invoked rather
// than where it happens (AbstractZipUnArchiver#execute's
// `extractFileIfIncluded(...)` reaching AbstractUnArchiver#extractFile).
//
// It is a textual heuristic over the saved context, like the context's own
// reference ordering: names match every overload, receivers are not resolved
// and names in comments or strings count. It groups findings for reporting;
// it never merges candidates or changes their evidence.
func CallSiteOf(c Context, anchor string, target sourceindex.Method) bool {
	bodies := map[string][]string{} // method name -> bodies in context
	found := false
	for i, m := range c.Methods {
		if m.Method.Class == target.Class && m.Method.Name == target.Name && m.Method.Descriptor == target.Descriptor {
			found = true
		}
		if text, ok := methodText(c, i); ok {
			bodies[m.Method.Name] = append(bodies[m.Method.Name], text)
		}
	}
	if !found {
		return false
	}
	seen := map[string]bool{}
	names := calledNames(anchor)
	for hop := 0; hop <= callSiteHops && len(names) > 0; hop++ {
		next := []string{}
		for _, n := range names {
			if seen[n] {
				continue
			}
			seen[n] = true
			if n == target.Name {
				return true
			}
			for _, body := range bodies[n] {
				next = append(next, calledNames(body)...)
			}
		}
		names = next
	}
	return false
}

// methodText is the saved excerpt of the i-th context method: method
// excerpts are stored in the same order as the methods.
func methodText(c Context, i int) (string, bool) {
	n := -1
	for _, e := range c.Excerpts {
		if e.Kind != "method" {
			continue
		}
		if n++; n == i {
			return e.Text, true
		}
	}
	return "", false
}

func calledNames(text string) []string {
	out := []string{}
	for _, m := range referencePattern.FindAllStringSubmatch(text, -1) {
		out = append(out, m[1])
	}
	return out
}
