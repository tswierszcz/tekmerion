package validate

import (
	"strings"
	"testing"
)

// Rule 6's static axis: a search from every occurrence entry that proved no
// path contradicts a reproduction, unless a harness rendered from a template
// entered through another (necessarily public) method.
func TestStaticUnreachableContradiction(t *testing.T) {
	const sanitize = "com.google.json.JsonSanitizer#sanitize(Ljava/lang/String;)Ljava/lang/String;"
	static := []Static{
		{Entry: "com.google.json.JsonSanitizer#<clinit>()V", Execution: "completed", Search: "not_found"},
		{Entry: "com.google.json.JsonSanitizer#toString()Ljava/lang/String;", Execution: "completed", Search: "not_found"},
	}
	cases := []struct {
		name      string
		static    []Static
		generated string
		want      bool
	}{
		{"hand-written harness keeps the rule", static, "", true},
		{"rendered harness through another public method", static, sanitize, false},
		{"rendered harness through a searched entry keeps the rule", static, static[1].Entry, true},
		{"a found path is no contradiction", []Static{{Entry: sanitize, Execution: "completed", Search: "found"}}, "", false},
	}
	for _, tc := range cases {
		d := &Decision{Reproduction: "reproduced", Replay: "reproduced"}
		c := Context{Static: tc.static, Experiment: ExperimentEvidence{GeneratedInvoked: tc.generated}}
		got := false
		for _, x := range contradictions(d, c, Output{Decision: "supported"}) {
			got = got || strings.HasPrefix(x, "static-unreachable-but-reproduced")
		}
		if got != tc.want {
			t.Errorf("%s: static-unreachable contradiction = %v, want %v", tc.name, got, tc.want)
		}
	}
}
