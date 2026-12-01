package checker

import (
	"slices"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/sast"
)

// A command-execution-flavoured pattern: a Commandline exec of a caller value.
func cmdMatcher(t *testing.T) Matcher {
	t.Helper()
	m, err := NewRegexMatcher(`createArg\(\)\.setValue`)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestValidateDualControl(t *testing.T) {
	m := cmdMatcher(t)
	good := Controls{
		PreFix:  []Source{{Path: "Commandline.java", Content: "cl.createArg().setValue(userArg);"}},
		Fix:     []Source{{Path: "Fixed.java", Content: "cl.createArg().setValue(quoteAndEscape(userArg));\n// still matches — this is a BAD checker if it fires here"}},
		Control: []Source{{Path: "Safe.java", Content: "cl.addArguments(fixedAllowlist);"}},
	}
	// The matcher DOES match the fix line too (the fix kept the call), so the
	// gate must reject this over-broad checker.
	if _, err := Validate("cmd-1", "command-execution", m, good); err == nil {
		t.Fatal("over-broad checker that matches the fix was accepted")
	}

	// A precise checker: matches the vulnerable splice, not the escaped fix.
	precise, err := NewRegexMatcher(`setValue\(userArg\)`)
	if err != nil {
		t.Fatal(err)
	}
	c := Controls{
		PreFix:  []Source{{Path: "Commandline.java", Content: "cl.createArg().setValue(userArg);"}},
		Fix:     []Source{{Path: "Fixed.java", Content: "cl.createArg().setValue(quoteAndEscape(userArg));"}},
		Control: []Source{{Path: "Safe.java", Content: "cl.addArguments(allowlist);"}},
	}
	chk, err := Validate("cmd-2", "command-execution", precise, c)
	if err != nil {
		t.Fatalf("precise checker rejected: %v", err)
	}
	if chk.Property != "command-execution" {
		t.Fatalf("wrong property: %q", chk.Property)
	}
}

func TestValidateRejectsTooNarrow(t *testing.T) {
	m, _ := NewRegexMatcher(`THIS_NEVER_APPEARS`)
	_, err := Validate("x", "p", m, Controls{PreFix: []Source{{Path: "a", Content: "nothing here"}}})
	if err == nil {
		t.Fatal("checker that misses the pre-fix code was accepted")
	}
}

func TestValidateNeedsPreFix(t *testing.T) {
	m, _ := NewRegexMatcher(`.`)
	if _, err := Validate("x", "p", m, Controls{}); err == nil {
		t.Fatal("accepted with no pre-fix fixture")
	}
}

func TestSweepAndVariantUnits(t *testing.T) {
	precise, _ := NewRegexMatcher(`setValue\(userArg\)`)
	chk, err := Validate("cmd", "command-execution", precise, Controls{
		PreFix: []Source{{Path: "Commandline.java", Content: "setValue(userArg)"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	tree := []Source{
		{Path: "a/One.java", Content: "x\nsetValue(userArg)\ny"},     // match at line 2
		{Path: "a/Two.java", Content: "setValue(userArg)"},           // match at line 1
		{Path: "a/Safe.java", Content: "setValue(escaped(userArg))"}, // no match
	}
	findings := chk.Sweep(tree)
	if len(findings) != 2 || findings[0].Sink.Path != "a/One.java" || findings[0].Sink.Line != 2 {
		t.Fatalf("unexpected sweep result: %+v", findings)
	}
	if findings[0].Tool != "checker" || findings[0].RuleID != "cmd" {
		t.Fatalf("finding not shaped for the selector: %+v", findings[0])
	}

	units := []sast.UnitSpan{
		{UnitID: "unit-one", Spans: []sast.Span{{Path: "a/One.java", Start: 1, End: 10}}},
	}
	sel, unreached := chk.VariantUnits(tree, units)
	if !slices.Equal(sel, []string{"unit-one"}) {
		t.Fatalf("expected unit-one selected, got %v", sel)
	}
	// Two.java's match reaches no unit -> a dormant lead.
	if len(unreached) != 1 || unreached[0].Sink.Path != "a/Two.java" {
		t.Fatalf("expected Two.java unreached, got %+v", unreached)
	}
}
