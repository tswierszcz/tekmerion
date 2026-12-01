package checker

import (
	"regexp"
	"strings"
)

// RegexMatcher is a minimal line-oriented Matcher: it flags each line matching
// a regular expression. It is the built-in backend so checkers can be written,
// validated and swept with no external scanner; a Semgrep or CodeQL backend
// implements the same Matcher interface when a pilot needs richer patterns.
type RegexMatcher struct {
	re *regexp.Regexp
}

// NewRegexMatcher compiles a per-line pattern.
func NewRegexMatcher(pattern string) (*RegexMatcher, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	return &RegexMatcher{re: re}, nil
}

// Match returns one Match per matching line (1-based line numbers).
func (m *RegexMatcher) Match(path, content string) []Match {
	out := []Match{}
	for i, line := range strings.Split(content, "\n") {
		if m.re.MatchString(line) {
			out = append(out, Match{Path: path, Line: i + 1})
		}
	}
	return out
}
