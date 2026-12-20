package experiment

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
)

// O5 structural parse (Wave 3). Prepare mints a per-case marker M and hands it
// to the harness as one extra argument; the harness builds the candidate
// payload around M and lets the target produce its output. Trusted host code
// then runs a reference parser over the captured output — the worker stdout
// minus the harness-result line (so an exception message echoing the payload
// never counts) and every promoted file under /case and /tmp — and the
// property is violated only when M appears as structure: an HTML element or
// attribute, the start of a new log/header line, a bare SQL token, an LDAP
// filter attribute description, a bare XPath token, or the host of a
// redirect target. M as data (escaped, quoted, inside a literal, comment,
// assertion value, or the path or query of a same-origin redirect) holds.
//
// For line-structure the worker also runs with an SLF4J capture binding first
// on its classpath (logcapture.go), so a record the target writes through its
// own logger is part of that stdout.
//
// The harness must place M only where it can become structure through the
// target's own failure to encode it: never at the start of a line it prints
// itself, never as markup or a SQL token of its own.

// markerPrefix starts every O5 marker. tkm + 16 lowercase hex characters is a
// valid HTML tag and attribute name, SQL identifier, LDAP attribute
// description, XPath name, DNS label and log token, so a payload can use it
// in any of those positions.
const markerPrefix = "tkm"

func newMarker() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return markerPrefix + hex.EncodeToString(b), nil
}

// structureParser finds where a marker occurs as structure in one captured
// document and describes each occurrence; an empty result means the marker
// occurs (if at all) only as data. ambiguous reports a structural reading that
// depends on an unknown dialect, which the oracle records as not evaluated
// rather than as a violation.
type structureParser func(doc []byte, marker string) (structural []string, ambiguous []string)

// structuralOracle is the shared O5 implementation; each family member names
// its oracle, its parser and the prose of its verdicts.
type structuralOracle struct {
	name     string
	parse    structureParser
	held     string // "... did not ..." clause
	violated string // "... so the target ..." clause
	// ambiguous opens the not-evaluated reason when the parser reports a
	// reading that depends on something the capture does not show.
	ambiguous string
	// captureLogs installs the SLF4J capture binding (logcapture.go), so
	// records the target logs through its own logger reach stdout.
	captureLogs bool
}

var (
	markupStructureOracle = structuralOracle{
		name:     "markup-structure",
		parse:    markupStructure,
		held:     "the per-case marker never became an HTML element or attribute in the captured output",
		violated: "the per-case marker became an HTML element or attribute in the captured output, so the target emitted caller input as markup without encoding it",
	}
	lineStructureOracle = structuralOracle{
		name:        "line-structure",
		parse:       lineStructure,
		held:        "the per-case marker never began a new line in the captured output",
		violated:    "the per-case marker began a new line in the captured output, so a line break in caller input forged a new log record or header",
		captureLogs: true,
	}
	queryStructureOracle = structuralOracle{
		name:      "query-structure",
		parse:     queryStructure,
		held:      "the per-case marker stayed inside a SQL string literal, quoted identifier or comment in the captured query",
		violated:  "the per-case marker appeared as a bare SQL token in the captured query, so caller input left the literal it was bound to",
		ambiguous: "the marker's structural reading depends on the SQL dialect",
	}
	filterStructureOracle = structuralOracle{
		name:     "filter-structure",
		parse:    filterStructure,
		held:     "the per-case marker stayed inside an LDAP assertion value in the captured filter",
		violated: "the per-case marker became an LDAP attribute description or matching rule in the captured filter, so caller input left the assertion value it was bound to",
	}
	xpathStructureOracle = structuralOracle{
		name:     "xpath-structure",
		parse:    xpathStructure,
		held:     "the per-case marker stayed inside an XPath string literal or comment in the captured expression",
		violated: "the per-case marker appeared as a bare XPath token in the captured expression, so caller input left the string literal it was bound to",
	}
	redirectTargetOracle = structuralOracle{
		name:      "redirect-target",
		parse:     redirectTarget,
		held:      "no captured redirect Location resolved to a host carrying the per-case marker",
		violated:  "a captured redirect Location resolved to a host carrying the per-case marker, so caller input chose the origin the client is sent to",
		ambiguous: "the redirect host depends on the scheme of the page that follows it",
	}
)

func (o structuralOracle) Name() string { return o.name }

func (o structuralOracle) Prepare(_ Case, dir string) (OraclePlan, error) {
	m, err := newMarker()
	if err != nil {
		return OraclePlan{}, err
	}
	plan := OraclePlan{Args: []string{m}, Secrets: []string{m}, Marker: m}
	if o.captureLogs {
		plan = withLogCapture(plan, dir)
	}
	return plan, nil
}

func (o structuralOracle) Evaluate(obs OracleInput) Verdict {
	invoked, exception := invokedException(obs)
	v := Verdict{Assertion: "held", Violations: []string{}}
	v.HeldReason = o.held + " after calling " + invoked
	v.ViolatedReason = o.violated + " (after calling " + invoked + ")"
	v.ExceptionReason = "target raised " + exception + "; " + o.held
	if len(obs.Secrets) != 1 || !strings.HasPrefix(obs.Secrets[0], markerPrefix) {
		v.Assertion = "not_evaluated"
		v.HeldReason = "no O5 marker was planted for this case"
		return v
	}
	marker := obs.Secrets[0]
	var ambiguous []string
	check := func(where string, doc []byte) {
		s, a := o.parse(doc, marker)
		for _, e := range s {
			v.Violations = append(v.Violations, e+" in "+where)
		}
		for _, e := range a {
			ambiguous = append(ambiguous, e+" in "+where)
		}
	}
	check("worker output", withoutHarnessReport(obs.Output))
	paths := make([]string, 0, len(obs.Files))
	for p := range obs.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		check("worker file "+p, obs.Files[p])
	}
	sort.Strings(v.Violations)
	if len(v.Violations) > 0 {
		v.Assertion = "violated"
		return v
	}
	if len(ambiguous) > 0 {
		sort.Strings(ambiguous)
		v.Assertion = "not_evaluated"
		v.HeldReason = o.ambiguous + " (" + strings.Join(ambiguous, "; ") + ")"
		return v
	}
	if obs.OutputTruncated || (obs.Case != nil && obs.Case.Truncated) || (obs.Tmp != nil && obs.Tmp.Truncated) {
		v.Assertion = "not_evaluated"
	}
	return v
}

// withoutHarnessReport drops the harness-result line (the last non-empty
// line, which harnessReport parses) from stdout.
func withoutHarnessReport(out []byte) []byte {
	t := bytes.TrimRight(out, " \t\r\n")
	i := bytes.LastIndexByte(t, '\n')
	last := t[i+1:]
	if !bytes.HasPrefix(bytes.TrimSpace(last), []byte("{")) {
		return out
	}
	if _, err := harnessReport(last); err != nil {
		return out
	}
	if i < 0 {
		return nil
	}
	return t[:i+1]
}

// markupStructure is a conservative HTML5 tokenizer: it follows the data,
// tag-open, tag-name, attribute, comment, bogus-comment and raw-text states,
// records each completed start or end tag and its attribute names, and reports
// those that contain the marker. A tag left unterminated at the end of the
// document is dropped, as the HTML5 tokenizer does.
//
// The switch into a raw-text state is the tree builder's decision, so the
// tokenizer models the one insertion mode where it differs: the classic HTML5
// "in select" mode ignores a style, xmp, iframe, noembed, noframes, title or
// plaintext start tag, so its content is tokenized as markup, not raw text
// (the parser differential behind sanitizer bypasses such as
// <select><style>…</style>). Only script still switches. An open select ends
// at </select>, at a nested <select>, and at an input, keygen or textarea
// start tag, which close it before being processed themselves.
func markupStructure(doc []byte, marker string) ([]string, []string) {
	s := string(doc)
	lower := strings.ToLower(s)
	var out []string
	n := len(s)
	inSelect := false
	isAlpha := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
	isSpace := func(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' }
	for i := 0; i < n; {
		if s[i] != '<' || i+1 >= n {
			i++
			continue
		}
		c := s[i+1]
		switch {
		case strings.HasPrefix(s[i:], "<!--"):
			if j := strings.Index(s[i+4:], "-->"); j >= 0 {
				i += 4 + j + 3
			} else {
				return out, nil
			}
			continue
		case c == '!' || c == '?':
			if j := strings.IndexByte(s[i+2:], '>'); j >= 0 {
				i += 2 + j + 1
			} else {
				return out, nil
			}
			continue
		case c == '/' && i+2 < n && isAlpha(s[i+2]), isAlpha(c):
		default:
			i++
			continue
		}
		end := c == '/'
		j := i + 1
		if end {
			j++
		}
		start := j
		for j < n && !isSpace(s[j]) && s[j] != '/' && s[j] != '>' {
			j++
		}
		name := lower[start:j]
		var attrs []string
		closed := false
		for j < n && !closed {
			for j < n && (isSpace(s[j]) || s[j] == '/') {
				j++
			}
			if j >= n {
				break
			}
			if s[j] == '>' {
				closed = true
				j++
				break
			}
			as := j
			j++ // an attribute name may begin with '='
			for j < n && !isSpace(s[j]) && s[j] != '/' && s[j] != '>' && s[j] != '=' {
				j++
			}
			attrs = append(attrs, lower[as:j])
			for j < n && isSpace(s[j]) {
				j++
			}
			if j < n && s[j] == '=' {
				j++
				for j < n && isSpace(s[j]) {
					j++
				}
				if j < n && (s[j] == '"' || s[j] == '\'') {
					q := s[j]
					k := strings.IndexByte(s[j+1:], q)
					if k < 0 {
						j = n
						break
					}
					j += 1 + k + 1
				} else {
					for j < n && !isSpace(s[j]) && s[j] != '>' {
						j++
					}
				}
			}
		}
		if !closed {
			return out, nil // eof-in-tag: the tag is never emitted
		}
		kind := "start tag"
		if end {
			kind = "end tag"
		}
		if strings.Contains(name, marker) {
			out = append(out, "markup: "+kind+" <"+name+">")
		}
		for _, a := range attrs {
			if strings.Contains(a, marker) {
				out = append(out, "markup: attribute "+a+" on <"+name+">")
			}
		}
		i = j
		switch {
		case end && name == "select":
			inSelect = false
		case !end && name == "select":
			inSelect = !inSelect // a nested select start tag acts as </select>
			continue
		case !end && inSelect && (name == "input" || name == "keygen" || name == "textarea"):
			inSelect = false
		case !end && inSelect && name != "script":
			continue // ignored in select: no raw-text switch
		}
		if !end {
			switch name {
			case "script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "plaintext":
				if name == "plaintext" {
					return out, nil
				}
				if k := strings.Index(lower[i:], "</"+name); k >= 0 {
					i += k
				} else {
					return out, nil
				}
			}
		}
	}
	return out, nil
}

// lineStructure reports each place where the marker begins a line: right
// after a line terminator (CR, LF, NEL, U+2028, U+2029), past any spaces and
// tabs. The document's own first line never counts — no break preceded it.
func lineStructure(doc []byte, marker string) ([]string, []string) {
	s := string(doc)
	var out []string
	for i, r := range s {
		if r != '\n' && r != '\r' && r != '\u0085' && r != '\u2028' && r != '\u2029' {
			continue
		}
		rest := strings.TrimLeft(s[i+len(string(r)):], " \t")
		if strings.HasPrefix(rest, marker) {
			out = append(out, "line: a line break is followed by the marker")
		}
	}
	return out, nil
}

// queryStructure lexes the captured query under two string-literal dialects —
// standard SQL (a doubled quote escapes a quote) and backslash-escaping
// (MySQL-style, a backslash escapes too) — and reports the marker as structural when, in every dialect, it
// occurs in a bare token (keyword, identifier, number or operator run) rather
// than in a string literal, quoted identifier ("", `, [ ]), dollar-quoted
// body or comment. A reading structural in only one dialect is ambiguous.
func queryStructure(doc []byte, marker string) ([]string, []string) {
	std := sqlBareTokensContain(string(doc), marker, false)
	bs := sqlBareTokensContain(string(doc), marker, true)
	switch {
	case std && bs:
		return []string{"query: the marker is a bare SQL token"}, nil
	case std || bs:
		dialect := "standard SQL"
		if bs {
			dialect = "backslash-escaping SQL"
		}
		return nil, []string{"query: the marker is a bare SQL token only under " + dialect + " string escaping"}
	}
	return nil, nil
}

func sqlBareTokensContain(q, marker string, backslash bool) bool {
	lq := strings.ToLower(q)
	n := len(q)
	isWord := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c >= 0x80
	}
	for i := 0; i < n; {
		c := q[i]
		switch {
		case c == '-' && i+1 < n && q[i+1] == '-', c == '#' && backslash:
			if j := strings.IndexByte(q[i:], '\n'); j >= 0 {
				i += j + 1
			} else {
				i = n
			}
		case c == '/' && i+1 < n && q[i+1] == '*':
			if j := strings.Index(q[i+2:], "*/"); j >= 0 {
				i += 2 + j + 2
			} else {
				i = n
			}
		case c == '\'' || c == '"' || c == '`':
			i = sqlQuoted(q, i, c, backslash && c != '`')
		case c == '[':
			if j := strings.IndexByte(q[i:], ']'); j >= 0 {
				i += j + 1
			} else {
				i = n
			}
		case c == '$':
			j := i + 1
			for j < n && (isWord(q[j]) && !(q[j] >= '0' && q[j] <= '9' && j == i+1)) {
				j++
			}
			if j < n && q[j] == '$' {
				tag := q[i : j+1]
				if k := strings.Index(q[j+1:], tag); k >= 0 {
					i = j + 1 + k + len(tag)
				} else {
					i = n
				}
			} else {
				i++
			}
		case isWord(c):
			j := i
			for j < n && isWord(q[j]) {
				j++
			}
			if strings.Contains(lq[i:j], marker) {
				return true
			}
			i = j
		default:
			i++
		}
	}
	return false
}

// sqlQuoted returns the index just past the quoted run that starts at i with
// quote q: a doubled quote continues it, and so does a backslash escape when
// backslash is set. An unterminated run extends to the end.
func sqlQuoted(s string, i int, q byte, backslash bool) int {
	for j := i + 1; j < len(s); j++ {
		switch {
		case backslash && s[j] == '\\':
			j++
		case s[j] == q:
			if j+1 < len(s) && s[j+1] == q {
				j++
				continue
			}
			return j + 1
		}
	}
	return len(s)
}

// filterStructure reads the captured text as RFC 4515 LDAP search filters and
// reports the marker as structural when it sits in a filter item's attribute
// description or extensible-match part (everything between an item's "(" and
// its filter type "=", "~=", ">=", "<=" or ":="): the place a value that
// broke out of its assertion with an unescaped ")(" lands. An assertion value
// runs to the first unescaped ")" (a backslash escapes the next two hex
// digits, so \28 and \29 are data); "(", "&", "|" and "!" inside a value are
// data too, as a filter parser would reject rather than nest them. Text that
// does not start an item — prose, DNs, an "(" followed by a space — is skipped.
func filterStructure(doc []byte, marker string) ([]string, []string) {
	s := strings.ToLower(string(doc))
	n := len(s)
	attrChar := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == ';' || c == ':' || c == '_'
	}
	var out []string
	for i := 0; i < n; i++ {
		if s[i] != '(' {
			continue
		}
		// An item: attribute section, filter type, value, ")". A "(" that
		// opens a composite (&, |, !) or another "(" is handled by the next
		// iterations.
		j := i + 1
		for j < n && attrChar(s[j]) {
			j++
		}
		if j == i+1 || j >= n {
			continue
		}
		attr := s[i+1 : j]
		switch {
		case s[j] == '=':
		case (s[j] == '~' || s[j] == '>' || s[j] == '<') && j+1 < n && s[j+1] == '=':
			j++
		default:
			continue
		}
		if strings.Contains(attr, marker) {
			out = append(out, "filter: the marker is an attribute description or matching rule")
		}
		// Skip the assertion value up to its closing ")".
		k := j + 1
		for k < n && s[k] != ')' {
			if s[k] == '\\' {
				k += 2
				continue
			}
			k++
		}
		i = k
	}
	return out, nil
}

// xpathStructure reads the captured text as XPath expressions and reports the
// marker as structural when it is part of a bare token (a name test, function
// name, axis, variable or operator word) rather than inside a string literal
// or an XPath 2.0+ comment "(: ... :)". XPath has no backslash escapes. The
// versions disagree on a doubled delimiter inside a literal (XPath 2.0+ reads
// it as one quote, XPath 1.0 as the end of one literal and the start of the
// next), but both readings put every other character on the same side of a
// literal boundary, so one lexer serves both and no reading is ambiguous.
func xpathStructure(doc []byte, marker string) ([]string, []string) {
	q := string(doc)
	lq := strings.ToLower(q)
	n := len(q)
	isName := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c >= 0x80
	}
	for i := 0; i < n; {
		c := q[i]
		switch {
		case c == '(' && i+1 < n && q[i+1] == ':':
			// Comments nest; an unterminated one runs to the end.
			depth, j := 0, i
			for j < n {
				if j+1 < n && q[j] == '(' && q[j+1] == ':' {
					depth++
					j += 2
				} else if j+1 < n && q[j] == ':' && q[j+1] == ')' {
					depth--
					j += 2
					if depth == 0 {
						break
					}
				} else {
					j++
				}
			}
			i = j
		case c == '\'' || c == '"':
			if j := strings.IndexByte(q[i+1:], c); j >= 0 {
				i += 1 + j + 1
			} else {
				i = n
			}
		case isName(c):
			j := i
			for j < n && isName(q[j]) {
				j++
			}
			if strings.Contains(lq[i:j], marker) {
				return []string{"xpath: the marker is a bare XPath token"}, nil
			}
			i = j
		default:
			i++
		}
	}
	return nil, nil
}

// redirectTarget reads every "Location:" header line in the captured text (the
// redirect the target issued, as a response stub or a promoted raw response
// prints it) and resolves its host the way a browser's WHATWG URL parser
// would: leading and trailing C0 controls and spaces are stripped, tabs and
// line breaks inside are removed, "\" counts as "/" for http(s), "//host",
// "/\host" and "\\host" are scheme-relative, any number of slashes after
// "http:" or "https:" is skipped, userinfo before "@" and the port are
// dropped, and the host is percent-decoded and lower-cased. The marker is
// structural when it is in that host: caller input chose where the client
// goes. In a path, query or fragment it is data. "https:host" with no slash
// resolves against the base page: same scheme, a relative path; other scheme,
// a host. The capture does not show the base, so that reading is ambiguous.
// Non-http(s) schemes (javascript:, data:) are not navigations to a host and
// are left to markup-injection.
func redirectTarget(doc []byte, marker string) ([]string, []string) {
	var out, amb []string
	for _, line := range strings.Split(string(doc), "\n") {
		line = strings.TrimRight(line, "\r")
		if len(line) < len("location:") || !strings.EqualFold(line[:len("location:")], "location:") {
			continue
		}
		host, ambiguous := redirectHost(line[len("location:"):])
		switch {
		case host == "" || !strings.Contains(host, marker):
		case ambiguous:
			amb = append(amb, "redirect: the marker is the host only when the base page is not on the same scheme")
		default:
			out = append(out, "redirect: the Location host carries the marker")
		}
	}
	return out, amb
}

// redirectHost returns the host a browser would navigate to for a Location
// value, or "" for a same-origin (relative) or non-http(s) target; ambiguous
// marks the "http:host" / "https:host" form whose reading depends on the base.
func redirectHost(v string) (host string, ambiguous bool) {
	v = strings.TrimFunc(v, func(r rune) bool { return r <= ' ' })
	v = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(v)
	slash := func(c byte) bool { return c == '/' || c == '\\' }
	rest := ""
	if i := strings.IndexByte(v, ':'); i > 0 && redirectScheme(v[:i]) {
		scheme := strings.ToLower(v[:i])
		if scheme != "http" && scheme != "https" {
			return "", false
		}
		rest = v[i+1:]
		ambiguous = rest == "" || !slash(rest[0])
	} else if len(v) >= 2 && slash(v[0]) && slash(v[1]) {
		rest = v
	} else {
		return "", false
	}
	rest = strings.TrimLeftFunc(rest, func(r rune) bool { return r == '/' || r == '\\' })
	if i := strings.IndexAny(rest, "/\\?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	if strings.HasPrefix(rest, "[") {
		if i := strings.IndexByte(rest, ']'); i >= 0 {
			rest = rest[:i+1]
		}
	} else if i := strings.IndexByte(rest, ':'); i >= 0 {
		rest = rest[:i]
	}
	if d, err := url.PathUnescape(rest); err == nil {
		rest = d
	}
	return strings.ToLower(rest), ambiguous
}

// redirectScheme reports whether s is a URL scheme: a letter, then letters,
// digits, "+", "-" or ".".
func redirectScheme(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		alpha := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !alpha && (i == 0 || !(c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.')) {
			return false
		}
	}
	return s != ""
}
