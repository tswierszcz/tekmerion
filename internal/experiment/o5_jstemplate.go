package experiment

import "strings"

// JavaScript template-literal context for markup-structure (O5a). Some targets
// encode a value for a JavaScript string inside a page (a template engine's
// javaScriptBlock / javaScriptAttribute escaper). Their contract is that the
// value stays inside the string it is written into; a page that writes it into
// a template literal
//
//	`OUTPUT`
//
// relies on the encoder escaping the backtick and "${", which would otherwise
// end the literal or open an interpolation, so that what follows is executed
// as code. For them the spec sets markup_context "js-template-literal" and the
// oracle reads OUTPUT as the body of a template literal with a small
// JavaScript lexer: the property is violated when the per-case marker is a
// bare token of JavaScript code, outside every string, template text and
// comment (a payload "` + MARKER + `" or "${MARKER}").
//
// The output is read as JavaScript source text, as inside a script element.
// An encoder whose output goes into an HTML attribute (an event handler) is
// read the same way: its escapes are JavaScript escapes, and no HTML
// character reference is decoded first.

// MarkupContextJSTemplateLiteral is the markup_context of output written into
// a JavaScript template literal.
const MarkupContextJSTemplateLiteral = "js-template-literal"

// jsTemplateLiteralStructure is the structureParser of the js-template-literal
// context.
func jsTemplateLiteralStructure(doc []byte, marker string) ([]string, []string) {
	if jsTemplateCodeHasMarker(recordedText(doc), marker) {
		return []string{"javascript: the per-case marker is a bare token of code outside the template literal"}, nil
	}
	return nil, nil
}

// recordedLinePrefix opens each line a recorder stand-in prints for a
// CharSequence argument (harness render.go).
const recordedLinePrefix = "tekmerion-recorded "

// recordedText returns what a target wrote through a recorder stand-in: the
// recorded arguments in order, joined without separators (an escaper writes
// one value in chunks). A recorded value spanning lines continues on the lines
// that do not start a new record. Output with no recorder line is returned
// unchanged.
func recordedText(doc []byte) string {
	s := string(doc)
	if !strings.Contains(s, recordedLinePrefix) {
		return s
	}
	var b strings.Builder
	in := false
	for _, line := range strings.Split(s, "\n") {
		if rest, ok := strings.CutPrefix(line, recordedLinePrefix); ok {
			if _, v, ok := strings.Cut(rest, ": "); ok {
				b.WriteString(v)
				in = true
				continue
			}
		}
		if in {
			b.WriteString("\n")
			b.WriteString(line)
		}
	}
	return b.String()
}

// jsTemplateCodeHasMarker lexes s as the body of a template literal and
// reports whether marker occurs in an identifier-like token of code: text
// reached after an unescaped backtick ends the literal, or inside a "${"
// interpolation. Code is lexed for strings, nested template literals,
// comments and braces; a "/" that opens no comment is an operator (a regular
// expression literal is not modelled, so a marker inside one counts as code).
func jsTemplateCodeHasMarker(s, marker string) bool {
	const (
		tmpl = iota // template text
		code
		sq // '...'
		dq // "..."
		lineComment
		blockComment
	)
	// stack holds, for each open template literal, the brace depth of the
	// code around it; the outermost literal is the page's own.
	type frame struct{ braces int }
	state := tmpl
	stack := []frame{{}}
	braces := 0
	var tok strings.Builder
	flush := func() bool {
		hit := strings.Contains(tok.String(), marker)
		tok.Reset()
		return hit
	}
	isIdent := func(c byte) bool {
		return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch state {
		case tmpl:
			switch {
			case c == '\\':
				i++
			case c == '`':
				stack = stack[:len(stack)-1]
				state = code
			case c == '$' && i+1 < len(s) && s[i+1] == '{':
				i++
				stack[len(stack)-1].braces = braces
				braces++
				state = code
			}
		case code:
			if isIdent(c) {
				tok.WriteByte(c)
				continue
			}
			if flush() {
				return true
			}
			switch {
			case c == '\'':
				state = sq
			case c == '"':
				state = dq
			case c == '`':
				stack = append(stack, frame{})
				state = tmpl
			case c == '/' && i+1 < len(s) && s[i+1] == '/':
				i++
				state = lineComment
			case c == '/' && i+1 < len(s) && s[i+1] == '*':
				i++
				state = blockComment
			case c == '{':
				braces++
			case c == '}':
				braces--
				if len(stack) > 0 && braces == stack[len(stack)-1].braces {
					state = tmpl
				}
			}
		case sq, dq:
			q := byte('\'')
			if state == dq {
				q = '"'
			}
			switch c {
			case '\\':
				i++
			case q, '\n':
				state = code
			}
		case lineComment:
			if c == '\n' {
				state = code
			}
		case blockComment:
			if c == '*' && i+1 < len(s) && s[i+1] == '/' {
				i++
				state = code
			}
		}
	}
	return state == code && flush()
}

// jsTemplateLiteralOracle is markup-structure read in the js-template-literal
// context.
var jsTemplateLiteralOracle = structuralOracle{
	name:     "markup-structure",
	parse:    jsTemplateLiteralStructure,
	held:     "the output, read as the body of a JavaScript template literal, kept the per-case marker inside string text",
	violated: "the output, read as the body of a JavaScript template literal, ended the literal or opened an interpolation so the per-case marker became JavaScript code",
}
