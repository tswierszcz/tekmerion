package experiment

import "strings"

// Script-element context for markup-structure (O5a). Some targets do not
// produce HTML: they produce text meant to be embedded inside an HTML
// <script> element (a JSON sanitizer, a JS string encoder). Their contract is
// that the output cannot change how the HTML parser reads the script
// element; tags in the output are data. For them the spec sets
// markup_context "script-element" and the oracle evaluates the output where
// a page would put it:
//
//	<script>OUTPUT</script>MARKER
//
// MARKER stands for the page content that follows the script element. The
// HTML5 tokenizer reads script content in the script data states, including
// the "escaped" states entered by "<!--" and the "double escaped" states
// entered by "<script" inside them; in the double escaped state a "</script>"
// does not end the element. The property is violated when
//   - the page's own "</script>" no longer ends the element, so MARKER (the
//     rest of the page) is read as script (output such as "<!--<script>"), or
//   - OUTPUT ends the element early, and the remainder of OUTPUT, read as
//     HTML, makes the marker an element or attribute (output carrying an
//     unescaped "</script><M>").
//
// Output that stays inside the element and lets the page's end tag close it
// holds, whatever markup characters it contains.

// scriptElementStructure is the structureParser of the script-element context.
func scriptElementStructure(doc []byte, marker string) ([]string, []string) {
	out := string(doc)
	content := out + "</script>" + marker
	end := scriptDataEnd(content)
	switch {
	case end < 0:
		return []string{"markup: the page's </script> did not end the script element, so the page content after it (the marker) is read as script"}, nil
	case end < len(out):
		var found []string
		for _, s := range markupStructureAll(content[end:], marker) {
			found = append(found, s+" after the output ended the script element early")
		}
		return found, nil
	}
	return nil, nil
}

// markupStructureAll runs the markup tokenizer on s.
func markupStructureAll(s, marker string) []string {
	found, _ := markupStructure([]byte(s), marker)
	return found
}

// Script data states of the HTML5 tokenizer
// (https://html.spec.whatwg.org/multipage/parsing.html#script-data-state).
const (
	sdData = iota
	sdEscaped
	sdEscapedDash
	sdEscapedDashDash
	sdDoubleEscaped
	sdDoubleEscapedDash
	sdDoubleEscapedDashDash
)

// scriptDataEnd returns the index in s, the content of a script element just
// after its start tag, where the element's end tag "</script" begins, or -1
// when the element does not end within s. Only an appropriate end tag —
// "</script" (any case) followed by tab, LF, FF, space, "/" or ">" — read in
// the script data or script data escaped states ends the element; in the
// double escaped states it only returns to the escaped state.
func scriptDataEnd(s string) int {
	isLetter := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
	isTagEnd := func(c byte) bool { return c == '\t' || c == '\n' || c == '\f' || c == ' ' || c == '/' || c == '>' }
	// word reads the ASCII letters at i and reports them lower-cased with the
	// byte after them (0 at end of input).
	word := func(i int) (string, int, byte) {
		j := i
		for j < len(s) && isLetter(s[j]) {
			j++
		}
		var next byte
		if j < len(s) {
			next = s[j]
		}
		return strings.ToLower(s[i:j]), j, next
	}
	// endTag reports whether an appropriate script end tag starts at i ("<").
	endTag := func(i int) bool {
		if i+1 >= len(s) || s[i+1] != '/' {
			return false
		}
		w, _, next := word(i + 2)
		return w == "script" && isTagEnd(next)
	}
	state := sdData
	for i := 0; i < len(s); {
		c := s[i]
		switch state {
		case sdData:
			switch {
			case c == '<' && endTag(i):
				return i
			case strings.HasPrefix(s[i:], "<!--"):
				// script data escape start, escape start dash, then the
				// escaped dash dash state.
				state = sdEscapedDashDash
				i += 4
				continue
			}
		case sdEscaped, sdEscapedDash, sdEscapedDashDash:
			switch {
			case c == '-':
				if state == sdEscaped {
					state = sdEscapedDash
				} else {
					state = sdEscapedDashDash
				}
			case c == '<' && endTag(i):
				return i
			case c == '<' && i+1 < len(s) && isLetter(s[i+1]):
				// script data double escape start
				w, j, next := word(i + 1)
				if w == "script" && isTagEnd(next) {
					state = sdDoubleEscaped
					i = j + 1
					continue
				}
				state = sdEscaped
				i = j
				continue
			case c == '>' && state == sdEscapedDashDash:
				state = sdData
			default:
				state = sdEscaped
			}
		case sdDoubleEscaped, sdDoubleEscapedDash, sdDoubleEscapedDashDash:
			switch {
			case c == '-':
				if state == sdDoubleEscaped {
					state = sdDoubleEscapedDash
				} else {
					state = sdDoubleEscapedDashDash
				}
			case c == '<' && i+1 < len(s) && s[i+1] == '/':
				// script data double escape end
				w, j, next := word(i + 2)
				if w == "script" && isTagEnd(next) {
					state = sdEscaped
					i = j + 1
					continue
				}
				state = sdDoubleEscaped
				i = j
				continue
			case c == '<':
				state = sdDoubleEscaped
			case c == '>' && state == sdDoubleEscapedDashDash:
				state = sdData
			default:
				state = sdDoubleEscaped
			}
		}
		i++
	}
	return -1
}

// scriptElementOracle is markup-structure read in the script-element context.
var scriptElementOracle = structuralOracle{
	name:     "markup-structure",
	parse:    scriptElementStructure,
	held:     "the output, embedded in an HTML script element, left the element's end tag in force and the per-case marker outside the script",
	violated: "the output, embedded in an HTML script element, changed where the HTML parser ends the element, so page content became script or the marker became markup",
}
