package scan

import "bytes"

// normalizePython returns src with the line structure Python sees: a lone CR
// ends a line, a form feed is blank, and a byte order mark is skipped. The
// patterns only know "\n" and spaces, so without this each of the three could
// hide code. The length is kept, so offsets stay valid. src is not changed.
func normalizePython(src []byte) []byte {
	out := bytes.Clone(src)
	if bytes.HasPrefix(out, []byte("\ufeff")) {
		copy(out, "   ")
	}
	for i, c := range out {
		switch {
		case c == '\r' && (i+1 == len(out) || out[i+1] != '\n'):
			out[i] = '\n'
		case c == '\f':
			out[i] = ' '
		}
	}
	return out
}

// maskPython returns a copy of src in which string literals and comments are
// replaced by spaces. Length, byte offsets and newline positions are preserved
// exactly, so a match index in the masked text is also a valid index in the
// original source. Structural pattern rules run on the masked text, which
// keeps examples inside comments and strings from firing.
//
// The masker never executes or imports anything; it is a pure byte-level
// transformation and therefore safe on untrusted model code.
func maskPython(src []byte) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	masker{out: out}.code(0, false)
	return out
}

// maskPythonFStrings is maskPython, except that the expressions inside
// f-strings stay visible, because Python runs them. The rules use it in
// addition to maskPython, never instead: f-string syntax differs between
// Python versions, and a misread one must not hide the code around it.
func maskPythonFStrings(src []byte) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	masker{out: out, fstrings: true}.code(0, false)
	return out
}

// maskPythonJoined is maskPython with explicit backslash line continuations
// collapsed into spaces so multi-line statements read as one logical line.
// Line numbers are not preserved; use only where line offsets are unneeded.
func maskPythonJoined(src []byte) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	masker{out: out, joinLines: true}.code(0, false)
	return out
}

type masker struct {
	out       []byte
	fstrings  bool // keep f-string expressions visible
	joinLines bool // collapse explicit \\\r?\n continuations into spaces
}

// isFStringPrefix reports whether the quote opening at qIdx is preceded by a
// Python string prefix containing 'f' or 'F' (e.g. f", F', rf", fr", fR""").
func isFStringPrefix(src []byte, qIdx int) bool {
	p := qIdx
	hasF := false
	for p > 0 {
		c := src[p-1]
		switch c {
		case 'f', 'F':
			hasF = true
			p--
		case 'r', 'R', 'u', 'U', 'b', 'B':
			p--
		default:
			goto done
		}
	}
done:
	if !hasF || p == qIdx {
		return false
	}
	if p > 0 && isIdentByte(src[p-1]) {
		return false
	}
	return true
}

// code masks code from index i to the end, or until the unmatched '}' that
// ends an f-string expression when inExpr is true. It returns the next index
// to process.
func (m masker) code(i int, inExpr bool) int {
	out, n := m.out, len(m.out)
	depth := 0 // open (, [ and { inside the expression
	for i < n {
		c := out[i]
		switch {
		case inExpr && depth == 0 && c == '}':
			return i
		case inExpr && depth == 0 && c == ':':
			return m.formatSpec(i)
		case inExpr && (c == '(' || c == '[' || c == '{'):
			depth++ // the colon of a slice or lambda starts no format spec
			i++
		case inExpr && (c == ')' || c == ']' || c == '}'):
			if depth > 0 {
				depth--
			}
			i++
		case c == '\\':
			// Explicit line joining (Python Language Reference §2.1.5):
			// a backslash before a line end joins logical lines without
			// moving the newline, so line numbers and byte length stay exact.
			if i+2 < n && out[i+1] == '\r' && out[i+2] == '\n' {
				out[i], out[i+1] = ' ', ' '
				if m.joinLines {
					out[i+2] = ' '
				}
				i += 3
				continue
			}
			if i+1 < n && out[i+1] == '\n' {
				out[i] = ' '
				if m.joinLines {
					out[i+1] = ' '
				}
				i += 2
				continue
			}
			i++
		case c == '#':
			// Comment: blank everything up to (but not including) the newline.
			for i < n && out[i] != '\n' {
				out[i] = ' '
				i++
			}
		case c == '"' || c == '\'':
			q := c
			fstr := m.fstrings && isFStringPrefix(out, i)
			if i+2 < n && out[i+1] == q && out[i+2] == q {
				i = m.tripleString(i, q, fstr)
				continue
			}
			i = m.singleLineString(i, q, fstr)
		default:
			i++
		}
	}
	return i
}

// field masks the f-string replacement field whose '{' is at i and returns the
// index after its '}'. The braces become commas: a blank would let the text
// before the field ("1." or a name) run into the expression.
func (m masker) field(i int) int {
	m.out[i] = ','
	i = m.code(i+1, true)
	if i < len(m.out) {
		m.out[i] = ','
		i++
	}
	return i
}

// formatSpec blanks a format spec from its ':' up to, not including, the '}'
// that ends the field. Its text is no code: '#', quotes and parentheses can be
// fill characters. Only nested fields (f"{n:{w}}") stay visible.
func (m masker) formatSpec(i int) int {
	out, n := m.out, len(m.out)
	for i < n && out[i] != '}' {
		if out[i] == '{' {
			i = m.field(i)
			// Python reads a doubled brace right after a nested field as text.
			for i+1 < n && out[i] == '{' && out[i+1] == '{' {
				out[i], out[i+1] = ' ', ' '
				i += 2
			}
			continue
		}
		if out[i] != '\n' {
			out[i] = ' '
		}
		i++
	}
	return i
}

// tripleString masks a ”' or """ literal starting at i and returns the
// index just after it (or end of input if it is never terminated).
func (m masker) tripleString(i int, q byte, isF bool) int {
	out, n := m.out, len(m.out)
	out[i], out[i+1], out[i+2] = ' ', ' ', ' '
	i += 3
	for i < n {
		switch {
		case isF && out[i] == '{':
			if i+1 < n && out[i+1] == '{' {
				out[i], out[i+1] = ' ', ' '
				i += 2
				continue
			}
			i = m.field(i)
		case isF && out[i] == '}' && i+1 < n && out[i+1] == '}':
			out[i], out[i+1] = ' ', ' '
			i += 2
		case isF && out[i] == '\\' && i+1 < n && out[i+1] == '{':
			// A backslash does not escape a brace, not even in a raw string.
			out[i] = ' '
			i++
		case out[i] == '\\':
			out[i] = ' '
			if i+2 < n && out[i+1] == '\r' && out[i+2] == '\n' {
				out[i+1] = ' '
				i += 3
				continue
			}
			if i+1 < n && out[i+1] == '\n' {
				i += 2
				continue
			}
			if i+1 < n {
				out[i+1] = ' '
			}
			i += 2
		case out[i] == q && i+2 < n && out[i+1] == q && out[i+2] == q:
			out[i], out[i+1], out[i+2] = ' ', ' ', ' '
			return i + 3
		default:
			if out[i] != '\n' {
				out[i] = ' '
			}
			i++
		}
	}
	return i
}

// singleLineString masks a single-quoted literal starting at i. Python
// forbids an unescaped newline inside such literals, so masking stops at the
// newline and leaves it in place (malformed input must not break line math).
func (m masker) singleLineString(i int, q byte, isF bool) int {
	out, n := m.out, len(m.out)
	out[i] = ' '
	i++
	for i < n {
		switch {
		case isF && out[i] == '{':
			if i+1 < n && out[i+1] == '{' {
				out[i], out[i+1] = ' ', ' '
				i += 2
				continue
			}
			i = m.field(i)
		case isF && out[i] == '}' && i+1 < n && out[i+1] == '}':
			out[i], out[i+1] = ' ', ' '
			i += 2
		case isF && out[i] == '\\' && i+1 < n && out[i+1] == '{':
			// A backslash does not escape a brace, not even in a raw string.
			out[i] = ' '
			i++
		case out[i] == '\\':
			out[i] = ' '
			if i+2 < n && out[i+1] == '\r' && out[i+2] == '\n' {
				out[i+1] = ' '
				i += 3
				continue
			}
			if i+1 < n && out[i+1] == '\n' {
				i += 2
				continue
			}
			if i+1 < n {
				out[i+1] = ' '
			}
			i += 2
		case out[i] == q:
			out[i] = ' '
			return i + 1
		case out[i] == '\n':
			return i
		default:
			out[i] = ' '
			i++
		}
	}
	return i
}
