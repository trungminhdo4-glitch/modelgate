package scan

// maskPython returns a copy of src in which string literals (except embedded
// Python expression holes inside f-strings) and comments are replaced by
// spaces. Length, byte offsets and newline positions are preserved exactly,
// so a match index in the masked text is also a valid index in the original
// source. Structural pattern rules run on the masked text, which keeps
// examples inside comments and plain strings from firing while still catching
// executable expressions inside f"{...}".
//
// The masker never executes or imports anything; it is a pure byte-level
// transformation and therefore safe on untrusted model code.
func maskPython(src []byte) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	maskRange(out, 0, len(out), false)
	return out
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

// maskRange masks code from index i up to n (or until an unmatched '}' when
// insideFExpr is true). It returns the next index to process.
func maskRange(out []byte, i, n int, insideFExpr bool) int {
	depth := 0 // open (, [ and { inside the expression
	inFormatSpec := false
	for i < n {
		c := out[i]
		switch {
		case inFormatSpec && c == '{':
			// A nested field (f"{n:{w}}") may have a format spec of its own.
			i = maskRange(out, i+1, n, true)
			if i < n {
				i++
			}
		case insideFExpr && depth == 0 && c == '}':
			return i
		case inFormatSpec:
			// Inside a Python format_spec (e.g. f"{n:#x}", f"{n:'>10}"), '#' is
			// the alternate-form flag and quotes can be fill characters: neither
			// starts a comment or string literal.
			i++
		case insideFExpr && depth == 0 && c == ':':
			inFormatSpec = true
			i++
		case insideFExpr && (c == '(' || c == '[' || c == '{'):
			depth++ // the colon of a slice or lambda is not a format spec
			i++
		case insideFExpr && (c == ')' || c == ']' || c == '}'):
			if depth > 0 {
				depth--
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
			fstr := isFStringPrefix(out, i)
			if i+2 < n && out[i+1] == q && out[i+2] == q {
				i = maskTripleString(out, i, n, q, fstr)
				continue
			}
			i = maskSingleLineString(out, i, n, q, fstr)
		default:
			i++
		}
	}
	return i
}

// maskTripleString masks a ”' or """ literal starting at i and returns the
// index just after it (or end of input if it is never terminated).
func maskTripleString(out []byte, i, n int, q byte, isF bool) int {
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
			out[i] = ' '
			i = maskRange(out, i+1, n, true)
			if i < n && out[i] == '}' {
				out[i] = ' '
				i++
			}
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

// maskSingleLineString masks a single-quoted literal starting at i. Python
// forbids an unescaped newline inside such literals, so masking stops at the
// newline and leaves it in place (malformed input must not break line math).
func maskSingleLineString(out []byte, i, n int, q byte, isF bool) int {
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
			out[i] = ' '
			i = maskRange(out, i+1, n, true)
			if i < n && out[i] == '}' {
				out[i] = ' '
				i++
			}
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
