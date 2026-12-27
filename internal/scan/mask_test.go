package scan

import (
	"bytes"
	"strings"
	"testing"
)

// maskLines reports whether a and b have identical newline positions and length.
func sameShape(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if (a[i] == '\n') != (b[i] == '\n') {
			return false
		}
	}
	return true
}

func TestMaskPythonPreservesShape(t *testing.T) {
	t.Parallel()
	cases := []string{
		"import os\nos.system('id')\n",
		"x = 'os.system('\n",
		"# eval(\nimport os\n",
		"a = '''multi\nline os.system(\n'''\n",
		"b = \"\"\"triple \"inside\" and \\\" end\"\"\"\n",
		"s = 'unterminated\ny = 1\n",
		"c = r'\\'os.system('\n",
		"f = rf\"value {x}\"\n",
		"z = 'esc\\\\' + 'q'\n",
		"# comment with 'quote and os.system(\n",
		"",
		"\n\n\n",
		"no strings at all",
	}
	for _, in := range cases {
		got := maskPython([]byte(in))
		if !sameShape([]byte(in), got) {
			t.Fatalf("shape changed for %q: got %q", in, got)
		}
	}
}

func TestMaskPythonBlanksStringsAndComments(t *testing.T) {
	t.Parallel()
	src := "import os  # os.system('x')\nmsg = 'os.system('\nt = \"eval(\"\n"
	out := maskPython([]byte(src))
	if !sameShape([]byte(src), out) {
		t.Fatalf("shape changed: got %q", out)
	}
	if bytes.Contains(out, []byte("os.system(")) {
		t.Fatalf("comment/string content leaked into masked text: %q", out)
	}
	if bytes.Contains(out, []byte("eval(")) {
		t.Fatalf("string literal content leaked into masked text: %q", out)
	}
	if !bytes.Contains(out, []byte("import os")) {
		t.Fatalf("code must remain visible: %q", out)
	}
}

func TestMaskPythonKeepsCodeIntact(t *testing.T) {
	t.Parallel()
	src := "os.system(cmd)  # trailing comment"
	out := maskPython([]byte(src))
	// Only the trailing comment is blanked; code and layout stay identical.
	want := "os.system(cmd)" + strings.Repeat(" ", len(src)-len("os.system(cmd)"))
	if string(out) != want {
		t.Fatalf("masked = %q, want %q", out, want)
	}
}

func FuzzMaskPython(f *testing.F) {
	seeds := []string{
		"import os\nos.system('id')\n",
		"x = '''a\nb''' \n",
		"# comment \n\"unterminated",
		"'\\",
		"\"\"\"\\",
		"r'\\'' + \"\\\"\"",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		if bytes.Count(foldIdentifiers(src), []byte("\n")) != bytes.Count(src, []byte("\n")) {
			t.Fatalf("line count changed for %q", src)
		}
		out := maskPython(src)
		if !sameShape(src, out) || !sameShape(src, maskPythonFStrings(src)) {
			t.Fatalf("shape changed for %q", src)
		}
	})
}

func TestMaskPythonFStringsPreservesExpressions(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		src  string
		want string
		hide string
	}{
		{"simple f-string", `x = f"{os.system('id')}"`, "os.system(", "secret"},
		{"fr-string", `x = fr"val={os.system('id')}"`, "os.system(", "val="},
		{"triple f-string", "x = f\"\"\"line\n{os.system('id')}\n\"\"\"", "os.system(", "line"},
		{"nested braces", `x = f"{ {'a': os.system('id')} }"`, "os.system(", "'a'"},
		{"escaped double brace", `x = f"{{os.system('id')}}"`, "", "os.system("},
		{"plain string stays masked", `x = "{os.system('id')}"`, "", "os.system("},
		{"identifier ending in f is not f-string", `def foo(): pass; y = ref"os.system('id')"`, "", "os.system("},
		{"format spec hash does not comment out rest of line", `x = f"{n:#x}"; os.system("id")`, "os.system(", ""},
		{"format spec single quote fill char does not mask rest of line", `x = f"{n:'>10}" + os.system("id")`, "os.system(", ""},
		{"format spec double quote fill char does not mask rest of line", `x = f'{n:">10}' + os.system('id')`, "os.system(", ""},
		{"slice colon does not start a format spec", `x = f"{a[1:]['}'] + os.system('id')}"`, "os.system(", ""},
		{"lambda colon does not start a format spec", `x = f"{(lambda: '}' + os.system('id'))()}"`, "os.system(", ""},
		{"backslash does not escape a brace", `x = f"\{os.system('id')}"`, "os.system(", ""},
		{"backslash does not escape a brace in a raw string", `x = rf"\{os.system('id')}"`, "os.system(", ""},
		{"backslash does not escape a brace in a triple string", `x = f"""\{os.system('id')}"""`, "os.system(", ""},
		{"backslash before a doubled brace", `x = f"\{{os.system('id')}}"`, "", "os.system("},
		{"nested field has its own format spec", `x = f"{n:{w:#{os.system('id')}}}"`, "os.system(", ""},
		{"crlf line continuation keeps string masked", "x = \"\\\r\nos.system('id')\"\n", "", "os.system("},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := maskPythonFStrings([]byte(tc.src))
			if !sameShape([]byte(tc.src), got) {
				t.Fatalf("shape changed for %q: got %q", tc.src, got)
			}
			if tc.want != "" && !bytes.Contains(got, []byte(tc.want)) {
				t.Fatalf("expected %q to stay visible in masked %q (from %q)", tc.want, got, tc.src)
			}
			if tc.hide != "" && bytes.Contains(got, []byte(tc.hide)) {
				t.Fatalf("expected %q to be masked in %q (from %q)", tc.hide, got, tc.src)
			}
		})
	}
}

func TestMaskPythonExplicitLineContinuation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		src  string
		want string
	}{
		{"lf continuation", "eval\\\n(x)\n", "eval \n(x)\n"},
		{"crlf continuation", "os.\\\r\nsystem('id')\n", "os.  \nsystem(    )\n"},
		{"trailing backslash without newline", "x = 1\\", "x = 1\\"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := maskPython([]byte(tc.src))
			if !sameShape([]byte(tc.src), got) {
				t.Fatalf("shape changed for %q: got %q", tc.src, got)
			}
			if string(got) != tc.want {
				t.Fatalf("maskPython(%q) = %q, want %q", tc.src, got, tc.want)
			}
		})
	}
}
