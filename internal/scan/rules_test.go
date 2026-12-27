package scan

import (
	"regexp"
	"strings"
	"testing"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
)

func hasRule(fs []finding.Finding, rule string) bool {
	for _, f := range fs {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

func ruleFor(fs []finding.Finding, rule string) finding.Finding {
	for _, f := range fs {
		if f.Rule == rule {
			return f
		}
	}
	return finding.Finding{}
}

func TestAnalyzePythonDetectsEachRule(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		code string
		rule string
	}{
		{"os_system", "import os\nos.system('id')\n", "MG-CMD-001"},
		{"os_popen", "import os\nhandle = os.popen('id')\n", "MG-CMD-001"},
		{"subprocess_popen", "import subprocess\nsubprocess.Popen(['id'])\n", "MG-CMD-002"},
		{"subprocess_run", "import subprocess\nsubprocess.run(['id'])\n", "MG-CMD-002"},
		{"eval_bare", "value = eval('1+1')\n", "MG-EXEC-001"},
		{"eval_builtin", "value = builtins.eval('1')\n", "MG-EXEC-001"},
		{"exec_bare", "exec('pass')\n", "MG-EXEC-002"},
		{"dunder_import", "mod = __import__('os')\n", "MG-EXEC-003"},
		{"b64decode", "import base64\nraw = base64.b64decode('aGk=')\n", "MG-ENC-001"},
		{"binascii", "import binascii\nraw = binascii.a2b_base64('aGk=')\n", "MG-ENC-001"},
		{"chain", "import base64\nraw = base64.b64decode('aGk=')\nexec(raw)\n", "MG-ENC-002"},
		{"requests_post", "import requests\nrequests.post('http://x.invalid', data={})\n", "MG-NET-001"},
		{"httpx_put", "import httpx\nhttpx.put('http://x.invalid', content=b'x')\n", "MG-NET-001"},
		{"sendmail", "client.sendmail('a@x.invalid', 'b@x.invalid', 'data')\n", "MG-NET-001"},
		{"storbinary", "ftp.storbinary('STOR x', handle)\n", "MG-NET-001"},
		{"urlopen", "import urllib.request\nurllib.request.urlopen('http://x.invalid')\n", "MG-NET-002"},
		{"socket", "import socket\nsock = socket.socket(socket.AF_INET)\n", "MG-NET-002"},
		{"webhook_string", "DROP = 'https://discord.com/api/webhooks/000000000000000000/x'\n", "MG-NET-003"},
		{"paste_endpoint", "url = 'https://pastebin.com/api/api_post.php'\n", "MG-NET-003"},
		{"requestbin_url", "url = 'https://requestbin.com/r/000000'\n", "MG-NET-003"},
		{"requestbin_subdomain_upper", "url = 'https://demo.REQUESTBIN.net/x'\n", "MG-NET-003"},
		{"pickle_loads", "import pickle\nobj = pickle.loads(blob)\n", "MG-DESER-001"},
		{"marshal_loads", "import marshal\nobj = marshal.loads(blob)\n", "MG-DESER-001"},
		{"marshal_load_file", "import marshal\nobj = marshal.load(handle)\n", "MG-DESER-001"},
		{"joblib_load", "import joblib\nobj = joblib.load('model.joblib')\n", "MG-DESER-001"},
		{"dill_loads", "import dill\nobj = dill.loads(blob)\n", "MG-DESER-001"},
		{"torch_load", "import torch\nstate = torch.load('w.bin')\n", "MG-DESER-002"},
		{"ctypes_cdll", "import ctypes\nlib = ctypes.CDLL('x.dll')\n", "MG-LIB-001"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fs := AnalyzePython("fixture.py", []byte(tc.code))
			if !hasRule(fs, tc.rule) {
				t.Fatalf("expected rule %s, got %+v", tc.rule, fs)
			}
			f := ruleFor(fs, tc.rule)
			if f.File != "fixture.py" {
				t.Fatalf("finding file = %q", f.File)
			}
			if f.Severity == "" || f.Remediation == "" || f.Title == "" {
				t.Fatalf("incomplete finding: %+v", f)
			}
		})
	}
}

func TestAnalyzePythonIgnoresMethodEval(t *testing.T) {
	t.Parallel()
	for _, code := range []string{
		"model.eval()\n",
		"self.eval()\n",
		"cursor.exec('select 1')\n",
		"def eval(self):\n    return self\n",
		"class eval(object):\n    pass\n",
		"def exec(self, cmd):\n    return cmd\n",
	} {
		fs := AnalyzePython("fixture.py", []byte(code))
		if hasRule(fs, "MG-EXEC-001") || hasRule(fs, "MG-EXEC-002") {
			t.Fatalf("method/definition in %q wrongly flagged: %+v", code, fs)
		}
	}
}

func TestAnalyzePythonLineContinuationAndDotWhitespace(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, src, rule string
		line            int
	}{
		{"os backslash lf", "import os\nos.\\\nsystem('id')\n", "MG-CMD-001", 2},
		{"os backslash crlf", "import os\nos.\\\r\nsystem('id')\n", "MG-CMD-001", 2},
		{"os dot spaces", "import os\nos . system('id')\n", "MG-CMD-001", 2},
		{"subprocess backslash", "import subprocess\nsubprocess.\\\nPopen(['id'])\n", "MG-CMD-002", 2},
		{"eval backslash before paren", "eval\\\n(payload)\n", "MG-EXEC-001", 1},
		{"exec backslash crlf", "exec\\\r\n(payload)\n", "MG-EXEC-002", 1},
		{"builtins dot spaces eval", "builtins . eval(payload)\n", "MG-EXEC-001", 1},
		{"dunder builtins dot spaces exec", "__builtins__ . exec(payload)\n", "MG-EXEC-002", 1},
		{"eval after float literal newline", "x = 1.\neval(payload)\n", "MG-EXEC-001", 2},
		{"pickle backslash", "import pickle\npickle.\\\nloads(blob)\n", "MG-DESER-001", 2},
		{"torch backslash", "import torch\ntorch.\\\nload('w.bin')\n", "MG-DESER-002", 2},
		{"requests dot spaces", "import requests\nrequests . post('http://x.invalid')\n", "MG-NET-001", 2},
		{"ctypes dot spaces", "import ctypes\nctypes . CDLL('x.so')\n", "MG-LIB-001", 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := AnalyzePython("m.py", []byte(tc.src))
			if !hasRule(got, tc.rule) {
				t.Fatalf("want %s for %q, got %+v", tc.rule, tc.src, got)
			}
			if f := ruleFor(got, tc.rule); f.Line != tc.line {
				t.Fatalf("line = %d, want %d (finding=%+v)", f.Line, tc.line, f)
			}
		})
	}
}

func TestAnalyzePythonIgnoresCommentsAndStrings(t *testing.T) {
	t.Parallel()
	src := `# eval("os.system('id')")
"""docstring with subprocess.Popen(['id'])"""
text = "b64decode('aGk=') and requests.post('http://x.invalid')"
`
	fs := AnalyzePython("fixture.py", []byte(src))
	if len(fs) != 0 {
		t.Fatalf("expected no findings, got %+v", fs)
	}
}

// Each source is valid Python that runs the call; none may hide it.
func TestAnalyzePythonFStringsHideNothing(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, src, rule string }{
		{"call in expression", `x = f"{os.system('id')}"`, "MG-CMD-001"},
		{"call in nested format spec", `x = f"{n:>{eval(c)}}"`, "MG-EXEC-001"},
		{"code after doubled brace in spec", "x = f\"\"\"{s:{w}{{<5}\"\"\"\nos.system('id')\n", "MG-CMD-001"},
		{"closing parenthesis as fill", `np.load(f"{n:)>10}", allow_pickle=True)`, "MG-DESER-001"},
		{"opening parenthesis as fill", "torch.load(f\"{n:(<10}\")\ntorch.load(q, weights_only=True)\n", "MG-DESER-002"},
		{"safe argument only inside the string", `torch.load(f"{dict(weights_only=True) and p}")`, "MG-DESER-002"},
		{"safe loader only inside the string", `yaml.load(f"{SafeLoader}")`, "MG-DESER-001"},
		{"newline and hash in spec", "x = f'{x:5\n#}{\"\"\"\n}'\nos.system(\"id\")\n", "MG-CMD-001"},
		{"dot before the next field", `x = f"{1.}{eval(c)}"`, "MG-EXEC-001"},
		{"ellipsis before the next field", `x = f"{...}{pickle.loads(c)}"`, "MG-DESER-001"},
		{"dot in spec before the next field", `x = f"{x:.}{pickle.loads(c)}"`, "MG-DESER-001"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, f := range AnalyzePython("m.py", []byte(tc.src)) {
				if f.Rule == tc.rule {
					return
				}
			}
			t.Fatalf("%s not reported for %q", tc.rule, tc.src)
		})
	}
}

// Python also ends a line at a lone CR, ignores a form feed in the indentation
// and skips a byte order mark. None of them may hide code.
func TestAnalyzePythonReadsLinesLikePython(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, src, rule string
		line            int
	}{
		{"lone CR ends a comment", "# x\reval(a)\n", "MG-EXEC-001", 2},
		{"lone CR before an import", "x = 1\rfrom yaml import load as l\rl(x)\r", "MG-DESER-001", 3},
		{"CRLF is one line end", "# x\r\n# y\r\neval(a)\r\n", "MG-EXEC-001", 3},
		{"CR CR LF is two line ends", "# x\r\r\neval(a)\n", "MG-EXEC-001", 3},
		{"form feed before an import", "\ffrom yaml import load as l\nl(x)\n", "MG-DESER-001", 2},
		{"byte order mark before an import", "\ufefffrom yaml import load as l\nl(x)\n", "MG-DESER-001", 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := []byte(tc.src)
			got := AnalyzePython("m.py", src)
			if len(got) != 1 || got[0].Rule != tc.rule || got[0].Line != tc.line {
				t.Fatalf("want %s at line %d, got %+v", tc.rule, tc.line, got)
			}
			if string(src) != tc.src {
				t.Fatalf("input was changed: %q", src)
			}
		})
	}
}

func TestAnalyzePythonReportsUnreadableEncoding(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, src string
		line      int // 0: no finding
	}{
		{"utf-7 runs a hidden eval", "# coding: utf-7\n+AGU-val(x)\n", 1},
		{"unicode_escape runs a hidden eval", "# coding=unicode_escape\n\\x65val(x)\n", 1},
		{"second line, editor style", "#!/usr/bin/python\n# -*- coding: UTF_7 -*-\n", 2},
		{"second line after a blank line", "\n  # vim: set fileencoding=utf7 :\n", 2},
		{"lone CR and form feed", "# a\r\f# coding: utf-7\r", 2},
		{"first declaration wins", "# coding: utf-7 coding: utf-8\n", 1},
		{"first line wins", "# coding: utf-7\n# coding: utf-8\n", 1},
		{"multi-byte codec can swallow a quote", "# coding: gbk\n", 1},
		{"unknown name", "# coding: utf-8x\n", 1},
		{"no declaration", "x = 1\n", 0},
		{"utf-8", "# -*- coding: utf-8 -*-\n", 0},
		{"utf-8 with line-end suffix", "# coding: UTF-8-unix\n", 0},
		{"utf8", "# coding=utf8\n", 0},
		{"latin-1", "# coding: latin-1\n", 0},
		{"iso-8859-15", "# coding: iso-8859-15\n", 0},
		{"windows code page", "# coding: cp1252\n", 0},
		{"harmless first line wins", "# coding: utf-8\n# coding: utf-7\n", 0},
		{"second line after code", "x = 1\n# coding: utf-7\n", 0},
		{"third line", "#\n#\n# coding: utf-7\n", 0},
		{"not a comment", "coding = 'utf-7'\n", 0},
		{"space before the colon", "# coding : utf-7\n", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			line := 0
			for _, f := range AnalyzePython("m.py", []byte(tc.src)) {
				if f.Rule == "MG-ENC-003" {
					line = f.Line
				}
			}
			if line != tc.line {
				t.Fatalf("MG-ENC-003 at line %d, want %d (0 = none)", line, tc.line)
			}
		})
	}
}

// Python normalizes identifiers (NFKC), so these run as their ASCII spelling.
func TestAnalyzePythonReadsIdentifiersLikePython(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, src, rule string
		line            int
	}{
		{"fullwidth letter", "x = 1\n\uff45val(c)\n", "MG-EXEC-001", 2},
		{"mathematical letters", "import os\nos.\U0001d42c\U0001d432stem(c)\n", "MG-CMD-001", 2},
		{"long s", "import os\nos.\u017fystem(c)\n", "MG-CMD-001", 2},
		{"ligature of two letters", "import os\nos.sy\ufb06em(c)\n", "MG-CMD-001", 2},
		{"imported under another spelling", "from yaml import \uff4coad as l\nl(x)\n", "MG-DESER-001", 2},
		{"inside an f-string", "x = f\"{\uff45val(c)}\"\n", "MG-EXEC-001", 1},
		{"after wide text on earlier lines", "# \U0001d400\U0001d400\n\n\uff45val(c)\n", "MG-EXEC-001", 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := AnalyzePython("m.py", []byte(tc.src))
			if len(got) != 1 || got[0].Rule != tc.rule || got[0].Line != tc.line {
				t.Fatalf("want %s at line %d, got %+v", tc.rule, tc.line, got)
			}
			if want := strings.TrimSpace(strings.Split(tc.src, "\n")[tc.line-1]); got[0].Evidence != want {
				t.Fatalf("evidence = %q, want the original line %q", got[0].Evidence, want)
			}
		})
	}
}

func TestAnalyzePythonLookalikeTextStaysQuiet(t *testing.T) {
	t.Parallel()
	for _, src := range []string{"# \uff45val(c)\n", "x = '\uff45val(c)'\n", "\u0435val(c)\n", "m\u1d49val(c)\n"} {
		if got := AnalyzePython("m.py", []byte(src)); len(got) != 0 {
			t.Fatalf("unexpected findings for %q: %+v", src, got)
		}
	}
}

func TestRelativeImportsReadsLinesLikePython(t *testing.T) {
	t.Parallel()
	for _, src := range []string{"x = 1\rfrom .helper import f\r", "\ffrom .helper import f\n", "x = 1\rimport .helper\ry = 2\r"} {
		if got := relativeImports("m.py", []byte(src)); len(got) != 1 || got[0] != "helper.py" {
			t.Fatalf("helper.py not found for %q: %v", src, got)
		}
	}
}

func TestAnalyzePythonFStringTextStaysQuiet(t *testing.T) {
	t.Parallel()
	for _, src := range []string{`x = f"{{os.system('id')}}"`, `x = f"os.system('id') {n}"`, `x = f"{n:os.system(1)}"`} {
		if got := AnalyzePython("m.py", []byte(src)); len(got) != 0 {
			t.Fatalf("unexpected findings for %q: %+v", src, got)
		}
	}
}

func TestAnalyzePythonCountsFStringCallsOnce(t *testing.T) {
	t.Parallel()
	got := AnalyzePython("m.py", []byte("eval(a)\nx = f\"{eval(b)}\"\n"))
	if len(got) != 1 || !strings.Contains(got[0].Message, "2 occurrence(s)") {
		t.Fatalf("want one finding with 2 occurrences, got %+v", got)
	}
}

func TestAnalyzePythonCleanFixtureHasNoFindings(t *testing.T) {
	t.Parallel()
	src := `"""Clean fixture model."""
import torch


class FixtureModel(torch.nn.Module):
    def evaluate_in_eval_mode(self):
        # eval("os.system('id')") in a comment must never fire
        self.eval()
        return self.config
`
	fs := AnalyzePython("modeling_clean.py", []byte(src))
	if len(fs) != 0 {
		t.Fatalf("expected zero findings, got %+v", fs)
	}
}

func TestAnalyzePythonLineAndEvidence(t *testing.T) {
	t.Parallel()
	src := "import os\n\nos.system('id')\n"
	fs := AnalyzePython("x.py", []byte(src))
	f := ruleFor(fs, "MG-CMD-001")
	if f.Line != 3 {
		t.Fatalf("line = %d, want 3", f.Line)
	}
	if !strings.Contains(f.Evidence, "os.system") {
		t.Fatalf("evidence = %q", f.Evidence)
	}
}

func TestAnalyzePythonDeduplicatesPerRule(t *testing.T) {
	t.Parallel()
	src := "import os\nos.system('a')\nos.system('b')\nos.system('c')\n"
	fs := AnalyzePython("x.py", []byte(src))
	n := 0
	for _, f := range fs {
		if f.Rule == "MG-CMD-001" {
			n++
			if !strings.Contains(f.Message, "3 occurrence(s)") {
				t.Fatalf("message = %q", f.Message)
			}
		}
	}
	if n != 1 {
		t.Fatalf("want exactly 1 finding, got %d", n)
	}
}

func TestAnalyzePythonEmptyInput(t *testing.T) {
	t.Parallel()
	if fs := AnalyzePython("x.py", nil); fs != nil {
		t.Fatalf("empty file must yield no findings: %+v", fs)
	}
}

func TestAnalyzePythonEvidenceIsLengthCapped(t *testing.T) {
	t.Parallel()
	long := "import os\nos.system('" + strings.Repeat("a", 500) + "')\n"
	fs := AnalyzePython("x.py", []byte(long))
	f := ruleFor(fs, "MG-CMD-001")
	if len(f.Evidence) > maxEvidence+3 { // +3 bytes for the "…" ellipsis in UTF-8
		t.Fatalf("evidence not capped: %d bytes", len(f.Evidence))
	}
}

func TestRulesCatalogueIsWellFormed(t *testing.T) {
	t.Parallel()
	rules := Rules()
	if len(rules) < 10 {
		t.Fatalf("rule catalogue too small: %d", len(rules))
	}
	idPattern := regexp.MustCompile(`^MG-[A-Z]+-\d{3}$`)
	seen := map[string]bool{}
	prev := ""
	for _, r := range rules {
		if !idPattern.MatchString(r.ID) {
			t.Fatalf("rule id %q does not follow MG-<CAT>-<NNN>", r.ID)
		}
		if seen[r.ID] {
			t.Fatalf("duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		if prev != "" && r.ID < prev {
			t.Fatalf("rules not sorted: %q after %q", r.ID, prev)
		}
		prev = r.ID
		if _, err := r.Severity.Rank(); err != nil {
			t.Fatalf("rule %s: %v", r.ID, err)
		}
		if r.Title == "" || r.Remediation == "" {
			t.Fatalf("rule %s missing title/remediation", r.ID)
		}
		if len(r.Keywords) == 0 || len(r.References) == 0 || len(r.Attack) == 0 {
			t.Fatalf("rule %s missing keywords/references/attack tags", r.ID)
		}
	}
}

func TestRulesReturnsCopies(t *testing.T) {
	t.Parallel()
	first := Rules()
	first[0].Keywords[0] = "mutated"
	second := Rules()
	if second[0].Keywords[0] == "mutated" {
		t.Fatal("Rules() must return defensive copies")
	}
}

func FuzzAnalyzePython(f *testing.F) {
	f.Add([]byte("import os\nos.system('id')\n"))
	f.Add([]byte("# just a comment\n"))
	f.Add([]byte("x = '''\n'''\n"))
	f.Add([]byte{0x00, 0xff, 0x27, 0x22})
	f.Add([]byte("eval(exec(os.system")) // intentionally unclosed
	f.Fuzz(func(t *testing.T, src []byte) {
		fs := AnalyzePython("fuzz.py", src)
		for _, fi := range fs {
			if fi.Rule == "" {
				t.Fatal("finding without rule")
			}
			if _, err := fi.Severity.Rank(); err != nil {
				t.Fatalf("invalid severity: %v", err)
			}
			if fi.Line < 0 || fi.Remediation == "" {
				t.Fatalf("malformed finding: %+v", fi)
			}
			if fi.File != "fuzz.py" {
				t.Fatalf("wrong file: %q", fi.File)
			}
		}
	})
}
