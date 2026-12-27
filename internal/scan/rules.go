package scan

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
)

// pyRule describes one static detection rule for Python source.
//
// Structural rules run on masked source (strings and comments blanked out),
// Raw rules run on the original source where string content matters (for
// example exfiltration endpoints embedded in literals).
type pyRule struct {
	ID          string
	Title       string
	Severity    finding.Severity
	Structural  []*regexp.Regexp
	Raw         []*regexp.Regexp
	Filter      func(src []byte, start int) bool
	Find        func(src []byte) int // offset of the only possible match, or -1
	Loaders     []loader             // deserialization calls, see loaders.go
	Remediation string
	References  []string
	Keywords    []string
	Attack      []string
}

// pyRules is the complete ModelGate pattern catalogue. Every entry is a
// detection signature only: nothing here is executable against a target.
var pyRules = []pyRule{
	{
		ID:       "MG-CMD-001",
		Title:    "Shell command execution via the os module",
		Severity: finding.SeverityCritical,
		Structural: []*regexp.Regexp{
			regexp.MustCompile(`\bos\s*\.\s*(system|popen)\s*\(`),
			regexp.MustCompile(`\bos\s*\.\s*exec\w*\s*\(`),
			regexp.MustCompile(`\bos\s*\.\s*spawn\w*\s*\(`),
		},
		Remediation: "Remove OS command execution from model code, or vendor and review the file before enabling trust_remote_code.",
		References:  []string{"https://cwe.mitre.org/data/definitions/78.html", "https://attack.mitre.org/techniques/T1059/006/"},
		Keywords:    []string{"os.system(", "os.popen(", "os.exec"},
		Attack:      []string{"attack.t1059.006"},
	},
	{
		ID:       "MG-CMD-002",
		Title:    "Shell command execution via subprocess",
		Severity: finding.SeverityCritical,
		Structural: []*regexp.Regexp{
			regexp.MustCompile(`\bsubprocess\s*\.\s*(Popen|run|call|check_output|check_call|getoutput|getstatusoutput)\s*\(`),
		},
		Remediation: "Remove subprocess calls from model code, or vendor and review the file before enabling trust_remote_code.",
		References:  []string{"https://cwe.mitre.org/data/definitions/78.html", "https://attack.mitre.org/techniques/T1059/006/"},
		Keywords:    []string{"subprocess.Popen(", "subprocess.run(", "subprocess.check_output("},
		Attack:      []string{"attack.t1059.006"},
	},
	{
		ID:       "MG-EXEC-001",
		Title:    "Dynamic evaluation via eval()",
		Severity: finding.SeverityCritical,
		Structural: []*regexp.Regexp{
			regexp.MustCompile(`\beval\s*\(`),
		},
		Filter:      builtinCallFilter("eval"),
		Remediation: "Remove eval(); use explicit parsing. Legitimate method calls such as model.eval() are ignored by this rule.",
		References:  []string{"https://cwe.mitre.org/data/definitions/95.html", "https://attack.mitre.org/techniques/T1059/006/"},
		Keywords:    []string{"eval(", "builtins.eval("},
		Attack:      []string{"attack.t1059.006"},
	},
	{
		ID:       "MG-EXEC-002",
		Title:    "Dynamic execution via exec()",
		Severity: finding.SeverityCritical,
		Structural: []*regexp.Regexp{
			regexp.MustCompile(`\bexec\s*\(`),
		},
		Filter:      builtinCallFilter("exec"),
		Remediation: "Remove exec(); load code through reviewed modules only.",
		References:  []string{"https://cwe.mitre.org/data/definitions/95.html", "https://attack.mitre.org/techniques/T1059/006/"},
		Keywords:    []string{"exec(", "builtins.exec("},
		Attack:      []string{"attack.t1059.006"},
	},
	{
		ID:       "MG-EXEC-003",
		Title:    "Dynamic import via __import__() or importlib.import_module()",
		Severity: finding.SeverityHigh,
		Structural: []*regexp.Regexp{
			regexp.MustCompile(`\b__import__\s*\(`),
			regexp.MustCompile(`\bimportlib\s*\.\s*import_module\s*\(`),
		},
		Remediation: "Replace __import__() and importlib.import_module() with static imports so dependencies are reviewable.",
		References:  []string{"https://cwe.mitre.org/data/definitions/470.html"},
		Keywords:    []string{"__import__(", "importlib.import_module("},
		Attack:      []string{"attack.t1059.006"},
	},
	{
		ID:       "MG-ENC-001",
		Title:    "Base64 payload decoding",
		Severity: finding.SeverityHigh,
		Structural: []*regexp.Regexp{
			regexp.MustCompile(`\bb64decode\s*\(`),
			regexp.MustCompile(`\bbase64\s*\.\s*decodebytes\s*\(`),
			regexp.MustCompile(`\bbinascii\s*\.\s*a2b_base64\s*\(`),
		},
		Remediation: "Review the decoded blob. Encoded payloads inside remote model code are a documented malware pattern.",
		References:  []string{"https://cwe.mitre.org/data/definitions/506.html"},
		Keywords:    []string{"b64decode(", "base64.b64decode(", "binascii.a2b_base64("},
		Attack:      []string{"attack.t1059.006"},
	},
	{
		ID:          "MG-ENC-002",
		Title:       "Base64-decoded data handed to the interpreter",
		Severity:    finding.SeverityCritical,
		Remediation: "This combination (encoded blob + eval/exec in one file) almost never appears in legitimate model code. Do not load this revision.",
		References:  []string{"https://cwe.mitre.org/data/definitions/95.html"},
		Keywords:    []string{"b64decode(", "eval(", "exec("},
		Attack:      []string{"attack.t1059.006"},
	},
	{
		ID:          "MG-ENC-003",
		Title:       "Source encoding that can hide code",
		Severity:    finding.SeverityHigh,
		Find:        unreadableEncoding,
		Remediation: "Python decodes the file before running it, so the code that runs can differ from the text that was scanned. Decode the file with the declared encoding and review the result; model code should be UTF-8.",
		References:  []string{"https://peps.python.org/pep-0263/", "https://cwe.mitre.org/data/definitions/506.html"},
		Keywords:    []string{"coding: utf-7", "coding: utf7", "coding: unicode_escape", "coding: raw_unicode_escape"},
		Attack:      []string{"attack.t1027"},
	},
	{
		ID:       "MG-NET-001",
		Title:    "Outbound data transmission (exfiltration path)",
		Severity: finding.SeverityHigh,
		Structural: []*regexp.Regexp{
			regexp.MustCompile(`\brequests\s*\.\s*(post|put|patch)\s*\(`),
			regexp.MustCompile(`\bhttpx\s*\.\s*(post|put|patch)\s*\(`),
			regexp.MustCompile(`\bhttp\s*\.\s*client\s*\.\s*(HTTP|HTTPS)Connection\s*\(`),
			regexp.MustCompile(`\.\s*sendmail\s*\(`),
			regexp.MustCompile(`\.\s*storbinary\s*\(`),
			regexp.MustCompile(`\.\s*storlines\s*\(`),
			regexp.MustCompile(`\.\s*sendall\s*\(`),
		},
		Remediation: "Model code must not send data outbound. Remove the call or block egress for the loading process.",
		References:  []string{"https://attack.mitre.org/techniques/T1041/", "https://cwe.mitre.org/data/definitions/200.html"},
		Keywords:    []string{"requests.post(", "httpx.post(", ".sendmail(", ".storbinary("},
		Attack:      []string{"attack.t1041"},
	},
	{
		ID:       "MG-NET-002",
		Title:    "Outbound network client usage",
		Severity: finding.SeverityMedium,
		Structural: []*regexp.Regexp{
			regexp.MustCompile(`\burllib\s*\.\s*request\s*\.\s*urlopen\s*\(`),
			regexp.MustCompile(`\bsocket\s*\.\s*socket\s*\(`),
			regexp.MustCompile(`\baiohttp\s*\.\s*ClientSession\s*\(`),
			regexp.MustCompile(`\bhttpx\s*\.\s*AsyncClient\s*\(`),
			regexp.MustCompile(`\bftplib\s*\.\s*FTP\s*\(`),
			regexp.MustCompile(`\bsmtplib\s*\.\s*SMTP\b`),
		},
		Remediation: "Confirm the network access is required for model operation; prefer offline artifacts.",
		References:  []string{"https://attack.mitre.org/techniques/T1095/"},
		Keywords:    []string{"urllib.request.urlopen(", "socket.socket(", "aiohttp.ClientSession("},
		Attack:      []string{"attack.t1095"},
	},
	{
		ID:       "MG-NET-003",
		Title:    "Hard-coded exfiltration or paste endpoint",
		Severity: finding.SeverityHigh,
		Raw: []*regexp.Regexp{
			regexp.MustCompile(`(?i)discord(?:app)?\.com/api/webhooks/`),
			regexp.MustCompile(`(?i)hooks\.slack\.com/services/`),
			regexp.MustCompile(`(?i)webhook\.site`),
			regexp.MustCompile(`(?i)pipedream\.net`),
			regexp.MustCompile(`(?i)transfer\.sh`),
			regexp.MustCompile(`(?i)pastebin\.com/api`),
			regexp.MustCompile(`(?i)requestbin`),
		},
		Remediation: "Do not load model code that embeds a data-drop endpoint.",
		References:  []string{"https://attack.mitre.org/techniques/T1041/"},
		Keywords:    []string{"discord.com/api/webhooks", "hooks.slack.com/services", "webhook.site"},
		Attack:      []string{"attack.t1041"},
	},
	{
		ID:       "MG-DESER-001",
		Title:    "Unsafe deserialization (pickle family, marshal, shelve, unsafe YAML)",
		Severity: finding.SeverityHigh,
		Loaders:  deser001Loaders,
		Remediation: "Pickle-family loaders (pickle, dill, cloudpickle, joblib, jsonpickle, pandas.read_pickle, numpy.load with allow_pickle=True), " +
			"marshal, shelve and yaml.load without SafeLoader can execute arbitrary code from the input. " +
			"Load weights with safe formats (safetensors, yaml.safe_load) or verify signatures first.",
		References: []string{"https://cwe.mitre.org/data/definitions/502.html"},
		Keywords: []string{
			"pickle.loads(", "pickle.load(", "marshal.loads(", "marshal.load(",
			"joblib.load(", "dill.load(", "dill.loads(", "cloudpickle.load(", "cloudpickle.loads(",
			"jsonpickle.decode(", "read_pickle(", "shelve.open(", "yaml.unsafe_load(",
		},
		Attack: []string{"attack.t1562.001"},
	},
	{
		ID:          "MG-DESER-002",
		Title:       "torch.load without safe weights loading",
		Severity:    finding.SeverityMedium,
		Loaders:     deser002Loaders,
		Remediation: "Call torch.load(..., weights_only=True) so pickled code paths are not reachable.",
		References:  []string{"https://cwe.mitre.org/data/definitions/502.html"},
		Keywords:    []string{"torch.load("},
		Attack:      []string{"attack.t1562.001"},
	},
	{
		ID:       "MG-LIB-001",
		Title:    "Native library loading via ctypes",
		Severity: finding.SeverityMedium,
		Structural: []*regexp.Regexp{
			regexp.MustCompile(`\bctypes\s*\.\s*(CDLL|WinDLL|windll|cdll)\s*\(`),
		},
		Remediation: "Review why the model loads native libraries at runtime.",
		References:  []string{"https://cwe.mitre.org/data/definitions/114.html"},
		Keywords:    []string{"ctypes.CDLL(", "ctypes.windll("},
		Attack:      []string{"attack.t1106"},
	},
}

// builtinCallFilter accepts a bare call like eval(...) but ignores method
// calls such as model.eval() or cursor.exec(...) and definitions such as
// "def eval(self):", which are common in legitimate code. Only an explicit
// builtins receiver counts.
func builtinCallFilter(name string) func(src []byte, start int) bool {
	allowed := map[string]bool{"builtins": true, "__builtins__": true}
	return func(src []byte, start int) bool {
		p := start - 1
		for p >= 0 && (src[p] == ' ' || src[p] == '\t') {
			p--
		}
		if p < 0 || src[p] != '.' {
			q := p
			for q >= 0 && isIdentByte(src[q]) {
				q--
			}
			prev := string(src[q+1 : p+1])
			return prev != "def" && prev != "class"
		}
		p--
		for p >= 0 && (src[p] == ' ' || src[p] == '\t') {
			p--
		}
		q := p
		for q >= 0 && (isIdentByte(src[q]) || src[q] == '.') {
			q--
		}
		receiver := string(src[q+1 : p+1])
		return allowed[receiver]
	}
}

func isIdentByte(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// RuleInfo is the read-only view of a rule used by the `rules` command and
// the Sigma export.
type RuleInfo struct {
	ID          string           `json:"id"`
	Title       string           `json:"title"`
	Severity    finding.Severity `json:"severity"`
	Remediation string           `json:"remediation"`
	References  []string         `json:"references,omitempty"`
	Keywords    []string         `json:"keywords,omitempty"`
	Attack      []string         `json:"attack,omitempty"`
}

// Rules returns a copy of the rule catalogue in stable ID order.
func Rules() []RuleInfo {
	out := make([]RuleInfo, 0, len(pyRules))
	for _, r := range pyRules {
		out = append(out, RuleInfo{
			ID: r.ID, Title: r.Title, Severity: r.Severity,
			Remediation: r.Remediation,
			References:  append([]string(nil), r.References...),
			Keywords:    append([]string(nil), r.Keywords...),
			Attack:      append([]string(nil), r.Attack...),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

var (
	// reCodingLine is the encoding declaration of PEP 263.
	reCodingLine = regexp.MustCompile(`^[ \t]*#.*?coding[:=][ \t]*([-\w.]+)`)
	reNoCodeLine = regexp.MustCompile(`^[ \t]*(?:#.*)?\r?$`)

	// reReadableEncoding lists encodings that read every ASCII byte as itself,
	// whatever precedes it, so the patterns see the code Python runs. Not
	// readable in that sense: UTF-7, the escape codecs, UTF-16, EBCDIC, and
	// codecs such as GBK or Shift JIS, where a byte can swallow the quote or
	// backslash after it.
	reReadableEncoding = regexp.MustCompile(`^(?:` +
		`(?:utf-8|latin-1|iso-8859-1|iso-latin-1)(?:-.*)?|utf8|u8|cp65001|` +
		`(?:us-)?ascii|latin1?|l1|iso-?8859-\d{1,2}|` +
		`(?:cp|windows-)125[0-8]|cp(?:437|850|852|866)|koi8-[ru]|` +
		`euc-?(?:jp|kr)|gb2312)$`)
)

// unreadableEncoding returns the offset of an encoding declaration that can
// make Python run other code than the text shows, or -1. Like Python it reads
// the first two lines, and the second only if the first holds no code.
func unreadableEncoding(src []byte) int {
	start := 0
	for range 2 {
		line, _, _ := bytes.Cut(src[start:], []byte("\n"))
		if m := reCodingLine.FindSubmatchIndex(line); m != nil {
			name := strings.ReplaceAll(strings.ToLower(string(line[m[2]:m[3]])), "_", "-")
			if reReadableEncoding.MatchString(name) {
				return -1
			}
			return start + m[2]
		}
		start += len(line) + 1
		if start >= len(src) || !reNoCodeLine.Match(line) {
			return -1
		}
	}
	return -1
}

// AnalyzePython runs every static rule over one Python file. The file is
// read as bytes only; it is never parsed by an interpreter, imported, or
// executed in any form.
func AnalyzePython(path string, src []byte) []finding.Finding {
	if len(src) == 0 {
		return nil
	}
	src = normalizePython(src)
	code := foldIdentifiers(src)
	views := [][]byte{maskPython(code)}
	if fstr := maskPythonFStrings(code); !bytes.Equal(fstr, views[0]) {
		views = append(views, fstr)
	}
	lines, codeLines := newLineIndex(src), newLineIndex(code)

	var out []finding.Finding
	seen := map[string]bool{}
	add := func(f finding.Finding) {
		if seen[f.Rule] {
			return
		}
		seen[f.Rule] = true
		out = append(out, f)
	}

	var hitEnc, hitEval, hitExec bool
	for _, rule := range pyRules {
		if rule.ID == "MG-ENC-002" {
			continue // chain rule is evaluated after the individual rules
		}
		count, line := matchRule(rule, src, views, lines, codeLines)
		if count == 0 {
			continue
		}
		switch rule.ID {
		case "MG-ENC-001":
			hitEnc = true
		case "MG-EXEC-001":
			hitEval = true
		case "MG-EXEC-002":
			hitExec = true
		}
		add(finding.Finding{
			Rule:        rule.ID,
			Severity:    rule.Severity,
			Title:       rule.Title,
			Message:     fmt.Sprintf("%s: %d occurrence(s) in this file.", rule.Title, count),
			File:        path,
			Line:        line,
			Evidence:    lines.excerpt(src, line),
			Remediation: rule.Remediation,
			References:  append([]string(nil), rule.References...),
		})
	}
	if hitEnc && (hitEval || hitExec) {
		add(finding.Finding{
			Rule:        "MG-ENC-002",
			Severity:    finding.SeverityCritical,
			Title:       "Base64-decoded data handed to the interpreter",
			Message:     "Base64 decoding combined with eval()/exec() in one file indicates an obfuscated code path.",
			File:        path,
			Remediation: "Do not load this revision; report the model to the vendor and upstream host.",
			References:  []string{"https://cwe.mitre.org/data/definitions/95.html"},
		})
	}
	return out
}

// matchRule returns the number of matches and the line of the first match
// across structural (masked) and raw (string content) patterns. A structural
// match found in several masked views of the file counts once. The offsets in
// the views differ from those in src, only the line numbers agree.
func matchRule(rule pyRule, src []byte, views [][]byte, srcLines, viewLines *lineIndex) (int, int) {
	count := 0
	first := 0
	consider := func(line int) {
		count++
		if first == 0 || line < first {
			first = line
		}
	}
	if rule.Find != nil {
		if idx := rule.Find(src); idx >= 0 {
			consider(srcLines.lineAt(idx))
		}
	}
	type hit struct{ pattern, offset int }
	seen := map[hit]bool{}
	considerOnce := func(pattern, idx int) {
		if h := (hit{pattern, idx}); !seen[h] {
			seen[h] = true
			consider(viewLines.lineAt(idx))
		}
	}
	for _, masked := range views {
		for p, re := range rule.Structural {
			for _, loc := range re.FindAllIndex(masked, -1) {
				if rule.Filter != nil && !rule.Filter(masked, loc[0]) {
					continue
				}
				considerOnce(p, loc[0])
			}
		}
		if len(rule.Loaders) > 0 {
			for _, idx := range loaderCallSites(masked, rule.Loaders) {
				considerOnce(-1, idx)
			}
		}
	}
	for _, re := range rule.Raw {
		for _, loc := range re.FindAllIndex(src, -1) {
			consider(srcLines.lineAt(loc[0]))
		}
	}
	return count, first
}

// lineIndex maps byte offsets to 1-based line numbers and excerpts.
type lineIndex struct {
	starts []int // byte offset of the start of each line
}

func newLineIndex(src []byte) *lineIndex {
	starts := []int{0}
	for i, c := range src {
		if c == '\n' {
			starts = append(starts, i+1)
		}
	}
	return &lineIndex{starts: starts}
}

func (l *lineIndex) lineAt(offset int) int {
	if offset < 0 {
		return 0
	}
	// Binary search: last start <= offset.
	lo, hi := 0, len(l.starts)-1
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if l.starts[mid] <= offset {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return lo + 1
}

const maxEvidence = 200

// excerpt returns the 1-based line trimmed and length-capped for reporting.
func (l *lineIndex) excerpt(src []byte, line int) string {
	if line < 1 || line > len(l.starts) {
		return ""
	}
	start := l.starts[line-1]
	end := len(src)
	if line < len(l.starts) {
		end = l.starts[line]
	}
	text := strings.TrimRight(string(src[start:end]), "\r\n")
	text = strings.ReplaceAll(text, "\t", " ")
	if len(text) > maxEvidence {
		// Cut on a rune boundary so the appended ellipsis cannot split a
		// multi-byte character (invalid UTF-8 would break JSON reports).
		cut := maxEvidence
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut] + "…"
	}
	return strings.TrimSpace(text)
}
