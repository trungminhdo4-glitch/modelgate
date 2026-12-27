package scan

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/hf"
)

// RuleChatTemplateInjection flags Jinja2 chat templates that reference Python
// introspection attributes or execution primitives associated with template
// sandbox escapes (for example CVE-2024-34359).
const RuleChatTemplateInjection = "MG-TMPL-001"

var (
	// jinjaDunderPattern matches Python introspection attributes inside Jinja2
	// expressions/statements. Legitimate chat templates use message roles,
	// strings, loops and standard filters, never dunder object-graph walks.
	jinjaDunderPattern = regexp.MustCompile(
		`\b__(?:class|mro|subclasses|globals|builtins|import|init|getattribute|dict|code|closure|loader|spec|reduce|reduce_ex|base|bases)__\b`,
	)
	// jinjaAttrFilterPattern matches Jinja's |attr(...) reflection filter.
	// Legitimate LLM chat templates do not use dynamic attribute reflection.
	jinjaAttrFilterPattern = regexp.MustCompile(`\|\s*attr\s*\(`)
	// jinjaEncodedBracketPattern matches hex/unicode-escaped attribute lookups
	// inside bracket indexing (e.g. ''['\x5f\x5fclass\x5f\x5f']).
	jinjaEncodedBracketPattern = regexp.MustCompile(`\[\s*['"][^'"]*(?:\\x5f|\\u005f|\\137)[^'"]*['"]\s*\]`)
	// jinjaExecPattern matches direct execution primitives inside Jinja blocks.
	jinjaExecPattern = regexp.MustCompile(`\b(?:os\.system|os\.popen|subprocess\.\w+|popen|eval|exec)\s*\(`)
)

// ChatTemplateEntry holds one chat template extracted from tokenizer_config.json.
type ChatTemplateEntry struct {
	Name     string
	Template string
}

// ChatTemplates returns all Jinja2 chat templates declared in a tokenizer config.
// Hugging Face supports either a single string or a list of {name, template} maps.
func (c *ModelConfig) ChatTemplates() []ChatTemplateEntry {
	if c == nil || c.ChatTemplate == nil {
		return nil
	}
	switch v := c.ChatTemplate.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		return []ChatTemplateEntry{{Name: "default", Template: v}}
	case []any:
		out := make([]ChatTemplateEntry, 0, len(v))
		for i, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			tmpl, ok := m["template"].(string)
			if !ok || strings.TrimSpace(tmpl) == "" {
				continue
			}
			name, _ := m["name"].(string)
			if name == "" {
				name = fmt.Sprintf("template[%d]", i)
			}
			out = append(out, ChatTemplateEntry{Name: name, Template: tmpl})
		}
		return out
	default:
		return nil
	}
}

type jinjaBlock struct {
	text string
	line int
}

// findJinjaClose locates closeSeq outside single- or double-quoted string
// literals (respecting backslash escapes) so literals like "}}" cannot split
// a Jinja2 expression prematurely.
func findJinjaClose(s, closeSeq string) int {
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if strings.HasPrefix(s[i:], closeSeq) {
			return i
		}
	}
	return -1
}

// extractJinjaBlocks returns all {{ ... }} and {% ... %} blocks with 1-based
// starting line numbers, ignoring plain prose and {# ... #} comments.
func extractJinjaBlocks(src string) []jinjaBlock {
	var blocks []jinjaBlock
	line := 1
	i := 0
	for i < len(src) {
		if src[i] == '\n' {
			line++
			i++
			continue
		}
		if i+1 < len(src) && src[i] == '{' {
			var closeSeq string
			isComment := false
			switch src[i+1] {
			case '{':
				closeSeq = "}}"
			case '%':
				closeSeq = "%}"
			case '#':
				closeSeq = "#}"
				isComment = true
			}
			if closeSeq != "" {
				startLine := line
				start := i + 2
				var end int
				if isComment {
					end = strings.Index(src[start:], closeSeq)
				} else {
					end = findJinjaClose(src[start:], closeSeq)
				}
				if end < 0 {
					// Unclosed tag: scan remainder defensively if not a comment.
					body := src[start:]
					if !isComment {
						blocks = append(blocks, jinjaBlock{text: body, line: startLine})
					}
					break
				}
				body := src[start : start+end]
				if !isComment {
					blocks = append(blocks, jinjaBlock{text: body, line: startLine})
				}
				line += strings.Count(body, "\n")
				i = start + end + len(closeSeq)
				continue
			}
		}
		i++
	}
	return blocks
}

// ScanChatTemplate statically inspects one Jinja2 chat template string for
// Python object-graph traversal and execution primitives. It never renders or
// evaluates the template.
func ScanChatTemplate(file, src string) []finding.Finding {
	blocks := extractJinjaBlocks(src)
	for _, b := range blocks {
		var reason string
		if m := jinjaDunderPattern.FindString(b.text); m != "" {
			reason = fmt.Sprintf("Python introspection attribute %q inside Jinja2 template expression", m)
		} else if jinjaAttrFilterPattern.MatchString(b.text) {
			reason = "Jinja2 |attr(...) dynamic attribute reflection filter inside chat template"
		} else if jinjaEncodedBracketPattern.MatchString(b.text) {
			reason = "Escaped underscore attribute lookup inside Jinja2 bracket indexing"
		} else if m := jinjaExecPattern.FindString(b.text); m != "" {
			reason = fmt.Sprintf("Execution primitive %q inside Jinja2 template expression", strings.TrimSpace(m))
		}
		if reason != "" {
			excerpt := strings.TrimSpace(b.text)
			runes := []rune(excerpt)
			if len(runes) > 160 {
				excerpt = string(runes[:160]) + "..."
			}
			return []finding.Finding{{
				Rule:        RuleChatTemplateInjection,
				Severity:    finding.SeverityCritical,
				Title:       "Suspicious Jinja2 chat template construct",
				Message:     fmt.Sprintf("%s in %s. Malicious chat templates can achieve code execution when rendered by unsandboxed or vulnerable Jinja2 engines.", reason, file),
				File:        file,
				Line:        b.line,
				Evidence:    excerpt,
				Remediation: "Review the chat_template manually and strip any Python introspection or execution constructs before loading the tokenizer or serving prompts.",
				References: []string{
					"https://cwe.mitre.org/data/definitions/1336.html",
					"https://nvd.nist.gov/vuln/detail/CVE-2024-34359",
				},
			}}
		}
	}
	return nil
}

// chatTemplateFindings inspects chat_template entries in tokenizer_config.json
// and standalone *.jinja files in the repository root. Read-only GET only.
func (a *analyzer) chatTemplateFindings(ctx context.Context, tokenizerCfg *ModelConfig) ([]string, []finding.Finding, error) {
	var analyzed []string
	var findings []finding.Finding

	if tokenizerCfg != nil {
		for _, entry := range tokenizerCfg.ChatTemplates() {
			label := "tokenizer_config.json"
			if entry.Name != "default" {
				label = fmt.Sprintf("tokenizer_config.json#chat_template[%s]", entry.Name)
			}
			findings = append(findings, ScanChatTemplate(label, entry.Template)...)
		}
	}

	var jinjaFiles []string
	for p := range a.fileIndex {
		if strings.ToLower(path.Ext(p)) == ".jinja" && !strings.Contains(p, "/") {
			jinjaFiles = append(jinjaFiles, p)
		}
	}
	sort.Strings(jinjaFiles)
	if len(jinjaFiles) > a.opts.MaxFiles {
		findings = append(findings, finding.Finding{
			Rule:        RuleLimit,
			Severity:    finding.SeverityMedium,
			Title:       "Chat template file limit reached",
			Message:     fmt.Sprintf("Repository has %d standalone .jinja chat template(s); only the first %d were analyzed.", len(jinjaFiles), a.opts.MaxFiles),
			Remediation: "Review the remaining chat template files manually before loading the tokenizer.",
		})
		jinjaFiles = jinjaFiles[:a.opts.MaxFiles]
	}

	for _, file := range jinjaFiles {
		raw, err := a.fetch(ctx, file, a.opts.MaxFileBytes)
		if err != nil {
			var se *skipError
			if errors.As(err, &se) {
				findings = append(findings, se.f)
				continue
			}
			if hf.IsNotFound(err) {
				continue
			}
			return analyzed, findings, fmt.Errorf("reading %s: %w", file, err)
		}
		if isLFSPointer(raw) {
			findings = append(findings, finding.Finding{
				Rule:        RuleLFS,
				Severity:    finding.SeverityMedium,
				Title:       "Chat template stored via Git LFS, content not analyzed",
				Message:     fmt.Sprintf("%s is a Git LFS pointer; ModelGate does not download LFS objects.", file),
				File:        file,
				Remediation: "Retrieve and review the chat template out-of-band before loading the tokenizer.",
			})
			continue
		}
		analyzed = append(analyzed, file)
		findings = append(findings, ScanChatTemplate(file, string(raw))...)
	}
	return analyzed, findings, nil
}
