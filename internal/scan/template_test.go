package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/hf"
	"github.com/trungminhdo4-glitch/modelgate/internal/testserver"
)

func TestScanChatTemplateBenign(t *testing.T) {
	t.Parallel()
	benign := `{% for message in messages %}
{% if message['role'] == 'system' %}
<|system|>
{{ message['content'] }}
{% else %}
<|user|>
{{ message['content'] | trim }}
{% endif %}
{% endfor %}
{# comment mentioning __globals__ and __class__ is ignored #}
Plain text mentioning __init__ and os.system( outside Jinja tags is prose.`

	if got := ScanChatTemplate("chat_template.jinja", benign); len(got) != 0 {
		t.Fatalf("expected 0 findings for benign template, got %+v", got)
	}
}

func TestScanChatTemplateDetectsUnsafeConstructs(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		tmpl string
	}{
		{"dunder_class", `{{ ''.__class__.__mro__[1].__subclasses__() }}`},
		{"cycler_globals", `{% set x = cycler.__init__.__globals__ %}{{ x }}`},
		{"attr_filter_dunder", `{{ '' | attr('__class__') }}`},
		{"attr_filter_variable", `{% set u = '_' %}{% set c = [u,u,'class',u,u]|join %}{{ ''|attr(c) }}`},
		{"quote_split_evasion", `{{ "}}" ~ ''.__class__.__mro__[1].__subclasses__() }}`},
		{"hex_bracket_lookup", `{{ ''['\x5f\x5fclass\x5f\x5f'] }}`},
		{"direct_exec_call", `{{ os.popen('id').read() }}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanChatTemplate("tokenizer_config.json", tc.tmpl)
			if len(got) != 1 {
				t.Fatalf("expected 1 finding, got %d (%+v)", len(got), got)
			}
			if got[0].Rule != RuleChatTemplateInjection {
				t.Errorf("rule = %q, want %q", got[0].Rule, RuleChatTemplateInjection)
			}
			if got[0].Severity != finding.SeverityCritical {
				t.Errorf("severity = %q, want critical", got[0].Severity)
			}
		})
	}
}

func TestAnalyzeDetectsTokenizerAndStandaloneJinjaTemplates(t *testing.T) {
	t.Parallel()
	srv := synth(t, testserver.Config{
		ID:       "org/chat-model",
		RepoType: hf.RepoModel,
		Current:  fixtureRev,
		Revisions: map[string][]testserver.File{fixtureRev: {
			{Path: "config.json", Content: []byte(`{"model_type":"llama"}`)},
			{Path: "tokenizer_config.json", Content: []byte(`{
				"chat_template": [
					{"name": "default", "template": "{{ messages[0]['content'] }}"},
					{"name": "alt", "template": "{% set g = lipsum.__globals__ %}{{ g }}"}
				]
			}`)},
			{Path: "chat_template.jinja", Content: []byte(`{{ '' | attr('__subclasses__') }}`)},
		}},
	})

	res, err := Analyze(context.Background(), fetcher(t, srv), Options{RepoID: "org/chat-model"})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	var tmplFiles []string
	for _, fd := range res.Findings {
		if fd.Rule == RuleChatTemplateInjection {
			tmplFiles = append(tmplFiles, fd.File)
		}
	}
	if len(tmplFiles) != 2 {
		t.Fatalf("expected 2 %s findings, got %v (all: %+v)", RuleChatTemplateInjection, tmplFiles, res.Findings)
	}
	joined := strings.Join(tmplFiles, ",")
	if !strings.Contains(joined, "tokenizer_config.json#chat_template[alt]") || !strings.Contains(joined, "chat_template.jinja") {
		t.Fatalf("unexpected finding files: %v", tmplFiles)
	}
}

func FuzzScanChatTemplate(f *testing.F) {
	f.Add("{{ message['content'] }}")
	f.Add("{{ ''.__class__ }}")
	f.Add("{# comment #}{% if x %}")
	f.Add("{{ unclosed")
	f.Fuzz(func(t *testing.T, src string) {
		_ = ScanChatTemplate("fuzz.jinja", src)
	})
}
