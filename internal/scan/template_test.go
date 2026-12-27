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

func TestAnalyzeJinjaSkipsAndLimitsRecordCoverage(t *testing.T) {
	t.Parallel()

	t.Run("oversized_tree_entry", func(t *testing.T) {
		t.Parallel()
		srv := synth(t, testserver.Config{
			ID:       "org/big-jinja",
			RepoType: hf.RepoModel,
			Current:  fixtureRev,
			Revisions: map[string][]testserver.File{fixtureRev: {
				{Path: "config.json", Content: []byte(`{"model_type":"llama"}`)},
				{Path: "chat_template.jinja", Content: []byte(`{{ messages }}`), Size: 2 << 20},
			}},
		})
		res, err := Analyze(context.Background(), fetcher(t, srv), Options{RepoID: "org/big-jinja"})
		if err != nil {
			t.Fatalf("Analyze: %v", err)
		}
		if !hasRule(res.Findings, RuleLimit) {
			t.Fatalf("expected %s finding for oversized .jinja, got %+v", RuleLimit, res.Findings)
		}
		if res.Coverage.Complete {
			t.Fatalf("Coverage.Complete must be false when .jinja is oversized: %+v", res.Coverage)
		}
		if res.Coverage.PythonFilesSkipped != 0 {
			t.Fatalf("PythonFilesSkipped = %d, want 0", res.Coverage.PythonFilesSkipped)
		}
		a := artByPath(res.Coverage.Artifacts)["chat_template.jinja"]
		if a.Status != CovNotChecked || !strings.Contains(a.Reason, "size limit") {
			t.Fatalf("artifact coverage = %+v", a)
		}
	})

	t.Run("oversized_http_body", func(t *testing.T) {
		t.Parallel()
		// Tree claims a small size, but raw response exceeds client maxRawBody (2 MiB).
		huge := make([]byte, (2<<20)+128)
		for i := range huge {
			huge[i] = 'a'
		}
		srv := synth(t, testserver.Config{
			ID:       "org/huge-jinja-body",
			RepoType: hf.RepoModel,
			Current:  fixtureRev,
			Revisions: map[string][]testserver.File{fixtureRev: {
				{Path: "config.json", Content: []byte(`{"model_type":"llama"}`)},
				{Path: "chat_template.jinja", Content: huge, Size: 64},
			}},
		})
		res, err := Analyze(context.Background(), fetcher(t, srv), Options{RepoID: "org/huge-jinja-body"})
		if err != nil {
			t.Fatalf("Analyze must not abort on ErrTooLarge .jinja: %v", err)
		}
		if !hasRule(res.Findings, RuleLimit) {
			t.Fatalf("expected %s finding, got %+v", RuleLimit, res.Findings)
		}
		if res.Coverage.Complete {
			t.Fatalf("Coverage.Complete must be false: %+v", res.Coverage)
		}
	})

	t.Run("lfs_pointer", func(t *testing.T) {
		t.Parallel()
		srv := synth(t, testserver.Config{
			ID:       "org/lfs-jinja",
			RepoType: hf.RepoModel,
			Current:  fixtureRev,
			Revisions: map[string][]testserver.File{fixtureRev: {
				{Path: "config.json", Content: []byte(`{"model_type":"llama"}`)},
				{
					Path:    "chat_template.jinja",
					Content: []byte("version https://git-lfs.github.com/spec/v1\noid sha256:fixture\nsize 1024\n"),
					LFSOID:  "fixture",
				},
			}},
		})
		res, err := Analyze(context.Background(), fetcher(t, srv), Options{RepoID: "org/lfs-jinja"})
		if err != nil {
			t.Fatalf("Analyze: %v", err)
		}
		if !hasRule(res.Findings, RuleLFS) {
			t.Fatalf("expected %s finding for LFS .jinja, got %+v", RuleLFS, res.Findings)
		}
		if res.Coverage.Complete {
			t.Fatalf("Coverage.Complete must be false when .jinja is LFS pointer: %+v", res.Coverage)
		}
		if res.Coverage.PythonFilesSkipped != 0 {
			t.Fatalf("PythonFilesSkipped = %d, want 0 for LFS .jinja", res.Coverage.PythonFilesSkipped)
		}
		a := artByPath(res.Coverage.Artifacts)["chat_template.jinja"]
		if a.Status != CovNotChecked || !strings.Contains(a.Reason, "Git LFS") {
			t.Fatalf("artifact coverage = %+v", a)
		}
	})

	t.Run("file_limit", func(t *testing.T) {
		t.Parallel()
		srv := synth(t, testserver.Config{
			ID:       "org/many-jinja",
			RepoType: hf.RepoModel,
			Current:  fixtureRev,
			Revisions: map[string][]testserver.File{fixtureRev: {
				{Path: "config.json", Content: []byte(`{"model_type":"llama"}`)},
				{Path: "a.jinja", Content: []byte(`{{ messages }}`)},
				{Path: "b.jinja", Content: []byte(`{{ messages }}`)},
				{Path: "c.jinja", Content: []byte(`{{ messages }}`)},
			}},
		})
		res, err := Analyze(context.Background(), fetcher(t, srv), Options{RepoID: "org/many-jinja", MaxFiles: 2})
		if err != nil {
			t.Fatalf("Analyze: %v", err)
		}
		if !hasRule(res.Findings, RuleLimit) {
			t.Fatalf("expected %s finding when .jinja exceeds MaxFiles, got %+v", RuleLimit, res.Findings)
		}
		if res.Coverage.Complete {
			t.Fatalf("Coverage.Complete must be false when .jinja exceeds MaxFiles: %+v", res.Coverage)
		}
		fams := famByName(res.Coverage.RuleFamilies)
		if fams["python_patterns"].Status != CovNotChecked {
			t.Fatalf("chat template limit must not flip python_patterns to unknown: %+v", fams["python_patterns"])
		}
		if fams["chat_templates"].Status != CovPartial || fams["chat_templates"].Checked != 2 || fams["chat_templates"].InScope != 3 {
			t.Fatalf("chat_templates family = %+v", fams["chat_templates"])
		}
	})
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
