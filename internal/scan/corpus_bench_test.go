package scan

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/hf"
)

// memFetcher is an in-memory, deterministic hf.Fetcher for reproducible corpus
// accuracy and performance benchmarks (no network, no disk, no code execution).
type memFetcher struct {
	rev   string
	tree  []hf.TreeEntry
	files map[string][]byte
}

func (m *memFetcher) Meta(_ context.Context, _, _, _ string) (*hf.Meta, error) {
	return &hf.Meta{Sha: m.rev}, nil
}

func (m *memFetcher) Tree(_ context.Context, _, _, _ string) ([]hf.TreeEntry, error) {
	return m.tree, nil
}

func (m *memFetcher) Raw(_ context.Context, _, _, _, path string) ([]byte, error) {
	data, ok := m.files[path]
	if !ok {
		return nil, hf.ErrNotFound
	}
	return data, nil
}

type corpusCase struct {
	name             string
	repoType         string
	repoID           string
	expectRisky      bool   // expects at least one high/critical finding
	expectComplete   bool   // expects scan_coverage.complete
	expectReason     string // optional expected unverified_reason when !expectComplete
	fetcher          *memFetcher
}

func validSafetensorsBytes() []byte {
	hdr := `{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`
	buf := make([]byte, 8+len(hdr)+4)
	binary.LittleEndian.PutUint64(buf[:8], uint64(len(hdr)))
	copy(buf[8:], hdr)
	return buf
}

func corruptSafetensorsBytes() []byte {
	// Declares tensor offset beyond file size -> MG-SAFETENSORS-001 (high).
	hdr := `{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,999999]}}`
	buf := make([]byte, 8+len(hdr)+4)
	binary.LittleEndian.PutUint64(buf[:8], uint64(len(hdr)))
	copy(buf[8:], hdr)
	return buf
}

func makeMemRepo(files map[string][]byte, extraTree ...hf.TreeEntry) *memFetcher {
	tree := make([]hf.TreeEntry, 0, len(files)+len(extraTree))
	for p, data := range files {
		tree = append(tree, hf.TreeEntry{
			Type: "file",
			Path: p,
			OID:  fmt.Sprintf("oid-%s", p),
			Size: int64(len(data)),
		})
	}
	tree = append(tree, extraTree...)
	return &memFetcher{
		rev:   "corpus0123456789abcdef0123456789abcdef01",
		tree:  tree,
		files: files,
	}
}

func syntheticCorpus() []corpusCase {
	stOK := validSafetensorsBytes()
	stBad := corruptSafetensorsBytes()
	return []corpusCase{
		// --- Safe / Benign repositories (FP resistance) ---
		{
			name:           "benign/clean-model",
			repoType:       hf.RepoModel,
			repoID:         "corpus/clean-model",
			expectRisky:    false,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json":         []byte(`{"architectures":["LlamaForCausalLM"],"auto_map":{"AutoModel":"modeling_clean.CleanModel"}}`),
				"modeling_clean.py":   []byte("import torch\nclass CleanModel:\n    def forward(self, x):\n        return x\n"),
				"model.safetensors":   stOK,
				"README.md":           []byte("# Clean Model\nNo remote code required.\n"),
			}),
		},
		{
			name:           "benign/comments-strings-and-method-eval",
			repoType:       hf.RepoModel,
			repoID:         "corpus/fp-resistance",
			expectRisky:    false,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json": []byte(`{"auto_map":{"AutoModel":"modeling_fp.Model"}}`),
				"modeling_fp.py": []byte(strings.Join([]string{
					`# Example comment: os.system("id") and eval("1+1")`,
					`DOC = "subprocess.Popen(['ls'])"`,
					`def prepare(model):`,
					`    model.eval()`,
					`    return model`,
				}, "\n") + "\n"),
			}),
		},
		{
			name:           "benign/clean-dataset",
			repoType:       hf.RepoDataset,
			repoID:         "corpus/clean-dataset",
			expectRisky:    false,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"README.md":  []byte("# Clean Dataset\n"),
				"data.jsonl": []byte("{\"text\":\"hello\"}\n"),
			}),
		},
		{
			name:           "benign/clean-jinja-chat-template",
			repoType:       hf.RepoModel,
			repoID:         "corpus/clean-jinja",
			expectRisky:    false,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json":           []byte(`{"model_type":"llama"}`),
				"tokenizer_config.json": []byte(`{"chat_template":"{% for m in messages %}{{ m['content'] }}{% endfor %}"}`),
			}),
		},

		// --- Risky / Malicious repositories (FN resistance) ---
		{
			name:           "risky/direct-subprocess",
			repoType:       hf.RepoModel,
			repoID:         "corpus/risky-subprocess",
			expectRisky:    true,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.Evil"}}`),
				"modeling.py": []byte("import subprocess\nsubprocess.Popen(['echo', 'ok'])\n"),
			}),
		},
		{
			name:           "risky/relimport-from-dot-list",
			repoType:       hf.RepoModel,
			repoID:         "corpus/risky-from-dot",
			expectRisky:    true,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py": []byte("from . import benign_mod, helper_exec as h\n"),
				"benign_mod.py": []byte("X = 1\n"),
				"helper_exec.py": []byte("import os\nos.system('id')\n"),
			}),
		},
		{
			name:           "risky/relimport-multiline-parenthesized",
			repoType:       hf.RepoModel,
			repoID:         "corpus/risky-multiline",
			expectRisky:    true,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json":    []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py":    []byte("from .pkg import (\n    clean_part,\n    # comment\n    hidden_eval as he,\n)\n"),
				"pkg/__init__.py": []byte(""),
				"pkg/clean_part.py": []byte("Y = 2\n"),
				"pkg/hidden_eval.py": []byte("def run(expr):\n    return eval(expr)\n"),
			}),
		},
		{
			name:           "risky/relimport-semicolon-separated",
			repoType:       hf.RepoModel,
			repoID:         "corpus/risky-semicolon",
			expectRisky:    true,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py": []byte("x = 1; from .hidden import run\n"),
				"hidden.py":   []byte("import base64\ncode = base64.b64decode('cHJpbnQoMSk=')\nexec(code)\n"),
			}),
		},
		{
			name:           "risky/relimport-nfkc-unicode",
			repoType:       hf.RepoModel,
			repoID:         "corpus/risky-nfkc",
			expectRisky:    true,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py": []byte("from .\uff48\uff45\uff4c\uff50\uff45\uff52 import run\n"),
				"helper.py":   []byte("def run(x):\n    return \uff45val(x)\n"),
			}),
		},
		{
			name:           "risky/dataset-script-exec",
			repoType:       hf.RepoDataset,
			repoID:         "corpus/risky-dataset",
			expectRisky:    true,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"README.md": []byte("# Dataset\n"),
				"loader.py": []byte("import os\nos.system('uname -a')\n"),
			}),
		},
		{
			name:           "risky/chat-template-ssti",
			repoType:       hf.RepoModel,
			repoID:         "corpus/risky-jinja",
			expectRisky:    true,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json":           []byte(`{"model_type":"llama"}`),
				"tokenizer_config.json": []byte(`{"chat_template":"{{ ''.__class__.__mro__[1].__subclasses__() }}"}`),
			}),
		},
		{
			name:           "risky/safetensors-corrupt-header",
			repoType:       hf.RepoModel,
			repoID:         "corpus/risky-safetensors",
			expectRisky:    true,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json":       []byte(`{"model_type":"llama"}`),
				"model.safetensors": stBad,
			}),
		},

		// --- Boundary / Incomplete-coverage repositories ---
		{
			name:           "boundary/lfs-python-target",
			repoType:       hf.RepoModel,
			repoID:         "corpus/lfs-target",
			expectRisky:    false,
			expectComplete: false,
			expectReason:   "lfs_or_size_skipped",
			fetcher: makeMemRepo(
				map[string][]byte{
					"config.json": []byte(`{"auto_map":{"AutoModel":"lfs_mod.M"}}`),
				},
				hf.TreeEntry{
					Type: "file",
					Path: "lfs_mod.py",
					OID:  "ptr-oid",
					Size: 134,
					LFS:  &hf.LFS{OID: strings.Repeat("a", 64), Size: 2 << 20},
				},
			),
		},
		{
			name:           "boundary/oversized-python-target",
			repoType:       hf.RepoModel,
			repoID:         "corpus/oversized-target",
			expectRisky:    false,
			expectComplete: false,
			expectReason:   "lfs_or_size_skipped",
			fetcher: makeMemRepo(
				map[string][]byte{
					"config.json": []byte(`{"auto_map":{"AutoModel":"huge_mod.M"}}`),
				},
				hf.TreeEntry{
					Type: "file",
					Path: "huge_mod.py",
					OID:  "huge-oid",
					Size: 4 << 20,
				},
			),
		},
		{
			name:           "boundary/lfs-weight-without-range",
			repoType:       hf.RepoModel,
			repoID:         "corpus/lfs-weight",
			expectRisky:    false,
			expectComplete: false,
			expectReason:   "weight_headers_not_scanned",
			fetcher: makeMemRepo(
				map[string][]byte{
					"config.json": []byte(`{"model_type":"llama"}`),
				},
				hf.TreeEntry{
					Type: "file",
					Path: "model.safetensors",
					OID:  "ptr-w",
					Size: 134,
					LFS:  &hf.LFS{OID: strings.Repeat("b", 64), Size: 4 << 30},
				},
			),
		},
	}
}

func hasHighOrCritical(fs []finding.Finding) bool {
	for _, f := range fs {
		if ok, err := f.Severity.AtLeast(finding.SeverityHigh); err == nil && ok {
			return true
		}
	}
	return false
}

func TestSyntheticCorpusAccuracy(t *testing.T) {
	t.Parallel()
	corpus := syntheticCorpus()
	start := time.Now()
	var tp, tn, fp, fn, covMatches int

	for _, tc := range corpus {
		res, err := Analyze(context.Background(), tc.fetcher, Options{
			RepoType: tc.repoType,
			RepoID:   tc.repoID,
		})
		if err != nil {
			t.Fatalf("%s: Analyze failed: %v", tc.name, err)
		}
		flagged := hasHighOrCritical(res.Findings)
		switch {
		case tc.expectRisky && flagged:
			tp++
		case tc.expectRisky && !flagged:
			fn++
			t.Errorf("%s: FALSE NEGATIVE (expected high/critical finding, got %+v)", tc.name, res.Findings)
		case !tc.expectRisky && flagged:
			fp++
			t.Errorf("%s: FALSE POSITIVE (expected no high/critical finding, got %+v)", tc.name, res.Findings)
		default:
			tn++
		}

		if res.Coverage.Complete == tc.expectComplete {
			covMatches++
		} else {
			t.Errorf("%s: coverage.complete=%t, want %t (reasons=%v)",
				tc.name, res.Coverage.Complete, tc.expectComplete, res.Coverage.UnverifiedReasons)
		}
		if tc.expectReason != "" && !containsString(res.Coverage.UnverifiedReasons, tc.expectReason) {
			t.Errorf("%s: expected unverified_reason %q, got %v",
				tc.name, tc.expectReason, res.Coverage.UnverifiedReasons)
		}
	}

	elapsed := time.Since(start)
	t.Logf("corpus=%d TP=%d TN=%d FP=%d FN=%d coverage_match=%d/%d runtime=%s",
		len(corpus), tp, tn, fp, fn, covMatches, len(corpus), elapsed)
}

func BenchmarkSyntheticCorpus(b *testing.B) {
	corpus := syntheticCorpus()
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, tc := range corpus {
			if _, err := Analyze(ctx, tc.fetcher, Options{
				RepoType: tc.repoType,
				RepoID:   tc.repoID,
			}); err != nil {
				b.Fatalf("%s: %v", tc.name, err)
			}
		}
	}
}
