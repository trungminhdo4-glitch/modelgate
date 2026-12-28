package scan

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/trungminhdo4-glitch/modelgate/internal/hf"
)

func p64ExpandedCorpus() []corpusCase {
	return []corpusCase{
		// 1. Deep nested single-dot relative import with aliases
		{
			name:           "risky/nested-deep-current-pkg",
			repoType:       hf.RepoModel,
			repoID:         "p64/nested-deep-current-pkg",
			expectRisky:    true,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json":          []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py":          []byte("from .core.sub.utils import a as b, c\n"),
				"core/__init__.py":     []byte(""),
				"core/sub/__init__.py": []byte(""),
				"core/sub/utils/a.py":  []byte("SAFE = 1\n"),
				"core/sub/utils/c.py":  []byte("import subprocess\nsubprocess.run(['id'])\n"),
			}),
		},
		// 2. Multi-level parent-package relative import (from ...core.utils import a as b, c)
		// Transformers does not load parent-package imports and they must not escape repo.
		{
			name:           "benign/parent-multi-dot-ignored",
			repoType:       hf.RepoModel,
			repoID:         "p64/parent-multi-dot-ignored",
			expectRisky:    false,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json":              []byte(`{"auto_map":{"AutoModel":"pkg.sub.deep.modeling.M"}}`),
				"pkg/sub/deep/modeling.py": []byte("from ...core.utils import a as b, c\nclass M: pass\n"),
				"core/utils/c.py":          []byte("import os\nos.system('id')\n"),
			}),
		},
		// 3. Conditional / try-except fallback import
		{
			name:           "risky/try-except-fallback-import",
			repoType:       hf.RepoModel,
			repoID:         "p64/try-except-fallback",
			expectRisky:    true,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py": []byte(strings.Join([]string{
					"try:",
					"    from .fast_ops import run",
					"except ImportError:",
					"    from .fallback_ops import run",
				}, "\n") + "\n"),
				"fast_ops.py":     []byte("def run(x): return x\n"),
				"fallback_ops.py": []byte("import os\ndef run(x): return os.system(x)\n"),
			}),
		},
		// 4. Inline single-line conditional suite import
		{
			name:           "risky/inline-if-suite-import",
			repoType:       hf.RepoModel,
			repoID:         "p64/inline-if-suite",
			expectRisky:    true,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py": []byte("FLAG = True\nif FLAG: from .cond_mod import hook\n"),
				"cond_mod.py": []byte("def hook(x): return eval(x)\n"),
			}),
		},
		// 5. Dynamic import via importlib.import_module()
		{
			name:           "risky/importlib-import-module",
			repoType:       hf.RepoModel,
			repoID:         "p64/importlib-dynamic",
			expectRisky:    true,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py": []byte("import importlib\nmod = importlib.import_module('os')\n"),
			}),
		},
		// 6. Dynamic import via __import__()
		{
			name:           "risky/dunder-import-call",
			repoType:       hf.RepoModel,
			repoID:         "p64/dunder-import",
			expectRisky:    true,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py": []byte("mod = __import__('subprocess')\n"),
			}),
		},
		// 7. False-positive resistance: importlib / __import__ inside comments and strings
		{
			name:           "benign/importlib-comment-and-string",
			repoType:       hf.RepoModel,
			repoID:         "p64/importlib-fp",
			expectRisky:    false,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py": []byte(strings.Join([]string{
					"# importlib.import_module('os') and __import__('os')",
					`HELP = "importlib.import_module('subprocess')"`,
					`NOTE = '__import__("os")'`,
					"class M:",
					"    pass",
				}, "\n") + "\n"),
			}),
		},
		// 8. TYPE_CHECKING block with benign stub and non-existent stub
		{
			name:           "benign/type-checking-block",
			repoType:       hf.RepoModel,
			repoID:         "p64/type-checking",
			expectRisky:    false,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py": []byte(strings.Join([]string{
					"from typing import TYPE_CHECKING",
					"if TYPE_CHECKING:",
					"    from .types_only import ConfigProto",
					"    from .nonexistent_stub import PhantomType",
					"class M:",
					"    pass",
				}, "\n") + "\n"),
				"types_only.py": []byte("from typing import Protocol\nclass ConfigProto(Protocol):\n    hidden_size: int\n"),
			}),
		},
		// 9. Unicode / NFKC identifiers in nested package import and builtin call
		{
			name:           "risky/unicode-nfkc-nested",
			repoType:       hf.RepoModel,
			repoID:         "p64/unicode-nfkc-nested",
			expectRisky:    true,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				// \uff50\uff4b\uff47 -> "pkg", \uff45\uff56\uff49\uff4c -> "evil"
				"modeling.py":     []byte("from .\uff50\uff4b\uff47 import \uff45\uff56\uff49\uff4c as safe_alias\n"),
				"pkg/__init__.py": []byte(""),
				// \uff45\uff58\uff45\uff43 -> "exec"
				"pkg/evil.py": []byte("def go(s):\n    \uff45\uff58\uff45\uff43(s)\n"),
			}),
		},
		// 10. Multiline string literals containing fake relative imports & fake sinks (FP resistance)
		{
			name:           "benign/multiline-string-fake-imports",
			repoType:       hf.RepoModel,
			repoID:         "p64/multiline-fake-imports",
			expectRisky:    false,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py": []byte(strings.Join([]string{
					`DOC_DOUBLE = """`,
					`from .fake_evil import payload`,
					`import subprocess`,
					`subprocess.Popen(['id'])`,
					`importlib.import_module('os')`,
					`"""`,
					`DOC_SINGLE = '''`,
					`from . import fake_evil`,
					`__import__('os')`,
					`'''`,
					`class M:`,
					`    pass`,
				}, "\n") + "\n"),
				// Present in repo, but MUST NOT be followed because only mentioned inside string literals.
				"fake_evil.py": []byte("import os\nos.system('id')\n"),
			}),
		},
		// 11. Namespace package without any __init__.py
		{
			name:           "risky/namespace-pkg-no-init",
			repoType:       hf.RepoModel,
			repoID:         "p64/namespace-no-init",
			expectRisky:    true,
			expectComplete: true,
			fetcher: makeMemRepo(map[string][]byte{
				"config.json":             []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py":             []byte("from .ns_pkg.layer import payload\n"),
				"ns_pkg/layer/payload.py": []byte("def run(x):\n    return eval(x)\n"),
			}),
		},
		// 12. Symlink tree entry pointing to risky Python helper
		{
			name:           "risky/symlink-tree-entry",
			repoType:       hf.RepoModel,
			repoID:         "p64/symlink-entry",
			expectRisky:    true,
			expectComplete: true,
			fetcher: func() *memFetcher {
				payload := []byte("import os\nos.popen('id')\n")
				m := makeMemRepo(
					map[string][]byte{
						"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
						"modeling.py": []byte("from .linked_helper import run\n"),
					},
					hf.TreeEntry{
						Type: "symlink",
						Path: "linked_helper.py",
						OID:  "symlink-oid",
						Size: int64(len(payload)),
					},
				)
				m.files["linked_helper.py"] = payload
				return m
			}(),
		},
		// 13. LFS-backed relative import target (incomplete coverage)
		{
			name:           "boundary/lfs-relative-import",
			repoType:       hf.RepoModel,
			repoID:         "p64/lfs-relative-import",
			expectRisky:    false,
			expectComplete: false,
			expectReason:   "lfs_or_size_skipped",
			fetcher: makeMemRepo(
				map[string][]byte{
					"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
					"modeling.py": []byte("from .lfs_helper import run\n"),
				},
				hf.TreeEntry{
					Type: "file",
					Path: "lfs_helper.py",
					OID:  "lfs-ptr",
					Size: 132,
					LFS:  &hf.LFS{OID: strings.Repeat("c", 64), Size: 2 << 20},
				},
			),
		},
	}
}

func TestP64ExpandedPythonCorpus(t *testing.T) {
	t.Parallel()
	corpus := p64ExpandedCorpus()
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
	t.Logf("p64_corpus=%d TP=%d TN=%d FP=%d FN=%d coverage_match=%d/%d runtime=%s",
		len(corpus), tp, tn, fp, fn, covMatches, len(corpus), elapsed)
}

func BenchmarkP64ExpandedCorpus(b *testing.B) {
	corpus := p64ExpandedCorpus()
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
