package report

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/hf"
	"github.com/trungminhdo4-glitch/modelgate/internal/scan"
)

type diffMemFetcher struct {
	rev   string
	tree  []hf.TreeEntry
	files map[string][]byte
}

func (m *diffMemFetcher) Meta(_ context.Context, _, _, _ string) (*hf.Meta, error) {
	return &hf.Meta{Sha: m.rev}, nil
}

func (m *diffMemFetcher) Tree(_ context.Context, _, _, _ string) ([]hf.TreeEntry, error) {
	return m.tree, nil
}

func (m *diffMemFetcher) Raw(_ context.Context, _, _, _, path string) ([]byte, error) {
	data, ok := m.files[path]
	if !ok {
		return nil, hf.ErrNotFound
	}
	return data, nil
}

func makeDiffMemRepo(rev string, files map[string][]byte, extra ...hf.TreeEntry) *diffMemFetcher {
	tree := make([]hf.TreeEntry, 0, len(files)+len(extra))
	for p, data := range files {
		tree = append(tree, hf.TreeEntry{
			Type: "file",
			Path: p,
			OID:  fmt.Sprintf("oid-%s-%s", rev, p),
			Size: int64(len(data)),
		})
	}
	tree = append(tree, extra...)
	return &diffMemFetcher{rev: rev, tree: tree, files: files}
}

func validDiffSafetensors() []byte {
	hdr := `{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`
	buf := make([]byte, 8+len(hdr)+4)
	binary.LittleEndian.PutUint64(buf[:8], uint64(len(hdr)))
	copy(buf[8:], hdr)
	return buf
}

func buildScannedReport(t *testing.T, f hf.Fetcher, opts scan.Options) *Report {
	t.Helper()
	res, err := scan.Analyze(context.Background(), f, opts)
	if err != nil {
		t.Fatalf("scan.Analyze(%s): %v", opts.RepoID, err)
	}
	rep, err := Build(res, BuildOptions{
		ToolVersion: "0.1.0",
		Now:         fixedTime,
		FailOn:      finding.SeverityHigh,
	})
	if err != nil {
		t.Fatalf("report.Build(%s): %v", opts.RepoID, err)
	}
	// Round-trip through JSON to verify serialized report -> ParseReport -> Diff path.
	raw, err := rep.JSON()
	if err != nil {
		t.Fatalf("rep.JSON: %v", err)
	}
	parsed, err := ParseReport(raw)
	if err != nil {
		t.Fatalf("ParseReport: %v", err)
	}
	return parsed
}

// TestP64SBOMDiffExpressiveness evaluates `modelgate diff` end-to-end across
// realistic upgrade and regression scenarios, reporting false-alarm and
// missed-regression rates.
func TestP64SBOMDiffExpressiveness(t *testing.T) {
	t.Parallel()
	stOK := validDiffSafetensors()

	cleanFiles := func() map[string][]byte {
		return map[string][]byte{
			"config.json":       []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
			"modeling.py":       []byte("import torch\nclass M:\n    def forward(self, x):\n        return x\n"),
			"model.safetensors": stOK,
			"README.md":         []byte("# Model\n"),
		}
	}

	type scenario struct {
		name              string
		baseFetcher       hf.Fetcher
		candFetcher       hf.Fetcher
		baseOpts          scan.Options
		candOpts          scan.Options
		expectRegressed   bool
		expectRiskSign    int // -1 (<0), 0 (==0), +1 (>0)
		expectCovRegress  bool
		expectMinNew      int
		expectMinResolved int
	}

	defaultOpts := scan.Options{RepoType: hf.RepoModel, RepoID: "org/p64-model"}

	// Truncated scan repo: 4 linked Python files, candidate scanned with MaxFiles=2.
	truncFiles := map[string][]byte{
		"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
		"modeling.py": []byte("from . import h1, h2, h3\nclass M: pass\n"),
		"h1.py":       []byte("A = 1\n"),
		"h2.py":       []byte("B = 2\n"),
		"h3.py":       []byte("C = 3\n"),
	}

	scenarios := []scenario{
		{
			name:            "benign/unchanged-baseline",
			baseFetcher:     makeDiffMemRepo("rev-1", cleanFiles()),
			candFetcher:     makeDiffMemRepo("rev-2", cleanFiles()),
			baseOpts:        defaultOpts,
			candOpts:        defaultOpts,
			expectRegressed: false,
			expectRiskSign:  0,
		},
		{
			name: "benign/risk-resolved",
			baseFetcher: makeDiffMemRepo("rev-1", map[string][]byte{
				"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py": []byte("import os\nos.system('id')\n"),
			}),
			candFetcher:       makeDiffMemRepo("rev-2", cleanFiles()),
			baseOpts:          defaultOpts,
			candOpts:          defaultOpts,
			expectRegressed:   false,
			expectRiskSign:    -1,
			expectMinResolved: 1,
		},
		{
			name:        "benign/readme-low-note-added",
			baseFetcher: makeDiffMemRepo("rev-1", cleanFiles()),
			candFetcher: makeDiffMemRepo("rev-2", map[string][]byte{
				"config.json":       []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py":       []byte("import torch\nclass M:\n    def forward(self, x):\n        return x\n"),
				"model.safetensors": stOK,
				"README.md":         []byte("# Model\nUse trust_remote_code=True\n"),
			}),
			baseOpts:        defaultOpts,
			candOpts:        defaultOpts,
			expectRegressed: false, // low finding is below default fail-on=high
			expectRiskSign:  1,
			expectMinNew:    1,
		},
		{
			name:        "regression/new-critical-shell-exec",
			baseFetcher: makeDiffMemRepo("rev-1", cleanFiles()),
			candFetcher: makeDiffMemRepo("rev-2", map[string][]byte{
				"config.json":       []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py":       []byte("import os\nos.system('whoami')\n"),
				"model.safetensors": stOK,
			}),
			baseOpts:        defaultOpts,
			candOpts:        defaultOpts,
			expectRegressed: true,
			expectRiskSign:  1,
			expectMinNew:    1,
		},
		{
			name:        "regression/new-high-importlib-dynamic",
			baseFetcher: makeDiffMemRepo("rev-1", cleanFiles()),
			candFetcher: makeDiffMemRepo("rev-2", map[string][]byte{
				"config.json":       []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
				"modeling.py":       []byte("import importlib\nimportlib.import_module('os')\n"),
				"model.safetensors": stOK,
			}),
			baseOpts:        defaultOpts,
			candOpts:        defaultOpts,
			expectRegressed: true,
			expectRiskSign:  1,
			expectMinNew:    1,
		},
		{
			name:             "regression/coverage-truncated-scan",
			baseFetcher:      makeDiffMemRepo("rev-1", truncFiles),
			candFetcher:      makeDiffMemRepo("rev-2", truncFiles),
			baseOpts:         scan.Options{RepoType: hf.RepoModel, RepoID: "org/p64-model", MaxFiles: 10},
			candOpts:         scan.Options{RepoType: hf.RepoModel, RepoID: "org/p64-model", MaxFiles: 2},
			expectRegressed:  true,
			expectRiskSign:   1, // MG-LIMIT-001 (medium) added
			expectCovRegress: true,
			expectMinNew:     1,
		},
		{
			name:        "regression/lfs-size-jump-python",
			baseFetcher: makeDiffMemRepo("rev-1", cleanFiles()),
			candFetcher: makeDiffMemRepo("rev-2",
				map[string][]byte{
					"config.json":       []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
					"model.safetensors": stOK,
				},
				hf.TreeEntry{
					Type: "file",
					Path: "modeling.py",
					OID:  "lfs-ptr",
					Size: 134,
					LFS:  &hf.LFS{OID: strings.Repeat("d", 64), Size: 5 << 20},
				},
			),
			baseOpts:         defaultOpts,
			candOpts:         defaultOpts,
			expectRegressed:  true,
			expectRiskSign:   1, // MG-LFS-001 (medium) added + coverage regressed
			expectCovRegress: true,
			expectMinNew:     1,
		},
		{
			name:        "regression/lfs-size-jump-weight",
			baseFetcher: makeDiffMemRepo("rev-1", cleanFiles()),
			candFetcher: makeDiffMemRepo("rev-2",
				map[string][]byte{
					"config.json": []byte(`{"auto_map":{"AutoModel":"modeling.M"}}`),
					"modeling.py": []byte("import torch\nclass M:\n    def forward(self, x):\n        return x\n"),
				},
				hf.TreeEntry{
					Type: "file",
					Path: "model.safetensors",
					OID:  "lfs-weight-ptr",
					Size: 134,
					LFS:  &hf.LFS{OID: strings.Repeat("e", 64), Size: 8 << 30},
				},
			),
			baseOpts:         defaultOpts,
			candOpts:         defaultOpts,
			expectRegressed:  true,
			expectRiskSign:   0, // no new finding, but coverage regressed (weight_headers_not_scanned)
			expectCovRegress: true,
		},
	}

	var benignTotal, falseAlarms, regTotal, missedRegs int

	for _, sc := range scenarios {
		baseRep := buildScannedReport(t, sc.baseFetcher, sc.baseOpts)
		candRep := buildScannedReport(t, sc.candFetcher, sc.candOpts)

		d, err := Diff(baseRep, candRep, DiffOptions{
			FailOn:                   finding.SeverityHigh,
			FailOnCoverageRegression: true,
		})
		if err != nil {
			t.Fatalf("%s: Diff failed: %v", sc.name, err)
		}

		if sc.expectRegressed {
			regTotal++
			if !d.Summary.Regressed || d.Summary.ExitCode != ExitFindings {
				missedRegs++
				t.Errorf("%s: MISSED REGRESSION (regressed=%t exit=%d summary=%+v cov=%+v)",
					sc.name, d.Summary.Regressed, d.Summary.ExitCode, d.Summary, d.Coverage)
			}
		} else {
			benignTotal++
			if d.Summary.Regressed || d.Summary.ExitCode != ExitOK {
				falseAlarms++
				t.Errorf("%s: FALSE ALARM (regressed=%t exit=%d summary=%+v cov=%+v)",
					sc.name, d.Summary.Regressed, d.Summary.ExitCode, d.Summary, d.Coverage)
			}
		}

		if d.Coverage.Regressed != sc.expectCovRegress {
			t.Errorf("%s: coverage.regressed=%t, want %t (new_reasons=%v)",
				sc.name, d.Coverage.Regressed, sc.expectCovRegress, d.Coverage.NewUnverifiedReasons)
		}
		switch sc.expectRiskSign {
		case -1:
			if d.Summary.RiskScoreDelta >= 0 {
				t.Errorf("%s: risk_score_delta=%d, want < 0", sc.name, d.Summary.RiskScoreDelta)
			}
		case 0:
			if d.Summary.RiskScoreDelta != 0 {
				t.Errorf("%s: risk_score_delta=%d, want 0", sc.name, d.Summary.RiskScoreDelta)
			}
		case 1:
			if d.Summary.RiskScoreDelta <= 0 {
				t.Errorf("%s: risk_score_delta=%d, want > 0", sc.name, d.Summary.RiskScoreDelta)
			}
		}
		if d.Summary.NewFindingsCount < sc.expectMinNew {
			t.Errorf("%s: new_findings=%d, want >= %d", sc.name, d.Summary.NewFindingsCount, sc.expectMinNew)
		}
		if d.Summary.ResolvedFindingsCount < sc.expectMinResolved {
			t.Errorf("%s: resolved_findings=%d, want >= %d", sc.name, d.Summary.ResolvedFindingsCount, sc.expectMinResolved)
		}
	}

	t.Logf("sbom_diff_scenarios=%d benign=%d false_alarms=%d/%d regressions=%d missed=%d/%d",
		len(scenarios), benignTotal, falseAlarms, benignTotal, regTotal, missedRegs, regTotal)
}
