package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/hf"
	"github.com/trungminhdo4-glitch/modelgate/internal/scan"
)

func coverageResult() *scan.Result {
	res := fixtureResult()
	res.Tree = []hf.TreeEntry{
		{Type: "file", Path: "config.json"},
		{Type: "file", Path: "modeling_clean.py"},
		{Type: "file", Path: "model.safetensors"},
		{Type: "file", Path: "pytorch_model.bin"},
	}
	res.AnalyzedFiles = []string{"modeling_clean.py", "model.safetensors"}
	res.AutoMapTargets = []string{"modeling_clean.py"}
	res.Trust.AutoMapCount = 1
	res.WeightOutcomes = map[string]scan.WeightOutcome{
		"model.safetensors": {
			Status: scan.CovHeaderInspected,
			Format: "safetensors",
			Reason: "Safetensors header inspected via bounded byte-range read; tensor payload bytes are not inspected",
			Rules:  []string{"weight_headers"},
		},
	}
	res.Coverage = scan.ComputeCoverage(res)
	return res
}

func TestSARIFCarriesCoverageAndRepoID(t *testing.T) {
	data, err := build(t, coverageResult(), "high").SARIF()
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Properties map[string]any `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatal(err)
	}
	p := log.Runs[0].Properties
	if p["repo_id"] != "fixture/benign" || p["revision"] != fixtureSHA {
		t.Fatalf("run properties: %v", p)
	}
	cov, ok := p["scan_coverage"].(map[string]any)
	if !ok || cov["unsupported_artifacts"].(float64) != 1 {
		t.Fatalf("scan_coverage missing or wrong: %v", p["scan_coverage"])
	}
	counts, ok := cov["status_counts"].(map[string]any)
	if !ok || counts["header_inspected"].(float64) != 1 {
		t.Fatalf("header_inspected count missing or wrong: %v", cov["status_counts"])
	}
}

func TestSARIFWithoutCoverageHasNoRunProperties(t *testing.T) {
	data, err := build(t, fixtureResult(), "high").SARIF()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(`"scan_coverage"`)) {
		t.Fatal("no coverage computed, none expected in SARIF")
	}
}

func TestTextReportNamesUninspectedFiles(t *testing.T) {
	var buf bytes.Buffer
	if err := build(t, coverageResult(), "high").Text(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"Coverage   : complete=true",
		"header_inspected=1",
		"unsupported=1",
		"not inspected: pytorch_model.bin (pickle-family)",
		"This is not a clean bill of health",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text report misses %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "not inspected: model.safetensors") {
		t.Errorf("header-inspected safetensors file must not be listed as unsupported/not inspected:\n%s", out)
	}
}

func TestSARIFRecordsScanTimeAndNoBaselineState(t *testing.T) {
	data, err := build(t, coverageResult(), "high").SARIF()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"endTimeUtc": "2026-11-11T12:00:00Z"`)) {
		t.Fatalf("invocation endTimeUtc missing: %s", data)
	}
	// A single scan compares nothing, so no result may claim a baselineState.
	if bytes.Contains(data, []byte("baselineState")) {
		t.Fatal("baselineState emitted without a comparison")
	}
}

func TestSARIFResultKeepsExactSeverityInProperties(t *testing.T) {
	res := fixtureResult(finding.Finding{Rule: "MG-CMD-002", Severity: finding.SeverityCritical,
		Title: "t", Message: "m", File: "a.py", Line: 1, Remediation: "r"})
	data, err := build(t, res, "high").SARIF()
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				Level      string            `json:"level"`
				Properties map[string]string `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatal(err)
	}
	r := log.Runs[0].Results[0]
	if r.Level != "error" || r.Properties["severity"] != "critical" {
		t.Fatalf("level=%q properties=%v", r.Level, r.Properties)
	}
}
