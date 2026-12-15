package scan

import (
	"testing"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/hf"
)

func TestComputeCoverageComplete(t *testing.T) {
	res := &Result{
		Tree: []hf.TreeEntry{
			{Type: "file", Path: "config.json"},
			{Type: "file", Path: "modeling.py"},
			{Type: "file", Path: "model.safetensors"},
		},
		AnalyzedFiles:  []string{"modeling.py", "model.safetensors"},
		AutoMapTargets: []string{"modeling.py"},
		Trust:          TrustAssessment{AutoMapCount: 1},
		WeightOutcomes: map[string]WeightOutcome{
			"model.safetensors": {
				Status: CovHeaderInspected,
				Format: "safetensors",
				Reason: "Safetensors header inspected; tensor payload bytes are not inspected",
				Rules:  []string{"weight_headers"},
			},
		},
	}
	cov := ComputeCoverage(res)
	if !cov.Complete {
		t.Fatalf("expected Complete=true, got false (reasons=%v)", cov.UnverifiedReasons)
	}
	// PythonFilesAnalyzed must count only .py files, not header-scanned weights.
	if cov.TotalTreeFiles != 3 || cov.PythonFilesDiscovered != 1 || cov.PythonFilesAnalyzed != 1 || cov.AutoMapTargetsChecked != 1 {
		t.Fatalf("unexpected counts: %+v", cov)
	}
}

func TestComputeCoverageIncompleteAutoMapAndLimit(t *testing.T) {
	res := &Result{
		Tree: []hf.TreeEntry{
			{Type: "file", Path: "config.json"},
			{Type: "file", Path: "modeling.py"},
			{Type: "file", Path: "extra.py"},
		},
		AnalyzedFiles:  []string{"modeling.py"},
		AutoMapTargets: []string{"modeling.py", "extra.py"},
		Trust:          TrustAssessment{AutoMapCount: 3},
		Findings: []finding.Finding{
			{Rule: RuleAutoMapMiss, Severity: finding.SeverityMedium, File: "config.json"},
			{Rule: RuleLimit, Severity: finding.SeverityMedium, Title: "Analysis file limit reached"},
		},
	}
	cov := ComputeCoverage(res)
	if cov.Complete {
		t.Fatalf("expected Complete=false when auto_map target missing and limit reached")
	}
	if cov.AutoMapUnverified != 1 || cov.PythonFilesSkipped != 1 {
		t.Fatalf("unexpected unverified/skipped counts: %+v", cov)
	}
	if len(cov.UnverifiedReasons) < 2 {
		t.Fatalf("expected >=2 unverified reasons, got %v", cov.UnverifiedReasons)
	}
}

func TestComputeCoverageWeightHeaderNoticeDoesNotFlipPythonLimit(t *testing.T) {
	res := &Result{
		Tree: []hf.TreeEntry{
			{Type: "file", Path: "config.json"},
			{Type: "file", Path: "large.onnx"},
		},
		WeightOutcomes: map[string]WeightOutcome{
			"large.onnx": {
				Status: CovNotChecked,
				Format: "onnx",
				Reason: "large ONNX protobuf has no bounded header for byte-range inspection",
			},
		},
		Findings: []finding.Finding{
			{Rule: RuleLimit, Severity: finding.SeverityInfo, Title: "Model weight headers not scanned"},
		},
	}
	cov := ComputeCoverage(res)
	if cov.Complete {
		t.Fatalf("expected Complete=false when weight headers were not scanned")
	}
	fams := famByName(cov.RuleFamilies)
	if fams["python_patterns"].Status != CovNotChecked {
		t.Fatalf("weight-header MG-LIMIT-001 must not flip python_patterns to unknown: %+v", fams["python_patterns"])
	}
	if fams["weight_headers"].Status != CovNotChecked {
		t.Fatalf("weight_headers: got %+v, want not_checked", fams["weight_headers"])
	}
}
