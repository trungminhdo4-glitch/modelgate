package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/scan"
)

func makeDiffReport(rev string, complete bool, reasons []string, fs ...finding.Finding) *Report {
	res := &scan.Result{
		RepoType: "model",
		RepoID:   "org/model",
		Revision: rev,
		Findings: fs,
		Coverage: scan.Coverage{
			TotalTreeFiles:      3,
			PythonFilesAnalyzed: 1,
			Complete:            complete,
			UnverifiedReasons:   reasons,
		},
	}
	rep, err := Build(res, BuildOptions{ToolVersion: "0.1.0", Now: fixedTime, FailOn: finding.SeverityHigh})
	if err != nil {
		panic(err)
	}
	return rep
}

func TestDiffIdenticalReportsPass(t *testing.T) {
	t.Parallel()
	base := makeDiffReport("rev-a", true, nil)
	cand := makeDiffReport("rev-b", true, nil)

	d, err := Diff(base, cand, DiffOptions{FailOn: finding.SeverityHigh, FailOnCoverageRegression: true})
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if d.Summary.Regressed || d.Summary.ExitCode != ExitOK {
		t.Fatalf("expected clean pass, got %+v", d.Summary)
	}
	if d.Summary.RiskScoreDelta != 0 || len(d.NewFindings) != 0 || len(d.ResolvedFindings) != 0 {
		t.Fatalf("unexpected delta: %+v", d)
	}
}

func TestDiffDetectsFindingRegressionAndRiskDelta(t *testing.T) {
	t.Parallel()
	base := makeDiffReport("rev-a", true, nil,
		finding.Finding{Rule: "MG-TRUST-002", Severity: finding.SeverityMedium, Title: "auto_map", Message: "m", Remediation: "r"},
	)
	cand := makeDiffReport("rev-b", true, nil,
		finding.Finding{Rule: "MG-TRUST-002", Severity: finding.SeverityMedium, Title: "auto_map", Message: "m", Remediation: "r"},
		finding.Finding{Rule: "MG-CMD-001", Severity: finding.SeverityCritical, Title: "Shell", Message: "m", File: "m.py", Line: 4, Evidence: "os.system(x)", Remediation: "r"},
	)

	d, err := Diff(base, cand, DiffOptions{FailOn: finding.SeverityHigh, FailOnCoverageRegression: true})
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if !d.Summary.Regressed || d.Summary.ExitCode != ExitFindings {
		t.Fatalf("expected regression exit 1, got %+v", d.Summary)
	}
	if d.Summary.RiskScoreDelta != weightCritical {
		t.Fatalf("risk_score_delta = %d, want %d", d.Summary.RiskScoreDelta, weightCritical)
	}
	if d.Summary.SeverityDelta.Critical != 1 || d.Summary.NewFindingsCount != 1 {
		t.Fatalf("severity/count delta = %+v", d.Summary)
	}

	var buf bytes.Buffer
	if err := d.Text(&buf); err != nil {
		t.Fatalf("Text: %v", err)
	}
	if !strings.Contains(buf.String(), "REGRESSION") || !strings.Contains(buf.String(), "MG-CMD-001") {
		t.Fatalf("unexpected text output:\n%s", buf.String())
	}

	raw, err := d.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("invalid diff JSON: %v", err)
	}
	if decoded["schema_version"] != DiffSchemaVersion {
		t.Fatalf("schema_version = %v", decoded["schema_version"])
	}
}

func TestDiffDetectsResolvedFindings(t *testing.T) {
	t.Parallel()
	base := makeDiffReport("rev-a", true, nil,
		finding.Finding{Rule: "MG-EXEC-001", Severity: finding.SeverityCritical, Title: "eval", Message: "m", File: "m.py", Evidence: "eval(x)", Remediation: "r"},
	)
	cand := makeDiffReport("rev-b", true, nil)

	d, err := Diff(base, cand, DiffOptions{FailOn: finding.SeverityHigh, FailOnCoverageRegression: true})
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if d.Summary.Regressed || d.Summary.ExitCode != ExitOK {
		t.Fatalf("resolved finding should not regress: %+v", d.Summary)
	}
	if d.Summary.RiskScoreDelta != -weightCritical || d.Summary.ResolvedFindingsCount != 1 {
		t.Fatalf("expected -%d risk delta and 1 resolved, got %+v", weightCritical, d.Summary)
	}
}

func TestDiffDetectsCoverageRegression(t *testing.T) {
	t.Parallel()
	base := makeDiffReport("rev-a", true, nil)
	cand := makeDiffReport("rev-b", false, []string{"lfs_or_size_skipped"})

	d, err := Diff(base, cand, DiffOptions{FailOn: finding.SeverityHigh, FailOnCoverageRegression: true})
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if !d.Coverage.Regressed || !d.Summary.CoverageRegressed || !d.Summary.Regressed || d.Summary.ExitCode != ExitFindings {
		t.Fatalf("expected coverage regression exit 1, got cov=%+v summary=%+v", d.Coverage, d.Summary)
	}
	if len(d.Coverage.NewUnverifiedReasons) != 1 || d.Coverage.NewUnverifiedReasons[0] != "lfs_or_size_skipped" {
		t.Fatalf("new_unverified_reasons = %v", d.Coverage.NewUnverifiedReasons)
	}

	// Disabling coverage regression gating allows exit 0 while still reporting coverage.regressed=true.
	dNoGate, err := Diff(base, cand, DiffOptions{FailOn: finding.SeverityHigh, FailOnCoverageRegression: false})
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if !dNoGate.Coverage.Regressed || dNoGate.Summary.Regressed || dNoGate.Summary.ExitCode != ExitOK {
		t.Fatalf("expected exit 0 when coverage gate disabled, got %+v", dNoGate.Summary)
	}
}

func TestParseReportValidation(t *testing.T) {
	t.Parallel()
	validData, err := makeDiffReport("rev-1", true, nil).JSON()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReport(validData); err != nil {
		t.Fatalf("ParseReport valid failed: %v", err)
	}
	for name, bad := range map[string]string{
		"invalid-json":   `{not json`,
		"missing-schema": `{"repo":{"id":"a/b","revision":"1"}}`,
		"wrong-schema":   `{"schema_version":"2.0","repo":{"id":"a/b","revision":"1"}}`,
		"missing-repo":   `{"schema_version":"1.0","repo":{"id":""}}`,
	} {
		if _, err := ParseReport([]byte(bad)); err == nil {
			t.Errorf("ParseReport(%s) unexpectedly succeeded", name)
		}
	}
}
