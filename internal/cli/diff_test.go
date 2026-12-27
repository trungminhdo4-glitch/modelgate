package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/report"
	"github.com/trungminhdo4-glitch/modelgate/internal/scan"
)

func writeTestReport(t *testing.T, dir, name, rev string, complete bool, reasons []string, fs ...finding.Finding) string {
	t.Helper()
	res := &scan.Result{
		RepoType: "model",
		RepoID:   "org/model",
		Revision: rev,
		Findings: fs,
		Coverage: scan.Coverage{
			TotalTreeFiles:      2,
			PythonFilesAnalyzed: 1,
			Complete:            complete,
			UnverifiedReasons:   reasons,
		},
	}
	rep, err := report.Build(res, report.BuildOptions{
		ToolVersion: "0.1.0",
		Now:         time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC),
		FailOn:      finding.SeverityHigh,
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := rep.JSON()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDiffCommandPassAndRegression(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	base := writeTestReport(t, dir, "base.json", "rev1", true, nil)
	clean := writeTestReport(t, dir, "clean.json", "rev2", true, nil)
	risky := writeTestReport(t, dir, "risky.json", "rev3", true, nil,
		finding.Finding{
			Rule:        "MG-CMD-001",
			Severity:    finding.SeverityCritical,
			Title:       "Shell execution",
			Message:     "observed",
			File:        "modeling.py",
			Line:        10,
			Evidence:    "os.system('id')",
			Remediation: "remove",
		},
	)
	covReg := writeTestReport(t, dir, "covreg.json", "rev4", false, []string{"lfs_or_size_skipped"})

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		app := &App{Out: &out, Err: &errBuf, Version: "0.1.0", Now: time.Now}
		code := app.Run(context.Background(), args)
		return code, out.String(), errBuf.String()
	}

	// Clean diff -> exit 0
	if code, out, errOut := run("diff", base, clean); code != ExitOK {
		t.Fatalf("clean diff exit=%d, want 0 (out=%s err=%s)", code, out, errOut)
	}

	// New critical finding -> exit 1 + JSON schema check
	code, out, errOut := run("diff", base, risky, "--format", "json")
	if code != ExitFindings {
		t.Fatalf("risky diff exit=%d, want 1 (out=%s err=%s)", code, out, errOut)
	}
	var diffDoc report.SnapshotDiff
	if err := json.Unmarshal([]byte(out), &diffDoc); err != nil {
		t.Fatalf("diff JSON invalid: %v\n%s", err, out)
	}
	if !diffDoc.Summary.Regressed || diffDoc.Summary.RiskScoreDelta <= 0 || len(diffDoc.NewFindings) != 1 {
		t.Fatalf("unexpected diffDoc: %+v", diffDoc)
	}

	// Coverage regression -> exit 1 by default
	if code, _, _ := run("diff", base, covReg); code != ExitFindings {
		t.Fatalf("coverage regression exit=%d, want 1", code)
	}
	// Coverage regression with flag disabled -> exit 0
	if code, _, _ := run("diff", base, covReg, "--fail-on-coverage-regression=false"); code != ExitOK {
		t.Fatalf("coverage regression disabled exit=%d, want 0", code)
	}

	// --out writes to file instead of stdout
	outPath := filepath.Join(dir, "diff.json")
	code, stdout, _ := run("diff", base, clean, "--format", "json", "--out", outPath)
	if code != ExitOK || stdout != "" {
		t.Fatalf("--out exit=%d stdout=%q", code, stdout)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil || !strings.Contains(string(raw), `"schema_version": "1.0"`) {
		t.Fatalf("--out file invalid: err=%v content=%q", err, string(raw))
	}
}

func TestDiffCommandUsageAndErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"not":"a report"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	run := func(args ...string) int {
		var out, errBuf bytes.Buffer
		app := &App{Out: &out, Err: &errBuf, Version: "0.1.0", Now: time.Now}
		return app.Run(context.Background(), args)
	}

	if code := run("diff", "-h"); code != ExitOK {
		t.Fatalf("diff -h exit=%d, want 0", code)
	}
	if code := run("diff", bad); code != ExitError {
		t.Fatalf("diff with 1 arg exit=%d, want 2", code)
	}
	if code := run("diff", bad, bad, "--format", "sarif"); code != ExitError {
		t.Fatalf("diff invalid format exit=%d, want 2", code)
	}
	if code := run("diff", bad, bad); code != ExitError {
		t.Fatalf("diff invalid report JSON exit=%d, want 2", code)
	}
	if code := run("diff", filepath.Join(dir, "missing.json"), bad); code != ExitError {
		t.Fatalf("diff missing file exit=%d, want 2", code)
	}
}
