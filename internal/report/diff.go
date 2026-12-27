package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/pin"
)

// DiffSchemaVersion is the schema version of `modelgate diff --format json`.
const DiffSchemaVersion = "1.0"

// Severity weights used to compute a deterministic, traceable risk score.
const (
	weightInfo     = 0
	weightLow      = 1
	weightMedium   = 5
	weightHigh     = 15
	weightCritical = 40
)

// RiskScore returns a deterministic weighted risk score derived from findings.
// Weights: info=0, low=1, medium=5, high=15, critical=40.
func RiskScore(findings []finding.Finding) int {
	score := 0
	for _, f := range findings {
		switch f.Severity {
		case finding.SeverityInfo:
			score += weightInfo
		case finding.SeverityLow:
			score += weightLow
		case finding.SeverityMedium:
			score += weightMedium
		case finding.SeverityHigh:
			score += weightHigh
		case finding.SeverityCritical:
			score += weightCritical
		}
	}
	return score
}

// ParseReport decodes and validates a ModelGate JSON report produced by
// `modelgate check --format json`.
func ParseReport(data []byte) (*Report, error) {
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("parsing report JSON: %w", err)
	}
	if r.SchemaVersion == "" {
		return nil, errors.New("report missing schema_version")
	}
	if r.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("unsupported report schema_version %q (want %q)", r.SchemaVersion, SchemaVersion)
	}
	if strings.TrimSpace(r.Repo.ID) == "" || strings.TrimSpace(r.Repo.Revision) == "" {
		return nil, errors.New("report missing repo.id or repo.revision")
	}
	return &r, nil
}

// DiffOptions controls regression gating when comparing two reports.
type DiffOptions struct {
	// FailOn is the minimum severity of a *new* finding that counts as a
	// regression (default: high).
	FailOn finding.Severity
	// FailOnCoverageRegression fails the diff when scan coverage regresses
	// (e.g. complete: true -> false, scan_coverage disappears, or new
	// unverified_reasons appear).
	FailOnCoverageRegression bool
}

// SnapshotRef summarizes one side of a snapshot comparison.
type SnapshotRef struct {
	RepoID    string `json:"repo_id"`
	RepoType  string `json:"repo_type"`
	Revision  string `json:"revision"`
	Worst     string `json:"worst"`
	RiskScore int    `json:"risk_score"`
}

// SeverityDelta records the change in finding counts (candidate minus baseline).
type SeverityDelta struct {
	Info     int `json:"info"`
	Low      int `json:"low"`
	Medium   int `json:"medium"`
	High     int `json:"high"`
	Critical int `json:"critical"`
}

// CoverageDiff compares scan coverage between baseline and candidate reports.
type CoverageDiff struct {
	BaselineKnown        bool     `json:"baseline_known"`
	CandidateKnown       bool     `json:"candidate_known"`
	BaselineComplete     bool     `json:"baseline_complete"`
	CandidateComplete    bool     `json:"candidate_complete"`
	Regressed            bool     `json:"regressed"`
	NewUnverifiedReasons []string `json:"new_unverified_reasons,omitempty"`
	ResolvedReasons      []string `json:"resolved_reasons,omitempty"`
	UnsupportedDelta     int      `json:"unsupported_delta"`
	PythonAnalyzedDelta  int      `json:"python_analyzed_delta"`
}

// DiffSummary aggregates the comparison outcome and CI exit code.
type DiffSummary struct {
	NewFindingsCount      int           `json:"new_findings"`
	ResolvedFindingsCount int           `json:"resolved_findings"`
	SeverityDelta         SeverityDelta `json:"severity_delta"`
	RiskScoreDelta        int           `json:"risk_score_delta"`
	CoverageRegressed     bool          `json:"coverage_regressed"`
	Regressed             bool          `json:"regressed"`
	RegressionReasons     []string      `json:"regression_reasons,omitempty"`
	FailOn                string        `json:"fail_on"`
	ExitCode              int           `json:"exit_code"`
}

// SnapshotDiff is the deterministic comparison of two ModelGate JSON reports.
type SnapshotDiff struct {
	SchemaVersion    string            `json:"schema_version"`
	Baseline         SnapshotRef       `json:"baseline"`
	Candidate        SnapshotRef       `json:"candidate"`
	NewFindings      []finding.Finding `json:"new_findings"`
	ResolvedFindings []finding.Finding `json:"resolved_findings"`
	Coverage         CoverageDiff      `json:"coverage"`
	Summary          DiffSummary       `json:"summary"`
}

// Diff compares baseline and candidate reports and computes new/resolved
// findings, severity and risk-score deltas, coverage regression, and CI exit
// status.
func Diff(baseline, candidate *Report, opts DiffOptions) (*SnapshotDiff, error) {
	if baseline == nil || candidate == nil {
		return nil, errors.New("report: baseline and candidate must be non-nil")
	}
	if opts.FailOn == "" {
		opts.FailOn = finding.SeverityHigh
	}
	if _, err := opts.FailOn.Rank(); err != nil {
		return nil, err
	}

	added, resolved := pin.DiffFindings(baseline.Findings, candidate.Findings)
	if added == nil {
		added = []finding.Finding{}
	}
	if resolved == nil {
		resolved = []finding.Finding{}
	}

	baseScore := RiskScore(baseline.Findings)
	candScore := RiskScore(candidate.Findings)

	baseCounts := countSeverities(baseline.Findings)
	candCounts := countSeverities(candidate.Findings)
	sevDelta := SeverityDelta{
		Info:     candCounts.Info - baseCounts.Info,
		Low:      candCounts.Low - baseCounts.Low,
		Medium:   candCounts.Medium - baseCounts.Medium,
		High:     candCounts.High - baseCounts.High,
		Critical: candCounts.Critical - baseCounts.Critical,
	}

	covDiff := diffCoverage(baseline, candidate)

	var reasons []string
	newGated := false
	for _, f := range added {
		ok, err := f.Severity.AtLeast(opts.FailOn)
		if err != nil {
			return nil, err
		}
		if ok {
			newGated = true
			break
		}
	}
	if newGated {
		reasons = append(reasons, fmt.Sprintf("new_findings_at_or_above_%s", opts.FailOn))
	}
	if opts.FailOnCoverageRegression && covDiff.Regressed {
		reasons = append(reasons, "coverage_regressed")
	}

	regressed := len(reasons) > 0
	exitCode := ExitOK
	if regressed {
		exitCode = ExitFindings
	}

	return &SnapshotDiff{
		SchemaVersion: DiffSchemaVersion,
		Baseline: SnapshotRef{
			RepoID:    baseline.Repo.ID,
			RepoType:  baseline.Repo.Type,
			Revision:  baseline.Repo.Revision,
			Worst:     worstSeverity(baseCounts),
			RiskScore: baseScore,
		},
		Candidate: SnapshotRef{
			RepoID:    candidate.Repo.ID,
			RepoType:  candidate.Repo.Type,
			Revision:  candidate.Repo.Revision,
			Worst:     worstSeverity(candCounts),
			RiskScore: candScore,
		},
		NewFindings:      added,
		ResolvedFindings: resolved,
		Coverage:         covDiff,
		Summary: DiffSummary{
			NewFindingsCount:      len(added),
			ResolvedFindingsCount: len(resolved),
			SeverityDelta:         sevDelta,
			RiskScoreDelta:        candScore - baseScore,
			CoverageRegressed:     covDiff.Regressed,
			Regressed:             regressed,
			RegressionReasons:     reasons,
			FailOn:                string(opts.FailOn),
			ExitCode:              exitCode,
		},
	}, nil
}

func countSeverities(fs []finding.Finding) SeverityDelta {
	var d SeverityDelta
	for _, f := range fs {
		switch f.Severity {
		case finding.SeverityInfo:
			d.Info++
		case finding.SeverityLow:
			d.Low++
		case finding.SeverityMedium:
			d.Medium++
		case finding.SeverityHigh:
			d.High++
		case finding.SeverityCritical:
			d.Critical++
		}
	}
	return d
}

func worstSeverity(d SeverityDelta) string {
	switch {
	case d.Critical > 0:
		return string(finding.SeverityCritical)
	case d.High > 0:
		return string(finding.SeverityHigh)
	case d.Medium > 0:
		return string(finding.SeverityMedium)
	case d.Low > 0:
		return string(finding.SeverityLow)
	case d.Info > 0:
		return string(finding.SeverityInfo)
	default:
		return "none"
	}
}

func diffCoverage(baseline, candidate *Report) CoverageDiff {
	bc := baseline.Analysis.ScanCoverage
	cc := candidate.Analysis.ScanCoverage
	cd := CoverageDiff{
		BaselineKnown:  bc != nil,
		CandidateKnown: cc != nil,
	}
	if bc != nil {
		cd.BaselineComplete = bc.Complete
	}
	if cc != nil {
		cd.CandidateComplete = cc.Complete
	}
	if bc != nil && cc != nil {
		cd.UnsupportedDelta = cc.UnsupportedArtifacts - bc.UnsupportedArtifacts
		cd.PythonAnalyzedDelta = cc.PythonFilesAnalyzed - bc.PythonFilesAnalyzed
		baseReasons := map[string]bool{}
		for _, r := range bc.UnverifiedReasons {
			baseReasons[r] = true
		}
		candReasons := map[string]bool{}
		for _, r := range cc.UnverifiedReasons {
			candReasons[r] = true
			if !baseReasons[r] {
				cd.NewUnverifiedReasons = append(cd.NewUnverifiedReasons, r)
			}
		}
		for _, r := range bc.UnverifiedReasons {
			if !candReasons[r] {
				cd.ResolvedReasons = append(cd.ResolvedReasons, r)
			}
		}
		sort.Strings(cd.NewUnverifiedReasons)
		sort.Strings(cd.ResolvedReasons)
	}
	if (cd.BaselineKnown && !cd.CandidateKnown) ||
		(cd.BaselineComplete && !cd.CandidateComplete) ||
		len(cd.NewUnverifiedReasons) > 0 {
		cd.Regressed = true
	}
	return cd
}

// JSON renders the snapshot diff as indented UTF-8 JSON with a trailing newline.
func (d *SnapshotDiff) JSON() ([]byte, error) {
	data, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("report: encoding diff json: %w", err)
	}
	return append(data, '\n'), nil
}

// Text writes a concise, deterministic human-readable diff summary.
func (d *SnapshotDiff) Text(w io.Writer) error {
	if _, err := fmt.Fprintf(w, "ModelGate snapshot diff\n"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Baseline:  %s@%s (worst=%s, risk_score=%d)\n",
		d.Baseline.RepoID, d.Baseline.Revision, d.Baseline.Worst, d.Baseline.RiskScore); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Candidate: %s@%s (worst=%s, risk_score=%d)\n",
		d.Candidate.RepoID, d.Candidate.Revision, d.Candidate.Worst, d.Candidate.RiskScore); err != nil {
		return err
	}
	s := d.Summary
	sd := s.SeverityDelta
	if _, err := fmt.Fprintf(w, "Delta:     risk_score=%+d, findings=+%d/-%d (critical=%+d, high=%+d, medium=%+d, low=%+d, info=%+d)\n",
		s.RiskScoreDelta, s.NewFindingsCount, s.ResolvedFindingsCount,
		sd.Critical, sd.High, sd.Medium, sd.Low, sd.Info); err != nil {
		return err
	}
	if d.Coverage.BaselineKnown || d.Coverage.CandidateKnown {
		if _, err := fmt.Fprintf(w, "Coverage:  complete %t -> %t (regressed=%t)\n",
			d.Coverage.BaselineComplete, d.Coverage.CandidateComplete, d.Coverage.Regressed); err != nil {
			return err
		}
		if len(d.Coverage.NewUnverifiedReasons) > 0 {
			if _, err := fmt.Fprintf(w, "           new unverified reasons: %s\n", strings.Join(d.Coverage.NewUnverifiedReasons, ", ")); err != nil {
				return err
			}
		}
	}
	if len(d.NewFindings) > 0 {
		if _, err := fmt.Fprintf(w, "\nNew findings (%d):\n", len(d.NewFindings)); err != nil {
			return err
		}
		for _, f := range d.NewFindings {
			loc := f.File
			if loc != "" && f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", loc, f.Line)
			}
			if loc != "" {
				if _, err := fmt.Fprintf(w, "  + [%s] %s (%s): %s\n", strings.ToUpper(string(f.Severity)), f.Rule, loc, f.Title); err != nil {
					return err
				}
			} else {
				if _, err := fmt.Fprintf(w, "  + [%s] %s: %s\n", strings.ToUpper(string(f.Severity)), f.Rule, f.Title); err != nil {
					return err
				}
			}
		}
	}
	if len(d.ResolvedFindings) > 0 {
		if _, err := fmt.Fprintf(w, "\nResolved findings (%d):\n", len(d.ResolvedFindings)); err != nil {
			return err
		}
		for _, f := range d.ResolvedFindings {
			if _, err := fmt.Fprintf(w, "  - [%s] %s: %s\n", strings.ToUpper(string(f.Severity)), f.Rule, f.Title); err != nil {
				return err
			}
		}
	}
	verdict := "PASS"
	if s.Regressed {
		verdict = "REGRESSION (" + strings.Join(s.RegressionReasons, ", ") + ")"
	}
	_, err := fmt.Fprintf(w, "\nResult: %s (fail-on=%s -> exit %d)\n", verdict, s.FailOn, s.ExitCode)
	return err
}
