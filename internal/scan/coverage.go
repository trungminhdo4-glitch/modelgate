package scan

import (
	"sort"
	"strings"
)

// Coverage summarizes how much of a repository's static remote-code and weight
// header surface was actually verified versus header-only, partially inspected,
// skipped, unsupported, or failed.
type Coverage struct {
	TotalTreeFiles        int      `json:"total_tree_files"`
	PythonFilesDiscovered int      `json:"python_files_discovered"`
	PythonFilesAnalyzed   int      `json:"python_files_analyzed"`
	PythonFilesSkipped    int      `json:"python_files_skipped"`
	AutoMapEntriesTotal   int      `json:"auto_map_entries_total"`
	AutoMapTargetsChecked int      `json:"auto_map_targets_checked"`
	AutoMapUnverified     int      `json:"auto_map_unverified"`
	Complete              bool     `json:"complete"`
	UnverifiedReasons     []string `json:"unverified_reasons,omitempty"`

	// Per-artifact and per-rule-family view. Complete above keeps its meaning:
	// every supported check on in-scope files ran without skips or failures.
	// It is not a safety verdict: UnsupportedArtifacts counts files whose format
	// ModelGate does not open, and header_inspected weights only had headers checked.
	UnsupportedArtifacts int                  `json:"unsupported_artifacts"`
	StatusCounts         map[string]int       `json:"status_counts,omitempty"`
	RuleFamilies         []RuleFamilyCoverage `json:"rule_families,omitempty"`
	Artifacts            []ArtifactCoverage   `json:"artifacts,omitempty"`
	Scope                string               `json:"scope,omitempty"`
}

// ScopeStatement is the fixed meaning of the coverage block in every report.
const ScopeStatement = "complete=true means every supported static check ran on the in-scope files " +
	"(config.json and auxiliary tokenizer/processor configs, README.md mention count, auto_map/custom_pipelines targets and relative imports or dataset scripts, chat templates, and bounded Safetensors/GGUF/ONNX headers). " +
	"It is not a statement that the repository is safe: files marked unsupported or not_checked were not inspected, and header_inspected weight files did not have tensor payloads inspected."

// ComputeCoverage derives a deterministic, machine-readable coverage summary
// from a completed scan Result without making any additional API calls.
func ComputeCoverage(res *Result) Coverage {
	if res == nil {
		return Coverage{}
	}
	cov := Coverage{
		AutoMapEntriesTotal: res.Trust.AutoMapCount,
	}

	analyzedSet := make(map[string]struct{}, len(res.AnalyzedFiles))
	for _, f := range res.AnalyzedFiles {
		analyzedSet[f] = struct{}{}
		if strings.HasSuffix(strings.ToLower(f), ".py") {
			cov.PythonFilesAnalyzed++
		}
	}

	for _, entry := range res.Tree {
		if entry.Type == "directory" {
			continue
		}
		cov.TotalTreeFiles++
		if strings.HasSuffix(strings.ToLower(entry.Path), ".py") {
			cov.PythonFilesDiscovered++
		}
	}

	for _, target := range res.AutoMapTargets {
		if _, ok := analyzedSet[target]; ok {
			cov.AutoMapTargetsChecked++
		}
	}

	reasonsSet := make(map[string]struct{})
	for _, f := range res.Findings {
		switch f.Rule {
		case RuleLimit:
			switch {
			case f.Title == "Model weight headers not scanned":
				reasonsSet["weight_headers_not_scanned"] = struct{}{}
			case f.Title == containerNoticeTitle:
				reasonsSet["containers_not_fully_inspected"] = struct{}{}
			case f.File != "":
				reasonsSet["lfs_or_size_skipped"] = struct{}{}
			default:
				reasonsSet["file_limit_reached"] = struct{}{}
			}
		case RuleLFS:
			if strings.HasSuffix(strings.ToLower(f.File), ".py") {
				cov.PythonFilesSkipped++
			}
			reasonsSet["lfs_or_size_skipped"] = struct{}{}
		case RuleAutoMapMiss:
			cov.AutoMapUnverified++
			reasonsSet["auto_map_target_missing"] = struct{}{}
		case RuleAutoMapUnsafe:
			cov.AutoMapUnverified++
			reasonsSet["auto_map_target_unsafe"] = struct{}{}
		case RuleAutoMapRemote:
			cov.AutoMapUnverified++
			reasonsSet["auto_map_target_remote"] = struct{}{}
		case RuleAutoMapBadVal:
			cov.AutoMapUnverified++
			reasonsSet["auto_map_target_invalid"] = struct{}{}
		case RuleConfigInvalid:
			reasonsSet["config_json_invalid"] = struct{}{}
		}
	}

	if cov.AutoMapTargetsChecked < len(res.AutoMapTargets) {
		diff := len(res.AutoMapTargets) - cov.AutoMapTargetsChecked
		if diff > cov.PythonFilesSkipped {
			cov.PythonFilesSkipped = diff
		}
		reasonsSet["auto_map_target_not_analyzed"] = struct{}{}
	}

	if len(reasonsSet) > 0 {
		cov.UnverifiedReasons = make([]string, 0, len(reasonsSet))
		for r := range reasonsSet {
			cov.UnverifiedReasons = append(cov.UnverifiedReasons, r)
		}
		sort.Strings(cov.UnverifiedReasons)
		cov.Complete = false
	} else {
		cov.Complete = true
	}

	cov.Artifacts, cov.RuleFamilies = ComputeArtifactCoverage(res)
	cov.StatusCounts = StatusCounts(cov.Artifacts)
	cov.UnsupportedArtifacts = cov.StatusCounts[CovUnsupported]
	cov.Scope = ScopeStatement
	return cov
}
