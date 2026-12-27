package scan

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	pathpkg "path"
	"sort"
	"strings"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/hf"
	"github.com/trungminhdo4-glitch/modelgate/internal/pin"
)

// Default limits bound memory and runtime on hostile repositories.
const (
	DefaultMaxFiles     = 64
	DefaultMaxFileBytes = 1 << 20 // 1 MiB per analyzed file
	maxReadmeBytes      = 1 << 20
)

// auxAutoMapConfigs are the other files whose auto_map transformers honours
// with trust_remote_code (AutoTokenizer, AutoImageProcessor/AutoFeatureExtractor,
// AutoProcessor). config.json stays the only source of the trust flag.
var auxAutoMapConfigs = []string{"tokenizer_config.json", "preprocessor_config.json", "processor_config.json"}

// Rule identifiers produced by the orchestration layer (everything that is
// not a Python pattern rule lives here).
const (
	RuleConfigFlag    = "MG-TRUST-001"
	RuleAutoMap       = "MG-TRUST-002"
	RuleCardMentions  = "MG-TRUST-003"
	RuleAutoMapBadVal = "MG-CFG-002"
	RuleAutoMapUnsafe = "MG-AUTO-001"
	RuleAutoMapRemote = "MG-AUTO-002"
	RuleAutoMapMiss   = "MG-MISS-001"
	RuleConfigInvalid = "MG-CFG-001"
	RuleLimit         = "MG-LIMIT-001"
	RuleLFS           = "MG-LFS-001"
	RuleDatasetScript = "MG-DATASET-001"
	RulePinMismatch   = "MG-PIN-001"
	RulePinOK         = "MG-PIN-002"
	RulePinMissing    = "MG-PIN-003"
)

// Options configures one analysis run.
type Options struct {
	RepoType     string // hf.RepoModel or hf.RepoDataset
	RepoID       string // e.g. "org/model"
	Revision     string // branch, tag or SHA; empty = default branch
	Pin          string // expected upstream SHA; empty = no pin check
	MaxFiles     int    // cap on analyzed Python files (default 64)
	MaxFileBytes int64  // cap per analyzed file (default 1 MiB)
}

func (o *Options) withDefaults() {
	if o.RepoType == "" {
		o.RepoType = hf.RepoModel
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = DefaultMaxFiles
	}
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = DefaultMaxFileBytes
	}
}

// Result is the complete outcome of one read-only analysis run.
type Result struct {
	RepoType          string                   `json:"repo_type"`
	RepoID            string                   `json:"repo_id"`
	Revision          string                   `json:"revision"`
	PinnedRevision    string                   `json:"pinned_revision,omitempty"`
	Tree              []hf.TreeEntry           `json:"-"`
	WeightOutcomes    map[string]WeightOutcome `json:"-"`
	ContainerOutcomes map[string]WeightOutcome `json:"-"`
	AnalyzedFiles     []string                 `json:"analyzed_files"`
	AutoMapTargets    []string                 `json:"auto_map_targets,omitempty"`
	Trust             TrustAssessment          `json:"trust_remote_code"`
	Coverage          Coverage                 `json:"scan_coverage"`
	Findings          []finding.Finding        `json:"findings"`
	Delta             *pin.Delta               `json:"delta,omitempty"`
}

// Analyze performs a full, read-only supply-chain check of one repository.
// It performs GET requests only and never writes to any filesystem.
func Analyze(ctx context.Context, f hf.Fetcher, opts Options) (*Result, error) {
	if f == nil {
		return nil, errors.New("scan: nil fetcher")
	}
	opts.withDefaults()
	if err := hf.ValidateRepoType(opts.RepoType); err != nil {
		return nil, err
	}
	if err := hf.ValidateRepoID(opts.RepoID); err != nil {
		return nil, err
	}
	if opts.Revision != "" {
		if err := hf.ValidateRevision(opts.Revision); err != nil {
			return nil, err
		}
	}
	if opts.Pin != "" {
		if err := hf.ValidateRevision(opts.Pin); err != nil {
			return nil, fmt.Errorf("pin: %w", err)
		}
	}

	meta, err := f.Meta(ctx, opts.RepoType, opts.RepoID, opts.Revision)
	if err != nil {
		return nil, fmt.Errorf("metadata for %s: %w", opts.RepoID, err)
	}
	rev := meta.Sha
	if rev == "" {
		rev = opts.Revision
	}
	if rev == "" {
		rev = "main"
	}

	tree, err := f.Tree(ctx, opts.RepoType, opts.RepoID, rev)
	if err != nil {
		return nil, fmt.Errorf("tree for %s@%s: %w", opts.RepoID, rev, err)
	}

	current := newAnalyzer(f, opts, rev, tree)
	files, findings, trust, targets, weights, err := current.run(ctx)
	if err != nil {
		return nil, err
	}

	res := &Result{
		RepoType:          opts.RepoType,
		RepoID:            opts.RepoID,
		Revision:          rev,
		PinnedRevision:    opts.Pin,
		Tree:              tree,
		WeightOutcomes:    weights,
		ContainerOutcomes: current.containerOutcomes,
		AnalyzedFiles:     files,
		AutoMapTargets:    targets,
		Trust:             trust,
		Findings:          findings,
	}

	if opts.Pin != "" {
		delta, pinFindings, err := checkPin(ctx, f, opts, rev, tree, res.Findings)
		if err != nil {
			return nil, err
		}
		res.Delta = delta
		res.Findings = append(res.Findings, pinFindings...)
	}

	finding.SortFindings(res.Findings)
	res.Coverage = ComputeCoverage(res)
	return res, nil
}

// checkPin compares the resolved upstream revision against the pinned SHA and
// produces both the delta section and the corresponding findings.
func checkPin(ctx context.Context, f hf.Fetcher, opts Options, rev string, tree []hf.TreeEntry, currentFindings []finding.Finding) (*pin.Delta, []finding.Finding, error) {
	if opts.Pin == rev {
		return nil, []finding.Finding{{
			Rule:        RulePinOK,
			Severity:    finding.SeverityInfo,
			Title:       "Pinned revision verified",
			Message:     fmt.Sprintf("Upstream serves exactly the pinned revision %s.", shortSHA(rev)),
			Remediation: "Keep the pin updated on your own review cadence.",
			References:  []string{"https://github.com/trungminhdo4-glitch/modelgate#commit-sha-pinning"},
		}}, nil
	}

	pinnedTree, err := f.Tree(ctx, opts.RepoType, opts.RepoID, opts.Pin)
	if err != nil {
		if hf.IsNotFound(err) {
			return nil, []finding.Finding{{
				Rule:        RulePinMissing,
				Severity:    finding.SeverityHigh,
				Title:       "Pinned revision no longer exists upstream",
				Message:     fmt.Sprintf("Revision %s was not found upstream (rewritten history or deleted commit).", opts.Pin),
				Remediation: "Re-review the current revision, then update the pin. Do not load code you have not reviewed.",
			}}, nil
		}
		return nil, nil, fmt.Errorf("tree for pinned revision %s: %w", opts.Pin, err)
	}

	pinned := newAnalyzer(f, opts, opts.Pin, pinnedTree)
	_, pinnedFindings, _, _, _, err := pinned.run(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("analyzing pinned revision %s: %w", opts.Pin, err)
	}

	delta := &pin.Delta{
		Pinned:  opts.Pin,
		Current: rev,
		Changes: pin.DiffTrees(pinnedTree, tree),
	}
	delta.NewFindings, delta.ResolvedFindings = pin.DiffFindings(pinnedFindings, currentFindings)

	msg := fmt.Sprintf("Upstream moved: pinned %s != current %s (%d file(s) changed).", shortSHA(opts.Pin), shortSHA(rev), len(delta.Changes))
	return delta, []finding.Finding{{
		Rule:        RulePinMismatch,
		Severity:    finding.SeverityHigh,
		Title:       "Upstream revision differs from pin",
		Message:     msg,
		Remediation: "Re-run the review against the current revision and update the pin only after approval.",
		References:  []string{"https://github.com/trungminhdo4-glitch/modelgate#commit-sha-pinning"},
	}}, nil
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// analyzer holds the immutable state of one revision analysis.
type analyzer struct {
	f         hf.Fetcher
	opts      Options
	rev       string
	fileIndex map[string]hf.TreeEntry

	// containerOutcomes is the per-file result of containerFindings.
	containerOutcomes map[string]WeightOutcome
}

func newAnalyzer(f hf.Fetcher, opts Options, rev string, tree []hf.TreeEntry) *analyzer {
	idx := make(map[string]hf.TreeEntry, len(tree))
	for _, e := range tree {
		// The tree is untrusted input: only a known "directory" is excluded.
		// Any other type ("file", "" or a hostile unknown value) is treated
		// as a file so a server cannot hide content by lying about the type.
		if e.Type == "directory" {
			continue
		}
		idx[e.Path] = e
	}
	return &analyzer{f: f, opts: opts, rev: rev, fileIndex: idx}
}

// run analyzes one revision: config, auto_map targets, dataset scripts, card.
func (a *analyzer) run(ctx context.Context) (files []string, findings []finding.Finding, trust TrustAssessment, targets []string, weights map[string]WeightOutcome, err error) {
	cfg, cfgFindings, err := a.loadConfig(ctx, "config.json")
	if err != nil {
		return nil, nil, trust, nil, nil, err
	}
	findings = append(findings, cfgFindings...)
	findings = append(findings, a.checkpointFormatFindings()...)

	// auto_map sources: config.json, plus the tokenizer and processor
	// configs of a model repository.
	type mapSource struct {
		file string
		cfg  *ModelConfig
	}
	sources := []mapSource{{"config.json", cfg}}
	var tokenizerCfg *ModelConfig
	if a.opts.RepoType != hf.RepoDataset {
		for _, name := range auxAutoMapConfigs {
			aux, auxFindings, err := a.loadConfig(ctx, name)
			if err != nil {
				return nil, nil, trust, nil, nil, err
			}
			findings = append(findings, auxFindings...)
			sources = append(sources, mapSource{name, aux})
			if name == "tokenizer_config.json" {
				tokenizerCfg = aux
			}
		}
		tmplFiles, tmplFindings, err := a.chatTemplateFindings(ctx, tokenizerCfg)
		if err != nil {
			return nil, nil, trust, nil, nil, err
		}
		files = append(files, tmplFiles...)
		findings = append(findings, tmplFindings...)
	}

	rangeBudget := int64(maxRangeBudgetBytes)
	binFiles, binFindings, binWeights, err := a.binaryHeaderFindings(ctx, &rangeBudget)
	if err != nil {
		return nil, nil, trust, nil, nil, err
	}
	files = append(files, binFiles...)
	findings = append(findings, binFindings...)
	weights = binWeights

	contFiles, contFindings, contOutcomes, err := a.containerFindings(ctx, &rangeBudget)
	if err != nil {
		return nil, nil, trust, nil, nil, err
	}
	files = append(files, contFiles...)
	findings = append(findings, contFindings...)
	a.containerOutcomes = contOutcomes

	if a.opts.RepoType == hf.RepoDataset {
		targets, trust.DatasetScripts = a.datasetScripts()
		if len(targets) > 0 {
			findings = append(findings, finding.Finding{
				Rule:        RuleDatasetScript,
				Severity:    finding.SeverityMedium,
				Title:       "Dataset repository ships Python scripts",
				Message:     fmt.Sprintf("%d Python script(s) present; dataset loading scripts execute locally when used with trust_remote_code.", len(targets)),
				File:        targets[0],
				Remediation: "Review every script before loading, or load the dataset with scripts disabled.",
				References:  []string{"https://huggingface.co/docs/datasets/loading#loading-dataset-scripts"},
			})
		}
	} else {
		for _, s := range sources {
			var found []string
			found, findings = a.autoMapTargets(s.cfg, s.file, findings)
			targets = append(targets, found...)
		}
	}

	// Trust surface summary from config and card.
	if cfg != nil && cfg.TrustRemoteCode != nil && *cfg.TrustRemoteCode {
		trust.ConfigFlag = true
		findings = append(findings, finding.Finding{
			Rule:        RuleConfigFlag,
			Severity:    finding.SeverityMedium,
			Title:       "config.json sets trust_remote_code",
			Message:     "The repository configuration enables trust_remote_code, which opts into importing repository Python code.",
			File:        "config.json",
			Remediation: "Only proceed after reviewing every referenced Python file, or pin and vendor them.",
			References:  []string{"https://huggingface.co/docs/hub/trust-remote-code"},
		})
	}
	for _, s := range sources {
		if entries := s.cfg.entryPoints(); len(entries) > 0 {
			trust.AutoMapCount += len(entries)
			findings = append(findings, finding.Finding{
				Rule:        RuleAutoMap,
				Severity:    finding.SeverityMedium,
				Title:       "auto_map exposes remote code extension points",
				Message:     fmt.Sprintf("%s defines %d remote-code entry point(s) (auto_map, custom_pipelines): %s", s.file, len(entries), summarizeEntries(entries)),
				File:        s.file,
				Remediation: "Review the referenced files (ModelGate does this statically) before loading with trust_remote_code.",
				References:  []string{"https://huggingface.co/docs/hub/trust-remote-code"},
			})
		}
	}

	readmePath, ok := a.firstOf("README.md", "readme.md")
	if ok {
		data, rerr := a.fetch(ctx, readmePath, maxReadmeBytes)
		switch {
		case rerr == nil:
			n := CountCardMentions(data)
			trust.CardMentions = n
			if n > 0 {
				findings = append(findings, finding.Finding{
					Rule:        RuleCardMentions,
					Severity:    finding.SeverityLow,
					Title:       "Model card documents trust_remote_code usage",
					Message:     fmt.Sprintf("README mentions trust_remote_code=%v %d time(s).", true, n),
					File:        readmePath,
					Remediation: "Treat the card's usage snippet as an instruction to run third-party code; review first.",
					References:  []string{"https://huggingface.co/docs/hub/trust-remote-code"},
				})
			}
		default:
			var se *skipError
			if errors.As(rerr, &se) {
				findings = append(findings, se.f)
			} else if !hf.IsNotFound(rerr) {
				return nil, nil, trust, nil, nil, rerr
			}
		}
	}

	// Scan the sorted targets first, then every relative import they pull in
	// (breadth-first), all under one file cap.
	targets = uniqueSorted(targets)
	queue := append([]string(nil), targets...)
	queued := make(map[string]bool, len(queue))
	for _, p := range queue {
		queued[p] = true
	}
	for i := 0; i < len(queue) && i < a.opts.MaxFiles; i++ {
		path := queue[i]
		analyzed, data, ferr := a.scanTarget(ctx, path)
		if ferr != nil {
			var se *skipError
			if errors.As(ferr, &se) {
				findings = append(findings, se.f)
				continue
			}
			return nil, nil, trust, nil, nil, ferr
		}
		files = append(files, path)
		findings = append(findings, analyzed...)
		for _, imp := range relativeImports(path, data) {
			if _, present := a.fileIndex[imp]; present && !queued[imp] {
				queued[imp] = true
				queue = append(queue, imp)
			}
		}
	}
	if len(queue) > a.opts.MaxFiles {
		findings = append(findings, finding.Finding{
			Rule:        RuleLimit,
			Severity:    finding.SeverityMedium,
			Title:       fileLimitTitle,
			Message:     fmt.Sprintf("Repository has at least %d candidate file(s) (targets and their relative imports); only the first %d were analyzed.", len(queue), a.opts.MaxFiles),
			Remediation: "Raise the limit deliberately or split the review; do not assume the rest is clean.",
		})
		if len(targets) > a.opts.MaxFiles {
			targets = targets[:a.opts.MaxFiles]
		}
	}
	return files, findings, trust, targets, weights, nil
}

// fileLimitTitle marks the Python analysis file-limit notice (MG-LIMIT-001 without a file).
const fileLimitTitle = "Analysis file limit reached"

// Relative imports as transformers' trust_remote_code loader detects them
// (dynamic_module_utils.get_relative_imports): it downloads and imports each
// one, recursively, so each is part of the code that runs.
//
// relativeImports returns the repository paths a Python file pulls in through
// relative imports, next to the file itself. It masks strings/comments, joins
// explicit backslash line continuations, folds NFKC Unicode identifiers like
// Python (PEP 3131), and handles:
//   - from .mod import x / from .pkg.mod import (a, b)
//   - from . import a, b / from . import (a as x, b)
//   - import .mod
//   - semicolon-separated and single-line suite statements
//
// Parent-package imports ("from ..x", "from .. import x") are ignored:
// transformers does not support them and they could point outside the repo.
func relativeImports(file string, src []byte) []string {
	cleaned := foldIdentifiers(maskPythonJoined(normalizePython(src)))
	dir := pathpkg.Dir(file)
	tokens := lexRelImportTokens(cleaned)

	var out []string
	addModule := func(dotted string) {
		if dotted == "" || strings.HasPrefix(dotted, ".") || strings.HasSuffix(dotted, ".") || strings.Contains(dotted, "..") {
			return
		}
		slash := strings.ReplaceAll(dotted, ".", "/")
		out = append(out,
			pathpkg.Join(dir, dotted+".py"),
			pathpkg.Join(dir, slash+".py"),
		)
		if strings.Contains(dotted, ".") {
			out = append(out, pathpkg.Join(dir, slash, "__init__.py"))
		}
	}
	addSubmodule := func(base, name string) {
		if name == "" || name == "*" {
			return
		}
		if base == "" {
			out = append(out,
				pathpkg.Join(dir, name+".py"),
				pathpkg.Join(dir, name, "__init__.py"),
			)
			return
		}
		slashBase := strings.ReplaceAll(base, ".", "/")
		out = append(out,
			pathpkg.Join(dir, slashBase, "__init__.py"),
			pathpkg.Join(dir, slashBase, name+".py"),
			pathpkg.Join(dir, slashBase, name, "__init__.py"),
		)
	}

	atStmtStart := true
	depth := 0
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		switch tok.kind {
		case relTokNewline, relTokSemi:
			if depth == 0 {
				atStmtStart = true
			}
			continue
		case relTokColon:
			if depth == 0 {
				atStmtStart = true
			}
			continue
		case relTokLParen:
			depth++
			atStmtStart = false
			continue
		case relTokRParen:
			if depth > 0 {
				depth--
			}
			atStmtStart = false
			continue
		}

		if !atStmtStart || depth != 0 || tok.kind != relTokIdent {
			atStmtStart = false
			continue
		}
		atStmtStart = false

		switch tok.val {
		case "from":
			j := i + 1
			dots := 0
			for j < len(tokens) && tokens[j].kind == relTokDot {
				dots++
				j++
			}
			if dots != 1 {
				// Not a current-package relative import (0 dots = absolute, >=2 = parent).
				continue
			}
			// Optional dotted module name after the single dot.
			var modParts []string
			if j < len(tokens) && tokens[j].kind == relTokIdent && tokens[j].val != "import" {
				modParts = append(modParts, tokens[j].val)
				j++
				for j+1 < len(tokens) && tokens[j].kind == relTokDot && tokens[j+1].kind == relTokIdent {
					modParts = append(modParts, tokens[j+1].val)
					j += 2
				}
			}
			if j >= len(tokens) || tokens[j].kind != relTokIdent || tokens[j].val != "import" {
				continue
			}
			j++ // consume "import"
			base := strings.Join(modParts, ".")
			if base != "" {
				addModule(base)
			}

			// Parse imported names: either parenthesized (may span newlines) or
			// comma-separated until newline or semicolon.
			inParen := false
			if j < len(tokens) && tokens[j].kind == relTokLParen {
				inParen = true
				j++
			}
			expectName := true
			skipAlias := false
			for j < len(tokens) {
				t := tokens[j]
				if inParen {
					if t.kind == relTokRParen {
						j++
						break
					}
					if t.kind == relTokNewline {
						j++
						continue
					}
				} else if t.kind == relTokNewline || t.kind == relTokSemi {
					break
				}
				switch t.kind {
				case relTokComma:
					expectName = true
					skipAlias = false
				case relTokIdent:
					if skipAlias {
						skipAlias = false
					} else if t.val == "as" {
						skipAlias = true
					} else if expectName {
						addSubmodule(base, t.val)
						expectName = false
					}
				default:
					expectName = false
				}
				j++
			}
			i = j - 1

		case "import":
			j := i + 1
			for j < len(tokens) && tokens[j].kind != relTokNewline && tokens[j].kind != relTokSemi {
				if tokens[j].kind == relTokComma {
					j++
					continue
				}
				dots := 0
				for j < len(tokens) && tokens[j].kind == relTokDot {
					dots++
					j++
				}
				if dots == 1 && j < len(tokens) && tokens[j].kind == relTokIdent {
					parts := []string{tokens[j].val}
					j++
					for j+1 < len(tokens) && tokens[j].kind == relTokDot && tokens[j+1].kind == relTokIdent {
						parts = append(parts, tokens[j+1].val)
						j += 2
					}
					addModule(strings.Join(parts, "."))
				}
				// Skip optional "as alias" or anything up to next comma/stmt end.
				for j < len(tokens) && tokens[j].kind != relTokComma && tokens[j].kind != relTokNewline && tokens[j].kind != relTokSemi {
					j++
				}
			}
			i = j - 1
		}
	}
	return uniqueSorted(out)
}

type relTokKind uint8

const (
	relTokIdent relTokKind = iota
	relTokDot
	relTokComma
	relTokLParen
	relTokRParen
	relTokSemi
	relTokColon
	relTokNewline
	relTokOther
)

type relTok struct {
	kind relTokKind
	val  string
}

func lexRelImportTokens(src []byte) []relTok {
	var out []relTok
	n := len(src)
	for i := 0; i < n; {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '\n':
			out = append(out, relTok{kind: relTokNewline})
			i++
		case c == '.':
			out = append(out, relTok{kind: relTokDot})
			i++
		case c == ',':
			out = append(out, relTok{kind: relTokComma})
			i++
		case c == '(' || c == '[' || c == '{':
			out = append(out, relTok{kind: relTokLParen})
			i++
		case c == ')' || c == ']' || c == '}':
			out = append(out, relTok{kind: relTokRParen})
			i++
		case c == ';':
			out = append(out, relTok{kind: relTokSemi})
			i++
		case c == ':':
			out = append(out, relTok{kind: relTokColon})
			i++
		case isRelIdentStart(c):
			start := i
			i++
			for i < n && isRelIdentCont(src[i]) {
				i++
			}
			out = append(out, relTok{kind: relTokIdent, val: string(src[start:i])})
		default:
			out = append(out, relTok{kind: relTokOther})
			i++
		}
	}
	return out
}

func isRelIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c >= 0x80
}

func isRelIdentCont(c byte) bool {
	return isRelIdentStart(c) || (c >= '0' && c <= '9')
}

// errSkipped is the sentinel every skipError matches. A skip carries its
// explaining finding inside the error so callers can either surface it or
// abort.
var errSkipped = errors.New("file skipped")

type skipError struct{ f finding.Finding }

func (e *skipError) Error() string { return "skipped: " + e.f.Title }
func (e *skipError) Is(target error) bool {
	return target == errSkipped
}

// loadConfig fetches and parses one JSON config file (config.json or a
// tokenizer/processor config) if present.
func (a *analyzer) loadConfig(ctx context.Context, name string) (*ModelConfig, []finding.Finding, error) {
	if _, ok := a.firstOf(name); !ok {
		return nil, nil, nil
	}
	data, err := a.fetch(ctx, name, a.opts.MaxFileBytes)
	if err != nil {
		var se *skipError
		if errors.As(err, &se) {
			return nil, []finding.Finding{se.f}, nil
		}
		if hf.IsNotFound(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	cfg, perr := ParseConfig(data)
	if perr != nil {
		return nil, []finding.Finding{{
			Rule:        RuleConfigInvalid,
			Severity:    finding.SeverityMedium,
			Title:       name + " could not be parsed",
			Message:     name + " is not valid JSON; trust_remote_code and auto_map could not be fully evaluated.",
			File:        name,
			Remediation: "Inspect the config manually before loading the model.",
		}}, nil
	}
	return cfg, nil, nil
}

// autoMapTargets resolves the auto_map entries of one config file of a model
// repository.
func (a *analyzer) autoMapTargets(cfg *ModelConfig, file string, findings []finding.Finding) ([]string, []finding.Finding) {
	if cfg == nil {
		return nil, findings
	}
	var targets []string
	for _, e := range cfg.entryPoints() {
		if e.Invalid {
			findings = append(findings, finding.Finding{
				Rule:        RuleAutoMapBadVal,
				Severity:    finding.SeverityMedium,
				Title:       "auto_map value has unexpected type",
				Message:     fmt.Sprintf("%s is not a string or a list of strings; the referenced code path could not be resolved.", entryLabel(e)),
				File:        file,
				Remediation: "Fix the config or inspect the repository manually.",
			})
			continue
		}
		if repo, remote := RemoteAutoMapRepo(e.Target); remote {
			findings = append(findings, finding.Finding{
				Rule:        RuleAutoMapRemote,
				Severity:    finding.SeverityMedium,
				Title:       "auto_map loads code from another repository",
				Message:     fmt.Sprintf("%s=%q makes transformers download and import code from %q; that code is not part of this scan.", entryLabel(e), e.Target, repo),
				File:        file,
				Evidence:    e.Target,
				Remediation: "Scan the referenced repository as well and pin both repositories to reviewed revisions.",
				References:  []string{"https://huggingface.co/docs/transformers/custom_models"},
			})
			continue
		}
		path, err := ResolveAutoMapPath(e.Target)
		if err != nil {
			findings = append(findings, finding.Finding{
				Rule:        RuleAutoMapUnsafe,
				Severity:    finding.SeverityMedium,
				Title:       "auto_map target rejected",
				Message:     fmt.Sprintf("%s=%q: %v", entryLabel(e), e.Target, err),
				File:        file,
				Evidence:    e.Target,
				Remediation: "An auto_map target must resolve to a plain repository file path. Inspect the config manually.",
			})
			continue
		}
		targets = append(targets, path)
	}
	return targets, findings
}

// Byte-range header scanning of large or Git LFS weight files.
const (
	// MaxRangeHeaderBytes caps how much of one weight file is read: the
	// Safetensors JSON header, or the GGUF prefix holding the KV section.
	MaxRangeHeaderBytes = hf.MaxRangeBytes
	// maxRangeBudgetBytes caps the bytes read by range requests in one
	// revision analysis, so a repository full of large headers cannot turn
	// the scan into a bulk download.
	maxRangeBudgetBytes = 64 << 20
	safetensorsPrefix   = 8
	ggufFirstChunk      = 1 << 20
)

// weightCoverage counts why weight files were not (fully) header-scanned.
type weightCoverage struct {
	lfs, size, limit, fetched      int // not attempted, or small file unreadable
	rangeFailed, cap, onnx, budget int // byte-range path
	scanned, ranged                int
}

func (c weightCoverage) skipped() int {
	return c.lfs + c.size + c.limit + c.fetched + c.rangeFailed + c.cap + c.onnx + c.budget
}

// binaryHeaderFindings inspects Safetensors, GGUF, and ONNX artifacts in the
// repository tree. Small non-LFS files are fetched whole. Large files and Git
// LFS objects are never downloaded: when the fetcher supports byte ranges,
// Safetensors and GGUF headers are read with bounded range requests; anything
// that cannot be covered that way is counted in the coverage notice.
func (a *analyzer) binaryHeaderFindings(ctx context.Context, budget *int64) ([]string, []finding.Finding, map[string]WeightOutcome, error) {
	rf, canRange := a.f.(hf.RangeFetcher)
	var cov weightCoverage
	outcomes := map[string]WeightOutcome{}
	var candidates, ranged []string
	for p, entry := range a.fileIndex {
		ext := strings.ToLower(pathpkg.Ext(p))
		var format string
		switch ext {
		case ".safetensors":
			format = "safetensors"
		case ".gguf":
			format = "gguf"
		case ".onnx":
			format = "onnx"
		default:
			continue
		}
		small := entry.LFS == nil && entry.Size > 0 && entry.Size <= a.opts.MaxFileBytes
		switch {
		case small:
			candidates = append(candidates, p)
		case !canRange && entry.LFS != nil:
			cov.lfs++
			outcomes[p] = WeightOutcome{
				Status: CovNotChecked,
				Format: format,
				Reason: "Git LFS weight file not inspected (fetcher does not support byte-range reads)",
			}
		case !canRange:
			cov.size++
			outcomes[p] = WeightOutcome{
				Status: CovNotChecked,
				Format: format,
				Reason: "weight file exceeds size limit and fetcher does not support byte-range reads",
			}
		case ext == ".onnx":
			// ONNX is one protobuf message without a header or index:
			// external_data entries may sit anywhere in the graph, so no
			// bounded prefix can show they are absent.
			cov.onnx++
			outcomes[p] = WeightOutcome{
				Status: CovNotChecked,
				Format: format,
				Reason: "large ONNX protobuf has no bounded header for byte-range inspection",
			}
		default:
			ranged = append(ranged, p)
		}
	}
	sort.Strings(candidates)
	if len(candidates) > a.opts.MaxFiles {
		for _, p := range candidates[a.opts.MaxFiles:] {
			outcomes[p] = WeightOutcome{
				Status: CovNotChecked,
				Format: weightFormatName(p),
				Reason: "weight file skipped by analysis file limit",
			}
		}
		cov.limit += len(candidates) - a.opts.MaxFiles
		candidates = candidates[:a.opts.MaxFiles]
	}
	sort.Strings(ranged)
	if len(ranged) > a.opts.MaxFiles {
		for _, p := range ranged[a.opts.MaxFiles:] {
			outcomes[p] = WeightOutcome{
				Status: CovNotChecked,
				Format: weightFormatName(p),
				Reason: "weight file skipped by analysis file limit",
			}
		}
		cov.limit += len(ranged) - a.opts.MaxFiles
		ranged = ranged[:a.opts.MaxFiles]
	}

	var analyzed []string
	var findings []finding.Finding
	for _, file := range candidates {
		format := weightFormatName(file)
		raw, err := a.f.Raw(ctx, a.opts.RepoType, a.opts.RepoID, a.rev, file)
		if err != nil {
			if hf.IsNotFound(err) || errors.Is(err, hf.ErrTooLarge) {
				cov.fetched++
				outcomes[file] = WeightOutcome{
					Status: CovFailed,
					Format: format,
					Reason: "weight file could not be fetched for header inspection (not found or too large)",
				}
				continue
			}
			return analyzed, findings, outcomes, fmt.Errorf("reading %s: %w", file, err)
		}
		if int64(len(raw)) > a.opts.MaxFileBytes || isLFSPointer(raw) {
			cov.fetched++
			outcomes[file] = WeightOutcome{
				Status: CovFailed,
				Format: format,
				Reason: "weight file could not be inspected (exceeded size limit or unexpected Git LFS pointer)",
			}
			continue
		}
		analyzed = append(analyzed, file)
		switch strings.ToLower(pathpkg.Ext(file)) {
		case ".safetensors":
			findings = append(findings, ScanSafetensorsHeader(file, raw, int64(len(raw)))...)
			outcomes[file] = WeightOutcome{
				Status: CovHeaderInspected,
				Format: format,
				Reason: "Safetensors header inspected; tensor payload bytes are not inspected",
				Rules:  []string{"weight_headers"},
			}
		case ".gguf":
			findings = append(findings, ScanGGUFHeader(file, raw)...)
			outcomes[file] = WeightOutcome{
				Status: CovHeaderInspected,
				Format: format,
				Reason: "GGUF header and metadata KV section inspected; tensor payload bytes are not inspected",
				Rules:  []string{"weight_headers"},
			}
		case ".onnx":
			findings = append(findings, ScanONNXExternalData(file, raw)...)
			outcomes[file] = WeightOutcome{
				Status: CovFull,
				Format: format,
				Reason: "ONNX protobuf scanned for external_data references within defined scope",
				Rules:  []string{"weight_headers"},
			}
		}
	}

	for _, file := range ranged {
		entry := a.fileIndex[file]
		size := entry.Size
		if entry.LFS != nil {
			size = entry.LFS.Size
		}
		format := weightFormatName(file)
		var fs []finding.Finding
		var outcome rangeOutcome
		var err error
		if strings.ToLower(pathpkg.Ext(file)) == ".safetensors" {
			fs, outcome, err = a.rangeSafetensors(ctx, rf, file, size, budget)
		} else {
			fs, outcome, err = a.rangeGGUF(ctx, rf, file, size, budget)
		}
		if err != nil {
			return analyzed, findings, outcomes, err
		}
		// Positive findings stand even when coverage was partial.
		findings = append(findings, fs...)
		switch outcome {
		case rangeScanned:
			analyzed = append(analyzed, file)
			cov.ranged++
			if format == "safetensors" {
				outcomes[file] = WeightOutcome{
					Status: CovHeaderInspected,
					Format: format,
					Reason: "Safetensors header inspected via bounded byte-range read; tensor payload bytes are not inspected",
					Rules:  []string{"weight_headers"},
				}
			} else {
				outcomes[file] = WeightOutcome{
					Status: CovHeaderInspected,
					Format: format,
					Reason: "GGUF header and metadata KV section inspected via bounded byte-range read; tensor payload bytes are not inspected",
					Rules:  []string{"weight_headers"},
				}
			}
		case rangeFailed:
			cov.rangeFailed++
			outcomes[file] = WeightOutcome{
				Status: CovFailed,
				Format: format,
				Reason: "bounded byte-range header read failed (refused, truncated, or size mismatch)",
			}
		case rangeOverCap:
			cov.cap++
			outcomes[file] = WeightOutcome{
				Status: CovPartial,
				Format: format,
				Reason: "weight header exceeded the bounded byte-range cap; only the verified prefix was inspected",
				Rules:  []string{"weight_headers"},
			}
		case rangeOverBudget:
			cov.budget++
			outcomes[file] = WeightOutcome{
				Status: CovNotChecked,
				Format: format,
				Reason: "bounded byte-range budget exhausted before header inspection",
			}
		}
	}
	cov.scanned = len(analyzed)

	if skipped := cov.skipped(); skipped > 0 {
		// A weight file that was not header-scanned is unknown, not clean.
		// Say so explicitly instead of letting silence read as coverage.
		findings = append(findings, finding.Finding{
			Rule:     RuleLimit,
			Severity: finding.SeverityInfo,
			Title:    "Model weight headers not scanned",
			Message: fmt.Sprintf("%d Safetensors/GGUF/ONNX file(s) were not header-scanned or only partly "+
				"(Git LFS: %d, over %d-byte limit: %d, over %d-file limit: %d, unreadable or LFS pointer: %d, "+
				"byte-range read refused or inconsistent: %d, header beyond %d-byte range cap: %d, "+
				"large ONNX without a bounded header: %d, %d-byte range budget exhausted: %d); "+
				"%d were scanned (%d via bounded byte-range reads).",
				skipped, cov.lfs, a.opts.MaxFileBytes, cov.size, a.opts.MaxFiles, cov.limit, cov.fetched,
				cov.rangeFailed, MaxRangeHeaderBytes, cov.cap, cov.onnx, maxRangeBudgetBytes, cov.budget,
				cov.scanned, cov.ranged),
			Remediation: "Do not treat unscanned weight files as clean; inspect them out-of-band if you need assurance.",
		})
	}
	return analyzed, findings, outcomes, nil
}

type rangeOutcome int

const (
	rangeScanned rangeOutcome = iota
	rangeFailed
	rangeOverCap
	rangeOverBudget
)

// readRange performs one bounded range read and charges it to the budget.
// Every failure except a cancelled context becomes rangeFailed: a server
// that ignores Range, redirects off-origin, or reports a size that differs
// from the tree leaves the file unscanned, never aborts the run, and never
// yields a partial download.
func (a *analyzer) readRange(ctx context.Context, rf hf.RangeFetcher, file string, size, offset, length int64, budget *int64) ([]byte, rangeOutcome, error) {
	if length > *budget {
		return nil, rangeOverBudget, nil
	}
	*budget -= length
	data, total, err := rf.RawRange(ctx, a.opts.RepoType, a.opts.RepoID, a.rev, file, offset, length)
	if err != nil {
		if ctx.Err() != nil {
			return nil, rangeFailed, ctx.Err()
		}
		return nil, rangeFailed, nil
	}
	if total != size || int64(len(data)) != min(length, size-offset) {
		return nil, rangeFailed, nil
	}
	return data, rangeScanned, nil
}

// rangeSafetensors reads the 8-byte length prefix, then exactly the declared
// JSON header, and validates it against the file size the tree and the
// server agree on.
func (a *analyzer) rangeSafetensors(ctx context.Context, rf hf.RangeFetcher, file string, size int64, budget *int64) ([]finding.Finding, rangeOutcome, error) {
	if size <= 0 {
		return nil, rangeFailed, nil
	}
	head, outcome, err := a.readRange(ctx, rf, file, size, 0, min(size, safetensorsPrefix), budget)
	if err != nil || outcome != rangeScanned {
		return nil, outcome, err
	}
	if len(head) < safetensorsPrefix {
		return ScanSafetensorsHeader(file, head, size), rangeScanned, nil
	}
	headerLen := binary.LittleEndian.Uint64(head)
	// Zero, over the spec cap, or past the end of the file: the prefix alone
	// proves the defect, and the scanner reports it from these 8 bytes.
	if headerLen == 0 || headerLen > maxSafetensorsHeaderBytes || int64(headerLen) > size-safetensorsPrefix {
		return ScanSafetensorsHeader(file, head, size), rangeScanned, nil
	}
	if int64(headerLen) > MaxRangeHeaderBytes {
		return nil, rangeOverCap, nil
	}
	meta, outcome, err := a.readRange(ctx, rf, file, size, safetensorsPrefix, int64(headerLen), budget)
	if err != nil || outcome != rangeScanned {
		return nil, outcome, err
	}
	return ScanSafetensorsHeader(file, append(head, meta...), size), rangeScanned, nil
}

// rangeGGUF reads the start of a GGUF file in growing chunks (1 MiB, then
// x2) up to MaxRangeHeaderBytes and scans its header and KV section. When the
// KV section runs past that cap, the findings so far are kept and the file
// counts as over the cap.
func (a *analyzer) rangeGGUF(ctx context.Context, rf hf.RangeFetcher, file string, size int64, budget *int64) ([]finding.Finding, rangeOutcome, error) {
	if size <= 0 {
		return nil, rangeFailed, nil
	}
	limit := min(size, MaxRangeHeaderBytes)
	var data []byte
	var fs []finding.Finding // findings from the bytes verified so far
	for next := min(limit, ggufFirstChunk); ; next = min(limit, next*2) {
		chunk, outcome, err := a.readRange(ctx, rf, file, size, int64(len(data)), next-int64(len(data)), budget)
		if err != nil || outcome != rangeScanned {
			return fs, outcome, err
		}
		data = append(data, chunk...)
		if int64(len(data)) == size {
			return ScanGGUFHeader(file, data), rangeScanned, nil
		}
		var incomplete bool
		fs, incomplete = ScanGGUFHeaderPrefix(file, data)
		if !incomplete {
			return fs, rangeScanned, nil
		}
		if next == limit {
			return fs, rangeOverCap, nil
		}
	}
}

// datasetScripts lists every Python file of a dataset repository.
func (a *analyzer) datasetScripts() ([]string, bool) {
	var out []string
	for path := range a.fileIndex {
		if strings.HasSuffix(path, ".py") {
			out = append(out, path)
		}
	}
	sort.Strings(out)
	return out, len(out) > 0
}

// scanTarget fetches one Python target and runs the static analyzer on it.
func (a *analyzer) scanTarget(ctx context.Context, path string) ([]finding.Finding, []byte, error) {
	entry, ok := a.fileIndex[path]
	if !ok {
		return nil, nil, &skipError{f: finding.Finding{
			Rule:        RuleAutoMapMiss,
			Severity:    finding.SeverityMedium,
			Title:       "auto_map target not present in repository",
			Message:     fmt.Sprintf("auto_map references %q but the file is not in the repository tree.", path),
			File:        path,
			Remediation: "Loading would fail or fetch unexpected content; inspect the repository before use.",
		}}
	}
	if entry.LFS != nil {
		msg := fmt.Sprintf("%s is a Git LFS object; ModelGate does not download LFS objects.", path)
		if entry.LFS.Size > 0 {
			msg = fmt.Sprintf("%s is a Git LFS object (%d bytes); ModelGate does not download LFS objects.", path, entry.LFS.Size)
		}
		return nil, nil, &skipError{f: finding.Finding{
			Rule:        RuleLFS,
			Severity:    finding.SeverityMedium,
			Title:       "Target stored via Git LFS, content not analyzed",
			Message:     msg,
			File:        path,
			Remediation: "Retrieve and review the object out-of-band if you need assurance.",
		}}
	}
	if entry.Size > a.opts.MaxFileBytes {
		return nil, nil, &skipError{f: finding.Finding{
			Rule:        RuleLimit,
			Severity:    finding.SeverityMedium,
			Title:       "File exceeds analysis size limit",
			Message:     fmt.Sprintf("%s is %d bytes (limit %d); it was not analyzed.", path, entry.Size, a.opts.MaxFileBytes),
			File:        path,
			Remediation: "Review the file manually or raise the limit deliberately.",
		}}
	}
	data, err := a.fetch(ctx, path, a.opts.MaxFileBytes)
	if err != nil {
		if errors.Is(err, errSkipped) {
			return nil, nil, err
		}
		if hf.IsNotFound(err) {
			return nil, nil, &skipError{f: finding.Finding{
				Rule:        RuleAutoMapMiss,
				Severity:    finding.SeverityMedium,
				Title:       "auto_map target not retrievable",
				Message:     fmt.Sprintf("Fetching %q failed with not-found.", path),
				File:        path,
				Remediation: "Inspect the repository before use.",
			}}
		}
		return nil, nil, err
	}
	if isLFSPointer(data) {
		return nil, nil, &skipError{f: finding.Finding{
			Rule:        RuleLFS,
			Severity:    finding.SeverityMedium,
			Title:       "Target stored via Git LFS, content not analyzed",
			Message:     fmt.Sprintf("%s is a Git LFS pointer; ModelGate does not download LFS objects.", path),
			File:        path,
			Remediation: "Retrieve and review the object out-of-band if you need assurance.",
		}}
	}
	return AnalyzePython(path, data), data, nil
}

// fetch downloads one file with limit enforcement. Oversized files surface as
// a skipError carrying a finding instead of an aborted run.
func (a *analyzer) fetch(ctx context.Context, path string, limit int64) ([]byte, error) {
	if entry, ok := a.fileIndex[path]; ok && entry.Size > limit {
		return nil, &skipError{f: finding.Finding{
			Rule:        RuleLimit,
			Severity:    finding.SeverityMedium,
			Title:       "File exceeds analysis size limit",
			Message:     fmt.Sprintf("%s is %d bytes (limit %d); it was not analyzed.", path, entry.Size, limit),
			File:        path,
			Remediation: "Review the file manually or raise the limit deliberately.",
		}}
	}
	data, err := a.f.Raw(ctx, a.opts.RepoType, a.opts.RepoID, a.rev, path)
	if err != nil {
		if errors.Is(err, hf.ErrTooLarge) {
			return nil, &skipError{f: finding.Finding{
				Rule:        RuleLimit,
				Severity:    finding.SeverityMedium,
				Title:       "Response exceeded size limit",
				Message:     fmt.Sprintf("%s exceeded the response size cap and was not analyzed.", path),
				File:        path,
				Remediation: "Retrieve the file out-of-band for manual review.",
			}}
		}
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, &skipError{f: finding.Finding{
			Rule:        RuleLimit,
			Severity:    finding.SeverityMedium,
			Title:       "File exceeds analysis size limit",
			Message:     fmt.Sprintf("%s is %d bytes (limit %d); it was not analyzed.", path, len(data), limit),
			File:        path,
			Remediation: "Review the file manually or raise the limit deliberately.",
		}}
	}
	return data, nil
}

var lfsPointerPrefix = []byte("version https://git-lfs.github.com/spec/v1")

func isLFSPointer(data []byte) bool {
	return bytes.HasPrefix(data, lfsPointerPrefix)
}

// firstOf returns the first path present in the tree among candidates.
func (a *analyzer) firstOf(candidates ...string) (string, bool) {
	for _, c := range candidates {
		if _, ok := a.fileIndex[c]; ok {
			return c, true
		}
	}
	return "", false
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// summarizeEntries renders at most five auto_map entries for the message.
func summarizeEntries(entries []AutoMapEntry) string {
	parts := make([]string, 0, len(entries))
	for i, e := range entries {
		if i == 5 {
			parts = append(parts, fmt.Sprintf("(+%d more)", len(entries)-5))
			break
		}
		if e.Invalid {
			parts = append(parts, fmt.Sprintf("%s -> <invalid>", e.Key))
			continue
		}
		parts = append(parts, fmt.Sprintf("%s -> %s", e.Key, e.Target))
	}
	return strings.Join(parts, ", ")
}
