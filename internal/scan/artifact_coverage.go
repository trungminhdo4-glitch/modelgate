package scan

import (
	"path"
	"sort"
	"strings"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/hf"
)

// Coverage states for one artifact or one rule family. They describe what the
// scanner did, never whether the content is safe.
const (
	CovFull            = "full"             // every rule that applies to this artifact ran on its full content within defined scope
	CovHeaderInspected = "header_inspected" // weight file header/metadata was inspected; tensor payload bytes were not inspected
	CovPartial         = "partial"          // some applicable rules ran, or only a bounded prefix of the header/scope was reached
	CovUnsupported     = "unsupported"      // a serialized model format with a known risk class that ModelGate does not open
	CovNotChecked      = "not_checked"      // in the tree but outside the analysed scope, or skipped by a limit/budget/format constraint
	CovFailed          = "failed"           // analysis was attempted and could not complete (missing, invalid, or fetch/range failure)
	CovUnknown         = "unknown"          // the scanner cannot tell (e.g. file limit reached before targets were listed)
)

// CoverageStates lists the states in a fixed order for summaries.
var CoverageStates = []string{
	CovFull,
	CovHeaderInspected,
	CovPartial,
	CovUnsupported,
	CovNotChecked,
	CovFailed,
	CovUnknown,
}

// WeightOutcome records the exact per-file outcome from binaryHeaderFindings so
// artifact coverage never contradicts bounded header scanning.
type WeightOutcome struct {
	Status string
	Format string
	Reason string
	Rules  []string

	// metadataComplete is set for containers whose entry metadata was read
	// for every entry (archive rules ran over the whole entry list).
	metadataComplete bool
}

// ArtifactCoverage is the coverage of one repository file.
type ArtifactCoverage struct {
	Path     string   `json:"path"`
	Status   string   `json:"status"`
	Reason   string   `json:"reason"`
	Rules    []string `json:"rules,omitempty"`     // rule ids or families that ran on it
	Format   string   `json:"format,omitempty"`    // detected serialized-model format, if any
	RiskNote string   `json:"risk_note,omitempty"` // why an unsupported format matters
}

// RuleFamilyCoverage is the coverage of one group of rules over the repository.
type RuleFamilyCoverage struct {
	Family  string   `json:"family"`
	RuleIDs []string `json:"rule_ids"`
	Status  string   `json:"status"`
	Reason  string   `json:"reason"`
	InScope int      `json:"in_scope"`
	Checked int      `json:"checked"`
}

// unsupportedModelFormats lists serialized weight formats whose contents
// ModelGate never opens. Formats with bounded header or wire scanners
// (Safetensors, GGUF, ONNX) are NOT listed here; their coverage is derived
// from the actual scan outcome.
var unsupportedModelFormats = []struct {
	exts   []string
	format string
	note   string
}{
	{[]string{".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib", ".dill"}, "pickle-family",
		"pickle-based formats can execute code when loaded; ModelGate does not inspect their contents (use a pickle scanner or prefer safetensors)"},
	{[]string{".h5", ".hdf5", ".keras"}, "keras/hdf5",
		"Keras archives can carry Lambda layers that run code on load; contents are not inspected"},
	{[]string{".ggml"}, "ggml",
		"legacy GGML files are not inspected by the GGUF header scanner"},
	{[]string{".npy", ".npz"}, "numpy",
		"NumPy files can contain pickled objects when allow_pickle is used; contents are not inspected"},
}

func detectUnsupportedModelFormat(p string) (string, string, bool) {
	ext := strings.ToLower(path.Ext(p))
	for _, f := range unsupportedModelFormats {
		for _, e := range f.exts {
			if ext == e {
				return f.format, f.note, true
			}
		}
	}
	return "", "", false
}

func weightFormatName(p string) string {
	switch strings.ToLower(path.Ext(p)) {
	case ".safetensors":
		return "safetensors"
	case ".gguf":
		return "gguf"
	case ".onnx":
		return "onnx"
	default:
		return ""
	}
}

func isAuxConfig(lower string) bool {
	for _, name := range auxAutoMapConfigs {
		if lower == name {
			return true
		}
	}
	return false
}

var pythonRuleIDs = func() []string {
	ids := make([]string, 0, len(pyRules))
	for _, r := range pyRules {
		ids = append(ids, r.ID)
	}
	return ids
}()

// ComputeArtifactCoverage classifies every tree file and every rule family.
// It is a pure function of a finished Result and makes no network calls.
func ComputeArtifactCoverage(res *Result) ([]ArtifactCoverage, []RuleFamilyCoverage) {
	if res == nil {
		return nil, nil
	}
	analyzed := toSet(res.AnalyzedFiles)
	targets := toSet(res.AutoMapTargets)
	byFile := map[string][]finding.Finding{}
	pythonFileLimit, cfgInvalid, unresolvable := false, false, 0
	for _, f := range res.Findings {
		byFile[f.File] = append(byFile[f.File], f)
		switch {
		case f.Rule == RuleLimit && f.File == "" && f.Title == fileLimitTitle:
			pythonFileLimit = true
		case f.Rule == RuleConfigInvalid && (f.File == "" || strings.EqualFold(f.File, "config.json")):
			cfgInvalid = true
		case f.Rule == RuleAutoMapUnsafe || f.Rule == RuleAutoMapBadVal || f.Rule == RuleAutoMapRemote:
			unresolvable++
		}
	}
	inTree := map[string]bool{}
	var arts []ArtifactCoverage
	for _, e := range res.Tree {
		if e.Type == "directory" {
			continue
		}
		inTree[e.Path] = true
		arts = append(arts, classifyArtifact(e.Path, res, analyzed, targets, byFile, pythonFileLimit, cfgInvalid))
	}
	// auto_map targets that are not in the tree: loading would fail or fetch something else.
	for t := range targets {
		if !inTree[t] {
			arts = append(arts, ArtifactCoverage{Path: t, Status: CovFailed, Reason: "auto_map target missing from repository tree"})
		}
	}
	sort.Slice(arts, func(i, j int) bool { return arts[i].Path < arts[j].Path })

	fams := ruleFamilies(res, analyzed, targets, cfgInvalid, pythonFileLimit, unresolvable, arts)
	return arts, fams
}

func classifyArtifact(p string, res *Result, analyzed, targets map[string]bool, byFile map[string][]finding.Finding,
	pythonFileLimit, cfgInvalid bool) ArtifactCoverage {
	a := ArtifactCoverage{Path: p}
	lower := strings.ToLower(p)
	skip := skipReason(byFile[p])

	// Weight formats with bounded header/wire scanners: always prefer the exact
	// per-file outcome recorded by binaryHeaderFindings so coverage never
	// contradicts what actually ran.
	if wo, ok := res.WeightOutcomes[p]; ok {
		a.Status = wo.Status
		a.Format = wo.Format
		a.Reason = wo.Reason
		a.Rules = append([]string(nil), wo.Rules...)
		return a
	}
	if co, ok := res.ContainerOutcomes[p]; ok {
		a.Status, a.Reason = co.Status, co.Reason
		a.Rules = append([]string(nil), co.Rules...)
		if f, note, ok := detectUnsupportedModelFormat(p); ok {
			a.Format, a.RiskNote = f, note
		}
		return a
	}
	if wf := weightFormatName(p); wf != "" {
		a.Format = wf
		if analyzed[p] {
			a.Rules = []string{"weight_headers"}
			if wf == "onnx" {
				a.Status = CovFull
				a.Reason = "ONNX protobuf scanned for external_data references within defined scope"
			} else {
				a.Status = CovHeaderInspected
				a.Reason = "model weight header inspected; tensor payload bytes are not inspected"
			}
			return a
		}
		a.Status = CovNotChecked
		a.Reason = "weight file header was not inspected"
		return a
	}

	switch {
	case analyzed[p] && strings.HasSuffix(lower, ".py"):
		a.Status, a.Reason, a.Rules = CovFull, "static Python pattern rules ran on the full file", []string{"python_patterns"}
	case analyzed[p] && strings.HasSuffix(lower, ".jinja"):
		a.Status, a.Reason, a.Rules = CovFull, "Jinja2 chat template scanned for unsafe constructs within defined scope", []string{"chat_templates"}
	case targets[p] && skip != "":
		a.Status, a.Reason = CovNotChecked, skip
	case targets[p]:
		a.Status, a.Reason = CovNotChecked, "referenced target was not analysed (file limit)"
	case lower == "config.json" && (cfgInvalid || hasRuleForFile(byFile[p], RuleConfigInvalid)):
		a.Status, a.Reason, a.Rules = CovFailed, "config.json could not be parsed", []string{"trust_config"}
	case lower == "config.json" && skip != "":
		a.Status, a.Reason = CovNotChecked, skip
	case lower == "config.json":
		a.Status, a.Reason, a.Rules = CovFull, "trust_remote_code flag and auto_map entries checked", []string{"trust_config"}
	case res.RepoType != hf.RepoDataset && isAuxConfig(lower):
		switch {
		case hasRuleForFile(byFile[p], RuleConfigInvalid):
			a.Status, a.Reason, a.Rules = CovFailed, p+" could not be parsed", []string{"trust_config"}
		case skip != "":
			a.Status, a.Reason = CovNotChecked, skip
		case lower == "tokenizer_config.json":
			a.Status, a.Reason, a.Rules = CovFull, "tokenizer config checked for auto_map and chat_template constructs", []string{"trust_config", "chat_templates"}
		default:
			a.Status, a.Reason, a.Rules = CovFull, "auxiliary config checked for auto_map entries", []string{"trust_config"}
		}
	case lower == "readme.md" && skip != "":
		a.Status, a.Reason = CovNotChecked, skip
	case lower == "readme.md":
		a.Status, a.Reason, a.Rules = CovPartial, "only trust_remote_code mentions are counted; the card is not reviewed", []string{"model_card"}
	case strings.HasSuffix(lower, ".py"):
		a.Status = CovNotChecked
		a.Reason = "Python file not referenced by auto_map; it may still be imported by a referenced file"
		if pythonFileLimit {
			a.Reason = "Python file not analysed (not referenced by auto_map, or cut by the file limit)"
		}
	case strings.HasSuffix(lower, ".jinja") && skip != "":
		a.Status, a.Reason = CovNotChecked, skip
	case strings.HasSuffix(lower, ".jinja"):
		a.Status = CovNotChecked
		a.Reason = "Jinja2 template file was not inspected (nested path, oversized, or skipped by limit)"
	case analyzed[p] && isZipContainerExt(strings.ToLower(path.Ext(p))):
		// Opened by containerFindings: entry metadata and selected members
		// (Keras config.json, MAR manifest, .py/.jinja/.safetensors/.onnx) were
		// read; other member payloads (arrays, pickles, HDF5 weights) were not.
		a.Status = CovPartial
		a.Rules = []string{RuleArchiveNested}
		a.Reason = "ZIP container entry metadata and selected members inspected; other member payloads are not inspected"
		if f, note, ok := detectUnsupportedModelFormat(p); ok {
			a.Format, a.RiskNote = f, note
		}
	default:
		if f, note, ok := detectUnsupportedModelFormat(p); ok {
			a.Status, a.Format, a.RiskNote = CovUnsupported, f, note
			a.Reason = "serialized model format content is not inspected by ModelGate"
		} else {
			a.Status, a.Reason = CovNotChecked, "no ModelGate rule applies to this file type"
		}
	}
	return a
}

func hasRuleForFile(fs []finding.Finding, rule string) bool {
	for _, f := range fs {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

func skipReason(fs []finding.Finding) string {
	for _, f := range fs {
		switch f.Rule {
		case RuleLFS:
			return "stored via Git LFS; content not downloaded"
		case RuleLimit:
			return "exceeds the analysis size limit"
		case RuleAutoMapMiss:
			return "referenced target could not be retrieved"
		}
	}
	return ""
}

func ruleFamilies(res *Result, analyzed, targets map[string]bool, cfgInvalid, pythonFileLimit bool, unresolvable int,
	arts []ArtifactCoverage) []RuleFamilyCoverage {
	hasFile := func(name string) bool {
		for _, a := range arts {
			if strings.EqualFold(a.Path, name) {
				return true
			}
		}
		return false
	}
	var out []RuleFamilyCoverage

	// Python pattern rules over the in-scope targets.
	py := RuleFamilyCoverage{Family: "python_patterns", RuleIDs: pythonRuleIDs, InScope: len(targets) + unresolvable}
	for t := range targets {
		if analyzed[t] {
			py.Checked++
		}
	}
	switch {
	case py.InScope == 0 && pythonFileLimit:
		py.Status, py.Reason = CovUnknown, "file limit reached before targets were listed"
	case py.InScope == 0:
		py.Status, py.Reason = CovNotChecked, "no auto_map target or dataset script in scope"
	case py.Checked == py.InScope && !pythonFileLimit:
		py.Status, py.Reason = CovFull, "all in-scope Python targets analysed"
	case py.Checked == 0:
		py.Status, py.Reason = CovFailed, "no in-scope Python target could be analysed"
	default:
		py.Status, py.Reason = CovPartial, "some in-scope Python targets were not analysed"
	}
	out = append(out, py)

	cfg := RuleFamilyCoverage{Family: "trust_config", RuleIDs: []string{RuleConfigFlag, RuleAutoMap, RuleConfigInvalid, RuleAutoMapBadVal}}
	switch {
	case cfgInvalid:
		cfg.InScope, cfg.Status, cfg.Reason = 1, CovFailed, "config.json present but not parseable"
	case hasFile("config.json"):
		cfg.InScope, cfg.Checked, cfg.Status, cfg.Reason = 1, 1, CovFull, "config.json parsed"
	default:
		cfg.Status, cfg.Reason = CovNotChecked, "no config.json in repository"
	}
	out = append(out, cfg)

	am := RuleFamilyCoverage{Family: "auto_map_resolution", RuleIDs: []string{RuleAutoMapMiss, RuleAutoMapUnsafe, RuleAutoMapRemote},
		InScope: res.Trust.AutoMapCount}
	am.Checked = am.InScope - unresolvable
	for t := range targets {
		if !analyzed[t] {
			am.Checked--
		}
	}
	if am.Checked < 0 {
		am.Checked = 0
	}
	switch {
	case am.InScope == 0:
		am.Status, am.Reason = CovNotChecked, "no auto_map entries"
	case am.Checked >= am.InScope:
		am.Status, am.Reason = CovFull, "every auto_map entry resolved to an analysed file"
	case am.Checked == 0:
		am.Status, am.Reason = CovFailed, "no auto_map entry resolved to an analysed file"
	default:
		am.Status, am.Reason = CovPartial, "some auto_map entries unresolved, remote, or not analysed"
	}
	out = append(out, am)

	card := RuleFamilyCoverage{Family: "model_card", RuleIDs: []string{RuleCardMentions}}
	for _, a := range arts {
		if strings.EqualFold(a.Path, "readme.md") {
			card.InScope = 1
			if a.Status == CovPartial {
				card.Checked, card.Status, card.Reason = 1, CovPartial, "mention count only, no content review"
			} else {
				card.Status, card.Reason = a.Status, a.Reason
			}
		}
	}
	if card.InScope == 0 {
		card.Status, card.Reason = CovNotChecked, "no README.md"
	}
	out = append(out, card)

	tmpl := RuleFamilyCoverage{Family: "chat_templates", RuleIDs: []string{RuleChatTemplateInjection}}
	for _, a := range arts {
		lower := strings.ToLower(a.Path)
		if (res.RepoType != hf.RepoDataset && lower == "tokenizer_config.json") || strings.HasSuffix(lower, ".jinja") {
			tmpl.InScope++
			if a.Status == CovFull {
				tmpl.Checked++
			}
		}
	}
	switch {
	case tmpl.InScope == 0:
		tmpl.Status, tmpl.Reason = CovNotChecked, "no tokenizer_config.json or .jinja chat templates in repository"
	case tmpl.Checked == tmpl.InScope:
		tmpl.Status, tmpl.Reason = CovFull, "all in-scope chat template sources scanned"
	case tmpl.Checked == 0:
		tmpl.Status, tmpl.Reason = CovNotChecked, "chat template sources present but none were inspected"
	default:
		tmpl.Status, tmpl.Reason = CovPartial, "some chat template sources were not inspected"
	}
	out = append(out, tmpl)

	wh := RuleFamilyCoverage{
		Family:  "weight_headers",
		RuleIDs: []string{RuleSafetensorsIntegrity, RuleGGUFHeader, RuleONNXExternalData},
	}
	whFull, whHeader, whPartial, whFailed := 0, 0, 0, 0
	for _, a := range arts {
		if weightFormatName(a.Path) == "" {
			continue
		}
		wh.InScope++
		switch a.Status {
		case CovFull:
			wh.Checked++
			whFull++
		case CovHeaderInspected:
			wh.Checked++
			whHeader++
		case CovPartial:
			whPartial++
		case CovFailed:
			whFailed++
		}
	}
	switch {
	case wh.InScope == 0:
		wh.Status, wh.Reason = CovNotChecked, "no Safetensors, GGUF, or ONNX files in repository"
	case whFull == wh.InScope:
		wh.Status, wh.Reason = CovFull, "all supported weight files inspected within defined scope"
	case whHeader+whFull == wh.InScope:
		wh.Status, wh.Reason = CovHeaderInspected, "all Safetensors/GGUF headers inspected (tensor payloads not inspected)"
	case whFailed == wh.InScope:
		wh.Status, wh.Reason = CovFailed, "weight header inspection failed for every supported weight file"
	case wh.Checked == 0 && whPartial == 0:
		wh.Status, wh.Reason = CovNotChecked, "supported weight files present but none were header-inspected"
	default:
		wh.Status, wh.Reason = CovPartial, "only some supported weight files were header-inspected or exceeded the range cap"
	}
	out = append(out, wh)

	pinf := RuleFamilyCoverage{Family: "revision_pin", RuleIDs: []string{RulePinMismatch, RulePinOK, RulePinMissing}}
	if res.PinnedRevision != "" {
		pinf.InScope, pinf.Checked, pinf.Status, pinf.Reason = 1, 1, CovFull, "revision compared with the pin"
	} else {
		pinf.Status, pinf.Reason = CovNotChecked, "no --pin given"
	}
	out = append(out, pinf)

	arch := RuleFamilyCoverage{Family: "archive_containers", RuleIDs: []string{RuleArchiveNested, RuleKerasConfig}}
	archFailed := 0
	for _, a := range arts {
		co, ok := res.ContainerOutcomes[a.Path]
		if !ok && !isZipContainerExt(strings.ToLower(path.Ext(a.Path))) && !isOpaqueStreamArchivePath(a.Path) {
			continue
		}
		arch.InScope++
		switch {
		case ok && co.metadataComplete:
			arch.Checked++
		case a.Status == CovFailed:
			archFailed++
		}
	}
	switch {
	case arch.InScope == 0:
		arch.Status, arch.Reason = CovNotChecked, "no ZIP containers or stream archives in repository"
	case arch.Checked == arch.InScope:
		arch.Status, arch.Reason = CovFull, "entry metadata of every container was inspected (member payloads other than selected configs and code are not)"
	case archFailed == arch.InScope:
		arch.Status, arch.Reason = CovFailed, "inspection failed for every container"
	case arch.Checked == 0 && archFailed == 0:
		arch.Status, arch.Reason = CovNotChecked, "containers present but none had their entry metadata inspected"
	default:
		arch.Status, arch.Reason = CovPartial, "only some containers had their full entry metadata inspected"
	}
	out = append(out, arch)

	// model_weights counts every file of a format with a known load-time code
	// execution risk whose payload ModelGate did not inspect: unopened pickle,
	// Keras/HDF5, NumPy and GGML files, and opened ZIP containers (.keras, .npz)
	// whose member payloads were not read.
	w := RuleFamilyCoverage{Family: "model_weights", RuleIDs: []string{RuleArtifactFormat}}
	for _, a := range arts {
		if a.Status == CovUnsupported || a.RiskNote != "" {
			w.InScope++
		}
	}
	if w.InScope > 0 {
		w.Status, w.Reason = CovUnsupported, "serialized model files with a load-time code risk present (pickle/keras/numpy/ggml); their payloads are not inspected"
	} else {
		w.Status, w.Reason = CovNotChecked, "no unsupported serialized model files recognised"
	}
	out = append(out, w)
	return out
}

// StatusCounts counts artifacts per coverage state (all states present, zero included).
func StatusCounts(arts []ArtifactCoverage) map[string]int {
	m := make(map[string]int, len(CoverageStates))
	for _, s := range CoverageStates {
		m[s] = 0
	}
	for _, a := range arts {
		m[a.Status]++
	}
	return m
}

func toSet(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}
