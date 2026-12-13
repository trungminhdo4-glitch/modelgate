package scan

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/hf"
	"github.com/trungminhdo4-glitch/modelgate/internal/testserver"
)

func artByPath(arts []ArtifactCoverage) map[string]ArtifactCoverage {
	m := map[string]ArtifactCoverage{}
	for _, a := range arts {
		m[a.Path] = a
	}
	return m
}

func famByName(fs []RuleFamilyCoverage) map[string]RuleFamilyCoverage {
	m := map[string]RuleFamilyCoverage{}
	for _, f := range fs {
		m[f.Family] = f
	}
	return m
}

// TestArtifactCoverageAllSixStates verifies all 6 coverage/analysis states
// explicitly: not_checked (uninspected), header_inspected, partial, full
// (within defined scope), unsupported, and failed — with zero contradictions
// between bounded weight-header scanning and per-artifact status.
func TestArtifactCoverageAllSixStates(t *testing.T) {
	res := &Result{
		RepoType: hf.RepoModel,
		Tree: []hf.TreeEntry{
			{Type: "directory", Path: "sub"},
			{Type: "file", Path: "config.json"},
			{Type: "file", Path: "tokenizer_config.json"},
			{Type: "file", Path: "README.md"},
			{Type: "file", Path: "modeling.py"},
			{Type: "file", Path: "big.py"},
			{Type: "file", Path: "helper.py"},
			{Type: "file", Path: "chat_template.jinja"},
			{Type: "file", Path: "pytorch_model.bin"},
			{Type: "file", Path: "keras_model.h5"},
			{Type: "file", Path: "model.safetensors"},
			{Type: "file", Path: "huge.gguf"},
			{Type: "file", Path: "broken.gguf"},
			{Type: "file", Path: "small.onnx"},
			{Type: "file", Path: "large.onnx"},
			{Type: "file", Path: "tokenizer.json"},
		},
		AnalyzedFiles:  []string{"modeling.py", "chat_template.jinja", "model.safetensors", "small.onnx"},
		AutoMapTargets: []string{"modeling.py", "big.py", "gone.py"},
		Trust:          TrustAssessment{AutoMapCount: 3},
		WeightOutcomes: map[string]WeightOutcome{
			"model.safetensors": {
				Status: CovHeaderInspected,
				Format: "safetensors",
				Reason: "Safetensors header inspected via bounded byte-range read; tensor payload bytes are not inspected",
				Rules:  []string{"weight_headers"},
			},
			"huge.gguf": {
				Status: CovPartial,
				Format: "gguf",
				Reason: "weight header exceeded the bounded byte-range cap; only the verified prefix was inspected",
				Rules:  []string{"weight_headers"},
			},
			"broken.gguf": {
				Status: CovFailed,
				Format: "gguf",
				Reason: "bounded byte-range header read failed (refused, truncated, or size mismatch)",
			},
			"small.onnx": {
				Status: CovFull,
				Format: "onnx",
				Reason: "ONNX protobuf scanned for external_data references within defined scope",
				Rules:  []string{"weight_headers"},
			},
			"large.onnx": {
				Status: CovNotChecked,
				Format: "onnx",
				Reason: "large ONNX protobuf has no bounded header for byte-range inspection",
			},
		},
		Findings: []finding.Finding{
			{Rule: RuleLimit, File: "big.py"},
			{Rule: RuleAutoMapMiss, File: "gone.py"},
		},
	}
	cov := ComputeCoverage(res)
	a := artByPath(cov.Artifacts)

	want := map[string]string{
		// Fully inspected within defined scope
		"config.json":           CovFull,
		"tokenizer_config.json": CovFull,
		"modeling.py":           CovFull,
		"chat_template.jinja":   CovFull,
		"small.onnx":            CovFull,
		// Header inspected (bounded header/metadata only; tensor payload uninspected)
		"model.safetensors": CovHeaderInspected,
		// Partially inspected
		"README.md": CovPartial,
		"huge.gguf": CovPartial,
		// Not inspected (uninspected)
		"big.py":         CovNotChecked,
		"helper.py":      CovNotChecked,
		"large.onnx":     CovNotChecked,
		"tokenizer.json": CovNotChecked,
		// Unsupported format
		"pytorch_model.bin": CovUnsupported,
		"keras_model.h5":    CovUnsupported,
		// Failed analysis
		"gone.py":     CovFailed,
		"broken.gguf": CovFailed,
	}
	for p, s := range want {
		if a[p].Status != s {
			t.Errorf("%s: status %q, want %q (%s)", p, a[p].Status, s, a[p].Reason)
		}
	}
	if _, ok := a["sub"]; ok {
		t.Error("directories must not appear as artifacts")
	}
	if a["pytorch_model.bin"].Format != "pickle-family" || a["keras_model.h5"].Format != "keras/hdf5" {
		t.Errorf("unsupported formats: %+v %+v", a["pytorch_model.bin"], a["keras_model.h5"])
	}
	if a["model.safetensors"].Format != "safetensors" || a["model.safetensors"].Status == CovUnsupported {
		t.Errorf("header-inspected safetensors must not be unsupported: %+v", a["model.safetensors"])
	}
	if cov.UnsupportedArtifacts != 2 || cov.StatusCounts[CovUnsupported] != 2 {
		t.Errorf("unsupported count %d / %v", cov.UnsupportedArtifacts, cov.StatusCounts)
	}
	if cov.StatusCounts[CovHeaderInspected] != 1 || cov.StatusCounts[CovPartial] != 2 ||
		cov.StatusCounts[CovFull] != 5 || cov.StatusCounts[CovNotChecked] != 4 || cov.StatusCounts[CovFailed] != 2 {
		t.Errorf("unexpected status counts: %v", cov.StatusCounts)
	}
	sum := 0
	for _, s := range CoverageStates {
		sum += cov.StatusCounts[s]
	}
	if sum != len(cov.Artifacts) {
		t.Errorf("status counts %v do not add up to %d", cov.StatusCounts, len(cov.Artifacts))
	}
	f := famByName(cov.RuleFamilies)
	if f["python_patterns"].Status != CovPartial || f["python_patterns"].Checked != 1 || f["python_patterns"].InScope != 3 {
		t.Errorf("python_patterns: %+v", f["python_patterns"])
	}
	if f["weight_headers"].Status != CovPartial || f["weight_headers"].Checked != 2 || f["weight_headers"].InScope != 5 {
		t.Errorf("weight_headers: %+v", f["weight_headers"])
	}
	if f["model_weights"].Status != CovUnsupported || f["revision_pin"].Status != CovNotChecked {
		t.Errorf("families: %+v %+v", f["model_weights"], f["revision_pin"])
	}
	if f["trust_config"].Status != CovFull || f["model_card"].Status != CovPartial || f["chat_templates"].Status != CovFull {
		t.Errorf("families: %+v %+v %+v", f["trust_config"], f["model_card"], f["chat_templates"])
	}
	if cov.Scope == "" {
		t.Error("scope statement missing")
	}
}

// TestEndToEndAnalyzeCoverageSixStates runs a real Analyze() against testserver
// to verify all 6 coverage states flow end-to-end without contradiction.
func TestEndToEndAnalyzeCoverageSixStates(t *testing.T) {
	// 1. Valid minimal safetensors file (served via LFS byte-range -> header_inspected).
	stHeader := []byte(`{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`)
	var stBuf bytes.Buffer
	_ = binary.Write(&stBuf, binary.LittleEndian, uint64(len(stHeader)))
	stBuf.Write(stHeader)
	stBuf.Write([]byte{0, 0, 0, 0})

	// 2. Oversized safetensors header > MaxRangeHeaderBytes (16 MiB) -> partial (only 8-byte prefix inspected).
	overCapST := make([]byte, MaxRangeHeaderBytes+64)
	binary.LittleEndian.PutUint64(overCapST, uint64(MaxRangeHeaderBytes+1))

	// 3. Minimal small ONNX file (no external_data -> full within defined scope).
	smallONNX := []byte{0x08, 0x07}

	// 4. Large LFS ONNX file (no bounded header -> not_checked).
	largeONNX := []byte{0x08, 0x07}

	srv := synth(t, testserver.Config{
		ID:       "org/six-states",
		RepoType: hf.RepoModel,
		Current:  fixtureRev,
		Range:    testserver.RangeHonour,
		Revisions: map[string][]testserver.File{
			fixtureRev: {
				{Path: "config.json", Content: []byte(`{"model_type":"custom","auto_map":{"AutoModel":"modeling.CustomModel","AutoConfig":"missing_mod.Cfg"}}`)},
				{Path: "README.md", Content: []byte("# Demo model\n")},
				{Path: "modeling.py", Content: []byte("class CustomModel:\n    pass\n")},
				{Path: "unreferenced.py", Content: []byte("x = 1\n")},
				{Path: "pytorch_model.bin", Content: []byte("fake-pickle-bytes")},
				{Path: "model.safetensors", Content: stBuf.Bytes(), LFSOID: "lfs-st-01"},
				{Path: "overcap.safetensors", Content: overCapST, LFSOID: "lfs-st-02"},
				{Path: "small.onnx", Content: smallONNX},
				{Path: "large.onnx", Content: largeONNX, LFSOID: "lfs-onnx-01", Size: 50 << 20},
			},
		},
	})
	res, err := Analyze(t.Context(), fetcher(t, srv), Options{RepoID: "org/six-states"})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}

	a := artByPath(res.Coverage.Artifacts)
	checks := map[string]string{
		"config.json":         CovFull,            // fully inspected within defined scope
		"modeling.py":         CovFull,            // fully inspected within defined scope
		"small.onnx":          CovFull,            // fully inspected within defined scope
		"model.safetensors":   CovHeaderInspected, // header inspected via bounded byte-range
		"README.md":           CovPartial,         // partially inspected (mention count only)
		"overcap.safetensors": CovPartial,         // partially inspected (header exceeded range cap)
		"unreferenced.py":     CovNotChecked,      // not inspected (outside auto_map)
		"large.onnx":          CovNotChecked,      // not inspected (large ONNX has no bounded header)
		"pytorch_model.bin":   CovUnsupported,     // unsupported format (pickle-family)
		"missing_mod.py":      CovFailed,          // failed analysis (missing auto_map target)
	}
	for p, want := range checks {
		got, ok := a[p]
		if !ok {
			t.Errorf("artifact %q missing from coverage", p)
			continue
		}
		if got.Status != want {
			t.Errorf("artifact %q: status=%q, want %q (reason=%q)", p, got.Status, want, got.Reason)
		}
	}
	if res.Coverage.PythonFilesAnalyzed != 1 {
		t.Errorf("PythonFilesAnalyzed = %d, want 1 (must not count weights)", res.Coverage.PythonFilesAnalyzed)
	}

	// Verify failed byte-range read produces CovFailed for the weight artifact.
	srvFail := rangeRepo(t, testserver.RangeIgnore, testserver.File{
		Path: "refused.safetensors", Content: stBuf.Bytes(), LFSOID: "lfs-fail-01",
	})
	resFail := analyzeRange(t, fetcher(t, srvFail))
	if got := artByPath(resFail.Coverage.Artifacts)["refused.safetensors"]; got.Status != CovFailed {
		t.Errorf("refused byte-range safetensors: got status %q (%s), want %q", got.Status, got.Reason, CovFailed)
	}
}

// A complete scan of the supported scope stays complete even when unsupported
// weights are present or safetensors headers were range-scanned: incomplete
// coverage of unsupported formats does not invalidate supported checks.
func TestCompleteIsScopedNotSafety(t *testing.T) {
	res := &Result{
		Tree: []hf.TreeEntry{
			{Type: "file", Path: "config.json"},
			{Type: "file", Path: "modeling.py"},
			{Type: "file", Path: "model.safetensors"},
			{Type: "file", Path: "w.pkl"},
		},
		AnalyzedFiles:  []string{"modeling.py", "model.safetensors"},
		AutoMapTargets: []string{"modeling.py"},
		Trust:          TrustAssessment{AutoMapCount: 1},
		PinnedRevision: "abc",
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
		t.Fatalf("supported scope complete, got %v", cov.UnverifiedReasons)
	}
	if cov.UnsupportedArtifacts != 1 {
		t.Fatalf("pickle file must be counted unsupported: %+v", cov.Artifacts)
	}
	f := famByName(cov.RuleFamilies)
	for _, n := range []string{"python_patterns", "trust_config", "auto_map_resolution", "revision_pin"} {
		if f[n].Status != CovFull {
			t.Errorf("%s: %+v", n, f[n])
		}
	}
	if f["weight_headers"].Status != CovHeaderInspected {
		t.Errorf("weight_headers: %+v", f["weight_headers"])
	}
}

func TestInvalidConfigAndUnknown(t *testing.T) {
	res := &Result{
		Tree:     []hf.TreeEntry{{Type: "file", Path: "config.json"}},
		Findings: []finding.Finding{{Rule: RuleConfigInvalid, File: "config.json"}, {Rule: RuleLimit, Title: "Analysis file limit reached"}},
	}
	cov := ComputeCoverage(res)
	if a := artByPath(cov.Artifacts)["config.json"]; a.Status != CovFailed {
		t.Errorf("config.json: %+v", a)
	}
	f := famByName(cov.RuleFamilies)
	if f["trust_config"].Status != CovFailed || f["python_patterns"].Status != CovUnknown {
		t.Errorf("families: %+v %+v", f["trust_config"], f["python_patterns"])
	}
}

func TestNilResult(t *testing.T) {
	a, f := ComputeArtifactCoverage(nil)
	if a != nil || f != nil {
		t.Fatal("nil result must give nil coverage")
	}
}

// A ZIP-backed container that the container scanner actually opened must not be
// reported as "content is not inspected" (it was, in part) nor as "full" (only
// entry metadata and selected members are read). One that was not opened keeps
// its unsupported / not_checked status.
func TestInspectedZipContainersArePartialNotUnsupported(t *testing.T) {
	res := &Result{
		Tree: []hf.TreeEntry{
			{Type: "file", Path: "model.keras"},
			{Type: "file", Path: "arrays.npz"},
			{Type: "file", Path: "bundle.zip"},
			{Type: "file", Path: "big.keras"},
		},
		AnalyzedFiles: []string{"model.keras", "arrays.npz", "bundle.zip"},
	}
	arts := artByPath(ComputeCoverage(res).Artifacts)
	for _, p := range []string{"model.keras", "arrays.npz", "bundle.zip"} {
		if arts[p].Status != CovPartial {
			t.Errorf("%s: want partial, got %+v", p, arts[p])
		}
	}
	if arts["big.keras"].Status != CovUnsupported {
		t.Errorf("big.keras (not opened): want unsupported, got %+v", arts["big.keras"])
	}
}

// The archive coverage notice (MG-LIMIT-001, File "") is not the Python file
// limit: it must not degrade python_patterns, and its unverified reason must
// name what was actually incomplete.
func TestContainerNoticeDoesNotFlipPythonLimit(t *testing.T) {
	res := &Result{
		Tree: []hf.TreeEntry{
			{Type: "file", Path: "config.json"},
			{Type: "file", Path: "modeling.py"},
			{Type: "file", Path: "weights.tar.gz"},
		},
		AnalyzedFiles:  []string{"modeling.py"},
		AutoMapTargets: []string{"modeling.py"},
		Trust:          TrustAssessment{AutoMapCount: 1},
		Findings: []finding.Finding{
			{Rule: RuleLimit, Severity: finding.SeverityInfo, Title: containerNoticeTitle},
		},
	}
	cov := ComputeCoverage(res)
	fams := famByName(cov.RuleFamilies)
	if fams["python_patterns"].Status != CovFull {
		t.Errorf("container notice flipped python_patterns: %+v", fams["python_patterns"])
	}
	for _, r := range cov.UnverifiedReasons {
		if r == "file_limit_reached" {
			t.Errorf("container notice reported as file_limit_reached: %v", cov.UnverifiedReasons)
		}
	}
	if !contains(cov.UnverifiedReasons, "containers_not_fully_inspected") {
		t.Errorf("want containers_not_fully_inspected in %v", cov.UnverifiedReasons)
	}
	if cov.Complete {
		t.Error("Complete must stay false when containers were not fully inspected")
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// Per-file and per-rule coverage of ZIP containers and stream archives must
// follow what containerFindings actually did, and an opened container whose
// member payloads can hold pickles keeps its risk class in model_weights.
func TestContainerCoverageFollowsScanOutcome(t *testing.T) {
	npz := buildZipBytes(t, map[string][]byte{"arr_0.npy": []byte("\x93NUMPY\x01\x00v\x00{'descr': '<f4', 'fortran_order': False, 'shape': (1,), }")})
	srv := rangeRepo(t, testserver.RangeIgnore,
		testserver.File{Path: "arrays.npz", Content: npz},
		testserver.File{Path: "weights.tar.gz", Content: []byte("not-really-a-tarball")},
		testserver.File{Path: "bundle.zip", Content: npz, LFSOID: "lfs-zip-01", Size: 64 << 20},
	)
	res := analyzeRange(t, fetcher(t, srv))
	a := artByPath(res.Coverage.Artifacts)

	if got := a["arrays.npz"]; got.Status != CovPartial || got.Format != "numpy" || got.RiskNote == "" {
		t.Errorf("arrays.npz: want partial numpy with risk note, got %+v", got)
	}
	if got := a["weights.tar.gz"]; got.Status != CovNotChecked || !strings.Contains(got.Reason, "stream archive") {
		t.Errorf("weights.tar.gz: want not_checked stream archive, got %+v", got)
	}
	if got := a["bundle.zip"]; got.Status != CovFailed || strings.Contains(got.Reason, "no ModelGate rule applies") {
		t.Errorf("bundle.zip (range refused): want failed, got %+v", got)
	}

	fams := famByName(res.Coverage.RuleFamilies)
	arch, ok := fams["archive_containers"]
	if !ok {
		t.Fatalf("archive_containers family missing: %+v", res.Coverage.RuleFamilies)
	}
	if arch.InScope != 3 || arch.Checked != 1 || arch.Status != CovPartial {
		t.Errorf("archive_containers: want in_scope=3 checked=1 partial, got %+v", arch)
	}
	if mw := fams["model_weights"]; mw.Status != CovUnsupported || mw.InScope < 1 {
		t.Errorf("model_weights must keep the opened .npz risk class, got %+v", mw)
	}
	if fams["python_patterns"].Status == CovUnknown {
		t.Errorf("python_patterns flipped to unknown by the container notice: %+v", fams["python_patterns"])
	}
}

// P25: a small container that cannot be parsed as a ZIP was never inspected.
// It must not be reported as "entry metadata inspected" or counted as checked
// in archive_containers, and the scan must not be complete. Before the fix a
// lone malformed .zip yielded archive_containers full (1/1) and complete=true.
func TestMalformedSmallZipIsFailedNotInspected(t *testing.T) {
	srv := rangeRepo(t, testserver.RangeIgnore,
		testserver.File{Path: "config.json", Content: []byte(`{"model_type":"demo"}`)},
		testserver.File{Path: "bundle.zip", Content: []byte("not really a zip\n")},
	)
	res := analyzeRange(t, fetcher(t, srv))
	a := artByPath(res.Coverage.Artifacts)
	if got := a["bundle.zip"]; got.Status != CovFailed || strings.Contains(got.Reason, "metadata and selected members inspected") {
		t.Errorf("bundle.zip (not a ZIP): want failed, got %+v", got)
	}
	arch := famByName(res.Coverage.RuleFamilies)["archive_containers"]
	if arch.Checked != 0 || arch.Status != CovFailed {
		t.Errorf("archive_containers: want failed with checked=0, got %+v", arch)
	}
	if res.Coverage.Complete {
		t.Errorf("Complete must be false when a container could not be parsed: %+v", res.Coverage.UnverifiedReasons)
	}
	found := false
	for _, f := range res.Findings {
		if f.Rule == RuleArchiveNested && f.File == "bundle.zip" {
			found = true
		}
	}
	if !found {
		t.Error("the MG-ARCHIVE-001 finding for the malformed container must stay")
	}
}
