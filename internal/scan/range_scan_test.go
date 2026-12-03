package scan

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/hf"
	"github.com/trungminhdo4-glitch/modelgate/internal/testserver"
)

// Byte-range header scanning of Git LFS / oversized weight files.

const coverageTitle = "Model weight headers not scanned"

func rangeRepo(t *testing.T, mode testserver.RangeMode, files ...testserver.File) *testserver.Server {
	t.Helper()
	all := append([]testserver.File{{Path: "config.json", Content: []byte(`{"model_type":"llama"}`)}}, files...)
	return synth(t, testserver.Config{
		ID:        "org/lfs-model",
		RepoType:  hf.RepoModel,
		Current:   fixtureRev,
		Range:     mode,
		Revisions: map[string][]testserver.File{fixtureRev: all},
	})
}

func analyzeRange(t *testing.T, f hf.Fetcher) *Result {
	t.Helper()
	res, err := Analyze(context.Background(), f, Options{RepoID: "org/lfs-model"})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	return res
}

func coverageMsg(t *testing.T, res *Result) string {
	t.Helper()
	var msgs []string
	for _, fd := range res.Findings {
		if fd.Rule == RuleLimit && fd.Title == coverageTitle {
			msgs = append(msgs, fd.Message)
		}
	}
	if len(msgs) > 1 {
		t.Fatalf("expected at most one coverage finding, got %v", msgs)
	}
	if len(msgs) == 0 {
		return ""
	}
	return msgs[0]
}

func wantCoverage(t *testing.T, res *Result, parts ...string) {
	t.Helper()
	msg := coverageMsg(t, res)
	if msg == "" {
		t.Fatalf("missing coverage finding; findings: %+v", res.Findings)
	}
	for _, p := range parts {
		if !strings.Contains(msg, p) {
			t.Errorf("coverage message %q missing %q", msg, p)
		}
	}
}

func hasFinding(res *Result, rule, file string) bool {
	for _, fd := range res.Findings {
		if fd.Rule == rule && strings.HasPrefix(fd.File, file) {
			return true
		}
	}
	return false
}

func analyzedHas(res *Result, file string) bool {
	for _, f := range res.AnalyzedFiles {
		if f == file {
			return true
		}
	}
	return false
}

// assertOnlyRanged fails when any request for a weight file was not a
// /resolve/ byte-range request.
func assertOnlyRanged(t *testing.T, srv *testserver.Server, names ...string) {
	t.Helper()
	paths, ranges := srv.Paths(), srv.Ranges()
	for i, p := range paths {
		for _, n := range names {
			if strings.HasSuffix(p, "/"+n) && (!strings.Contains(p, "/resolve/") || ranges[i] == "") {
				t.Fatalf("%s requested without a byte range: %s (Range %q)", n, p, ranges[i])
			}
		}
	}
}

// ggufWithPadding builds a GGUF whose KV section is followed by pad zero
// bytes standing in for tensor data.
func ggufWithPadding(kvs []ggufKV, pad int) []byte {
	return append(buildGGUF(3, 1, kvs), make([]byte, pad)...)
}

func TestRangeScanHonouredReadsOnlyHeaders(t *testing.T) {
	t.Parallel()
	goodST := buildSafetensors(`{"w":{"dtype":"F32","shape":[2],"data_offsets":[0,8]}}`, 8)
	// Large LFS safetensors: 2 MiB of tensor data behind a valid header.
	bigMeta := `{"w":{"dtype":"U8","shape":[2097152],"data_offsets":[0,2097152]}}`
	bigST := buildSafetensors(bigMeta, 2<<20)
	sstiGGUF := ggufWithPadding([]ggufKV{
		{key: "general.name", vtype: ggufTypeString, raw: ggufStringBytes("demo")},
		{key: "tokenizer.chat_template", vtype: ggufTypeString, raw: ggufStringBytes(`{{ '' | attr('__class__') }}`)},
	}, 3<<20)
	srv := rangeRepo(t, testserver.RangeHonour,
		testserver.File{Path: "model-small-lfs.safetensors", Content: goodST, LFSOID: "lfs01"},
		testserver.File{Path: "model-big.safetensors", Content: bigST, LFSOID: "lfs02"},
		testserver.File{Path: "model-q4.gguf", Content: sstiGGUF, LFSOID: "lfs03"},
	)
	res := analyzeRange(t, fetcher(t, srv))

	if msg := coverageMsg(t, res); msg != "" {
		t.Fatalf("all headers were readable by range; unexpected coverage gap: %s", msg)
	}
	for _, f := range []string{"model-small-lfs.safetensors", "model-big.safetensors", "model-q4.gguf"} {
		if !analyzedHas(res, f) {
			t.Errorf("%s not in analyzed files %v", f, res.AnalyzedFiles)
		}
	}
	if !hasFinding(res, RuleChatTemplateInjection, "model-q4.gguf") {
		t.Errorf("SSTI chat template in LFS GGUF not reported: %+v", res.Findings)
	}
	if hasFinding(res, RuleSafetensorsIntegrity, "model-big.safetensors") {
		t.Errorf("valid large safetensors header reported as defective: %+v", res.Findings)
	}
	assertOnlyRanged(t, srv, "model-small-lfs.safetensors", "model-big.safetensors", "model-q4.gguf")
	// Exactly prefix + JSON header for safetensors; one 1 MiB chunk for GGUF.
	if got, want := srv.BodyBytes("model-big.safetensors"), int64(8+len(bigMeta)); got != want {
		t.Errorf("model-big.safetensors: served %d bytes, want %d", got, want)
	}
	if got := srv.BodyBytes("model-q4.gguf"); got != ggufFirstChunk {
		t.Errorf("model-q4.gguf: served %d bytes, want %d", got, ggufFirstChunk)
	}
}

func TestRangeScanFindsSafetensorsDefects(t *testing.T) {
	t.Parallel()
	// data_offsets point past the end of the real file.
	badOffsets := buildSafetensors(`{"w":{"dtype":"F32","shape":[2],"data_offsets":[0,99999999]}}`, 2<<20)
	// Header length over the 100 MB spec cap: provable from 8 bytes.
	oversized := make([]byte, 2<<20)
	binary.LittleEndian.PutUint64(oversized, 200_000_000)
	srv := rangeRepo(t, testserver.RangeHonour,
		testserver.File{Path: "bad-offsets.safetensors", Content: badOffsets, LFSOID: "lfs01"},
		testserver.File{Path: "oversized.safetensors", Content: oversized, LFSOID: "lfs02"},
	)
	res := analyzeRange(t, fetcher(t, srv))
	for _, f := range []string{"bad-offsets.safetensors", "oversized.safetensors"} {
		if !hasFinding(res, RuleSafetensorsIntegrity, f) {
			t.Errorf("no %s finding for %s: %+v", RuleSafetensorsIntegrity, f, res.Findings)
		}
	}
	if got := srv.BodyBytes("oversized.safetensors"); got != 8 {
		t.Errorf("oversized header: served %d bytes, want only the 8-byte prefix", got)
	}
	if msg := coverageMsg(t, res); msg != "" {
		t.Fatalf("unexpected coverage gap: %s", msg)
	}
}

func TestRangeScanMisbehavingServersFallBackToCoverageNotice(t *testing.T) {
	t.Parallel()
	badST := buildSafetensors(`{"w":{"dtype":"F32","shape":[2],"data_offsets":[0,99999999]}}`, 2<<20)
	badGGUF := ggufWithPadding([]ggufKV{
		{key: "tokenizer.chat_template", vtype: ggufTypeString, raw: ggufStringBytes(`{{ '' | attr('__class__') }}`)},
	}, 2<<20)
	for _, mode := range []testserver.RangeMode{testserver.RangeIgnore, testserver.RangeTruncate, testserver.RangeLieSize, testserver.RangeOverlong} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			srv := rangeRepo(t, mode,
				testserver.File{Path: "w.safetensors", Content: badST, LFSOID: "lfs01"},
				testserver.File{Path: "w.gguf", Content: badGGUF, LFSOID: "lfs02"},
			)
			res := analyzeRange(t, fetcher(t, srv))
			wantCoverage(t, res,
				"2 Safetensors/GGUF/ONNX file(s) were not header-scanned",
				"byte-range read refused or inconsistent: 2",
				"0 were scanned (0 via bounded byte-range reads)")
			if len(res.AnalyzedFiles) != 0 {
				t.Errorf("nothing may count as analyzed, got %v", res.AnalyzedFiles)
			}
			// Unverified bytes never produce findings either way.
			if hasFinding(res, RuleSafetensorsIntegrity, "w.safetensors") || hasFinding(res, RuleChatTemplateInjection, "w.gguf") {
				t.Errorf("findings from an unverified response: %+v", res.Findings)
			}
			assertOnlyRanged(t, srv, "w.safetensors", "w.gguf")
		})
	}
}

func TestRangeScanTreeSizeMismatchFallsBack(t *testing.T) {
	t.Parallel()
	// The tree claims 5 GiB, the server serves (and reports) far less.
	goodST := buildSafetensors(`{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`, 4)
	srv := rangeRepo(t, testserver.RangeHonour,
		testserver.File{Path: "w.safetensors", Content: goodST, Size: 5 << 30, LFSOID: "lfs01"})
	res := analyzeRange(t, fetcher(t, srv))
	wantCoverage(t, res, "refused or inconsistent: 1", "0 were scanned")
}

func TestRangeScanHeaderBeyondCap(t *testing.T) {
	t.Parallel()
	// Safetensors: a legal (<100 MB) header that is larger than the range cap.
	st := make([]byte, MaxRangeHeaderBytes+64)
	binary.LittleEndian.PutUint64(st, uint64(MaxRangeHeaderBytes+1))
	// GGUF: an SSTI template first, then 17 x 1 MiB string values, so the
	// KV section runs past the 16 MiB cap.
	kvs := []ggufKV{{key: "tokenizer.chat_template", vtype: ggufTypeString, raw: ggufStringBytes(`{{ '' | attr('__class__') }}`)}}
	filler := ggufStringBytes(string(bytes.Repeat([]byte{'a'}, maxGGUFStringBytes)))
	for i := 0; i < 17; i++ {
		kvs = append(kvs, ggufKV{key: "general.filler", vtype: ggufTypeString, raw: filler})
	}
	g := buildGGUF(3, 1, kvs)
	srv := rangeRepo(t, testserver.RangeHonour,
		testserver.File{Path: "big-header.safetensors", Content: st, LFSOID: "lfs01"},
		testserver.File{Path: "big-kv.gguf", Content: g, LFSOID: "lfs02"},
	)
	res := analyzeRange(t, fetcher(t, srv))
	wantCoverage(t, res,
		"2 Safetensors/GGUF/ONNX file(s) were not header-scanned or only partly",
		"header beyond 16777216-byte range cap: 2",
		"0 were scanned")
	// The finding raised inside the covered prefix still stands.
	if !hasFinding(res, RuleChatTemplateInjection, "big-kv.gguf") {
		t.Errorf("SSTI in the covered GGUF prefix was dropped: %+v", res.Findings)
	}
	// The cap is not a file defect: no truncation finding.
	for _, fd := range res.Findings {
		if strings.HasPrefix(fd.Title, "Truncated") || strings.HasPrefix(fd.Title, "Incomplete") {
			t.Errorf("range cap reported as a file defect: %+v", fd)
		}
	}
	if got := srv.BodyBytes("big-kv.gguf"); got != MaxRangeHeaderBytes {
		t.Errorf("big-kv.gguf: served %d bytes, want exactly the %d-byte cap", got, MaxRangeHeaderBytes)
	}
	if got := srv.BodyBytes("big-header.safetensors"); got != 8 {
		t.Errorf("big-header.safetensors: served %d bytes, want the 8-byte prefix only", got)
	}
}

func TestRangeScanBudgetBoundsTotalBytes(t *testing.T) {
	t.Parallel()
	// Five GGUFs whose KV sections each exhaust the 16 MiB cap share one
	// 64 MiB budget: four are read to the cap, the fifth is not read at all.
	filler := ggufStringBytes(string(bytes.Repeat([]byte{'a'}, maxGGUFStringBytes)))
	var kvs []ggufKV
	for i := 0; i < 17; i++ {
		kvs = append(kvs, ggufKV{key: "general.filler", vtype: ggufTypeString, raw: filler})
	}
	g := buildGGUF(3, 1, kvs) // shared backing array
	var files []testserver.File
	for _, n := range []string{"a.gguf", "b.gguf", "c.gguf", "d.gguf", "e.gguf"} {
		files = append(files, testserver.File{Path: n, Content: g, LFSOID: "lfs-" + n})
	}
	srv := rangeRepo(t, testserver.RangeHonour, files...)
	res := analyzeRange(t, fetcher(t, srv))
	wantCoverage(t, res, "header beyond 16777216-byte range cap: 4", "67108864-byte range budget exhausted: 1")
	if got := srv.BodyBytes(".gguf"); got > maxRangeBudgetBytes {
		t.Fatalf("served %d bytes, over the %d-byte budget", got, maxRangeBudgetBytes)
	}
	if got := srv.BodyBytes("e.gguf"); got != 0 {
		t.Errorf("e.gguf read after the budget ran out (%d bytes)", got)
	}
}

func TestRangeScanLargeONNXStaysUnscanned(t *testing.T) {
	t.Parallel()
	onnx := append(buildONNXModelWithInitializer("w", "../../etc/passwd"), make([]byte, 2<<20)...)
	srv := rangeRepo(t, testserver.RangeHonour,
		testserver.File{Path: "model.onnx", Content: onnx, LFSOID: "lfs01"})
	res := analyzeRange(t, fetcher(t, srv))
	wantCoverage(t, res, "large ONNX without a bounded header: 1", "0 were scanned")
	for _, p := range srv.Paths() {
		if strings.HasSuffix(p, "model.onnx") {
			t.Fatalf("large ONNX must not be fetched at all: %s", p)
		}
	}
}

// plainFetcher hides RawRange, like a fetcher without byte-range support.
type plainFetcher struct{ hf.Fetcher }

func TestRangeScanWithoutRangeFetcherKeepsOldBehaviour(t *testing.T) {
	t.Parallel()
	goodST := buildSafetensors(`{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`, 4)
	srv := rangeRepo(t, testserver.RangeHonour,
		testserver.File{Path: "lfs.safetensors", Content: goodST, LFSOID: "lfs01"},
		testserver.File{Path: "huge.gguf", Content: goodST, Size: 5 << 30},
	)
	res := analyzeRange(t, plainFetcher{fetcher(t, srv)})
	wantCoverage(t, res, "Git LFS: 1", "-byte limit: 1", "0 were scanned (0 via bounded byte-range reads)")
	for _, p := range srv.Paths() {
		if strings.Contains(p, "lfs.safetensors") || strings.Contains(p, "huge.gguf") {
			t.Fatalf("weights requested without range support: %s", p)
		}
	}
}

func TestScanGGUFHeaderPrefixDistinguishesCapFromDefect(t *testing.T) {
	t.Parallel()
	full := buildGGUF(3, 1, []ggufKV{
		{key: "general.name", vtype: ggufTypeString, raw: ggufStringBytes("demo-model")},
	})
	cut := full[:len(full)-3]
	if fs := ScanGGUFHeader("x.gguf", cut); len(fs) != 1 || !strings.HasPrefix(fs[0].Title, "Truncated") {
		t.Fatalf("whole-file scan of a cut file must report truncation, got %+v", fs)
	}
	fs, incomplete := ScanGGUFHeaderPrefix("x.gguf", cut)
	if !incomplete || len(fs) != 0 {
		t.Fatalf("prefix scan: want incomplete with no findings, got %v %+v", incomplete, fs)
	}
	fs, incomplete = ScanGGUFHeaderPrefix("x.gguf", full)
	if incomplete || len(fs) != 0 {
		t.Fatalf("complete prefix: got %v %+v", incomplete, fs)
	}
	// A real defect inside the prefix is still a finding.
	bad := append([]byte(nil), full...)
	copy(bad, "GGUX")
	if fs, _ := ScanGGUFHeaderPrefix("x.gguf", bad); len(fs) != 1 || fs[0].Severity != finding.SeverityMedium {
		t.Fatalf("bad magic in prefix: %+v", fs)
	}
}

func TestRangeScanGGUFChunksDoubleToFitKV(t *testing.T) {
	t.Parallel()
	// A ~5 MiB KV section (like a large tokenizer vocab) followed by tensor
	// data: reads of 1, 1, 2 and 4 MiB cover it, 8 MiB in total.
	filler := ggufStringBytes(string(bytes.Repeat([]byte{'a'}, maxGGUFStringBytes)))
	var kvs []ggufKV
	for i := 0; i < 5; i++ {
		kvs = append(kvs, ggufKV{key: "tokenizer.ggml.filler", vtype: ggufTypeString, raw: filler})
	}
	g := ggufWithPadding(kvs, 12<<20)
	srv := rangeRepo(t, testserver.RangeHonour, testserver.File{Path: "vocab.gguf", Content: g, LFSOID: "lfs01"})
	res := analyzeRange(t, fetcher(t, srv))
	if msg := coverageMsg(t, res); msg != "" {
		t.Fatalf("unexpected coverage gap: %s", msg)
	}
	if !analyzedHas(res, "vocab.gguf") {
		t.Fatalf("vocab.gguf not analyzed: %v", res.AnalyzedFiles)
	}
	if got := srv.BodyBytes("vocab.gguf"); got != 8<<20 {
		t.Errorf("served %d bytes, want %d", got, 8<<20)
	}
	var want []string
	for _, r := range [][2]int{{0, 1}, {1, 2}, {2, 4}, {4, 8}} {
		want = append(want, fmt.Sprintf("bytes=%d-%d", r[0]<<20, r[1]<<20-1))
	}
	var got []string
	for i, p := range srv.Paths() {
		if strings.HasSuffix(p, "vocab.gguf") {
			got = append(got, srv.Ranges()[i])
		}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("range requests %v, want %v", got, want)
	}
}
