package scan

import (
	"bytes"
	"context"
	"encoding/binary"
	"math"
	"strings"
	"testing"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/hf"
	"github.com/trungminhdo4-glitch/modelgate/internal/testserver"
)

// --- Synthetic tiny fixture builders (<2KB each) ---

func buildSafetensors(metaJSON string, dataLen int) []byte {
	var buf bytes.Buffer
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(metaJSON)))
	buf.Write(lenBuf[:])
	buf.WriteString(metaJSON)
	if dataLen > 0 {
		buf.Write(make([]byte, dataLen))
	}
	return buf.Bytes()
}

type ggufKV struct {
	key   string
	vtype uint32
	raw   []byte
}

func ggufStringBytes(s string) []byte {
	var b bytes.Buffer
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], uint64(len(s)))
	b.Write(n[:])
	b.WriteString(s)
	return b.Bytes()
}

func ggufUint32Bytes(v uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return b[:]
}

func ggufScalarArrayBytes(elemType uint32, elems ...[]byte) []byte {
	var b bytes.Buffer
	b.Write(ggufUint32Bytes(elemType))
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], uint64(len(elems)))
	b.Write(n[:])
	for _, e := range elems {
		b.Write(e)
	}
	return b.Bytes()
}

func buildGGUF(version uint32, tensorCount uint64, kvs []ggufKV) []byte {
	var b bytes.Buffer
	b.WriteString("GGUF")
	b.Write(ggufUint32Bytes(version))
	var u [8]byte
	binary.LittleEndian.PutUint64(u[:], tensorCount)
	b.Write(u[:])
	binary.LittleEndian.PutUint64(u[:], uint64(len(kvs)))
	b.Write(u[:])
	for _, kv := range kvs {
		b.Write(ggufStringBytes(kv.key))
		b.Write(ggufUint32Bytes(kv.vtype))
		b.Write(kv.raw)
	}
	return b.Bytes()
}

func pbAppendVarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func pbBytesField(fieldNum uint64, payload []byte) []byte {
	var out []byte
	out = pbAppendVarint(out, (fieldNum<<3)|pbWireBytes)
	out = pbAppendVarint(out, uint64(len(payload)))
	return append(out, payload...)
}

func pbVarintField(fieldNum uint64, v uint64) []byte {
	var out []byte
	out = pbAppendVarint(out, (fieldNum<<3)|pbWireVarint)
	return pbAppendVarint(out, v)
}

func buildONNXStringEntry(k, v string) []byte {
	var out []byte
	out = append(out, pbBytesField(onnxEntryFieldKey, []byte(k))...)
	out = append(out, pbBytesField(onnxEntryFieldValue, []byte(v))...)
	return out
}

func buildONNXTensor(name, extLocation string) []byte {
	var out []byte
	if name != "" {
		out = append(out, pbBytesField(onnxTensorFieldName, []byte(name))...)
	}
	if extLocation != "" {
		out = append(out, pbBytesField(onnxTensorFieldExternalData, buildONNXStringEntry("location", extLocation))...)
		out = append(out, pbVarintField(14, 1)...) // data_location = EXTERNAL
	}
	return out
}

func buildONNXModelWithInitializer(tensorName, extLocation string) []byte {
	tensor := buildONNXTensor(tensorName, extLocation)
	graph := pbBytesField(onnxGraphFieldInitializer, tensor)
	var model []byte
	model = append(model, pbVarintField(1, 9)...) // ir_version = 9
	model = append(model, pbBytesField(onnxModelFieldGraph, graph)...)
	return model
}

// --- Safetensors unit tests ---

func TestScanSafetensorsHeaderBenign(t *testing.T) {
	t.Parallel()
	meta := `{"__metadata__":{"format":"pt"},"w1":{"dtype":"F32","shape":[2],"data_offsets":[0,8]},"w2":{"dtype":"F32","shape":[2],"data_offsets":[8,16]}}`
	raw := buildSafetensors(meta, 16)
	if got := ScanSafetensorsHeader("model.safetensors", raw, int64(len(raw))); len(got) != 0 {
		t.Fatalf("expected 0 findings for benign safetensors, got %+v", got)
	}
}

func TestScanSafetensorsHeaderAnomalies(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		raw       []byte
		totalSize int64
		wantSev   finding.Severity
	}{
		{
			name:      "truncated_prefix",
			raw:       []byte{1, 2, 3},
			totalSize: 3,
			wantSev:   finding.SeverityMedium,
		},
		{
			name:      "zero_header_len",
			raw:       make([]byte, 8),
			totalSize: 8,
			wantSev:   finding.SeverityMedium,
		},
		{
			name: "oversized_header_overflow",
			raw: func() []byte {
				var b [16]byte
				binary.LittleEndian.PutUint64(b[:8], math.MaxUint64)
				return b[:]
			}(),
			totalSize: 16,
			wantSev:   finding.SeverityHigh,
		},
		{
			name: "header_exceeds_file_size",
			raw: func() []byte {
				var b [16]byte
				binary.LittleEndian.PutUint64(b[:8], 1024)
				return b[:]
			}(),
			totalSize: 16,
			wantSev:   finding.SeverityHigh,
		},
		{
			name:      "malformed_json",
			raw:       buildSafetensors("{not-valid-json", 0),
			totalSize: int64(8 + len("{not-valid-json")),
			wantSev:   finding.SeverityMedium,
		},
		{
			name:      "negative_offset",
			raw:       buildSafetensors(`{"w":{"dtype":"F32","shape":[1],"data_offsets":[-4,4]}}`, 8),
			totalSize: int64(8 + len(`{"w":{"dtype":"F32","shape":[1],"data_offsets":[-4,4]}}`) + 8),
			wantSev:   finding.SeverityHigh,
		},
		{
			name:      "inverted_offsets",
			raw:       buildSafetensors(`{"w":{"dtype":"F32","shape":[1],"data_offsets":[8,4]}}`, 8),
			totalSize: int64(8 + len(`{"w":{"dtype":"F32","shape":[1],"data_offsets":[8,4]}}`) + 8),
			wantSev:   finding.SeverityHigh,
		},
		{
			name:      "offset_exceeds_file_size",
			raw:       buildSafetensors(`{"w":{"dtype":"F32","shape":[4],"data_offsets":[0,64]}}`, 8),
			totalSize: int64(8 + len(`{"w":{"dtype":"F32","shape":[4],"data_offsets":[0,64]}}`) + 8),
			wantSev:   finding.SeverityHigh,
		},
		{
			name:      "overlapping_offsets",
			raw:       buildSafetensors(`{"a":{"dtype":"F32","shape":[2],"data_offsets":[0,8]},"b":{"dtype":"F32","shape":[2],"data_offsets":[4,12]}}`, 16),
			totalSize: int64(8 + len(`{"a":{"dtype":"F32","shape":[2],"data_offsets":[0,8]},"b":{"dtype":"F32","shape":[2],"data_offsets":[4,12]}}`) + 16),
			wantSev:   finding.SeverityHigh,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanSafetensorsHeader("bad.safetensors", tc.raw, tc.totalSize)
			if len(got) != 1 {
				t.Fatalf("expected 1 finding, got %d (%+v)", len(got), got)
			}
			if got[0].Rule != RuleSafetensorsIntegrity {
				t.Errorf("rule = %q, want %q", got[0].Rule, RuleSafetensorsIntegrity)
			}
			if got[0].Severity != tc.wantSev {
				t.Errorf("severity = %q, want %q", got[0].Severity, tc.wantSev)
			}
		})
	}
}

// --- GGUF unit tests ---

func TestScanGGUFHeaderBenign(t *testing.T) {
	t.Parallel()
	raw := buildGGUF(3, 2, []ggufKV{
		{key: "general.architecture", vtype: ggufTypeString, raw: ggufStringBytes("llama")},
		{key: "llama.context_length", vtype: ggufTypeUint32, raw: ggufUint32Bytes(4096)},
		{key: "tokenizer.ggml.scores", vtype: ggufTypeArray, raw: ggufScalarArrayBytes(ggufTypeFloat32, ggufUint32Bytes(0), ggufUint32Bytes(0))},
		{key: "tokenizer.chat_template", vtype: ggufTypeString, raw: ggufStringBytes("{% for m in messages %}{{ m['content'] }}{% endfor %}")},
	})
	if got := ScanGGUFHeader("model.gguf", raw); len(got) != 0 {
		t.Fatalf("expected 0 findings for benign GGUF, got %+v", got)
	}
}

func TestScanGGUFHeaderDetectsSSTIChatTemplate(t *testing.T) {
	t.Parallel()
	raw := buildGGUF(3, 1, []ggufKV{
		{key: "general.architecture", vtype: ggufTypeString, raw: ggufStringBytes("llama")},
		{key: "tokenizer.chat_template", vtype: ggufTypeString, raw: ggufStringBytes(`{{ ''.__class__.__mro__[1].__subclasses__() }}`)},
	})
	got := ScanGGUFHeader("evil.gguf", raw)
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %d (%+v)", len(got), got)
	}
	if got[0].Rule != RuleChatTemplateInjection {
		t.Errorf("rule = %q, want %q", got[0].Rule, RuleChatTemplateInjection)
	}
	if got[0].Severity != finding.SeverityCritical {
		t.Errorf("severity = %q, want critical", got[0].Severity)
	}
	if got[0].File != "evil.gguf#tokenizer.chat_template" {
		t.Errorf("file = %q, want evil.gguf#tokenizer.chat_template", got[0].File)
	}
}

func TestScanGGUFHeaderMalformedAndOversized(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		raw     []byte
		wantSev finding.Severity
	}{
		{
			name:    "truncated_header",
			raw:     []byte("GGUF\x03\x00"),
			wantSev: finding.SeverityMedium,
		},
		{
			name:    "bad_magic",
			raw:     append([]byte("NOPE"), make([]byte, 20)...),
			wantSev: finding.SeverityMedium,
		},
		{
			name:    "unsupported_version",
			raw:     buildGGUF(99, 0, nil),
			wantSev: finding.SeverityMedium,
		},
		{
			name:    "oversized_tensor_count",
			raw:     buildGGUF(3, math.MaxUint64, nil),
			wantSev: finding.SeverityHigh,
		},
		{
			name: "oversized_kv_count",
			raw: func() []byte {
				b := buildGGUF(3, 0, nil)
				binary.LittleEndian.PutUint64(b[16:24], maxGGUFKVCount+1)
				return b
			}(),
			wantSev: finding.SeverityHigh,
		},
		{
			name: "oversized_string_overflow",
			raw: func() []byte {
				var lenBuf [8]byte
				binary.LittleEndian.PutUint64(lenBuf[:], math.MaxUint64)
				return buildGGUF(3, 0, []ggufKV{
					{key: "general.name", vtype: ggufTypeString, raw: lenBuf[:]},
				})
			}(),
			wantSev: finding.SeverityHigh,
		},
		{
			name: "unknown_value_type",
			raw: buildGGUF(3, 0, []ggufKV{
				{key: "general.name", vtype: 999, raw: []byte{0}},
			}),
			wantSev: finding.SeverityMedium,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanGGUFHeader("bad.gguf", tc.raw)
			if len(got) != 1 {
				t.Fatalf("expected 1 finding, got %d (%+v)", len(got), got)
			}
			if got[0].Rule != RuleGGUFHeader {
				t.Errorf("rule = %q, want %q", got[0].Rule, RuleGGUFHeader)
			}
			if got[0].Severity != tc.wantSev {
				t.Errorf("severity = %q, want %q", got[0].Severity, tc.wantSev)
			}
		})
	}
}

// --- ONNX unit tests ---

func TestScanONNXExternalDataBenign(t *testing.T) {
	t.Parallel()
	raw := buildONNXModelWithInitializer("weight_0", "weights/layer0.bin")
	if got := ScanONNXExternalData("model.onnx", raw); len(got) != 0 {
		t.Fatalf("expected 0 findings for benign ONNX model, got %+v", got)
	}
}

func TestScanONNXExternalDataUnsafeLocations(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		loc  string
	}{
		{"dotdot_traversal", "../../../etc/passwd"},
		{"nested_dotdot", "weights/../../secret.key"},
		{"posix_absolute", "/etc/passwd"},
		{"windows_drive", "C:/Windows/win.ini"},
		{"backslash_sep", `weights\layer0.bin`},
		{"nul_byte", "weights.bin\x00.txt"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildONNXModelWithInitializer("w", tc.loc)
			got := ScanONNXExternalData("model.onnx", raw)
			if len(got) != 1 {
				t.Fatalf("expected 1 finding for %q, got %d (%+v)", tc.loc, len(got), got)
			}
			if got[0].Rule != RuleONNXExternalData {
				t.Errorf("rule = %q, want %q", got[0].Rule, RuleONNXExternalData)
			}
			if got[0].Severity != finding.SeverityHigh {
				t.Errorf("severity = %q, want high", got[0].Severity)
			}
		})
	}
}

func TestScanONNXExternalDataNestedConstantAndSubgraph(t *testing.T) {
	t.Parallel()
	// TensorProto hidden inside GraphProto -> NodeProto -> AttributeProto.t
	constTensor := buildONNXTensor("const_w", "../escape.bin")
	attrT := pbBytesField(onnxAttrFieldT, constTensor)
	node1 := pbBytesField(onnxNodeFieldAttribute, attrT)

	// TensorProto hidden inside GraphProto -> NodeProto -> AttributeProto.g -> GraphProto.initializer
	subInit := buildONNXTensor("sub_w", "/etc/shadow")
	subGraph := pbBytesField(onnxGraphFieldInitializer, subInit)
	attrG := pbBytesField(onnxAttrFieldG, subGraph)
	node2 := pbBytesField(onnxNodeFieldAttribute, attrG)

	graph := append(pbBytesField(onnxGraphFieldNode, node1), pbBytesField(onnxGraphFieldNode, node2)...)
	model := pbBytesField(onnxModelFieldGraph, graph)

	got := ScanONNXExternalData("nested.onnx", model)
	if len(got) != 2 {
		t.Fatalf("expected 2 findings for nested ONNX tensors, got %d (%+v)", len(got), got)
	}
}

// --- End-to-end Analyze integration test (verifies LFS & size gating) ---

func TestAnalyzeBinaryHeaderScanAndLFSGating(t *testing.T) {
	t.Parallel()
	badST := buildSafetensors(`{"w":{"dtype":"F32","shape":[2],"data_offsets":[0,999]}}`, 8)
	badGGUF := buildGGUF(3, 1, []ggufKV{
		{key: "tokenizer.chat_template", vtype: ggufTypeString, raw: ggufStringBytes(`{{ '' | attr('__class__') }}`)},
	})
	badONNX := buildONNXModelWithInitializer("w", "../../etc/passwd")

	srv := synth(t, testserver.Config{
		ID:       "org/binary-model",
		RepoType: hf.RepoModel,
		Current:  fixtureRev,
		Revisions: map[string][]testserver.File{fixtureRev: {
			{Path: "config.json", Content: []byte(`{"model_type":"llama"}`)},
			{Path: "small.safetensors", Content: badST},
			{Path: "small.gguf", Content: badGGUF},
			{Path: "small.onnx", Content: badONNX},
			// Never downloaded whole: the LFS file is header-scanned with
			// byte ranges; the "huge" file's server-reported size differs
			// from the tree, so it stays unscanned.
			{Path: "weights-lfs.safetensors", Content: badST, LFSOID: "deadbeef01"},
			{Path: "weights-huge.gguf", Content: badGGUF, Size: 5 << 30},
		}},
	})

	res, err := Analyze(context.Background(), fetcher(t, srv), Options{RepoID: "org/binary-model"})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}

	// LFS and oversized weight files are only ever requested by byte range.
	paths, ranges := srv.Paths(), srv.Ranges()
	for i, p := range paths {
		if (strings.Contains(p, "weights-lfs.safetensors") || strings.Contains(p, "weights-huge.gguf")) &&
			(!strings.Contains(p, "/resolve/") || ranges[i] == "") {
			t.Fatalf("Analyze must not download LFS or oversized weights whole, but requested %q (Range %q)", p, ranges[i])
		}
	}

	rules := map[string]bool{}
	for _, fd := range res.Findings {
		rules[fd.Rule] = true
	}
	for _, want := range []string{RuleSafetensorsIntegrity, RuleChatTemplateInjection, RuleONNXExternalData} {
		if !rules[want] {
			t.Errorf("expected rule %s in findings, got %+v", want, res.Findings)
		}
	}

	// Skipped weights must be reported as unscanned, never silently omitted.
	var coverage []finding.Finding
	for _, fd := range res.Findings {
		if fd.Rule == RuleLimit && fd.Title == "Model weight headers not scanned" {
			coverage = append(coverage, fd)
		}
	}
	if len(coverage) != 1 {
		t.Fatalf("expected exactly one weight coverage finding, got %+v", coverage)
	}
	msg := coverage[0].Message
	for _, want := range []string{"1 Safetensors/GGUF/ONNX file(s) were not header-scanned", "refused or inconsistent: 1", "4 were scanned (1 via bounded byte-range reads)"} {
		if !strings.Contains(msg, want) {
			t.Errorf("coverage message %q missing %q", msg, want)
		}
	}
}

func TestAnalyzeBinaryHeaderScanFullCoverageHasNoCoverageFinding(t *testing.T) {
	t.Parallel()
	goodST := buildSafetensors(`{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`, 4)
	srv := synth(t, testserver.Config{
		ID:       "org/small-model",
		RepoType: hf.RepoModel,
		Current:  fixtureRev,
		Revisions: map[string][]testserver.File{fixtureRev: {
			{Path: "config.json", Content: []byte(`{"model_type":"llama"}`)},
			{Path: "small.safetensors", Content: goodST},
		}},
	})
	res, err := Analyze(context.Background(), fetcher(t, srv), Options{RepoID: "org/small-model"})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	for _, fd := range res.Findings {
		if fd.Title == "Model weight headers not scanned" {
			t.Fatalf("fully scanned repo must not report a coverage gap: %+v", fd)
		}
	}
}

// --- Fuzz tests (prove zero panics / OOMs on arbitrary bytes) ---

func FuzzScanSafetensorsHeader(f *testing.F) {
	f.Add(buildSafetensors(`{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`, 4))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = ScanSafetensorsHeader("fuzz.safetensors", data, int64(len(data)))
	})
}

func FuzzScanGGUFHeader(f *testing.F) {
	f.Add(buildGGUF(3, 1, []ggufKV{
		{key: "tokenizer.chat_template", vtype: ggufTypeString, raw: ggufStringBytes("{{ messages }}")},
	}))
	f.Add([]byte("GGUF\x03\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = ScanGGUFHeader("fuzz.gguf", data)
	})
}

func FuzzScanONNXExternalData(f *testing.F) {
	f.Add(buildONNXModelWithInitializer("w", "../etc/passwd"))
	f.Add(buildONNXModelWithInitializer("w", "weights.bin"))
	f.Add([]byte{0x3a, 0xff, 0xff, 0xff, 0xff, 0x0f})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = ScanONNXExternalData("fuzz.onnx", data)
	})
}
