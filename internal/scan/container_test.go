package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/testserver"
)

func buildZipBytes(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		hdr := &zip.FileHeader{
			Name:   name,
			Method: zip.Deflate,
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("CreateHeader(%s): %v", name, err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatalf("Write(%s): %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("Close zip: %v", err)
	}
	return buf.Bytes()
}

func TestDetectFormatSpoofAcrossSafeExtensions(t *testing.T) {
	t.Parallel()
	spoofPayloads := []struct {
		name string
		raw  []byte
	}{
		{"pickle_v4_frame", []byte("\x80\x04\x95\x20\x00\x00\x00\x00\x00\x00\x00\x8c\x05posix.")},
		{"pickle_v2_global", []byte("\x80\x02cposix\nsystem\nq\x00.")},
		{"pickle_v0_ascii", []byte("cos\nsystem\n(S'id'\ntR.")},
		{"zip_pytorch", []byte("PK\x03\x04\x14\x00\x00\x00\x08\x00dummy")},
		{"hdf5_legacy", []byte("\x89HDF\r\n\x1a\npayload")},
		{"elf64_binary", []byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00")},
	}

	for _, ext := range []string{".safetensors", ".gguf", ".onnx"} {
		for _, tc := range spoofPayloads {
			t.Run(ext+"_"+tc.name, func(t *testing.T) {
				file := "model" + ext
				var got []finding.Finding
				switch ext {
				case ".safetensors":
					got = ScanSafetensorsHeader(file, tc.raw, int64(len(tc.raw)))
				case ".gguf":
					got = ScanGGUFHeader(file, tc.raw)
				case ".onnx":
					got = ScanONNXExternalData(file, tc.raw)
				}
				if len(got) == 0 || got[0].Rule != RuleFormatSpoof {
					t.Fatalf("expected %s for %s on %s, got %+v", RuleFormatSpoof, tc.name, file, got)
				}
				if got[0].Severity != finding.SeverityHigh {
					t.Errorf("severity = %q, want high", got[0].Severity)
				}
			})
		}
	}

	// Ensure a valid Safetensors header whose byte length is exactly 128 (0x80)
	// never triggers a false-positive pickle match.
	meta128 := `{"__metadata__":{"format":"pt","note":"padding-to-reach-exact-128-bytes-header-len-0x80-test-aaaaaaaaaa"},"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`
	// Trim or pad inside note to hit exactly 128 bytes:
	padNeeded := 128 - len(`{"__metadata__":{"note":""},"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`)
	exact128 := `{"__metadata__":{"note":"` + strings.Repeat("a", padNeeded) + `"},"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`
	if len(exact128) != 128 {
		t.Fatalf("test setup: len=%d, want 128 (%s)", len(exact128), meta128)
	}
	raw128 := buildSafetensors(exact128, 4)
	if raw128[0] != 0x80 {
		t.Fatalf("expected leading 0x80 byte, got 0x%x", raw128[0])
	}
	if got := ScanSafetensorsHeader("clean128.safetensors", raw128, int64(len(raw128))); len(got) != 0 {
		t.Fatalf("false positive on 128-byte Safetensors header: %+v", got)
	}
}

func TestKerasV3AndNestedArchiveScanning(t *testing.T) {
	t.Parallel()

	// 1. Benign Keras v3 .keras archive -> 0 findings
	benignSt := buildSafetensors(`{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`, 4)
	benignKeras := buildZipBytes(t, map[string][]byte{
		"metadata.json":             []byte(`{"keras_version":"3.6.0"}`),
		"config.json":               []byte(`{"class_name":"Sequential","config":{"layers":[{"class_name":"Dense","module":"keras.layers","config":{"units":8}}]}}`),
		"model.weights.safetensors": benignSt,
	})
	if fs, partial := ScanZipContainerBytes("clean.keras", benignKeras); len(fs) != 0 || partial {
		t.Fatalf("expected clean .keras with full coverage, got findings=%+v partial=%v", fs, partial)
	}

	// 2. Malicious Keras v3 with Lambda layer + builtins module + zip-slip + embedded .pkl
	evilKeras := buildZipBytes(t, map[string][]byte{
		"config.json":       []byte(`{"class_name":"Functional","config":{"layers":[{"class_name":"Lambda","config":{"function":"4wEAAA=="}},{"class_name":"Activation","module":"builtins"}]}}`),
		"../../evil.txt":    []byte("escaped"),
		"weights/sneak.pkl": []byte("\x80\x04\x95."),
	})
	fs, _ := ScanZipContainerBytes("trojan.keras", evilKeras)
	rules := map[string]int{}
	for _, f := range fs {
		rules[f.Rule]++
	}
	if rules[RuleKerasConfig] < 2 {
		t.Errorf("expected Lambda + builtins MG-KERAS-001 findings, got %+v", fs)
	}
	if rules[RuleArchiveNested] < 2 {
		t.Errorf("expected Zip-Slip + nested pickle MG-ARCHIVE-001 findings, got %+v", fs)
	}

	// 3. Nested Python code inside .zip recursively analyzed by AnalyzePython
	bundleZip := buildZipBytes(t, map[string][]byte{
		"pkg/loader.py": []byte("import pickle\ndef load(b):\n    return pickle.loads(b)\n"),
	})
	zipFindings, _ := ScanZipContainerBytes("bundle.zip", bundleZip)
	foundDeser := false
	for _, f := range zipFindings {
		if f.Rule == "MG-DESER-001" && f.File == "bundle.zip!pkg/loader.py" {
			foundDeser = true
		}
	}
	if !foundDeser {
		t.Fatalf("expected recursive MG-DESER-001 on bundle.zip!pkg/loader.py, got %+v", zipFindings)
	}
}

func TestContainerRangeTailAndHonestCoverage(t *testing.T) {
	t.Parallel()

	// Build a > 512 KiB LFS .keras archive containing a nested .pkl + config.json,
	// plus an opaque .tar.gz archive, so the .keras archive takes the bounded
	// 256 KiB tail-Range path without downloading the 512 KiB weights body.
	var rawWeightBuf bytes.Buffer
	zw := zip.NewWriter(&rawWeightBuf)
	addStored := func(name string, body []byte) {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatalf("CreateHeader: %v", err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	addStored("config.json", []byte(`{"class_name":"Sequential"}`))
	addStored("weights.bin", bytes.Repeat([]byte("A"), 512<<10))
	addStored("backdoor.pkl", []byte("\x80\x04."))
	if err := zw.Close(); err != nil {
		t.Fatalf("Close zip: %v", err)
	}
	lfsKeras := rawWeightBuf.Bytes()

	srv := rangeRepo(t, testserver.RangeHonour,
		testserver.File{
			Path:    "model.keras",
			Content: lfsKeras,
			LFSOID:  "lfskeras01",
		},
		testserver.File{
			Path:    "bundle.tar.gz",
			Content: []byte("opaque-tar-stream"),
		},
	)

	res, err := Analyze(context.Background(), fetcher(t, srv), Options{
		RepoID: "org/lfs-model",
	})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	assertOnlyRanged(t, srv, "model.keras")
	if got := srv.BodyBytes("model.keras"); got != maxZipTailRangeBytes {
		t.Errorf("model.keras served %d bytes, want exact tail %d", got, maxZipTailRangeBytes)
	}

	var sawNestedPickle, sawHonestLimit bool
	for _, f := range res.Findings {
		if f.Rule == RuleArchiveNested && f.File == "model.keras!backdoor.pkl" {
			sawNestedPickle = true
		}
		if f.Rule == RuleLimit && strings.Contains(f.Title, "Model archive containers not fully inspected") {
			if strings.Contains(f.Message, "central-directory-only without inner member bodies: 1") &&
				strings.Contains(f.Message, "stream archives without random-access index: 1") {
				sawHonestLimit = true
			}
		}
	}
	if !sawNestedPickle {
		t.Errorf("expected tail-Range scan to detect model.keras!backdoor.pkl, got %+v", res.Findings)
	}
	if !sawHonestLimit {
		t.Errorf("expected honest MG-LIMIT-001 coverage notice for tail-only .keras and opaque .tar.gz, got %+v", res.Findings)
	}
}
