package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	pathpkg "path"
	"sort"
	"strings"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/hf"
)

const (
	// RuleFormatSpoof flags model artifacts whose magic bytes belong to an
	// unsafe serialization, archive, or executable format contradicting a
	// safe extension (.safetensors, .gguf, .onnx).
	RuleFormatSpoof = "MG-SPOOF-001"

	// RuleArchiveNested flags dangerous entries inside model archives
	// (.keras, .npz, .mar, .zip, .whl) such as path traversal, symlinks,
	// embedded pickle payloads, or native shared libraries.
	RuleArchiveNested = "MG-ARCHIVE-001"

	// RuleKerasConfig flags unsafe deserialization constructs in Keras v3
	// config.json metadata (e.g. Lambda layers with Python bytecode or
	// builtins/os/subprocess module references).
	RuleKerasConfig = "MG-KERAS-001"
)

const (
	maxZipEntries          = 4096
	maxNestedInspectBytes  = 512 << 10 // 512 KiB max uncompressed inner member read
	maxNestedInspectFiles  = 16
	maxCompressionRatio    = 32
	maxZipTailRangeBytes   = 256 << 10 // 256 KiB tail read for Central Directory of LFS/large ZIPs
	zipEOCDSig             = 0x06054b50
	zipCentralFileSig      = 0x02014b50
	minZipEOCDSize         = 22
	minZipCentralEntrySize = 46
)

var (
	spoofRefs = []string{
		"https://huggingface.co/docs/hub/en/security-pickle",
		"https://cwe.mitre.org/data/definitions/436.html",
	}
	archiveRefs = []string{
		"https://cwe.mitre.org/data/definitions/22.html",
		"https://cwe.mitre.org/data/definitions/502.html",
	}
	kerasRefs = []string{
		"https://nvd.nist.gov/vuln/detail/CVE-2024-3660",
		"https://keras.io/guides/serialization_and_saving/",
	}
)

// DetectFormatSpoof checks whether data's magic header contradicts the safe
// static weight extension of file (.safetensors, .gguf, .onnx). Pass
// totalSize >= 0 when known, or -1 when unknown.
func DetectFormatSpoof(file string, data []byte, totalSize int64) *finding.Finding {
	ext := strings.ToLower(pathpkg.Ext(file))
	isSafetensors := ext == ".safetensors"

	// Valid Safetensors files start with an 8-byte LE uint64 <= 100_000_000
	// (so bytes 4..7 are always 0x00) followed immediately by '{'.
	validSafetensorsPrefix := func() bool {
		if !isSafetensors || len(data) < 8 {
			return false
		}
		if data[4] != 0 || data[5] != 0 || data[6] != 0 || data[7] != 0 {
			return false
		}
		hdrLen := binary.LittleEndian.Uint64(data[:8])
		if hdrLen == 0 || hdrLen > maxSafetensorsHeaderBytes {
			return false
		}
		if totalSize >= 8 && hdrLen > uint64(totalSize-8) {
			return false
		}
		if len(data) >= 9 && data[8] != '{' {
			return false
		}
		return true
	}

	detected := ""
	evidence := ""
	switch {
	case len(data) >= 4 && (bytes.HasPrefix(data, []byte("PK\x03\x04")) ||
		bytes.HasPrefix(data, []byte("PK\x05\x06")) ||
		bytes.HasPrefix(data, []byte("PK\x07\x08"))):
		if !validSafetensorsPrefix() {
			detected = "ZIP/PyTorch archive (PK..)"
			evidence = fmt.Sprintf("magic=%x", data[:4])
		}
	case len(data) >= 8 && bytes.HasPrefix(data, []byte("\x89HDF\r\n\x1a\n")):
		detected = "HDF5 container"
		evidence = fmt.Sprintf("magic=%x", data[:8])
	case len(data) >= 6 && bytes.HasPrefix(data, []byte("7z\xbc\xaf\x27\x1c")):
		detected = "7-Zip archive"
		evidence = fmt.Sprintf("magic=%x", data[:6])
	case len(data) >= 5 && bytes.HasPrefix(data, []byte("\x7fELF")) && (data[4] == 1 || data[4] == 2):
		detected = "ELF native binary"
		evidence = fmt.Sprintf("magic=%x", data[:5])
	case isPickleMagic(data) && !validSafetensorsPrefix():
		detected = "Python Pickle stream"
		n := len(data)
		if n > 8 {
			n = 8
		}
		evidence = fmt.Sprintf("magic=%x", data[:n])
	}

	if detected == "" {
		return nil
	}
	return &finding.Finding{
		Rule:        RuleFormatSpoof,
		Severity:    finding.SeverityHigh,
		Title:       "Disguised serialization or archive format in weight file",
		Message:     fmt.Sprintf("%s has extension %s, but its magic bytes match a %s.", file, ext, detected),
		File:        file,
		Evidence:    evidence,
		Remediation: "Do not load this artifact; verify provenance and reject weight files whose binary magic contradicts their declared format.",
		References:  spoofRefs,
	}
}

func isPickleMagic(data []byte) bool {
	if len(data) >= 3 && data[0] == 0x80 && data[1] >= 2 && data[1] <= 5 {
		// Protocol 4 FRAME (0x95) or classic start opcodes: GLOBAL 'c',
		// SHORT_BINUNICODE 0x8c, BINUNICODE 'X', EMPTY_DICT '}', EMPTY_LIST ']',
		// MARK '(', NEWOBJ/MEMOIZE.
		switch data[2] {
		case 0x95, 'c', '(', '}', ']', 0x8c, 'X', 'q', 0x94, 'K', 'J':
			return true
		}
	}
	for _, asciiPrefix := range []string{
		"cos\n", "cposix\n", "cnt\n", "cbuiltins\n", "c__builtin__\n", "csubprocess\n",
	} {
		if bytes.HasPrefix(data, []byte(asciiPrefix)) {
			return true
		}
	}
	return false
}

// isZipContainerExt reports whether ext is a ZIP-backed model or package archive
// that ModelGate inspects for nested artifacts.
func isZipContainerExt(ext string) bool {
	switch ext {
	case ".keras", ".npz", ".mar", ".zip", ".whl":
		return true
	default:
		return false
	}
}

// isOpaqueStreamArchivePath reports whether path names a non-indexed stream
// archive (.tar, .tar.gz, .tgz, .nemo) whose nested members cannot be listed
// without full sequential download/decompression.
func isOpaqueStreamArchivePath(p string) bool {
	lower := strings.ToLower(p)
	return strings.HasSuffix(lower, ".tar") ||
		strings.HasSuffix(lower, ".tar.gz") ||
		strings.HasSuffix(lower, ".tgz") ||
		strings.HasSuffix(lower, ".nemo")
}

type zipEntryMeta struct {
	name             string
	compressedSize   uint64
	uncompressedSize uint64
	isSymlink        bool
}

// ScanZipContainerBytes inspects an in-memory ZIP-backed model container
// (.keras, .npz, .mar, .zip, .whl) safely without unbounded decompression.
func ScanZipContainerBytes(file string, raw []byte) (findings []finding.Finding, partial bool) {
	findings, partial, _ = scanZipContainer(file, raw)
	return findings, partial
}

// scanZipContainer is ScanZipContainerBytes plus parsed=false when raw is not a
// readable ZIP archive. Such a container was never inspected, so the caller
// must not record it as covered.
func scanZipContainer(file string, raw []byte) (findings []finding.Finding, partial, parsed bool) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		ext := strings.ToLower(pathpkg.Ext(file))
		if spoof := DetectFormatSpoof(file, raw, int64(len(raw))); spoof != nil && strings.Contains(spoof.Message, "Python Pickle") {
			return []finding.Finding{*spoof}, false, false
		}
		return []finding.Finding{{
			Rule:        RuleArchiveNested,
			Severity:    finding.SeverityMedium,
			Title:       "Malformed or non-ZIP model container",
			Message:     fmt.Sprintf("Container %s (%s) could not be parsed as a valid ZIP archive.", file, ext),
			File:        file,
			Remediation: "Inspect the container out-of-band before loading; a corrupted or spoofed container may trigger unsafe fallback loaders.",
			References:  archiveRefs,
		}}, false, false
	}

	ext := strings.ToLower(pathpkg.Ext(file))
	limit := len(zr.File)
	if limit > maxZipEntries {
		limit = maxZipEntries
		partial = true
		findings = append(findings, finding.Finding{
			Rule:        RuleArchiveNested,
			Severity:    finding.SeverityMedium,
			Title:       "Model archive exceeds entry inspection cap",
			Message:     fmt.Sprintf("Archive %s contains %d entries (cap %d); only the first %d entries were inspected.", file, len(zr.File), maxZipEntries, maxZipEntries),
			File:        file,
			Remediation: "Inspect oversized archives in an isolated sandbox before unpacking.",
			References:  archiveRefs,
		})
	}

	nestedInspected := 0
	for i := 0; i < limit; i++ {
		zf := zr.File[i]
		meta := zipEntryMeta{
			name:             zf.Name,
			compressedSize:   zf.CompressedSize64,
			uncompressedSize: zf.UncompressedSize64,
			isSymlink:        zf.Mode()&os.ModeSymlink != 0,
		}
		findings = append(findings, inspectZipEntryMeta(file, ext, meta)...)

		cleanName := strings.TrimPrefix(strings.ReplaceAll(zf.Name, "\\", "/"), "./")
		lowerBase := strings.ToLower(pathpkg.Base(cleanName))
		lowerExt := strings.ToLower(pathpkg.Ext(cleanName))

		needsContent := (ext == ".keras" && lowerBase == "config.json") ||
			(ext == ".mar" && cleanName == "MAR-INF/MANIFEST.json") ||
			lowerExt == ".py" || lowerExt == ".jinja" || lowerExt == ".safetensors" || lowerExt == ".onnx"
		if !needsContent || strings.HasSuffix(zf.Name, "/") {
			continue
		}
		if nestedInspected >= maxNestedInspectFiles {
			partial = true
			continue
		}
		body, ok := readBoundedZipMember(zf)
		if !ok {
			partial = true
			continue
		}
		nestedInspected++
		virtualPath := file + "!" + cleanName
		switch {
		case ext == ".keras" && lowerBase == "config.json":
			findings = append(findings, ScanKerasConfigJSON(virtualPath, body)...)
		case ext == ".mar" && cleanName == "MAR-INF/MANIFEST.json":
			findings = append(findings, scanTorchServeManifest(virtualPath, body)...)
		case lowerExt == ".py":
			findings = append(findings, AnalyzePython(virtualPath, body)...)
		case lowerExt == ".jinja":
			findings = append(findings, ScanChatTemplate(virtualPath, string(body))...)
		case lowerExt == ".safetensors":
			findings = append(findings, ScanSafetensorsHeader(virtualPath, body, int64(len(body)))...)
		case lowerExt == ".onnx":
			findings = append(findings, ScanONNXExternalData(virtualPath, body)...)
		}
	}
	return findings, partial, true
}

func readBoundedZipMember(zf *zip.File) ([]byte, bool) {
	if zf.UncompressedSize64 > maxNestedInspectBytes {
		return nil, false
	}
	if zf.CompressedSize64 > 0 && zf.UncompressedSize64/zf.CompressedSize64 > maxCompressionRatio {
		return nil, false
	}
	rc, err := zf.Open()
	if err != nil {
		return nil, false
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxNestedInspectBytes+1))
	if err != nil || len(data) > maxNestedInspectBytes {
		return nil, false
	}
	return data, true
}

func inspectZipEntryMeta(containerFile, containerExt string, m zipEntryMeta) []finding.Finding {
	var out []finding.Finding
	virtual := containerFile + "!" + m.name

	if hasZipPathTraversal(m.name) {
		out = append(out, finding.Finding{
			Rule:        RuleArchiveNested,
			Severity:    finding.SeverityHigh,
			Title:       "Path traversal entry in model archive (Zip-Slip)",
			Message:     fmt.Sprintf("Archive %s contains unsafe member path %q that escapes the extraction directory.", containerFile, m.name),
			File:        virtual,
			Evidence:    m.name,
			Remediation: "Do not extract or load this archive; reject archives containing '..', absolute paths, or drive-letter prefixes.",
			References:  archiveRefs,
		})
	}
	if m.isSymlink {
		out = append(out, finding.Finding{
			Rule:        RuleArchiveNested,
			Severity:    finding.SeverityHigh,
			Title:       "Symbolic link entry inside model archive",
			Message:     fmt.Sprintf("Archive %s contains symlink entry %q, which can redirect file writes or reads outside the target directory.", containerFile, m.name),
			File:        virtual,
			Evidence:    m.name,
			Remediation: "Reject model archives containing symbolic links.",
			References:  archiveRefs,
		})
	}

	innerExt := strings.ToLower(pathpkg.Ext(strings.ReplaceAll(m.name, "\\", "/")))
	switch innerExt {
	case ".pkl", ".pickle", ".dill", ".joblib":
		sev := finding.SeverityMedium
		if containerExt == ".keras" || containerExt == ".npz" {
			// Keras v3 .keras and numeric .npz are often assumed pickle-free;
			// an embedded .pkl triggers arbitrary code execution on allow_pickle / legacy load.
			sev = finding.SeverityHigh
		}
		out = append(out, finding.Finding{
			Rule:        RuleArchiveNested,
			Severity:    sev,
			Title:       "Nested pickle serialization artifact inside container",
			Message:     fmt.Sprintf("Container %s embeds pickle member %q; loading with pickle enabled executes arbitrary Python code.", containerFile, m.name),
			File:        virtual,
			Evidence:    m.name,
			Remediation: "Keep allow_pickle=False / safe_mode=True and replace nested pickle payloads with pure tensor formats.",
			References:  archiveRefs,
		})
	case ".so", ".dll", ".dylib", ".exe", ".pyd":
		out = append(out, finding.Finding{
			Rule:        RuleArchiveNested,
			Severity:    finding.SeverityHigh,
			Title:       "Nested native executable or shared library in model archive",
			Message:     fmt.Sprintf("Container %s embeds native binary %q.", containerFile, m.name),
			File:        virtual,
			Evidence:    m.name,
			Remediation: "Audit custom native operators and load only signed, provenance-verified binaries.",
			References:  archiveRefs,
		})
	case ".py":
		if containerExt == ".keras" || containerExt == ".npz" {
			out = append(out, finding.Finding{
				Rule:        RuleArchiveNested,
				Severity:    finding.SeverityHigh,
				Title:       "Unexpected Python source embedded in weight container",
				Message:     fmt.Sprintf("Weight container %s embeds Python script %q.", containerFile, m.name),
				File:        virtual,
				Evidence:    m.name,
				Remediation: "Inspect embedded Python scripts before loading the container.",
				References:  archiveRefs,
			})
		}
	}
	return out
}

func hasZipPathTraversal(name string) bool {
	if name == "" || strings.ContainsRune(name, 0) {
		return true
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") {
		return true
	}
	if len(name) >= 2 && ((name[0] >= 'A' && name[0] <= 'Z') || (name[0] >= 'a' && name[0] <= 'z')) && name[1] == ':' {
		return true
	}
	norm := strings.ReplaceAll(name, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// ScanKerasConfigJSON inspects a Keras v3 config.json payload for arbitrary
// code execution primitives (Lambda layers with Python bytecode/lambdas,
// dangerous module imports such as builtins/os/subprocess, or custom objects).
func ScanKerasConfigJSON(file string, data []byte) []finding.Finding {
	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		return []finding.Finding{{
			Rule:        RuleKerasConfig,
			Severity:    finding.SeverityMedium,
			Title:       "Malformed Keras v3 config.json",
			Message:     fmt.Sprintf("Keras configuration %s is not valid JSON.", file),
			File:        file,
			Remediation: "Verify the .keras archive integrity before loading.",
			References:  kerasRefs,
		}}
	}
	var findings []finding.Finding
	seen := map[string]bool{}
	walkKerasJSON(file, root, 0, &findings, seen)
	return findings
}

var dangerousKerasModules = map[string]bool{
	"builtins":        true,
	"__builtin__":     true,
	"os":              true,
	"posix":           true,
	"nt":              true,
	"subprocess":      true,
	"sys":             true,
	"importlib":       true,
	"marshal":         true,
	"pickle":          true,
	"ctypes":          true,
	"shutil":          true,
	"pty":             true,
	"socket":          true,
	"urllib":          true,
	"http.client":     true,
	"webbrowser":      true,
	"runpy":           true,
	"code":            true,
	"multiprocessing": true,
}

func walkKerasJSON(file string, node any, depth int, out *[]finding.Finding, seen map[string]bool) {
	if depth > 48 || len(*out) >= 16 {
		return
	}
	switch v := node.(type) {
	case map[string]any:
		cls, _ := v["class_name"].(string)
		mod, _ := v["module"].(string)
		reg, _ := v["registered_name"].(string)

		if cls == "Lambda" || cls == "__lambda__" {
			key := "lambda:" + cls
			if !seen[key] {
				seen[key] = true
				*out = append(*out, finding.Finding{
					Rule:        RuleKerasConfig,
					Severity:    finding.SeverityHigh,
					Title:       "Keras Lambda layer / serialized Python bytecode in config",
					Message:     fmt.Sprintf("%s defines class_name=%q, which can deserialize arbitrary Python bytecode when safe_mode is disabled.", file, cls),
					File:        file,
					Evidence:    fmt.Sprintf("class_name=%s", cls),
					Remediation: "Keep safe_mode=True (the Keras v3 default) and replace Lambda layers with standard Keras operations.",
					References:  kerasRefs,
				})
			}
		}

		modRoot := mod
		if idx := strings.IndexByte(mod, '.'); idx > 0 {
			modRoot = mod[:idx]
		}
		if mod != "" && (dangerousKerasModules[mod] || dangerousKerasModules[modRoot]) {
			key := "mod:" + mod + ":" + cls
			if !seen[key] {
				seen[key] = true
				*out = append(*out, finding.Finding{
					Rule:        RuleKerasConfig,
					Severity:    finding.SeverityHigh,
					Title:       "Keras config references dangerous Python module",
					Message:     fmt.Sprintf("%s references Python module %q (class_name=%q) in serialized object metadata.", file, mod, cls),
					File:        file,
					Evidence:    fmt.Sprintf("module=%s class_name=%s", mod, cls),
					Remediation: "Do not load this .keras model; serialized references to OS/eval/import modules indicate a code-execution gadget.",
					References:  kerasRefs,
				})
			}
		} else if reg != "" && !strings.HasPrefix(reg, "keras>") && !strings.HasPrefix(reg, "keras.") {
			key := "reg:" + reg
			if !seen[key] {
				seen[key] = true
				*out = append(*out, finding.Finding{
					Rule:        RuleKerasConfig,
					Severity:    finding.SeverityMedium,
					Title:       "Keras config declares custom registered object",
					Message:     fmt.Sprintf("%s declares custom registered_name=%q requiring custom code registration at load time.", file, reg),
					File:        file,
					Evidence:    fmt.Sprintf("registered_name=%s", reg),
					Remediation: "Review all custom objects before registering them with Keras.",
					References:  kerasRefs,
				})
			}
		}

		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			walkKerasJSON(file, v[k], depth+1, out, seen)
		}
	case []any:
		for _, elem := range v {
			walkKerasJSON(file, elem, depth+1, out, seen)
		}
	}
}

func scanTorchServeManifest(file string, data []byte) []finding.Finding {
	var parsed struct {
		Model struct {
			Handler   string `json:"handler"`
			ModelFile string `json:"modelFile"`
		} `json:"model"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil
	}
	if h := strings.TrimSpace(parsed.Model.Handler); h != "" && strings.HasSuffix(strings.ToLower(h), ".py") {
		return []finding.Finding{{
			Rule:        RuleArchiveNested,
			Severity:    finding.SeverityMedium,
			Title:       "TorchServe archive declares custom Python handler",
			Message:     fmt.Sprintf("%s specifies custom Python handler %q that executes on model load/inference.", file, h),
			File:        file,
			Evidence:    fmt.Sprintf("handler=%s", h),
			Remediation: "Audit the custom Python handler inside the .mar archive before deploying to TorchServe.",
			References:  archiveRefs,
		}}
	}
	return nil
}

// ScanZipCentralDirTail parses the ZIP End-of-Central-Directory and Central
// Directory entries from a bounded tail slice of a large/LFS ZIP file (where
// tail starts at fileOffset = totalSize - int64(len(tail))). It never
// decompresses member data. It returns incomplete=true when the Central
// Directory lies outside tail (so the caller records honest partial coverage).
func ScanZipCentralDirTail(file string, tail []byte, totalSize int64) (findings []finding.Finding, incomplete bool) {
	if len(tail) < minZipEOCDSize {
		return nil, true
	}
	eocdIdx := -1
	for i := len(tail) - minZipEOCDSize; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:i+4]) == zipEOCDSig {
			commentLen := int(binary.LittleEndian.Uint16(tail[i+20 : i+22]))
			if i+minZipEOCDSize+commentLen == len(tail) {
				eocdIdx = i
				break
			}
		}
	}
	if eocdIdx < 0 {
		return nil, true
	}

	totalEntries := int(binary.LittleEndian.Uint16(tail[eocdIdx+10 : eocdIdx+12]))
	cdSize := int64(binary.LittleEndian.Uint32(tail[eocdIdx+12 : eocdIdx+16]))
	cdOffset := int64(binary.LittleEndian.Uint32(tail[eocdIdx+16 : eocdIdx+20]))
	if totalEntries == 0xFFFF || cdSize == 0xFFFFFFFF || cdOffset == 0xFFFFFFFF {
		// ZIP64 central directory requires a separate locator; mark incomplete honestly.
		return nil, true
	}

	tailStartOffset := totalSize - int64(len(tail))
	if cdOffset < tailStartOffset || cdOffset+cdSize > totalSize {
		return nil, true
	}

	pos := int(cdOffset - tailStartOffset)
	end := pos + int(cdSize)
	if pos < 0 || end > len(tail) {
		return nil, true
	}

	ext := strings.ToLower(pathpkg.Ext(file))
	// Even when the full Central Directory fits in tail, inner member bodies
	// (such as Keras config.json or inner .py files) are not read in tail mode.
	innerContentUnchecked := false

	parsedCount := 0
	for pos+minZipCentralEntrySize <= end && parsedCount < maxZipEntries {
		if binary.LittleEndian.Uint32(tail[pos:pos+4]) != zipCentralFileSig {
			return findings, true
		}
		compSize := uint64(binary.LittleEndian.Uint32(tail[pos+20 : pos+24]))
		uncompSize := uint64(binary.LittleEndian.Uint32(tail[pos+24 : pos+28]))
		nameLen := int(binary.LittleEndian.Uint16(tail[pos+28 : pos+30]))
		extraLen := int(binary.LittleEndian.Uint16(tail[pos+30 : pos+32]))
		commentLen := int(binary.LittleEndian.Uint16(tail[pos+32 : pos+34]))
		extAttrs := binary.LittleEndian.Uint32(tail[pos+38 : pos+42])

		headerEnd := pos + minZipCentralEntrySize + nameLen + extraLen + commentLen
		if headerEnd > end {
			return findings, true
		}
		name := string(tail[pos+minZipCentralEntrySize : pos+minZipCentralEntrySize+nameLen])
		unixMode := (extAttrs >> 16) & 0o170000
		isSymlink := unixMode == 0o120000

		meta := zipEntryMeta{
			name:             name,
			compressedSize:   compSize,
			uncompressedSize: uncompSize,
			isSymlink:        isSymlink,
		}
		findings = append(findings, inspectZipEntryMeta(file, ext, meta)...)

		lowerBase := strings.ToLower(pathpkg.Base(strings.ReplaceAll(name, "\\", "/")))
		lowerExt := strings.ToLower(pathpkg.Ext(name))
		if (ext == ".keras" && lowerBase == "config.json") || lowerExt == ".py" || lowerExt == ".jinja" || lowerExt == ".safetensors" || lowerExt == ".onnx" {
			innerContentUnchecked = true
		}
		pos = headerEnd
		parsedCount++
	}
	if parsedCount < totalEntries {
		return findings, true
	}
	return findings, innerContentUnchecked
}

type containerCoverage struct {
	fullScanned      int
	centralDirOnly   int
	opaqueArchive    int
	unscannedLFS     int
	unscannedSize    int
	unscannedLimit   int
	unscannedFetched int
	rangeFailed      int
	budgetExhausted  int
}

// containerNoticeTitle marks the archive coverage notice (MG-LIMIT-001 without a file).
const containerNoticeTitle = "Model archive containers not fully inspected"

func (c containerCoverage) incomplete() int {
	return c.centralDirOnly + c.opaqueArchive + c.unscannedLFS + c.unscannedSize +
		c.unscannedLimit + c.unscannedFetched + c.rangeFailed + c.budgetExhausted
}

// containerFindings inspects nested model containers (.keras, .npz, .mar, .zip,
// .whl) and records explicit coverage limits for stream archives (.tar,
// .tar.gz, .tgz, .nemo) or partially inspected large/LFS containers.
func (a *analyzer) containerFindings(ctx context.Context, budget *int64) ([]string, []finding.Finding, map[string]WeightOutcome, error) {
	rf, canRange := a.f.(hf.RangeFetcher)
	var cov containerCoverage
	outcomes := map[string]WeightOutcome{}
	set := func(p, status, reason string, metadataComplete bool) {
		o := WeightOutcome{Status: status, Reason: reason, metadataComplete: metadataComplete}
		if status == CovPartial {
			o.Rules = []string{RuleArchiveNested}
		}
		outcomes[p] = o
	}
	var smallZip, rangedZip []string

	for p, entry := range a.fileIndex {
		if isOpaqueStreamArchivePath(p) {
			cov.opaqueArchive++
			set(p, CovNotChecked, "stream archive without a random-access index; members are not listed or inspected", false)
			continue
		}
		ext := strings.ToLower(pathpkg.Ext(p))
		if !isZipContainerExt(ext) {
			continue
		}
		small := entry.LFS == nil && entry.Size > 0 && entry.Size <= a.opts.MaxFileBytes
		switch {
		case small:
			smallZip = append(smallZip, p)
		case !canRange && entry.LFS != nil:
			cov.unscannedLFS++
			set(p, CovNotChecked, "Git LFS container not inspected (fetcher does not support byte-range reads)", false)
		case !canRange:
			cov.unscannedSize++
			set(p, CovNotChecked, "container exceeds size limit and fetcher does not support byte-range reads", false)
		default:
			rangedZip = append(rangedZip, p)
		}
	}

	sort.Strings(smallZip)
	if len(smallZip) > a.opts.MaxFiles {
		for _, p := range smallZip[a.opts.MaxFiles:] {
			set(p, CovNotChecked, "container skipped by analysis file limit", false)
		}
		cov.unscannedLimit += len(smallZip) - a.opts.MaxFiles
		smallZip = smallZip[:a.opts.MaxFiles]
	}
	sort.Strings(rangedZip)
	if len(rangedZip) > a.opts.MaxFiles {
		for _, p := range rangedZip[a.opts.MaxFiles:] {
			set(p, CovNotChecked, "container skipped by analysis file limit", false)
		}
		cov.unscannedLimit += len(rangedZip) - a.opts.MaxFiles
		rangedZip = rangedZip[:a.opts.MaxFiles]
	}

	var analyzed []string
	var findings []finding.Finding

	for _, file := range smallZip {
		raw, err := a.f.Raw(ctx, a.opts.RepoType, a.opts.RepoID, a.rev, file)
		if err != nil {
			if hf.IsNotFound(err) || errors.Is(err, hf.ErrTooLarge) {
				cov.unscannedFetched++
				set(file, CovFailed, "container could not be fetched for inspection (not found or too large)", false)
				continue
			}
			return analyzed, findings, outcomes, fmt.Errorf("reading container %s: %w", file, err)
		}
		if int64(len(raw)) > a.opts.MaxFileBytes || isLFSPointer(raw) {
			cov.unscannedFetched++
			set(file, CovFailed, "container could not be inspected (exceeded size limit or unexpected Git LFS pointer)", false)
			continue
		}
		analyzed = append(analyzed, file)
		fs, partial, parsed := scanZipContainer(file, raw)
		findings = append(findings, fs...)
		if !parsed {
			cov.unscannedFetched++
			set(file, CovFailed, "container could not be parsed as a ZIP archive; entries and members were not inspected", false)
			continue
		}
		if partial {
			cov.centralDirOnly++
			set(file, CovPartial, "ZIP entry or nested-member inspection cap reached; remaining entries and member payloads are not inspected", false)
		} else {
			cov.fullScanned++
			set(file, CovPartial, "ZIP entry metadata and selected members inspected; other member payloads are not inspected", true)
		}
	}

	for _, file := range rangedZip {
		entry := a.fileIndex[file]
		size := entry.Size
		if entry.LFS != nil {
			size = entry.LFS.Size
		}
		if size < minZipEOCDSize {
			cov.rangeFailed++
			set(file, CovFailed, "container too small to hold a ZIP end-of-central-directory record", false)
			continue
		}
		tailLen := min(size, maxZipTailRangeBytes)
		offset := size - tailLen
		tail, outcome, err := a.readRange(ctx, rf, file, size, offset, tailLen, budget)
		if err != nil {
			return analyzed, findings, outcomes, err
		}
		switch outcome {
		case rangeOverBudget:
			cov.budgetExhausted++
			set(file, CovNotChecked, "bounded byte-range budget exhausted before container inspection", false)
		case rangeFailed, rangeOverCap:
			cov.rangeFailed++
			set(file, CovFailed, "bounded tail byte-range read failed or the central directory exceeds the range cap", false)
		case rangeScanned:
			fs, incomplete := ScanZipCentralDirTail(file, tail, size)
			findings = append(findings, fs...)
			analyzed = append(analyzed, file)
			if incomplete {
				cov.centralDirOnly++
				set(file, CovPartial, "ZIP central directory read via bounded byte-range only in part; member bodies are not inspected", false)
			} else {
				cov.fullScanned++
				set(file, CovPartial, "ZIP central directory read via bounded byte-range; member bodies are not inspected", true)
			}
		}
	}

	if inc := cov.incomplete(); inc > 0 {
		findings = append(findings, finding.Finding{
			Rule:     RuleLimit,
			Severity: finding.SeverityInfo,
			Title:    containerNoticeTitle,
			Message: fmt.Sprintf("%d model archive/container file(s) were not or only partly inspected "+
				"(central-directory-only without inner member bodies: %d, stream archives without random-access index: %d, "+
				"Git LFS without range support: %d, over %d-byte limit: %d, over %d-file limit: %d, "+
				"unreadable or LFS pointer: %d, tail byte-range refused or central directory > %d bytes: %d, "+
				"range budget exhausted: %d); %d ZIP container(s) were fully inspected.",
				inc, cov.centralDirOnly, cov.opaqueArchive, cov.unscannedLFS,
				a.opts.MaxFileBytes, cov.unscannedSize, a.opts.MaxFiles, cov.unscannedLimit,
				cov.unscannedFetched, maxZipTailRangeBytes, cov.rangeFailed, cov.budgetExhausted,
				cov.fullScanned),
			Remediation: "Do not treat uninspected or directory-only archives as clean; inspect nested members out-of-band before unpacking or loading.",
		})
	}

	return analyzed, findings, outcomes, nil
}
