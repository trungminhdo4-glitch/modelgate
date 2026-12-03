package scan

import (
	"fmt"
	"strings"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
)

// RuleONNXExternalData flags ONNX TensorProto external_data location paths
// that attempt directory traversal or escape the model directory.
const RuleONNXExternalData = "MG-ONNX-001"

const (
	// Defensive bounds for the zero-dep protobuf wire parser.
	maxONNXDepth    = 16
	maxONNXFields   = 200_000
	maxONNXFindings = 32
)

// Protobuf wire types.
const (
	pbWireVarint  = 0
	pbWireFixed64 = 1
	pbWireBytes   = 2
	pbWireFixed32 = 5
)

// Verified ONNX protobuf field numbers from onnx.proto:
//   - ModelProto.graph = 7 (GraphProto)
//   - GraphProto.node = 1 (repeated NodeProto)
//   - GraphProto.initializer = 5 (repeated TensorProto)
//   - GraphProto.sparse_initializer = 15 (repeated SparseTensorProto)
//   - SparseTensorProto.values = 1 (TensorProto), indices = 2 (TensorProto)
//   - NodeProto.attribute = 5 (repeated AttributeProto)
//   - AttributeProto.t = 5 (TensorProto), g = 6 (GraphProto),
//     tensors = 10 (repeated TensorProto), graphs = 11 (repeated GraphProto)
//   - TensorProto.name = 8 (string), external_data = 13 (repeated StringStringEntryProto)
//   - StringStringEntryProto.key = 1 (string), value = 2 (string)
const (
	onnxModelFieldGraph = 7

	onnxGraphFieldNode              = 1
	onnxGraphFieldInitializer       = 5
	onnxGraphFieldSparseInitializer = 15

	onnxSparseFieldValues  = 1
	onnxSparseFieldIndices = 2

	onnxNodeFieldAttribute = 5

	onnxAttrFieldT       = 5
	onnxAttrFieldG       = 6
	onnxAttrFieldTensors = 10
	onnxAttrFieldGraphs  = 11

	onnxTensorFieldName         = 8
	onnxTensorFieldExternalData = 13

	onnxEntryFieldKey   = 1
	onnxEntryFieldValue = 2
)

var onnxExternalDataRefs = []string{
	"https://github.com/onnx/onnx/blob/main/docs/ExternalDataSecurity.md",
	"https://nvd.nist.gov/vuln/detail/CVE-2024-27318",
	"https://nvd.nist.gov/vuln/detail/CVE-2025-51480",
	"https://cwe.mitre.org/data/definitions/22.html",
}

type onnxScanner struct {
	file     string
	fields   int
	findings []finding.Finding
}

// ScanONNXExternalData parses an ONNX ModelProto using a minimal, zero-dep,
// bounded protobuf wire parser and flags any TensorProto external_data
// location entry that uses path traversal, absolute paths, drive letters,
// backslashes, or NUL bytes.
func ScanONNXExternalData(file string, data []byte) []finding.Finding {
	if spoof := DetectFormatSpoof(file, data, int64(len(data))); spoof != nil {
		return []finding.Finding{*spoof}
	}
	s := &onnxScanner{file: file}
	s.scanModel(data, 0)
	return s.findings
}

func (s *onnxScanner) atLimit() bool {
	return s.fields >= maxONNXFields || len(s.findings) >= maxONNXFindings
}

func readProtoVarint(b []byte) (uint64, int, bool) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		if i == 9 && c > 1 {
			return 0, 0, false
		}
		v |= uint64(c&0x7f) << (7 * uint(i))
		if c < 0x80 {
			return v, i + 1, true
		}
	}
	return 0, 0, false
}

// nextProtoField consumes one protobuf wire field from b. For wire type 2
// (length-delimited), payload holds the sub-slice; for other supported wire
// types, payload is nil. Returns ok=false on malformed or truncated input.
func nextProtoField(b []byte) (fieldNum uint64, wireType uint64, payload []byte, rest []byte, ok bool) {
	tag, n, valid := readProtoVarint(b)
	if !valid || tag == 0 {
		return 0, 0, nil, nil, false
	}
	b = b[n:]
	fieldNum = tag >> 3
	wireType = tag & 0x7
	if fieldNum == 0 {
		return 0, 0, nil, nil, false
	}
	switch wireType {
	case pbWireVarint:
		_, vn, vOK := readProtoVarint(b)
		if !vOK {
			return 0, 0, nil, nil, false
		}
		return fieldNum, wireType, nil, b[vn:], true
	case pbWireFixed64:
		if len(b) < 8 {
			return 0, 0, nil, nil, false
		}
		return fieldNum, wireType, nil, b[8:], true
	case pbWireBytes:
		length, ln, lOK := readProtoVarint(b)
		if !lOK {
			return 0, 0, nil, nil, false
		}
		b = b[ln:]
		if length > uint64(len(b)) {
			return 0, 0, nil, nil, false
		}
		return fieldNum, wireType, b[:length], b[length:], true
	case pbWireFixed32:
		if len(b) < 4 {
			return 0, 0, nil, nil, false
		}
		return fieldNum, wireType, nil, b[4:], true
	default:
		// Deprecated group wire types (3, 4) or invalid wire types (6, 7).
		return 0, 0, nil, nil, false
	}
}

func (s *onnxScanner) scanModel(b []byte, depth int) {
	if depth >= maxONNXDepth {
		return
	}
	for len(b) > 0 && !s.atLimit() {
		s.fields++
		num, wt, payload, rest, ok := nextProtoField(b)
		if !ok {
			return
		}
		b = rest
		if num == onnxModelFieldGraph && wt == pbWireBytes {
			s.scanGraph(payload, depth+1)
		}
	}
}

func (s *onnxScanner) scanGraph(b []byte, depth int) {
	if depth >= maxONNXDepth {
		return
	}
	for len(b) > 0 && !s.atLimit() {
		s.fields++
		num, wt, payload, rest, ok := nextProtoField(b)
		if !ok {
			return
		}
		b = rest
		if wt != pbWireBytes {
			continue
		}
		switch num {
		case onnxGraphFieldInitializer:
			s.scanTensor(payload, depth+1)
		case onnxGraphFieldNode:
			s.scanNode(payload, depth+1)
		case onnxGraphFieldSparseInitializer:
			s.scanSparseTensor(payload, depth+1)
		}
	}
}

func (s *onnxScanner) scanSparseTensor(b []byte, depth int) {
	if depth >= maxONNXDepth {
		return
	}
	for len(b) > 0 && !s.atLimit() {
		s.fields++
		num, wt, payload, rest, ok := nextProtoField(b)
		if !ok {
			return
		}
		b = rest
		if wt == pbWireBytes && (num == onnxSparseFieldValues || num == onnxSparseFieldIndices) {
			s.scanTensor(payload, depth+1)
		}
	}
}

func (s *onnxScanner) scanNode(b []byte, depth int) {
	if depth >= maxONNXDepth {
		return
	}
	for len(b) > 0 && !s.atLimit() {
		s.fields++
		num, wt, payload, rest, ok := nextProtoField(b)
		if !ok {
			return
		}
		b = rest
		if num == onnxNodeFieldAttribute && wt == pbWireBytes {
			s.scanAttribute(payload, depth+1)
		}
	}
}

func (s *onnxScanner) scanAttribute(b []byte, depth int) {
	if depth >= maxONNXDepth {
		return
	}
	for len(b) > 0 && !s.atLimit() {
		s.fields++
		num, wt, payload, rest, ok := nextProtoField(b)
		if !ok {
			return
		}
		b = rest
		if wt != pbWireBytes {
			continue
		}
		switch num {
		case onnxAttrFieldT, onnxAttrFieldTensors:
			s.scanTensor(payload, depth+1)
		case onnxAttrFieldG, onnxAttrFieldGraphs:
			s.scanGraph(payload, depth+1)
		}
	}
}

func (s *onnxScanner) scanTensor(b []byte, depth int) {
	if depth >= maxONNXDepth {
		return
	}
	var tensorName string
	var locations []string
	for len(b) > 0 && !s.atLimit() {
		s.fields++
		num, wt, payload, rest, ok := nextProtoField(b)
		if !ok {
			break
		}
		b = rest
		if wt != pbWireBytes {
			continue
		}
		switch num {
		case onnxTensorFieldName:
			tensorName = string(payload)
		case onnxTensorFieldExternalData:
			if key, val, ok := parseONNXStringEntry(payload); ok && key == "location" {
				locations = append(locations, val)
			}
		}
	}

	for _, loc := range locations {
		if len(s.findings) >= maxONNXFindings {
			return
		}
		reason, unsafe := checkONNXExternalLocation(loc)
		if !unsafe {
			continue
		}
		evidence := loc
		if len(evidence) > 160 {
			evidence = evidence[:160] + "..."
		}
		target := "an ONNX tensor"
		if tensorName != "" {
			target = fmt.Sprintf("ONNX tensor %q", tensorName)
		}
		s.findings = append(s.findings, finding.Finding{
			Rule:        RuleONNXExternalData,
			Severity:    finding.SeverityHigh,
			Title:       "Unsafe ONNX external_data location path",
			Message:     fmt.Sprintf("%s in %s sets external_data location=%q (%s), which can trigger arbitrary file read or write outside the model directory.", target, s.file, evidence, reason),
			File:        s.file,
			Evidence:    evidence,
			Remediation: "Ensure every ONNX external_data location is a plain relative POSIX path inside the model directory with no '..' segments, leading slashes, drive letters, backslashes, or NUL bytes.",
			References:  onnxExternalDataRefs,
		})
	}
}

func parseONNXStringEntry(b []byte) (key, val string, ok bool) {
	for len(b) > 0 {
		num, wt, payload, rest, valid := nextProtoField(b)
		if !valid {
			return "", "", false
		}
		b = rest
		if wt != pbWireBytes {
			continue
		}
		switch num {
		case onnxEntryFieldKey:
			key = string(payload)
		case onnxEntryFieldValue:
			val = string(payload)
		}
	}
	return key, val, true
}

func checkONNXExternalLocation(loc string) (string, bool) {
	if loc == "" {
		return "", false
	}
	if strings.ContainsRune(loc, '\x00') {
		return "contains NUL byte", true
	}
	if strings.ContainsRune(loc, '\\') {
		return "contains backslash separator", true
	}
	if strings.HasPrefix(loc, "/") {
		return "uses absolute path", true
	}
	if len(loc) >= 2 && ((loc[0] >= 'A' && loc[0] <= 'Z') || (loc[0] >= 'a' && loc[0] <= 'z')) && loc[1] == ':' {
		return "uses Windows drive letter", true
	}
	for _, seg := range strings.Split(loc, "/") {
		if seg == ".." {
			return "uses '..' path traversal", true
		}
	}
	return "", false
}
