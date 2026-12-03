package scan

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
)

// RuleGGUFHeader flags malformed, truncated, or oversized GGUF v2/v3 headers
// and metadata tables. Embedded Jinja2 chat templates are scanned via
// ScanChatTemplate (RuleChatTemplateInjection / MG-TMPL-001).
const RuleGGUFHeader = "MG-GGUF-001"

const (
	ggufMagic         = "GGUF"
	ggufMinHeaderSize = 24 // 4B magic + 4B version + 8B tensor_count + 8B metadata_kv_count

	// Defensive parser caps to prevent OOM / CPU DoS on hostile inputs.
	maxGGUFTensorCount = 1_000_000
	maxGGUFKVCount     = 65_536
	maxGGUFKeyBytes    = 65_536
	maxGGUFStringBytes = 1 << 20 // 1 MiB
	maxGGUFArrayLen    = 1_000_000
	maxGGUFArrayDepth  = 4
	maxGGUFSteps       = 1_000_000
)

// GGUF metadata value types per the GGUF v2/v3 specification.
const (
	ggufTypeUint8   uint32 = 0
	ggufTypeInt8    uint32 = 1
	ggufTypeUint16  uint32 = 2
	ggufTypeInt16   uint32 = 3
	ggufTypeUint32  uint32 = 4
	ggufTypeInt32   uint32 = 5
	ggufTypeFloat32 uint32 = 6
	ggufTypeBool    uint32 = 7
	ggufTypeString  uint32 = 8
	ggufTypeArray   uint32 = 9
	ggufTypeUint64  uint32 = 10
	ggufTypeInt64   uint32 = 11
	ggufTypeFloat64 uint32 = 12
)

var ggufRefs = []string{
	"https://github.com/ggml-org/ggml/blob/master/docs/gguf.md",
}

func ggufFinding(file string, sev finding.Severity, title, msg, evidence string) finding.Finding {
	return finding.Finding{
		Rule:        RuleGGUFHeader,
		Severity:    sev,
		Title:       title,
		Message:     msg,
		File:        file,
		Evidence:    evidence,
		Remediation: "Verify the GGUF artifact integrity and provenance before loading it in an inference runtime.",
		References:  ggufRefs,
	}
}

type ggufReader struct {
	data  []byte
	pos   uint64
	steps int
}

func (r *ggufReader) remaining() uint64 {
	if r.pos >= uint64(len(r.data)) {
		return 0
	}
	return uint64(len(r.data)) - r.pos
}

func (r *ggufReader) readUint32() (uint32, bool) {
	if r.remaining() < 4 {
		return 0, false
	}
	v := binary.LittleEndian.Uint32(r.data[r.pos : r.pos+4])
	r.pos += 4
	return v, true
}

func (r *ggufReader) readUint64() (uint64, bool) {
	if r.remaining() < 8 {
		return 0, false
	}
	v := binary.LittleEndian.Uint64(r.data[r.pos : r.pos+8])
	r.pos += 8
	return v, true
}

func (r *ggufReader) skipBytes(n uint64) bool {
	if n > r.remaining() {
		return false
	}
	r.pos += n
	return true
}

func (r *ggufReader) readString(maxLen uint64) (string, bool, bool) {
	n, ok := r.readUint64()
	if !ok {
		return "", false, false
	}
	if n > maxLen {
		return "", false, true // oversized
	}
	if n > r.remaining() {
		return "", false, false // truncated
	}
	s := string(r.data[r.pos : r.pos+n])
	r.pos += n
	return s, true, false
}

func ggufScalarSize(vtype uint32) (uint64, bool) {
	switch vtype {
	case ggufTypeUint8, ggufTypeInt8, ggufTypeBool:
		return 1, true
	case ggufTypeUint16, ggufTypeInt16:
		return 2, true
	case ggufTypeUint32, ggufTypeInt32, ggufTypeFloat32:
		return 4, true
	case ggufTypeUint64, ggufTypeInt64, ggufTypeFloat64:
		return 8, true
	default:
		return 0, false
	}
}

type ggufErrKind int

const (
	ggufOK ggufErrKind = iota
	ggufTruncated
	ggufOversized
	ggufMalformed
)

func (r *ggufReader) skipValue(vtype uint32, depth int) (ggufErrKind, string) {
	r.steps++
	if r.steps > maxGGUFSteps {
		return ggufOversized, fmt.Sprintf("metadata parse steps exceeded cap %d", maxGGUFSteps)
	}
	if sz, ok := ggufScalarSize(vtype); ok {
		if !r.skipBytes(sz) {
			return ggufTruncated, fmt.Sprintf("truncated scalar value (type %d)", vtype)
		}
		return ggufOK, ""
	}
	switch vtype {
	case ggufTypeString:
		n, ok := r.readUint64()
		if !ok {
			return ggufTruncated, "truncated string length"
		}
		if n > maxGGUFStringBytes {
			return ggufOversized, fmt.Sprintf("string length %d exceeds cap %d", n, maxGGUFStringBytes)
		}
		if !r.skipBytes(n) {
			return ggufTruncated, fmt.Sprintf("truncated string value (len=%d)", n)
		}
		return ggufOK, ""
	case ggufTypeArray:
		if depth >= maxGGUFArrayDepth {
			return ggufOversized, fmt.Sprintf("array nesting depth exceeded cap %d", maxGGUFArrayDepth)
		}
		elemType, ok := r.readUint32()
		if !ok {
			return ggufTruncated, "truncated array element type"
		}
		count, ok := r.readUint64()
		if !ok {
			return ggufTruncated, "truncated array length"
		}
		if count > maxGGUFArrayLen {
			return ggufOversized, fmt.Sprintf("array length %d exceeds cap %d", count, maxGGUFArrayLen)
		}
		if elemSz, isScalar := ggufScalarSize(elemType); isScalar {
			// Overflow-safe check: count * elemSz <= remaining.
			if count > r.remaining()/elemSz {
				return ggufTruncated, fmt.Sprintf("truncated scalar array (count=%d elem_size=%d)", count, elemSz)
			}
			r.pos += count * elemSz
			return ggufOK, ""
		}
		for i := uint64(0); i < count; i++ {
			if kind, detail := r.skipValue(elemType, depth+1); kind != ggufOK {
				return kind, detail
			}
		}
		return ggufOK, ""
	default:
		return ggufMalformed, fmt.Sprintf("unknown GGUF metadata value type %d", vtype)
	}
}

// ScanGGUFHeader statically parses a GGUF v2/v3 header and metadata KV table.
// It enforces strict bounds on counts, string lengths, and integer arithmetic,
// and forwards any tokenizer.chat_template string values to ScanChatTemplate.
func ScanGGUFHeader(file string, header []byte) []finding.Finding {
	findings, _ := scanGGUF(file, header, false)
	return findings
}

// ScanGGUFHeaderPrefix scans the first bytes of a larger GGUF file. Running
// out of bytes is not a defect here: it returns incomplete=true instead of a
// truncation finding, together with every finding raised before that point.
// An incomplete result means the KV section was only partly covered.
func ScanGGUFHeaderPrefix(file string, prefix []byte) (findings []finding.Finding, incomplete bool) {
	return scanGGUF(file, prefix, true)
}

func scanGGUF(file string, header []byte, prefix bool) ([]finding.Finding, bool) {
	if spoof := DetectFormatSpoof(file, header, -1); spoof != nil {
		return []finding.Finding{*spoof}, false
	}
	if len(header) < ggufMinHeaderSize {
		if prefix {
			return nil, true
		}
		return []finding.Finding{ggufFinding(
			file,
			finding.SeverityMedium,
			"Truncated GGUF header",
			fmt.Sprintf("GGUF file %s has only %d byte(s); expected at least %d bytes.", file, len(header), ggufMinHeaderSize),
			fmt.Sprintf("len=%d", len(header)),
		)}, false
	}
	if string(header[:4]) != ggufMagic {
		return []finding.Finding{ggufFinding(
			file,
			finding.SeverityMedium,
			"Invalid GGUF magic header",
			fmt.Sprintf("GGUF file %s does not start with the 4-byte %q magic header.", file, ggufMagic),
			fmt.Sprintf("magic=%x", header[:4]),
		)}, false
	}

	r := &ggufReader{data: header, pos: 4}
	version, _ := r.readUint32()
	if version != 2 && version != 3 {
		return []finding.Finding{ggufFinding(
			file,
			finding.SeverityMedium,
			"Unsupported or malformed GGUF version",
			fmt.Sprintf("GGUF file %s declares version %d; expected GGUF v2 or v3.", file, version),
			fmt.Sprintf("version=%d", version),
		)}, false
	}

	tensorCount, _ := r.readUint64()
	if tensorCount > maxGGUFTensorCount {
		return []finding.Finding{ggufFinding(
			file,
			finding.SeverityHigh,
			"Oversized GGUF tensor count",
			fmt.Sprintf("GGUF file %s declares %d tensors (cap %d), risking parser overflow or memory exhaustion.", file, tensorCount, maxGGUFTensorCount),
			fmt.Sprintf("tensor_count=%d", tensorCount),
		)}, false
	}

	kvCount, _ := r.readUint64()
	if kvCount > maxGGUFKVCount {
		return []finding.Finding{ggufFinding(
			file,
			finding.SeverityHigh,
			"Oversized GGUF metadata KV count",
			fmt.Sprintf("GGUF file %s declares %d metadata KV entries (cap %d), risking parser overflow or memory exhaustion.", file, kvCount, maxGGUFKVCount),
			fmt.Sprintf("metadata_kv_count=%d", kvCount),
		)}, false
	}

	var findings []finding.Finding
	for i := uint64(0); i < kvCount; i++ {
		key, ok, oversized := r.readString(maxGGUFKeyBytes)
		if oversized {
			findings = append(findings, ggufFinding(
				file,
				finding.SeverityHigh,
				"Oversized GGUF metadata key",
				fmt.Sprintf("GGUF metadata entry %d in %s declares a key exceeding %d bytes.", i, file, maxGGUFKeyBytes),
				fmt.Sprintf("kv_index=%d", i),
			))
			return findings, false
		}
		if !ok {
			if prefix {
				return findings, true
			}
			findings = append(findings, ggufFinding(
				file,
				finding.SeverityMedium,
				"Truncated GGUF metadata key",
				fmt.Sprintf("GGUF metadata entry %d in %s ended unexpectedly while reading key.", i, file),
				fmt.Sprintf("kv_index=%d", i),
			))
			return findings, false
		}

		vtype, ok := r.readUint32()
		if !ok {
			if prefix {
				return findings, true
			}
			findings = append(findings, ggufFinding(
				file,
				finding.SeverityMedium,
				"Truncated GGUF metadata value type",
				fmt.Sprintf("GGUF metadata key %q in %s is missing its value type.", key, file),
				key,
			))
			return findings, false
		}

		if (key == "tokenizer.chat_template" || strings.HasPrefix(key, "tokenizer.chat_template.")) && vtype == ggufTypeString {
			tmpl, ok, oversized := r.readString(maxGGUFStringBytes)
			if oversized {
				findings = append(findings, ggufFinding(
					file,
					finding.SeverityHigh,
					"Oversized GGUF chat_template string",
					fmt.Sprintf("GGUF metadata key %q in %s exceeds the %d-byte string cap.", key, file, maxGGUFStringBytes),
					key,
				))
				return findings, false
			}
			if !ok {
				if prefix {
					return findings, true
				}
				findings = append(findings, ggufFinding(
					file,
					finding.SeverityMedium,
					"Truncated GGUF chat_template string",
					fmt.Sprintf("GGUF metadata key %q in %s ended unexpectedly while reading template bytes.", key, file),
					key,
				))
				return findings, false
			}
			label := fmt.Sprintf("%s#%s", file, key)
			findings = append(findings, ScanChatTemplate(label, tmpl)...)
			continue
		}

		if kind, detail := r.skipValue(vtype, 0); kind != ggufOK {
			if prefix && kind == ggufTruncated {
				return findings, true
			}
			sev := finding.SeverityMedium
			title := "Malformed GGUF metadata value"
			if kind == ggufOversized {
				sev = finding.SeverityHigh
				title = "Oversized GGUF metadata value"
			} else if kind == ggufTruncated {
				title = "Truncated GGUF metadata value"
			}
			findings = append(findings, ggufFinding(
				file,
				sev,
				title,
				fmt.Sprintf("GGUF metadata key %q in %s: %s.", key, file, detail),
				key,
			))
			return findings, false
		}
	}

	return findings, false
}
