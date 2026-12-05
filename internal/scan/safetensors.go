package scan

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"unicode/utf8"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
)

// RuleSafetensorsIntegrity flags malformed, oversized, or offset-inconsistent
// Safetensors file headers.
const RuleSafetensorsIntegrity = "MG-ST-001"

const (
	// maxSafetensorsHeaderBytes matches the official Hugging Face safetensors
	// 100 MB header cap designed to prevent memory-exhaustion DoS.
	maxSafetensorsHeaderBytes = 100_000_000
	// maxSafetensorsTensors bounds per-file tensor metadata entries parsed.
	maxSafetensorsTensors = 200_000
)

var safetensorsRefs = []string{
	"https://huggingface.co/docs/safetensors/index",
	"https://github.com/huggingface/safetensors",
}

type safetensorsTensorMeta struct {
	DType       string  `json:"dtype"`
	Shape       []int64 `json:"shape"`
	DataOffsets []int64 `json:"data_offsets"`
}

type safetensorsSpan struct {
	name  string
	begin int64
	end   int64
}

func stFinding(file string, sev finding.Severity, title, msg, evidence string) finding.Finding {
	return finding.Finding{
		Rule:        RuleSafetensorsIntegrity,
		Severity:    sev,
		Title:       title,
		Message:     msg,
		File:        file,
		Evidence:    evidence,
		Remediation: "Verify the safetensors artifact integrity and regenerate it from trusted weights before loading.",
		References:  safetensorsRefs,
	}
}

// ScanSafetensorsHeader validates a Safetensors file header (8-byte LE uint64
// length prefix + N-byte UTF-8 JSON metadata) and checks tensor data_offsets
// against totalFileSize when totalFileSize >= 0. Pass totalFileSize < 0 when
// only a header prefix is available and total file size is unknown.
func ScanSafetensorsHeader(file string, header []byte, totalFileSize int64) []finding.Finding {
	if spoof := DetectFormatSpoof(file, header, totalFileSize); spoof != nil {
		return []finding.Finding{*spoof}
	}
	if len(header) < 8 {
		return []finding.Finding{stFinding(
			file,
			finding.SeverityMedium,
			"Truncated Safetensors header",
			fmt.Sprintf("Safetensors file %s has only %d byte(s); expected at least an 8-byte header length prefix.", file, len(header)),
			fmt.Sprintf("len=%d", len(header)),
		)}
	}

	headerLen := binary.LittleEndian.Uint64(header[:8])
	if headerLen == 0 {
		return []finding.Finding{stFinding(
			file,
			finding.SeverityMedium,
			"Empty Safetensors header",
			fmt.Sprintf("Safetensors file %s declares a zero-length JSON metadata header.", file),
			"header_len=0",
		)}
	}
	if headerLen > maxSafetensorsHeaderBytes || headerLen > uint64(math.MaxInt64-8) {
		return []finding.Finding{stFinding(
			file,
			finding.SeverityHigh,
			"Oversized Safetensors header length",
			fmt.Sprintf("Safetensors file %s declares header length %d bytes, exceeding the %d-byte safety cap (risk of parser memory exhaustion or integer overflow).", file, headerLen, maxSafetensorsHeaderBytes),
			fmt.Sprintf("header_len=%d", headerLen),
		)}
	}

	headerEnd := int64(8) + int64(headerLen)
	if totalFileSize >= 0 && headerEnd > totalFileSize {
		return []finding.Finding{stFinding(
			file,
			finding.SeverityHigh,
			"Safetensors header length exceeds file size",
			fmt.Sprintf("Safetensors file %s declares 8+%d=%d header bytes, exceeding total file size %d bytes.", file, headerLen, headerEnd, totalFileSize),
			fmt.Sprintf("header_end=%d file_size=%d", headerEnd, totalFileSize),
		)}
	}

	if uint64(len(header)-8) < headerLen {
		return []finding.Finding{stFinding(
			file,
			finding.SeverityMedium,
			"Incomplete Safetensors metadata buffer",
			fmt.Sprintf("Safetensors file %s declares %d-byte metadata header, but only %d metadata byte(s) are present.", file, headerLen, len(header)-8),
			fmt.Sprintf("declared=%d available=%d", headerLen, len(header)-8),
		)}
	}

	metaBytes := header[8 : 8+headerLen]
	if !utf8.Valid(metaBytes) || metaBytes[0] != '{' {
		return []finding.Finding{stFinding(
			file,
			finding.SeverityMedium,
			"Malformed Safetensors JSON header",
			fmt.Sprintf("Safetensors file %s metadata header is not a valid UTF-8 JSON object starting with '{'.", file),
			fmt.Sprintf("header_len=%d", headerLen),
		)}
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(metaBytes, &rawMap); err != nil {
		return []finding.Finding{stFinding(
			file,
			finding.SeverityMedium,
			"Malformed Safetensors JSON header",
			fmt.Sprintf("Safetensors file %s metadata header failed JSON parsing: %v.", file, err),
			fmt.Sprintf("header_len=%d", headerLen),
		)}
	}

	if len(rawMap) > maxSafetensorsTensors {
		return []finding.Finding{stFinding(
			file,
			finding.SeverityHigh,
			"Excessive Safetensors metadata entries",
			fmt.Sprintf("Safetensors file %s declares %d metadata entries (cap %d).", file, len(rawMap), maxSafetensorsTensors),
			fmt.Sprintf("entries=%d", len(rawMap)),
		)}
	}

	var dataLen int64 = -1
	if totalFileSize >= 0 {
		dataLen = totalFileSize - headerEnd
	}

	keys := make([]string, 0, len(rawMap))
	for k := range rawMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var spans []safetensorsSpan
	for _, name := range keys {
		raw := rawMap[name]
		if name == "__metadata__" {
			continue
		}
		var tm safetensorsTensorMeta
		if err := json.Unmarshal(raw, &tm); err != nil {
			return []finding.Finding{stFinding(
				file,
				finding.SeverityMedium,
				"Malformed Safetensors tensor entry",
				fmt.Sprintf("Tensor %q in %s has invalid metadata JSON: %v.", name, file, err),
				name,
			)}
		}
		if len(tm.DataOffsets) != 2 {
			return []finding.Finding{stFinding(
				file,
				finding.SeverityHigh,
				"Invalid Safetensors data_offsets",
				fmt.Sprintf("Tensor %q in %s has %d data_offsets element(s); expected [begin, end].", name, file, len(tm.DataOffsets)),
				name,
			)}
		}
		begin, end := tm.DataOffsets[0], tm.DataOffsets[1]
		if begin < 0 || end < 0 || begin > end {
			return []finding.Finding{stFinding(
				file,
				finding.SeverityHigh,
				"Invalid Safetensors data_offsets range",
				fmt.Sprintf("Tensor %q in %s has invalid data_offsets [%d, %d] (negative or inverted bounds).", name, file, begin, end),
				fmt.Sprintf("%s:[%d,%d]", name, begin, end),
			)}
		}
		if dataLen >= 0 && end > dataLen {
			return []finding.Finding{stFinding(
				file,
				finding.SeverityHigh,
				"Safetensors data_offsets exceeds file size",
				fmt.Sprintf("Tensor %q in %s references byte offset %d, exceeding available tensor buffer size %d.", name, file, end, dataLen),
				fmt.Sprintf("%s:[%d,%d]>%d", name, begin, end, dataLen),
			)}
		}
		if begin < end {
			spans = append(spans, safetensorsSpan{name: name, begin: begin, end: end})
		}
	}

	sort.Slice(spans, func(i, j int) bool {
		if spans[i].begin != spans[j].begin {
			return spans[i].begin < spans[j].begin
		}
		if spans[i].end != spans[j].end {
			return spans[i].end < spans[j].end
		}
		return spans[i].name < spans[j].name
	})
	for i := 1; i < len(spans); i++ {
		prev, cur := spans[i-1], spans[i]
		if prev.end > cur.begin {
			return []finding.Finding{stFinding(
				file,
				finding.SeverityHigh,
				"Overlapping Safetensors data_offsets",
				fmt.Sprintf("Tensors %q [%d, %d] and %q [%d, %d] overlap in %s, violating the Safetensors specification.", prev.name, prev.begin, prev.end, cur.name, cur.begin, cur.end, file),
				fmt.Sprintf("%s:[%d,%d] overlaps %s:[%d,%d]", prev.name, prev.begin, prev.end, cur.name, cur.begin, cur.end),
			)}
		}
	}

	return nil
}
