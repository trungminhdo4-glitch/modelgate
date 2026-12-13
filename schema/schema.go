// Package schema embeds the published JSON Schema of the ModelGate JSON report
// so tests can check the producer against its own contract.
package schema

import _ "embed"

// ReportV1 is the JSON Schema (draft-07) of report schema_version 1.0.
//
//go:embed report-1.0.schema.json
var ReportV1 []byte
