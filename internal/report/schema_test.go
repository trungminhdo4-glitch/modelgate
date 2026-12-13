package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/trungminhdo4-glitch/modelgate/internal/finding"
	"github.com/trungminhdo4-glitch/modelgate/internal/pin"
	"github.com/trungminhdo4-glitch/modelgate/schema"
)

// checkSchema is a deliberately small draft-07 checker for the keywords used in
// schema/report-1.0.schema.json. It fails closed on any keyword it does not know,
// so the schema cannot silently grow beyond what this test enforces.
func checkSchema(root, s map[string]any, v any, at string) []string {
	if ref, ok := s["$ref"].(string); ok {
		name := strings.TrimPrefix(ref, "#/definitions/")
		def, ok := root["definitions"].(map[string]any)[name].(map[string]any)
		if !ok {
			return []string{at + ": unresolved $ref " + ref}
		}
		return checkSchema(root, def, v, at)
	}
	var errs []string
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		kw := s[k]
		switch k {
		case "$schema", "$id", "title", "description", "format", "definitions":
		case "type":
			if !typeOK(kw, v) {
				errs = append(errs, fmt.Sprintf("%s: type %v, got %T", at, kw, v))
			}
		case "const":
			if fmt.Sprint(kw) != fmt.Sprint(v) {
				errs = append(errs, fmt.Sprintf("%s: const %v, got %v", at, kw, v))
			}
		case "enum":
			found := false
			for _, e := range kw.([]any) {
				if fmt.Sprint(e) == fmt.Sprint(v) {
					found = true
				}
			}
			if !found {
				errs = append(errs, fmt.Sprintf("%s: %v not in enum %v", at, v, kw))
			}
		case "minLength":
			if str, ok := v.(string); ok && float64(len(str)) < kw.(float64) {
				errs = append(errs, at+": shorter than minLength")
			}
		case "minimum":
			if n, ok := v.(float64); ok && n < kw.(float64) {
				errs = append(errs, at+": below minimum")
			}
		case "pattern":
			if str, ok := v.(string); ok && !regexp.MustCompile(kw.(string)).MatchString(str) {
				errs = append(errs, fmt.Sprintf("%s: %q does not match %s", at, str, kw))
			}
		case "required":
			if obj, ok := v.(map[string]any); ok {
				for _, r := range kw.([]any) {
					if _, ok := obj[r.(string)]; !ok {
						errs = append(errs, fmt.Sprintf("%s: missing required %q", at, r))
					}
				}
			}
		case "properties", "additionalProperties":
			obj, ok := v.(map[string]any)
			if !ok || k == "additionalProperties" {
				continue
			}
			props := kw.(map[string]any)
			for name, val := range obj {
				ps, declared := props[name].(map[string]any)
				if !declared {
					if s["additionalProperties"] == false {
						errs = append(errs, fmt.Sprintf("%s: undeclared field %q", at, name))
					}
					continue
				}
				errs = append(errs, checkSchema(root, ps, val, at+"."+name)...)
			}
		case "items":
			if arr, ok := v.([]any); ok {
				for i, item := range arr {
					errs = append(errs, checkSchema(root, kw.(map[string]any), item, fmt.Sprintf("%s[%d]", at, i))...)
				}
			}
		default:
			errs = append(errs, at+": schema keyword not supported by this checker: "+k)
		}
	}
	return errs
}

func typeOK(kw, v any) bool {
	types, ok := kw.([]any)
	if !ok {
		types = []any{kw}
	}
	for _, t := range types {
		switch t {
		case "object":
			if _, ok := v.(map[string]any); ok {
				return true
			}
		case "array":
			if _, ok := v.([]any); ok {
				return true
			}
		case "string":
			if _, ok := v.(string); ok {
				return true
			}
		case "boolean":
			if _, ok := v.(bool); ok {
				return true
			}
		case "integer":
			if n, ok := v.(float64); ok && n == float64(int64(n)) {
				return true
			}
		case "null":
			if v == nil {
				return true
			}
		}
	}
	return false
}

func validateAgainstSchema(t *testing.T, data []byte) []string {
	t.Helper()
	var root map[string]any
	if err := json.Unmarshal(schema.ReportV1, &root); err != nil {
		t.Fatalf("schema is not JSON: %v", err)
	}
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("report is not JSON: %v", err)
	}
	return checkSchema(root, root, doc, "$")
}

func fullyPopulatedReport(t *testing.T) []byte {
	t.Helper()
	res := coverageResult()
	res.PinnedRevision = "pinned01"
	f := finding.Finding{Rule: "MG-CMD-002", Severity: finding.SeverityCritical, Title: "t", Message: "m",
		File: "modeling_clean.py", Line: 3, Evidence: "e", Remediation: "r", References: []string{"x"}}
	res.Findings = []finding.Finding{f}
	res.Delta = &pin.Delta{Pinned: "pinned01", Current: fixtureSHA,
		Changes:     []pin.FileChange{{Path: "modeling_clean.py", Change: "modified"}},
		NewFindings: []finding.Finding{f}, ResolvedFindings: []finding.Finding{f}}
	data, err := build(t, res, "high").JSON()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestJSONReportMatchesPublishedSchema(t *testing.T) {
	for name, data := range map[string][]byte{
		"populated": fullyPopulatedReport(t),
		"minimal":   mustJSON(t, build(t, fixtureResult(), "high")),
	} {
		if errs := validateAgainstSchema(t, data); len(errs) > 0 {
			t.Errorf("%s report violates schema/report-1.0.schema.json:\n%s", name, strings.Join(errs, "\n"))
		}
	}
}

func TestSchemaCheckerRejectsDrift(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(fullyPopulatedReport(t), &doc); err != nil {
		t.Fatal(err)
	}
	doc["unexpected_top_level"] = true
	delete(doc["repo"].(map[string]any), "id")
	doc["analysis"].(map[string]any)["scan_coverage"].(map[string]any)["artifacts"].([]any)[0].(map[string]any)["status"] = "safe"
	data, _ := json.Marshal(doc)
	got := strings.Join(validateAgainstSchema(t, data), "\n")
	for _, want := range []string{`undeclared field "unexpected_top_level"`, `missing required "id"`, `safe not in enum`} {
		if !strings.Contains(got, want) {
			t.Errorf("checker missed %q; got:\n%s", want, got)
		}
	}
}

func mustJSON(t *testing.T, r *Report) []byte {
	t.Helper()
	data, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	return data
}
