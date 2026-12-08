// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/starttls"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

func TestRenderEveryGoldenInAllFormats(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "testdata", "golden", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no report goldens found")
	}
	for _, path := range files {
		if filepath.Base(path) == "catalog.json" || strings.HasSuffix(filepath.Base(path), ".cbom.json") {
			continue
		}
		for _, format := range []report.Format{report.FormatText, report.FormatMarkdown, report.FormatPrometheus, report.FormatCBOM} {
			var out, stderr bytes.Buffer
			if code := render(string(ProgramPQCMap), []string{"--format", string(format), path}, &out, &stderr); code != 0 {
				t.Errorf("render %s %s: exit=%d stderr=%s", path, format, code, stderr.String())
			}
			if out.Len() == 0 {
				t.Errorf("render %s %s wrote no output", path, format)
			}
		}
	}
}

func TestCaddyMarkdownAndPrometheusGoldens(t *testing.T) {
	input := filepath.Join("..", "testdata", "golden", "integration-caddy-pragmatic.json")
	for _, tc := range []struct {
		format report.Format
		golden string
	}{
		{report.FormatMarkdown, "caddy-pragmatic.md"},
		{report.FormatPrometheus, "caddy-pragmatic.prom"},
	} {
		var out, stderr bytes.Buffer
		if code := render(string(ProgramPQCMap), []string{"--format", string(tc.format), input}, &out, &stderr); code != 0 {
			t.Fatalf("render %s exit=%d: %s", tc.format, code, stderr.String())
		}
		want, err := os.ReadFile(filepath.Join("..", "testdata", "golden", tc.golden))
		if err != nil {
			t.Fatal(err)
		}
		if *updateGolden {
			if err := os.WriteFile(filepath.Join("..", "testdata", "golden", tc.golden), out.Bytes(), 0644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if !bytes.Equal(out.Bytes(), want) {
			t.Errorf("%s differs from golden %s", tc.format, tc.golden)
		}
	}
}

func TestRenderMarkdownSanitizesHostileSSHBannerGolden(t *testing.T) {
	path := filepath.Join("..", "testdata", "golden", "integration-ssh-hostile.json")
	var out, stderr bytes.Buffer
	if code := render(string(ProgramPQCMap), []string{"--format", string(report.FormatMarkdown), path}, &out, &stderr); code != 0 {
		t.Fatalf("render hostile SSH report exit=%d stderr=%q", code, stderr.String())
	}
	if strings.ContainsAny(out.String(), "\x1b\r") || !strings.Contains(out.String(), `\u{1b}`) {
		t.Fatalf("hostile SSH banner was not safely escaped:\n%s", out.String())
	}
}

func TestRenderRejectsInvalidJSONAndUnknownSchema(t *testing.T) {
	for _, content := range []string{"not json", `{"schemaVersion":"` + string(report.ReportSchemaV1) + `99"}`} {
		path := filepath.Join(t.TempDir(), "report.json")
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		var out, stderr bytes.Buffer
		if code := render(string(ProgramPQCMap), []string{"--format", string(report.FormatText), path}, &out, &stderr); code != 2 {
			t.Errorf("content %q exit=%d stderr=%q", content, code, stderr.String())
		}
	}
}

func TestRenderReadsStdinDash(t *testing.T) {
	previous := stdin
	defer func() { stdin = previous }()
	stored := report.New(catalog.Pragmatic, "test", "test-sha")
	var input bytes.Buffer
	if err := stored.JSON(&input); err != nil {
		t.Fatal(err)
	}
	stdin = bytes.NewReader(input.Bytes())
	var out, stderr bytes.Buffer
	if code := render(string(ProgramPQCMap), []string{"--format", string(report.FormatText), operatorStdinPath}, &out, &stderr); code != 0 {
		t.Fatalf("render stdin exit=%d stderr=%q", code, stderr.String())
	}
}

func TestRenderAcceptsExactReportInputLimitAndRejectsOneMoreByte(t *testing.T) {
	stored := report.New(catalog.Pragmatic, "test", "test-sha")
	var encoded bytes.Buffer
	if err := stored.JSON(&encoded); err != nil {
		t.Fatal(err)
	}
	if encoded.Len() >= int(storedReportMaxBytes) {
		t.Fatal("minimal report exceeds input limit")
	}
	exact := append(encoded.Bytes(), bytes.Repeat([]byte(" "), int(storedReportMaxBytes)-encoded.Len())...)
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, exact, 0600); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	if code := render(string(ProgramPQCMap), []string{"--format", string(report.FormatPrometheus), path}, &out, &stderr); code != 0 {
		t.Fatalf("exact limit exit=%d stderr=%q", code, stderr.String())
	}
	if err := os.WriteFile(path, append(exact, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	stderr.Reset()
	if code := render(string(ProgramPQCMap), []string{"--format", string(report.FormatText), path}, &out, &stderr); code != 2 || !strings.Contains(stderr.String(), "report larger than 32 MiB") {
		t.Fatalf("max+1 exit=%d stderr=%q", code, stderr.String())
	}
}

func TestDecodeStoredReportRejectsUnknownFields(t *testing.T) {
	data, err := json.Marshal(map[string]any{"schemaVersion": string(report.ReportSchemaV1), "unexpected": true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeStoredReport(data); err == nil {
		t.Fatal("unknown report field accepted")
	}
}

func TestDecodeStoredReportRejectsWithTypedError(t *testing.T) {
	if _, err := decodeStoredReport([]byte("{")); !errors.Is(err, ErrInvalidStoredReport) {
		t.Fatalf("decode error = %v; want ErrInvalidStoredReport", err)
	}
}

func TestRenderExplainsToolFromNewerCatalog(t *testing.T) {
	stored := report.New(catalog.Pragmatic, "test-version", "test")
	stored.Targets = []report.Target{{
		ID: "dnssec://example.org", Tool: catalog.ToolID("dnssec-zone-next"), Address: "example.org", Name: "example.org",
		Verdict: catalog.Pass, Findings: []report.Finding{}, Observations: report.Observations{TLS: nil, SSH: nil}, Errors: []report.Error{},
	}}
	stored.Recount()
	path := filepath.Join(t.TempDir(), "report.json")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := stored.JSON(file); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	if code := render(string(ProgramPQCMap), []string{"--format", string(report.FormatText), path}, &out, &stderr); code != 2 || !strings.Contains(stderr.String(), `report uses tool "dnssec-zone-next" from a newer catalog; upgrade pqcmap to render it`) {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
}

func TestRenderExplainsEveryOpenCatalogIdentifierField(t *testing.T) {
	tests := []struct {
		name, field, value string
		data               any
	}{
		{"targets[].tool", string(storedFieldTool), "future-tool", map[string]any{"targets": []any{map[string]any{"tool": "future-tool"}}}},
		{"targets[].findings[].check", "finding.check", "future.check", map[string]any{"targets": []any{map[string]any{"findings": []any{map[string]any{"check": "future.check"}}}}}},
		{"targets[].findings[].reason", "finding.reason", "future.reason_code", map[string]any{"targets": []any{map[string]any{"findings": []any{map[string]any{"reason": "future.reason_code"}}}}}},
		{"coverage.sourcesExamined[]", "coverage source", "future-source", map[string]any{"coverage": map[string]any{"sourcesExamined": []any{"future-source"}}}},
		{"coverage.sourcesSkipped[].source", "coverage source", "future-source", map[string]any{"coverage": map[string]any{"sourcesSkipped": []any{map[string]any{"source": "future-source"}}}}},
		{"coverage.protocolsSupported[]", "supported protocol", "future-protocol", map[string]any{"coverage": map[string]any{"protocolsSupported": []any{"future-protocol"}}}},
		{"coverage.protocolsNotSupported[].protocol", "coverage protocol", "future-protocol", map[string]any{"coverage": map[string]any{"protocolsNotSupported": []any{map[string]any{"protocol": "future-protocol"}}}}},
		{"inventory.sockets[].identified", "socket identification", "future-service", map[string]any{"inventory": map[string]any{"sockets": []any{map[string]any{"identified": "future-service"}}}}},
		{"inventory.names.sources[]", "name source", "future-source", map[string]any{"inventory": map[string]any{"names": map[string]any{"sources": []any{"future-source"}}}}},
		{"inventory.software[].source", "software source", "future-source", map[string]any{"inventory": map[string]any{"software": []any{map[string]any{"source": "future-source"}}}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(tc.data)
			if err != nil {
				t.Fatal(err)
			}
			_, err = decodeStoredReport(data)
			want := `report uses ` + tc.field + ` "` + tc.value + `" from a newer catalog; upgrade pqcmap to render it`
			if err == nil || err.Error() != want {
				t.Fatalf("decode error = %v; want %q", err, want)
			}
		})
	}
}

func TestRenderNewerCatalogWalkIgnoresNestedObservedValues(t *testing.T) {
	data, err := json.Marshal(map[string]any{"targets": []any{map[string]any{"findings": []any{map[string]any{"observed": map[string]any{"tool": "future-tool", "check": "future.check", "reason": "future.reason"}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := explainNewerCatalogIdentifiers(data); err != nil {
		t.Fatalf("nested observed value produced newer-catalog error: %v", err)
	}
}

func TestRenderNewerCatalogWalkUsesStableFieldOrder(t *testing.T) {
	data, err := json.Marshal(map[string]any{"targets": []any{map[string]any{"tool": "future-tool"}}, "coverage": map[string]any{"sourcesExamined": []any{"future-source"}}})
	if err != nil {
		t.Fatal(err)
	}
	want := `report uses coverage source "future-source" from a newer catalog; upgrade pqcmap to render it`
	for range 20 {
		err := explainNewerCatalogIdentifiers(data)
		if err == nil || err.Error() != want {
			t.Fatalf("walk error = %v; want %q", err, want)
		}
	}
}

func TestRenderChecksSchemaVersionBeforeNewerCatalogIdentifiers(t *testing.T) {
	data, err := json.Marshal(map[string]any{"schemaVersion": "pqcmap-report/v2", "targets": []any{map[string]any{"tool": "future-tool"}}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = decodeStoredReport(data)
	if err == nil || err.Error() != `unknown schemaVersion "pqcmap-report/v2"` {
		t.Fatalf("decode error = %v; want unknown schemaVersion first", err)
	}
}

func TestRenderRejectsReservedObservationsLocal(t *testing.T) {
	data := []byte(`{"schemaVersion":"pqcmap-report/v1","targets":[{"observations":{"local":null}}]}`)
	_, err := decodeStoredReport(data)
	if err == nil || !strings.Contains(err.Error(), `unknown field "local"`) {
		t.Fatalf("decode error = %v; want unknown field local", err)
	}
}

func TestDecodeStoredReportValidatesRequiredFieldsAndRendererBounds(t *testing.T) {
	stored := report.New(catalog.Pragmatic, "test", "test-sha")
	stored.Targets = []report.Target{{
		ID: "tls://server.example:443", Tool: catalog.ToolTLS, Address: "server.example:443", Name: "server.example", Verdict: catalog.Pass,
		Findings: []report.Finding{}, Errors: []report.Error{}, Observations: report.Observations{},
	}}
	stored.Recount()
	encode := func(value report.Report) []byte {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if _, err := decodeStoredReport(encode(stored)); err != nil {
		t.Fatalf("valid report rejected: %v", err)
	}
	for _, missing := range []string{string(storedFieldTargets), string(storedFieldSummary), string(storedFieldScanner)} {
		var object map[string]any
		if err := json.Unmarshal(encode(stored), &object); err != nil {
			t.Fatal(err)
		}
		delete(object, missing)
		data, err := json.Marshal(object)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeStoredReport(data); err == nil {
			t.Errorf("missing %s accepted", missing)
		}
	}
	tooLong := stored
	tooLong.Targets = append([]report.Target(nil), stored.Targets...)
	tooLong.Targets[0].Findings = []report.Finding{{Check: catalog.CheckTLSGroups, Reason: catalog.ReasonTLSGroupsDefaultHybrid, Outcome: catalog.Pass, Title: strings.Repeat("x", 257), Observed: map[string]any{}, DocURL: "https://example.org"}}
	tooLong.Recount()
	if _, err := decodeStoredReport(encode(tooLong)); err == nil || !strings.Contains(err.Error(), "title exceeds 256") {
		t.Errorf("overlong finding title error=%v", err)
	}
	tooMany := stored
	tooMany.Unchecked = make([]report.Unchecked, 502)
	for i := range tooMany.Unchecked {
		tooMany.Unchecked[i] = report.Unchecked{Kind: report.UncheckedKindSocket, Subject: "local service", Reason: report.UncheckedNoTool, Detail: "not checked"}
	}
	if _, err := decodeStoredReport(encode(tooMany)); err == nil || !strings.Contains(err.Error(), "unchecked exceeds 501") {
		t.Errorf("oversized unchecked error=%v", err)
	}
}

func TestDecodeStoredReportValidatesEnumsAndSTARTTLSBounds(t *testing.T) {
	stored := report.New(catalog.Pragmatic, "test", "test-sha")
	stored.Targets = []report.Target{{
		ID: "smtp://mail.example:25", Tool: catalog.ToolSMTPSTARTTLS, Address: "mail.example:25", Name: "mail.example", Verdict: catalog.Pass,
		Findings: []report.Finding{}, Errors: []report.Error{}, Observations: report.Observations{
			STARTTLS: report.NewSMTPStartTLSObservation("220 mail.example ready", []string{string(starttls.CapabilitySTARTTLS)}, true, map[string]any{}),
		},
	}}
	stored.Recount()
	encode := func(value report.Report) []byte {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if _, err := decodeStoredReport(encode(stored)); err != nil {
		t.Fatalf("valid STARTTLS report rejected: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*report.Report)
	}{
		{"mode enum", func(value *report.Report) { value.Mode = report.Mode("unexpected-mode") }},
		{"tool enum", func(value *report.Report) { value.Targets[0].Tool = catalog.ToolID("unknown-tool") }},
		{"outcome enum", func(value *report.Report) { value.Targets[0].Verdict = catalog.Outcome("unknown-outcome") }},
		{"capability count", func(value *report.Report) {
			value.Targets[0].Observations.STARTTLS.EHLOExtensions = stringPointerSlice(make([]string, 65))
		}},
		{"greeting length", func(value *report.Report) {
			value.Targets[0].Observations.STARTTLS.Greeting = strings.Repeat("x", 1025)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid := stored
			invalid.Targets = append([]report.Target(nil), stored.Targets...)
			invalid.Targets[0].Observations = stored.Targets[0].Observations
			starttlsObservation := *stored.Targets[0].Observations.STARTTLS
			invalid.Targets[0].Observations.STARTTLS = &starttlsObservation
			tc.change(&invalid)
			if _, err := decodeStoredReport(encode(invalid)); err == nil {
				t.Fatalf("invalid %s accepted", tc.name)
			}
		})
	}
}

func stringPointerSlice(values []string) *[]string { return &values }
