// SPDX-License-Identifier: Apache-2.0
package tools_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/cli"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestRenderLimitsMatchReportSchema(t *testing.T) {
	data, err := os.ReadFile("../docs/schema/report-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema any
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	schemaBounds := map[string]int{}
	collectSchemaBounds(schema, "", schemaBounds)
	renderBounds := cli.StoredReportRenderBounds()
	if len(renderBounds) != len(schemaBounds) {
		t.Fatalf("render bound count %d, schema bound count %d", len(renderBounds), len(schemaBounds))
	}
	for _, bound := range renderBounds {
		want, ok := schemaBounds[bound.JSONPointer]
		if !ok {
			t.Errorf("render bound %s is absent from schema", bound.JSONPointer)
			continue
		}
		if bound.Value != want {
			t.Errorf("render bound %s = %d, schema = %d", bound.JSONPointer, bound.Value, want)
		}
		delete(schemaBounds, bound.JSONPointer)
	}
	for pointer, value := range schemaBounds {
		t.Errorf("schema bound %s=%d is not enforced by render", pointer, value)
	}
}

func collectSchemaBounds(value any, pointer string, bounds map[string]int) {
	switch node := value.(type) {
	case map[string]any:
		for key, child := range node {
			childPointer := pointer + "/" + key
			if key == "maxLength" || key == "maxItems" || key == "maximum" {
				number, ok := child.(float64)
				if !ok || number != float64(int(number)) {
					continue
				}
				bounds[childPointer] = int(number)
			}
			collectSchemaBounds(child, childPointer, bounds)
		}
	case []any:
		for i, child := range node {
			collectSchemaBounds(child, fmt.Sprintf("%s/%d", pointer, i), bounds)
		}
	}
}

func TestGoldenReportsValidate(t *testing.T) {
	schemaBytes, err := os.ReadFile("../docs/schema/report-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	var schemaDoc any
	if err := json.Unmarshal(schemaBytes, &schemaDoc); err != nil {
		t.Fatal(err)
	}
	if err := c.AddResource("report-v1.schema.json", schemaDoc); err != nil {
		t.Fatal(err)
	}
	schema, err := c.Compile("report-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob("../testdata/golden/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("golden fixtures: %v (%d files)", err, len(files))
	}
	for _, name := range files {
		if filepath.Base(name) == "catalog.json" || strings.HasSuffix(filepath.Base(name), ".cbom.json") {
			continue
		}
		t.Run(filepath.Base(name), func(t *testing.T) {
			data, e := os.ReadFile(name)
			if e != nil {
				t.Fatal(e)
			}
			var v any
			if e = json.Unmarshal(data, &v); e != nil {
				t.Fatal(e)
			}
			if e = schema.Validate(v); e != nil {
				t.Fatal(e)
			}
			if strings.Contains(string(data), "PRIVATE KEY") {
				t.Fatal("fixture contains a private-key marker")
			}
		})
	}
}

func TestSchemaRejectsReservedObservationsLocal(t *testing.T) {
	schemaBytes, err := os.ReadFile("../docs/schema/report-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var document any
	if err := json.Unmarshal(schemaBytes, &document); err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("report-v1.schema.json", document); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile("report-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../testdata/golden/integration-tls13-rsa-pragmatic.json")
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatal(err)
	}
	targets := value["targets"].([]any)
	observations := targets[0].(map[string]any)["observations"].(map[string]any)
	observations["local"] = nil
	if err := schema.Validate(value); err == nil {
		t.Fatal("schema accepted reserved observations.local")
	}
}

func TestGoldenObservationsLocalAbsent(t *testing.T) {
	files, err := filepath.Glob("../testdata/golden/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("golden fixtures: %v (%d files)", err, len(files))
	}
	for _, name := range files {
		if filepath.Base(name) == "catalog.json" || strings.HasSuffix(filepath.Base(name), ".cbom.json") {
			continue
		}
		t.Run(filepath.Base(name), func(t *testing.T) {
			data, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			var golden map[string]any
			if err := json.Unmarshal(data, &golden); err != nil {
				t.Fatal(err)
			}
			targets, ok := golden["targets"].([]any)
			if !ok {
				t.Fatalf("targets have type %T", golden["targets"])
			}
			for i, rawTarget := range targets {
				target, ok := rawTarget.(map[string]any)
				if !ok {
					t.Errorf("targets[%d] have type %T", i, rawTarget)
					continue
				}
				observations, ok := target["observations"].(map[string]any)
				if !ok {
					t.Errorf("targets[%d].observations have type %T", i, target["observations"])
					continue
				}
				if _, exists := observations["local"]; exists {
					t.Errorf("targets[%d].observations.local exists; want absent", i)
				}
			}
		})
	}
}

func TestSchemaIdentifierConstantsMatchPattern(t *testing.T) {
	patternSource := schemaIdentifierPattern(t)
	if cli.CatalogIdentifierPattern != patternSource {
		t.Fatalf("CLI identifier pattern %q differs from schema %q", cli.CatalogIdentifierPattern, patternSource)
	}
	pattern := regexp.MustCompile(patternSource)
	values := map[string]string{}
	for _, value := range catalog.ToolIDs {
		values["tool:"+string(value)] = string(value)
	}
	for _, value := range catalog.CoverageSources {
		values["coverage source:"+string(value)] = string(value)
	}
	for _, value := range catalog.SupportedProtocols() {
		values["supported protocol:"+string(value)] = string(value)
	}
	for _, row := range catalog.CoverageRows {
		values["coverage protocol:"+string(row.Protocol)] = string(row.Protocol)
	}
	for _, value := range report.SocketIdentifiedValues {
		values["socket identification:"+string(value)] = string(value)
	}
	for _, value := range report.NameSourceValues {
		values["name source:"+string(value)] = string(value)
	}
	for _, value := range report.SoftwareSourceValues {
		values["software source:"+string(value)] = string(value)
	}
	for name, value := range values {
		if !pattern.MatchString(value) {
			t.Errorf("%s value %q does not match schema identifier pattern", name, value)
		}
	}
}

func TestCatalogIdentifierSetsMatchReportParsers(t *testing.T) {
	data, err := os.ReadFile("../testdata/golden/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalogOutput struct {
		CoverageSources    []string `json:"coverageSources"`
		SupportedProtocols []string `json:"supportedProtocols"`
		SocketIdentified   []string `json:"socketIdentified"`
		NameSources        []string `json:"nameSources"`
		SoftwareSources    []string `json:"softwareSources"`
	}
	if err := json.Unmarshal(data, &catalogOutput); err != nil {
		t.Fatal(err)
	}
	expected := map[string][]string{
		"coverageSources":    identifierStrings(catalog.CoverageSources),
		"supportedProtocols": identifierStrings(catalog.SupportedProtocols()),
		"socketIdentified":   identifierStrings(report.SocketIdentifiedValues),
		"nameSources":        identifierStrings(report.NameSourceValues),
		"softwareSources":    identifierStrings(report.SoftwareSourceValues),
	}
	published := map[string][]string{
		"coverageSources": catalogOutput.CoverageSources, "supportedProtocols": catalogOutput.SupportedProtocols,
		"socketIdentified": catalogOutput.SocketIdentified, "nameSources": catalogOutput.NameSources,
		"softwareSources": catalogOutput.SoftwareSources,
	}
	pattern := regexp.MustCompile(`^[a-z][a-z0-9-]{1,39}$`)
	for name, values := range expected {
		for _, value := range values {
			if !pattern.MatchString(value) {
				t.Errorf("%s parser value %q does not match the schema pattern", name, value)
			}
		}
		if missing := missingCatalogIdentifiers(values, published[name]); len(missing) != 0 {
			t.Errorf("%s values absent from catalog.json: %v", name, missing)
		}
		if extra := missingCatalogIdentifiers(published[name], values); len(extra) != 0 {
			t.Errorf("%s catalog.json values absent from parser values: %v", name, extra)
		}
	}
}

func TestReportIdentifierParsersMatchExportedValues(t *testing.T) {
	pattern := regexp.MustCompile(schemaIdentifierPattern(t))
	tests := []struct {
		name   string
		values []string
		parse  func(string) error
	}{
		{"socket identification", identifierStrings(report.SocketIdentifiedValues), func(value string) error { _, err := report.ParseSocketIdentified(value); return err }},
		{"name source", identifierStrings(report.NameSourceValues), func(value string) error { _, err := report.ParseNameSource(value); return err }},
		{"software source", identifierStrings(report.SoftwareSourceValues), func(value string) error { _, err := report.ParseSoftwareSource(value); return err }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, value := range tc.values {
				if err := tc.parse(value); err != nil {
					t.Errorf("Parse(%q): %v", value, err)
				}
			}
			sentinel := "parser-only-sentinel"
			if !pattern.MatchString(sentinel) {
				t.Fatalf("sentinel %q does not match schema pattern", sentinel)
			}
			if err := tc.parse(sentinel); err == nil {
				t.Errorf("Parse(%q) accepted pattern-valid value outside exported Values", sentinel)
			}
		})
	}
}

func schemaIdentifierPattern(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../docs/schema/report-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Defs map[string]struct {
			Pattern string `json:"pattern"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	pattern := schema.Defs["coverageSource"].Pattern
	if pattern == "" {
		t.Fatal("schema coverageSource pattern missing")
	}
	return pattern
}

func identifierStrings[T ~string](values []T) []string {
	result := make([]string, len(values))
	for i, value := range values {
		result[i] = string(value)
	}
	return result
}

func missingCatalogIdentifiers(parserValues, catalogValues []string) []string {
	published := make(map[string]bool, len(catalogValues))
	for _, value := range catalogValues {
		published[value] = true
	}
	var missing []string
	for _, value := range parserValues {
		if !published[value] {
			missing = append(missing, value)
		}
	}
	return missing
}

func TestPhaseTwoReportAdditionsValidate(t *testing.T) {
	schemaBytes, err := os.ReadFile("../docs/schema/report-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var document any
	if err := json.Unmarshal(schemaBytes, &document); err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("phase2-report.schema.json", document); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile("phase2-report.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	validate := func(value any) error {
		data, err := json.Marshal(value)
		if err != nil {
			return err
		}
		var decoded any
		if err := json.Unmarshal(data, &decoded); err != nil {
			return err
		}
		return schema.Validate(decoded)
	}
	validReport := map[string]any{
		"schemaVersion": report.ReportSchemaV1, "scanner": map[string]any{"name": report.ScannerPQCMap, "version": "test-version", "commit": "test", "catalogVersion": catalog.CatalogVersion},
		"profile": catalog.Pragmatic, "mode": report.ModeDiscover, "privilege": report.PrivilegeDefault, "generatedAt": "2026-12-05T00:00:00Z",
		"targets": []any{map[string]any{"id": string(catalog.SchemeTLS) + "://example.org:443", "tool": catalog.ToolTLS, "address": "example.org:443", "name": "example.org", "host": nil, "source": report.TargetSourceNmap, "verdict": catalog.Pass, "findings": []any{}, "observations": map[string]any{string(catalog.ObservationTLS): nil, string(catalog.ObservationSSH): nil, string(catalog.ObservationSTARTTLS): nil}, "errors": []any{}, "durationMs": 0}}, "summary": map[string]any{"targets": 1, string(catalog.Pass): 1, string(catalog.Warn): 0, string(catalog.Fail): 0, string(catalog.Error): 0},
		"inventory": map[string]any{"hostname": "example.org", "platform": "linux/amd64", "sockets": []any{}, "names": map[string]any{"sources": []any{report.NameSourceHostname}, "count": 1}, "files": []any{}, "software": []any{}},
		"unchecked": []any{
			map[string]any{"kind": report.UncheckedKindFile, "subject": "/etc/example.conf", "reason": report.UncheckedChangedDuringWalk, "detail": "not a regular file"},
			map[string]any{"kind": report.UncheckedKindName, "subject": "example.org", "reason": report.UncheckedDKIMSelectorUnknown, "detail": "pass --dkim-selector"},
		},
		"coverage": map[string]any{"sourcesExamined": []any{catalog.SourceProcNetTCP, catalog.SourceNmapXML}, "sourcesSkipped": []any{map[string]any{"source": catalog.SourceDPKG, "reason": catalog.CoverageNotPresent}}, "protocolsSupported": []any{catalog.SupportedTLS, catalog.SupportedSSH}, "protocolsNotSupported": []any{map[string]any{"protocol": catalog.ProtocolLDAPS, "ports": []any{636}, "transport": catalog.TransportTCP, "reason": catalog.CoverageNoTool}}, "notes": []any{"port hints never identify a service"}},
	}
	if err := validate(validReport); err != nil {
		t.Fatalf("valid phase two report rejected: %v", err)
	}
	badRemotePorts := map[string]any{}
	for k, v := range validReport {
		badRemotePorts[k] = v
	}
	coverage := map[string]any{}
	for k, v := range validReport["coverage"].(map[string]any) {
		coverage[k] = v
	}
	coverage["remotePorts"] = []any{22}
	badRemotePorts["coverage"] = coverage
	if err := validate(badRemotePorts); err == nil {
		t.Fatal("schema accepted removed coverage.remotePorts")
	}
	bad := map[string]any{}
	for k, v := range validReport {
		bad[k] = v
	}
	bad["unchecked"] = []any{map[string]any{"kind": report.UncheckedKindFile, "subject": "/etc/example.conf", "reason": "bogus", "detail": "bad"}}
	if err := validate(bad); err == nil {
		t.Fatal("schema accepted bogus unchecked reason")
	}
}

func TestTypedReportMarshalsAndValidates(t *testing.T) {
	schemaBytes, err := os.ReadFile("../docs/schema/report-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var document any
	if err := json.Unmarshal(schemaBytes, &document); err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("typed-report.schema.json", document); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile("typed-report.schema.json")
	if err != nil {
		t.Fatal(err)
	}

	process, hint := "sshd", "https"
	r := report.New(catalog.Pragmatic, "test-version", "test")
	r.Mode, r.Privilege = report.ModeDiscover, report.PrivilegeDefault
	r.Inventory = &report.Inventory{
		Hostname: "example.org", Platform: "linux/amd64",
		Sockets:  []report.Socket{{Proto: report.SocketTCP, Bind: "127.0.0.1", Port: 443, Scope: report.ScopeLoopback, UID: 1000, Process: &process, NetNS: string(discover.NetNSHost), Identified: report.IdentifiedTLS, Hint: &hint, Targets: nil}},
		Names:    report.Names{Sources: []report.NameSource{report.NameSourceHostname}, Count: 1},
		Files:    []report.File{{Path: "/etc/ssl/cert.pem", Tool: catalog.ToolX509File, Readable: true}},
		Software: []report.Software{{Package: "openssh-server", Version: "10.6", Source: report.SoftwareSourceDPKG, Hint: "sshd"}},
	}
	r.Unchecked = []report.Unchecked{{Kind: report.UncheckedKindSocket, Subject: "127.0.0.1:2019", Reason: report.UncheckedNoTool, Detail: "admin listener not probed"}}
	coverage := report.NewCoverage()
	coverage.SourcesExamined = []catalog.CoverageSource{catalog.SourceProcNetTCP, catalog.SourceNmapXML}
	coverage.SourcesSkipped = []report.CoverageSkipped{{Source: catalog.SourceDPKG, Reason: catalog.CoverageNotPresent}}
	coverage.ProtocolsSupported = []catalog.SupportedProtocol{catalog.SupportedTLS}
	coverage.ProtocolsNotSupported = []report.CoverageProtocol{{Protocol: catalog.ProtocolLDAPS, Ports: []int{636}, Transport: catalog.TransportTCP, Reason: catalog.CoverageNoTool}}
	coverage.Notes = []string{"port hints never identify a service"}
	r.Coverage = &coverage
	r.Targets = []report.Target{{
		ID: string(catalog.SchemeSMTP) + "://example.org:587", Tool: catalog.ToolSMTPSTARTTLS, Address: "example.org:587", Name: "example.org", Source: report.TargetSourceNmap,
		Verdict: catalog.Pass, Findings: []report.Finding{}, Observations: report.Observations{TLS: nil, SSH: nil, STARTTLS: report.NewSMTPStartTLSObservation("220 example.org ESMTP", []string{}, true, map[string]any{})},
		Errors: []report.Error{},
	}}
	r.Recount()
	var output bytes.Buffer
	if err := r.JSON(&output); err != nil {
		t.Fatal(err)
	}
	var value any
	if err := json.Unmarshal(output.Bytes(), &value); err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(value); err != nil {
		t.Fatalf("typed report rejected: %v\n%s", err, output.String())
	}
}
