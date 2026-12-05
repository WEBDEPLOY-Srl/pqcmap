// SPDX-License-Identifier: Apache-2.0
package tools_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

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
		if filepath.Base(name) == "catalog.json" {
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
	report := map[string]any{
		"schemaVersion": "pqgrade-report/v1", "scanner": map[string]any{"name": "pqgrade", "version": "0.1.1", "commit": "test", "catalogVersion": "2026.12"},
		"profile": "pragmatic", "mode": "discover", "privilege": "default", "generatedAt": "2026-12-05T00:00:00Z",
		"targets": []any{map[string]any{"id": "tls://example.org:443", "tool": "tls", "address": "example.org:443", "name": "example.org", "host": nil, "source": "nmap", "verdict": "pass", "findings": []any{}, "observations": map[string]any{"tls": nil, "ssh": nil}, "errors": []any{}, "durationMs": 0}}, "summary": map[string]any{"targets": 1, "pass": 1, "warn": 0, "fail": 0, "error": 0},
		"inventory": map[string]any{"hostname": "example.org", "platform": "linux/amd64", "sockets": []any{}, "names": map[string]any{"sources": []any{"hostname"}, "count": 1}, "files": []any{}, "software": []any{}},
		"unchecked": []any{map[string]any{"kind": "file", "subject": "/etc/example.conf", "reason": "not_regular_file", "detail": "not a regular file"}},
		"coverage":  map[string]any{"sourcesExamined": []any{"proc-net-tcp", "nmap-xml"}, "sourcesSkipped": []any{map[string]any{"source": "dpkg", "reason": "not_present"}}, "protocolsSupported": []any{"tls", "ssh"}, "protocolsNotSupported": []any{map[string]any{"protocol": "ldaps", "ports": []any{636}, "transport": "tcp", "reason": "no_tool"}}, "notes": []any{"port hints never identify a service"}},
	}
	if err := schema.Validate(report); err != nil {
		t.Fatalf("valid phase two report rejected: %v", err)
	}
	badRemotePorts := map[string]any{}
	for k, v := range report {
		badRemotePorts[k] = v
	}
	coverage := map[string]any{}
	for k, v := range report["coverage"].(map[string]any) {
		coverage[k] = v
	}
	coverage["remotePorts"] = []any{22}
	badRemotePorts["coverage"] = coverage
	if err := schema.Validate(badRemotePorts); err == nil {
		t.Fatal("schema accepted removed coverage.remotePorts")
	}
	bad := map[string]any{}
	for k, v := range report {
		bad[k] = v
	}
	bad["unchecked"] = []any{map[string]any{"kind": "file", "subject": "/etc/example.conf", "reason": "bogus", "detail": "bad"}}
	if err := schema.Validate(bad); err == nil {
		t.Fatal("schema accepted bogus unchecked reason")
	}
}
