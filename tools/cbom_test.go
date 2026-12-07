// SPDX-License-Identifier: Apache-2.0
package tools_test

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/cli"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

var updateCBOMGoldens = flag.Bool("update", false, "update rendered CBOM goldens")
var cbomGoldenSerial = regexp.MustCompile(`urn:uuid:[0-9a-f-]{36}`)

func cyclonedxSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	for _, name := range []string{"bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"} {
		data, err := os.ReadFile(filepath.Join("schema", "cyclonedx", name))
		if err != nil {
			t.Fatal(err)
		}
		var doc any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		id := "http://cyclonedx.org/schema/" + name
		if err := c.AddResource(id, doc); err != nil {
			t.Fatal(err)
		}
	}
	schema, err := c.Compile("http://cyclonedx.org/schema/bom-1.6.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

func validateCBOM(t *testing.T, schema *jsonschema.Schema, data []byte) {
	t.Helper()
	var bom any
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(bom); err != nil {
		t.Fatal(err)
	}
}

func TestCBOMGoldenFilesValidate(t *testing.T) {
	schema := cyclonedxSchema(t)
	files, err := filepath.Glob("../testdata/golden/*.cbom.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("CBOM fixtures: %v (%d)", err, len(files))
	}
	for _, path := range files {
		t.Run(filepath.Base(path), func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			validateCBOM(t, schema, data)
		})
	}
}

func TestEveryReportGoldenRendersAsValidCBOM(t *testing.T) {
	schema := cyclonedxSchema(t)
	files, err := filepath.Glob("../testdata/golden/*.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		if filepath.Base(path) == "catalog.json" || strings.HasSuffix(filepath.Base(path), ".cbom.json") {
			continue
		}
		t.Run(filepath.Base(path), func(t *testing.T) {
			var out, stderr bytes.Buffer
			if code := cli.Main(string(cli.ProgramPQCMap), []string{string(cli.CommandRender), "--format", string(report.FormatCBOM), path}, &out, &stderr); code != 0 {
				t.Fatalf("render exit=%d stderr=%s", code, stderr.String())
			}
			validateCBOM(t, schema, out.Bytes())
		})
	}
}

func TestReportGoldensMatchCBOMGoldens(t *testing.T) {
	files, err := filepath.Glob("../testdata/golden/*.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		base := filepath.Base(path)
		if base == "catalog.json" || strings.HasSuffix(base, ".cbom.json") {
			continue
		}
		t.Run(base, func(t *testing.T) {
			var out, stderr bytes.Buffer
			if code := cli.Main(string(cli.ProgramPQCMap), []string{string(cli.CommandRender), "--format", string(report.FormatCBOM), path}, &out, &stderr); code != 0 {
				t.Fatalf("render exit=%d stderr=%s", code, stderr.String())
			}
			golden := strings.TrimSuffix(path, ".json") + ".cbom.json"
			if *updateCBOMGoldens {
				normalized := cbomGoldenSerial.ReplaceAll(out.Bytes(), []byte("urn:uuid:00000000-0000-4000-8000-000000000000"))
				if err := os.WriteFile(golden, normalized, 0644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			gotNormalized := cbomGoldenSerial.ReplaceAll(out.Bytes(), []byte("urn:uuid:00000000-0000-4000-8000-000000000000"))
			wantNormalized := cbomGoldenSerial.ReplaceAll(want, []byte("urn:uuid:00000000-0000-4000-8000-000000000000"))
			if !bytes.Equal(gotNormalized, wantNormalized) {
				t.Fatalf("rendered CBOM differs from %s", golden)
			}
		})
	}
}

func TestCBOMSchemaRejectsUnknownAssetType(t *testing.T) {
	schema := cyclonedxSchema(t)
	data, err := os.ReadFile("../testdata/golden/integration-tls13-rsa-pragmatic.cbom.json")
	if err != nil {
		t.Fatal(err)
	}
	var bom map[string]any
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	components := bom["components"].([]any)
	asset := components[0].(map[string]any)["cryptoProperties"].(map[string]any)
	asset["assetType"] = "bogus"
	if err := schema.Validate(bom); err == nil {
		t.Fatal("schema accepted planted invalid assetType")
	}
}

func TestTLSCBOMContainsAlgorithmOIDsAndCertificateProperties(t *testing.T) {
	path := "../testdata/golden/integration-tls13-rsa-pragmatic.json"
	var out, stderr bytes.Buffer
	if code := cli.Main(string(cli.ProgramPQCMap), []string{string(cli.CommandRender), "--format", string(report.FormatCBOM), path}, &out, &stderr); code != 0 {
		t.Fatalf("render exit=%d stderr=%s", code, stderr.String())
	}
	var bom map[string]any
	if err := json.Unmarshal(out.Bytes(), &bom); err != nil {
		t.Fatal(err)
	}
	components := bom["components"].([]any)
	found := map[string]map[string]any{}
	for _, item := range components {
		component := item.(map[string]any)
		if crypto, ok := component["cryptoProperties"].(map[string]any); ok {
			found[component["name"].(string)] = crypto
		}
	}
	for name, oid := range map[string]string{
		"ML-KEM-768": "2.16.840.1.101.3.4.4.2",
		"RSA-2048":   "1.2.840.113549.1.1.1",
		"X25519":     "1.3.101.110",
	} {
		if found[name]["oid"] != oid {
			t.Errorf("%s OID = %v, want %s", name, found[name]["oid"], oid)
		}
	}
	rsaProperties := found["RSA-2048"]["algorithmProperties"].(map[string]any)
	if rsaProperties["parameterSetIdentifier"] != "2048" {
		t.Fatalf("RSA parameter set = %#v", rsaProperties)
	}
	if found["ML-KEM-768"]["assetType"] != string(report.AssetAlgorithm) {
		t.Fatalf("ML-KEM asset type = %v", found["ML-KEM-768"]["assetType"])
	}
	x25519 := found["X25519"]["algorithmProperties"].(map[string]any)
	curves := map[string]bool{"other/Curve25519": true}
	if !curves[x25519["curve"].(string)] || x25519["nistQuantumSecurityLevel"] != float64(0) {
		t.Fatalf("X25519 properties = %#v", x25519)
	}
	kem := found["ML-KEM-768"]["algorithmProperties"].(map[string]any)
	if kem["primitive"] != string(report.PrimitiveKEM) || kem["nistQuantumSecurityLevel"] != float64(3) {
		t.Fatalf("ML-KEM properties = %#v", kem)
	}
	if found["X.509 certificate"]["certificateProperties"] == nil {
		t.Fatal("certificate properties missing")
	}
	leafSHA := ""
	reportData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var input map[string]any
	if err := json.Unmarshal(reportData, &input); err != nil {
		t.Fatal(err)
	}
	targets := input["targets"].([]any)
	observations := targets[0].(map[string]any)["observations"].(map[string]any)
	leaf := observations["tls"].(map[string]any)["leaf"].(map[string]any)
	leafSHA, _ = leaf["sha256"].(string)
	if leafSHA == "" || bytes.Contains(out.Bytes(), []byte(leafSHA)) || bytes.Contains(out.Bytes(), []byte("BEGIN ")) {
		t.Fatal("CBOM contains source leaf fingerprint or PEM marker")
	}
}
