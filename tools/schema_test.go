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
