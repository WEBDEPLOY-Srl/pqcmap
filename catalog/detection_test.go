// SPDX-License-Identifier: Apache-2.0
package catalog_test

import (
	"fmt"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
)

// detectionGlobErrors lists every ConfigFiles or RootOnly glob that the
// component-wise GlobUnderRoots would refuse (more than three wildcard
// components, "**", relative or malformed patterns).
func detectionGlobErrors(tools []catalog.Tool) []string {
	var out []string
	for _, tool := range tools {
		for _, globs := range [][]string{tool.Detection.ConfigFiles, tool.Detection.RootOnly} {
			for _, g := range globs {
				if err := discover.CheckPattern(g); err != nil {
					out = append(out, fmt.Sprintf("%s: %v", tool.ID, err))
				}
			}
		}
	}
	return out
}

func TestDetectionGlobsAreBounded(t *testing.T) {
	if errs := detectionGlobErrors(catalog.Default.Tools); len(errs) != 0 {
		t.Fatalf("catalog globs rejected: %v", errs)
	}
	planted := []catalog.Tool{{ID: catalog.ToolCaddyfile, Detection: catalog.Detection{
		ConfigFiles: []string{"/a/*/*/*/*.conf"},
		RootOnly:    []string{"/var/lib/caddy/**/*.crt"},
	}}}
	if errs := detectionGlobErrors(planted); len(errs) != 2 {
		t.Fatalf("planted globs: %v", errs)
	}
}

func TestDetectionRootsAreAbsolute(t *testing.T) {
	for _, tool := range catalog.Default.Tools {
		for _, root := range tool.Detection.Roots {
			if err := discover.CheckPattern(root); err != nil || root == "/" {
				t.Errorf("%s: root %q", tool.ID, root)
			}
		}
	}
}

func TestPostgreSQLSSLRequestPortHintMapsToTool(t *testing.T) {
	tool, ok := catalog.NetworkToolForPortHint(catalog.Default.Tools, 5432, catalog.NetworkTCP)
	if !ok || tool.ID != catalog.ToolPGSQLTLS || tool.Detection.Prelude != catalog.PreludePGSQLSSLRequest {
		t.Fatalf("PostgreSQL port tool = %+v, %v", tool, ok)
	}
}

func TestMySQLPortHintMapsToTool(t *testing.T) {
	tool, ok := catalog.NetworkToolForPortHint(catalog.Default.Tools, 3306, catalog.NetworkTCP)
	if !ok || tool.ID != catalog.ToolMySQLTLS || tool.Detection.Scheme != catalog.SchemeMySQL {
		t.Fatalf("MySQL port tool = %+v, %v", tool, ok)
	}
}
