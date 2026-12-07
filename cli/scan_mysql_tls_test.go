// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

func TestMySQLTargetDefaultsToPort3306(t *testing.T) {
	target, err := parseTarget(string(catalog.SchemeMySQL)+"://db.invalid", "")
	if err != nil {
		t.Fatal(err)
	}
	if target.scheme != catalog.SchemeMySQL || target.address != "db.invalid:3306" || catalog.ToolIDForScheme(target.scheme) != catalog.ToolMySQLTLS {
		t.Fatalf("MySQL target = %+v", target)
	}
}
