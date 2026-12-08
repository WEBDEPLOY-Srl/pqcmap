// SPDX-License-Identifier: Apache-2.0

package catalog_test

import (
	"crypto/tls"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
)

func TestTLSProbeGroupNamesParseToTypedCatalogGroups(t *testing.T) {
	want := map[tls.CurveID]catalog.Group{}
	for _, group := range tlsprobe.Groups {
		parsed, err := catalog.ParseGroup(group.Name)
		if err != nil {
			t.Fatalf("ParseGroup(%q): %v", group.Name, err)
		}
		if parsed != catalog.Group(group.Name) {
			t.Errorf("ParseGroup(%q)=%q, want %q", group.Name, parsed, group.Name)
		}
		want[group.ID] = parsed
	}
	if len(want) != len(tlsprobe.Groups) {
		t.Fatalf("parsed %d groups", len(want))
	}
}
