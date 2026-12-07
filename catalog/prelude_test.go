// SPDX-License-Identifier: Apache-2.0

package catalog_test

import (
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

func TestPreludeDefaultsAndParsesNoneAlias(t *testing.T) {
	var detection catalog.Detection
	if detection.Prelude != catalog.PreludeNone {
		t.Fatalf("default prelude = %q", detection.Prelude)
	}
	got, err := catalog.ParsePrelude("none")
	if err != nil || got != catalog.PreludeNone {
		t.Fatalf("ParsePrelude(none alias) = %q, %v", got, err)
	}
	for _, value := range []catalog.Prelude{catalog.PreludeLDAPStartTLS, catalog.PreludePGSQLSSLRequest} {
		got, err := catalog.ParsePrelude(string(value))
		if err != nil || got != value {
			t.Errorf("ParsePrelude(%q) = %q, %v", value, got, err)
		}
	}
	if _, err := catalog.ParsePrelude("invalid-prelude"); err == nil {
		t.Fatal("ParsePrelude accepted an unknown value")
	}
}

func TestNetworkToolForPortHintMatchesCatalogMetadata(t *testing.T) {
	tools := []catalog.Tool{{
		ID: catalog.ToolTLS, Kind: catalog.KindTLS,
		Detection: catalog.Detection{Scheme: catalog.SchemeTLS, Ports: []catalog.PortHint{{Port: 443, Proto: catalog.NetworkUDP}}},
	}}
	got, ok := catalog.NetworkToolForPortHint(tools, 443, catalog.NetworkUDP)
	if !ok || got.ID != catalog.ToolTLS {
		t.Fatalf("UDP tool lookup = %+v, %t", got, ok)
	}
	if _, ok := catalog.NetworkToolForPortHint(tools, 443, catalog.NetworkTCP); ok {
		t.Fatal("tool matched the wrong transport")
	}
}
