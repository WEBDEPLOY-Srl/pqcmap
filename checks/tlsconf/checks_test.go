// SPDX-License-Identifier: Apache-2.0

package tlsconf

import (
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	localtlsconf "github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

func TestUnresolvedEvidenceNamesAffectedDimension(t *testing.T) {
	obs := localtlsconf.Observation{
		Software:   localtlsconf.SoftwareNginx,
		Scope:      localtlsconf.ScopeServer,
		VersionSrc: localtlsconf.ValueExplicit,
		MinVersion: catalog.VersionTLS13,
		Unresolved: []localtlsconf.Directive{localtlsconf.DirectiveSSLProtocols},
		Complete:   true,
	}
	findings := Config(obs)
	for _, finding := range findings {
		if finding.Reason != catalog.ReasonTLSConfValueUnresolved {
			continue
		}
		got, ok := finding.Observed[string(catalog.EvidenceDimensions)].([]localtlsconf.Dimension)
		if !ok || len(got) != 1 || got[0] != localtlsconf.DimensionProtocols {
			t.Fatalf("unresolved dimension evidence = %#v; want protocols", finding.Observed[string(catalog.EvidenceDimensions)])
		}
		return
	}
	t.Fatal("unresolved protocol value emitted no evidence")
}

func TestRound7UnresolvedHAProxyOptionsMapDimensions(t *testing.T) {
	directives := []localtlsconf.Directive{localtlsconf.DirectiveHAProxyBindOptions, localtlsconf.DirectiveSSLDHParamFile}
	want := []localtlsconf.Dimension{localtlsconf.DimensionProtocols, localtlsconf.DimensionDHParam}
	got := affectedDimensions(directives)
	for _, dimension := range want {
		if !containsDimension(got, dimension) {
			t.Errorf("affected dimensions=%v; missing %s", got, dimension)
		}
	}
	obs := localtlsconf.Observation{
		Software: localtlsconf.SoftwareHAProxy,
		Complete: true,
		Contexts: []localtlsconf.Observation{{
			Software:   localtlsconf.SoftwareHAProxy,
			Scope:      localtlsconf.ScopeBind,
			TLSContext: true,
			Complete:   true,
			Unresolved: directives,
		}},
	}
	findings := Config(obs)
	for _, finding := range findings {
		if finding.Reason != catalog.ReasonTLSConfValueUnresolved {
			continue
		}
		dimensions, ok := finding.Observed[string(catalog.EvidenceDimensions)].([]localtlsconf.Dimension)
		if !ok || !containsDimension(dimensions, localtlsconf.DimensionProtocols) || !containsDimension(dimensions, localtlsconf.DimensionDHParam) {
			t.Fatalf("unresolved evidence dimensions=%v; want protocols and DH", finding.Observed[string(catalog.EvidenceDimensions)])
		}
		return
	}
	t.Fatalf("value_unresolved row missing: %+v", findings)
}
