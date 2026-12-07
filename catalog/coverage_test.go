// SPDX-License-Identifier: Apache-2.0

package catalog

import (
	"reflect"
	"testing"
)

const (
	testToolPOP3        ToolID            = "test-pop3"
	testToolLDAP        ToolID            = "test-ldap"
	testToolDNSSEC      ToolID            = "test-dnssec"
	testToolQUIC        ToolID            = "test-quic"
	testProtocolPOP3    SupportedProtocol = "pop3-stls"
	testProtocolLDAP    SupportedProtocol = "ldap-starttls"
	testProtocolDNSSEC  SupportedProtocol = "dnssec"
	testProtocolQUIC    SupportedProtocol = "quic-http3"
	testToolInvalid     ToolID            = "test-invalid"
	testProtocolInvalid SupportedProtocol = "Not_a_protocol"
)

func TestDerivedCoverageMatchesCurrentStaticLists(t *testing.T) {
	wantProtocols := []SupportedProtocol{SupportedTLS, SupportedSSH, SupportedSMTPSTARTTLS, SupportedIMAPSTARTTLS}
	if got := SupportedProtocols(); !reflect.DeepEqual(got, wantProtocols) {
		t.Fatalf("supported protocols = %v, want %v", got, wantProtocols)
	}
	wantGaps := []Coverage{
		{ProtocolPostgreSQLTLS, []int{5432}, TransportTCP, CoverageNoTool},
		{ProtocolMySQLTLS, []int{3306}, TransportTCP, CoverageNoTool},
		{ProtocolIPsecIKE, []int{500, 4500}, TransportUDP, CoverageNoTool},
		{ProtocolOpenVPN, []int{1194}, TransportTCPUDP, CoverageNoTool},
		{ProtocolQUICHTTP3, []int{443}, TransportUDP, CoverageNoTool},
		{ProtocolPOP3STLS, []int{110}, TransportTCP, CoverageNoTool},
		{ProtocolDNSSEC, []int{}, TransportDNS, CoveragePlanned},
		{ProtocolDKIM, []int{}, TransportDNS, CoveragePlanned},
		{ProtocolHAProxyConfig, []int{}, TransportFile, CoverageNoTool},
	}
	if got := OpenGaps(); !reflect.DeepEqual(got, wantGaps) {
		t.Fatalf("open gaps = %#v, want current open rows %#v", got, wantGaps)
	}
	if !reflect.DeepEqual(Default.Coverage, OpenGaps()) {
		t.Fatalf("registry coverage = %#v, want open gaps %#v", Default.Coverage, OpenGaps())
	}
}

func TestRegisteredSupportedProtocolsAcceptFutureToolValues(t *testing.T) {
	withIsolatedCatalogRegistry(t, func() {
		protocols := []struct {
			tool     ToolID
			protocol SupportedProtocol
		}{
			{testToolPOP3, testProtocolPOP3},
			{testToolLDAP, testProtocolLDAP},
			{testToolDNSSEC, testProtocolDNSSEC},
			{testToolQUIC, testProtocolQUIC},
		}
		for _, item := range protocols {
			ToolIDs = append(ToolIDs, item.tool)
			Register(Tool{ID: item.tool, Kind: KindTLS, SupportedProtocol: item.protocol})
			got, err := ParseSupportedProtocol(string(item.protocol))
			if err != nil || got != item.protocol {
				t.Fatalf("ParseSupportedProtocol(%q) = %q, %v", item.protocol, got, err)
			}
		}
		want := []SupportedProtocol{testProtocolPOP3, testProtocolLDAP, testProtocolDNSSEC, testProtocolQUIC}
		if got := SupportedProtocols(); !reflect.DeepEqual(got, want) {
			t.Fatalf("registered protocol order = %v, want %v", got, want)
		}
		if _, err := ParseSupportedProtocol("unregistered-protocol"); err == nil {
			t.Fatal("parser accepted an unregistered supported protocol")
		}
	})
}

func TestRegisterRejectsInvalidSupportedProtocolPattern(t *testing.T) {
	withIsolatedCatalogRegistry(t, func() {
		ToolIDs = append(ToolIDs, testToolInvalid)
		defer func() {
			if recover() == nil {
				t.Fatal("Register accepted a protocol outside the schema pattern")
			}
		}()
		Register(Tool{ID: testToolInvalid, Kind: KindTLS, SupportedProtocol: testProtocolInvalid})
	})
}

func TestRegisteredToolClosesOpenCoverageRow(t *testing.T) {
	withIsolatedCatalogRegistry(t, func() {
		ToolIDs = append(ToolIDs, testToolQUIC)
		Register(Tool{ID: testToolQUIC, Kind: KindTLS, Closes: []CoverageProtocol{ProtocolQUICHTTP3}})
		for _, row := range OpenGaps() {
			if row.Protocol == ProtocolQUICHTTP3 {
				t.Fatal("registered tool did not close its coverage row")
			}
		}
		if !reflect.DeepEqual(Default.Coverage, OpenGaps()) {
			t.Fatalf("registry coverage = %#v, want open gaps %#v", Default.Coverage, OpenGaps())
		}
	})
}

func withIsolatedCatalogRegistry(t *testing.T, run func()) {
	t.Helper()
	oldDefault := Registry{Tools: append([]Tool(nil), Default.Tools...), Coverage: append([]Coverage(nil), Default.Coverage...)}
	oldToolIDs := append([]ToolID(nil), ToolIDs...)
	oldRegisteredTools := cloneToolRegistration(registeredTools)
	oldRegisteredSupportedProtocols := cloneSupportedProtocolRegistration(registeredSupportedProtocols)
	Default = Registry{Coverage: append([]Coverage(nil), CoverageRows...)}
	registeredTools = map[ToolID]bool{}
	registeredSupportedProtocols = map[ToolID]SupportedProtocol{}
	ToolIDs = nil
	defer func() {
		Default = oldDefault
		ToolIDs = oldToolIDs
		registeredTools = oldRegisteredTools
		registeredSupportedProtocols = oldRegisteredSupportedProtocols
	}()
	run()
}

func cloneToolRegistration(values map[ToolID]bool) map[ToolID]bool {
	copy := make(map[ToolID]bool, len(values))
	for key, value := range values {
		copy[key] = value
	}
	return copy
}

func cloneSupportedProtocolRegistration(values map[ToolID]SupportedProtocol) map[ToolID]SupportedProtocol {
	copy := make(map[ToolID]SupportedProtocol, len(values))
	for key, value := range values {
		copy[key] = value
	}
	return copy
}
