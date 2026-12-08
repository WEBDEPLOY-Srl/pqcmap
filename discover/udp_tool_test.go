// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"net/netip"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

func TestUDPToolCandidateUsesHintAndSetsUnknownIdentification(t *testing.T) {
	tool := catalog.Tool{
		ID: catalog.ToolTLS, Kind: catalog.KindTLS,
		Detection: catalog.Detection{Scheme: catalog.SchemeTLS, Ports: []catalog.PortHint{{Port: 443, Proto: catalog.NetworkUDP}}},
	}
	opt := Options{Tools: []catalog.Tool{tool}, Schemes: map[catalog.Scheme]bool{catalog.SchemeTLS: true}, Hostname: "host.example.org"}
	socket := RawSocket{Proto: report.SocketUDP, Addr: netip.MustParseAddr("127.0.0.1"), Port: 443, NetNS: string(NetNSHost)}
	inventory := report.Socket{Identified: report.IdentifiedSkipped}
	builder := newTargetBuilder()
	if !addUDPToolCandidate(builder, opt, socket, &inventory, nil, 0) {
		t.Fatal("registered UDP tool did not create a candidate")
	}
	if inventory.Identified != report.IdentifiedUnknown {
		t.Fatalf("queued UDP candidate identification = %s", inventory.Identified)
	}
	if len(builder.list) != 1 || builder.list[0].ID != TargetID(catalog.SchemeTLS, "host.example.org", 443) || builder.list[0].Dial != "127.0.0.1:443" {
		t.Fatalf("UDP candidates = %+v", builder.list)
	}
	opt.Schemes = nil
	if addUDPToolCandidate(newTargetBuilder(), opt, socket, &inventory, nil, 0) {
		t.Fatal("candidate created without a registered scanner")
	}
}

func TestQUICToolClaimsUDP443(t *testing.T) {
	opt := Options{Tools: catalog.Default.Tools, Schemes: map[catalog.Scheme]bool{catalog.SchemeQUIC: true}, Hostname: "host.example.org"}
	socket := RawSocket{Proto: report.SocketUDP, Addr: netip.MustParseAddr("127.0.0.1"), Port: 443, NetNS: string(NetNSHost)}
	inventory := report.Socket{}
	builder := newTargetBuilder()
	if !addUDPToolCandidate(builder, opt, socket, &inventory, nil, 0) {
		t.Fatal("QUIC did not claim UDP 443")
	}
	if len(builder.list) != 1 || builder.list[0].Scheme != catalog.SchemeQUIC || builder.list[0].ID != TargetID(catalog.SchemeQUIC, "host.example.org", 443) {
		t.Fatalf("QUIC candidates=%+v", builder.list)
	}
}

func TestQUICToolCreatesResolvedNameCandidatesAndIdentification(t *testing.T) {
	opt := Options{Tools: catalog.Default.Tools, Schemes: map[catalog.Scheme]bool{catalog.SchemeQUIC: true}}
	socket := RawSocket{Proto: report.SocketUDP, Addr: netip.MustParseAddr("127.0.0.1"), Port: 443, NetNS: string(NetNSHost)}
	inventory := report.Socket{}
	builder := newTargetBuilder()
	if !addUDPToolCandidates(builder, opt, socket, &inventory, nil, 0, []string{"site-a.example.org", "site-b.example.org"}) {
		t.Fatal("QUIC did not create candidates")
	}
	if inventory.Identified != report.IdentifiedQUIC || len(builder.list) != 2 {
		t.Fatalf("inventory=%+v candidates=%+v", inventory, builder.list)
	}
	for i, name := range []string{"site-a.example.org", "site-b.example.org"} {
		candidate := builder.list[i]
		if candidate.ID != TargetID(catalog.SchemeQUIC, name, 443) || candidate.SNI != name {
			t.Errorf("candidate=%+v", candidate)
		}
	}
}

func TestSocketProbeGateAppliesSameReachabilityRulesToTCPAndUDP(t *testing.T) {
	for _, proto := range []report.SocketProto{report.SocketTCP, report.SocketUDP} {
		t.Run(string(proto), func(t *testing.T) {
			socket := RawSocket{Proto: proto, Addr: netip.MustParseAddr("203.0.113.8"), Port: 443, NetNS: string(NetNSHost)}
			blocked := socketProbeGate(Options{}, socket, map[netip.Addr]bool{}, true)
			if blocked == nil || blocked.reason != report.UncheckedUnreachable {
				t.Fatalf("unassigned bind gate = %+v", blocked)
			}
		})
	}
}

func TestSocketProbeGateExcludesCaddyAdminForUDP(t *testing.T) {
	socket := RawSocket{Proto: report.SocketUDP, Addr: netip.MustParseAddr("127.0.0.1"), Port: CaddyAdminPort, NetNS: string(NetNSHost)}
	blocked := socketProbeGate(Options{}, socket, map[netip.Addr]bool{}, true)
	if blocked == nil || blocked.identified != report.IdentifiedExcluded || blocked.reason != report.UncheckedNoTool {
		t.Fatalf("Caddy admin UDP gate = %+v", blocked)
	}
}
