// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"context"
	"net/netip"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

func TestRemoteMapsOpenNmapUDP443ToNamedQUICTargets(t *testing.T) {
	scan := &NmapScan{Hosts: []NmapHost{{
		Addr: netip.MustParseAddr("192.0.2.10"), Label: "www.example.org",
		Names: []string{"www.example.org", "host10.example.org"},
		Ports: []NmapPort{{Port: 443, Protocol: NmapUDP}},
	}}}
	got := Remote(context.Background(), scan, Options{Schemes: map[catalog.Scheme]bool{catalog.SchemeQUIC: true}})
	if len(got.Candidates) != 2 {
		t.Fatalf("candidates=%+v unchecked=%+v", got.Candidates, got.Unchecked)
	}
	want := map[string]bool{
		TargetID(catalog.SchemeQUIC, "www.example.org", 443):    true,
		TargetID(catalog.SchemeQUIC, "host10.example.org", 443): true,
	}
	for _, c := range got.Candidates {
		if !want[c.ID] || c.Scheme != catalog.SchemeQUIC || c.Dial != "192.0.2.10:443" || c.Source != report.TargetSourceNmap || c.SNI == "" {
			t.Fatalf("candidate=%+v", c)
		}
		delete(want, c.ID)
	}
	if len(want) != 0 {
		t.Fatalf("missing targets=%v", want)
	}
	if len(got.Unchecked) != 0 {
		t.Fatalf("unchecked=%+v", got.Unchecked)
	}
}

func TestUnregisteredSkippedNmapUDPRemainsUDPNotProbeable(t *testing.T) {
	scan := &NmapScan{Hosts: []NmapHost{{Addr: netip.MustParseAddr("192.0.2.10"), Label: "192.0.2.10", Ports: []NmapPort{{Port: 500, Protocol: NmapUDP}}}}}
	got := Remote(context.Background(), scan, Options{Tools: catalog.Default.Tools, Schemes: map[catalog.Scheme]bool{catalog.SchemeQUIC: true}, SkipPorts: []int{500}})
	if len(got.Candidates) != 0 || len(got.Unchecked) != 1 {
		t.Fatalf("result=%+v", got)
	}
	if got.Unchecked[0].Kind != report.UncheckedKindUDP || got.Unchecked[0].Reason != report.UncheckedUDPNotProbeable {
		t.Fatalf("unchecked=%+v", got.Unchecked)
	}
}
