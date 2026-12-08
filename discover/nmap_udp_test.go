// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"strings"
	"testing"
)

func TestReadNmapOpenUDP443IsCandidatePort(t *testing.T) {
	input := nmapDoc(nmapHost("192.0.2.10", NmapHostUp, `<hostname name="www.example.org" type="user"/>`, nmapPort(NmapUDP, 443, NmapOpen, `<service name="https"/>`)))
	scan, err := ReadNmapXML(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Hosts) != 1 || len(scan.Hosts[0].Ports) != 1 || scan.Hosts[0].Ports[0].Protocol != NmapUDP || scan.Hosts[0].Ports[0].Port != 443 {
		t.Fatalf("scan=%+v", scan)
	}
	if len(scan.Unchecked) != 0 {
		t.Fatalf("unchecked=%+v", scan.Unchecked)
	}
}
