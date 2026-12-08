// SPDX-License-Identifier: Apache-2.0

package quic

import (
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	quicprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/quic"
)

func TestEveryDeclaredTransportReasonEmitted(t *testing.T) {
	cases := []struct {
		name        string
		observation quicprobe.Observation
		want        catalog.Reason
	}{
		{"version accepted", quicprobe.Observation{Transport: quicprobe.TransportObservation{Result: quicprobe.TransportV1Accepted}}, catalog.ReasonQUICV1Accepted},
		{"retry required", quicprobe.Observation{Transport: quicprobe.TransportObservation{Result: quicprobe.TransportV1Accepted, RetryRequired: true}}, catalog.ReasonQUICRetryRequired},
		{"version negotiation", quicprobe.Observation{Transport: quicprobe.TransportObservation{Result: quicprobe.TransportVersionNegotiation}}, catalog.ReasonQUICVersionNegotiation},
		{"no outcome", quicprobe.Observation{Transport: quicprobe.TransportObservation{Result: quicprobe.TransportInconclusive}}, catalog.ReasonQUICInconclusive},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, f := range Transport(tc.observation) {
				if f.Reason == tc.want {
					return
				}
			}
			t.Fatalf("reason %s not emitted", tc.want)
		})
	}
}

func TestTransportCapWithholdsAcceptedRow(t *testing.T) {
	got := Transport(quicprobe.Observation{Transport: quicprobe.TransportObservation{Result: quicprobe.TransportV1Accepted}, CapHits: []quicprobe.CapName{quicprobe.CapDatagramBytes}})
	if len(got) != 1 || got[0].Reason != catalog.ReasonQUICInconclusive {
		t.Fatalf("findings=%+v", got)
	}
	if got[0].Observed[string(catalog.EvidenceUnverified)] != true {
		t.Fatalf("observation=%v", got[0].Observed)
	}
}
