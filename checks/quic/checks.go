// SPDX-License-Identifier: Apache-2.0

package quic

import (
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/quic"
)

func Transport(observation quic.Observation) []catalog.Finding {
	observed := map[string]any{string(catalog.EvidenceUnverified): true}
	if observation.Baseline.SelectedGroup != "" {
		observed[string(catalog.EvidenceSelectedGroup)] = observation.Baseline.SelectedGroup
	}
	if observation.ErrorCode != "" {
		observed[string(catalog.EvidenceErrorCode)] = observation.ErrorCode
	}
	if len(observation.CapHits) > 0 {
		observed[string(catalog.EvidenceCapHits)] = observation.CapHits
		return []catalog.Finding{{Check: catalog.CheckQUICTransport, Reason: catalog.ReasonQUICInconclusive, Observed: observed}}
	}
	switch observation.Transport.Result {
	case quic.TransportVersionNegotiation:
		observed[string(catalog.EvidenceVersions)] = observation.Transport.Versions
		return []catalog.Finding{{Check: catalog.CheckQUICTransport, Reason: catalog.ReasonQUICVersionNegotiation, Observed: observed}}
	case quic.TransportV1Accepted:
		out := []catalog.Finding{{Check: catalog.CheckQUICTransport, Reason: catalog.ReasonQUICV1Accepted, Observed: observed}}
		if observation.Transport.RetryRequired {
			out = append(out, catalog.Finding{Check: catalog.CheckQUICTransport, Reason: catalog.ReasonQUICRetryRequired, Observed: observed})
		}
		return out
	default:
		if observation.Transport.RetryRequired {
			return []catalog.Finding{
				{Check: catalog.CheckQUICTransport, Reason: catalog.ReasonQUICRetryRequired, Observed: observed},
				{Check: catalog.CheckQUICTransport, Reason: catalog.ReasonQUICInconclusive, Observed: observed},
			}
		}
		return []catalog.Finding{{Check: catalog.CheckQUICTransport, Reason: catalog.ReasonQUICInconclusive, Observed: observed}}
	}
}
