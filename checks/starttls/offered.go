// SPDX-License-Identifier: Apache-2.0
package starttls

import (
	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/starttls"
)

func Offered(observation starttls.Observation) []catalog.Finding {
	var reason catalog.Reason
	switch observation.Outcome {
	case starttls.OfferYes:
		reason = catalog.ReasonSTARTTLSOfferedYes
	case starttls.OfferNo:
		reason = catalog.ReasonSTARTTLSOfferedNo
	default:
		reason = catalog.ReasonSTARTTLSOfferedInconclusive
	}
	return []catalog.Finding{{Check: catalog.CheckSTARTTLSOffered, Reason: reason, Observed: map[string]any{string(catalog.EvidenceSTARTTLSOffered): string(observation.Outcome)}}}
}
