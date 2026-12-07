// SPDX-License-Identifier: Apache-2.0

package starttls

import (
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/ldap"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/starttls"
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
	observed := map[string]any{string(catalog.EvidenceSTARTTLSOffered): string(observation.Outcome)}
	if observation.Protocol == catalog.UpgradeLDAP && observation.LDAPResultCode != ldap.ResultSuccess {
		observed[string(catalog.EvidenceLDAPResultCode)] = uint32(observation.LDAPResultCode)
	}
	return []catalog.Finding{{Check: catalog.CheckSTARTTLSOffered, Reason: reason, Observed: observed}}
}
