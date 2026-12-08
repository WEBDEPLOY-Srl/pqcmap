// SPDX-License-Identifier: Apache-2.0

// Package openvpn grades whether an OpenVPN TLS context wraps its control
// channel with tls-crypt. No key file is read and no key value is involved.
package openvpn

import (
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

// TLSCrypt returns the openvpn.tlscrypt finding for one configuration. A
// context whose wrapper setting could not be resolved is withheld; the
// tlsconf value_unresolved row reports it.
func TLSCrypt(observation tlsconf.Observation) []catalog.Finding {
	if observation.NoTLSContexts || !observation.Complete {
		return nil
	}
	for _, context := range observation.Contexts {
		if !context.TLSContext || !context.Complete || context.TLSCrypt == "" || context.TLSStatusUnresolved {
			continue
		}
		observed := map[string]any{
			string(catalog.EvidenceSoftware): string(context.Software),
			string(catalog.EvidenceScope):    string(context.Scope),
		}
		reason := catalog.ReasonOpenVPNTLSCryptAbsent
		if context.TLSCrypt != tlsconf.TLSCryptAbsent {
			reason = catalog.ReasonOpenVPNTLSCryptPresent
			observed[string(catalog.EvidenceDirective)] = string(context.TLSCrypt)
		}
		return []catalog.Finding{{Check: catalog.CheckOpenVPNTLSCrypt, Reason: reason, Observed: observed}}
	}
	return nil
}
