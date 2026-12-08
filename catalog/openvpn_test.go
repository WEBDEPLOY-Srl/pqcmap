// SPDX-License-Identifier: Apache-2.0

package catalog_test

import (
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	openvpnchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/openvpn"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

const serverOpenVPN serverSoftware = "OpenVPN"

// The OpenVPN audit extends the shared TLS configuration guides and owns the
// openvpn.tlscrypt guide; register its "What to do" sections here.
func init() {
	for _, id := range []catalog.CheckID{catalog.CheckTLSConfGroups, catalog.CheckTLSConfProtocols, catalog.CheckTLSConfDHParam, catalog.CheckOpenVPNTLSCrypt} {
		requiredSoftwareSections[id] = append(requiredSoftwareSections[id], string(serverOpenVPN))
	}
}

func openVPNCheckFindings() []catalog.Finding {
	var out []catalog.Finding
	for _, mode := range []tlsconf.TLSCryptMode{tlsconf.TLSCryptAbsent, tlsconf.TLSCryptV1, tlsconf.TLSCryptV2} {
		out = append(out, openvpnchecks.TLSCrypt(tlsconf.Observation{
			Complete: true,
			Contexts: []tlsconf.Observation{{Software: tlsconf.SoftwareOpenVPN, Scope: tlsconf.ScopeServer, TLSContext: true, Complete: true, TLSCrypt: mode}},
		})...)
	}
	return out
}
