// SPDX-License-Identifier: Apache-2.0
package names

import (
	"crypto/x509"

	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

// maxSANs bounds the names kept from one certificate before the per-port
// cap applies.
const maxSANs = 1024

// CertificateSANs returns the valid, distinct DNS SANs of the leaf of chain.
func CertificateSANs(chain []*x509.Certificate) []string {
	if len(chain) == 0 {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, raw := range chain[0].DNSNames {
		name, ok := Clean(raw)
		if !ok || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
		if len(out) >= maxSANs {
			break
		}
	}
	return out
}

// FromSANs attaches certificate SANs to the port they came from.
func FromSANs(sans []string, port int) []Name {
	out := make([]Name, 0, len(sans))
	for _, s := range sans {
		if clean, ok := Clean(s); ok {
			out = append(out, Name{Name: clean, Port: port, Source: report.NameSourceCertificateSANs})
		}
	}
	return out
}
