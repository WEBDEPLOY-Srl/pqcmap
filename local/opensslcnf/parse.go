// SPDX-License-Identifier: Apache-2.0

// Package opensslcnf parses OpenSSL system_default TLS configuration.
package opensslcnf

import "github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"

func Parse(data []byte) (tlsconf.Observation, []tlsconf.Include, error) {
	return ParseWithSystemDefault(data, "")
}
func ParseWithSystemDefault(data []byte, section string) (tlsconf.Observation, []tlsconf.Include, error) {
	return tlsconf.ParseConfigWithSystemDefault(data, tlsconf.SoftwareOpenSSL, section)
}
func ParseWithState(data []byte, section string) (tlsconf.Observation, []tlsconf.Include, error) {
	return ParseWithSystemDefault(data, section)
}
func ParseWithSectionState(data []byte, activeDefault, section string) (tlsconf.Observation, []tlsconf.Include, error) {
	return tlsconf.ParseConfigWithState(data, tlsconf.SoftwareOpenSSL, activeDefault, section)
}
