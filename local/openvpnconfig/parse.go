// SPDX-License-Identifier: Apache-2.0

// Package openvpnconfig parses the TLS settings of OpenVPN configurations.
package openvpnconfig

import "github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"

// ParseWithState parses one configuration. Inline key and certificate block
// bodies are dropped before parsing and never retained.
func ParseWithState(data []byte, activeDefault, section string) (tlsconf.Observation, []tlsconf.Include, error) {
	return tlsconf.ParseConfigWithState(data, tlsconf.SoftwareOpenVPN, activeDefault, section)
}
