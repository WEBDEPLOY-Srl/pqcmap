// SPDX-License-Identifier: Apache-2.0

// Package dovecotconfig parses the bounded Dovecot TLS configuration subset.
package dovecotconfig

import "github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"

// ParserFor returns a parser that records the default basis of the given
// installed release.
func ParserFor(version tlsconf.DovecotVersion) func([]byte, string, string) (tlsconf.Observation, []tlsconf.Include, error) {
	return func(data []byte, _, _ string) (tlsconf.Observation, []tlsconf.Include, error) {
		return tlsconf.ParseDovecotConfigWithVersion(data, version)
	}
}

func ParseWithState(data []byte, activeDefault, section string) (tlsconf.Observation, []tlsconf.Include, error) {
	return tlsconf.ParseConfigWithState(data, tlsconf.SoftwareDovecot, activeDefault, section)
}
