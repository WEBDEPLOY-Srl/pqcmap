// SPDX-License-Identifier: Apache-2.0

// Package postfixconfig parses Postfix main.cf and master.cf TLS settings.
package postfixconfig

import "github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"

func ParseWithState(data []byte, activeDefault, section string) (tlsconf.Observation, []tlsconf.Include, error) {
	return tlsconf.ParseConfigWithState(data, tlsconf.SoftwarePostfix, activeDefault, section)
}

func ParseWithMaster(main, master []byte) (tlsconf.Observation, []tlsconf.Include, error) {
	observation, err := tlsconf.ParsePostfixConfigWithMaster(main, master)
	return observation, nil, err
}

// ParseWithMasterEnvironment parses main.cf and master.cf and grades them
// against the detected Postfix and OpenSSL releases.
func ParseWithMasterEnvironment(main, master []byte, env tlsconf.PostfixEnvironment) (tlsconf.Observation, []tlsconf.Include, error) {
	observation, err := tlsconf.ParsePostfixConfigWithEnvironment(main, master, env)
	return observation, nil, err
}
