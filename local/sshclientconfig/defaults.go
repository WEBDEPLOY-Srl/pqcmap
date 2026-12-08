// SPDX-License-Identifier: Apache-2.0

package sshclientconfig

import "github.com/WEBDEPLOY-Srl/pqcmap/local/sshdconfig"

// clientOnlyKEX are the finite-field methods OpenSSH 10.0 removed from the
// server default list (KEX_SERVER_KEX) but kept in the client default list:
// myproposal.h at V_10_0_P1 defines KEX_CLIENT_KEX as KEX_SERVER_KEX followed
// by these four, in this order. Up to 9.9 KEX_CLIENT_KEX is KEX_SERVER_KEX.
var clientOnlyKEX = []string{
	"diffie-hellman-group-exchange-sha256",
	"diffie-hellman-group16-sha512",
	"diffie-hellman-group18-sha512",
	"diffie-hellman-group14-sha256",
}

// firstSplitRelease is the first release with distinct client and server
// key exchange defaults.
var firstSplitRelease = sshdconfig.Version{Major: 10, Minor: 0}

// ClientDefaults returns the client defaults of the release range of row, a
// row of the sshdconfig defaults table: the key exchange list is the server
// list up to 9.9 and the server list plus the finite-field methods from
// 10.0. The host key list is KEX_DEFAULT_PK_ALG for both. The same row
// selection and version detection as the server apply.
func ClientDefaults(row sshdconfig.Defaults) sshdconfig.Defaults {
	out := row
	out.KEX = append([]string(nil), row.KEX...)
	if row.From.Major > firstSplitRelease.Major || row.From.Major == firstSplitRelease.Major && row.From.Minor >= firstSplitRelease.Minor {
		out.KEX = append(out.KEX, clientOnlyKEX...)
	}
	return out
}
