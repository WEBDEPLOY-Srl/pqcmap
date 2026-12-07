// SPDX-License-Identifier: Apache-2.0

package tlsconf

import "testing"

func TestRound7PositiveSSLIfModuleCaseInsensitive(t *testing.T) {
	for _, header := range []string{
		"<IfModule mod_ssl.c>",
		"<ifmodule MOD_SSL.C>",
		"<IFMODULE MOD_SSL>",
		"<IfModule SSL_MODULE>",
	} {
		if !positiveSSLIfModule(header) {
			t.Errorf("positive SSL IfModule %q rejected", header)
		}
	}
}
