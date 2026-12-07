// SPDX-License-Identifier: Apache-2.0

package tlsconf

import (
	"testing"
)

func fuzzConfigTree(f *testing.F, software Software, seed string) {
	f.Add([]byte(seed))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		observation, _, _ := ParseConfig(data, software)
		_ = len(observation.Contexts)
	})
}

func FuzzNginxSplicedTree(f *testing.F) {
	fuzzConfigTree(f, SoftwareNginx, "http { server { listen 443 ssl; ssl_protocols TLSv1.3; } }")
}

func FuzzApacheSplicedTree(f *testing.F) {
	fuzzConfigTree(f, SoftwareApache, "<IfModule mod_ssl.c>\n<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n</VirtualHost>\n</IfModule>")
}

func FuzzHAProxyTree(f *testing.F) {
	fuzzConfigTree(f, SoftwareHAProxy, "frontend tls\n bind :443 ssl ssl-min-ver TLSv1.3\n")
}

func FuzzOpenSSLCnfTree(f *testing.F) {
	fuzzConfigTree(f, SoftwareOpenSSL, "[system_default_sect]\nMinProtocol = TLSv1.2\nGroups = X25519MLKEM768:secp384r1\n")
}
