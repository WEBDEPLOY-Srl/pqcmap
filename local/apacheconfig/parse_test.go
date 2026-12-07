// SPDX-License-Identifier: Apache-2.0

package apacheconfig

import (
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
	"testing"
)

func TestParseApacheSSLProtocol(t *testing.T) {
	obs, _, err := Parse([]byte("<VirtualHost *:443>\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>"))
	if err != nil || obs.GroupsSource == "" || obs.MinVersion == "" {
		t.Fatalf("observation=%+v err=%v", obs, err)
	}
}

func FuzzApacheConfig(f *testing.F) {
	f.Add([]byte("SSLProtocol all -TLSv1.0"))
	f.Add([]byte{0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzcheck.CheckAllocations(t, data, 64, 2<<20, func() { _, _, _ = Parse(data) })
	})
}
