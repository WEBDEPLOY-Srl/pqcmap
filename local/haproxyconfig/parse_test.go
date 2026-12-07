// SPDX-License-Identifier: Apache-2.0

package haproxyconfig

import (
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
	localtlsconf "github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
	"os"
	"testing"
)

func TestParseHAProxyBind(t *testing.T) {
	obs, _, err := Parse([]byte("frontend https\n bind :443 ssl crt /etc/ssl/site.pem curves X25519MLKEM768:secp384r1 ssl-min-ver TLSv1.3"))
	if err != nil || obs.GroupsSource == "" || len(obs.Unresolved) != 0 {
		t.Fatalf("observation=%+v err=%v", obs, err)
	}
}

func TestHAProxyLowestEnabledVersion(t *testing.T) {
	for _, tc := range []struct {
		config string
		want   catalog.TLSVersion
	}{
		{"frontend tls\n bind :443 ssl no-tlsv10", catalog.VersionTLS11},
		{"frontend tls\n bind :443 ssl ssl-min-ver TLSv1.0 no-tlsv10", catalog.VersionTLS11},
		{"frontend tls\n bind :443 ssl ssl-min-ver TLSv1.0 no-tlsv10 no-tlsv11", catalog.VersionTLS12},
		{"frontend tls\n bind :443 ssl force-tlsv13", catalog.VersionTLS13},
		{"global\n ssl-default-bind-options no-tlsv10\nfrontend tls\n bind :443 ssl", catalog.VersionTLS11},
	} {
		obs, _, err := Parse([]byte(tc.config))
		if err != nil || obs.MinVersion != tc.want {
			t.Errorf("config %q: min=%s err=%v; want %s", tc.config, obs.MinVersion, err, tc.want)
		}
	}
}

func TestHAProxyRejectsRemovedNoTLS1xOption(t *testing.T) {
	if _, err := localtlsconf.ParseHAProxyOption("no-tlsv1x"); err == nil {
		t.Fatal("removed no-tlsv1x option accepted")
	}
}

func TestDebianAndArchFixtures(t *testing.T) {
	for _, distro := range []string{"debian13", "arch"} {
		data, err := os.ReadFile("../../testdata/fixtures/" + distro + "/haproxy.cfg")
		if err != nil {
			t.Fatal(err)
		}
		obs, _, err := Parse(data)
		if err != nil || obs.MinVersion != catalog.VersionTLS12 || obs.GroupsSource == "" {
			t.Errorf("%s fixture observation=%+v err=%v", distro, obs, err)
		}
	}
}

func FuzzHAProxyConfig(f *testing.F) {
	f.Add([]byte("bind :443 ssl curves X25519"))
	f.Add([]byte(string(localtlsconf.HAProxySectionFrontend)))
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzcheck.CheckAllocations(t, data, 64, 2<<20, func() { _, _, _ = Parse(data) })
	})
}
