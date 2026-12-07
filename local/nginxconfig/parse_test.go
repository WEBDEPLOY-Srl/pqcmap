// SPDX-License-Identifier: Apache-2.0

package nginxconfig

import (
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
	"os"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func TestParseTLSDirectives(t *testing.T) {
	obs, _, err := Parse([]byte("http {\nserver {\nssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:secp384r1;\n}\n}"))
	if err != nil || obs.MinVersion != catalog.VersionTLS13 || obs.GroupsSource != tlsconf.ValueExplicit || len(obs.Groups) != 2 {
		t.Fatalf("observation=%+v err=%v", obs, err)
	}
}

func TestNginxTokenizerHandlesQuotedCommentsAndMultilineDirectives(t *testing.T) {
	obs, _, err := Parse([]byte("http {\n server { listen 443 ssl;\n ssl_protocols TLSv1.3\n # comment with ; {\n TLSv1.2;\n ssl_certificate \"/etc/nginx/ssl/a#b.crt\";\n }\n}"))
	if err != nil || obs.MinVersion != catalog.VersionTLS12 {
		t.Fatalf("multi-line statement observation=%+v err=%v", obs, err)
	}
}

func TestNginxTokenizerRejectsIncompleteInput(t *testing.T) {
	for _, data := range []string{"server { ssl_protocols TLSv1.3;", "server { ssl_protocols TLSv1.3 }", "server { ssl_certificate \"unterminated; }"} {
		obs, _, err := Parse([]byte(data))
		if err == nil || obs.Complete {
			t.Errorf("incomplete input was accepted: %q (%+v)", data, obs)
		}
	}
}

func TestNginxUnresolvedGroupValueIsRecorded(t *testing.T) {
	obs, _, err := Parse([]byte("ssl_ecdh_curve ${GROUPS};\n"))
	if err != nil || len(obs.Unresolved) == 0 {
		t.Fatalf("unresolved group not recorded: observation=%+v err=%v", obs, err)
	}
}

func TestDebianAndArchFixtures(t *testing.T) {
	for _, distro := range []string{"debian13", "arch"} {
		data, err := os.ReadFile("../../testdata/fixtures/" + distro + "/nginx.conf")
		if err != nil {
			t.Fatal(err)
		}
		obs, includes, err := Parse(data)
		if err != nil || len(includes) == 0 || obs.GroupsSource != tlsconf.ValueSystemDefault || obs.MinVersion != catalog.VersionTLS12 {
			t.Errorf("%s fixture observation=%+v includes=%v err=%v", distro, obs, includes, err)
		}
	}
}

func FuzzNginxConfig(f *testing.F) {
	f.Add([]byte("server { ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768; }"))
	f.Add([]byte("${VAR}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzcheck.CheckAllocations(t, data, 64, 2<<20, func() { _, _, _ = Parse(data) })
	})
}
