// SPDX-License-Identifier: Apache-2.0

package tlsconf

import (
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

func TestDovecot23And24NamesShareTLSObservation(t *testing.T) {
	for _, tc := range []struct {
		name string
		cert string
	}{
		{"2.3 ssl_cert", "ssl_cert = </etc/dovecot/server.pem"},
		{"2.4 ssl_server_cert_file", "ssl_server_cert_file = /etc/dovecot/server.pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte("ssl = yes\n!include_try conf.d/*.conf\nssl_min_protocol = TLSv1.3\nssl_curve_list = X25519MLKEM768:secp384r1\n" + tc.cert + "\n")
			observation, includes, err := ParseConfigWithState(data, SoftwareDovecot, "", "")
			if err != nil {
				t.Fatal(err)
			}
			if observation.Scope != ScopeServer || observation.MinVersion != catalog.VersionTLS13 || observation.VersionSrc != ValueExplicit {
				t.Fatalf("protocol observation=%+v", observation)
			}
			if len(observation.Groups) != 2 || observation.Groups[0] != catalog.GroupX25519MLKEM768 || observation.Groups[1] != catalog.GroupP384 {
				t.Fatalf("group observation=%v", observation.Groups)
			}
			if len(observation.CertPaths) != 1 || observation.CertPaths[0] != "/etc/dovecot/server.pem" {
				t.Fatalf("certificate handoff=%v", observation.CertPaths)
			}
			if len(includes) != 1 || includes[0].Path != "conf.d/*.conf" || !includes[0].Optional {
				t.Fatalf("includes=%+v; want optional conf.d glob", includes)
			}
		})
	}
}

func TestDovecotUnresolvedActivationWithholdsAllTLSGrades(t *testing.T) {
	observation, _, err := ParseConfigWithState([]byte("ssl = $ssl_mode\nssl_min_protocol = TLSv1.3\nssl_curve_list = X25519MLKEM768:secp384r1\n"), SoftwareDovecot, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !observation.TLSStatusUnresolved || len(observation.Unresolved) == 0 || observation.MinVersion != "" || len(observation.Groups) != 0 {
		t.Fatalf("unresolved Dovecot activation retained grades: %+v", observation)
	}
}

func TestDovecotScopedDHSettingsWithholdDHGrade(t *testing.T) {
	for _, directive := range []DovecotDirective{DovecotSSLDH, DovecotSSLServerDHFile} {
		t.Run(string(directive), func(t *testing.T) {
			data := []byte("ssl = yes\nprotocol imap {\n  " + string(directive) + " = /etc/dovecot/dh.pem\n}\n")
			observation, _, err := ParseConfigWithState(data, SoftwareDovecot, "", "")
			if err != nil {
				t.Fatal(err)
			}
			if !containsDirective(observation.Unresolved, Directive(directive)) || len(observation.DHParamPaths) != 0 {
				t.Fatalf("scoped DH setting retained grade: %+v", observation)
			}
		})
	}
}

func TestDovecotListenerSSLIsNotGradedButScopedSSLIsWithheld(t *testing.T) {
	listener := "service imap-login {\n  inet_listener imaps {\n    port = 993\n    ssl = yes\n  }\n}\n"
	for _, tc := range []struct {
		name       string
		config     string
		unresolved bool
	}{
		{"listener ssl", "ssl = yes\n" + listener, false},
		{"listener ssl with global disabled", "ssl = no\n" + listener, false},
		{"protocol ssl", "ssl = yes\nprotocol imap {\n  ssl = no\n}\n", true},
		{"local ssl", "ssl = yes\nlocal 192.0.2.1 {\n  ssl = required\n}\n", true},
		{"remote ssl", "ssl = yes\nremote 192.0.2.0/24 {\n  ssl = no\n}\n", true},
		{"local_name ssl", "ssl = yes\nlocal_name mail.example.org {\n  ssl = yes\n}\n", true},
		{"service ssl", "ssl = yes\nservice imap-login {\n  ssl = yes\n}\n", true},
		{"listener inside protocol", "ssl = yes\nprotocol imap {\n  inet_listener imaps {\n    ssl = yes\n  }\n}\n", true},
		{"scoped tls key in listener", "ssl = yes\nservice x {\n  inet_listener y {\n    ssl_min_protocol = TLSv1.3\n  }\n}\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observation, _, err := ParseConfigWithState([]byte(tc.config), SoftwareDovecot, "", "")
			if err != nil {
				t.Fatal(err)
			}
			context := observation.Contexts[0]
			if got := len(context.Unresolved) > 0 || context.TLSStatusUnresolved; got != tc.unresolved {
				t.Fatalf("unresolved=%t; want %t: %+v", got, tc.unresolved, context)
			}
		})
	}
	observation, _, _ := ParseConfigWithState([]byte("ssl = no\n"+listener), SoftwareDovecot, "", "")
	if observation.Contexts[0].TLSContext {
		t.Error("a listener ssl = yes re-enabled a globally disabled TLS context")
	}
}

func TestDovecotLaterSSLAssignmentResetsTheContext(t *testing.T) {
	observation, _, err := ParseConfigWithState([]byte("ssl = no\nssl = required\n"), SoftwareDovecot, "", "")
	if err != nil || !observation.Contexts[0].TLSContext || observation.NoTLSContexts {
		t.Fatalf("no then required: err=%v %+v", err, observation)
	}
	observation, err = func() (Observation, error) {
		o, _, e := ParseConfigWithState([]byte("ssl = required\nssl = no\n"), SoftwareDovecot, "", "")
		return o, e
	}()
	if err != nil || observation.Contexts[0].TLSContext || !observation.NoTLSContexts {
		t.Fatalf("required then no: err=%v %+v", err, observation)
	}
}

func TestDovecotSSLv3MinimumIsTheLegacyFloor(t *testing.T) {
	observation, _, err := ParseConfigWithState([]byte("ssl = yes\nssl_min_protocol = "+string(DovecotProtocolSSLv3)+"\n"), SoftwareDovecot, "", "")
	if err != nil || observation.Contexts[0].MinVersion != catalog.VersionTLS10 {
		t.Fatalf("SSLv3 floor: err=%v %+v", err, observation.Contexts[0])
	}
}

func TestParseDovecotVersion(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want DovecotVersion
		ok   bool
	}{
		{"1:2.3.13+dfsg1-2+deb11u1", DovecotVersion{2, 3, 13, true}, true},
		{"1:2.3.19.1+dfsg1-2.1+deb12u6", DovecotVersion{2, 3, 19, true}, true},
		{"1:2.4.1+dfsg1-6+deb13u7", DovecotVersion{2, 4, 1, true}, true},
		{"2.3.21.1-2", DovecotVersion{2, 3, 21, true}, true},
		{"2.4.1-1", DovecotVersion{2, 4, 1, true}, true},
		{"2.4-1", DovecotVersion{}, false},
		{"garbage", DovecotVersion{}, false},
		{"", DovecotVersion{}, false},
	} {
		got, ok := ParseDovecotVersion(tc.raw)
		if ok != tc.ok || got != tc.want {
			t.Errorf("ParseDovecotVersion(%q) = %+v, %t; want %+v, %t", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}

func TestDovecotBasisByVersion(t *testing.T) {
	for _, tc := range []struct {
		version DovecotVersion
		want    DefaultBasis
	}{
		{DovecotVersion{}, DefaultDovecotUnknownTLS1},
		{DovecotVersion{2, 3, 13, true}, DefaultDovecotPre2315TLS1},
		{DovecotVersion{2, 3, 14, true}, DefaultDovecotPre2315TLS1},
		{DovecotVersion{2, 2, 36, true}, DefaultDovecotPre2315TLS1},
		{DovecotVersion{2, 3, 15, true}, DefaultDovecot23TLS12},
		{DovecotVersion{2, 3, 19, true}, DefaultDovecot23TLS12},
		{DovecotVersion{2, 4, 0, true}, DefaultDovecot23TLS12},
		{DovecotVersion{3, 0, 0, true}, DefaultDovecot23TLS12},
	} {
		observation, _, err := ParseDovecotConfigWithVersion([]byte("ssl = yes\n"), tc.version)
		if err != nil || observation.DefaultBasis != tc.want || observation.Contexts[0].DefaultBasis != tc.want {
			t.Errorf("%+v: basis=%q err=%v; want %q", tc.version, observation.DefaultBasis, err, tc.want)
		}
	}
	if _, err := ParseDefaultBasis(string(DefaultDovecotPre2315TLS1)); err != nil {
		t.Error(err)
	}
	if _, err := ParseDefaultBasis(string(DefaultDovecotUnknownTLS1)); err != nil {
		t.Error(err)
	}
}
