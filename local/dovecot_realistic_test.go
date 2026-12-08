// SPDX-License-Identifier: Apache-2.0

package local

import (
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

// The trees mirror the stock files: Debian 13 (2.4.1) and Debian 12 (2.3.19)
// from the Debian source packages, RHEL 9 (2.3.16) from the distribution
// 10-ssl.conf. Debian 12 points ssl_dh at /usr/share/dovecot/dh.pem, outside
// /etc/dovecot, and both Debian releases include protocols.d from there.
func TestDovecotRealisticTrees(t *testing.T) {
	debianMain := "dovecot_config_version = 2.4.0\ndovecot_storage_version = 2.4.0\n!include_try /usr/share/dovecot/protocols.d/*.protocol\n!include conf.d/*.conf\n!include_try local.conf\n"
	debian12Main := "!include_try /usr/share/dovecot/protocols.d/*.protocol\n!include conf.d/*.conf\n!include_try local.conf\n"
	rhelMain := "!include conf.d/*.conf\n!include_try local.conf\n"
	rhelSSL := "ssl = required\nssl_cert = </etc/pki/dovecot/certs/dovecot.pem\nssl_key = </etc/pki/dovecot/private/dovecot.pem\nssl_cipher_list = PROFILE=SYSTEM\nssl_prefer_server_ciphers = no\n"
	defaultsOnly := realisticProfilePair(
		realisticExpected(catalog.Warn, 1, 0, map[catalog.Reason]catalog.Outcome{
			catalog.ReasonTLSConfGroupsDefaultAssumed:    catalog.Warn,
			catalog.ReasonTLSConfProtocolsDefaultAssumed: catalog.Info,
		}),
		realisticExpected(catalog.Fail, 1, 0, map[catalog.Reason]catalog.Outcome{
			catalog.ReasonTLSConfGroupsDefaultAssumed:    catalog.Fail,
			catalog.ReasonTLSConfProtocolsDefaultAssumed: catalog.Info,
		}),
	)
	cases := []struct {
		name     string
		files    map[string]string
		expected map[catalog.Profile]realisticGradeExpectation
	}{
		{
			name: "debian 13 dovecot 2.4.1 stock conf",
			files: map[string]string{
				"/etc/dovecot/dovecot.conf": debianMain,
				"/etc/dovecot/conf.d/10-ssl.conf": "ssl = yes\nssl_server_cert_file = /etc/dovecot/private/dovecot.pem\n" +
					"ssl_server_key_file = /etc/dovecot/private/dovecot.key\nssl_min_protocol = TLSv1.2\n",
				"/usr/share/dovecot/protocols.d/imapd.protocol": "protocols = $protocols imap\n",
			},
			expected: realisticProfilePair(
				realisticExpected(catalog.Warn, 1, 0, map[catalog.Reason]catalog.Outcome{
					catalog.ReasonTLSConfGroupsDefaultAssumed:  catalog.Warn,
					catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
				}),
				realisticExpected(catalog.Fail, 1, 0, map[catalog.Reason]catalog.Outcome{
					catalog.ReasonTLSConfGroupsDefaultAssumed:  catalog.Fail,
					catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
				}),
			),
		},
		{
			name: "debian 12 dovecot 2.3.19 stock conf with ssl_dh under /usr/share/dovecot",
			files: map[string]string{
				"/etc/dovecot/dovecot.conf": debian12Main,
				"/etc/dovecot/conf.d/10-ssl.conf": "ssl = yes\nssl_cert = </etc/dovecot/private/dovecot.pem\nssl_key = </etc/dovecot/private/dovecot.key\n" +
					"ssl_client_ca_dir = /etc/ssl/certs\nssl_dh = </usr/share/dovecot/dh.pem\n",
				"/usr/share/dovecot/dh.pem":                     dhOraclePEM(t, 4096),
				"/usr/share/dovecot/protocols.d/imapd.protocol": "protocols = $protocols imap\n",
			},
			expected: realisticProfilePair(
				realisticExpected(catalog.Warn, 1, 0, map[catalog.Reason]catalog.Outcome{
					catalog.ReasonTLSConfGroupsDefaultAssumed:    catalog.Warn,
					catalog.ReasonTLSConfProtocolsDefaultAssumed: catalog.Info,
					catalog.ReasonTLSConfDHParam3072OrMore:       catalog.Info,
				}),
				realisticExpected(catalog.Fail, 1, 0, map[catalog.Reason]catalog.Outcome{
					catalog.ReasonTLSConfGroupsDefaultAssumed:    catalog.Fail,
					catalog.ReasonTLSConfProtocolsDefaultAssumed: catalog.Info,
					catalog.ReasonTLSConfDHParam3072OrMore:       catalog.Warn,
				}),
			),
		},
		{
			name: "rhel 9 dovecot 2.3.16 stock 10-ssl.conf",
			files: map[string]string{
				"/etc/dovecot/dovecot.conf":       rhelMain,
				"/etc/dovecot/conf.d/10-ssl.conf": rhelSSL,
			},
			expected: defaultsOnly,
		},
		{
			name: "rhel 9 with an imaps listener that sets ssl = yes",
			files: map[string]string{
				"/etc/dovecot/dovecot.conf":       rhelMain,
				"/etc/dovecot/conf.d/10-ssl.conf": rhelSSL,
				"/etc/dovecot/conf.d/10-master.conf": "service imap-login {\n  inet_listener imap {\n    port = 143\n  }\n" +
					"  inet_listener imaps {\n    port = 993\n    ssl = yes\n  }\n}\n" +
					"service pop3-login {\n  inet_listener pop3s {\n    port = 995\n    ssl = yes\n  }\n}\n",
			},
			expected: defaultsOnly,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reviewRun(t, catalog.ToolDovecotConfig, tc.files, "/etc/dovecot/dovecot.conf", tc.expected)
		})
	}
}

func TestDovecotLaterSSLAssignmentWins(t *testing.T) {
	entry := "/etc/dovecot/dovecot.conf"
	main := "!include conf.d/*.conf\n!include_try local.conf\n"
	enabledLater := newFixture(t, map[string]string{
		entry:                             main,
		"/etc/dovecot/conf.d/10-ssl.conf": "ssl = no\n",
		"/etc/dovecot/local.conf":         "ssl = required\n",
	})
	result := tlsConfRun(catalog.ToolDovecotConfig, enabledLater, entry)
	if result.Target == nil || !tlsConfHas(result, catalog.ReasonTLSConfGroupsDefaultAssumed) || len(result.Target.Errors) != 0 {
		t.Fatalf("ssl = required after ssl = no was not graded: target=%+v unchecked=%+v", result.Target, result.Unchecked)
	}
	disabledLater := newFixture(t, map[string]string{
		entry:                             main,
		"/etc/dovecot/conf.d/10-ssl.conf": "ssl = required\n",
		"/etc/dovecot/local.conf":         "ssl = no\n",
	})
	result = tlsConfRun(catalog.ToolDovecotConfig, disabledLater, entry)
	if tlsConfHas(result, catalog.ReasonTLSConfGroupsDefaultAssumed) || len(result.Unchecked) == 0 {
		t.Fatalf("ssl = no after ssl = required was graded: target=%+v unchecked=%+v", result.Target, result.Unchecked)
	}
}

func TestDovecotRelativePathsResolveFromTheIncludingFile(t *testing.T) {
	entry := "/etc/dovecot/dovecot.conf"
	f := newFixture(t, map[string]string{
		entry:                             "!include conf.d/*.conf\nssl_server_cert_file = main.pem\n",
		"/etc/dovecot/conf.d/10-ssl.conf": "ssl = yes\nssl_cert = <server.pem\nssl_dh = <dh.pem\n",
		"/etc/dovecot/conf.d/dh.pem":      dhOraclePEM(t, 2048),
	})
	result := tlsConfRun(catalog.ToolDovecotConfig, f, entry)
	if !tlsConfHas(result, catalog.ReasonTLSConfDHParamBelow3072) {
		t.Fatalf("ssl_dh = <dh.pem in conf.d was not read from conf.d: %+v", result.Target)
	}
	want := map[string]bool{"/etc/dovecot/conf.d/server.pem": true, "/etc/dovecot/main.pem": true}
	if len(result.CertificatePaths) != len(want) {
		t.Fatalf("certificate handoff=%v", result.CertificatePaths)
	}
	for _, p := range result.CertificatePaths {
		if !want[p] {
			t.Errorf("certificate handoff %s; want one of %v", p, want)
		}
	}
}

func TestDovecot23DHFileUsesSharedBoundedReader(t *testing.T) {
	files := map[string]string{
		"/etc/dovecot/dovecot.conf":       "!include_try conf.d/*.conf\n",
		"/etc/dovecot/conf.d/10-ssl.conf": "ssl = yes\nssl_min_protocol = TLSv1.2\nssl_dh = </etc/dovecot/dh2048.pem\n",
		"/etc/dovecot/dh2048.pem":         dhOraclePEM(t, 2048),
	}
	reviewRun(t, catalog.ToolDovecotConfig, files, "/etc/dovecot/dovecot.conf", realisticProfilePair(
		realisticExpected(catalog.Fail, 1, 0, map[catalog.Reason]catalog.Outcome{
			catalog.ReasonTLSConfGroupsDefaultAssumed:  catalog.Warn,
			catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
			catalog.ReasonTLSConfDHParamBelow3072:      catalog.Fail,
		}),
		realisticExpected(catalog.Fail, 1, 0, map[catalog.Reason]catalog.Outcome{
			catalog.ReasonTLSConfGroupsDefaultAssumed:  catalog.Fail,
			catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
			catalog.ReasonTLSConfDHParamBelow3072:      catalog.Fail,
		}),
	))
}

func TestDovecot23And24DHFilesUseActualPEMSize(t *testing.T) {
	for _, tc := range []struct {
		name        string
		dhDirective string
	}{
		{"dovecot 2.3 ssl_dh", "ssl_dh = </etc/dovecot/dh2048.pem\n"},
		{"dovecot 2.4 ssl_server_dh_file", "ssl_server_dh_file = /etc/dovecot/dh2048.pem\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{
				"/etc/dovecot/dovecot.conf":       "!include_try conf.d/*.conf\n",
				"/etc/dovecot/conf.d/10-ssl.conf": "ssl = yes\nssl_min_protocol = TLSv1.2\n" + tc.dhDirective,
				"/etc/dovecot/dh2048.pem":         dhOraclePEM(t, 2048),
			}
			reviewRun(t, catalog.ToolDovecotConfig, files, "/etc/dovecot/dovecot.conf", realisticProfilePair(
				realisticExpected(catalog.Fail, 1, 0, map[catalog.Reason]catalog.Outcome{
					catalog.ReasonTLSConfGroupsDefaultAssumed:  catalog.Warn,
					catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
					catalog.ReasonTLSConfDHParamBelow3072:      catalog.Fail,
				}),
				realisticExpected(catalog.Fail, 1, 0, map[catalog.Reason]catalog.Outcome{
					catalog.ReasonTLSConfGroupsDefaultAssumed:  catalog.Fail,
					catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
					catalog.ReasonTLSConfDHParamBelow3072:      catalog.Fail,
				}),
			))
		})
	}
}

func TestDovecot23And24CertificatePathsHandOffWithoutDisclosure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		directive tlsconf.DovecotDirective
		scoped    bool
	}{
		{"dovecot 2.3 ssl_cert", tlsconf.DovecotSSLCert, false},
		{"dovecot 2.4 ssl_server_cert_file", tlsconf.DovecotSSLServerCertFile, false},
		{"dovecot 2.4 protocol-scoped certificate", tlsconf.DovecotSSLServerCertFile, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := "/etc/dovecot/dovecot.conf"
			certificate := string(tc.directive) + " = /etc/dovecot/private/server.pem\n"
			if tc.directive == tlsconf.DovecotSSLCert {
				certificate = string(tc.directive) + " = </etc/dovecot/private/server.pem\n"
			}
			if tc.scoped {
				certificate = "protocol imap {\n  " + certificate + "}\n"
			}
			f := newFixture(t, map[string]string{
				entry:                             "!include_try conf.d/*.conf\n",
				"/etc/dovecot/conf.d/10-ssl.conf": "ssl = yes\n" + certificate,
			})
			result := tlsConfRun(catalog.ToolDovecotConfig, f, entry)
			if len(result.CertificatePaths) != 1 || result.CertificatePaths[0] != "/etc/dovecot/private/server.pem" {
				t.Fatalf("certificate handoff=%v", result.CertificatePaths)
			}
			if leaks(renderAll(t, result), "/etc/dovecot/private/server.pem") {
				t.Fatal("Dovecot certificate path leaked into report output")
			}
		})
	}
}

func TestDovecotScopedDHSettingsFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		directive tlsconf.DovecotDirective
	}{
		{"2.3 ssl_dh", tlsconf.DovecotSSLDH},
		{"2.4 ssl_server_dh_file", tlsconf.DovecotSSLServerDHFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{
				"/etc/dovecot/dovecot.conf": "!include_try conf.d/*.conf\n",
				"/etc/dovecot/conf.d/10-ssl.conf": "ssl = yes\nssl_min_protocol = TLSv1.3\n" +
					"ssl_curve_list = X25519MLKEM768:secp384r1\nprotocol imap {\n  " + string(tc.directive) + " = /etc/dovecot/dh.pem\n}\n",
			}
			result := tlsConfRunProfile(catalog.ToolDovecotConfig, newFixture(t, files), "/etc/dovecot/dovecot.conf", catalog.Pragmatic)
			if result.Target == nil || result.Target.Verdict != catalog.Error {
				t.Fatalf("scoped DH verdict=%v; want error", result.Target)
			}
			if !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) {
				t.Fatal("scoped DH value_unresolved row missing")
			}
			if tlsConfHas(result, catalog.ReasonTLSConfDHParamBelow3072) || tlsConfHas(result, catalog.ReasonTLSConfDHParam3072OrMore) {
				t.Fatal("scoped DH statement emitted a graded DH row")
			}
		})
	}
}

func TestDovecotUnresolvedActivationHasErrorEvidence(t *testing.T) {
	files := map[string]string{
		"/etc/dovecot/dovecot.conf": "ssl = $ssl_mode\nssl_min_protocol = TLSv1.3\n" +
			"ssl_curve_list = X25519MLKEM768:secp384r1\n",
	}
	result := tlsConfRunProfile(catalog.ToolDovecotConfig, newFixture(t, files), "/etc/dovecot/dovecot.conf", catalog.Pragmatic)
	if result.Target == nil || result.Target.Verdict != catalog.Error {
		t.Fatalf("unresolved activation verdict=%v; want error", result.Target)
	}
	if !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) {
		t.Fatal("unresolved activation value_unresolved row missing")
	}
	for _, reason := range []catalog.Reason{
		catalog.ReasonTLSConfGroupsHybridCNSAListed,
		catalog.ReasonTLSConfGroupsHybridP384Only,
		catalog.ReasonTLSConfGroupsHybridWithWeak,
		catalog.ReasonTLSConfGroupsNoHybridListed,
		catalog.ReasonTLSConfGroupsDefaultAssumed,
		catalog.ReasonTLSConfProtocolsTLS13Only,
		catalog.ReasonTLSConfProtocolsTLS12Allowed,
		catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed,
		catalog.ReasonTLSConfProtocolsDefaultAssumed,
		catalog.ReasonTLSConfDHParamBelow3072,
		catalog.ReasonTLSConfDHParam3072OrMore,
	} {
		if tlsConfHas(result, reason) {
			t.Errorf("unresolved activation emitted graded row %s", reason)
		}
	}
}

func dovecotDpkg(version string) string {
	return "Package: dovecot-core\nStatus: install ok installed\nVersion: " + version + "\n\n"
}

func dovecotProtocolBasis(t *testing.T, files map[string]string) string {
	t.Helper()
	files["/etc/dovecot/dovecot.conf"] = "!include conf.d/*.conf\n"
	files["/etc/dovecot/conf.d/10-ssl.conf"] = "ssl = yes\nssl_cert = </etc/dovecot/private/dovecot.pem\n"
	result := tlsConfRun(catalog.ToolDovecotConfig, newFixture(t, files), "/etc/dovecot/dovecot.conf")
	if result.Target == nil || len(result.Target.Errors) != 0 {
		t.Fatalf("no clean target: %+v", result.Target)
	}
	for _, finding := range result.Target.Findings {
		if finding.Reason == catalog.ReasonTLSConfProtocolsDefaultAssumed {
			basis, _ := finding.Observed[string(catalog.EvidenceDefaultBasis)].(string)
			return basis
		}
	}
	t.Fatalf("no protocols default_assumed row: %+v", result.Target.Findings)
	return ""
}

func TestDovecotProtocolDefaultBasisFollowsTheInstalledVersion(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  tlsconf.DefaultBasis
	}{
		{"debian 11 dovecot-core 2.3.13", map[string]string{"/var/lib/dpkg/status": dovecotDpkg("1:2.3.13+dfsg1-2+deb11u1")}, tlsconf.DefaultDovecotPre2315TLS1},
		{"debian 12 dovecot-core 2.3.19.1", map[string]string{"/var/lib/dpkg/status": dovecotDpkg("1:2.3.19.1+dfsg1-2.1+deb12u6")}, tlsconf.DefaultDovecot23TLS12},
		{"debian 13 dovecot-core 2.4.1", map[string]string{"/var/lib/dpkg/status": dovecotDpkg("1:2.4.1+dfsg1-6+deb13u7")}, tlsconf.DefaultDovecot23TLS12},
		{"2.3.15 boundary", map[string]string{"/var/lib/dpkg/status": dovecotDpkg("2.3.15-1")}, tlsconf.DefaultDovecot23TLS12},
		{"arch dovecot 2.3.21.1", map[string]string{"/var/lib/pacman/local/ALPM_DB_VERSION": "9\n", "/var/lib/pacman/local/dovecot-2.3.21.1-2/desc": "%NAME%\ndovecot\n\n%VERSION%\n2.3.21.1-2\n"}, tlsconf.DefaultDovecot23TLS12},
		{"unknown version", map[string]string{}, tlsconf.DefaultDovecotUnknownTLS1},
		{"unparseable version", map[string]string{"/var/lib/dpkg/status": dovecotDpkg("garbage")}, tlsconf.DefaultDovecotUnknownTLS1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := dovecotProtocolBasis(t, tc.files); got != string(tc.want) {
				t.Fatalf("basis=%q; want %q", got, tc.want)
			}
		})
	}
}

func TestDovecotRequiredIncludeWithAWildcardMayMatchNothing(t *testing.T) {
	entry := "/etc/dovecot/dovecot.conf"
	for _, tc := range []struct {
		name   string
		main   string
		files  map[string]string
		graded bool
	}{
		{"required wildcard without matches", "ssl = yes\n!include conf.d/*.conf\n", map[string]string{"/etc/dovecot/conf.d/readme.txt": "none\n"}, true},
		{"required wildcard in a missing directory", "ssl = yes\n!include conf.d/*.conf\n", nil, true},
		{"include_try without a file", "ssl = yes\n!include_try local.conf\n", nil, true},
		{"required plain file is missing", "ssl = yes\n!include missing.conf\n", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{entry: tc.main}
			for k, v := range tc.files {
				files[k] = v
			}
			result := tlsConfRun(catalog.ToolDovecotConfig, newFixture(t, files), entry)
			if result.Target == nil {
				t.Fatalf("no target: %+v", result.Unchecked)
			}
			if tc.graded {
				if result.Target.Verdict == catalog.Error || len(result.Target.Errors) != 0 || !tlsConfHas(result, catalog.ReasonTLSConfGroupsDefaultAssumed) {
					t.Fatalf("empty include failed: %+v", result.Target)
				}
				return
			}
			if result.Target.Verdict != catalog.Error || tlsConfHas(result, catalog.ReasonTLSConfGroupsDefaultAssumed) {
				t.Fatalf("missing required include passed: %+v", result.Target)
			}
		})
	}
}
