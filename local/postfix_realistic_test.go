// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/postfixconfig"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

const postfixMainPath = "/etc/postfix/main.cf"

// Debian 13 (Postfix 3.10) main.cf as the package's postinst writes it from
// the template /usr/share/postfix/main.cf.debian: TLS is enabled
// opportunistically (smtpd_tls_security_level=may, smtp_tls_security_level=may)
// with the ssl-cert snakeoil certificate and no protocol or group setting.
// compatibility_level is the template's; any value below 3.11 behaves the same.
const postfixDebianStockMain = "smtpd_banner = $myhostname ESMTP $mail_name (Debian/GNU)\n" +
	"biff = no\n" +
	"append_dot_mydomain = no\n" +
	"readme_directory = no\n" +
	"compatibility_level = 3.6\n" +
	"smtpd_tls_cert_file=/etc/ssl/certs/ssl-cert-snakeoil.pem\n" +
	"smtpd_tls_key_file=/etc/ssl/private/ssl-cert-snakeoil.key\n" +
	"smtpd_tls_security_level=may\n" +
	"smtp_tls_CApath=/etc/ssl/certs\n" +
	"smtp_tls_security_level=may\n" +
	"smtp_tls_session_cache_database = btree:${data_directory}/smtp_scache\n" +
	"smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated defer_unauth_destination\n" +
	"myhostname = mail.example.org\n"

// RHEL 9 (Postfix 3.5) main.cf from the package's patched conf/main.cf
// (postfix-3.x-files patch in the RHEL 9 postfix source RPM): the
// /etc/pki/tls/certs/postfix.pem certificate and level may in both directions.
// RHEL 9 ships compatibility_level = 2.
const postfixRHELStockMain = "compatibility_level = 2\n" +
	"meta_directory = /etc/postfix\n" +
	"shlib_directory = /usr/lib64/postfix\n" +
	"smtpd_banner = $myhostname ESMTP $mail_name\n" +
	"smtpd_tls_cert_file = /etc/pki/tls/certs/postfix.pem\n" +
	"smtpd_tls_key_file = /etc/pki/tls/private/postfix.key\n" +
	"smtpd_tls_security_level = may\n" +
	"smtp_tls_CApath = /etc/pki/tls/certs\n" +
	"smtp_tls_CAfile = /etc/pki/tls/certs/ca-bundle.crt\n" +
	"smtp_tls_security_level = may\n"

// Debian master.cf as shipped: smtp is the public listener, the submission
// service and its "-o smtpd_tls_security_level=encrypt" are commented out.
const postfixDebianStockMaster = "# Postfix master process configuration file.\n" +
	"smtp      inet  n       -       y       -       -       smtpd\n" +
	"#smtp      inet  n       -       y       -       1       postscreen\n" +
	"#submission inet n       -       y       -       -       smtpd\n" +
	"#  -o syslog_name=postfix/submission\n" +
	"#  -o smtpd_tls_security_level=encrypt\n" +
	"#  -o smtpd_sasl_auth_enable=yes\n" +
	"pickup    unix  n       -       y       60      1       pickup\n" +
	"cleanup   unix  n       -       y       -       0       cleanup\n" +
	"qmgr      unix  n       -       n       300     1       qmgr\n" +
	"smtp      unix  -       -       y       -       -       smtp\n" +
	"relay     unix  -       -       y       -       -       smtp\n" +
	"        -o syslog_name=postfix/$service_name\n" +
	"showq     unix  n       -       y       -       -       showq\n"

// RHEL 9 master.cf as shipped (chroot column n, submission commented out).
const postfixRHELStockMaster = "smtp      inet  n       -       n       -       -       smtpd\n" +
	"#submission inet n       -       n       -       -       smtpd\n" +
	"#  -o smtpd_tls_security_level=encrypt\n" +
	"pickup    unix  n       -       n       60      1       pickup\n" +
	"smtp      unix  -       -       n       -       -       smtp\n" +
	"relay     unix  -       -       n       -       -       smtp\n" +
	"        -o syslog_name=postfix/$service_name\n"

// postfixSubmission enables the submission service the stock files comment out.
func postfixSubmission(master string, options ...string) string {
	out := master + "submission inet n       -       y       -       -       smtpd\n  -o smtpd_tls_security_level=encrypt\n"
	for _, option := range options {
		out += "  -o " + option + "\n"
	}
	return out
}

// postfixHardenedMain layers a protocol, group and certificate policy over
// stock; ffdhe is the tls_ffdhe_auto_groups line ("" leaves the default).
func postfixHardenedMain(stock, ffdhe string) string {
	return stock +
		"letsencrypt_directory = /etc/letsencrypt/live/postfix\n" +
		"tls_floor = >=TLSv1.2\n" +
		"smtpd_tls_protocols = $tls_floor\n" +
		"smtp_tls_protocols = >=TLSv1.3\n" +
		"smtpd_tls_mandatory_protocols = >=TLSv1.3\n" +
		"tls_eecdh_auto_curves = X25519MLKEM768:secp384r1\n" +
		ffdhe +
		"smtpd_tls_cert_file = $letsencrypt_directory/fullchain.pem\n"
}

const (
	// Debian 13: Postfix 3.10 linked against libssl3t64 3.5.
	postfixDpkg310 = "Package: postfix\nStatus: install ok installed\nVersion: 3.10.5-1+deb13u1\n\n" +
		"Package: libssl3t64\nStatus: install ok installed\nVersion: 3.5.4-1~deb13u1\n\n"
	postfixDebCert = "/etc/ssl/certs/ssl-cert-snakeoil.pem"
	postfixLECert  = "/etc/letsencrypt/live/postfix/fullchain.pem"
)

type postfixRow [2]catalog.Outcome

func TestPostfixRealisticTrees(t *testing.T) {
	tests := []struct {
		name       string
		main       string
		master     string
		dpkg       bool
		pragmatic  catalog.Outcome
		cnsa       catalog.Outcome
		wantCert   string
		unresolved bool
		rows       map[catalog.Reason]postfixRow
	}{
		{
			name: "debian 13 stock postfix 3.10", main: postfixDebianStockMain, master: postfixDebianStockMaster, dpkg: true,
			pragmatic: catalog.Warn, cnsa: catalog.Fail, wantCert: postfixDebCert,
			rows: map[catalog.Reason]postfixRow{
				catalog.ReasonTLSConfGroupsDefaultAssumed:    {catalog.Warn, catalog.Fail},
				catalog.ReasonTLSConfProtocolsDefaultAssumed: {catalog.Info, catalog.Info},
			},
		},
		{
			name: "rhel 9 stock postfix 3.5", main: postfixRHELStockMain, master: postfixRHELStockMaster,
			pragmatic: catalog.Warn, cnsa: catalog.Fail, wantCert: "/etc/pki/tls/certs/postfix.pem",
			rows: map[catalog.Reason]postfixRow{
				catalog.ReasonTLSConfGroupsDefaultAssumed:    {catalog.Warn, catalog.Fail},
				catalog.ReasonTLSConfProtocolsDefaultAssumed: {catalog.Info, catalog.Info},
			},
		},
		{
			// Mandatory submission at TLS 1.3, outbound TLS 1.3, opportunistic
			// smtpd TLS 1.2: the opportunistic list is informational, so the
			// finite-field default is the only finding left once it is cleared.
			name: "debian 13 hardened postfix 3.10", main: postfixHardenedMain(postfixDebianStockMain, "tls_ffdhe_auto_groups =\n"),
			master: postfixSubmission(postfixDebianStockMaster), dpkg: true,
			pragmatic: catalog.Pass, cnsa: catalog.Warn, wantCert: postfixLECert,
			rows: map[catalog.Reason]postfixRow{
				catalog.ReasonTLSConfGroupsHybridP384Only:        {catalog.Pass, catalog.Warn},
				catalog.ReasonTLSConfProtocolsTLS12Opportunistic: {catalog.Info, catalog.Info},
			},
		},
		{
			// Leaving the Postfix 3.8+ default tls_ffdhe_auto_groups adds
			// ffdhe2048 next to the hybrid, which is a weak fallback.
			name: "debian 13 hardened postfix 3.10 with default ffdhe", main: postfixHardenedMain(postfixDebianStockMain, ""),
			master: postfixSubmission(postfixDebianStockMaster), dpkg: true,
			pragmatic: catalog.Warn, cnsa: catalog.Fail, wantCert: postfixLECert,
			rows: map[catalog.Reason]postfixRow{
				catalog.ReasonTLSConfGroupsHybridWithWeak:        {catalog.Warn, catalog.Fail},
				catalog.ReasonTLSConfProtocolsTLS12Opportunistic: {catalog.Info, catalog.Info},
			},
		},
		{
			// Mandatory TLS 1.2 on the encrypt service is graded like any
			// other server: tls12_allowed warn, never the opportunistic info.
			name: "debian 13 submission encrypt with mandatory TLS 1.2", main: postfixHardenedMain(postfixDebianStockMain, "tls_ffdhe_auto_groups =\n"),
			master: postfixSubmission(postfixDebianStockMaster, "smtpd_tls_mandatory_protocols=>=TLSv1.2"), dpkg: true,
			pragmatic: catalog.Warn, cnsa: catalog.Warn, wantCert: postfixLECert,
			rows: map[catalog.Reason]postfixRow{
				catalog.ReasonTLSConfGroupsHybridP384Only:  {catalog.Pass, catalog.Warn},
				catalog.ReasonTLSConfProtocolsTLS12Allowed: {catalog.Warn, catalog.Warn},
			},
		},
		{
			// Postfix 3.5 cannot take the hybrid name in tls_eecdh_auto_curves,
			// so the group dimension is withheld, never a pass.
			name: "rhel 9 hardened postfix 3.5", main: postfixHardenedMain(postfixRHELStockMain, "tls_ffdhe_auto_groups =\n"),
			master: postfixSubmission(postfixRHELStockMaster), unresolved: true,
			pragmatic: catalog.Error, cnsa: catalog.Error, wantCert: postfixLECert,
			rows: map[catalog.Reason]postfixRow{
				catalog.ReasonTLSConfValueUnresolved:             {catalog.Info, catalog.Info},
				catalog.ReasonTLSConfProtocolsTLS12Opportunistic: {catalog.Info, catalog.Info},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := tlsconf.PostfixEnvironment{}
			if tc.dpkg {
				env = tlsconf.PostfixEnvironment{Postfix: tlsconf.PostfixVersion{Major: 3, Minor: 10, Known: true}, OpenSSL: tlsconf.PostfixVersion{Major: 3, Minor: 5, Known: true}}
			}
			observation, _, parseErr := postfixconfig.ParseWithMasterEnvironment([]byte(tc.main), []byte(tc.master), env)
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			sawUnresolved := false
			for _, context := range observation.Contexts {
				if context.TLSStatusUnresolved || len(context.Unresolved) > 0 || len(context.Unparsed) > 0 {
					sawUnresolved = true
				}
			}
			if sawUnresolved != tc.unresolved {
				t.Fatalf("unresolved=%t; want %t: %+v", sawUnresolved, tc.unresolved, observation.Contexts)
			}
			files := map[string]string{
				postfixMainPath:          tc.main,
				"/etc/postfix/master.cf": tc.master,
				tc.wantCert:              "certificate fixture",
			}
			if tc.dpkg {
				files["/var/lib/dpkg/status"] = postfixDpkg310
			}
			f := newFixture(t, files)
			runner := Runners[catalog.ToolPostfixConfig]
			if runner == nil {
				t.Fatal("Postfix runner not registered")
			}
			for _, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
				opt := testOptions(f, 1000)
				opt.Path = postfixMainPath
				opt.Profile = profile
				result := runner(context.Background(), opt)
				if result.Target == nil {
					t.Fatalf("%s returned no target; unchecked=%+v", profile, result.Unchecked)
				}
				wantVerdict := tc.pragmatic
				rowProfile := 0
				if profile == catalog.CNSA {
					wantVerdict = tc.cnsa
					rowProfile = 1
				}
				if result.Target.Verdict != wantVerdict || (len(result.Target.Errors) != 0) != tc.unresolved {
					t.Fatalf("%s verdict=%s errors=%+v findings=%+v; want %s", profile, result.Target.Verdict, result.Target.Errors, result.Target.Findings, wantVerdict)
				}
				got := map[catalog.Reason]catalog.Outcome{}
				for _, finding := range result.Target.Findings {
					if finding.Check == catalog.CheckTLSConfGroups || finding.Check == catalog.CheckTLSConfProtocols || finding.Check == catalog.CheckTLSConfDHParam {
						got[finding.Reason] = finding.Outcome
					}
				}
				if len(got) != len(tc.rows) {
					t.Fatalf("%s rows=%v; want %v", profile, got, tc.rows)
				}
				for reason, outcomes := range tc.rows {
					if got[reason] != outcomes[rowProfile] {
						t.Errorf("%s %s=%s; want %s", profile, reason, got[reason], outcomes[rowProfile])
					}
				}
				if len(result.CertificatePaths) != 1 {
					t.Errorf("certificate handoff paths=%v; want one in-root reference", result.CertificatePaths)
				}
				if leaks(renderAll(t, result), tc.wantCert) {
					t.Error("Postfix certificate path leaked into report output")
				}
			}
		})
	}
}

// An unresolved certificate path skips the x509 handoff and is reported as
// value_unresolved, but protocol, group and DH grades are kept.
func TestPostfixUnresolvedCertificatePathKeepsGradesAndSkipsHandoff(t *testing.T) {
	f := newFixture(t, map[string]string{
		postfixMainPath: "smtpd_tls_security_level = may\nsmtpd_tls_protocols = >=TLSv1.3\ntls_eecdh_auto_curves = X25519MLKEM768:secp384r1\ntls_ffdhe_auto_groups =\n" +
			"smtpd_tls_cert_file = $myhostname/cert.pem\n",
		"/etc/postfix/master.cf": "smtp inet n - y - - smtpd\n",
		"/var/lib/dpkg/status":   postfixDpkg310,
	})
	opt := testOptions(f, 1000)
	opt.Path = postfixMainPath
	result := Runners[catalog.ToolPostfixConfig](context.Background(), opt)
	if result.Target == nil || len(result.Target.Errors) != 0 || len(result.CertificatePaths) != 0 {
		t.Fatalf("unresolved certificate path: target=%+v handoff=%v", result.Target, result.CertificatePaths)
	}
	for _, reason := range []catalog.Reason{catalog.ReasonTLSConfGroupsHybridP384Only, catalog.ReasonTLSConfProtocolsTLS13Only, catalog.ReasonTLSConfValueUnresolved} {
		if !tlsConfHas(result, reason) {
			t.Errorf("missing %s: %+v", reason, result.Target.Findings)
		}
	}
	if result.Target.Verdict != catalog.Pass {
		t.Errorf("verdict=%s; want the kept grades to decide (pass)", result.Target.Verdict)
	}
}

func TestPostfixServiceCapSurfacesAsParseError(t *testing.T) {
	var master strings.Builder
	for i := 0; i < 300; i++ {
		master.WriteString("svc" + strconv.Itoa(i) + " inet n - y - - smtpd\n")
	}
	f := newFixture(t, map[string]string{
		postfixMainPath:          "smtpd_tls_security_level = may\n",
		"/etc/postfix/master.cf": master.String(),
	})
	opt := testOptions(f, 1000)
	opt.Path = postfixMainPath
	result := Runners[catalog.ToolPostfixConfig](context.Background(), opt)
	if result.Target == nil || len(result.Target.Errors) == 0 || result.Target.Verdict != catalog.Error {
		t.Fatalf("service cap did not surface a parse error: %+v", result.Target)
	}
}

func TestPostfixUnresolvedActivationFailsClosedWithoutLeakingValue(t *testing.T) {
	secret := "postfix-activation-secret"
	f := newFixture(t, map[string]string{
		postfixMainPath: "smtpd_tls_security_level = $" + secret + "\n" +
			"smtpd_tls_protocols = >=TLSv1.3\n" +
			"tls_eecdh_auto_curves = X25519MLKEM768:secp384r1\n",
		"/etc/postfix/master.cf": "smtp inet n - y - - smtpd\n",
	})
	runner := Runners[catalog.ToolPostfixConfig]
	if runner == nil {
		t.Fatal("Postfix runner not registered")
	}
	opt := testOptions(f, 1000)
	opt.Path = postfixMainPath
	result := runner(context.Background(), opt)
	if result.Target == nil || result.Target.Verdict != catalog.Error {
		t.Fatalf("unresolved Postfix activation passed: %+v", result.Target)
	}
	for _, finding := range result.Target.Findings {
		switch finding.Reason {
		case catalog.ReasonTLSConfGroupsHybridP384Only, catalog.ReasonTLSConfGroupsHybridCNSAListed,
			catalog.ReasonTLSConfGroupsHybridWithWeak, catalog.ReasonTLSConfGroupsNoHybridListed,
			catalog.ReasonTLSConfProtocolsTLS12Allowed, catalog.ReasonTLSConfProtocolsTLS13Only,
			catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed:
			t.Fatalf("graded row escaped unresolved activation: %+v", finding)
		}
	}
	if !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) {
		t.Fatalf("missing value_unresolved row: %+v", result.Target.Findings)
	}
	if leaks(renderAll(t, result), secret, "$"+secret) {
		t.Fatal("directive value leaked in Postfix audit output")
	}
}

func TestPostfixDHParameterFileUsesSharedBoundedReader(t *testing.T) {
	for _, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
		t.Run(string(profile), func(t *testing.T) {
			f := newFixture(t, map[string]string{
				postfixMainPath:          "smtpd_tls_security_level = may\nsmtpd_tls_dh1024_param_file = /etc/postfix/dh.pem\n",
				"/etc/postfix/master.cf": "smtp inet n - y - - smtpd\n",
				"/etc/postfix/dh.pem":    dhOraclePEM(t, 2048),
			})
			runner := Runners[catalog.ToolPostfixConfig]
			if runner == nil {
				t.Fatal("Postfix runner not registered")
			}
			opt := testOptions(f, 1000)
			opt.Path = postfixMainPath
			opt.Profile = profile
			result := runner(context.Background(), opt)
			if result.Target == nil || result.Target.Verdict != catalog.Fail || !tlsConfHas(result, catalog.ReasonTLSConfDHParamBelow3072) {
				t.Fatalf("2048-bit DH grade missing: %+v", result.Target)
			}
			if leaks(renderAll(t, result), "/etc/postfix/dh.pem", "dh.pem") {
				t.Fatal("Postfix DH path leaked in audit output")
			}
		})
	}
}

const (
	dpkgPostfix310 = "Package: postfix\nStatus: install ok installed\nVersion: 3.10.5-1\n\n"
	dpkgLibSSL35   = "Package: libssl3t64\nStatus: install ok installed\nVersion: 3.5.4-1\n\n"
	dpkgLibSSL30   = "Package: libssl3\nStatus: install ok installed\nVersion: 3.0.17-1~deb12u2\n\n"
	dpkgOpenSSL35  = "Package: openssl\nStatus: install ok installed\nVersion: 3.5.4-1\n\n"
)

// Hybrid group names are graded only with positive package-database evidence
// of both Postfix 3.8 or later and a linked OpenSSL 3.5 or later; anything
// missing withholds the group dimension (verdict error) and the error names
// the missing evidence.
func TestPostfixHybridGroupsNeedDetectedRelease(t *testing.T) {
	main := "smtpd_tls_security_level = may\ntls_eecdh_auto_curves = X25519MLKEM768:secp384r1\ntls_ffdhe_auto_groups =\n"
	for name, tc := range map[string]struct {
		dpkg    string
		pacman  bool
		verdict catalog.Outcome
		basis   string
	}{
		"postfix 3.10 and libssl3t64 3.5":      {dpkgPostfix310 + dpkgLibSSL35, false, catalog.Pass, ""},
		"postfix 3.10 and openssl package 3.5": {dpkgPostfix310 + dpkgOpenSSL35, false, catalog.Pass, ""},
		"postfix 3.10 and libssl3 3.0":         {dpkgPostfix310 + dpkgLibSSL30, false, catalog.Error, string(tlsconf.PostfixBasisOpenSSLOlder)},
		"libssl3 3.0 outranks openssl 3.5":     {dpkgPostfix310 + dpkgLibSSL30 + dpkgOpenSSL35, false, catalog.Error, string(tlsconf.PostfixBasisOpenSSLOlder)},
		"postfix 3.10 and no openssl record":   {dpkgPostfix310, false, catalog.Error, string(tlsconf.PostfixBasisOpenSSLUnknown)},
		"postfix 3.5 and libssl3 3.0":          {"Package: postfix\nStatus: install ok installed\nVersion: 3.5.25-1\n\n" + dpkgLibSSL30, false, catalog.Error, string(tlsconf.PostfixBasisReleaseOlder)},
		"openssl 3.5 and no postfix record":    {dpkgLibSSL35, false, catalog.Error, string(tlsconf.PostfixBasisReleaseUnknown)},
		"no package database":                  {"", false, catalog.Error, string(tlsconf.PostfixBasisReleaseUnknown)},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{postfixMainPath: main, "/etc/postfix/master.cf": "smtp inet n - y - - smtpd\n"}
			if tc.dpkg != "" {
				files["/var/lib/dpkg/status"] = tc.dpkg
			}
			f := newFixture(t, files)
			opt := testOptions(f, 1000)
			opt.Path = postfixMainPath
			result := Runners[catalog.ToolPostfixConfig](context.Background(), opt)
			if result.Target == nil || result.Target.Verdict != tc.verdict {
				t.Fatalf("verdict=%+v; want %s", result.Target, tc.verdict)
			}
			graded := tc.verdict == catalog.Pass
			if tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) != graded || tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) == graded {
				t.Fatalf("graded=%t findings=%+v", graded, result.Target.Findings)
			}
			if tc.basis != "" {
				found := false
				for _, e := range result.Target.Errors {
					found = found || strings.Contains(e.Message, tc.basis)
				}
				if !found {
					t.Errorf("errors=%+v; want one naming %q", result.Target.Errors, tc.basis)
				}
			}
		})
	}
}
