// SPDX-License-Identifier: Apache-2.0

package tlsconf

import (
	"errors"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

func postfixScopes(observation Observation) map[Scope]catalog.TLSVersion {
	out := map[Scope]catalog.TLSVersion{}
	for _, context := range observation.Contexts {
		out[context.Scope] = context.MinVersion
	}
	return out
}

// An smtpd service reads exactly one protocol list: the mandatory list when
// TLS is enforced, the opportunistic list otherwise (postconf(5)
// smtpd_tls_protocols, smtpd_tls_mandatory_protocols).
func TestPostfixServerUsesOneProtocolListByEnforcement(t *testing.T) {
	const lists = "smtpd_tls_protocols = >=TLSv1.2\nsmtpd_tls_mandatory_protocols = >=TLSv1.3\n"
	for name, tc := range map[string]struct {
		main string
		want map[Scope]catalog.TLSVersion
	}{
		"level may uses the opportunistic list only":      {"smtpd_tls_security_level = may\n" + lists, map[Scope]catalog.TLSVersion{ScopeServer: catalog.VersionTLS12}},
		"level encrypt uses the mandatory list only":      {"smtpd_tls_security_level = encrypt\n" + lists, map[Scope]catalog.TLSVersion{ScopeMandatory: catalog.VersionTLS13}},
		"wrappermode enforces over level may":             {"smtpd_tls_security_level = may\nsmtpd_tls_wrappermode = yes\n" + lists, map[Scope]catalog.TLSVersion{ScopeMandatory: catalog.VersionTLS13}},
		"wrappermode enforces with no level":              {"smtpd_tls_wrappermode = yes\n" + lists, map[Scope]catalog.TLSVersion{ScopeMandatory: catalog.VersionTLS13}},
		"legacy enforce_tls without a level enforces":     {"smtpd_enforce_tls = yes\n" + lists, map[Scope]catalog.TLSVersion{ScopeMandatory: catalog.VersionTLS13}},
		"legacy use_tls without a level is opportunistic": {"smtpd_use_tls = yes\n" + lists, map[Scope]catalog.TLSVersion{ScopeServer: catalog.VersionTLS12}},
		"an explicit level ignores the legacy switches":   {"smtpd_tls_security_level = may\nsmtpd_enforce_tls = yes\n" + lists, map[Scope]catalog.TLSVersion{ScopeServer: catalog.VersionTLS12}},
		"lists alone leave TLS off":                       {lists, nil},
		"level none leaves TLS off":                       {"smtpd_tls_security_level = none\n" + lists, nil},
	} {
		t.Run(name, func(t *testing.T) {
			observation, err := ParsePostfixConfigWithMaster([]byte(tc.main), []byte("smtp inet n - y - - smtpd\n"))
			if err != nil {
				t.Fatal(err)
			}
			got := postfixScopes(observation)
			if len(got) != len(tc.want) || len(observation.Contexts) != len(tc.want) {
				t.Fatalf("contexts=%v; want %v", got, tc.want)
			}
			for scope, version := range tc.want {
				if got[scope] != version {
					t.Errorf("scope %s minimum=%s; want %s", scope, got[scope], version)
				}
			}
		})
	}
}

// The client reads smtp_tls_protocols at level may and
// smtp_tls_mandatory_protocols at every level above it.
func TestPostfixClientUsesOneProtocolListByLevel(t *testing.T) {
	const lists = "smtp_tls_protocols = >=TLSv1.2\nsmtp_tls_mandatory_protocols = >=TLSv1.3\n"
	for name, tc := range map[string]struct {
		main string
		want catalog.TLSVersion
	}{
		"may":                     {"smtp_tls_security_level = may\n" + lists, catalog.VersionTLS12},
		"encrypt":                 {"smtp_tls_security_level = encrypt\n" + lists, catalog.VersionTLS13},
		"verify":                  {"smtp_tls_security_level = verify\n" + lists, catalog.VersionTLS13},
		"secure":                  {"smtp_tls_security_level = secure\n" + lists, catalog.VersionTLS13},
		"fingerprint":             {"smtp_tls_security_level = fingerprint\n" + lists, catalog.VersionTLS13},
		"dane":                    {"smtp_tls_security_level = dane\n" + lists, catalog.VersionTLS13},
		"legacy smtp_enforce_tls": {"smtp_enforce_tls = yes\n" + lists, catalog.VersionTLS13},
		"legacy smtp_use_tls":     {"smtp_use_tls = yes\n" + lists, catalog.VersionTLS12},
		"compatibility_level 3.11 defaults to may": {"compatibility_level = 3.11\n" + lists, catalog.VersionTLS12},
	} {
		t.Run(name, func(t *testing.T) {
			observation, err := ParsePostfixConfigWithMaster([]byte(tc.main), []byte("smtp unix - - y - - smtp\n"))
			if err != nil {
				t.Fatal(err)
			}
			if len(observation.Contexts) != 1 || observation.Contexts[0].Scope != ScopeClient || observation.Contexts[0].MinVersion != tc.want {
				t.Fatalf("contexts=%+v; want one client context at %s", observation.Contexts, tc.want)
			}
		})
	}
	for name, main := range map[string]string{
		"level none":                     "smtp_tls_security_level = none\n" + lists,
		"no level and no default switch": lists,
		"compatibility_level 3.10":       "compatibility_level = 3.10\n" + lists,
	} {
		observation, err := ParsePostfixConfigWithMaster([]byte(main), []byte("smtp unix - - y - - smtp\n"))
		if err != nil || len(observation.Contexts) != 0 {
			t.Errorf("%s: contexts=%+v err=%v; want no client TLS", name, observation.Contexts, err)
		}
	}
}

func TestPostfixExpandsOneParameterLevelAndResolvesFilePaths(t *testing.T) {
	data := []byte("smtpd_tls_security_level = may\nconfig_directory = /etc/postfix\ntls_floor = >=TLSv1.2\nsmtpd_tls_protocols = $tls_floor\nsmtpd_tls_cert_file = $" + "{config_directory}/server.pem\nsmtpd_tls_dh1024_param_file = $config_directory/dh.pem\n")
	obs, _, err := ParseConfigWithState(data, SoftwarePostfix, "", "")
	if err != nil {
		t.Fatal(err)
	}
	server := obs.Contexts[0]
	if server.MinVersion != catalog.VersionTLS12 || server.VersionSrc != ValueExplicit {
		t.Fatalf("protocol = %s (%s); want explicit TLS 1.2", server.MinVersion, server.VersionSrc)
	}
	if len(server.CertPaths) != 1 || server.CertPaths[0] != "/etc/postfix/server.pem" {
		t.Fatalf("certificate paths = %v", server.CertPaths)
	}
	if len(server.DHParamPaths) != 1 || server.DHParamPaths[0] != "/etc/postfix/dh.pem" {
		t.Fatalf("DH paths = %v", server.DHParamPaths)
	}
}

func TestPostfixUnresolvedVariableWithholdsOnlyItsDimension(t *testing.T) {
	data := []byte("smtpd_tls_security_level = may\nsmtpd_tls_protocols = $missing\n")
	obs, _, err := ParseConfigWithState(data, SoftwarePostfix, "", "")
	if err != nil {
		t.Fatal(err)
	}
	server := obs.Contexts[0]
	if server.MinVersion != "" || server.VersionSrc != ValueExplicit || len(server.Unresolved) != 1 || server.Unresolved[0] != DirectivePostfixSMTPDTLSProtocols {
		t.Fatalf("unresolved protocol = %+v", server)
	}
	if len(server.Unparsed) != 0 {
		t.Fatalf("unparsed = %v; want only value_unresolved", server.Unparsed)
	}
}

func TestPostfixMasterOverridesRemainPerService(t *testing.T) {
	data := []byte("smtp inet n - y - - smtpd\n  -o smtpd_tls_security_level=encrypt\n  -o smtpd_tls_mandatory_protocols=>=TLSv1.2\nsubmission inet n - y - - smtpd\n  -o smtpd_tls_security_level=encrypt\n  -o smtpd_tls_mandatory_protocols=>=TLSv1.3\n")
	obs, _, err := ParseConfigWithState(data, SoftwarePostfix, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var versions []catalog.TLSVersion
	for _, context := range obs.Contexts {
		if context.Scope == ScopeMandatory && context.VersionSrc == ValueExplicit {
			versions = append(versions, context.MinVersion)
		}
	}
	if len(versions) != 2 || versions[0] != catalog.VersionTLS12 || versions[1] != catalog.VersionTLS13 {
		t.Fatalf("mandatory service versions = %v; want TLS 1.2 then TLS 1.3", versions)
	}
}

func TestPostfixMasterOverrideInheritsThenReplacesMainValue(t *testing.T) {
	main := []byte("smtpd_tls_security_level = may\nsmtpd_tls_protocols = >=TLSv1.2\nsmtpd_tls_mandatory_protocols = >=TLSv1.2\n")
	master := []byte("smtp inet n - y - - smtpd\nsubmission inet n - y - - smtpd\n  -o smtpd_tls_security_level=encrypt\n  -o smtpd_tls_mandatory_protocols=>=TLSv1.3\n")
	observation, err := ParsePostfixConfigWithMaster(main, master)
	if err != nil {
		t.Fatal(err)
	}
	if len(observation.Contexts) != 2 {
		t.Fatalf("contexts=%+v; want one per service", observation.Contexts)
	}
	if got := observation.Contexts[0]; got.Scope != ScopeServer || got.MinVersion != catalog.VersionTLS12 {
		t.Errorf("smtp service=%s %s; want opportunistic server TLS 1.2 from main.cf", got.Scope, got.MinVersion)
	}
	if got := observation.Contexts[1]; got.Scope != ScopeMandatory || got.MinVersion != catalog.VersionTLS13 {
		t.Errorf("submission service=%s %s; want mandatory TLS 1.3 from the override", got.Scope, got.MinVersion)
	}
}

func TestPostfixProtocolBoundsAndLegacyExclusions(t *testing.T) {
	for value, want := range map[string]catalog.TLSVersion{
		">=TLSv1.2":                        catalog.VersionTLS12,
		"TLSv1.2 TLSv1.3":                  catalog.VersionTLS12,
		"!SSLv2, !SSLv3":                   catalog.VersionTLS10,
		"!SSLv2, !SSLv3, !TLSv1, !TLSv1.1": catalog.VersionTLS12,
		"<=TLSv1.2, !TLSv1, !TLSv1.1":      catalog.VersionTLS12,
		"<=TLSv1.2":                        catalog.VersionTLS10,
		"TLSv1.3, TLSv1":                   catalog.VersionTLS10,
		"TLSv1.3 TLSv1.2":                  catalog.VersionTLS12,
		"TLSv1.2:TLSv1.3:TLSv1.1":          catalog.VersionTLS11,
		"TLSv1.3, TLSv1.2, !TLSv1.2":       catalog.VersionTLS13,
		"TLSv1.3,TLSv1,!TLSv1":             catalog.VersionTLS13,
		">=TLSv1.1, <=TLSv1.2, !TLSv1.1":   catalog.VersionTLS12,
	} {
		got, ok := postfixMinimumVersion(value)
		if !ok || got != want {
			t.Errorf("%q minimum=%s valid=%t; want %s", value, got, ok, want)
		}
	}
}

func TestPostfixContinuedProtocolValueWithholdsProtocols(t *testing.T) {
	data := []byte("smtpd_tls_security_level = may\nsmtpd_tls_protocols = >=TLSv1.3\n    !TLSv1.2\n")
	observation, _, err := ParseConfigWithState(data, SoftwarePostfix, "", "")
	if err != nil {
		t.Fatal(err)
	}
	server := observation.Contexts[0]
	if server.MinVersion != "" || len(server.Unresolved) != 1 || server.Unresolved[0] != DirectivePostfixSMTPDTLSProtocols {
		t.Fatalf("continued protocol setting was partially graded: %+v", server)
	}
}

func TestPostfixUnresolvedActivationWithholdsAllDimensions(t *testing.T) {
	data := []byte("smtpd_tls_security_level = $tls_level\nsmtpd_tls_protocols = >=TLSv1.3\ntls_eecdh_auto_curves = X25519MLKEM768:secp384r1\n")
	observation, _, err := ParseConfigWithState(data, SoftwarePostfix, "", "")
	if err != nil {
		t.Fatal(err)
	}
	server := observation.Contexts[0]
	if !server.TLSStatusUnresolved || len(server.Unresolved) == 0 || server.MinVersion != "" || len(server.Groups) != 0 {
		t.Fatalf("unresolved activation retained grades: %+v", server)
	}
}

func TestPostfixNonPlainGradeKeywordsAndValuesFailClosed(t *testing.T) {
	for name, line := range map[string]string{
		"quoted keyword":  "\"smtpd_tls_protocols\" = >=TLSv1.3",
		"escaped keyword": "smtpd\\_tls_protocols = >=TLSv1.3",
		"quoted protocol": "smtpd_tls_protocols = \">=TLSv1.3\"",
	} {
		t.Run(name, func(t *testing.T) {
			data := []byte("smtpd_tls_security_level = may\n" + line + "\n")
			observation, _, err := ParseConfigWithState(data, SoftwarePostfix, "", "")
			if err != nil {
				t.Fatal(err)
			}
			if len(observation.Contexts) == 0 || len(observation.Contexts[0].Unresolved) == 0 {
				t.Fatalf("non-plain grade statement passed: %+v", observation)
			}
		})
	}
}

func TestPostfixClientMandatoryProtocolsUseClientScope(t *testing.T) {
	data := []byte("smtp_tls_security_level = encrypt\nsmtp_tls_mandatory_protocols = >=TLSv1.3\n")
	observation, _, err := ParseConfigWithState(data, SoftwarePostfix, "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, context := range observation.Contexts {
		if context.Scope == ScopeClient && context.MinVersion == catalog.VersionTLS13 && context.VersionSrc == ValueExplicit {
			return
		}
	}
	t.Fatalf("client mandatory protocol not graded in client scope: %+v", observation.Contexts)
}

func TestPostfixAbsentTLSActivationHasNoServingContext(t *testing.T) {
	observation, _, err := ParseConfigWithState([]byte("config_directory = /etc/postfix\n"), SoftwarePostfix, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !observation.NoTLSContexts || len(observation.Contexts) != 0 {
		t.Fatalf("inactive Postfix default produced TLS contexts: %+v", observation.Contexts)
	}
}

func TestPostfixExplicitNoneDisablesTLSGradeContexts(t *testing.T) {
	data := []byte("smtpd_tls_security_level = none\nsmtpd_tls_protocols = >=TLSv1.3\ntls_eecdh_auto_curves = X25519MLKEM768:secp384r1\n")
	observation, _, err := ParseConfigWithState(data, SoftwarePostfix, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !observation.NoTLSContexts || len(observation.Contexts) != 0 {
		t.Fatalf("explicit TLS none produced contexts: %+v", observation.Contexts)
	}
}

func TestPostfixActivationBundleResolvesPlainLevels(t *testing.T) {
	main := []byte("smtpd_tls_security_level = may\nsmtp_tls_security_level = may\nsmtpd_tls_protocols = >=TLSv1.2\nsmtpd_tls_mandatory_protocols = >=TLSv1.2\n")
	master := []byte("smtp inet n - y - - smtpd\nsubmission inet n - y - - smtpd\n  -o smtpd_tls_security_level=encrypt\n  -o smtpd_tls_mandatory_protocols=>=TLSv1.3\nsmtp unix - - y - - smtp\n")
	observation, err := ParsePostfixConfigWithMaster(main, master)
	if err != nil {
		t.Fatal(err)
	}
	for _, context := range observation.Contexts {
		if context.TLSStatusUnresolved || len(context.Unresolved) != 0 || len(context.Unparsed) != 0 {
			t.Errorf("plain activation produced unresolved scope: %+v", context)
		}
	}
}

func TestPostfixProtocolListWithNoEnabledVersionIsInvalid(t *testing.T) {
	for _, value := range []string{">=TLSv1.3, TLSv1", "TLSv1.2, !TLSv1.2", ">=TLSv1.3, <=TLSv1.2", "", "TLSv9"} {
		if got, ok := postfixMinimumVersion(value); ok {
			t.Errorf("%q minimum=%s; want invalid", value, got)
		}
	}
}

func TestPostfixLowestEnabledVersionBeatsFirstToken(t *testing.T) {
	main := []byte("smtpd_tls_security_level = encrypt\nsmtpd_tls_mandatory_protocols = TLSv1.3, TLSv1\n")
	observation, err := ParsePostfixConfigWithMaster(main, []byte("smtp inet n - y - - smtpd\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := observation.Contexts[0].MinVersion; got != catalog.VersionTLS10 {
		t.Fatalf("minimum=%s; want TLS 1.0 enabled by the descending list", got)
	}
}

var openssl35 = PostfixVersion{Major: 3, Minor: 5, Known: true}

// postfixGroupContext grades one smtpd service on the given Postfix release
// with a linked OpenSSL 3.5.
func postfixGroupContext(t *testing.T, main string, version PostfixVersion) Observation {
	t.Helper()
	return postfixEnvContext(t, main, PostfixEnvironment{Postfix: version, OpenSSL: openssl35})
}

func postfixEnvContext(t *testing.T, main string, env PostfixEnvironment) Observation {
	t.Helper()
	observation, err := ParsePostfixConfigWithEnvironment([]byte(main), []byte("smtp inet n - y - - smtpd\n"), env)
	if err != nil || len(observation.Contexts) != 1 {
		t.Fatalf("contexts=%+v err=%v", observation.Contexts, err)
	}
	return observation.Contexts[0]
}

func hasGroup(groups []catalog.Group, want catalog.Group) bool {
	for _, group := range groups {
		if group == want {
			return true
		}
	}
	return false
}

// tls_ffdhe_auto_groups (Postfix 3.8+, OpenSSL 3) defaults to ffdhe2048 and
// ffdhe3072; an explicitly empty value contributes no finite-field group.
func TestPostfixFFDHEAutoGroupsJoinTheGroupSet(t *testing.T) {
	const base = "smtpd_tls_security_level = may\ntls_eecdh_auto_curves = X25519MLKEM768:secp384r1\n"
	def := postfixGroupContext(t, base, postfix310)
	if !hasGroup(def.Groups, catalog.GroupFFDHE2048) || !hasGroup(def.Groups, catalog.GroupFFDHE3072) || def.GroupsSource != ValueExplicit {
		t.Errorf("default groups=%v; want the documented ffdhe2048 and ffdhe3072", def.Groups)
	}
	empty := postfixGroupContext(t, base+"tls_ffdhe_auto_groups =\n", postfix310)
	if hasGroup(empty.Groups, catalog.GroupFFDHE2048) || len(empty.Groups) != 2 {
		t.Errorf("explicit empty groups=%v; want curves only", empty.Groups)
	}
	listed := postfixGroupContext(t, base+"tls_ffdhe_auto_groups = ffdhe3072:ffdhe4096\n", postfix310)
	if hasGroup(listed.Groups, catalog.GroupFFDHE2048) || !hasGroup(listed.Groups, catalog.GroupFFDHE4096) {
		t.Errorf("listed groups=%v", listed.Groups)
	}
	unresolved := postfixGroupContext(t, base+"tls_ffdhe_auto_groups = $nowhere\n", postfix310)
	if len(unresolved.Unresolved) != 1 || unresolved.Unresolved[0] != DirectivePostfixTLSFFDHEAutoGroups {
		t.Errorf("unresolved ffdhe=%+v", unresolved.Unresolved)
	}
}

var postfix310 = PostfixVersion{Major: 3, Minor: 10, Known: true}

// Hybrid names in tls_eecdh_auto_curves need Postfix 3.8 or later. Only a
// detected release proves that; an unknown release (no dpkg or pacman package
// version) and compatibility_level, which is not release evidence, withhold
// the group dimension rather than pass.
func TestPostfixHybridGroupsNeedDetectedPostfix38(t *testing.T) {
	const base = "smtpd_tls_security_level = may\ntls_eecdh_auto_curves = X25519MLKEM768:secp384r1\n"
	for name, tc := range map[string]struct {
		main       string
		version    PostfixVersion
		unresolved bool
	}{
		"detected 3.5":                            {base, PostfixVersion{Major: 3, Minor: 5, Known: true}, true},
		"detected 3.7":                            {base, PostfixVersion{Major: 3, Minor: 7, Known: true}, true},
		"detected 3.8":                            {base, PostfixVersion{Major: 3, Minor: 8, Known: true}, false},
		"detected 3.10":                           {base, postfix310, false},
		"detected 3.10 ignores an old level":      {"compatibility_level = 2\n" + base, postfix310, false},
		"detected 3.5 ignores a new level":        {"compatibility_level = 3.11\n" + base, PostfixVersion{Major: 3, Minor: 5, Known: true}, true},
		"unknown release":                         {base, PostfixVersion{}, true},
		"unknown release with compatibility 3.11": {"compatibility_level = 3.11\n" + base, PostfixVersion{}, true},
		"unknown release with compatibility 2":    {"compatibility_level = 2\n" + base, PostfixVersion{}, true},
	} {
		t.Run(name, func(t *testing.T) {
			context := postfixGroupContext(t, tc.main, tc.version)
			got := len(context.Unresolved) == 1 && context.Unresolved[0] == DirectivePostfixTLSEECDHAutoCurves
			if got != tc.unresolved {
				t.Fatalf("unresolved=%v groups=%v; want unresolved=%t", context.Unresolved, context.Groups, tc.unresolved)
			}
			if tc.unresolved && len(context.Groups) != 0 {
				t.Errorf("withheld context kept groups %v", context.Groups)
			}
			if !tc.unresolved && !hasGroup(context.Groups, catalog.GroupX25519MLKEM768) {
				t.Errorf("detected release did not keep the hybrid: %v", context.Groups)
			}
		})
	}
	classical := postfixGroupContext(t, "smtpd_tls_security_level = may\ntls_eecdh_auto_curves = X25519:secp384r1\n", PostfixVersion{})
	if len(classical.Unresolved) != 0 || len(classical.Groups) != 2 || hasGroup(classical.Groups, catalog.GroupFFDHE2048) {
		t.Errorf("unknown-release classical list=%+v; want graded without the 3.8 ffdhe default", classical)
	}
}

// Hybrid names need positive evidence of both a Postfix release of 3.8 or
// later and a linked OpenSSL of 3.5 or later; either one missing or older
// withholds the group dimension and names the missing evidence.
func TestPostfixHybridGroupsNeedPostfixAndOpenSSLEvidence(t *testing.T) {
	const base = "smtpd_tls_security_level = may\ntls_eecdh_auto_curves = X25519MLKEM768:secp384r1\ntls_ffdhe_auto_groups =\n"
	v := func(minor int) PostfixVersion { return PostfixVersion{Major: 3, Minor: minor, Known: true} }
	for name, tc := range map[string]struct {
		env     PostfixEnvironment
		missing []PostfixHybridBasis
	}{
		"postfix 3.10 and openssl 3.5":         {PostfixEnvironment{Postfix: v(10), OpenSSL: v(5)}, nil},
		"postfix 3.10 and openssl 3.6":         {PostfixEnvironment{Postfix: v(10), OpenSSL: v(6)}, nil},
		"postfix 3.10 and openssl 4.0":         {PostfixEnvironment{Postfix: v(10), OpenSSL: PostfixVersion{Major: 4, Known: true}}, nil},
		"postfix 3.10 and openssl 3.0":         {PostfixEnvironment{Postfix: v(10), OpenSSL: v(0)}, []PostfixHybridBasis{PostfixBasisOpenSSLOlder}},
		"postfix 3.10 and openssl 3.4":         {PostfixEnvironment{Postfix: v(10), OpenSSL: v(4)}, []PostfixHybridBasis{PostfixBasisOpenSSLOlder}},
		"postfix 3.10 and no openssl record":   {PostfixEnvironment{Postfix: v(10)}, []PostfixHybridBasis{PostfixBasisOpenSSLUnknown}},
		"postfix 3.7 and openssl 3.5":          {PostfixEnvironment{Postfix: v(7), OpenSSL: v(5)}, []PostfixHybridBasis{PostfixBasisReleaseOlder}},
		"no postfix record and openssl 3.5":    {PostfixEnvironment{OpenSSL: v(5)}, []PostfixHybridBasis{PostfixBasisReleaseUnknown}},
		"nothing detected":                     {PostfixEnvironment{}, []PostfixHybridBasis{PostfixBasisReleaseUnknown, PostfixBasisOpenSSLUnknown}},
		"postfix 3.5 and openssl 3.0 (RHEL 9)": {PostfixEnvironment{Postfix: v(5), OpenSSL: v(0)}, []PostfixHybridBasis{PostfixBasisReleaseOlder, PostfixBasisOpenSSLOlder}},
	} {
		t.Run(name, func(t *testing.T) {
			context := postfixEnvContext(t, base, tc.env)
			withheld := len(context.Unresolved) == 1 && context.Unresolved[0] == DirectivePostfixTLSEECDHAutoCurves
			if withheld != (len(tc.missing) > 0) {
				t.Fatalf("withheld=%t unresolved=%v groups=%v; want missing %v", withheld, context.Unresolved, context.Groups, tc.missing)
			}
			if len(context.HybridBasis) != len(tc.missing) {
				t.Fatalf("basis=%v; want %v", context.HybridBasis, tc.missing)
			}
			for i := range tc.missing {
				if context.HybridBasis[i] != tc.missing[i] {
					t.Errorf("basis=%v; want %v", context.HybridBasis, tc.missing)
				}
			}
			if withheld && len(context.Groups) != 0 {
				t.Errorf("withheld context kept groups %v", context.Groups)
			}
		})
	}
	classical := postfixEnvContext(t, "smtpd_tls_security_level = may\ntls_eecdh_auto_curves = X25519:secp384r1\n", PostfixEnvironment{})
	if len(classical.Unresolved) != 0 || len(classical.Groups) != 2 {
		t.Errorf("classical list without any release evidence=%+v; want graded", classical)
	}
}

// A helper parameter that main.cf reads through $name takes the service's
// "-o name=value" value; the long "-o { name = value }" form cannot be read, so
// every value depending on it is withheld.
func TestPostfixMasterHelperOverrideReachesDependentValues(t *testing.T) {
	main := []byte("smtpd_tls_security_level = encrypt\ntls_floor = >=TLSv1.3\nsmtpd_tls_mandatory_protocols = $tls_floor\n")
	cases := map[string]struct {
		master     string
		version    catalog.TLSVersion
		unresolved bool
	}{
		"no override":                        {"smtp inet n - y - - smtpd\n", catalog.VersionTLS13, false},
		"short override":                     {"smtp inet n - y - - smtpd\n  -o tls_floor=TLSv1\n", catalog.VersionTLS10, false},
		"short override on the service line": {"smtp inet n - y - - smtpd -o tls_floor=TLSv1.2\n", catalog.VersionTLS12, false},
		"long override":                      {"smtp inet n - y - - smtpd\n  -o { tls_floor = TLSv1 }\n", "", true},
		"unrelated long override":            {"smtp inet n - y - - smtpd\n  -o { smtpd_banner = hello world }\n", catalog.VersionTLS13, false},
		"override of another service only":   {"smtp inet n - y - - smtpd\nsubmission inet n - y - - smtpd\n  -o tls_floor=TLSv1\n", catalog.VersionTLS13, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			observation, err := ParsePostfixConfigWithMaster(main, []byte(tc.master))
			if err != nil || len(observation.Contexts) == 0 {
				t.Fatalf("contexts=%+v err=%v", observation.Contexts, err)
			}
			context := observation.Contexts[0]
			if got := len(context.Unresolved) > 0; got != tc.unresolved || context.MinVersion != tc.version {
				t.Fatalf("minimum=%q unresolved=%v; want %q unresolved=%t", context.MinVersion, context.Unresolved, tc.version, tc.unresolved)
			}
		})
	}
}

func TestParsePostfixVersion(t *testing.T) {
	for raw, want := range map[string]PostfixVersion{
		"3.10.5-1+deb13u1": {Major: 3, Minor: 10, Known: true},
		"1:3.5.25-1":       {Major: 3, Minor: 5, Known: true},
		"3.9.1":            {Major: 3, Minor: 9, Known: true},
	} {
		if got, ok := ParsePostfixVersion(raw); !ok || got != want {
			t.Errorf("%q=%+v,%t; want %+v", raw, got, ok, want)
		}
	}
	for _, raw := range []string{"", "3", "x.y", "."} {
		if _, ok := ParsePostfixVersion(raw); ok {
			t.Errorf("%q parsed", raw)
		}
	}
}

func TestPostfixEECDHGradeStrongReplacesAutoCurves(t *testing.T) {
	context := postfixGroupContext(t, "smtpd_tls_security_level = may\nsmtpd_tls_eecdh_grade = strong\ntls_eecdh_auto_curves = X25519MLKEM768:secp384r1\n", PostfixVersion{})
	if context.GroupsSource != ValueExplicit || len(context.Groups) != 0 || len(context.Unresolved) != 0 {
		t.Fatalf("strong grade kept the auto curves: %+v", context)
	}
	bogus := postfixGroupContext(t, "smtpd_tls_security_level = may\nsmtpd_tls_eecdh_grade = bogus\n", PostfixVersion{})
	if len(bogus.Unresolved) != 1 || bogus.Unresolved[0] != DirectivePostfixSMTPDTLSEECDHGrade {
		t.Fatalf("unknown grade=%+v", bogus.Unresolved)
	}
}

func TestPostfixDHParamAutoIsNotAFile(t *testing.T) {
	for _, value := range []string{string(PostfixValueAuto), "none", ""} {
		context := postfixGroupContext(t, "smtpd_tls_security_level = may\nsmtpd_tls_dh1024_param_file = "+value+"\n", PostfixVersion{})
		if len(context.DHParamPaths) != 0 || context.DHParamScope != "" || len(context.Unresolved) != 0 {
			t.Errorf("%q produced a DH path: %+v", value, context)
		}
	}
	context := postfixGroupContext(t, "smtpd_tls_security_level = may\nsmtpd_tls_dh1024_param_file = /etc/postfix/dh.pem\n", PostfixVersion{})
	if len(context.DHParamPaths) != 1 {
		t.Fatalf("explicit DH file lost: %+v", context)
	}
}

func TestPostfixUnresolvedCertificatePathKeepsGrades(t *testing.T) {
	data := "smtpd_tls_security_level = may\nsmtpd_tls_protocols = >=TLSv1.3\nsmtpd_tls_cert_file = $config_directory/server.pem\n"
	context := postfixGroupContext(t, data, PostfixVersion{})
	if len(context.CertPaths) != 0 || len(context.Unresolved) != 0 || context.TLSStatusUnresolved {
		t.Fatalf("unresolved certificate path withheld grades: %+v", context)
	}
	if len(context.UnresolvedNonGrading) != 1 || context.UnresolvedNonGrading[0] != DirectivePostfixSMTPDTLSCertFile {
		t.Fatalf("certificate path not reported: %+v", context.UnresolvedNonGrading)
	}
	if context.MinVersion != catalog.VersionTLS13 || context.VersionSrc != ValueExplicit {
		t.Fatalf("protocol grade lost: %+v", context)
	}
}

// Postfix reads only whole-line comments; text after a value is part of it.
func TestPostfixTrailingHashIsNotAComment(t *testing.T) {
	context := postfixGroupContext(t, "smtpd_tls_security_level = may\nsmtpd_tls_protocols = >=TLSv1.3 # strict\n", PostfixVersion{})
	if len(context.Unresolved) != 1 || context.Unresolved[0] != DirectivePostfixSMTPDTLSProtocols || context.MinVersion != "" {
		t.Fatalf("trailing comment graded as plain: %+v", context)
	}
	level := postfixGroupContext(t, "smtpd_tls_security_level = encrypt # on\n", PostfixVersion{})
	if !level.TLSStatusUnresolved {
		t.Fatalf("trailing comment on the level kept grades: %+v", level)
	}
	master := "smtp inet n - y - - smtpd\n  -o smtpd_tls_security_level=encrypt # tls\n"
	observation, err := ParsePostfixConfigWithMaster([]byte("smtpd_tls_security_level = none\n"), []byte(master))
	if err != nil || len(observation.Contexts) != 1 || !observation.Contexts[0].TLSStatusUnresolved {
		t.Fatalf("master.cf trailing word graded as plain: %+v err=%v", observation.Contexts, err)
	}
}

func TestPostfixParameterNamesAreCaseSensitive(t *testing.T) {
	observation, err := ParsePostfixConfigWithMaster([]byte("SMTPD_TLS_SECURITY_LEVEL = encrypt\nsmtpd_tls_security_level = may\nSmtpd_Tls_Protocols = >=TLSv1.3\n"), []byte("smtp inet n - y - - smtpd\n  -o SMTPD_TLS_PROTOCOLS=>=TLSv1.3\n"))
	if err != nil || len(observation.Contexts) != 1 {
		t.Fatalf("contexts=%+v err=%v", observation.Contexts, err)
	}
	if context := observation.Contexts[0]; context.Scope != ScopeServer || context.VersionSrc != ValueDefault || len(context.Unresolved) != 0 {
		t.Fatalf("differently cased names took effect: %+v", context)
	}
}

// "-o { name = value }" is the Postfix 3.x spelling for values with spaces; it
// is not read, so a relevant parameter set that way is withheld rather than
// ignored in favour of a stronger global value.
func TestPostfixBraceOverrideWithholdsService(t *testing.T) {
	main := "smtpd_tls_security_level = may\nsmtpd_tls_protocols = >=TLSv1.3\n"
	for name, master := range map[string]string{
		"protocols": "smtp inet n - y - - smtpd\n  -o { smtpd_tls_protocols = TLSv1 }\n",
		"level":     "smtp inet n - y - - smtpd\n  -o { smtpd_tls_security_level = encrypt }\n",
		"same line": "smtp inet n - y - - smtpd -o { smtpd_tls_protocols = TLSv1 }\n",
	} {
		observation, err := ParsePostfixConfigWithMaster([]byte(main), []byte(master))
		if err != nil || len(observation.Contexts) != 1 {
			t.Fatalf("%s: contexts=%+v err=%v", name, observation.Contexts, err)
		}
		context := observation.Contexts[0]
		if len(context.Unresolved) == 0 && !context.TLSStatusUnresolved || context.MinVersion != "" {
			t.Errorf("%s: brace override ignored: %+v", name, context)
		}
	}
	other, err := ParsePostfixConfigWithMaster([]byte(main), []byte("smtp inet n - y - - smtpd\n  -o { smtpd_banner = hello world }\n"))
	if err != nil || len(other.Contexts) != 1 || len(other.Contexts[0].Unresolved) != 0 || other.Contexts[0].MinVersion != catalog.VersionTLS13 {
		t.Fatalf("unrelated brace override withheld grades: %+v err=%v", other.Contexts, err)
	}
}

func TestPostfixIndentedLinesContinueThePreviousParameter(t *testing.T) {
	context := postfixGroupContext(t, "smtpd_tls_security_level = may\nsmtpd_tls_protocols = >=TLSv1.3\n  smtpd_tls_security_level = none\n", PostfixVersion{})
	if len(context.Unresolved) != 1 || context.MinVersion != "" {
		t.Fatalf("continuation line not folded into the value: %+v", context)
	}
	hidden, err := ParsePostfixConfigWithMaster([]byte("myorigin = a\n  smtpd_tls_security_level = encrypt\n"), []byte("smtp inet n - y - - smtpd\n"))
	if err != nil || len(hidden.Contexts) != 0 {
		t.Fatalf("setting hidden in another parameter's continuation took effect: %+v", hidden.Contexts)
	}
}

func masterWithServices(count int) []byte {
	var master strings.Builder
	for i := 0; i < count; i++ {
		master.WriteString("svc")
		master.WriteString(strconv.Itoa(i))
		master.WriteString(" inet n - y - - smtpd -o smtpd_tls_security_level=encrypt\n")
	}
	return []byte(master.String())
}

func TestPostfixServiceCapStopsBeforeAllocation(t *testing.T) {
	main := []byte("smtpd_tls_security_level = may\n" + strings.Repeat("filler = x\n", 5000))
	ok, err := ParsePostfixConfigWithMaster(main, masterWithServices(postfixMaxServices))
	if err != nil || len(ok.Contexts) != postfixMaxServices {
		t.Fatalf("services at the cap: contexts=%d err=%v", len(ok.Contexts), err)
	}
	over, err := ParsePostfixConfigWithMaster(main, masterWithServices(postfixMaxServices+1))
	if !errors.Is(err, ErrPostfixServiceLimit) || over.Complete || len(over.Contexts) != 0 {
		t.Fatalf("services over the cap: complete=%t contexts=%d err=%v", over.Complete, len(over.Contexts), err)
	}
	huge := masterWithServices(9999)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	obs, err := ParsePostfixConfigWithMaster(main, huge)
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrPostfixServiceLimit) || obs.Complete {
		t.Fatalf("9,999 services (the line cap): complete=%t err=%v", obs.Complete, err)
	}
	if elapsed > 2*time.Second || after.TotalAlloc-before.TotalAlloc > 64<<20 {
		t.Fatalf("9,999 services (the line cap) were not bounded: %s, %d bytes", elapsed, after.TotalAlloc-before.TotalAlloc)
	}
}

func TestPostfixLayeredLookupDoesNotCopyMainSettings(t *testing.T) {
	main := []byte("smtpd_tls_security_level = may\n" + strings.Repeat("filler = x\n", 9000))
	master := masterWithServices(postfixMaxServices)
	allocs := testing.AllocsPerRun(3, func() {
		if _, err := ParsePostfixConfigWithMaster(main, master); err != nil {
			t.Fatal(err)
		}
	})
	// Copying the 9,000-entry main map per service would cost millions.
	if allocs > 200000 {
		t.Fatalf("allocations per parse = %.0f; main.cf settings appear to be copied per service", allocs)
	}
}
