// SPDX-License-Identifier: Apache-2.0

package tlsconf

import (
	"reflect"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

func parseOpenVPNTest(t *testing.T, config string) (Observation, []Include) {
	t.Helper()
	obs, includes, err := ParseConfigWithState([]byte(config), SoftwareOpenVPN, "", "")
	if err != nil {
		t.Fatal(err)
	}
	return obs, includes
}

func TestOpenVPNActivationSetsScope(t *testing.T) {
	cases := []struct {
		config string
		scope  Scope
		none   bool
	}{
		{"server 192.0.2.0 255.255.255.0\n", ScopeServer, false},
		{"tls-server\n", ScopeServer, false},
		{"server-bridge\n", ScopeServer, false},
		{string(OpenVPNClient) + "\n", ScopeClient, false},
		{"tls-client\n", ScopeClient, false},
		{"--client\n", ScopeClient, false},
		{"dev tun\nifconfig 192.0.2.1 192.0.2.2\nsecret static.key\n", "", true},
		{"# client\n; server\n", "", true},
		{"Client\n", "", true},
	}
	for _, tc := range cases {
		obs, _ := parseOpenVPNTest(t, tc.config)
		if tc.none {
			if len(obs.Contexts) != 0 || !obs.NoTLSContexts {
				t.Errorf("%q: contexts=%d noTLS=%t; want none", tc.config, len(obs.Contexts), obs.NoTLSContexts)
			}
			continue
		}
		if len(obs.Contexts) != 1 || obs.Contexts[0].Scope != tc.scope || !obs.Contexts[0].TLSContext {
			t.Errorf("%q: contexts=%+v; want one %s context", tc.config, obs.Contexts, tc.scope)
		}
	}
}

func TestOpenVPNDimensionsAndLastStatementWins(t *testing.T) {
	obs, _ := parseOpenVPNTest(t, "server 192.0.2.0 255.255.255.0\ntls-version-min 1.0\ntls-version-min 1.3 ; floor\ntls-groups X25519:secp256r1\ntls-groups X25519MLKEM768:secp384r1\n")
	context := obs.Contexts[0]
	if context.MinVersion != catalog.VersionTLS13 || context.VersionSrc != ValueExplicit {
		t.Errorf("version=%s source=%s", context.MinVersion, context.VersionSrc)
	}
	want := []catalog.Group{catalog.GroupX25519MLKEM768, catalog.GroupP384}
	if !reflect.DeepEqual(context.Groups, want) || context.GroupsSource != ValueExplicit {
		t.Errorf("groups=%v source=%s; want %v", context.Groups, context.GroupsSource, want)
	}
	if context.DefaultBasis != DefaultOpenVPN26TLS12 || context.TLSCrypt != TLSCryptAbsent {
		t.Errorf("basis=%s crypt=%q", context.DefaultBasis, context.TLSCrypt)
	}
}

func TestOpenVPNDefaultsAreMarkedAsDefaults(t *testing.T) {
	obs, _ := parseOpenVPNTest(t, string(OpenVPNClient)+"\n")
	context := obs.Contexts[0]
	if context.GroupsSource != ValueDefault || context.VersionSrc != ValueDefault || context.MinVersion != "" || len(context.Groups) != 0 {
		t.Fatalf("unset directives must stay defaults: %+v", context)
	}
}

func TestOpenVPNOptionNamesAreCaseSensitiveAndTolerateDoubleDash(t *testing.T) {
	obs, _ := parseOpenVPNTest(t, "server\nTLS-Version-Min 1.0\n--tls-version-min 1.2\n")
	if got := obs.Contexts[0].MinVersion; got != catalog.VersionTLS12 {
		t.Errorf("min=%s; want 1.2 from the double-dash form and no match for the wrong case", got)
	}
}

func TestOpenVPNECDHCurveAndTLSGroupsTogetherAreWithheld(t *testing.T) {
	obs, _ := parseOpenVPNTest(t, "server\ntls-groups X25519MLKEM768:secp384r1\necdh-curve secp384r1\n")
	context := obs.Contexts[0]
	if len(context.Unresolved) != 1 || context.Unresolved[0] != DirectiveOpenVPNECDHCurve || len(context.Groups) != 0 {
		t.Fatalf("both set: unresolved=%v groups=%v", context.Unresolved, context.Groups)
	}
	obs, _ = parseOpenVPNTest(t, "server\necdh-curve prime256v1\n")
	if got := obs.Contexts[0].Groups; !reflect.DeepEqual(got, []catalog.Group{catalog.GroupP256}) {
		t.Errorf("lone ecdh-curve groups=%v", got)
	}
}

func TestOpenVPNPathDirectivesAcceptAQuotedPathOnly(t *testing.T) {
	obs, includes := parseOpenVPNTest(t, "server\ncert \"/etc/openvpn/server/server.crt\"\ndh \"dh.pem\"\nconfig \"extra.conf\"\n")
	context := obs.Contexts[0]
	if !reflect.DeepEqual(context.CertPaths, []string{"/etc/openvpn/server/server.crt"}) || !reflect.DeepEqual(context.DHParamPaths, []string{"dh.pem"}) || len(context.Unresolved) != 0 {
		t.Errorf("quoted paths: %+v", context)
	}
	if len(includes) != 1 || includes[0].Path != "extra.conf" {
		t.Errorf("includes=%v", includes)
	}
	obs, _ = parseOpenVPNTest(t, "server\ntls-version-min \"1.3\"\n")
	if obs.Contexts[0].MinVersion != "" || len(obs.Contexts[0].Unresolved) != 1 {
		t.Errorf("quoted grade value was evaluated: %+v", obs.Contexts[0])
	}
}

func TestOpenVPNDHNoneAndClientDHAreNotGraded(t *testing.T) {
	obs, _ := parseOpenVPNTest(t, "server\ndh none\n")
	if len(obs.Contexts[0].DHParamPaths) != 0 || len(obs.Contexts[0].Unresolved) != 0 {
		t.Errorf("dh none: %+v", obs.Contexts[0])
	}
	obs, _ = parseOpenVPNTest(t, "client\ndh dh.pem\n")
	if len(obs.Contexts[0].DHParamPaths) != 0 {
		t.Errorf("client dh file queued for sizing: %v", obs.Contexts[0].DHParamPaths)
	}
}

func TestOpenVPNTLSCryptModes(t *testing.T) {
	cases := []struct {
		config     string
		want       TLSCryptMode
		unresolved bool
	}{
		{"server\n", TLSCryptAbsent, false},
		{"server\ntls-auth ta.key 0\n", TLSCryptAbsent, false},
		{"server\ntls-crypt tc.key\n", TLSCryptV1, false},
		{"client\ntls-crypt-v2 c.key\n", TLSCryptV2, false},
		{"client\n<tls-crypt>\nAAAA\n</tls-crypt>\n", TLSCryptV1, false},
		{"client\n<tls-crypt-v2>\nAAAA\n</tls-crypt-v2>\n", TLSCryptV2, false},
		{"client\n<tls-auth>\nAAAA\n</tls-auth>\n", TLSCryptAbsent, false},
		{"server\ntls-auth ta.key 0\ntls-crypt tc.key\n", "", true},
		{"server\ntls-crypt-v2 s.key\ntls-crypt tc.key\n", TLSCryptV2, false},
		{"server\ntls-crypt tc.key\ntls-crypt-v2 s.key\n", TLSCryptV2, false},
		{"server\ntls-crypt-v2 s.key\ntls-auth ta.key 0\n", TLSCryptV2, false},
		{"server\ntls-crypt-v2 s.key\ntls-crypt tc.key\ntls-auth ta.key 0\n", "", true},
		{"client\ntls-crypt-v2 c.key\ntls-crypt tc.key\n", "", true},
		{"client\ntls-crypt-v2 c.key\ntls-auth ta.key 0\n", "", true},
		{"server\ntls-crypt\n", "", true},
		{"client\n<connection>\nremote a.example.org\ntls-crypt a.key\n</connection>\n", "", true},
	}
	for _, tc := range cases {
		obs, _ := parseOpenVPNTest(t, tc.config)
		context := obs.Contexts[0]
		if context.TLSCrypt != tc.want || (len(context.Unresolved) > 0) != tc.unresolved {
			t.Errorf("%q: crypt=%q unresolved=%v; want %q unresolved=%t", tc.config, context.TLSCrypt, context.Unresolved, tc.want, tc.unresolved)
		}
	}
}

func TestOpenVPNStatementsDropInlineBodiesButKeepConnectionBodies(t *testing.T) {
	statements, err := SourceStatements([]byte("client\n<key>\nSECRET\n</key>\n<connection>\nremote a.example.org\n</connection>\n"), SoftwareOpenVPN)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{string(OpenVPNClient), "<key>", "</key>", "<connection>", "remote a.example.org", "</connection>"}
	if !reflect.DeepEqual(statements, want) {
		t.Fatalf("statements=%q; want %q", statements, want)
	}
}

func TestOpenVPNDirectiveAndModeParsersAreExact(t *testing.T) {
	if directive, err := ParseOpenVPNDirective(string(OpenVPNTLSCrypt)); err != nil || directive != OpenVPNTLSCrypt {
		t.Errorf("tls-crypt: %v %v", directive, err)
	}
	for _, raw := range []string{"TLS-CRYPT", "tls_crypt", ""} {
		if _, err := ParseOpenVPNDirective(raw); err == nil {
			t.Errorf("%q accepted", raw)
		}
	}
	var mode TLSCryptMode
	if err := mode.UnmarshalText([]byte(TLSCryptV2)); err != nil || mode != TLSCryptV2 {
		t.Errorf("mode: %v %v", mode, err)
	}
	if err := mode.UnmarshalText([]byte("bogus-mode")); err == nil {
		t.Error("unknown mode accepted")
	}
}

func TestOpenVPNOrHighestWithholdsATLS13Floor(t *testing.T) {
	obs, _ := parseOpenVPNTest(t, "server\ntls-version-min 1.3 or-highest\n")
	context := obs.Contexts[0]
	if context.MinVersion != "" || context.VersionSrc != ValueExplicit || len(context.Unresolved) != 1 || context.Unresolved[0] != DirectiveOpenVPNTLSVersionMin {
		t.Fatalf("1.3 or-highest graded: %+v", context)
	}
	obs, _ = parseOpenVPNTest(t, "server\ntls-version-min 1.2 or-highest\n")
	if context := obs.Contexts[0]; context.MinVersion != catalog.VersionTLS12 || len(context.Unresolved) != 0 {
		t.Fatalf("1.2 or-highest: %+v", context)
	}
	obs, _ = parseOpenVPNTest(t, "server\ntls-version-min 1.3\n")
	if context := obs.Contexts[0]; context.MinVersion != catalog.VersionTLS13 || len(context.Unresolved) != 0 {
		t.Fatalf("plain 1.3: %+v", context)
	}
}

func TestOpenVPNCDFlagIsExported(t *testing.T) {
	if obs, _ := parseOpenVPNTest(t, "server\ncd /etc/openvpn\n"); !obs.CDSeen {
		t.Error("cd not reported")
	}
	if obs, _ := parseOpenVPNTest(t, "server\n"); obs.CDSeen {
		t.Error("cd reported without a cd statement")
	}
}
