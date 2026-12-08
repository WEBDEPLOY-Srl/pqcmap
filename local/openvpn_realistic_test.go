// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/openvpnconfig"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

const (
	openVPNServerPath = "/etc/openvpn/server/server.conf"
	openVPNClientPath = "/etc/openvpn/client/laptop.conf"
	openVPNKeyMarker  = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo"
)

// openVPNEasyRSAServer is a hand-written server configuration in the shape
// easy-rsa based setups produce: tls-crypt, an explicit TLS 1.2 floor and
// ECDH-only key exchange.
const openVPNEasyRSAServer = "port 1194\nproto udp\ndev tun\n" +
	"ca ca.crt\ncert server.crt\nkey server.key\ndh none\n" +
	"tls-crypt tc.key\ntls-version-min 1.2\n" +
	"data-ciphers AES-256-GCM:AES-128-GCM\ntls-ciphersuites TLS_AES_256_GCM_SHA384\n" +
	"server 192.0.2.0 255.255.255.0\nkeepalive 10 120\nuser nobody\npersist-key\n"

const openVPNDH2048Server = "port 1194\nproto udp\ndev tun\n" +
	"ca ca.crt\ncert server.crt\nkey server.key\ndh dh2048.pem\n" +
	"server 192.0.2.0 255.255.255.0\n"

// openVPNInlineServer keeps its keys inside the configuration.
const openVPNInlineServer = "dev tun\nserver 192.0.2.0 255.255.255.0\ndh none\n" +
	"tls-version-min 1.3\ntls-groups X25519MLKEM768:secp384r1\n" +
	"<ca>\n-----BEGIN CERTIFICATE-----\n" + openVPNKeyMarker + "\n-----END CERTIFICATE-----\n</ca>\n" +
	"<cert>\n-----BEGIN CERTIFICATE-----\n" + openVPNKeyMarker + "\n-----END CERTIFICATE-----\n</cert>\n" +
	"<key>\n-----BEGIN PRIVATE KEY-----\n" + openVPNKeyMarker + "\n-----END PRIVATE KEY-----\n</key>\n" +
	"<tls-crypt>\n-----BEGIN OpenVPN Static key V1-----\n" + openVPNKeyMarker + "\n-----END OpenVPN Static key V1-----\n</tls-crypt>\n"

const openVPNClientConfig = "client\ndev tun\nproto udp\nremote vpn.example.org 1194\nnobind\n" +
	"ca ca.crt\ncert /etc/openvpn/client/laptop.crt\nkey laptop.key\n" +
	"remote-cert-tls server\ntls-crypt-v2 laptop-v2.key\ntls-version-min 1.2\n"

type openVPNCase struct {
	name       string
	files      map[string]string
	entry      string
	pragmatic  catalog.Outcome
	cnsa       catalog.Outcome
	rows       map[catalog.Reason][2]catalog.Outcome
	wantCert   bool
	noRootRows bool
}

func openVPNOutcomeRows(result Result) map[catalog.Reason]catalog.Outcome {
	got := map[catalog.Reason]catalog.Outcome{}
	for _, finding := range result.Target.Findings {
		got[finding.Reason] = finding.Outcome
	}
	return got
}

func TestOpenVPNRealisticConfigurations(t *testing.T) {
	tests := []openVPNCase{
		{
			name: "easy-rsa server with tls-crypt and tls-version-min 1.2", entry: openVPNServerPath,
			files:     map[string]string{openVPNServerPath: openVPNEasyRSAServer},
			pragmatic: catalog.Warn, cnsa: catalog.Fail, wantCert: false,
			rows: map[catalog.Reason][2]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:  {catalog.Warn, catalog.Fail},
				catalog.ReasonTLSConfProtocolsTLS12Allowed: {catalog.Warn, catalog.Warn},
				catalog.ReasonOpenVPNTLSCryptPresent:       {catalog.Pass, catalog.Warn},
			},
		},
		{
			name: "server with dh dh2048.pem and no tls-groups", entry: openVPNServerPath,
			files: map[string]string{
				openVPNServerPath:                openVPNDH2048Server,
				"/etc/openvpn/server/dh2048.pem": dhOraclePEM(t, 2048),
			},
			pragmatic: catalog.Fail, cnsa: catalog.Fail,
			rows: map[catalog.Reason][2]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:    {catalog.Warn, catalog.Fail},
				catalog.ReasonTLSConfProtocolsDefaultAssumed: {catalog.Info, catalog.Info},
				catalog.ReasonTLSConfDHParamBelow3072:        {catalog.Fail, catalog.Fail},
				catalog.ReasonOpenVPNTLSCryptAbsent:          {catalog.Info, catalog.Info},
			},
		},
		{
			name: "server with 4096-bit dh file", entry: openVPNServerPath,
			files: map[string]string{
				openVPNServerPath:                strings.Replace(openVPNDH2048Server, "dh2048.pem", "dh4096.pem", 1),
				"/etc/openvpn/server/dh4096.pem": dhOraclePEM(t, 4096),
			},
			pragmatic: catalog.Warn, cnsa: catalog.Fail,
			rows: map[catalog.Reason][2]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:    {catalog.Warn, catalog.Fail},
				catalog.ReasonTLSConfProtocolsDefaultAssumed: {catalog.Info, catalog.Info},
				catalog.ReasonTLSConfDHParam3072OrMore:       {catalog.Info, catalog.Warn},
				catalog.ReasonOpenVPNTLSCryptAbsent:          {catalog.Info, catalog.Info},
			},
		},
		{
			name: "server with inline tls-crypt block and hybrid tls-groups", entry: openVPNServerPath,
			files:     map[string]string{openVPNServerPath: openVPNInlineServer},
			pragmatic: catalog.Pass, cnsa: catalog.Warn,
			rows: map[catalog.Reason][2]catalog.Outcome{
				catalog.ReasonTLSConfGroupsHybridP384Only: {catalog.Pass, catalog.Warn},
				catalog.ReasonTLSConfProtocolsTLS13Only:   {catalog.Pass, catalog.Pass},
				catalog.ReasonOpenVPNTLSCryptPresent:      {catalog.Pass, catalog.Warn},
			},
		},
		{
			name: "client configuration with tls-crypt-v2 and an in-root certificate", entry: openVPNClientPath,
			files:     map[string]string{openVPNClientPath: openVPNClientConfig},
			pragmatic: catalog.Warn, cnsa: catalog.Fail,
			rows: map[catalog.Reason][2]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:  {catalog.Warn, catalog.Fail},
				catalog.ReasonTLSConfProtocolsTLS12Allowed: {catalog.Warn, catalog.Warn},
				catalog.ReasonOpenVPNTLSCryptPresent:       {catalog.Pass, catalog.Warn},
			},
		},
		{
			name: "config include supplies the TLS policy", entry: openVPNServerPath,
			files: map[string]string{
				openVPNServerPath:                     "dev tun\nserver 192.0.2.0 255.255.255.0\ndh none\ntls-crypt tc.key\nconfig tls-policy.conf\n",
				"/etc/openvpn/server/tls-policy.conf": "tls-version-min 1.3\ntls-groups X25519MLKEM768:secp384r1\n",
			},
			pragmatic: catalog.Pass, cnsa: catalog.Warn,
			rows: map[catalog.Reason][2]catalog.Outcome{
				catalog.ReasonTLSConfGroupsHybridP384Only: {catalog.Pass, catalog.Warn},
				catalog.ReasonTLSConfProtocolsTLS13Only:   {catalog.Pass, catalog.Pass},
				catalog.ReasonOpenVPNTLSCryptPresent:      {catalog.Pass, catalog.Warn},
			},
		},
		{
			name: "server with tls-crypt-v2 and tls-crypt for older clients", entry: openVPNServerPath,
			files:     map[string]string{openVPNServerPath: "dev tun\nserver 192.0.2.0 255.255.255.0\ndh none\ntls-crypt-v2 v2-server.key\ntls-crypt tc.key\ntls-version-min 1.3\ntls-groups X25519MLKEM768:secp384r1\n"},
			pragmatic: catalog.Pass, cnsa: catalog.Warn,
			rows: map[catalog.Reason][2]catalog.Outcome{
				catalog.ReasonTLSConfGroupsHybridP384Only: {catalog.Pass, catalog.Warn},
				catalog.ReasonTLSConfProtocolsTLS13Only:   {catalog.Pass, catalog.Pass},
				catalog.ReasonOpenVPNTLSCryptPresent:      {catalog.Pass, catalog.Warn},
			},
		},
		{
			name: "server with tls-crypt-v2 and tls-auth for older clients", entry: openVPNServerPath,
			files:     map[string]string{openVPNServerPath: "dev tun\nserver 192.0.2.0 255.255.255.0\ndh none\ntls-crypt-v2 v2-server.key\ntls-auth ta.key 0\ntls-version-min 1.3\ntls-groups X25519MLKEM768:secp384r1\n"},
			pragmatic: catalog.Pass, cnsa: catalog.Warn,
			rows: map[catalog.Reason][2]catalog.Outcome{
				catalog.ReasonTLSConfGroupsHybridP384Only: {catalog.Pass, catalog.Warn},
				catalog.ReasonTLSConfProtocolsTLS13Only:   {catalog.Pass, catalog.Pass},
				catalog.ReasonOpenVPNTLSCryptPresent:      {catalog.Pass, catalog.Warn},
			},
		},
		{
			name: "legacy ecdh-curve alone forces one classical curve", entry: openVPNServerPath,
			files:     map[string]string{openVPNServerPath: "dev tun\nserver 192.0.2.0 255.255.255.0\ndh none\necdh-curve prime256v1\ntls-version-min 1.2\n"},
			pragmatic: catalog.Fail, cnsa: catalog.Fail,
			rows: map[catalog.Reason][2]catalog.Outcome{
				catalog.ReasonTLSConfGroupsNoHybridListed:  {catalog.Fail, catalog.Fail},
				catalog.ReasonTLSConfProtocolsTLS12Allowed: {catalog.Warn, catalog.Warn},
				catalog.ReasonOpenVPNTLSCryptAbsent:        {catalog.Info, catalog.Info},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tc.files)
			runner := Runners[catalog.ToolOpenVPNConfig]
			if runner == nil {
				t.Fatal("OpenVPN runner not registered")
			}
			for _, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
				opt := testOptions(f, 1000)
				opt.Path = tc.entry
				opt.Profile = profile
				result := runner(context.Background(), opt)
				if result.Target == nil {
					t.Fatalf("%s returned no target; unchecked=%+v", profile, result.Unchecked)
				}
				wantVerdict, column := tc.pragmatic, 0
				if profile == catalog.CNSA {
					wantVerdict, column = tc.cnsa, 1
				}
				if result.Target.Verdict != wantVerdict || len(result.Target.Errors) != 0 {
					t.Fatalf("%s verdict=%s errors=%+v findings=%+v; want %s", profile, result.Target.Verdict, result.Target.Errors, result.Target.Findings, wantVerdict)
				}
				got := openVPNOutcomeRows(result)
				if len(got) != len(tc.rows) {
					t.Fatalf("%s rows=%v; want %v", profile, got, tc.rows)
				}
				for reason, outcomes := range tc.rows {
					if got[reason] != outcomes[column] {
						t.Errorf("%s %s=%s; want %s", profile, reason, got[reason], outcomes[column])
					}
				}
				if leaks(renderAll(t, result), openVPNKeyMarker, "dh2048.pem", "dh4096.pem", "tc.key", "tls-policy.conf", "laptop.crt", "prime256v1", "vpn.example.org") {
					t.Error("directive value or key material leaked into OpenVPN output")
				}
			}
		})
	}
}

func TestOpenVPNClientRootOnlyDefaultEntry(t *testing.T) {
	f := newFixture(t, map[string]string{
		openVPNClientPath:     openVPNClientConfig,
		openVPNServerPath:     openVPNEasyRSAServer,
		"/etc/openvpn/x.conf": openVPNEasyRSAServer,
	})
	entries, unchecked := DefaultEntries(catalog.ToolOpenVPNConfig, testOptions(f, 0))
	if got := strings.Join(entries, ","); got != "/etc/openvpn/server/server.conf,/etc/openvpn/x.conf,/etc/openvpn/client/laptop.conf" && got != "/etc/openvpn/x.conf,/etc/openvpn/server/server.conf,/etc/openvpn/client/laptop.conf" {
		t.Errorf("root default entries=%v", entries)
	}
	if len(unchecked) != 0 {
		t.Errorf("root run left unchecked entries: %+v", unchecked)
	}
	entries, unchecked = DefaultEntries(catalog.ToolOpenVPNConfig, testOptions(f, 1001))
	for _, entry := range entries {
		if strings.Contains(entry, "/client/") {
			t.Errorf("non-root run listed client config %s", entry)
		}
	}
	if len(unchecked) != 1 || unchecked[0].Reason != report.UncheckedRootRequired {
		t.Errorf("non-root run unchecked=%+v; want one root_required", unchecked)
	}
}

func TestOpenVPNClientCertificateHandoffStaysInsideRoots(t *testing.T) {
	f := newFixture(t, map[string]string{openVPNClientPath: openVPNClientConfig})
	opt := testOptions(f, 1000)
	opt.Path = openVPNClientPath
	result := Runners[catalog.ToolOpenVPNConfig](context.Background(), opt)
	if result.Target == nil || len(result.CertificatePaths) != 1 || result.CertificatePaths[0] != "/etc/openvpn/client/laptop.crt" {
		t.Fatalf("certificate handoff=%v target=%+v", result.CertificatePaths, result.Target)
	}
	f = newFixture(t, map[string]string{openVPNClientPath: strings.Replace(openVPNClientConfig, "/etc/openvpn/client/laptop.crt", "/srv/pki/laptop.crt", 1)})
	opt = testOptions(f, 1000)
	opt.Path = openVPNClientPath
	result = Runners[catalog.ToolOpenVPNConfig](context.Background(), opt)
	if result.Target == nil || len(result.CertificatePaths) != 0 || result.CertificatesOutside != 1 {
		t.Fatalf("outside-root certificate was handed off: paths=%v outside=%d", result.CertificatePaths, result.CertificatesOutside)
	}
}

func TestOpenVPNUnresolvedStatementsFailClosed(t *testing.T) {
	secret := "openvpn-secret-value"
	groupRows := []catalog.Reason{catalog.ReasonTLSConfGroupsHybridP384Only, catalog.ReasonTLSConfGroupsHybridCNSAListed, catalog.ReasonTLSConfGroupsHybridWithWeak,
		catalog.ReasonTLSConfGroupsNoHybridListed, catalog.ReasonTLSConfGroupsDefaultAssumed, catalog.ReasonTLSConfGroupsUnknownName}
	protocolRows := []catalog.Reason{catalog.ReasonTLSConfProtocolsTLS12Allowed, catalog.ReasonTLSConfProtocolsTLS13Only,
		catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed, catalog.ReasonTLSConfProtocolsDefaultAssumed}
	dhRows := []catalog.Reason{catalog.ReasonTLSConfDHParamBelow3072, catalog.ReasonTLSConfDHParam3072OrMore}
	cryptRows := []catalog.Reason{catalog.ReasonOpenVPNTLSCryptPresent, catalog.ReasonOpenVPNTLSCryptAbsent}
	join := func(lists ...[]catalog.Reason) []catalog.Reason {
		var out []catalog.Reason
		for _, list := range lists {
			out = append(out, list...)
		}
		return out
	}
	server := "server 192.0.2.0 255.255.255.0\n"
	for _, tc := range []struct {
		name, config string
		forbid       []catalog.Reason
	}{
		{"quoted tls-groups", server + "tls-groups \"X25519MLKEM768:secp384r1\"\n", groupRows},
		{"escaped tls-version-min", server + "tls-version-min 1\\.3\n", protocolRows},
		{"variable tls-groups", server + "tls-groups $" + secret + "\n", groupRows},
		{"unknown version token", server + "tls-version-min " + secret + "\n", protocolRows},
		{"mid-token comment in tls-version-min", server + "tls-version-min 1.3#x\n", protocolRows},
		{"quoted activation", "\"server\" 192.0.2.0 255.255.255.0\ntls-version-min 1.3\n", join(groupRows, protocolRows, dhRows)},
		{"quoted tls-server", "\"tls-server\"\ntls-version-min 1.3\n", join(groupRows, protocolRows, dhRows)},
		{"server and client together", server + "client\n", join(groupRows, protocolRows, dhRows)},
		{"tls-groups and ecdh-curve together", server + "tls-groups X25519MLKEM768:secp384r1\necdh-curve secp384r1\n", groupRows},
		{"tls-crypt mixed with tls-auth", server + "tls-crypt a.key\ntls-auth b.key 0\n", cryptRows},
		{"server with all three wrappers", server + "tls-crypt-v2 a.key\ntls-crypt b.key\ntls-auth c.key 0\n", cryptRows},
		{"client with tls-crypt-v2 and tls-crypt", "client\ntls-crypt-v2 a.key\ntls-crypt b.key\n", cryptRows},
		{"tls-crypt inside connection", "client\n<connection>\nremote vpn.example.org 1194\ntls-crypt a.key\n</connection>\n", cryptRows},
		{"inline dh cannot be sized", server + "<dh>\n" + secret + "\n</dh>\n", dhRows},
		{"relative dh with cd", server + "cd /var/lib/vpn\ndh dh.pem\n", dhRows},
		{"relative dh before cd", server + "dh dh.pem\ncd /var/lib/vpn\n", dhRows},
		{"relative cert with cd", server + "cd /var/lib/vpn\ncert server.crt\n", nil},
		{"relative config after cd", server + "cd /var/lib/vpn\nconfig tls-policy.conf\n", join(groupRows, protocolRows, dhRows, cryptRows)},
		{"tls 1.3 or-highest floor", server + "tls-version-min 1.3 or-highest\n", protocolRows},
		{"variable dh path", server + "dh $" + secret + "\n", dhRows},
		{"quoted config include", server + "config \"a b.conf\"\n", join(groupRows, protocolRows, dhRows, cryptRows)},
		{"missing include", server + "config missing.conf\n", join(groupRows, protocolRows, dhRows, cryptRows)},
		{"unterminated inline block", server + "<tls-crypt>\n" + secret + "\n", join(groupRows, protocolRows, dhRows, cryptRows)},
		{"variable cert path", server + "cert $" + secret + "\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, map[string]string{openVPNServerPath: tc.config})
			opt := testOptions(f, 1000)
			opt.Path = openVPNServerPath
			result := Runners[catalog.ToolOpenVPNConfig](context.Background(), opt)
			if result.Target == nil || result.Target.Verdict != catalog.Error {
				t.Fatalf("fail-closed case passed: %+v unchecked=%+v", result.Target, result.Unchecked)
			}
			for _, finding := range result.Target.Findings {
				for _, reason := range tc.forbid {
					if finding.Reason == reason {
						t.Errorf("graded row escaped an unresolved statement: %+v", finding)
					}
				}
			}
			if leaks(renderAll(t, result), secret, "$"+secret) {
				t.Fatal("directive value leaked in OpenVPN audit output")
			}
		})
	}
}

func TestOpenVPNCDInAnIncludeWithholdsLaterRelativeIncludes(t *testing.T) {
	f := newFixture(t, map[string]string{
		openVPNServerPath:                     "server 192.0.2.0 255.255.255.0\nconfig cd.conf\nconfig tls-policy.conf\n",
		"/etc/openvpn/server/cd.conf":         "cd /var/lib/vpn\n",
		"/etc/openvpn/server/tls-policy.conf": "tls-version-min 1.3\n",
	})
	opt := testOptions(f, 1000)
	opt.Path = openVPNServerPath
	result := Runners[catalog.ToolOpenVPNConfig](context.Background(), opt)
	if result.Target == nil || result.Target.Verdict != catalog.Error || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("relative include after an included cd passed: %+v", result.Target)
	}
	// An absolute include is unaffected by cd.
	f = newFixture(t, map[string]string{
		openVPNServerPath:                     "server 192.0.2.0 255.255.255.0\ncd /var/lib/vpn\nconfig /etc/openvpn/server/tls-policy.conf\n",
		"/etc/openvpn/server/tls-policy.conf": "tls-version-min 1.3\n",
	})
	opt = testOptions(f, 1000)
	opt.Path = openVPNServerPath
	if result = Runners[catalog.ToolOpenVPNConfig](context.Background(), opt); result.Target == nil || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("absolute include after cd withheld: %+v", result.Target)
	}
}

func TestOpenVPNOnlyIncludesAfterCDAreWithheld(t *testing.T) {
	policy := "/etc/openvpn/server/tls-policy.conf"
	for _, tc := range []struct {
		name   string
		files  map[string]string
		graded bool
	}{
		{"config before cd", map[string]string{
			openVPNServerPath: "server 192.0.2.0 255.255.255.0\nconfig tls-policy.conf\ncd /var/lib/vpn\n", policy: "tls-version-min 1.3\n"}, true},
		{"config after cd", map[string]string{
			openVPNServerPath: "server 192.0.2.0 255.255.255.0\ncd /var/lib/vpn\nconfig tls-policy.conf\n", policy: "tls-version-min 1.3\n"}, false},
		{"cd in earlier include", map[string]string{
			openVPNServerPath: "server 192.0.2.0 255.255.255.0\nconfig cd.conf\nconfig tls-policy.conf\n", "/etc/openvpn/server/cd.conf": "cd /var/lib/vpn\n", policy: "tls-version-min 1.3\n"}, false},
		{"relative include before cd in a later include", map[string]string{
			openVPNServerPath: "server 192.0.2.0 255.255.255.0\nconfig tls-policy.conf\nconfig cd.conf\n", "/etc/openvpn/server/cd.conf": "cd /var/lib/vpn\n", policy: "tls-version-min 1.3\n"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opt := testOptions(newFixture(t, tc.files), 1000)
			opt.Path = openVPNServerPath
			result := Runners[catalog.ToolOpenVPNConfig](context.Background(), opt)
			if result.Target == nil {
				t.Fatalf("no target: %+v", result.Unchecked)
			}
			if got := tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only); got != tc.graded {
				t.Fatalf("tls13_only=%t; want %t: %+v", got, tc.graded, result.Target)
			}
			if !tc.graded && result.Target.Verdict != catalog.Error {
				t.Fatalf("withheld include did not set verdict error: %s", result.Target.Verdict)
			}
		})
	}
}

func TestOpenVPNWithoutTLSIsUncheckedNotAnError(t *testing.T) {
	f := newFixture(t, map[string]string{openVPNServerPath: "dev tun\nifconfig 192.0.2.1 192.0.2.2\nsecret static.key\n"})
	opt := testOptions(f, 1000)
	opt.Path = openVPNServerPath
	result := Runners[catalog.ToolOpenVPNConfig](context.Background(), opt)
	if result.Target != nil && len(result.Target.Findings) != 0 {
		t.Fatalf("static-key configuration produced graded rows: %+v", result.Target.Findings)
	}
	if result.Target == nil && len(result.Unchecked) == 0 {
		t.Fatal("no TLS context left no unchecked entry")
	}
}

func TestOpenVPNInlineKeyMaterialIsNeverRetained(t *testing.T) {
	observation, _, err := openvpnconfig.ParseWithState([]byte(openVPNInlineServer), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(renderObservation(observation), openVPNKeyMarker) {
		t.Fatal("inline block body reached the observation")
	}
	f := newFixture(t, map[string]string{openVPNServerPath: openVPNInlineServer})
	opt := testOptions(f, 1000)
	opt.Path = openVPNServerPath
	if result := Runners[catalog.ToolOpenVPNConfig](context.Background(), opt); result.Target == nil || leaks(renderAll(t, result), openVPNKeyMarker) {
		t.Fatalf("inline key material leaked: %+v", result.Target)
	}
}

func renderObservation(observation tlsconf.Observation) string {
	return fmt.Sprintf("%+v", observation)
}
