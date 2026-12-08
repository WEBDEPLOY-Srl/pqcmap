// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

func tlsConfRun(tool catalog.ToolID, f fixture, p string) Result {
	return tlsConfRunProfile(tool, f, p, catalog.Pragmatic)
}

func opensslSystemDefault(body string) string {
	return "openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = tlsconf_default\n[tlsconf_default]\n" + body
}

func tlsConfRunProfile(tool catalog.ToolID, f fixture, p string, profile catalog.Profile) Result {
	prepareLegacyTLSContext(f, tool, p)
	opt := testOptions(f, 1000)
	opt.Path = p
	opt.Profile = profile
	opt.OpenDir = func(path string, roots []string) (*os.File, []discover.ChainStat, discover.Reason, error) {
		return discover.OpenDirChainUnderRoots(f.base+path, f.roots(roots))
	}
	return tlsConfRunOptions(tool, opt)
}

func prepareLegacyTLSContext(f fixture, tool catalog.ToolID, p string) {
	data, err := os.ReadFile(f.path(p))
	if err != nil {
		panic(err)
	}
	content := string(data)
	updated := content
	switch tool {
	case catalog.ToolNginxConfig:
		if strings.Contains(content, "listen ") {
			return
		}
		if strings.Contains(content, "server {") {
			updated = strings.ReplaceAll(content, "server {", "server {\n listen 443 ssl;")
		} else if strings.Contains(content, "http {") {
			updated = strings.Replace(content, "}", "server { listen 443 ssl; }\n}", 1)
		} else {
			updated = "server { listen 443 ssl;\n" + content + "\n}"
		}
	case catalog.ToolApacheConfig:
		if strings.Contains(content, "*:80") && !strings.Contains(content, "*:443") {
			return
		}
		if strings.Contains(content, string(tlsconf.ApacheSSLEngine)+" on") {
			return
		}
		if strings.Contains(content, "<VirtualHost") {
			var lines []string
			for _, line := range strings.Split(content, "\n") {
				lines = append(lines, line)
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "<") && strings.Contains(trimmed, string(tlsconf.ApacheTagVirtualHost)) && !strings.HasPrefix(trimmed, "</") {
					lines = append(lines, " "+string(tlsconf.ApacheSSLEngine)+" on")
				}
			}
			updated = strings.Join(lines, "\n")
		} else {
			updated = content + "\n<VirtualHost *:443>\n" + string(tlsconf.ApacheSSLEngine) + " on\n</VirtualHost>\n"
		}
	case catalog.ToolHAProxyConfig:
		if strings.Contains(content, "bind ") {
			return
		}
		if strings.Contains(content, "frontend ") || strings.Contains(content, "listen ") {
			updated = content + "\nfrontend synthetic\n bind :443 ssl\n"
		} else {
			updated = "global\n" + content + "\nfrontend synthetic\n bind :443 ssl\n"
		}
	}
	if updated != content {
		if err := os.WriteFile(f.path(p), []byte(updated), 0o644); err != nil {
			panic(err)
		}
	}
}

func tlsConfRunOptions(tool catalog.ToolID, opt Options) Result {
	switch tool {
	case catalog.ToolNginxConfig:
		return RunNginxConfig(context.Background(), opt)
	case catalog.ToolApacheConfig:
		return RunApacheConfig(context.Background(), opt)
	case catalog.ToolHAProxyConfig:
		return RunHAProxyConfig(context.Background(), opt)
	case catalog.ToolOpenSSLCNF:
		return RunOpenSSLCNF(context.Background(), opt)
	case catalog.ToolDovecotConfig:
		return RunDovecotConfig(context.Background(), opt)
	default:
		panic("unknown TLS config tool")
	}
}

func tlsConfHas(result Result, reason catalog.Reason) bool {
	if result.Target == nil {
		return false
	}
	for _, finding := range result.Target.Findings {
		if finding.Reason == reason {
			return true
		}
	}
	return false
}

func tlsConfOutcome(result Result, reason catalog.Reason) (catalog.Outcome, bool) {
	if result.Target != nil {
		for _, finding := range result.Target.Findings {
			if finding.Reason == reason {
				return finding.Outcome, true
			}
		}
	}
	return "", false
}

func hasTLSConfGrade(findings []report.Finding) bool {
	for _, finding := range findings {
		switch finding.Reason {
		case catalog.ReasonTLSConfGroupsHybridCNSAListed, catalog.ReasonTLSConfGroupsHybridP384Only,
			catalog.ReasonTLSConfGroupsHybridWithWeak, catalog.ReasonTLSConfGroupsNoHybridListed,
			catalog.ReasonTLSConfGroupsDefaultAssumed, catalog.ReasonTLSConfGroupsUnknownName,
			catalog.ReasonTLSConfProtocolsTLS13Only, catalog.ReasonTLSConfProtocolsTLS12Allowed,
			catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed, catalog.ReasonTLSConfProtocolsDefaultAssumed,
			catalog.ReasonTLSConfDHParamBelow3072, catalog.ReasonTLSConfDHParam3072OrMore:
			return true
		}
	}
	return false
}

func TestTLSConfAuditTools(t *testing.T) {
	cases := []struct {
		tool          catalog.ToolID
		path, content string
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:secp384r1;"},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "SSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1"},
		{catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg", "frontend tls\n bind :443 ssl crt /etc/haproxy/cert.pem curves X25519MLKEM768:secp384r1 ssl-min-ver TLSv1.3"},
		{catalog.ToolOpenSSLCNF, "/etc/ssl/openssl.cnf", opensslSystemDefault("MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1")},
	}
	for _, tc := range cases {
		t.Run(string(tc.tool), func(t *testing.T) {
			for _, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
				f := newFixture(t, map[string]string{tc.path: tc.content})
				result := tlsConfRunProfile(tc.tool, f, tc.path, profile)
				if result.Target == nil {
					t.Fatalf("no target: %+v", result.Unchecked)
				}
				if len(result.Target.Findings) != 2 {
					t.Fatalf("finding reason set=%v; want only groups.hybrid_p384_only and protocols.tls13_only", result.Target.Findings)
				}
				wantHybrid := catalog.Pass
				if profile == catalog.CNSA {
					wantHybrid = catalog.Warn
				}
				if got, ok := tlsConfOutcome(result, catalog.ReasonTLSConfGroupsHybridP384Only); !ok || got != wantHybrid {
					t.Errorf("hybrid group outcome = %s, %v; want %s", got, ok, wantHybrid)
				}
				if got, ok := tlsConfOutcome(result, catalog.ReasonTLSConfProtocolsTLS13Only); !ok || got != catalog.Pass {
					t.Errorf("TLS 1.3 outcome = %s, %v; want pass", got, ok)
				}
			}
		})
	}
}

func TestNginxServerScopeOverridesHTTPDefaults(t *testing.T) {
	content := "http {\nssl_protocols TLSv1.2;\nssl_ecdh_curve X25519;\nserver {\nssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:secp384r1;\n}\nssl_protocols TLSv1.0;\nssl_ecdh_curve X25519;\n}"
	f := newFixture(t, map[string]string{"/etc/nginx/nginx.conf": content})
	result := tlsConfRun(catalog.ToolNginxConfig, f, "/etc/nginx/nginx.conf")
	if !tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("server directives did not override http settings: %+v", result.Target.Findings)
	}
	for _, finding := range result.Target.Findings {
		if finding.Reason == catalog.ReasonTLSConfGroupsHybridP384Only || finding.Reason == catalog.ReasonTLSConfProtocolsTLS13Only {
			if finding.Observed[string(catalog.EvidenceScope)] != string(tlsconf.ScopeServer) {
				t.Errorf("finding scope = %v; want server", finding.Observed[string(catalog.EvidenceScope)])
			}
		}
	}
}

func TestNginxIncludeInheritsServerScope(t *testing.T) {
	f := newFixture(t, map[string]string{
		"/etc/nginx/nginx.conf":       "http {\nserver {\ninclude /etc/nginx/conf.d/site.conf;\n}\n}",
		"/etc/nginx/conf.d/site.conf": "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:secp384r1;\n",
	})
	result := tlsConfRun(catalog.ToolNginxConfig, f, "/etc/nginx/nginx.conf")
	for _, finding := range result.Target.Findings {
		if finding.Reason == catalog.ReasonTLSConfGroupsHybridP384Only || finding.Reason == catalog.ReasonTLSConfProtocolsTLS13Only {
			if finding.Observed[string(catalog.EvidenceScope)] != string(tlsconf.ScopeServer) {
				t.Errorf("include scope=%v; want server", finding.Observed[string(catalog.EvidenceScope)])
			}
		}
	}
	if !tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("included server settings missing: %+v", result)
	}
}

func TestNginxMixedServerSettingsUseWeakestContext(t *testing.T) {
	content := "http {\n ssl_protocols TLSv1.3;\n server { listen 443 ssl; ssl_protocols TLSv1; }\n server { listen 8443 ssl; }\n}"
	f := newFixture(t, map[string]string{"/etc/nginx/nginx.conf": content})
	result := tlsConfRun(catalog.ToolNginxConfig, f, "/etc/nginx/nginx.conf")
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("weaker NGINX server context was not graded: %+v", result.Target.Findings)
	}
}

func TestApacheAndHAProxyMultipleContextsUseWeakestSetting(t *testing.T) {
	cases := []struct {
		tool    catalog.ToolID
		path    string
		content string
		count   int
	}{
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "<VirtualHost *:443>\n SSLProtocol all\n</VirtualHost>\n<VirtualHost *:8443>\n SSLProtocol -all +TLSv1.3\n</VirtualHost>\n", 2},
		{catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg", "frontend one\n bind :443 ssl ssl-min-ver TLSv1.0\nfrontend two\n bind :8443 ssl ssl-min-ver TLSv1.3\n", 2},
	}
	for _, tc := range cases {
		result := tlsConfRun(tc.tool, newFixture(t, map[string]string{tc.path: tc.content}), tc.path)
		if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
			t.Fatalf("%s did not select the weakest context: %+v", tc.tool, result.Target.Findings)
		}
		for _, finding := range result.Target.Findings {
			if finding.Check == catalog.CheckTLSConfProtocols && finding.Observed[string(catalog.EvidenceContextsGraded)] != tc.count {
				t.Errorf("%s graded context count=%v; want %d", tc.tool, finding.Observed[string(catalog.EvidenceContextsGraded)], tc.count)
			}
		}
	}
}

func TestApacheGlobalAndVirtualHostInheritanceUsesWeakestContext(t *testing.T) {
	path := "/etc/apache2/apache2.conf"
	content := "SSLProtocol all\n<VirtualHost *:443>\n SSLProtocol -all +TLSv1.3\n</VirtualHost>\n<VirtualHost *:8443>\n</VirtualHost>\n"
	result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, map[string]string{path: content}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("Apache inherited main-server protocol floor was not graded: %+v", result.Target.Findings)
	}
}

func TestIncludedDirectiveAppliesToEveryReferencingVirtualHost(t *testing.T) {
	path := "/etc/apache2/apache2.conf"
	shared := "/etc/apache2/conf-enabled/tls.conf"
	content := "<VirtualHost *:443>\n Include " + shared + "\n</VirtualHost>\n<VirtualHost *:8443>\n Include " + shared + "\n</VirtualHost>\n"
	files := map[string]string{
		path:   content,
		shared: "SSLProtocol -all +TLSv1.3\n",
	}
	result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, files), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("shared include was not applied to both vhosts: %+v", result.Target.Findings)
	}
	for _, finding := range result.Target.Findings {
		if finding.Reason == catalog.ReasonTLSConfProtocolsTLS13Only && finding.Observed[string(catalog.EvidenceContextsGraded)] != 2 {
			t.Errorf("shared-include context count=%v; want 2", finding.Observed[string(catalog.EvidenceContextsGraded)])
		}
	}
}

func TestHAProxyInheritedOptionsAndGroupsUseWorstBind(t *testing.T) {
	path := "/etc/haproxy/haproxy.cfg"
	protocols := "global\n ssl-default-bind-options ssl-min-ver TLSv1.0\nfrontend one\n bind :443 ssl ssl-min-ver TLSv1.3\nfrontend two\n bind :8443 ssl\n"
	result := tlsConfRun(catalog.ToolHAProxyConfig, newFixture(t, map[string]string{path: protocols}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("HAProxy inherited global protocol floor was not graded: %+v", result.Target.Findings)
	}
	groups := "frontend one\n bind :443 ssl curves X25519\nfrontend two\n bind :8443 ssl curves X25519MLKEM768:secp384r1\n"
	result = tlsConfRun(catalog.ToolHAProxyConfig, newFixture(t, map[string]string{path: groups}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfGroupsNoHybridListed) || tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) {
		t.Fatalf("HAProxy groups were unioned across binds: %+v", result.Target.Findings)
	}
}

func TestHAProxyBindOverridesGlobalDefaults(t *testing.T) {
	path := "/etc/haproxy/haproxy.cfg"
	content := "global\n ssl-default-bind-options ssl-min-ver TLSv1.3\n ssl-default-bind-curves X25519MLKEM768:secp384r1\nfrontend tls\n bind :443 ssl ssl-min-ver TLSv1.0 curves X25519\n"
	result := tlsConfRun(catalog.ToolHAProxyConfig, newFixture(t, map[string]string{path: content}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("bind protocol did not replace global default: %+v", result.Target.Findings)
	}
	if !tlsConfHas(result, catalog.ReasonTLSConfGroupsNoHybridListed) || tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) {
		t.Fatalf("bind curves did not replace global default: %+v", result.Target.Findings)
	}
	forced := "global\n ssl-default-bind-options force-tlsv13\nfrontend tls\n bind :443 ssl force-tlsv10\n"
	result = tlsConfRun(catalog.ToolHAProxyConfig, newFixture(t, map[string]string{path: forced}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("bind force option did not replace global force option: %+v", result.Target.Findings)
	}
}

func TestDefaultProtocolContextBlocksTLS13Pass(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	content := "server { listen 443 ssl; ssl_protocols TLSv1.3; }\nserver { listen 8443 ssl; }\n"
	result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{path: content}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsDefaultAssumed) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("default context did not block a TLS 1.3 pass: %+v", result.Target.Findings)
	}
}

func TestIncludedServingContextsInheritParentDefaults(t *testing.T) {
	t.Run("nginx http include", func(t *testing.T) {
		root := "/etc/nginx/nginx.conf"
		files := map[string]string{
			root:                              "http {\n ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;\n include /etc/nginx/sites-enabled/*;\n}",
			"/etc/nginx/sites-enabled/a.conf": "server { listen 443 ssl; ssl_protocols TLSv1.3; }",
			"/etc/nginx/sites-enabled/b.conf": "server { listen 8443 ssl; }",
		}
		result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, files), root)
		if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
			t.Fatalf("included nginx server lost inherited HTTP protocols: %+v", result.Target.Findings)
		}
	})
	t.Run("apache ssl module before sites", func(t *testing.T) {
		root := "/etc/apache2/apache2.conf"
		files := map[string]string{
			root:                                 "Include /etc/apache2/mods-enabled/ssl.conf\nInclude /etc/apache2/sites-enabled/*\n",
			"/etc/apache2/mods-enabled/ssl.conf": "SSLProtocol all -SSLv3\n",
			"/etc/apache2/sites-enabled/a.conf":  "<VirtualHost *:443>\n" + string(tlsconf.ApacheSSLEngine) + " on\nSSLProtocol -all +TLSv1.3\n</VirtualHost>\n",
			"/etc/apache2/sites-enabled/b.conf":  "<VirtualHost *:8443>\n" + string(tlsconf.ApacheSSLEngine) + " on\n</VirtualHost>\n",
		}
		result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, files), root)
		if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
			t.Fatalf("included Apache vhost lost inherited module protocols: %+v", result.Target.Findings)
		}
	})
}

func TestTLSConfZeroTLSServingContextsAreUnchecked(t *testing.T) {
	cases := []struct {
		tool          catalog.ToolID
		path, content string
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "server { listen 80; return 301 https://x; ssl_protocols TLSv1.3; }"},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "<VirtualHost *:80>\nSSLProtocol -all +TLSv1.3\n</VirtualHost>"},
		{catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg", "frontend clear\n bind :80\n"},
	}
	for _, tc := range cases {
		result := tlsConfRun(tc.tool, newFixture(t, map[string]string{tc.path: tc.content}), tc.path)
		if result.Target == nil || hasTLSConfGrade(result.Target.Findings) || len(result.Unchecked) == 0 || result.Unchecked[0].Detail != "no TLS serving context" {
			t.Errorf("%s zero-TLS config was graded or not marked unchecked: %+v", tc.tool, result)
		}
	}
}

func TestTLSConfTreesWithoutServingContextsAreUnchecked(t *testing.T) {
	cases := []struct {
		tool          catalog.ToolID
		path, content string
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "http { ssl_protocols TLSv1.3; }"},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "SSLProtocol -all +TLSv1.3\n"},
		{catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg", "global\n ssl-default-bind-options ssl-min-ver TLSv1.3\n"},
	}
	for _, tc := range cases {
		f := newFixture(t, map[string]string{tc.path: tc.content})
		opt := testOptions(f, 1000)
		opt.Path = tc.path
		result := tlsConfRunOptions(tc.tool, opt)
		if result.Target == nil || hasTLSConfGrade(result.Target.Findings) || len(result.Unchecked) == 0 || result.Unchecked[0].Detail != "no TLS serving context" {
			t.Errorf("%s tree without serving context received grades: %+v", tc.tool, result)
		}
	}
}

func TestNginxConfCommandProtocolUsesLowestEnabled(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	content := "server { listen 443 ssl; ssl_conf_command " + string(tlsconf.NginxCommandProtocol) + " -ALL,TLSv1,TLSv1.3; }"
	result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{path: content}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("Protocol command lowest enabled version was ignored: %+v", result.Target.Findings)
	}
}

func TestTLSConfEvidenceFieldsMatchInFlatAndContextModes(t *testing.T) {
	flatPath := "/etc/nginx/nginx.conf"
	flatFixture := newFixture(t, map[string]string{flatPath: "server { listen 443 ssl; ssl_protocols ${PROTO}; }"})
	flatOptions := testOptions(flatFixture, 1000)
	flatOptions.Path = flatPath
	flat := tlsConfRunOptions(catalog.ToolNginxConfig, flatOptions)
	context := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{flatPath: "server { listen 443 ssl; ssl_protocols ${PROTO}; }\nserver { listen 8443 ssl; ssl_protocols TLSv1.3; }"}), flatPath)
	for _, result := range []Result{flat, context} {
		for _, finding := range result.Target.Findings {
			if finding.Reason != catalog.ReasonTLSConfValueUnresolved {
				continue
			}
			for _, key := range []catalog.EvidenceKey{catalog.EvidenceContextsGraded, catalog.EvidenceContextsWithheld, catalog.EvidenceContextsSkippedNonTLS, catalog.EvidenceOutsideRootCerts, catalog.EvidenceDimensions} {
				if _, ok := finding.Observed[string(key)]; !ok {
					t.Errorf("%s missing %s evidence: %+v", result.Target.Tool, key, finding.Observed)
				}
			}
		}
	}
	if len(context.Target.Findings) == 0 {
		t.Fatal("context fixture produced no findings")
	}
}

func TestTLSConfContextEvidenceAggregatesUniqueAffectedContexts(t *testing.T) {
	path := "/etc/apache2/apache2.conf"
	content := "<VirtualHost *:443>\n" + string(tlsconf.ApacheSSLEngine) + " on\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups ${GROUPS}\n</VirtualHost>\n<VirtualHost *:8443>\n" + string(tlsconf.ApacheSSLEngine) + " on\nSSLProtocol ${PROTO}\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>"
	result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, map[string]string{path: content}), path)
	count := 0
	for _, finding := range result.Target.Findings {
		if finding.Reason != catalog.ReasonTLSConfValueUnresolved {
			continue
		}
		count++
		if finding.Observed[string(catalog.EvidenceContextsGraded)] != 2 || finding.Observed[string(catalog.EvidenceContextsWithheld)] != 2 {
			t.Errorf("unresolved context counts were not unioned: %+v", finding.Observed)
		}
	}
	if count != 1 {
		t.Fatalf("value_unresolved rows=%d; want one aggregated row: %+v", count, result.Target.Findings)
	}
}

type deniedTLSConfigFile struct {
	fixture
	path string
}

func (d deniedTLSConfigFile) Open(p string, roots []string) (*os.File, string, discover.Reason, error) {
	if p == d.path {
		return nil, p, discover.ReasonRootRequired, os.ErrPermission
	}
	return d.fixture.Open(p, roots)
}
func (d deniedTLSConfigFile) Glob(pattern string, roots []string) discover.GlobResult {
	return d.fixture.Glob(pattern, roots)
}
func (d deniedTLSConfigFile) GlobWithBudget(pattern string, roots []string, budget discover.GlobWorkBudget) discover.GlobResult {
	return d.fixture.GlobWithBudget(pattern, roots, budget)
}

func TestBaseDHReadFailureWithholdsContextDHGrade(t *testing.T) {
	config, dh := "/etc/nginx/nginx.conf", "/etc/nginx/dhparams.pem"
	f := newFixture(t, map[string]string{config: "server { listen 443 ssl; ssl_dhparam " + dh + "; ssl_protocols TLSv1.3; }", dh: "unreadable fixture"})
	opt := testOptions(f, 1000)
	opt.Path = config
	opt.Files = deniedTLSConfigFile{fixture: f, path: dh}
	result := RunNginxConfig(context.Background(), opt)
	for _, finding := range result.Target.Findings {
		if finding.Reason != catalog.ReasonTLSConfValueUnresolved {
			continue
		}
		containsDH := false
		for _, dimension := range finding.Observed[string(catalog.EvidenceDimensions)].([]tlsconf.Dimension) {
			containsDH = containsDH || dimension == tlsconf.DimensionDHParam
		}
		if !containsDH {
			t.Fatalf("base DH failure was not propagated to context evidence: %+v", finding.Observed)
		}
		return
	}
	t.Fatalf("base DH read failure silently dropped from context grading: %+v", result.Target.Findings)
}

func TestApacheServerRootInheritedThroughNestedIncludesAndCertificates(t *testing.T) {
	root := "/etc/httpd/conf/httpd.conf"
	parent := "/etc/httpd/conf-enabled/parent.conf"
	child := "/etc/httpd/conf.d/site.conf"
	files := map[string]string{
		root:                  "ServerRoot /etc/httpd\nInclude conf-enabled/parent.conf\n",
		parent:                "Include conf.d/site.conf\n",
		child:                 "<VirtualHost *:443>\n" + string(tlsconf.ApacheSSLEngine) + " on\nSSLProtocol -all +TLSv1.3\nSSLCertificateFile site.pem\n</VirtualHost>\n",
		"/etc/httpd/site.pem": "opaque certificate fixture",
	}
	f := newFixture(t, files)
	opt := testOptions(f, 1000)
	opt.Path = root
	result := RunApacheConfig(context.Background(), opt)
	if result.Target == nil || len(result.Target.Errors) != 0 || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("nested ServerRoot include failed: %+v", result)
	}
	if len(result.CertificatePaths) != 1 || result.CertificatePaths[0] != "/etc/httpd/site.pem" {
		t.Fatalf("relative certificate path did not use inherited ServerRoot: %+v", result.CertificatePaths)
	}
}

func TestNonTLSServingContextsAreSkipped(t *testing.T) {
	cases := []struct {
		tool          catalog.ToolID
		path, content string
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "server { listen 80; return 301 https://x; }\nserver { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; }"},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "<VirtualHost *:80>\n</VirtualHost>\n<VirtualHost *:443>\n " + string(tlsconf.ApacheSSLEngine) + " on\n SSLProtocol -all +TLSv1.3\n SSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>"},
		{catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg", "frontend tls\n bind :80\n bind :443 ssl ssl-min-ver TLSv1.3 curves X25519MLKEM768:secp384r1\n"},
	}
	for _, tc := range cases {
		result := tlsConfRun(tc.tool, newFixture(t, map[string]string{tc.path: tc.content}), tc.path)
		if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsDefaultAssumed) {
			t.Errorf("%s non-TLS context affected TLS grade: %+v", tc.tool, result.Target.Findings)
		}
	}
}

func TestNginxNonGradingSSLDirectivesDoNotWithholdGrades(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	content := "server { listen 443 ssl; ssl_certificate /etc/nginx/site.crt; ssl_certificate_key /etc/nginx/site.key; ssl_session_cache shared:SSL:10m; ssl_prefer_server_ciphers on; ssl_ciphers HIGH; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; }"
	result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{path: content}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) || !tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) || tlsConfHas(result, catalog.ReasonTLSConfDirectiveUnparsed) {
		t.Fatalf("known nginx SSL directives withheld grades: %+v", result.Target.Findings)
	}
}

func TestApacheNonGradingSSLDirectivesDoNotWithholdGrades(t *testing.T) {
	path := "/etc/apache2/apache2.conf"
	content := "<VirtualHost *:443>\n" + string(tlsconf.ApacheSSLEngine) + " on\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n" + string(tlsconf.ApacheSSLCertificateKey) + " /etc/apache2/site.key\n" + string(tlsconf.ApacheSSLCipherSuite) + " HIGH\n" + string(tlsconf.ApacheSSLOptions) + " +StrictRequire\n</VirtualHost>\n"
	result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, map[string]string{path: content}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) || !tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) || tlsConfHas(result, catalog.ReasonTLSConfDirectiveUnparsed) {
		t.Fatalf("known Apache SSL directives withheld grades: %+v", result.Target.Findings)
	}
}

func TestOpenSSLNonGradingKeysAndRHEMLayout(t *testing.T) {
	path := "/etc/pki/tls/openssl.cnf"
	backend := "/usr/share/crypto-policies/DEFAULT/opensslcnf.config"
	backendData, err := os.ReadFile("../testdata/fixtures/rhel9/opensslcnf.config")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{path: "openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = crypto_policy\n[crypto_policy]\n.include = /etc/crypto-policies/back-ends/opensslcnf.config\n", backend: string(backendData)}
	f := newFixture(t, files)
	f.symlink(t, f.path(backend), catalog.ConfigRootOpenSSLBackend())
	result := tlsConfRun(catalog.ToolOpenSSLCNF, f, path)
	if result.Target == nil || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS12Allowed) || !tlsConfHas(result, catalog.ReasonTLSConfGroupsNoHybridListed) || tlsConfHas(result, catalog.ReasonTLSConfDirectiveUnparsed) {
		var findings []report.Finding
		if result.Target != nil {
			findings = result.Target.Findings
		}
		t.Fatalf("RHEL-style OpenSSL policy failed: %+v", findings)
	}
}

func TestOpenSSLIncludedFileInheritsCurrentSection(t *testing.T) {
	root, child := "/etc/ssl/openssl.cnf", "/etc/ssl/policy.cnf"
	files := map[string]string{root: "openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = policy\n[policy]\n.include = policy.cnf\n", child: "MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n"}
	result := tlsConfRun(catalog.ToolOpenSSLCNF, newFixture(t, files), root)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) || !tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) {
		t.Fatalf("included OpenSSL content lost active section: %+v", result.Target.Findings)
	}
}

func TestHAProxyCRTListWithholdsBindGrades(t *testing.T) {
	path := "/etc/haproxy/haproxy.cfg"
	content := "frontend tls\n bind :443 ssl " + string(tlsconf.HAProxyKeywordCRTList) + " /etc/haproxy/crt-list.txt\n"
	result := tlsConfRun(catalog.ToolHAProxyConfig, newFixture(t, map[string]string{path: content}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) || tlsConfHas(result, catalog.ReasonTLSConfGroupsDefaultAssumed) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsDefaultAssumed) {
		t.Fatalf("crt-list bind received affirmative default grades: %+v", result.Target.Findings)
	}
}

func TestNginxHashInURLDoesNotConsumeFollowingDirective(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	content := "server { listen 443 ssl; return 301 https://x/#a; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; }"
	result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{path: content}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("hash inside URL consumed following directive: %+v", result.Target.Findings)
	}
}

func TestStrongClassicalFallbackIsNotWeak(t *testing.T) {
	path := "/etc/ssl/openssl.cnf"
	result := tlsConfRun(catalog.ToolOpenSSLCNF, newFixture(t, map[string]string{path: opensslSystemDefault("Groups = SecP384r1MLKEM1024:secp384r1:secp521r1")}), path)
	if tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridWithWeak) {
		t.Fatalf("P-384/P-521 classical fallback misclassified: %+v", result.Target.Findings)
	}
}

func TestIdenticalContextsCollapseToOnePassRow(t *testing.T) {
	path := "/etc/apache2/apache2.conf"
	content := "SSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n<VirtualHost *:443>\n SSLProtocol -all +TLSv1.3\n SSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n<VirtualHost *:8443>\n SSLProtocol -all +TLSv1.3\n SSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n"
	result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, map[string]string{path: content}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) || !tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) {
		t.Fatalf("identical effective contexts did not collapse to passing rows: %+v", result.Target.Findings)
	}
	for _, finding := range result.Target.Findings {
		if finding.Observed[string(catalog.EvidenceContextsGraded)] != 2 {
			t.Errorf("identical contexts evidence count=%v; want 2", finding.Observed[string(catalog.EvidenceContextsGraded)])
		}
	}
}

func TestUnresolvedContextsWithholdPassButPreserveWorseGrade(t *testing.T) {
	path := "/etc/apache2/apache2.conf"
	passAndUnknown := "SSLProtocol -all +TLSv1.3\n<VirtualHost *:443>\n SSLProtocol -all +TLSv1.3\n</VirtualHost>\n<VirtualHost *:8443>\n SSLProtocol ${PROTO}\n</VirtualHost>\n"
	result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, map[string]string{path: passAndUnknown}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("unknown context allowed a pass: %+v", result.Target.Findings)
	}
	for _, finding := range result.Target.Findings {
		if finding.Reason == catalog.ReasonTLSConfValueUnresolved && (finding.Observed[string(catalog.EvidenceContextsGraded)] != 1 || finding.Observed[string(catalog.EvidenceContextsWithheld)] != 1) {
			t.Errorf("unknown-context evidence counts=%v", finding.Observed)
		}
	}
	failAndUnknown := "<VirtualHost *:443>\n SSLProtocol all\n</VirtualHost>\n<VirtualHost *:8443>\n SSLProtocol ${PROTO}\n</VirtualHost>\n"
	result = tlsConfRun(catalog.ToolApacheConfig, newFixture(t, map[string]string{path: failAndUnknown}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) || !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) {
		t.Fatalf("worse resolvable context was suppressed by unknown context: %+v", result.Target.Findings)
	}
	unparsed := "http {\n server { ssl_protocols TLSv1; }\n server { ssl_unknown_setting value; }\n}"
	result = tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{"/etc/nginx/nginx.conf": unparsed}), "/etc/nginx/nginx.conf")
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) || !tlsConfHas(result, catalog.ReasonTLSConfDirectiveUnparsed) {
		t.Fatalf("worse context was suppressed by an unparsed TLS directive: %+v", result.Target.Findings)
	}
}

func TestContextTreeAvoidsProjectedExpansionCap(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	var content strings.Builder
	content.WriteString(strings.Repeat("ssl_protocols TLSv1.3;\n", 300))
	content.WriteString("http {\n")
	for i := 0; i < 50; i++ {
		content.WriteString("server { listen 443 ssl; }\n")
	}
	content.WriteString("}\n")
	result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{path: content.String()}), path)
	if result.Target == nil || len(result.Target.Errors) != 0 || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("linear context tree rejected bounded input: result=%+v", result.Target)
	}
}

func TestProfileSpecificContextTieBreak(t *testing.T) {
	path := "/etc/apache2/apache2.conf"
	content := "<VirtualHost *:443>\n SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519\n</VirtualHost>\n<VirtualHost *:8443>\n SSLOpenSSLConfCmd Groups X25519\n</VirtualHost>\n"
	f := newFixture(t, map[string]string{path: content})
	pragmatic := tlsConfRunProfile(catalog.ToolApacheConfig, f, path, catalog.Pragmatic)
	if !tlsConfHas(pragmatic, catalog.ReasonTLSConfGroupsNoHybridListed) {
		t.Fatalf("pragmatic profile tie/rank selected wrong row: %+v", pragmatic.Target.Findings)
	}
	cnsa := tlsConfRunProfile(catalog.ToolApacheConfig, f, path, catalog.CNSA)
	if !tlsConfHas(cnsa, catalog.ReasonTLSConfGroupsHybridWithWeak) {
		t.Fatalf("CNSA profile tie-break did not follow declaration order: %+v", cnsa.Target.Findings)
	}
}

func TestNginxContextTreeGradesAllBoundedContexts(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	var content strings.Builder
	content.WriteString(strings.Repeat("ssl_protocols TLSv1.3;\n", 300))
	content.WriteString("http {\n")
	for i := 0; i < 50; i++ {
		content.WriteString("server { listen 443 ssl; }\n")
	}
	content.WriteString("}\n")
	result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{path: content.String()}), path)
	if result.Target == nil || len(result.Target.Errors) != 0 || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("linear context tree failed to grade: %+v", result.Target)
	}
}

func TestTLSConfDefaultsAndWithheldValues(t *testing.T) {
	for _, tc := range []struct {
		content string
		want    catalog.Reason
	}{{"# no directives\n", catalog.ReasonTLSConfGroupsDefaultAssumed}, {"ssl_ecdh_curve ${GROUPS};\n", catalog.ReasonTLSConfValueUnresolved}} {
		f := newFixture(t, map[string]string{"/etc/nginx/nginx.conf": tc.content})
		result := tlsConfRun(catalog.ToolNginxConfig, f, "/etc/nginx/nginx.conf")
		if !tlsConfHas(result, tc.want) {
			t.Errorf("content %q: missing %s", tc.content, tc.want)
		}
		if tc.want == catalog.ReasonTLSConfValueUnresolved && (tlsConfHas(result, catalog.ReasonTLSConfGroupsDefaultAssumed) || tlsConfHas(result, catalog.ReasonTLSConfGroupsNoHybridListed)) {
			t.Errorf("unresolved value received a group grade: %+v", result.Target.Findings)
		}
	}
	f := newFixture(t, map[string]string{"/etc/nginx/nginx.conf": "ssl_ecdh_curve X25519MLKEM768:unknown-group;\n"})
	result := tlsConfRun(catalog.ToolNginxConfig, f, "/etc/nginx/nginx.conf")
	if !tlsConfHas(result, catalog.ReasonTLSConfGroupsUnknownName) || tlsConfHas(result, catalog.ReasonTLSConfGroupsNoHybridListed) {
		t.Fatalf("unknown group handling: %+v", result.Target.Findings)
	}
}

func TestTLSConfDefaultUnknownAndTLS10Matrix(t *testing.T) {
	cases := []struct {
		tool                      catalog.ToolID
		path, empty, weak, legacy string
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "# no directives\n", "ssl_ecdh_curve X25519MLKEM768:X25519;\n", "ssl_protocols TLSv1;\n"},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "# no directives\n", "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519\n", "SSLProtocol TLSv1.0\n"},
		{catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg", "# no directives\n", "ssl-default-bind-curves X25519MLKEM768:X25519\n", "frontend tls\n bind :443 ssl ssl-min-ver TLSv1.0\n"},
		{catalog.ToolOpenSSLCNF, "/etc/ssl/openssl.cnf", "# no directives\n", opensslSystemDefault("Groups = X25519MLKEM768:X25519\n"), opensslSystemDefault("MinProtocol = TLSv1.0\n")},
	}
	for _, tc := range cases {
		t.Run(string(tc.tool), func(t *testing.T) {
			f := newFixture(t, map[string]string{tc.path: tc.empty})
			defaultResult := tlsConfRun(tc.tool, f, tc.path)
			if !tlsConfHas(defaultResult, catalog.ReasonTLSConfGroupsDefaultAssumed) || !tlsConfHas(defaultResult, catalog.ReasonTLSConfProtocolsDefaultAssumed) {
				t.Fatalf("default evidence missing: %+v", defaultResult.Target.Findings)
			}
			f = newFixture(t, map[string]string{tc.path: tc.weak})
			weakResult := tlsConfRun(tc.tool, f, tc.path)
			if !tlsConfHas(weakResult, catalog.ReasonTLSConfGroupsHybridWithWeak) {
				t.Fatalf("X25519 hybrid combination not flagged: %+v", weakResult.Target.Findings)
			}
			f = newFixture(t, map[string]string{tc.path: tc.legacy})
			legacyResult := tlsConfRun(tc.tool, f, tc.path)
			if !tlsConfHas(legacyResult, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) {
				t.Fatalf("TLS 1.0 not flagged: %+v", legacyResult.Target.Findings)
			}
		})
	}
}

func TestTLSConfUnresolvedGroupValuesAcrossTools(t *testing.T) {
	cases := []struct {
		tool          catalog.ToolID
		path, content string
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "ssl_ecdh_curve ${VAR};"},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "SSLOpenSSLConfCmd Groups ${VAR}"},
		{catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg", "ssl-default-bind-curves ${VAR}"},
		{catalog.ToolOpenSSLCNF, "/etc/ssl/openssl.cnf", opensslSystemDefault("Groups = ${VAR}")},
	}
	for _, tc := range cases {
		f := newFixture(t, map[string]string{tc.path: tc.content})
		result := tlsConfRun(tc.tool, f, tc.path)
		if !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) || tlsConfHas(result, catalog.ReasonTLSConfGroupsDefaultAssumed) || tlsConfHas(result, catalog.ReasonTLSConfGroupsNoHybridListed) {
			t.Errorf("%s unresolved value was graded: %+v", tc.tool, result)
		}
	}
}

func TestTLSConfUnknownGroupNamesAcrossTools(t *testing.T) {
	cases := []struct {
		tool          catalog.ToolID
		path, content string
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "ssl_ecdh_curve unrecognized-group;"},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "SSLOpenSSLConfCmd Groups unrecognized-group"},
		{catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg", "ssl-default-bind-curves unrecognized-group"},
		{catalog.ToolOpenSSLCNF, "/etc/ssl/openssl.cnf", opensslSystemDefault("Groups = unrecognized-group")},
	}
	for _, tc := range cases {
		f := newFixture(t, map[string]string{tc.path: tc.content})
		result := tlsConfRun(tc.tool, f, tc.path)
		if !tlsConfHas(result, catalog.ReasonTLSConfGroupsUnknownName) || tlsConfHas(result, catalog.ReasonTLSConfGroupsNoHybridListed) {
			t.Errorf("%s unknown group was guessed: %+v", tc.tool, result)
		}
	}
}

func TestTLSConfPartialIncludesWithholdGrades(t *testing.T) {
	cases := []struct {
		tool  catalog.ToolID
		root  string
		files map[string]string
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", map[string]string{"/etc/nginx/nginx.conf": "include /etc/nginx/conf.d/1.conf;\n"}},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", map[string]string{"/etc/apache2/apache2.conf": "Include /etc/apache2/conf-enabled/1.conf\n"}},
		{catalog.ToolOpenSSLCNF, "/etc/ssl/openssl.cnf", map[string]string{"/etc/ssl/openssl.cnf": "openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = policy\n.include /etc/ssl/conf.d/1.cnf\n"}},
	}
	for _, tc := range cases {
		var dir string
		switch tc.tool {
		case catalog.ToolNginxConfig:
			dir = "/etc/nginx/conf.d/"
		case catalog.ToolApacheConfig:
			dir = "/etc/apache2/conf-enabled/"
		default:
			dir = "/etc/ssl/conf.d/"
		}
		for i := 1; i <= 5; i++ {
			next := dir + itoa(i+1)
			body := "# included data\n"
			if i < 5 {
				if tc.tool == catalog.ToolOpenSSLCNF {
					body = ".include " + next + "\n"
				} else if tc.tool == catalog.ToolApacheConfig {
					body = "Include " + next + "\n"
				} else {
					body = "include " + next + ";\n"
				}
			} else if tc.tool == catalog.ToolOpenSSLCNF {
				body = "[policy]\nMinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n"
			}
			tc.files[dir+itoa(i)+map[catalog.ToolID]string{catalog.ToolNginxConfig: ".conf", catalog.ToolApacheConfig: ".conf", catalog.ToolOpenSSLCNF: ".cnf"}[tc.tool]] = body
		}
		f := newFixture(t, tc.files)
		result := tlsConfRun(tc.tool, f, tc.root)
		if result.Target == nil || !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) || tlsConfHas(result, catalog.ReasonTLSConfGroupsDefaultAssumed) || tlsConfHas(result, catalog.ReasonTLSConfGroupsNoHybridListed) {
			t.Errorf("%s depth cap did not withhold grades: %+v", tc.tool, result)
		}
	}
}

func TestApacheOptionalMissingIncludeIsComplete(t *testing.T) {
	f := newFixture(t, map[string]string{"/etc/apache2/apache2.conf": "IncludeOptional /etc/apache2/conf-enabled/absent.conf\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n"})
	result := tlsConfRun(catalog.ToolApacheConfig, f, "/etc/apache2/apache2.conf")
	if result.Target == nil || len(result.Target.Errors) != 0 || !tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("optional include affected grades: %+v", result)
	}
}

func TestNginxEmptyWildcardIncludeIsComplete(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	content := "include /etc/nginx/conf.d/*.conf;\nssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n"
	result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{path: content}), path)
	if result.Target == nil || len(result.Target.Errors) != 0 || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("empty NGINX wildcard include was treated as incomplete: %+v", result)
	}
}

func TestApacheRequiredWildcardIncludeWithNoMatchesIsError(t *testing.T) {
	path := "/etc/apache2/apache2.conf"
	content := "Include /etc/apache2/conf-enabled/*.conf\nSSLProtocol -all +TLSv1.3\n"
	result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, map[string]string{path: content}), path)
	if result.Target == nil || len(result.Target.Errors) == 0 || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("empty required Apache wildcard include did not withhold grades: %+v", result)
	}
}

func TestRelativeIncludeBases(t *testing.T) {
	cases := []struct {
		tool  catalog.ToolID
		root  string
		main  string
		child string
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "http {\n server {\n include conf.d/site.conf;\n }\n}", "/etc/nginx/conf.d/site.conf"},
		{catalog.ToolApacheConfig, "/etc/httpd/conf/httpd.conf", "Include conf.d/ssl.conf\n", "/etc/httpd/conf.d/ssl.conf"},
	}
	for _, tc := range cases {
		main := tc.main
		if tc.tool == catalog.ToolApacheConfig {
			main = "ServerRoot /etc/httpd\n" + main
		}
		files := map[string]string{tc.root: main, tc.child: "SSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n"}
		if tc.tool == catalog.ToolNginxConfig {
			files[tc.child] = "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:secp384r1;\n"
		}
		result := tlsConfRun(tc.tool, newFixture(t, files), tc.root)
		if result.Target == nil || len(result.Target.Errors) != 0 || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
			t.Errorf("%s relative include base failed: %+v", tc.tool, result)
		}
	}
}

func TestHAProxyCRTBasesResolveCertificateReferences(t *testing.T) {
	config := "/etc/haproxy/haproxy.cfg"
	cert := "/etc/haproxy/certs/site.pem"
	content := "global\n crt-base /etc/haproxy/certs\nfrontend tls\n bind :443 ssl crt site.pem curves X25519MLKEM768:secp384r1\n"
	f := newFixture(t, map[string]string{config: content, cert: "opaque certificate fixture"})
	opt := testOptions(f, 1000)
	opt.Path = config
	opt.AllowRoots = []string{"/etc/haproxy"}
	opt.OpenDir = func(p string, roots []string) (*os.File, []discover.ChainStat, discover.Reason, error) {
		return discover.OpenDirChainUnderRoots(f.base+p, f.roots(roots))
	}
	result := RunHAProxyConfig(context.Background(), opt)
	if len(result.CertificatePaths) != 1 || result.CertificatePaths[0] != cert {
		t.Fatalf("crt-base did not resolve the reference: %+v", result.CertificatePaths)
	}
}

func TestOpenSSLRelativeIncludeUsesIncludingDirectory(t *testing.T) {
	root := "/etc/ssl/openssl.cnf"
	child := "/etc/ssl/conf.d/policy.cnf"
	files := map[string]string{
		root:  "openssl_conf = init\n[init]\nssl_conf = tls\n[tls]\nsystem_default = policy\n[policy]\n.include = conf.d/policy.cnf\n",
		child: "TLS.MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n",
	}
	result := tlsConfRun(catalog.ToolOpenSSLCNF, newFixture(t, files), root)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) || !tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) {
		t.Fatalf("relative OpenSSL include was not resolved from its including file: %+v", result.Target.Findings)
	}
}

func TestIncludedMalformedConfigurationsAreParseErrors(t *testing.T) {
	root := "/etc/nginx/nginx.conf"
	child := "/etc/nginx/conf.d/child.conf"
	cases := []struct {
		name string
		data string
	}{
		{"invalid UTF-8", string([]byte{0xff})},
		{"NUL", string([]byte{'#', 0, '\n'})},
		{"line limit", strings.Repeat("# child\n", 10001)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{root: "include " + child + ";\n", child: tc.data}), root)
			if result.Target == nil || len(result.Target.Errors) == 0 || result.Target.Errors[0].Code != codes.CodeParseError || hasTLSConfGrade(result.Target.Findings) {
				t.Fatalf("included malformed input was not a parse_error with grades withheld: errors=%+v findings=%+v", result.Target.Errors, result.Target.Findings)
			}
		})
	}
	t.Run("aggregate byte budget", func(t *testing.T) {
		large := strings.Repeat(strings.Repeat("#", 60000)+"\n", 9)
		result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{root: "include " + child + ";\n" + large, child: large}), root)
		if result.Target == nil || len(result.Target.Errors) == 0 || result.Target.Errors[0].Code != codes.CodeParseError || hasTLSConfGrade(result.Target.Findings) {
			t.Fatalf("included byte budget hit was not surfaced: errors=%+v findings=%+v", result.Target.Errors, result.Target.Findings)
		}
	})
}

func TestDebianApacheTreeFitsShared128FileBudget(t *testing.T) {
	files := map[string]string{
		"/etc/apache2/apache2.conf":                   "IncludeOptional /etc/apache2/mods-enabled/*.load\nIncludeOptional /etc/apache2/mods-enabled/*.conf\nIncludeOptional /etc/apache2/conf-enabled/*.conf\nIncludeOptional /etc/apache2/sites-enabled/*\nIncludeOptional /etc/apache2/ports.conf\n",
		"/etc/apache2/ports.conf":                     "Listen 443\n",
		"/etc/apache2/sites-enabled/000-default.conf": "<VirtualHost *:443>\n</VirtualHost>\n",
	}
	for i := 0; i < 30; i++ {
		files["/etc/apache2/mods-enabled/mod"+itoa(i)+".load"] = "# module load fixture\n"
	}
	for i := 0; i < 10; i++ {
		files["/etc/apache2/conf-enabled/conf"+itoa(i)+".conf"] = "# enabled configuration fixture\n"
	}
	result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, files), "/etc/apache2/apache2.conf")
	if result.Target == nil || len(result.Target.Errors) != 0 {
		t.Fatalf("stock-sized Apache tree did not fit the file budget: %+v", result)
	}
}

func TestHAProxyDHParamFileIsGraded(t *testing.T) {
	prime := new(big.Int).Lsh(big.NewInt(1), 2047)
	prime.Add(prime, big.NewInt(1))
	der, err := asn1.Marshal(struct {
		Prime     *big.Int
		Generator *big.Int
	}{prime, big.NewInt(2)})
	if err != nil {
		t.Fatal(err)
	}
	config := "/etc/haproxy/haproxy.cfg"
	dh := "/etc/haproxy/dhparams.pem"
	files := map[string]string{config: "global\n ssl-dh-param-file " + dh + "\n", dh: string(pem.EncodeToMemory(&pem.Block{Type: "DH PARAMETERS", Bytes: der}))}
	result := tlsConfRun(catalog.ToolHAProxyConfig, newFixture(t, files), config)
	if result.Target == nil || !tlsConfHas(result, catalog.ReasonTLSConfDHParamBelow3072) {
		t.Fatalf("HAProxy ssl-dh-param-file was not graded: %+v", result)
	}
}

func TestUnrelatedTLSConfCommandsDoNotWithholdGrades(t *testing.T) {
	cases := []struct {
		tool    catalog.ToolID
		path    string
		content string
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "server { ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256; }"},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "SSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\nSSLOpenSSLConfCmd Options no_tlsv1_3\n"},
	}
	for _, tc := range cases {
		result := tlsConfRun(tc.tool, newFixture(t, map[string]string{tc.path: tc.content}), tc.path)
		if !tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) || tlsConfHas(result, catalog.ReasonTLSConfDirectiveUnparsed) || tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) {
			t.Errorf("%s unrelated conf command affected grades: %+v", tc.tool, result.Target.Findings)
		}
	}
}

func TestRound5ConfCommandsMergeBySoftware(t *testing.T) {
	nginx := "http { ssl_conf_command Groups X25519MLKEM768:secp384r1; server { listen 443 ssl; ssl_ecdh_curve X25519; } }"
	nginxResult := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{"/etc/nginx/nginx.conf": nginx}), "/etc/nginx/nginx.conf")
	if !tlsConfHas(nginxResult, catalog.ReasonTLSConfGroupsHybridP384Only) {
		t.Fatalf("inherited nginx command did not apply after server native value: %+v", nginxResult.Target.Findings)
	}
	nginxReplace := "http { ssl_conf_command Groups X25519MLKEM768:secp384r1; server { listen 443 ssl; ssl_conf_command MinProtocol TLSv1.2; } }"
	nginxResult = tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{"/etc/nginx/nginx.conf": nginxReplace}), "/etc/nginx/nginx.conf")
	if !tlsConfHas(nginxResult, catalog.ReasonTLSConfGroupsDefaultAssumed) {
		t.Fatalf("nginx child command list did not replace inherited list: %+v", nginxResult.Target.Findings)
	}
	apache := "SSLOpenSSLConfCmd MinProtocol TLSv1\n<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n"
	apacheResult := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, map[string]string{"/etc/apache2/apache2.conf": apache}), "/etc/apache2/apache2.conf")
	if !tlsConfHas(apacheResult, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) {
		t.Fatalf("Apache main command did not append and override vhost native protocol: %+v", apacheResult.Target.Findings)
	}
}

func TestRound5ECDHParametersWithholdsGroupsAndVerdict(t *testing.T) {
	content := "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\nSSLOpenSSLConfCmd ECDHParameters prime256v1\n</VirtualHost>\n"
	result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, map[string]string{"/etc/apache2/apache2.conf": content}), "/etc/apache2/apache2.conf")
	if !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) || result.Target == nil || result.Target.Verdict != catalog.Error {
		t.Fatalf("ECDHParameters was not withheld: %+v", result.Target)
	}
}

func TestRound5ApacheConditionalWrappersAreTransparentAndOffOverrides(t *testing.T) {
	content := "<IfModule mod_ssl.c>\nSSLProtocol all\n</IfModule>\n<VirtualHost *:443>\n<IfModule mod_ssl.c>\nSSLEngine on\n</IfModule>\n</VirtualHost>\n<VirtualHost *:8443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n<IfModule mod_ssl.c>\nSSLEngine off\n</IfModule>\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n"
	result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, map[string]string{"/etc/apache2/apache2.conf": content}), "/etc/apache2/apache2.conf")
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) {
		t.Fatalf("conditional Apache weak TLS context disappeared: %+v", result.Target.Findings)
	}
	if got := result.Target.Findings; len(got) == 0 {
		t.Fatal("no Apache context findings")
	}
}

func TestRound5ApacheDirectoryTLSDirectiveWithholdsContext(t *testing.T) {
	content := "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n<Directory /srv/www>\nSSLProtocol all\n</Directory>\n</VirtualHost>\n"
	result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, map[string]string{"/etc/apache2/apache2.conf": content}), "/etc/apache2/apache2.conf")
	if result.Target == nil || result.Target.Verdict != catalog.Error || !tlsConfHas(result, catalog.ReasonTLSConfDirectiveUnparsed) {
		t.Fatalf("invalid Directory TLS directive did not withhold vhost: %+v", result.Target)
	}
}

func TestRound5OpenSSLIncludeOrderIsTextual(t *testing.T) {
	root := "/etc/ssl/openssl.cnf"
	strong := "/etc/ssl/strong.cnf"
	weak := "MinProtocol = TLSv1.0\nGroups = X25519\n"
	strongBody := "MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n"
	for _, tc := range []struct {
		name, body string
		want       catalog.Reason
	}{
		{"include then weak", ".include " + strong + "\nMinProtocol = TLSv1.0\nGroups = X25519\n", catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed},
		{"weak then include", "MinProtocol = TLSv1.0\nGroups = X25519\n.include " + strong + "\n", catalog.ReasonTLSConfProtocolsTLS13Only},
	} {
		main := opensslSystemDefault(tc.body)
		f := newFixture(t, map[string]string{root: main, strong: strongBody, "/etc/ssl/weak.cnf": weak})
		result := tlsConfRun(catalog.ToolOpenSSLCNF, f, root)
		if !tlsConfHas(result, tc.want) {
			t.Errorf("%s: missing %s: %+v", tc.name, tc.want, result.Target.Findings)
		}
	}
}

func TestHAProxyNoTLSv10UsesLowestStillEnabledVersion(t *testing.T) {
	path := "/etc/haproxy/haproxy.cfg"
	result := tlsConfRun(catalog.ToolHAProxyConfig, newFixture(t, map[string]string{path: "frontend tls\n bind :443 ssl no-tlsv10\n"}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS12Allowed) {
		t.Fatalf("no-tlsv10 did not preserve TLS 1.1 as the lowest enabled version: %+v", result.Target.Findings)
	}
}

func TestHAProxyLargeCertificateDirectoryTruncatesHandoffOnly(t *testing.T) {
	files := map[string]string{"/etc/haproxy/haproxy.cfg": "frontend tls\n bind :443 ssl crt /etc/haproxy/certs curves X25519MLKEM768:secp384r1\n"}
	for i := 0; i < 33; i++ {
		files["/etc/haproxy/certs/cert"+itoa(i)+catalog.CertificateExtPEM()] = "opaque fixture"
	}
	f := newFixture(t, files)
	opt := testOptions(f, 1000)
	opt.Path = "/etc/haproxy/haproxy.cfg"
	opt.AllowRoots = []string{"/etc/haproxy"}
	opt.OpenDir = func(p string, roots []string) (*os.File, []discover.ChainStat, discover.Reason, error) {
		return discover.OpenDirChainUnderRoots(f.base+p, f.roots(roots))
	}
	result := RunHAProxyConfig(context.Background(), opt)
	if !tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) || len(result.Target.Errors) != 0 {
		t.Fatalf("certificate directory cap withheld TLS grades: %+v", result)
	}
	if len(result.Unchecked) == 0 || result.Unchecked[0].Reason != report.UncheckedTruncated {
		t.Fatalf("certificate directory cap did not surface truncation: unchecked=%+v certpaths=%+v", result.Unchecked, result.CertificatePaths)
	}
}

func TestHAProxyCertificateDirectoryListingDoesNotConsumeFileBudget(t *testing.T) {
	dir := "/etc/haproxy/certs"
	files := map[string]string{}
	for i := 0; i < 33; i++ {
		files[dir+"/cert"+itoa(i)+catalog.CertificateExtPEM()] = "opaque fixture"
	}
	f := newFixture(t, files)
	opt := testOptions(f, 1000)
	opt.OpenDir = func(p string, roots []string) (*os.File, []discover.ChainStat, discover.Reason, error) {
		return discover.OpenDirChainUnderRoots(f.base+p, f.roots(roots))
	}
	a := newAuditor(opt, catalog.ToolHAProxyConfig)
	budget := configBudget{files: 127}
	if _, complete := listHAProxyCertificateDirectory(a, dir, &budget); !complete || budget.files != 127 {
		t.Fatalf("directory listing changed file budget or failed: complete=%v files=%d", complete, budget.files)
	}
}

func TestOutsideCertificateReferencesAreCountedWithoutReading(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	content := "server { ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; ssl_certificate /home/private/site.crt; }"
	result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{path: content}), path)
	if result.CertificatesOutside != 1 || len(result.CertificatePaths) != 0 {
		t.Fatalf("outside-root certificate reference was queued or not counted: %+v", result)
	}
	for _, finding := range result.Target.Findings {
		if finding.Observed[string(catalog.EvidenceOutsideRootCerts)] != 1 || strings.Contains(finding.DocURL, "/home/private") {
			t.Fatalf("outside-root evidence leaked path or omitted count: %+v", finding.Observed)
		}
	}
}

func TestTLSConfRejectsOversizeAndMalformedBytes(t *testing.T) {
	cases := []struct {
		name string
		data string
	}{{"oversize", strings.Repeat("#", 2<<20)}, {"invalid UTF-8", string([]byte{0xff})}, {"nul", string([]byte{'#', 0, '\n'})}}
	tools := []struct {
		tool catalog.ToolID
		path string
	}{{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf"}, {catalog.ToolApacheConfig, "/etc/apache2/apache2.conf"}, {catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg"}, {catalog.ToolOpenSSLCNF, "/etc/ssl/openssl.cnf"}}
	for _, tool := range tools {
		for _, tc := range cases {
			t.Run(string(tool.tool)+"/"+tc.name, func(t *testing.T) {
				f := newFixture(t, map[string]string{tool.path: tc.data})
				result := tlsConfRun(tool.tool, f, tool.path)
				if result.Target == nil || len(result.Target.Errors) == 0 || len(result.Target.Findings) != 0 {
					t.Fatalf("malformed config was graded: %+v", result)
				}
			})
		}
	}
}

func TestTLSConfSymlinkIncludeAndNoErrorTargetForRootRequired(t *testing.T) {
	includeCases := []struct {
		tool          catalog.ToolID
		root, include string
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "include /etc/nginx/conf.d/secret.conf;\n"},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "Include /etc/apache2/conf-enabled/secret.conf\n"},
		{catalog.ToolOpenSSLCNF, "/etc/ssl/openssl.cnf", ".include /etc/ssl/conf.d/secret.cnf\n"},
	}
	for _, tc := range includeCases {
		f := newFixture(t, map[string]string{tc.root: tc.include})
		var link string
		switch tc.tool {
		case catalog.ToolNginxConfig:
			link = "/etc/nginx/conf.d/secret.conf"
		case catalog.ToolApacheConfig:
			link = "/etc/apache2/conf-enabled/secret.conf"
		default:
			link = "/etc/ssl/conf.d/secret.cnf"
		}
		f.symlink(t, "/root/private.conf", link)
		result := tlsConfRun(tc.tool, f, tc.root)
		if result.Target == nil || !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) {
			t.Fatalf("%s symlink include not surfaced: %+v", tc.tool, result)
		}
		for _, finding := range result.Target.Findings {
			if strings.Contains(finding.DocURL, "private.conf") {
				t.Fatal("include path leaked")
			}
		}
	}

	rootCases := []struct {
		tool catalog.ToolID
		path string
	}{{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf"}, {catalog.ToolApacheConfig, "/etc/apache2/apache2.conf"}, {catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg"}, {catalog.ToolOpenSSLCNF, "/etc/ssl/openssl.cnf"}}
	for _, tc := range rootCases {
		denied := newFixture(t, nil)
		denied.write(t, tc.path, "", 0o000)
		access := rootRequiredFiles{fixture: denied, path: tc.path}
		opt := testOptions(denied, 1000)
		opt.Files = access
		opt.Path = tc.path
		opt.OpenDir = func(path string, roots []string) (*os.File, []discover.ChainStat, discover.Reason, error) {
			return discover.OpenDirChainUnderRoots(denied.base+path, denied.roots(roots))
		}
		unchecked := tlsConfRunOptions(tc.tool, opt)
		if unchecked.Target != nil || len(unchecked.Unchecked) != 1 || unchecked.Unchecked[0].Reason != report.UncheckedRootRequired {
			t.Errorf("%s root-required file synthesized a target: %+v", tc.tool, unchecked)
		}
	}
}

type rootRequiredFiles struct {
	fixture
	path string
}

func (f rootRequiredFiles) Open(p string, roots []string) (*os.File, string, discover.Reason, error) {
	if p == f.path {
		return nil, "", discover.ReasonRootRequired, nil
	}
	return f.fixture.Open(p, roots)
}

func TestTLSConfNoDirectiveValueInAnyReportFormat(t *testing.T) {
	sentinel := "tlsconf-value-sentinel-7a4b"
	cases := []struct {
		tool         catalog.ToolID
		path, config string
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "ssl_certificate /etc/nginx/" + sentinel + "; # " + sentinel + "\nssl_ecdh_curve ${" + sentinel + "};\n"},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "SSLCertificateFile /etc/apache2/" + sentinel + " # " + sentinel + "\nSSLOpenSSLConfCmd Groups ${" + sentinel + "}\n"},
		{catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg", "frontend tls\n bind :443 ssl crt /etc/haproxy/" + sentinel + " curves ${" + sentinel + "}\n# " + sentinel},
		{catalog.ToolOpenSSLCNF, "/etc/ssl/openssl.cnf", opensslSystemDefault("Groups = ${" + sentinel + "}\nCipherString = " + sentinel + "\n; " + sentinel)},
	}
	for _, tc := range cases {
		f := newFixture(t, map[string]string{tc.path: tc.config})
		result := tlsConfRun(tc.tool, f, tc.path)
		if result.Target == nil {
			t.Fatalf("%s target missing", tc.tool)
		}
		if leaks(renderAll(t, result), sentinel) {
			t.Fatalf("%s directive value leaked into a report format", tc.tool)
		}
	}
}

func TestConfigCertificateReferencesUseExistingX509Audit(t *testing.T) {
	signer, pub := newKey(t, keyP384)
	certificate, _ := certPEM(t, signer, pub, nil, nil)
	cases := []struct {
		tool                         catalog.ToolID
		configPath, certPath, config string
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "/etc/nginx/site.pem", "ssl_certificate /etc/nginx/site.pem;\n"},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "/etc/apache2/site.pem", "SSLCertificateFile /etc/apache2/site.pem\n"},
		{catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg", "/etc/haproxy/site.pem", "frontend tls\n bind :443 ssl crt /etc/haproxy/site.pem\n"},
	}
	for _, tc := range cases {
		t.Run(string(tc.tool), func(t *testing.T) {
			f := newFixture(t, map[string]string{tc.configPath: tc.config, tc.certPath: string(certificate)})
			configResult := tlsConfRun(tc.tool, f, tc.configPath)
			if configResult.Target == nil {
				t.Fatal("configuration target missing")
			}
			for _, finding := range configResult.Target.Findings {
				if finding.Check == catalog.CheckTLSCertificate {
					t.Fatalf("tlsconf emitted a new certificate row: %+v", finding)
				}
			}
			opts := testOptions(f, 1000)
			opts.Path = tc.certPath
			opts.AllowRoots = []string{path.Dir(tc.certPath)}
			x509Result := RunX509File(context.Background(), opts)
			if x509Result.Target == nil || !targetHas(x509Result.Target, catalog.ReasonTLSCertificateKeyP384) {
				t.Fatalf("existing x509-file audit did not grade the referenced certificate: %+v", x509Result)
			}
		})
	}
}

func targetHas(target *report.Target, reason catalog.Reason) bool {
	if target == nil {
		return false
	}
	for _, finding := range target.Findings {
		if finding.Reason == reason {
			return true
		}
	}
	return false
}

func TestHAProxyCertificateDirectoryUsesVerifiedHandle(t *testing.T) {
	f := newFixture(t, map[string]string{"/etc/haproxy/haproxy.cfg": "frontend tls\n bind :443 ssl crt /etc/haproxy/certs curves X25519MLKEM768:secp384r1\n", "/etc/haproxy/certs/site.pem": "opaque certificate fixture"})
	result := tlsConfRun(catalog.ToolHAProxyConfig, f, "/etc/haproxy/haproxy.cfg")
	if result.Target == nil || !tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) {
		t.Fatalf("directory-backed cert setting parse failed: %+v", result)
	}
	if strings.Contains(string(renderAll(t, result)[0]), "/etc/haproxy/certs") {
		t.Fatal("certificate path leaked into report")
	}
}

func TestTLSConfDHParameterSizes(t *testing.T) {
	params, err := asn1.Marshal(struct {
		Prime     *big.Int
		Generator *big.Int
	}{big.NewInt(23), big.NewInt(2)})
	if err != nil {
		t.Fatal(err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "DH PARAMETERS", Bytes: params})
	f := newFixture(t, map[string]string{"/etc/nginx/nginx.conf": "ssl_dhparam /etc/nginx/dh.pem;\n", "/etc/nginx/dh.pem": string(encoded)})
	result := tlsConfRun(catalog.ToolNginxConfig, f, "/etc/nginx/nginx.conf")
	if result.Target == nil || !tlsConfHas(result, catalog.ReasonTLSConfDHParamBelow3072) {
		t.Fatalf("DH parameters not graded: %+v", result)
	}
}

func TestTLSConfDHParameterAtLeast3072Bits(t *testing.T) {
	prime := new(big.Int).Lsh(big.NewInt(1), 3071)
	prime.Add(prime, big.NewInt(1))
	params, err := asn1.Marshal(struct {
		Prime     *big.Int
		Generator *big.Int
	}{prime, big.NewInt(2)})
	if err != nil {
		t.Fatal(err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "DH PARAMETERS", Bytes: params})
	f := newFixture(t, map[string]string{"/etc/nginx/nginx.conf": "ssl_dhparam /etc/nginx/dh.pem;\n", "/etc/nginx/dh.pem": string(encoded)})
	result := tlsConfRun(catalog.ToolNginxConfig, f, "/etc/nginx/nginx.conf")
	if !tlsConfHas(result, catalog.ReasonTLSConfDHParam3072OrMore) {
		t.Fatalf("3072-bit DH parameters not graded: %+v", result)
	}
}

func TestDHParameterGradesAcrossSupportedParsers(t *testing.T) {
	cases := []struct {
		tool   catalog.ToolID
		config func(string) string
		param  string
	}{
		{catalog.ToolNginxConfig, func(p string) string { return "ssl_dhparam " + p + ";\n" }, "/etc/nginx/dh.pem"},
		{catalog.ToolApacheConfig, func(p string) string { return "SSLOpenSSLConfCmd DHParameters " + p + "\n" }, "/etc/apache2/dh.pem"},
		{catalog.ToolOpenSSLCNF, func(p string) string { return opensslSystemDefault("DHParameters = " + p + "\n") }, "/etc/ssl/dh.pem"},
	}
	for _, tc := range cases {
		for _, bits := range []int{2048, 3072} {
			prime := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
			prime.Add(prime, big.NewInt(1))
			der, err := asn1.Marshal(struct {
				Prime     *big.Int
				Generator *big.Int
			}{prime, big.NewInt(2)})
			if err != nil {
				t.Fatal(err)
			}
			encoded := pem.EncodeToMemory(&pem.Block{Type: "DH PARAMETERS", Bytes: der})
			path := tc.param
			root := map[catalog.ToolID]string{catalog.ToolNginxConfig: "/etc/nginx/nginx.conf", catalog.ToolApacheConfig: "/etc/apache2/apache2.conf", catalog.ToolOpenSSLCNF: "/etc/ssl/openssl.cnf"}[tc.tool]
			f := newFixture(t, map[string]string{root: tc.config(path), path: string(encoded)})
			result := tlsConfRun(tc.tool, f, root)
			want := catalog.ReasonTLSConfDHParamBelow3072
			if bits >= 3072 {
				want = catalog.ReasonTLSConfDHParam3072OrMore
			}
			if !tlsConfHas(result, want) {
				t.Errorf("%s %d-bit DH params: want %s; got %+v", tc.tool, bits, want, result)
			}
		}
	}
}

func TestOpenSSLSystemDefaultIncludeActivationChain(t *testing.T) {
	files := map[string]string{
		"/etc/ssl/openssl.cnf":             "openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = backend\n[backend]\n.include /etc/crypto-policies/back-ends/opensslcnf.config\n",
		catalog.ConfigRootOpenSSLBackend(): "TLS.MinProtocol = TLSv1.3\nCurves = X25519MLKEM768:secp384r1\n",
	}
	f := newFixture(t, files)
	result := tlsConfRun(catalog.ToolOpenSSLCNF, f, "/etc/ssl/openssl.cnf")
	if !tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("included OpenSSL system_default was not applied: %+v", result)
	}
}

func TestOpenSSLStandaloneCryptoPolicyBackendIsActiveSystemDefault(t *testing.T) {
	entry := catalog.ConfigRootOpenSSLBackend()
	fixture := newFixture(t, map[string]string{entry: "TLS.MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n"})
	result := tlsConfRun(catalog.ToolOpenSSLCNF, fixture, entry)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) || !tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) {
		t.Fatalf("standalone crypto-policy backend was not parsed as active system-default content: %+v", result.Target.Findings)
	}
}

func TestDefaultAssumedNamesClosedBasis(t *testing.T) {
	cases := []struct {
		tool  catalog.ToolID
		path  string
		basis tlsconf.DefaultBasis
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", tlsconf.DefaultNginxOldestSupported},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", tlsconf.DefaultApacheBuildDependent},
		{catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg", tlsconf.DefaultHAProxy32MinTLS12},
		{catalog.ToolOpenSSLCNF, "/etc/ssl/openssl.cnf", tlsconf.DefaultOpenSSLNoSystemDefault},
	}
	for _, tc := range cases {
		result := tlsConfRun(tc.tool, newFixture(t, map[string]string{tc.path: "# no explicit TLS settings\n"}), tc.path)
		for _, finding := range result.Target.Findings {
			if finding.Reason == catalog.ReasonTLSConfGroupsDefaultAssumed || finding.Reason == catalog.ReasonTLSConfProtocolsDefaultAssumed {
				if finding.Observed[string(catalog.EvidenceDefaultBasis)] != string(tc.basis) {
					t.Errorf("%s default basis=%v; want %s", tc.tool, finding.Observed[string(catalog.EvidenceDefaultBasis)], tc.basis)
				}
			}
		}
	}
}

func TestOpenSSLMissingSystemDefaultSectionIsUnresolved(t *testing.T) {
	content := "openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = missing\n[unused]\nGroups = X25519\n"
	f := newFixture(t, map[string]string{"/etc/ssl/openssl.cnf": content})
	result := tlsConfRun(catalog.ToolOpenSSLCNF, f, "/etc/ssl/openssl.cnf")
	if !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) || tlsConfHas(result, catalog.ReasonTLSConfGroupsDefaultAssumed) || tlsConfHas(result, catalog.ReasonTLSConfGroupsNoHybridListed) {
		t.Fatalf("missing system_default reference was overgraded: %+v", result)
	}
}
