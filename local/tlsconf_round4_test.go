// SPDX-License-Identifier: Apache-2.0

package local

import (
	"os"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

func runTLSConfFixtureDirect(t *testing.T, tool catalog.ToolID, files map[string]string, entry string, profile catalog.Profile) Result {
	f := newFixture(t, files)
	opt := testOptions(f, 1000)
	opt.Path = entry
	opt.Profile = profile
	opt.OpenDir = func(p string, roots []string) (*os.File, []discover.ChainStat, discover.Reason, error) {
		return discover.OpenDirChainUnderRoots(f.base+p, f.roots(roots))
	}
	return tlsConfRunOptions(tool, opt)
}

func TestRound4HAProxyVersionBoundsReplaceAndDisabledFlagsUnion(t *testing.T) {
	path := "/etc/haproxy/haproxy.cfg"
	cases := []struct {
		name   string
		config string
		reason catalog.Reason
		absent catalog.Reason
	}{
		{"global force then bind minimum", "global\n ssl-default-bind-options force-tlsv13\nfrontend tls\n bind :443 ssl ssl-min-ver TLSv1.0\n", catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed, catalog.ReasonTLSConfProtocolsTLS13Only},
		{"global minimum then bind force", "global\n ssl-default-bind-options ssl-min-ver TLSv1.3\nfrontend tls\n bind :443 ssl force-tlsv12\n", catalog.ReasonTLSConfProtocolsTLS12Allowed, catalog.ReasonTLSConfProtocolsTLS13Only},
		{"disabled flags union", "global\n ssl-default-bind-options no-tlsv10\nfrontend tls\n bind :443 ssl no-tlsv11\n", catalog.ReasonTLSConfProtocolsTLS12Allowed, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := tlsConfRun(catalog.ToolHAProxyConfig, newFixture(t, map[string]string{path: tc.config}), path)
			if !tlsConfHas(result, tc.reason) || tlsConfHas(result, tc.absent) {
				t.Fatalf("HAProxy version model mismatch: %+v", result.Target.Findings)
			}
		})
	}
}

func TestRound4ConfCommandsOverrideNativeDirectivesByBlock(t *testing.T) {
	cases := []struct {
		name   string
		tool   catalog.ToolID
		path   string
		body   string
		want   catalog.Reason
		absent catalog.Reason
	}{
		{"nginx protocol command before native", catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "server { listen 443 ssl; ssl_conf_command Protocol -ALL,TLSv1; ssl_protocols TLSv1.3; }", catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed, catalog.ReasonTLSConfProtocolsTLS13Only},
		{"nginx protocol command after native", catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_conf_command Protocol -ALL,TLSv1; }", catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed, catalog.ReasonTLSConfProtocolsTLS13Only},
		{"nginx groups command before native", catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "server { listen 443 ssl; ssl_conf_command Groups X25519; ssl_ecdh_curve X25519MLKEM768:secp384r1; }", catalog.ReasonTLSConfGroupsNoHybridListed, catalog.ReasonTLSConfGroupsHybridP384Only},
		{"nginx minimum protocol command", catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_conf_command MinProtocol TLSv1.0; }", catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed, catalog.ReasonTLSConfProtocolsTLS13Only},
		{"apache protocol command", catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "<VirtualHost *:443>\nSSLEngine on\nSSLOpenSSLConfCmd Protocol -ALL,TLSv1\nSSLProtocol -all +TLSv1.3\n</VirtualHost>", catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed, catalog.ReasonTLSConfProtocolsTLS13Only},
		{"apache minimum protocol command", catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "<VirtualHost *:443>\nSSLEngine on\nSSLOpenSSLConfCmd MinProtocol TLSv1.0\nSSLProtocol -all +TLSv1.3\n</VirtualHost>", catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed, catalog.ReasonTLSConfProtocolsTLS13Only},
		{"apache groups command precedence", catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "<VirtualHost *:443>\nSSLEngine on\nSSLOpenSSLConfCmd Groups X25519\nSSLOpenSSLConfCmd Curves X25519MLKEM768:secp384r1\n</VirtualHost>", catalog.ReasonTLSConfGroupsHybridP384Only, catalog.ReasonTLSConfGroupsNoHybridListed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := tlsConfRun(tc.tool, newFixture(t, map[string]string{tc.path: tc.body}), tc.path)
			if !tlsConfHas(result, tc.want) || tlsConfHas(result, tc.absent) {
				t.Fatalf("OpenSSL configuration command did not override native directive: %+v", result.Target.Findings)
			}
		})
	}
	path := "/etc/nginx/nginx.conf"
	result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{path: "server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_conf_command Protocol TLSv1.3; }"}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("Protocol without leading -ALL was treated as an exact set: %+v", result.Target.Findings)
	}
}

func TestRound4TLSDetectionOnlyUsesServingDirectives(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	content := "http { ssl_prefer_server_ciphers on; server { listen 80; ssl_protocols TLSv1.3; } server { listen 443 ssl; ssl_protocols TLSv1.3; } }"
	result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{path: content}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsDefaultAssumed) {
		t.Fatalf("non-grading ssl_* on directive changed serving contexts: %+v", result.Target.Findings)
	}

	stream := "stream { ssl_protocols TLSv1.3; server { listen 8443 ssl; } } http { server { listen 443 ssl; ssl_protocols TLSv1.0; } }"
	result = tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{path: stream}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("stream protocol value leaked into http context: %+v", result.Target.Findings)
	}
}

func TestRound4NginxTokenBoundariesAndCommentCharacters(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	content := "http {# block comment\n server {# server comment\n listen 443 ssl; ssl_protocols TLSv1.0; return 301 https://sample.invalid/#anchor; ssl_protocols TLSv1.3; } }"
	result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{path: content}), path)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) {
		t.Fatalf("token boundary or URL fragment changed the following directive: %+v", result.Target.Findings)
	}
}

func TestRound4ConfigurationBlockDepthIsBounded(t *testing.T) {
	depth := 65
	data := strings.Repeat("http {", depth) + strings.Repeat("}", depth)
	observation, _, err := tlsconf.ParseConfig([]byte(data), tlsconf.SoftwareNginx)
	if err == nil || observation.Complete {
		t.Fatalf("nested configuration exceeded the block-depth bound without a partial-parse error: complete=%t err=%v", observation.Complete, err)
	}
}

func TestRound4NginxStructuralStatementsHaveAggregateCap(t *testing.T) {
	data := "http {" + strings.Repeat("server {} ", 6000) + "}"
	observation, _, err := tlsconf.ParseConfig([]byte(data), tlsconf.SoftwareNginx)
	if err == nil || observation.Complete {
		t.Fatalf("large same-line block set exceeded structural statement cap: complete=%t err=%v", observation.Complete, err)
	}
}

func TestRound4TLSStatusInheritsThroughIncludedTree(t *testing.T) {
	t.Run("nginx legacy ssl on", func(t *testing.T) {
		root := "/etc/nginx/nginx.conf"
		files := map[string]string{
			root:                                 "http { ssl on; ssl_protocols TLSv1.3; include /etc/nginx/sites-enabled/site.conf; }",
			"/etc/nginx/sites-enabled/site.conf": "server { listen 443; }",
		}
		result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, files), root)
		if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
			t.Fatalf("included nginx server did not inherit legacy TLS enablement: %+v", result.Target.Findings)
		}
	})
	t.Run("Apache main server SSLEngine", func(t *testing.T) {
		root := "/etc/apache2/apache2.conf"
		files := map[string]string{
			root:                                   "SSLEngine on\nSSLProtocol -all +TLSv1.3\nInclude /etc/apache2/sites-enabled/site.conf\n",
			"/etc/apache2/sites-enabled/site.conf": "<VirtualHost *:443>\n</VirtualHost>\n",
		}
		result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, files), root)
		if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
			t.Fatalf("included Apache vhost did not inherit main-server TLS enablement: %+v", result.Target.Findings)
		}
	})
}

func TestRound4ScopeEnablementDoesNotTurnParentsIntoServingContexts(t *testing.T) {
	nginx := "/etc/nginx/nginx.conf"
	result := runTLSConfFixtureDirect(t, catalog.ToolNginxConfig, map[string]string{nginx: "http { ssl on; ssl_protocols TLSv1.3; }"}, nginx, catalog.Pragmatic)
	if result.Target == nil || hasTLSConfGrade(result.Target.Findings) || len(result.Unchecked) == 0 || result.Unchecked[0].Detail != "no TLS serving context" {
		t.Fatalf("nginx http parent was graded as a server: %+v", result)
	}
	apache := "/etc/apache2/apache2.conf"
	body := "SSLEngine on\nSSLProtocol -all +TLSv1.3\n<VirtualHost *:443>\nSSLEngine off\nSSLProtocol -all +TLSv1.0\n</VirtualHost>"
	result = tlsConfRun(catalog.ToolApacheConfig, newFixture(t, map[string]string{apache: body}), apache)
	if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) {
		t.Fatalf("Apache SSLEngine off failed to override inherited main-server enablement: %+v", result.Target.Findings)
	}
}

func TestRound4GradeIrrelevantPlaceholdersDoNotEmitUnresolved(t *testing.T) {
	cases := []struct {
		tool catalog.ToolID
		path string
		body string
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "server { listen 443 ssl; ssl_certificate_key ${KEY}; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; }"},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "<VirtualHost *:443>\nSSLEngine on\nSSLCertificateKeyFile ${KEY}\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>"},
	}
	for _, tc := range cases {
		result := tlsConfRun(tc.tool, newFixture(t, map[string]string{tc.path: tc.body}), tc.path)
		if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) || tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) {
			t.Errorf("%s grade-irrelevant placeholder affected grades: %+v", tc.tool, result.Target.Findings)
		}
	}
}

func TestRound4IncompleteConfigurationIsNotReportedAsNoTLSContexts(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{path: "http { include /etc/nginx/missing.conf; }"}), path)
	for _, unchecked := range result.Unchecked {
		if unchecked.Detail == "no TLS serving context" {
			t.Fatalf("incomplete tree was misreported as having no TLS contexts: %+v", result)
		}
	}
}

func TestRound4IncludedWeakContextDoesNotInheritSibling(t *testing.T) {
	t.Run("nginx server before include", func(t *testing.T) {
		root := "/etc/nginx/nginx.conf"
		files := map[string]string{
			root:                                 "http { ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; server { listen 443 ssl; ssl_protocols TLSv1.3; } include /etc/nginx/sites-enabled/weak.conf; }",
			"/etc/nginx/sites-enabled/weak.conf": "server { listen 8443 ssl; }",
		}
		result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, files), root)
		if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
			t.Fatalf("included server inherited sibling TLS 1.3 value: %+v", result.Target.Findings)
		}
	})
	t.Run("Apache vhost before include", func(t *testing.T) {
		root := "/etc/apache2/apache2.conf"
		files := map[string]string{
			root:                                   "SSLProtocol all\n<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n</VirtualHost>\nInclude /etc/apache2/sites-enabled/weak.conf\n",
			"/etc/apache2/sites-enabled/weak.conf": "<VirtualHost *:8443>\nSSLEngine on\n</VirtualHost>\n",
		}
		result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, files), root)
		if !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) || tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
			t.Fatalf("included Apache vhost inherited sibling TLS 1.3 value: %+v", result.Target.Findings)
		}
	})
}

func TestRound4ApacheRelativeIncludeBaseWithoutServerRoot(t *testing.T) {
	root := "/etc/httpd/conf/httpd.conf"
	child := "/etc/httpd/conf.d/ssl.conf"
	files := map[string]string{root: "Include conf.d/ssl.conf\n", child: "SSLProtocol -all +TLSv1.3\n"}
	result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, files), root)
	if result.Target == nil || len(result.Target.Errors) != 0 || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("httpd default include base did not resolve to /etc/httpd: %+v", result)
	}
}

func TestRound4InheritedDHPathKeepsDeclaringTreeBase(t *testing.T) {
	root := "/etc/nginx/nginx.conf"
	files := map[string]string{
		root:                                 "http { ssl_dhparam dh.pem; include /etc/nginx/sites-enabled/site.conf; }",
		"/etc/nginx/sites-enabled/site.conf": "server { listen 443 ssl; }",
		"/etc/nginx/dh.pem":                  "not a DH parameter fixture",
	}
	result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, files), root)
	if result.Target == nil || !tlsConfHas(result, catalog.ReasonTLSConfDirectiveUnparsed) || tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) {
		t.Fatalf("inherited DH path was not resolved before context evaluation: %+v", result)
	}
}

func TestRound4GradedEvidenceKeysMatchFlatAndTree(t *testing.T) {
	flat := tlsconf.Observation{Software: tlsconf.SoftwareOpenSSL, Scope: tlsconf.ScopeSystemDefault, GroupsSource: tlsconf.ValueExplicit, Groups: []catalog.Group{catalog.GroupX25519MLKEM768, catalog.GroupP384}, MinVersion: catalog.VersionTLS13, VersionSrc: tlsconf.ValueExplicit, Complete: true}
	tree := tlsconf.Observation{Software: tlsconf.SoftwareNginx, Scope: tlsconf.ScopeServer, Complete: true, Profile: catalog.Pragmatic, Contexts: []tlsconf.Observation{{Software: tlsconf.SoftwareNginx, Scope: tlsconf.ScopeServer, TLSContext: true, GroupsSource: tlsconf.ValueExplicit, Groups: []catalog.Group{catalog.GroupX25519MLKEM768, catalog.GroupP384}, MinVersion: catalog.VersionTLS13, VersionSrc: tlsconf.ValueExplicit, Complete: true}}}
	flatFindings := catalog.RunChecks(catalog.ToolOpenSSLCNF, catalog.Observations{catalog.ObservationLocal: flat})
	treeFindings := catalog.RunChecks(catalog.ToolNginxConfig, catalog.Observations{catalog.ObservationLocal: tree})
	keysByCheck := map[catalog.CheckID]map[string]bool{}
	for _, finding := range flatFindings {
		if finding.Check == catalog.CheckTLSConfProtocols || finding.Check == catalog.CheckTLSConfGroups {
			keysByCheck[finding.Check] = map[string]bool{}
			for key := range finding.Observed {
				keysByCheck[finding.Check][key] = true
			}
		}
	}
	for _, finding := range treeFindings {
		if finding.Check == catalog.CheckTLSConfProtocols || finding.Check == catalog.CheckTLSConfGroups {
			if len(finding.Observed) != len(keysByCheck[finding.Check]) {
				t.Errorf("check %s evidence key count differs: tree=%v flat=%v", finding.Check, finding.Observed, keysByCheck[finding.Check])
			}
			for key := range finding.Observed {
				if !keysByCheck[finding.Check][key] {
					t.Errorf("tree evidence key %q for %s is absent from flat evidence", key, finding.Check)
				}
			}
		}
	}
}

func TestRound4RealisticDebianNginxAndApacheFixtures(t *testing.T) {
	t.Run("Debian nginx certbot memory fixture", func(t *testing.T) {
		// Memory-shaped Debian nginx.conf and certbot site; no distro file copied.
		root := "/etc/nginx/nginx.conf"
		files := map[string]string{
			root:                                 "events { worker_connections 768; }\nhttp { ssl_protocols TLSv1.2 TLSv1.3; ssl_prefer_server_ciphers on; include /etc/nginx/conf.d/*.conf; include /etc/nginx/sites-enabled/*; }",
			"/etc/nginx/sites-enabled/site.conf": "server { listen 80; return 301 https://sample.invalid$request_uri; }\nserver { listen 443 ssl; ssl_certificate /etc/letsencrypt/live/sample/fullchain.pem; ssl_certificate_key /etc/letsencrypt/live/sample/privkey.pem; include /etc/letsencrypt/options-ssl-nginx.conf; ssl_dhparam /etc/letsencrypt/ssl-dhparams.pem; }",
			"/etc/letsencrypt/options-ssl-nginx.conf": "ssl_protocols TLSv1.2 TLSv1.3; ssl_session_timeout 1d; ssl_session_cache shared:TLS:10m; ssl_prefer_server_ciphers on;",
		}
		result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, files), root)
		if result.Target == nil || result.Target.Verdict != catalog.Error || len(result.Target.Errors) == 0 || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS12Allowed) || !tlsConfHas(result, catalog.ReasonTLSConfGroupsDefaultAssumed) || !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) || tlsConfHas(result, catalog.ReasonTLSConfDirectiveUnparsed) {
			t.Fatalf("missing DH file did not withhold final verdict: %+v", result.Target)
		}
	})
	t.Run("Debian Apache default SSL memory fixture", func(t *testing.T) {
		// Memory-shaped apache2.conf, ports.conf, ssl.conf and default-ssl.conf.
		root := "/etc/apache2/apache2.conf"
		files := map[string]string{
			root:                                 "Include /etc/apache2/ports.conf\nInclude /etc/apache2/mods-enabled/ssl.conf\nInclude /etc/apache2/sites-enabled/*\n",
			"/etc/apache2/ports.conf":            "Listen 80\nListen 443\n",
			"/etc/apache2/mods-enabled/ssl.conf": "SSLProtocol all -SSLv3\n",
			"/etc/apache2/sites-enabled/default-ssl.conf": "<VirtualHost *:443>\nSSLEngine on\nSSLCertificateFile /etc/ssl/certs/ssl-cert-snakeoil.pem\nSSLCertificateKeyFile /etc/ssl/private/ssl-cert-snakeoil.key\nSSLCipherSuite HIGH\n</VirtualHost>\n",
		}
		result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, files), root)
		if result.Target == nil || len(result.Target.Errors) != 0 || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) || !tlsConfHas(result, catalog.ReasonTLSConfGroupsDefaultAssumed) || tlsConfHas(result, catalog.ReasonTLSConfDirectiveUnparsed) {
			t.Fatalf("Debian default-ssl-shaped Apache tree failed: %+v", result)
		}
	})
}

func TestRound4OracleFalsePassMatrix(t *testing.T) {
	software := []struct {
		tool  catalog.ToolID
		entry string
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf"},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf"},
		{catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg"},
	}
	for _, sw := range software {
		t.Run(string(sw.tool), func(t *testing.T) {
			for mask := 0; mask < 128; mask++ {
				flag := func(bit uint) bool { return mask&(1<<bit) != 0 }
				outer, siblingBefore, siblingAfter := flag(0), flag(1), flag(2)
				included, ownWeak, inheritedOnly, nonTLS := flag(3), flag(4), flag(5), flag(6)
				if sw.tool == catalog.ToolHAProxyConfig {
					included = false
					inheritedOnly = false
				}
				files := make(map[string]string)
				var root string
				var before, after, includeLine string
				var includedFiles []string
				switch sw.tool {
				case catalog.ToolNginxConfig:
					root = "http {"
					if outer {
						root += " ssl_protocols TLSv1.3;"
					}
					before = "server { listen 443 ssl; ssl_protocols TLSv1.3; }"
					after = before
					includeLine = "include /etc/nginx/sites-enabled/oracle.conf;"
					includedFiles = []string{"/etc/nginx/sites-enabled/oracle.conf"}
				case catalog.ToolApacheConfig:
					root = ""
					if outer {
						root += "SSLProtocol -all +TLSv1.3\n"
					}
					before = "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n</VirtualHost>"
					after = before
					includeLine = "Include /etc/apache2/sites-enabled/oracle.conf"
					includedFiles = []string{"/etc/apache2/sites-enabled/oracle.conf"}
				case catalog.ToolHAProxyConfig:
					root = "global\n"
					if outer {
						root += " ssl-default-bind-options ssl-min-ver TLSv1.3\n"
					}
					before = "frontend peer-before\n bind :443 ssl ssl-min-ver TLSv1.3\n"
					after = "frontend peer-after\n bind :8443 ssl ssl-min-ver TLSv1.3\n"
					includeLine = "frontend include-point\n include /etc/haproxy/conf.d/oracle.cfg\n"
					includedFiles = []string{"/etc/haproxy/conf.d/oracle.cfg"}
				}
				includedBody := ""
				if included && ownWeak {
					switch sw.tool {
					case catalog.ToolNginxConfig:
						includedBody += "server { listen 8443 ssl; ssl_protocols TLSv1.0; }"
					case catalog.ToolApacheConfig:
						includedBody += "<VirtualHost *:8443>\nSSLEngine on\nSSLProtocol -all +TLSv1.0\n</VirtualHost>\n"
					case catalog.ToolHAProxyConfig:
						includedBody += "frontend included-weak\n bind :8443 ssl ssl-min-ver TLSv1.0\n"
					}
				} else if included {
					switch sw.tool {
					case catalog.ToolNginxConfig:
						includedBody += "server { listen 8443 ssl; }"
					case catalog.ToolApacheConfig:
						includedBody += "<VirtualHost *:8443>\nSSLEngine on\n</VirtualHost>\n"
					case catalog.ToolHAProxyConfig:
						includedBody += "frontend included-inherited\n bind :8443 ssl\n"
					}
				}
				if inheritedOnly {
					switch sw.tool {
					case catalog.ToolNginxConfig:
						includedBody += "server { listen 9443 ssl; }"
					case catalog.ToolApacheConfig:
						includedBody += "<VirtualHost *:9443>\nSSLEngine on\n</VirtualHost>\n"
					case catalog.ToolHAProxyConfig:
						includedBody += "frontend included-only\n bind :9443 ssl\n"
					}
				}
				if nonTLS {
					switch sw.tool {
					case catalog.ToolNginxConfig:
						root += " server { listen 80; ssl_protocols TLSv1.0; }"
					case catalog.ToolApacheConfig:
						root += "<VirtualHost *:80>\nSSLProtocol -all +TLSv1.0\n</VirtualHost>\n"
					case catalog.ToolHAProxyConfig:
						root += "frontend clear\n bind :80 ssl-min-ver TLSv1.0\n"
					}
				}
				separator := " "
				if sw.tool != catalog.ToolNginxConfig {
					separator = "\n"
				}
				if siblingBefore {
					root += separator + before + separator
				}
				if included || inheritedOnly {
					root += separator + includeLine + separator
				}
				if siblingAfter {
					root += separator + after + separator
				}
				if sw.tool == catalog.ToolNginxConfig {
					root += " }"
				}
				files[sw.entry] = root
				for _, file := range includedFiles {
					files[file] = includedBody
				}
				var oracleContexts []oracleProtocol
				if siblingBefore {
					oracleContexts = append(oracleContexts, oracleTLS13)
				}
				if included {
					if ownWeak {
						oracleContexts = append(oracleContexts, oracleTLS10)
					} else if outer {
						oracleContexts = append(oracleContexts, oracleTLS13)
					} else {
						oracleContexts = append(oracleContexts, oracleDefault)
					}
				}
				if inheritedOnly {
					if outer {
						oracleContexts = append(oracleContexts, oracleTLS13)
					} else {
						oracleContexts = append(oracleContexts, oracleDefault)
					}
				}
				if siblingAfter {
					oracleContexts = append(oracleContexts, oracleTLS13)
				}
				// The plaintext context contributes no TLS floor.
				_ = nonTLS
				want := oracleWorst(oracleContexts)
				for _, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
					result := runTLSConfFixtureDirect(t, sw.tool, files, sw.entry, profile)
					for _, reason := range []catalog.Reason{catalog.ReasonTLSConfProtocolsTLS13Only, catalog.ReasonTLSConfProtocolsTLS12Allowed, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed, catalog.ReasonTLSConfProtocolsDefaultAssumed} {
						if (reason == want) != tlsConfHas(result, reason) {
							t.Fatalf("oracle mismatch profile=%s mask=%07b outer=%t siblingBefore=%t siblingAfter=%t included=%t ownWeak=%t inheritedOnly=%t nonTLS=%t want=%s result=%+v", profile, mask, outer, siblingBefore, siblingAfter, included, ownWeak, inheritedOnly, nonTLS, want, result.Target)
						}
					}
				}
			}
		})
	}
}

func TestRound5WithheldTLSContextForcesErrorVerdict(t *testing.T) {
	config := "<VirtualHost *:443>\nSSLEngine ${ENGINE}\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n<VirtualHost *:8443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n"
	result := runTLSConfFixtureDirect(t, catalog.ToolApacheConfig, map[string]string{"/etc/apache2/apache2.conf": config}, "/etc/apache2/apache2.conf", catalog.Pragmatic)
	if result.Target == nil || result.Target.Verdict != catalog.Error {
		t.Fatalf("withheld TLS context verdict = %+v; want error", result.Target)
	}
}

func TestRound5TLSActivationPlaceholdersWithholdEveryDimension(t *testing.T) {
	cases := []struct {
		tool catalog.ToolID
		path string
		body string
	}{
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "server { listen ${ADDRESS} ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; }"},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "<VirtualHost *:443>\nSSLEngine ${ENGINE}\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n"},
		{catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg", "frontend edge\n bind ${ADDRESS} ssl ssl-min-ver TLSv1.3 curves X25519MLKEM768:secp384r1\n"},
	}
	for _, tc := range cases {
		result := runTLSConfFixtureDirect(t, tc.tool, map[string]string{tc.path: tc.body}, tc.path, catalog.Pragmatic)
		if result.Target == nil || result.Target.Verdict != catalog.Error || !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) {
			t.Errorf("%s activation placeholder was not withheld: %+v", tc.tool, result.Target)
		}
	}
}

func TestRound5ApacheSSLEngineOffOverridesInheritedOn(t *testing.T) {
	content := "SSLEngine on\nSSLProtocol -all +TLSv1.3\n<VirtualHost *:443>\nSSLEngine off\nSSLProtocol -all +TLSv1.0\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n"
	result := runTLSConfFixtureDirect(t, catalog.ToolApacheConfig, map[string]string{"/etc/apache2/apache2.conf": content}, "/etc/apache2/apache2.conf", catalog.Pragmatic)
	if tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) {
		t.Fatalf("SSLEngine off child graded inherited TLS settings: %+v", result.Target.Findings)
	}
	for _, finding := range result.Target.Findings {
		if graded, ok := finding.Observed[string(catalog.EvidenceContextsGraded)].(int); ok && graded != 1 {
			t.Fatalf("Apache main and disabled vhost counts = %d; want 1 graded", graded)
		}
		if skipped, ok := finding.Observed[string(catalog.EvidenceContextsSkippedNonTLS)].(int); ok && skipped != 1 {
			t.Fatalf("disabled Apache vhost skip count = %d; want 1", skipped)
		}
	}
}

func TestRound5ApacheRelativeProtocolReportsDefaultBasis(t *testing.T) {
	content := "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n"
	result := runTLSConfFixtureDirect(t, catalog.ToolApacheConfig, map[string]string{"/etc/apache2/apache2.conf": content}, "/etc/apache2/apache2.conf", catalog.Pragmatic)
	for _, finding := range result.Target.Findings {
		if finding.Reason == catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed && finding.Observed[string(catalog.EvidenceDefaultBasis)] == string(tlsconf.DefaultApacheBuildDependent) {
			return
		}
	}
	t.Fatalf("relative SSLProtocol omitted its documented default basis: %+v", result.Target.Findings)
}

type oracleProtocol uint8

const (
	oracleDefault oracleProtocol = iota + 1
	oracleTLS10
	oracleTLS13
)

func oracleWorst(contexts []oracleProtocol) catalog.Reason {
	weak, defaulted := false, false
	for _, version := range contexts {
		switch version {
		case oracleTLS10:
			weak = true
		case oracleDefault:
			defaulted = true
		}
	}
	switch {
	case weak:
		return catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed
	case defaulted:
		return catalog.ReasonTLSConfProtocolsDefaultAssumed
	case len(contexts) > 0:
		return catalog.ReasonTLSConfProtocolsTLS13Only
	default:
		return ""
	}
}
