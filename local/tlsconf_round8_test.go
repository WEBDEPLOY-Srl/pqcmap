// SPDX-License-Identifier: Apache-2.0

package local

import (
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

func TestRound8PhysicalLineContinuationsFailClosed(t *testing.T) {
	nginxPath := "/etc/nginx/nginx.conf"
	apachePath := "/etc/apache2/apache2.conf"
	haproxyPath := "/etc/haproxy/haproxy.cfg"
	opensslPath := "/etc/ssl/openssl.cnf"
	cases := []struct {
		name  string
		tool  catalog.ToolID
		path  string
		files map[string]string
	}{
		{
			name:  "nginx keyword continuation",
			tool:  catalog.ToolNginxConfig,
			path:  nginxPath,
			files: map[string]string{nginxPath: "http {\nserver {\nli\\\nsten 443 ssl;\nssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:secp384r1;\n}\n}\n"},
		},
		{
			name:  "apache directive continuation",
			tool:  catalog.ToolApacheConfig,
			path:  apachePath,
			files: map[string]string{apachePath: "<VirtualHost *:443>\nSSLEn\\\ngine on\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n"},
		},
		{
			name:  "haproxy option continuation",
			tool:  catalog.ToolHAProxyConfig,
			path:  haproxyPath,
			files: map[string]string{haproxyPath: "frontend edge\n bind :443 ssl ssl-min-ver TLSv1.3 \\\n curves X25519MLKEM768:secp384r1\n"},
		},
		{
			name:  "openssl activation continuation",
			tool:  catalog.ToolOpenSSLCNF,
			path:  opensslPath,
			files: map[string]string{opensslPath: "openssl_con\\\nf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = tlsconf_default\n[tlsconf_default]\nMinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n"},
		},
		{
			name: "included continuation",
			tool: catalog.ToolNginxConfig,
			path: nginxPath,
			files: map[string]string{
				nginxPath:                          "http { include /etc/nginx/conf.d/continued.conf; }\n",
				"/etc/nginx/conf.d/continued.conf": "server { listen 443 ssl; ssl_protocols TLSv1.3;\\\nssl_ecdh_curve X25519MLKEM768:secp384r1; }\n",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := runTLSConfFixtureDirect(t, tc.tool, tc.files, tc.path, catalog.Pragmatic)
			if result.Target == nil || result.Target.Verdict != catalog.Error {
				t.Fatalf("line continuation allowed pass: %+v", result.Target)
			}
		})
	}
}

func TestRound8OpenSSLCompactIncludesFailClosedOnWeakChild(t *testing.T) {
	path := "/etc/ssl/openssl.cnf"
	strong := "MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n"
	weak := "MinProtocol = TLSv1.0\nGroups = X25519\nUnsupportedOption = on\n"
	for _, include := range []string{
		string(tlsconf.OpenSSLInclude) + "=/etc/ssl/weak.cnf",
		string(tlsconf.OpenSSLInclude) + " = /etc/ssl/weak.cnf",
	} {
		t.Run(strings.TrimSpace(include), func(t *testing.T) {
			config := opensslSystemDefault(strong + include + "\n")
			fixture := newFixture(t, map[string]string{path: config, "/etc/ssl/weak.cnf": weak})
			result := tlsConfRun(catalog.ToolOpenSSLCNF, fixture, path)
			if result.Target == nil || result.Target.Verdict != catalog.Error {
				t.Fatalf("compact OpenSSL include allowed pass: %+v", result.Target)
			}
			opened := false
			for _, file := range *fixture.opened {
				opened = opened || file == "/etc/ssl/weak.cnf"
			}
			if !opened {
				t.Fatal("compact OpenSSL include was not expanded through file access")
			}
		})
	}
}

func TestRound8RepeatedOpenSSLSectionsAndActivationKeysFailClosed(t *testing.T) {
	path := "/etc/ssl/openssl.cnf"
	strong := "MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n"
	base := opensslSystemDefault(strong)
	cases := []struct {
		name   string
		config string
	}{
		{
			name:   "repeated section",
			config: base + "[tlsconf_default] ; repeated\nMinProtocol = TLSv1.0\n",
		},
		{
			name:   "repeated first activation key",
			config: strings.Replace(base, string(tlsconf.DirectiveOpenSSLConf)+" = init\n", string(tlsconf.DirectiveOpenSSLConf)+" = init\n"+string(tlsconf.DirectiveOpenSSLConf)+" = init\n", 1),
		},
		{
			name:   "repeated second activation key",
			config: strings.Replace(base, string(tlsconf.DirectiveSSLConf)+" = ssl\n", string(tlsconf.DirectiveSSLConf)+" = ssl\n"+string(tlsconf.DirectiveSSLConf)+" = ssl\n", 1),
		},
		{
			name:   "repeated third activation key",
			config: strings.Replace(base, string(tlsconf.DirectiveSystemDefault)+" = tlsconf_default\n", string(tlsconf.DirectiveSystemDefault)+" = tlsconf_default\n"+string(tlsconf.DirectiveSystemDefault)+" = tlsconf_default\n", 1),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := runTLSConfFixtureDirect(t, catalog.ToolOpenSSLCNF, map[string]string{path: tc.config}, path, catalog.Pragmatic)
			if result.Target == nil || result.Target.Verdict != catalog.Error {
				t.Fatalf("repeated OpenSSL structure allowed pass: %+v", result.Target)
			}
		})
	}
}

func TestRound8UnsupportedIncludeGlobSyntaxFailsClosed(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	patterns := []string{
		"/etc/nginx/conf.d/[ab]*.conf",
		"/etc/nginx/conf.d/site]*.conf",
		"/etc/nginx/conf.d/{a,b}*.conf",
		"/etc/nginx/conf.d/site}*.conf",
		"/etc/nginx/conf.d/[!a]*.conf",
	}
	for index, pattern := range patterns {
		t.Run(itoa(index), func(t *testing.T) {
			files := map[string]string{
				path: "http { include " + pattern + "; server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; } }\n",
			}
			fixture := newFixture(t, files)
			result := tlsConfRun(catalog.ToolNginxConfig, fixture, path)
			if result.Target == nil || result.Target.Verdict != catalog.Error {
				t.Fatalf("unsupported include glob syntax allowed pass: %+v", result.Target)
			}
			if len(*fixture.globbed) != 0 {
				t.Fatalf("unsupported include glob was expanded: glob calls=%d", len(*fixture.globbed))
			}
		})
	}
}

func TestRound8ApacheIncludeGlobDirectoryFailsClosed(t *testing.T) {
	path := "/etc/apache2/apache2.conf"
	for _, directive := range []string{string(tlsconf.ApacheInclude), string(tlsconf.ApacheIncludeOptional)} {
		t.Run(directive, func(t *testing.T) {
			files := map[string]string{
				path:                                  "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n</VirtualHost>\n" + directive + " /etc/apache2/conf-enabled/*\n",
				"/etc/apache2/conf-enabled/site.conf": "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n</VirtualHost>\n",
				"/etc/apache2/conf-enabled/z-weak/weak.conf": "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol all\n</VirtualHost>\n",
			}
			result := runTLSConfFixtureDirect(t, catalog.ToolApacheConfig, files, path, catalog.Pragmatic)
			if result.Target == nil || result.Target.Verdict != catalog.Error {
				t.Fatalf("Apache include glob skipped matched directory: %+v", result.Target)
			}
		})
	}
}

func TestRound8NginxIncludeGlobIgnoresDirectoryMatches(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	config := "http { include /etc/nginx/conf.d/*; server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; } }\n"
	files := map[string]string{
		path: "",
		"/etc/nginx/conf.d/only-directory/weak.conf": "server { listen 443 ssl; ssl_protocols TLSv1.0; }\n",
	}
	files[path] = config
	result := runTLSConfFixtureDirect(t, catalog.ToolNginxConfig, files, path, catalog.Pragmatic)
	if result.Target == nil || result.Target.Verdict == catalog.Error {
		t.Fatalf("NGINX directory-only glob changed established skip behavior: %+v", result.Target)
	}
}
