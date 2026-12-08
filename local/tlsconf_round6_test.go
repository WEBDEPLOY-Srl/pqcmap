// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

func TestRound6ApacheServerRootOrderingFailsClosed(t *testing.T) {
	for name, config := range map[string]string{
		"multiple roots":     "ServerRoot /etc/apache2\nInclude conf-enabled/site.conf\nServerRoot /etc/httpd\n",
		"root after include": "Include conf-enabled/site.conf\nServerRoot /etc/apache2\n",
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{
				"/etc/apache2/apache2.conf":           config,
				"/etc/apache2/conf-enabled/site.conf": "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol all\n</VirtualHost>\n",
			}
			result := tlsConfRun(catalog.ToolApacheConfig, newFixture(t, files), "/etc/apache2/apache2.conf")
			if result.Target == nil || result.Target.Verdict != catalog.Error || len(result.Target.Errors) == 0 || result.Target.Errors[0].Code != codes.CodeParseError {
				t.Fatalf("ambiguous ServerRoot ordering passed: %+v", result.Target)
			}
		})
	}
}

func TestRound6DHReadFailuresForceFinalError(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"missing": {
			"/etc/nginx/nginx.conf": "server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; ssl_dhparam /etc/nginx/missing.pem; }",
		},
		"malformed": {
			"/etc/nginx/nginx.conf": "server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; ssl_dhparam /etc/nginx/dh.pem; }",
			"/etc/nginx/dh.pem":     "not DH parameters",
		},
	} {
		t.Run(name, func(t *testing.T) {
			result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, files), "/etc/nginx/nginx.conf")
			if result.Target == nil || result.Target.Verdict != catalog.Error || len(result.Target.Errors) == 0 || result.Target.Errors[0].Code != codes.CodeParseError {
				t.Fatalf("DH %s failure escaped final verdict scan: %+v", name, result.Target)
			}
			if !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) && !tlsConfHas(result, catalog.ReasonTLSConfDirectiveUnparsed) {
				t.Fatalf("DH %s withholding row absent: %+v", name, result.Target.Findings)
			}
		})
	}
}

func TestRound6IncludeAttemptBudgetCountsNoMatchGlobs(t *testing.T) {
	const count = 10000
	var config strings.Builder
	for i := 0; i < count; i++ {
		config.WriteString("include /etc/nginx/absent/*.conf;")
	}
	path := "/etc/nginx/nginx.conf"
	f := newFixture(t, map[string]string{path: config.String()})
	opt := testOptions(f, 1000)
	opt.Path = path
	result := tlsConfRunOptions(catalog.ToolNginxConfig, opt)
	if result.Target == nil || result.Target.Verdict != catalog.Error || len(result.Target.Errors) == 0 || result.Target.Errors[0].Code != codes.CodeParseError {
		t.Fatalf("no-match glob work escaped cap: %+v", result.Target)
	}
	if len(*f.globbed) > 4096 {
		t.Fatalf("glob attempts=%d; shared work cap failed", len(*f.globbed))
	}
	if !strings.Contains(result.Target.Errors[0].Message, "include operation cap exceeded") {
		t.Fatalf("wrong cap identity: %s", result.Target.Errors[0].Message)
	}
}

func TestRound6GlobDirectoryWorkAggregatesAcrossNoMatchPatterns(t *testing.T) {
	const entries = 4000
	var config strings.Builder
	config.WriteString("http {\n")
	for i := 0; i < 3; i++ {
		config.WriteString("include /etc/nginx/no-match/*.absent;\n")
	}
	config.WriteString("}\n")
	files := map[string]string{"/etc/nginx/nginx.conf": config.String()}
	for i := 0; i < entries; i++ {
		files["/etc/nginx/no-match/file-"+itoa(i)] = "x"
	}
	f := newFixture(t, files)
	opt := testOptions(f, 1000)
	opt.Path = "/etc/nginx/nginx.conf"
	result := tlsConfRunOptions(catalog.ToolNginxConfig, opt)
	if result.Target == nil || result.Target.Verdict != catalog.Error || len(result.Target.Errors) == 0 || result.Target.Errors[0].Code != codes.CodeParseError {
		t.Fatalf("aggregate glob work cap missed: %+v", result.Target)
	}
	if len(*f.globbed) != 3 {
		t.Fatalf("glob operations=%d; want stop on third aggregate overrun", len(*f.globbed))
	}
	if !strings.Contains(result.Target.Errors[0].Message, "configuration glob cap exceeded") {
		t.Fatalf("wrong aggregate cap identity: %s", result.Target.Errors[0].Message)
	}
}

func TestRound6CapErrorDetailsRemainSpecific(t *testing.T) {
	for input, want := range round6ConfigErrorDetails() {
		if got := configParseErrorDetail(input); got != want {
			t.Errorf("configParseErrorDetail(%v)=%q; want %q", input, got, want)
		}
	}
}

func round6ConfigErrorDetails() map[error]string {
	return map[error]string{
		tlsconf.ErrConfigInput:              "invalid or oversized configuration input",
		tlsconf.ErrConfigLineLimit:          "configuration line cap exceeded",
		errConfigLineWork:                   "configuration line work cap exceeded",
		tlsconf.ErrDirectiveLimit:           "configuration directive cap exceeded",
		errConfigDirectiveWork:              "configuration directive cap exceeded",
		tlsconf.ErrConfigStatementLimit:     "configuration statement cap exceeded",
		tlsconf.ErrConfigBlockDepth:         "configuration block depth cap exceeded",
		errConfigIncludeDepth:               "configuration include depth cap exceeded",
		errConfigIncludeOperations:          "configuration include operation cap exceeded",
		errConfigFileWork:                   "configuration file cap exceeded",
		errConfigByteWork:                   "configuration byte cap exceeded",
		errConfigGlobWork:                   "configuration glob cap exceeded",
		errConfigGlobBudget:                 "configuration glob work cap exceeded",
		errApacheServerRootOrdering:         "Apache ServerRoot ordering unsupported",
		errConfigLineContinuation:           "configuration line continuation unsupported",
		tlsconf.ErrRepeatedOpenSSLStructure: "repeated OpenSSL configuration structure",
		errUnsupportedGlobSyntax:            "unsupported configuration glob syntax",
		errIncludeGlobDirectory:             "configuration include glob matched directory",
		errConfigGlobOutsideRoots:           "configuration glob path outside approved roots",
		errPostfixMasterUnavailable:         "Postfix master.cf unavailable",
		errPostfixEntryUnsupported:          "Postfix audit requires main.cf",
	}
}

func TestRound6CRTReferenceDedupeAndCapPrecedeOpenDir(t *testing.T) {
	openCount := func(config string, files map[string]string) (int, Result) {
		files["/etc/haproxy/haproxy.cfg"] = config
		f := newFixture(t, files)
		opt := testOptions(f, 1000)
		opt.Path = "/etc/haproxy/haproxy.cfg"
		opt.AllowRoots = []string{"/etc/haproxy"}
		calls := 0
		opt.OpenDir = func(p string, roots []string) (*os.File, []discover.ChainStat, discover.Reason, error) {
			calls++
			return discover.OpenDirChainUnderRoots(f.base+p, f.roots(roots))
		}
		result := RunHAProxyConfig(context.Background(), opt)
		return calls, result
	}

	duplicateDir := "/etc/haproxy/certs/one"
	var duplicate strings.Builder
	duplicate.WriteString("frontend edge\n")
	for i := 0; i < 80; i++ {
		duplicate.WriteString(" bind :443 ssl crt " + duplicateDir + "\n")
	}
	calls, _ := openCount(duplicate.String(), map[string]string{duplicateDir + "/cert.pem": "opaque"})
	if calls != 1 {
		t.Fatalf("duplicate CRT references opened directories %d times; want 1", calls)
	}

	var unique strings.Builder
	unique.WriteString("frontend edge\n")
	files := make(map[string]string)
	for i := 0; i < 65; i++ {
		dir := "/etc/haproxy/certs/d" + itoa(i)
		unique.WriteString(" bind :" + itoa(10000+i) + " ssl crt " + dir + "\n")
		files[dir+"/cert.pem"] = "opaque"
	}
	calls, _ = openCount(unique.String(), files)
	if calls != 64 {
		t.Fatalf("unique CRT directory opens=%d; cap must stop at 64", calls)
	}
}

func TestRound6PlainTokenFormsFailClosed(t *testing.T) {
	tokens := map[string]func(string) string{
		"plain":    func(value string) string { return value },
		"quoted":   func(value string) string { return "\"" + value + "\"" },
		"escaped":  func(value string) string { return `\` + value },
		"variable": func(string) string { return "${TLS_VALUE}" },
	}
	for name, wrap := range tokens {
		for _, tc := range []struct {
			tool catalog.ToolID
			path string
			make func(string) string
		}{
			{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", func(value string) string {
				return "http { server { listen 443 " + wrap(string(tlsconf.NginxListenerTLS)) + "; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; } server { listen 8443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; } }"
			}},
			{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", func(value string) string {
				return "<VirtualHost *:443>\nSSLEngine " + wrap(string(tlsconf.ApacheValueOn)) + "\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n<VirtualHost *:8443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n"
			}},
			{catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg", func(value string) string {
				return "frontend first\n bind :443 ssl " + wrap(string(tlsconf.HAProxyKeywordSSL)) + " ssl-min-ver TLSv1.3 curves X25519MLKEM768:secp384r1\nfrontend sibling\n bind :8443 ssl ssl-min-ver TLSv1.3 curves X25519MLKEM768:secp384r1\n"
			}},
		} {
			if name == "plain" {
				continue
			}
			result := runTLSConfFixtureDirect(t, tc.tool, map[string]string{tc.path: tc.make("")}, tc.path, catalog.Pragmatic)
			if result.Target == nil || result.Target.Verdict != catalog.Error || !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) {
				t.Errorf("%s %s activation token passed: %+v", tc.tool, name, result.Target)
			}
		}
	}
}

func TestRound6NonPlainGradeValuesFailClosed(t *testing.T) {
	tokens := map[string]func(string) string{
		"quoted":   func(value string) string { return "\"" + value + "\"" },
		"escaped":  func(value string) string { return `\` + value },
		"variable": func(string) string { return "${TLS_VALUE}" },
	}
	version := string(catalog.VersionTLS13)
	for tokenName, wrap := range tokens {
		cases := []struct {
			tool catalog.ToolID
			path string
			body string
		}{
			{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "http { server { listen 443 ssl; ssl_protocols " + wrap(version) + "; ssl_ecdh_curve X25519MLKEM768:secp384r1; } server { listen 8443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; } }"},
			{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +" + wrap(version) + "\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n<VirtualHost *:8443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n"},
			{catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg", "frontend first\n bind :443 ssl ssl-min-ver " + wrap(version) + " curves X25519MLKEM768:secp384r1\nfrontend sibling\n bind :8443 ssl ssl-min-ver TLSv1.3 curves X25519MLKEM768:secp384r1\n"},
			{catalog.ToolOpenSSLCNF, "/etc/ssl/openssl.cnf", opensslSystemDefault("MinProtocol = " + wrap(version) + "\nGroups = X25519MLKEM768:secp384r1\n")},
		}
		for _, tc := range cases {
			result := runTLSConfFixtureDirect(t, tc.tool, map[string]string{tc.path: tc.body}, tc.path, catalog.Pragmatic)
			if result.Target == nil || result.Target.Verdict != catalog.Error || !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) {
				t.Errorf("%s %s grade token passed: %+v", tc.tool, tokenName, result.Target)
			}
		}
	}
}

func TestRound6OpenSSLActivationTokensFailClosed(t *testing.T) {
	for name, value := range map[string]string{
		"quoted":   "\"default\"",
		"escaped":  `\default`,
		"variable": "${SECTION}",
	} {
		content := "openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = " + value + "\n[default]\nMinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n"
		path := "/etc/ssl/openssl.cnf"
		result := runTLSConfFixtureDirect(t, catalog.ToolOpenSSLCNF, map[string]string{path: content}, path, catalog.Pragmatic)
		if result.Target == nil || result.Target.Verdict != catalog.Error || !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) {
			t.Errorf("OpenSSL %s activation token passed: %+v", name, result.Target)
		}
	}
	path := "/etc/ssl/openssl.cnf"
	body := opensslSystemDefault("MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n")
	body = strings.Replace(body, "[tlsconf_default]", "[tlsconf_${SECTION}]", 1)
	result := runTLSConfFixtureDirect(t, catalog.ToolOpenSSLCNF, map[string]string{path: body}, path, catalog.Pragmatic)
	if result.Target == nil || result.Target.Verdict != catalog.Error {
		t.Fatalf("variable OpenSSL section token passed: %+v", result.Target)
	}
}

func TestRound6PercentVariableTokenFailsClosed(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	body := "server { listen 443 %{TLS_MODE}; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; }"
	result := runTLSConfFixtureDirect(t, catalog.ToolNginxConfig, map[string]string{path: body}, path, catalog.Pragmatic)
	if result.Target == nil || result.Target.Verdict != catalog.Error || !tlsConfHas(result, catalog.ReasonTLSConfValueUnresolved) {
		t.Fatalf("percent-variable TLS token passed: %+v", result.Target)
	}
}

func TestRound6IncludePathTokensRespectPlainPathRule(t *testing.T) {
	forms := []struct {
		value    string
		pathOnly bool
	}{
		{"\"/etc/nginx/weak.conf\"", true},
		{`\` + "/etc/nginx/weak.conf", false},
		{"${INCLUDE_PATH}", false},
	}
	for _, form := range forms {
		for _, tc := range []struct {
			tool  catalog.ToolID
			path  string
			body  string
			child string
		}{
			{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", "http { include " + form.value + "; server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; } }", "/etc/nginx/weak.conf"},
			{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", "Include " + form.value + "\n<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n", "/etc/apache2/weak.conf"},
			{catalog.ToolOpenSSLCNF, "/etc/ssl/openssl.cnf", opensslSystemDefault(".include " + form.value + "\nMinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n"), "/etc/ssl/weak.conf"},
		} {
			includePath := strings.Replace(form.value, "/etc/nginx/weak.conf", tc.child, 1)
			switch tc.tool {
			case catalog.ToolNginxConfig:
				tc.body = "http { include " + includePath + "; server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; } }"
			case catalog.ToolApacheConfig:
				tc.body = "Include " + includePath + "\n<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n"
			case catalog.ToolOpenSSLCNF:
				tc.body = opensslSystemDefault(".include " + includePath + "\nMinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n")
			}
			childContent := ""
			switch tc.tool {
			case catalog.ToolNginxConfig:
				childContent = "server { listen 8443 ssl; ssl_protocols TLSv1.0; ssl_ecdh_curve X25519; }\n"
			case catalog.ToolApacheConfig:
				childContent = "SSLProtocol all\n"
			case catalog.ToolOpenSSLCNF:
				childContent = "MinProtocol = TLSv1.0\nGroups = X25519\n"
			}
			files := map[string]string{tc.path: tc.body, tc.child: childContent}
			f := newFixture(t, files)
			opt := testOptions(f, 1000)
			opt.Path = tc.path
			opt.Profile = catalog.Pragmatic
			opt.OpenDir = func(p string, roots []string) (*os.File, []discover.ChainStat, discover.Reason, error) {
				return discover.OpenDirChainUnderRoots(f.base+p, f.roots(roots))
			}
			result := tlsConfRunOptions(tc.tool, opt)
			if result.Target == nil || form.pathOnly && result.Target.Verdict == catalog.Error || !form.pathOnly && result.Target.Verdict != catalog.Error {
				t.Errorf("%s include path verdict=%v; path-only=%v", tc.tool, result.Target, form.pathOnly)
			}
			openedChild := false
			for _, opened := range *f.opened {
				if opened == tc.child {
					openedChild = true
				}
			}
			if openedChild != form.pathOnly {
				t.Errorf("%s include child opened=%v; path-only=%v", tc.tool, openedChild, form.pathOnly)
			}
		}
	}
}

func TestRound6InactiveConditionalsFailClosed(t *testing.T) {
	apachePath := "/etc/apache2/apache2.conf"
	apache := "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n<IfDefine STRONG>\nSSLProtocol all\n</IfDefine>\n</VirtualHost>\n<VirtualHost *:8443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n</VirtualHost>\n"
	apacheResult := runTLSConfFixtureDirect(t, catalog.ToolApacheConfig, map[string]string{apachePath: apache}, apachePath, catalog.Pragmatic)
	if apacheResult.Target == nil || apacheResult.Target.Verdict != catalog.Error {
		t.Fatalf("IfDefine branch allowed a pass: %+v", apacheResult.Target)
	}

	haproxyPath := "/etc/haproxy/haproxy.cfg"
	haproxy := "frontend first\n bind :443 ssl ssl-min-ver TLSv1.3\n .if 0\n bind :8443 ssl ssl-min-ver TLSv1.0\n .endif\nfrontend sibling\n bind :9443 ssl ssl-min-ver TLSv1.3\n"
	haproxyResult := runTLSConfFixtureDirect(t, catalog.ToolHAProxyConfig, map[string]string{haproxyPath: haproxy}, haproxyPath, catalog.Pragmatic)
	if haproxyResult.Target == nil || haproxyResult.Target.Verdict != catalog.Error {
		t.Fatalf("HAProxy .if branch allowed a pass: %+v", haproxyResult.Target)
	}

	for _, tag := range []string{"<IfModule ssl_module>", "<ifmodule MOD_SSL.C>", "<IFMODULE MOD_SSL>", "<IfModule SSL_MODULE>"} {
		active := tag + "\n<VirtualHost *:443>\nSSLEngine on\nSSLProtocol all\n</VirtualHost>\n</IfModule>\n"
		activeResult := runTLSConfFixtureDirect(t, catalog.ToolApacheConfig, map[string]string{apachePath: active}, apachePath, catalog.Pragmatic)
		if activeResult.Target == nil || activeResult.Target.Verdict == catalog.Error || !tlsConfHas(activeResult, catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed) {
			t.Fatalf("positive SSL IfModule %q not treated active: %+v", tag, activeResult.Target)
		}
	}
}

func TestRound7ConditionalSectionAndBareVirtualHostFailClosed(t *testing.T) {
	haproxyPath := "/etc/haproxy/haproxy.cfg"
	haproxy := "global\n ssl-default-bind-options ssl-min-ver TLSv1.0\n.if 0\ndefaults shadow\n ssl-default-bind-options ssl-min-ver TLSv1.3\n.endif\nfrontend edge\n bind :443 ssl\n"
	haproxyResult := runTLSConfFixtureDirect(t, catalog.ToolHAProxyConfig, map[string]string{haproxyPath: haproxy}, haproxyPath, catalog.Pragmatic)
	if haproxyResult.Target == nil || haproxyResult.Target.Verdict != catalog.Error {
		t.Fatalf("conditional HAProxy defaults section discarded earlier weak state: %+v", haproxyResult.Target)
	}

	apachePath := "/etc/apache2/apache2.conf"
	apache := "SSLEngine on\nSSLProtocol all\n<IfDefine EDGE>\n<VirtualHost *:443>\n</VirtualHost>\n</IfDefine>\n<VirtualHost *:8443>\n</VirtualHost>\n"
	apacheResult := runTLSConfFixtureDirect(t, catalog.ToolApacheConfig, map[string]string{apachePath: apache}, apachePath, catalog.Pragmatic)
	if apacheResult.Target == nil || apacheResult.Target.Verdict != catalog.Error {
		t.Fatalf("bare conditional VirtualHost was omitted: %+v", apacheResult.Target)
	}

	for _, header := range []string{
		string(tlsconf.HAProxySectionGlobal),
		string(tlsconf.HAProxySectionDefaults),
		string(tlsconf.HAProxySectionFrontend),
		string(tlsconf.HAProxySectionListen),
		string(tlsconf.HAProxySectionBackend),
	} {
		for _, branch := range []string{
			".if 0\n" + header + " shadow\n.endif\n",
			".if 0\n.elif 1\n" + header + " shadow\n.endif\n",
			".if 0\n.else\n" + header + " shadow\n.endif\n",
		} {
			config := "global\n ssl-default-bind-options ssl-min-ver TLSv1.3\n" + branch + "frontend edge\n bind :443 ssl\n"
			result := runTLSConfFixtureDirect(t, catalog.ToolHAProxyConfig, map[string]string{haproxyPath: config}, haproxyPath, catalog.Pragmatic)
			if result.Target == nil || result.Target.Verdict != catalog.Error {
				t.Fatalf("conditional HAProxy %s header allowed pass: %+v", header, result.Target)
			}
		}
	}
	for _, branch := range []string{
		".if 0\n bind :443 ssl\n.endif\n",
		".if 0\n.elif 1\n bind :443 ssl\n.endif\n",
		".if 0\n.else\n bind :443 ssl\n.endif\n",
	} {
		config := "frontend edge\n" + branch + "frontend sibling\n bind :8443 ssl ssl-min-ver TLSv1.3\n"
		result := runTLSConfFixtureDirect(t, catalog.ToolHAProxyConfig, map[string]string{haproxyPath: config}, haproxyPath, catalog.Pragmatic)
		if result.Target == nil || result.Target.Verdict != catalog.Error {
			t.Fatalf("conditional HAProxy bind allowed pass: %+v", result.Target)
		}
	}
}

func TestRound7EscapedKeywordsCompactAssignmentsAndContinuationsFailClosed(t *testing.T) {
	nginxPath := "/etc/nginx/nginx.conf"
	nginxFiles := map[string]string{
		nginxPath:              "http { server { li\\sten 443 ssl; ssl_protocols TLSv1.0; } server { listen 8443 ssl; ssl_protocols TLSv1.3; } }",
		"/etc/nginx/weak.conf": "ssl_protocols TLSv1.0;",
	}
	nginx := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, nginxFiles), nginxPath)
	if nginx.Target == nil || nginx.Target.Verdict != catalog.Error || !tlsConfHas(nginx, catalog.ReasonTLSConfValueUnresolved) {
		t.Fatalf("escaped NGINX directive keyword passed: %+v", nginx.Target)
	}

	for _, config := range []string{
		"openssl_conf=\"init\"\n[init]\nssl_conf=ssl\n[ssl]\nsystem_default=tlsconf_default\n[tlsconf_default]\nMinProtocol=TLSv1.3\nGroups=X25519MLKEM768:secp384r1\n",
		opensslSystemDefault("DHParameters = \"dh.pem\"\nMinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n"),
	} {
		path := "/etc/ssl/openssl.cnf"
		result := runTLSConfFixtureDirect(t, catalog.ToolOpenSSLCNF, map[string]string{path: config, "/etc/ssl/dh.pem": "opaque"}, path, catalog.Pragmatic)
		if result.Target == nil || result.Target.Verdict != catalog.Error {
			t.Fatalf("quoted/compact OpenSSL assignment passed: %+v", result.Target)
		}
	}

	haproxyPath := "/etc/haproxy/haproxy.cfg"
	haproxy := "frontend edge\n bind :443 ssl \\\n ssl-min-ver TLSv1.0\nfrontend sibling\n bind :8443 ssl ssl-min-ver TLSv1.3\n"
	haproxyResult := runTLSConfFixtureDirect(t, catalog.ToolHAProxyConfig, map[string]string{haproxyPath: haproxy}, haproxyPath, catalog.Pragmatic)
	if haproxyResult.Target == nil || haproxyResult.Target.Verdict != catalog.Error {
		t.Fatalf("HAProxy line continuation bypassed plain-token gate: %+v", haproxyResult.Target)
	}

	apachePath := "/etc/apache2/apache2.conf"
	apache := "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3 \\\n+TLSv1.0\n</VirtualHost>\n<VirtualHost *:8443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n</VirtualHost>\n"
	apacheResult := runTLSConfFixtureDirect(t, catalog.ToolApacheConfig, map[string]string{apachePath: apache}, apachePath, catalog.Pragmatic)
	if apacheResult.Target == nil || apacheResult.Target.Verdict != catalog.Error {
		t.Fatalf("Apache line continuation bypassed plain-token gate: %+v", apacheResult.Target)
	}
}

func TestRound7CommentMarkersInsideQuotedTokensFailClosed(t *testing.T) {
	haproxyPath := "/etc/haproxy/haproxy.cfg"
	haproxy := "frontend primary\n bind :443 \"ssl#hidden\" ssl-min-ver TLSv1.3\nfrontend sibling\n bind :8443 ssl ssl-min-ver TLSv1.3\n"
	haproxyResult := runTLSConfFixtureDirect(t, catalog.ToolHAProxyConfig, map[string]string{haproxyPath: haproxy}, haproxyPath, catalog.Pragmatic)
	if haproxyResult.Target == nil || haproxyResult.Target.Verdict != catalog.Error {
		t.Fatalf("quoted HAProxy comment marker escaped plain-token gate: %+v", haproxyResult.Target)
	}

	apachePath := "/etc/apache2/apache2.conf"
	apache := "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol \"TLSv1.3#hidden\"\n</VirtualHost>\n<VirtualHost *:8443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n</VirtualHost>\n"
	apacheResult := runTLSConfFixtureDirect(t, catalog.ToolApacheConfig, map[string]string{apachePath: apache}, apachePath, catalog.Pragmatic)
	if apacheResult.Target == nil || apacheResult.Target.Verdict != catalog.Error {
		t.Fatalf("quoted Apache comment marker escaped plain-token gate: %+v", apacheResult.Target)
	}

	nginxPath := "/etc/nginx/nginx.conf"
	for _, tc := range []struct {
		tool   catalog.ToolID
		path   string
		config string
	}{
		{catalog.ToolNginxConfig, nginxPath, "http { server { listen 443 ssl; ssl_protocols TLSv1.3#hidden; ssl_ecdh_curve X25519MLKEM768:secp384r1; } server { listen 8443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; } }"},
		{catalog.ToolApacheConfig, apachePath, "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3#hidden\n</VirtualHost>\n<VirtualHost *:8443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n</VirtualHost>\n"},
		{catalog.ToolHAProxyConfig, haproxyPath, "frontend primary\n bind :443 ssl ssl-min-ver TLSv1.3#hidden\nfrontend sibling\n bind :8443 ssl ssl-min-ver TLSv1.3\n"},
		{catalog.ToolOpenSSLCNF, "/etc/ssl/openssl.cnf", opensslSystemDefault("MinProtocol = TLSv1.3#hidden\nGroups = X25519MLKEM768:secp384r1\n")},
	} {
		result := runTLSConfFixtureDirect(t, tc.tool, map[string]string{tc.path: tc.config}, tc.path, catalog.Pragmatic)
		if result.Target == nil || result.Target.Verdict != catalog.Error {
			t.Fatalf("comment marker inside token allowed pass for %s: %+v", tc.tool, result.Target)
		}
	}
}

func TestRound7NonPlainKnownStructureHeadersFailClosed(t *testing.T) {
	cases := []struct {
		name  string
		tool  catalog.ToolID
		path  string
		files map[string]string
	}{
		{
			name:  "nginx block header",
			tool:  catalog.ToolNginxConfig,
			path:  "/etc/nginx/nginx.conf",
			files: map[string]string{"/etc/nginx/nginx.conf": "http { \"server\" { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; } }"},
		},
		{
			name:  "nginx escaped block header",
			tool:  catalog.ToolNginxConfig,
			path:  "/etc/nginx/nginx.conf",
			files: map[string]string{"/etc/nginx/nginx.conf": "http { serv\\er { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; } }"},
		},
		{
			name:  "apache activation header",
			tool:  catalog.ToolApacheConfig,
			path:  "/etc/apache2/apache2.conf",
			files: map[string]string{"/etc/apache2/apache2.conf": "<\"VirtualHost\" *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n"},
		},
		{
			name:  "apache escaped activation header",
			tool:  catalog.ToolApacheConfig,
			path:  "/etc/apache2/apache2.conf",
			files: map[string]string{"/etc/apache2/apache2.conf": "<Virtual\\Host *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n</VirtualHost>\n"},
		},
		{
			name:  "haproxy section header",
			tool:  catalog.ToolHAProxyConfig,
			path:  "/etc/haproxy/haproxy.cfg",
			files: map[string]string{"/etc/haproxy/haproxy.cfg": "front\"end edge\n bind :443 ssl ssl-min-ver TLSv1.3 curves X25519MLKEM768:secp384r1\n"},
		},
		{
			name:  "haproxy escaped section header",
			tool:  catalog.ToolHAProxyConfig,
			path:  "/etc/haproxy/haproxy.cfg",
			files: map[string]string{"/etc/haproxy/haproxy.cfg": "front\\end edge\n bind :443 ssl ssl-min-ver TLSv1.3 curves X25519MLKEM768:secp384r1\n"},
		},
		{
			name:  "openssl section header",
			tool:  catalog.ToolOpenSSLCNF,
			path:  "/etc/ssl/openssl.cnf",
			files: map[string]string{"/etc/ssl/openssl.cnf": strings.Replace(opensslSystemDefault(""), "[tlsconf_default]", "[\"tlsconf_default\"]", 1)},
		},
		{
			name:  "openssl escaped section header",
			tool:  catalog.ToolOpenSSLCNF,
			path:  "/etc/ssl/openssl.cnf",
			files: map[string]string{"/etc/ssl/openssl.cnf": strings.Replace(opensslSystemDefault(""), "[tlsconf_default]", "[tlsconf\\_default]", 1)},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := runTLSConfFixtureDirect(t, tc.tool, tc.files, tc.path, catalog.Pragmatic)
			if result.Target == nil || result.Target.Verdict != catalog.Error {
				t.Fatalf("non-plain known structure header passed: %+v", result.Target)
			}
		})
	}
}

func TestRound7NonPlainArgumentsFailClosed(t *testing.T) {
	filesFor := func(entry, config string, extra map[string]string) map[string]string {
		files := map[string]string{entry: config}
		for name, content := range extra {
			files[name] = content
		}
		return files
	}
	run := func(name string, tool catalog.ToolID, entry, config string, extra map[string]string) {
		t.Run(name, func(t *testing.T) {
			result := runTLSConfFixtureDirect(t, tool, filesFor(entry, config, extra), entry, catalog.Pragmatic)
			if result.Target == nil || result.Target.Verdict != catalog.Error {
				t.Fatalf("non-plain argument allowed pass: %+v", result.Target)
			}
		})
	}
	runPathOnly := func(name string, tool catalog.ToolID, entry, config string, extra map[string]string) {
		t.Run(name, func(t *testing.T) {
			result := runTLSConfFixtureDirect(t, tool, filesFor(entry, config, extra), entry, catalog.Pragmatic)
			if result.Target == nil || result.Target.Verdict == catalog.Error {
				t.Fatalf("path-only token withheld crypto grades: %+v", result.Target)
			}
		})
	}
	forms := func(value string) []string {
		return []string{"\"" + value + "\"", r7EscapedArgument(value), "$TLS_VALUE"}
	}
	keywordForms := func(value string) []string {
		return []string{"\"" + value + "\"", r7EscapedArgument(value)}
	}

	nginxPath := "/etc/nginx/nginx.conf"
	nginxDH := map[string]string{"/etc/nginx/dh-3072.pem": dhOraclePEM(t, 3072)}
	nginxConfig := func(listen, protocols, groups, dh string) string {
		return "http {\nserver {\n" + listen + "\n" + protocols + "\n" + groups + "\n" + dh + "\n}\n}\n"
	}
	for index, value := range forms("443") {
		run("nginx listen address "+itoa(index), catalog.ToolNginxConfig, nginxPath, nginxConfig("listen "+value+" ssl;", "ssl_protocols TLSv1.3;", "ssl_ecdh_curve X25519MLKEM768:secp384r1;", "ssl_dhparam /etc/nginx/dh-3072.pem;"), nginxDH)
	}
	for index, value := range forms(string(tlsconf.NginxListenerTLS)) {
		run("nginx listen activation "+itoa(index), catalog.ToolNginxConfig, nginxPath, nginxConfig("listen 443 "+value+";", "ssl_protocols TLSv1.3;", "ssl_ecdh_curve X25519MLKEM768:secp384r1;", "ssl_dhparam /etc/nginx/dh-3072.pem;"), nginxDH)
	}
	for index, value := range forms(string(catalog.VersionTLS13)) {
		run("nginx protocol value "+itoa(index), catalog.ToolNginxConfig, nginxPath, nginxConfig("listen 443 ssl;", "ssl_protocols "+value+";", "ssl_ecdh_curve X25519MLKEM768:secp384r1;", "ssl_dhparam /etc/nginx/dh-3072.pem;"), nginxDH)
	}
	for index, value := range forms("X25519MLKEM768:secp384r1") {
		run("nginx group value "+itoa(index), catalog.ToolNginxConfig, nginxPath, nginxConfig("listen 443 ssl;", "ssl_protocols TLSv1.3;", "ssl_ecdh_curve "+value+";", "ssl_dhparam /etc/nginx/dh-3072.pem;"), nginxDH)
	}
	for index, value := range forms("/etc/nginx/dh-3072.pem") {
		config := nginxConfig("listen 443 ssl;", "ssl_protocols TLSv1.3;", "ssl_ecdh_curve X25519MLKEM768:secp384r1;", "ssl_dhparam "+value+";")
		if index == 0 {
			runPathOnly("nginx quoted dh path", catalog.ToolNginxConfig, nginxPath, config, nginxDH)
		} else {
			run("nginx dh path "+itoa(index), catalog.ToolNginxConfig, nginxPath, config, nginxDH)
		}
	}
	for index, value := range forms(string(tlsconf.NginxCommandGroups)) {
		config := "http {\nserver {\nlisten 443 ssl;\nssl_protocols TLSv1.3;\nssl_conf_command " + value + " X25519MLKEM768:secp384r1;\n}\n}\n"
		run("nginx SSLConf command argument "+itoa(index), catalog.ToolNginxConfig, nginxPath, config, nil)
	}
	for index, value := range forms("X25519MLKEM768:secp384r1") {
		config := "http {\nserver {\nlisten 443 ssl;\nssl_protocols TLSv1.3;\nssl_conf_command Groups " + value + ";\n}\n}\n"
		run("nginx SSLConf group argument "+itoa(index), catalog.ToolNginxConfig, nginxPath, config, nil)
	}
	for index, value := range forms("/etc/nginx/strong.conf") {
		extra := map[string]string{"/etc/nginx/strong.conf": "server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; }"}
		if index == 0 {
			runPathOnly("nginx quoted include path", catalog.ToolNginxConfig, nginxPath, "http { include "+value+"; }", extra)
		} else {
			run("nginx include path "+itoa(index), catalog.ToolNginxConfig, nginxPath, "http { include "+value+"; }", extra)
		}
	}
	for index, value := range keywordForms(string(tlsconf.NginxInclude)) {
		extra := map[string]string{"/etc/nginx/strong.conf": "server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; }"}
		run("nginx include keyword "+itoa(index), catalog.ToolNginxConfig, nginxPath, "http { "+value+" /etc/nginx/strong.conf; }", extra)
	}

	apachePath := "/etc/apache2/apache2.conf"
	apacheDH := map[string]string{"/etc/apache2/dh-3072.pem": dhOraclePEM(t, 3072)}
	apacheConfig := func(header, engine, protocol, groups, dh string) string {
		return header + "\nSSLEngine " + engine + "\nSSLProtocol -all +" + protocol + "\nSSLOpenSSLConfCmd Groups " + groups + "\nSSLOpenSSLConfCmd DHParameters " + dh + "\n</VirtualHost>\n"
	}
	for index, value := range forms("*:443") {
		run("apache virtualhost argument "+itoa(index), catalog.ToolApacheConfig, apachePath, apacheConfig("<VirtualHost "+value+">", string(tlsconf.ApacheValueOn), string(catalog.VersionTLS13), "X25519MLKEM768:secp384r1", "/etc/apache2/dh-3072.pem"), apacheDH)
	}
	for index, value := range forms(string(tlsconf.ApacheValueOn)) {
		run("apache engine argument "+itoa(index), catalog.ToolApacheConfig, apachePath, apacheConfig("<VirtualHost *:443>", value, string(catalog.VersionTLS13), "X25519MLKEM768:secp384r1", "/etc/apache2/dh-3072.pem"), apacheDH)
	}
	for index, value := range forms("-all") {
		run("apache protocol mode argument "+itoa(index), catalog.ToolApacheConfig, apachePath, "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol "+value+" +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n", nil)
	}
	for index, value := range forms(string(catalog.VersionTLS13)) {
		run("apache protocol value "+itoa(index), catalog.ToolApacheConfig, apachePath, apacheConfig("<VirtualHost *:443>", string(tlsconf.ApacheValueOn), value, "X25519MLKEM768:secp384r1", "/etc/apache2/dh-3072.pem"), apacheDH)
	}
	for index, value := range forms(string(tlsconf.ApacheCommandGroups)) {
		run("apache command argument "+itoa(index), catalog.ToolApacheConfig, apachePath, "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd "+value+" X25519MLKEM768:secp384r1\n</VirtualHost>\n", nil)
	}
	for index, value := range forms("X25519MLKEM768:secp384r1") {
		run("apache group value "+itoa(index), catalog.ToolApacheConfig, apachePath, apacheConfig("<VirtualHost *:443>", string(tlsconf.ApacheValueOn), string(catalog.VersionTLS13), value, "/etc/apache2/dh-3072.pem"), apacheDH)
	}
	for index, value := range forms(string(tlsconf.ApacheCommandDHParameters)) {
		run("apache dh command argument "+itoa(index), catalog.ToolApacheConfig, apachePath, "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\nSSLOpenSSLConfCmd "+value+" /etc/apache2/dh-3072.pem\n</VirtualHost>\n", apacheDH)
	}
	for index, value := range forms("/etc/apache2/dh-3072.pem") {
		config := apacheConfig("<VirtualHost *:443>", string(tlsconf.ApacheValueOn), string(catalog.VersionTLS13), "X25519MLKEM768:secp384r1", value)
		if index == 0 {
			runPathOnly("apache quoted dh path", catalog.ToolApacheConfig, apachePath, config, apacheDH)
		} else {
			run("apache dh path "+itoa(index), catalog.ToolApacheConfig, apachePath, config, apacheDH)
		}
	}
	for index, value := range forms("/etc/apache2/strong.conf") {
		extra := map[string]string{"/etc/apache2/strong.conf": "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n</VirtualHost>\n"}
		if index == 0 {
			runPathOnly("apache quoted include path", catalog.ToolApacheConfig, apachePath, "Include "+value+"\n", extra)
		} else {
			run("apache include path "+itoa(index), catalog.ToolApacheConfig, apachePath, "Include "+value+"\n", extra)
		}
	}
	for index, value := range keywordForms(string(tlsconf.ApacheInclude)) {
		extra := map[string]string{"/etc/apache2/strong.conf": "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n</VirtualHost>\n"}
		run("apache include keyword "+itoa(index), catalog.ToolApacheConfig, apachePath, value+" /etc/apache2/strong.conf\n", extra)
	}

	haproxyPath := "/etc/haproxy/haproxy.cfg"
	haproxyDH := map[string]string{"/etc/haproxy/dh-3072.pem": dhOraclePEM(t, 3072)}
	haproxyConfig := func(header, bind string) string {
		return "global\n ssl-default-bind-options ssl-min-ver TLSv1.3\n ssl-default-bind-curves X25519MLKEM768:secp384r1\n" + header + "\n " + bind + "\n"
	}
	bind := "bind :443 ssl ssl-min-ver TLSv1.3 curves X25519MLKEM768:secp384r1 ssl-dh-param-file /etc/haproxy/dh-3072.pem"
	for index, value := range forms("edge") {
		run("haproxy section argument "+itoa(index), catalog.ToolHAProxyConfig, haproxyPath, haproxyConfig("frontend "+value, bind), haproxyDH)
	}
	for index, value := range forms(":443") {
		run("haproxy bind address "+itoa(index), catalog.ToolHAProxyConfig, haproxyPath, haproxyConfig("frontend edge", strings.Replace(bind, ":443", value, 1)), haproxyDH)
	}
	for index, value := range forms(string(tlsconf.HAProxyKeywordSSL)) {
		run("haproxy bind activation "+itoa(index), catalog.ToolHAProxyConfig, haproxyPath, haproxyConfig("frontend edge", strings.Replace(bind, " ssl ", " "+value+" ", 1)), haproxyDH)
	}
	for index, value := range forms(string(tlsconf.HAProxySSLMinVer)) {
		run("haproxy version option "+itoa(index), catalog.ToolHAProxyConfig, haproxyPath, haproxyConfig("frontend edge", strings.Replace(bind, string(tlsconf.HAProxySSLMinVer), value, 1)), haproxyDH)
	}
	for index, value := range forms(string(catalog.VersionTLS13)) {
		run("haproxy version argument "+itoa(index), catalog.ToolHAProxyConfig, haproxyPath, haproxyConfig("frontend edge", strings.Replace(bind, string(catalog.VersionTLS13), value, 1)), haproxyDH)
	}
	for index, value := range forms(string(tlsconf.HAProxyKeywordCurves)) {
		run("haproxy curve option "+itoa(index), catalog.ToolHAProxyConfig, haproxyPath, haproxyConfig("frontend edge", strings.Replace(bind, string(tlsconf.HAProxyKeywordCurves), value, 1)), haproxyDH)
	}
	for index, value := range forms("X25519MLKEM768:secp384r1") {
		run("haproxy curve argument "+itoa(index), catalog.ToolHAProxyConfig, haproxyPath, haproxyConfig("frontend edge", strings.Replace(bind, "X25519MLKEM768:secp384r1", value, 1)), haproxyDH)
	}
	for index, value := range forms(string(tlsconf.HAProxyDHParamFile)) {
		run("haproxy dh option "+itoa(index), catalog.ToolHAProxyConfig, haproxyPath, haproxyConfig("frontend edge", strings.Replace(bind, string(tlsconf.HAProxyDHParamFile), value, 1)), haproxyDH)
	}
	for index, value := range forms("/etc/haproxy/dh-3072.pem") {
		run("haproxy dh argument "+itoa(index), catalog.ToolHAProxyConfig, haproxyPath, haproxyConfig("frontend edge", strings.Replace(bind, "/etc/haproxy/dh-3072.pem", value, 1)), haproxyDH)
	}

	opensslPath := "/etc/ssl/openssl.cnf"
	opensslDH := map[string]string{"/etc/ssl/dh-3072.pem": dhOraclePEM(t, 3072)}
	openssl := opensslSystemDefault("MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\nDHParameters = /etc/ssl/dh-3072.pem\n")
	for index, value := range forms("init") {
		run("openssl activation argument "+itoa(index), catalog.ToolOpenSSLCNF, opensslPath, strings.Replace(openssl, "openssl_conf = init", "openssl_conf = "+value, 1), opensslDH)
	}
	for index, value := range forms("tlsconf_default") {
		run("openssl system default argument "+itoa(index), catalog.ToolOpenSSLCNF, opensslPath, strings.Replace(openssl, "system_default = tlsconf_default", "system_default = "+value, 1), opensslDH)
	}
	for index, value := range forms(string(tlsconf.OpenSSLMinProtocol)) {
		run("openssl protocol key "+itoa(index), catalog.ToolOpenSSLCNF, opensslPath, strings.Replace(openssl, "MinProtocol = TLSv1.3", value+" = TLSv1.3", 1), opensslDH)
	}
	for index, value := range forms(string(catalog.VersionTLS13)) {
		run("openssl protocol value "+itoa(index), catalog.ToolOpenSSLCNF, opensslPath, strings.Replace(openssl, "MinProtocol = TLSv1.3", "MinProtocol = "+value, 1), opensslDH)
	}
	for index, value := range forms(string(tlsconf.OpenSSLGroups)) {
		run("openssl groups key "+itoa(index), catalog.ToolOpenSSLCNF, opensslPath, strings.Replace(openssl, "Groups = X25519MLKEM768:secp384r1", value+" = X25519MLKEM768:secp384r1", 1), opensslDH)
	}
	for index, value := range forms("X25519MLKEM768:secp384r1") {
		run("openssl groups value "+itoa(index), catalog.ToolOpenSSLCNF, opensslPath, strings.Replace(openssl, "Groups = X25519MLKEM768:secp384r1", "Groups = "+value, 1), opensslDH)
	}
	for index, value := range forms(string(tlsconf.OpenSSLDHParameters)) {
		run("openssl dh key "+itoa(index), catalog.ToolOpenSSLCNF, opensslPath, strings.Replace(openssl, "DHParameters = /etc/ssl/dh-3072.pem", value+" = /etc/ssl/dh-3072.pem", 1), opensslDH)
	}
	for index, value := range forms("/etc/ssl/dh-3072.pem") {
		run("openssl dh value "+itoa(index), catalog.ToolOpenSSLCNF, opensslPath, strings.Replace(openssl, "DHParameters = /etc/ssl/dh-3072.pem", "DHParameters = "+value, 1), opensslDH)
	}
	for index, value := range forms("/etc/ssl/strong.cnf") {
		extra := map[string]string{"/etc/ssl/strong.cnf": "MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n"}
		config := opensslSystemDefault("MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n")
		if index == 0 {
			runPathOnly("openssl quoted include path", catalog.ToolOpenSSLCNF, opensslPath, ".include "+value+"\n"+config, extra)
		} else {
			run("openssl include path "+itoa(index), catalog.ToolOpenSSLCNF, opensslPath, ".include "+value+"\n"+config, extra)
		}
	}
	for index, value := range keywordForms(string(tlsconf.OpenSSLInclude)) {
		extra := map[string]string{"/etc/ssl/strong.cnf": "MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n"}
		run("openssl include keyword "+itoa(index), catalog.ToolOpenSSLCNF, opensslPath, value+" /etc/ssl/strong.cnf\n"+openssl, extra)
	}
	for index, value := range forms(string(catalog.VersionTLS13)) {
		compact := strings.Replace(openssl, "MinProtocol = TLSv1.3", "MinProtocol="+value, 1)
		run("openssl compact protocol assignment "+itoa(index), catalog.ToolOpenSSLCNF, opensslPath, compact, opensslDH)
	}
	for index, value := range forms("X25519MLKEM768:secp384r1") {
		compact := strings.Replace(openssl, "Groups = X25519MLKEM768:secp384r1", "Groups="+value, 1)
		run("openssl compact groups assignment "+itoa(index), catalog.ToolOpenSSLCNF, opensslPath, compact, opensslDH)
	}
	for index, value := range forms("/etc/ssl/dh-3072.pem") {
		compact := strings.Replace(openssl, "DHParameters = /etc/ssl/dh-3072.pem", "DHParameters="+value, 1)
		run("openssl compact dh assignment "+itoa(index), catalog.ToolOpenSSLCNF, opensslPath, compact, opensslDH)
	}
}

func r7EscapedArgument(value string) string {
	if len(value) < 2 {
		return "\\" + value
	}
	return value[:1] + "\\" + value[1:]
}

func TestRound6CapErrorDetails(t *testing.T) {
	for input, want := range round6ConfigErrorDetails() {
		wrapped := fmt.Errorf("wrapped error: %w", input)
		if got := configParseErrorDetail(wrapped); got != want {
			t.Errorf("configParseErrorDetail(%v)=%q; want %q", wrapped, got, want)
		}
	}
}
