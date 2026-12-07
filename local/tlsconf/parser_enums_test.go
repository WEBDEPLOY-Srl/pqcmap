// SPDX-License-Identifier: Apache-2.0

package tlsconf

import (
	"strings"
	"testing"
)

func TestParserDirectiveAndKeywordParsersUseSoftwareCaseRules(t *testing.T) {
	cases := []struct {
		name string
		got  string
		want string
		err  error
	}{
		{"nginx directive", string(mustParseNginxDirective(t, string(NginxSSLProtocols))), string(NginxSSLProtocols), nil},
		{"nginx keyword", string(mustParseNginxKeyword(t, string(NginxBlockServer))), string(NginxBlockServer), nil},
		{"apache directive", string(mustParseApacheDirective(t, "sslprotocol")), string(ApacheSSLProtocol), nil},
		{"apache keyword", string(mustParseApacheKeyword(t, "virtualhost")), string(ApacheTagVirtualHost), nil},
		{"haproxy directive", string(mustParseHAProxyDirective(t, "SSL-DEFAULT-BIND-CURVES")), string(HAProxySSLDefaultBindCurves), nil},
		{"haproxy keyword", string(mustParseHAProxyKeyword(t, "FRONTEND")), string(HAProxySectionFrontend), nil},
		{"openssl directive", string(mustParseOpenSSLDirective(t, "TLS.MINPROTOCOL")), string(OpenSSLTLSMinProtocol), nil},
		{"openssl keyword", string(mustParseOpenSSLKeyword(t, "TLS.")), string(OpenSSLSectionKeywordTLS), nil},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s parsed %q; want %q", tc.name, tc.got, tc.want)
		}
	}
	for _, raw := range []string{strings.ToUpper(string(NginxSSLProtocols)), strings.ToUpper(string(NginxBlockServer))} {
		if _, err := ParseNginxDirective(raw); err == nil && raw == strings.ToUpper(string(NginxSSLProtocols)) {
			t.Errorf("case-variant NGINX directive accepted: %q", raw)
		}
		if _, err := ParseNginxKeyword(raw); err == nil && raw == strings.ToUpper(string(NginxBlockServer)) {
			t.Errorf("case-variant NGINX keyword accepted: %q", raw)
		}
	}
}

func TestParseDirectiveRejectsUnknownAndSoftwareKeywordValues(t *testing.T) {
	for _, raw := range []string{"not-a-directive", string(ApacheProtocolAll)} {
		if value, ok := ParseDirective(raw); ok || value != "" {
			t.Errorf("ParseDirective(%q) = %q, %v; want empty, false", raw, value, ok)
		}
	}
}

func mustParseNginxDirective(t *testing.T, raw string) NginxDirective {
	t.Helper()
	value, err := ParseNginxDirective(raw)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func mustParseNginxKeyword(t *testing.T, raw string) NginxKeyword {
	t.Helper()
	value, err := ParseNginxKeyword(raw)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func mustParseApacheDirective(t *testing.T, raw string) ApacheDirective {
	t.Helper()
	value, err := ParseApacheDirective(raw)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func mustParseApacheKeyword(t *testing.T, raw string) ApacheKeyword {
	t.Helper()
	value, err := ParseApacheKeyword(raw)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func mustParseHAProxyDirective(t *testing.T, raw string) HAProxyDirective {
	t.Helper()
	value, err := ParseHAProxyDirective(raw)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func mustParseHAProxyKeyword(t *testing.T, raw string) HAProxyKeyword {
	t.Helper()
	value, err := ParseHAProxyKeyword(raw)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func mustParseOpenSSLDirective(t *testing.T, raw string) OpenSSLDirective {
	t.Helper()
	value, err := ParseOpenSSLDirective(raw)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func mustParseOpenSSLKeyword(t *testing.T, raw string) OpenSSLKeyword {
	t.Helper()
	value, err := ParseOpenSSLKeyword(raw)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
