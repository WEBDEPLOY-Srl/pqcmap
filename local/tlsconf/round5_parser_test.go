// SPDX-License-Identifier: Apache-2.0

package tlsconf

import (
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

func TestRound5NginxQuoteOnlyStartsAtTokenBoundary(t *testing.T) {
	input := []byte("http { server { listen 443 ssl; add_header X it's; ssl_protocols TLSv1.0; } }")
	obs, _, err := ParseConfig(input, SoftwareNginx)
	if err != nil {
		t.Fatal(err)
	}
	var server *Observation
	for i := range obs.Contexts {
		if obs.Contexts[i].Scope == ScopeServer {
			server = &obs.Contexts[i]
		}
	}
	if server == nil || server.MinVersion != catalog.VersionTLS10 {
		t.Fatalf("inline apostrophe swallowed later directive: %+v", obs.Contexts)
	}
}

func TestRound5HAProxyTokenizerQuotesEscapesAndComments(t *testing.T) {
	input := []byte("frontend edge\n bind :443 \"ssl\" ssl-min-ver TLSv1.0 # comment\n")
	obs, _, err := ParseConfig(input, SoftwareHAProxy)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs.Contexts) == 0 || !obs.Contexts[0].TLSContext || !obs.Contexts[0].TLSStatusUnresolved || !containsDirective(obs.Contexts[0].Unresolved, DirectiveUnknown) {
		t.Fatalf("quoted bind options did not fail closed: %+v", obs.Contexts)
	}
	for _, malformed := range []string{"frontend x\n bind :443 \"ssl\n", "frontend x\n bind :443 'ssl\n"} {
		if _, _, err := ParseConfig([]byte(malformed), SoftwareHAProxy); err == nil {
			t.Errorf("malformed quoting accepted: %q", malformed)
		}
	}
}

func TestRound5ApacheRelativeProtocolStartsAtDefaultSet(t *testing.T) {
	obs, _, err := ParseConfig([]byte("<VirtualHost *:443>\nSSLEngine on\nSSLProtocol +TLSv1.3\n</VirtualHost>\n"), SoftwareApache)
	if err != nil {
		t.Fatal(err)
	}
	var serving *Observation
	for i := range obs.Contexts {
		if obs.Contexts[i].Scope == ScopeServer {
			serving = &obs.Contexts[i]
		}
	}
	if serving == nil || serving.MinVersion != catalog.VersionTLS10 {
		t.Fatalf("relative SSLProtocol default set not retained: %+v", obs.Contexts)
	}
}

func TestRound5ApachePlaceholderEngineWithholdsStatus(t *testing.T) {
	obs, _, err := ParseConfig([]byte("<VirtualHost *:443>\nSSLEngine ${ENGINE}\n</VirtualHost>\n"), SoftwareApache)
	if err != nil {
		t.Fatal(err)
	}
	for _, context := range obs.Contexts {
		if context.Scope == ScopeServer && context.TLSContext && context.TLSStatusUnresolved && containsDirective(context.Unresolved, DirectiveSSLEngine) {
			return
		}
	}
	t.Fatalf("placeholder TLS status not withheld: %+v", obs.Contexts)
}

func containsDirective(values []Directive, wanted Directive) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func TestRound5HAProxyIncludeIsUnknownAndFailClosed(t *testing.T) {
	obs, includes, err := ParseConfig([]byte("frontend edge\n include weak.cfg\n bind :443 ssl\n"), SoftwareHAProxy)
	if err != nil {
		t.Fatal(err)
	}
	if len(includes) != 0 || len(obs.Unparsed) == 0 || !strings.Contains(strings.Join([]string{string(obs.Unparsed[0])}, " "), string(DirectiveUnknown)) {
		t.Fatalf("HAProxy include accepted: includes=%+v observation=%+v", includes, obs)
	}
}
