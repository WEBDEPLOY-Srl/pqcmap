// SPDX-License-Identifier: Apache-2.0
package local

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/caddyfile"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/wireguard"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

// testPSK returns a well-formed WireGuard key built at test time, so no key
// literal sits in the source tree.
func testPSK(fill byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32))
}

func wgConfig(psks ...string) string {
	var b strings.Builder
	b.WriteString("[Interface]\nPrivateKey = " + testPSK(0x11) + "\nListenPort = 51820\nAddress = 192.0.2.1/24\n\n")
	for i, psk := range psks {
		b.WriteString("[Peer]\nPublicKey = " + testPSK(byte(0x20+i)) + "\nAllowedIPs = 192.0.2.2/32\n")
		if psk != "" {
			b.WriteString("PresharedKey = " + psk + "\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}

// renderAll returns every output form of a result: the JSON, text (with its
// unchecked section), Markdown and Prometheus reports and every error
// message.
func renderAll(t *testing.T, res Result) [][]byte {
	t.Helper()
	r := report.New(catalog.Pragmatic, "test", "test")
	r.Unchecked = res.Unchecked
	if res.Target != nil {
		r.Targets = []report.Target{*res.Target}
	}
	r.Recount()
	return renderReport(t, r, res.Target)
}

func renderReport(t *testing.T, r report.Report, target *report.Target) [][]byte {
	t.Helper()
	var js, text, md, prom bytes.Buffer
	if err := r.JSON(&js); err != nil {
		t.Fatal(err)
	}
	if err := r.Text(&text); err != nil {
		t.Fatal(err)
	}
	if err := r.Markdown(&md); err != nil {
		t.Fatal(err)
	}
	if err := r.Prom(&prom); err != nil {
		t.Fatal(err)
	}
	out := [][]byte{js.Bytes(), text.Bytes(), md.Bytes(), prom.Bytes()}
	res := Result{Target: target}
	if res.Target != nil {
		for _, e := range res.Target.Errors {
			out = append(out, []byte(e.Message))
		}
	}
	return out
}

func leaks(outputs [][]byte, secrets ...string) bool {
	for _, o := range outputs {
		for _, s := range secrets {
			if s != "" && bytes.Contains(o, []byte(s)) {
				return true
			}
		}
	}
	return false
}

func TestLeakDetectorCatchesPlantedSecret(t *testing.T) {
	psk := testPSK(0x42)
	if !leaks([][]byte{[]byte(`{"detail":"` + psk + `"}`)}, psk) {
		t.Fatal("planted PSK not detected")
	}
	if leaks([][]byte{[]byte(`{"detail":"clean"}`)}, psk) {
		t.Fatal("false positive")
	}
	// A secret planted in an unchecked entry or a finding reaches every
	// renderer, so the per-format grep would catch it in each.
	r := report.New(catalog.Pragmatic, "test", "test")
	r.Unchecked = []report.Unchecked{{Kind: report.UncheckedKindFile, Subject: "/etc/wireguard/wg0.conf", Reason: report.UncheckedRootRequired, Detail: psk}}
	r.Targets = []report.Target{{ID: "audit://wireguard-config/etc/wireguard/wg0.conf", Tool: catalog.ToolWireGuardConfig, Address: "/etc/wireguard/wg0.conf", Name: psk,
		Verdict: catalog.Fail, Findings: []report.Finding{}, Errors: []report.Error{}}}
	r.Recount()
	for i, out := range renderReport(t, r, nil)[:4] {
		if !leaks([][]byte{out}, psk) {
			t.Errorf("renderer %d: planted secret not visible", i)
		}
	}
}

func runWG(t *testing.T, f fixture, euid int) Result {
	opt := testOptions(f, euid)
	opt.Path = "/etc/wireguard/wg0.conf"
	return RunWireGuard(context.Background(), opt)
}

func TestWireGuardPSK(t *testing.T) {
	pskA, pskB := testPSK(0x5a), testPSK(0x6b)
	for _, tc := range []struct {
		name   string
		config string
		reason catalog.Reason
		errors int
	}{
		{"all peers", wgConfig(pskA, pskB), catalog.ReasonWireGuardPSKAllPeersPresent, 0},
		{"one missing", wgConfig(pskA, ""), catalog.ReasonWireGuardPSKMissingOnPeers, 0},
		{"malformed", wgConfig(pskA, "not-a-key"), catalog.ReasonWireGuardPSKMissingOnPeers, 1},
		{"valid then malformed", wgConfig(pskA, pskB) + "PresharedKey = not-a-key\n", catalog.ReasonWireGuardPSKMissingOnPeers, 1},
		{"duplicate", wgConfig(pskA, pskB) + "PresharedKey = " + pskA + "\n", catalog.ReasonWireGuardPSKMissingOnPeers, 1},
		{"no peers", "[Interface]\nPrivateKey = " + testPSK(0x11) + "\n", catalog.ReasonWireGuardPSKNoPeers, 0},
		{"case and spacing", "[interface]\nprivatekey=" + testPSK(0x11) + "\n[PEER]\npresharedkey  =  " + pskA + "\n", catalog.ReasonWireGuardPSKAllPeersPresent, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, map[string]string{"/etc/wireguard/wg0.conf": tc.config})
			res := runWG(t, f, 0)
			if got := reasons(res.Target); !equal(got, want(tc.reason)) {
				t.Fatalf("reasons %v", got)
			}
			if len(res.Target.Errors) != tc.errors {
				t.Fatalf("errors %+v", res.Target.Errors)
			}
			if leaks(renderAll(t, res), pskA, pskB, testPSK(0x11), "not-a-key") {
				t.Fatal("key material in output")
			}
		})
	}
}

func TestWireGuardPeerCapWithholdsAllPresent(t *testing.T) {
	psk := testPSK(0x5a)
	var all, oneMissing strings.Builder
	all.WriteString("[Interface]\n")
	oneMissing.WriteString("[Interface]\n")
	for i := 0; i < 4097; i++ {
		all.WriteString("[Peer]\nPresharedKey = " + psk + "\n")
		if i == 3 {
			oneMissing.WriteString("[Peer]\n")
		} else {
			oneMissing.WriteString("[Peer]\nPresharedKey = " + psk + "\n")
		}
	}
	f := newFixture(t, map[string]string{"/etc/wireguard/wg0.conf": all.String()})
	res := runWG(t, f, 0)
	if len(res.Target.Findings) != 0 || res.Target.Verdict != catalog.Error || len(res.Target.Errors) != 1 || !strings.HasSuffix(res.Target.Errors[0].Message, string(wireguard.ProblemTooManyPeers)) {
		t.Fatalf("overflow graded: %v errors %+v", reasons(res.Target), res.Target.Errors)
	}
	if leaks(renderAll(t, res), psk) {
		t.Fatal("key material in output")
	}
	f = newFixture(t, map[string]string{"/etc/wireguard/wg0.conf": oneMissing.String()})
	res = runWG(t, f, 0)
	if got := reasons(res.Target); !equal(got, want(catalog.ReasonWireGuardPSKMissingOnPeers)) || res.Target.Findings[0].Observed[string(catalog.EvidencePeersOmitted)] != 1 {
		t.Fatalf("reasons %v observed %v", got, res.Target.Findings)
	}
}

func TestWireGuardMissingPeersObserved(t *testing.T) {
	f := newFixture(t, map[string]string{"/etc/wireguard/wg0.conf": wgConfig(testPSK(1), "", testPSK(2), "")})
	res := runWG(t, f, 0)
	data, _ := json.Marshal(res.Target.Findings[0].Observed)
	if string(data) != `{"peerCount":4,"peerIndexesWithoutPSK":[1,3],"peersWithoutPSK":2}` {
		t.Fatalf("observed %s", data)
	}
}

func TestWireGuardParseErrorsCarryLineOnly(t *testing.T) {
	f := newFixture(t, map[string]string{"/etc/wireguard/wg0.conf": "PresharedKey = " + testPSK(9) + "\n[Peer\njunk line\n"})
	res := runWG(t, f, 0)
	var msgs []string
	for _, e := range res.Target.Errors {
		if e.Code != codes.CodeParseError {
			t.Fatalf("code %s", e.Code)
		}
		msgs = append(msgs, e.Message)
	}
	if strings.Join(msgs, "|") != "/etc/wireguard/wg0.conf: line 1: key_outside_section|/etc/wireguard/wg0.conf: line 2: malformed_section_header|/etc/wireguard/wg0.conf: line 3: not_key_value" {
		t.Fatalf("messages %q", msgs)
	}
	if leaks(renderAll(t, res), testPSK(9), "junk") {
		t.Fatal("line content in output")
	}
}

func TestWireGuardUnreadableFileIsRootRequired(t *testing.T) {
	skipAsRoot(t)
	psk := testPSK(1)
	f := newFixture(t, nil)
	f.write(t, "/etc/wireguard/wg0.conf", wgConfig(psk), 0)
	res := runWG(t, f, 1000)
	if res.Target != nil || len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedRootRequired ||
		!strings.HasSuffix(res.Unchecked[0].Detail, "/etc/wireguard/wg0.conf: rerun with sudo") {
		t.Fatalf("result %+v", res)
	}
	if leaks(renderAll(t, res), psk) {
		t.Fatal("PSK in unchecked output")
	}
}

func TestRootOnlyGlobAttemptedOnlyAtEUIDZero(t *testing.T) {
	f := newFixture(t, map[string]string{"/etc/wireguard/wg0.conf": wgConfig(testPSK(1)), "/etc/wireguard/wg1.conf": wgConfig()})
	entries, unchecked := DefaultEntries(catalog.ToolWireGuardConfig, testOptions(f, 1000))
	if len(entries) != 0 || len(*f.globbed) != 0 || len(*f.opened) != 0 {
		t.Fatalf("non-root touched root-only files: entries %v globbed %v opened %v", entries, *f.globbed, *f.opened)
	}
	if len(unchecked) != 1 || unchecked[0].Reason != report.UncheckedRootRequired || unchecked[0].Subject != "/etc/wireguard/*.conf" || !strings.HasSuffix(unchecked[0].Detail, "rerun with sudo") {
		t.Fatalf("unchecked %+v", unchecked)
	}
	entries, unchecked = DefaultEntries(catalog.ToolWireGuardConfig, testOptions(f, 0))
	if strings.Join(entries, ",") != "/etc/wireguard/wg0.conf,/etc/wireguard/wg1.conf" || len(unchecked) != 0 || strings.Join(*f.globbed, ",") != "/etc/wireguard/*.conf" {
		t.Fatalf("root entries %v unchecked %v globbed %v", entries, unchecked, *f.globbed)
	}
}

func TestDefaultEntriesSkipDropInsAndHostKeys(t *testing.T) {
	f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": "", "/etc/caddy/caddy.json": "{}", "/etc/caddy/conf.d/x": ""})
	entries, unchecked := DefaultEntries(catalog.ToolCaddyfile, testOptions(f, 1000))
	if strings.Join(entries, ",") != "/etc/caddy/Caddyfile,/etc/caddy/caddy.json" {
		t.Fatalf("entries %v", entries)
	}
	if len(unchecked) != 1 || unchecked[0].Subject != "/var/lib/caddy/.config/caddy/autosave.json" {
		t.Fatalf("unchecked %+v", unchecked)
	}
	entries, _ = DefaultEntries(catalog.ToolSSHDConfig, testOptions(f, 1000))
	if strings.Join(entries, ",") != "/etc/ssh/sshd_config" {
		t.Fatalf("sshd entries %v", entries)
	}
	for _, tc := range []struct {
		tool catalog.ToolID
		path string
		want bool
	}{
		{catalog.ToolSSHDConfig, "/etc/ssh/sshd_config", true},
		{catalog.ToolSSHDConfig, "/etc/ssh/sshd_config.d/10.conf", false},
		{catalog.ToolSSHDConfig, "/etc/ssh/ssh_host_ed25519_key.pub", false},
		{catalog.ToolCaddyfile, "/etc/caddy/conf.d/site", false},
		{catalog.ToolCaddyfile, "/var/lib/caddy/.config/caddy/autosave.json", true},
		{catalog.ToolNginxConfig, "/etc/nginx/nginx.conf", true},
		{catalog.ToolNginxConfig, "/etc/nginx/conf.d/site.conf", false},
		{catalog.ToolApacheConfig, "/etc/apache2/apache2.conf", true},
		{catalog.ToolApacheConfig, "/etc/apache2/sites-enabled/site.conf", false},
		{catalog.ToolApacheConfig, "/etc/httpd/conf/httpd.conf", true},
		{catalog.ToolApacheConfig, "/etc/httpd/conf.d/ssl.conf", false},
		{catalog.ToolHAProxyConfig, "/etc/haproxy/haproxy.cfg", true},
		{catalog.ToolHAProxyConfig, "/etc/haproxy/conf.d/site.cfg", false},
		{catalog.ToolOpenSSLCNF, "/etc/ssl/openssl.cnf", true},
		{catalog.ToolOpenSSLCNF, "/etc/pki/tls/openssl.cnf", true},
		{catalog.ToolOpenSSLCNF, "/etc/crypto-policies/back-ends/opensslcnf.config", true},
		{catalog.ToolOpenSSLCNF, "/etc/ssl/conf.d/site.cnf", false},
		{catalog.ToolPostfixConfig, "/etc/postfix/main.cf", true},
		{catalog.ToolPostfixConfig, "/etc/postfix/master.cf", false},
		{catalog.ToolSSHClientConfig, "/etc/ssh/ssh_config", true},
		{catalog.ToolSSHClientConfig, "/etc/ssh/ssh_config.d/50-redhat.conf", false},
		{catalog.ToolDovecotConfig, "/etc/dovecot/dovecot.conf", true},
		{catalog.ToolDovecotConfig, "/etc/dovecot/conf.d/10-ssl.conf", false},
		{catalog.ToolX509File, "/etc/ssl/private/x.key", true},
	} {
		if got := IsEntry(tc.tool, tc.path); got != tc.want {
			t.Errorf("IsEntry(%s, %s) = %v", tc.tool, tc.path, got)
		}
	}
}

func TestRound9TLSConfigDefaultEntriesUseMainFiles(t *testing.T) {
	cases := []struct {
		tool catalog.ToolID
		want []string
	}{
		{catalog.ToolNginxConfig, []string{"/etc/nginx/nginx.conf"}},
		{catalog.ToolApacheConfig, []string{"/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf"}},
		{catalog.ToolHAProxyConfig, []string{"/etc/haproxy/haproxy.cfg"}},
		{catalog.ToolOpenSSLCNF, []string{"/etc/ssl/openssl.cnf", catalog.ConfigRootOpenSSLBackend(), "/etc/pki/tls/openssl.cnf"}},
		{catalog.ToolPostfixConfig, []string{"/etc/postfix/main.cf"}},
		{catalog.ToolSSHClientConfig, []string{"/etc/ssh/ssh_config"}},
		{catalog.ToolDovecotConfig, []string{"/etc/dovecot/dovecot.conf"}},
	}
	for _, tc := range cases {
		entries, unchecked := DefaultEntries(tc.tool, Options{})
		if strings.Join(entries, ",") != strings.Join(tc.want, ",") || len(unchecked) != 0 {
			t.Errorf("%s default entries=%v unchecked=%v; want %v", tc.tool, entries, unchecked, tc.want)
		}
	}
}

const caddyfileFixture = `{
	key_type p384
}

(tlshardening) {
	tls {
		curves x25519mlkem768 secp384r1
		protocols tls1.3
	}
}

a.example.org {
	import tlshardening
	reverse_proxy localhost:8080
}

b.example.org,
c.example.org {
	handle {
		tls {
			key_type ed25519
			curves x25519mlkem768 x25519
		}
	}
}

import conf.d/*
`

const caddyConfD = `d.example.org {
	tls /etc/caddy/certs/d.pem /etc/caddy/certs/d.key
}

http://plain.example.org {
	respond "hi"
}

e.example.org {
	tls {
		curves {$CURVES}
		key_type rsa2048
	}
}
`

func runCaddy(t *testing.T, f fixture, p string) Result {
	opt := testOptions(f, 1000)
	opt.Path = p
	return RunCaddyfile(context.Background(), opt)
}

func observedSites(t *report.Target) map[catalog.Reason]string {
	out := map[catalog.Reason]string{}
	for _, f := range t.Findings {
		var sites []string
		for _, s := range f.Observed[string(catalog.EvidenceSites)].([]string) {
			sites = append(sites, s)
		}
		out[f.Reason] = strings.Join(sites, " | ")
	}
	return out
}

func TestCaddyfileSitesSnippetsImports(t *testing.T) {
	f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": caddyfileFixture, "/etc/caddy/conf.d/d.caddy": caddyConfD})
	res := runCaddy(t, f, "/etc/caddy/Caddyfile")
	got := observedSites(res.Target)
	wantSites := map[catalog.Reason]string{
		catalog.ReasonCaddyTLSCurvesHybridP384Only: "a.example.org",
		catalog.ReasonCaddyTLSCurvesIncludeWeak:    "b.example.org, c.example.org",
		catalog.ReasonCaddyTLSCurvesUnset:          "d.example.org",
		catalog.ReasonCaddyTLSKeyTypeP384OrRSA4096: "a.example.org",
		catalog.ReasonCaddyTLSKeyTypeEd25519:       "b.example.org, c.example.org",
		catalog.ReasonCaddyTLSKeyTypeRSA2048:       "e.example.org",
		catalog.ReasonCaddyTLSProtocolsTLS13Only:   "a.example.org",
		catalog.ReasonCaddyTLSProtocolsAllowTLS12:  "b.example.org, c.example.org | d.example.org | e.example.org",
	}
	if len(got) != len(wantSites) {
		t.Fatalf("findings %v", got)
	}
	for r, s := range wantSites {
		if got[r] != s {
			t.Errorf("%s: sites %q, want %q", r, got[r], s)
		}
	}
	first := res.Target.Findings[0].Observed
	if manual := first[string(catalog.EvidenceManualCertSites)].([]string); strings.Join(manual, ",") != "d.example.org" {
		t.Errorf("manual certificate sites %v", manual)
	}
	if unknown := first[string(catalog.EvidenceUnknownValues)].([]string); strings.Join(unknown, ",") != "{$CURVES}" {
		t.Errorf("unknown values %v", unknown)
	}
	// e.example.org's curves hold a placeholder: that grade is withheld and
	// reported, the site's other settings are still graded.
	if res.Target.Verdict != catalog.Warn || len(res.Target.Errors) != 1 || res.Target.Errors[0].Code != codes.CodeUnsupported ||
		res.Target.Errors[0].Message != "/etc/caddy/Caddyfile: e.example.org: curves has a value the audit cannot resolve; not graded" {
		t.Errorf("verdict %s errors %+v", res.Target.Verdict, res.Target.Errors)
	}
}

func caddyReasonsFor(t *report.Target, label string) []string {
	var out []string
	for _, f := range t.Findings {
		for _, s := range f.Observed[string(catalog.EvidenceSites)].([]string) {
			if s == label {
				out = append(out, string(f.Reason))
			}
		}
	}
	return out
}

func TestCaddyUnresolvedValuesWithholdGrades(t *testing.T) {
	config := `curves.example.org {
	tls {
		curves x25519mlkem768 {$CURVES}
		protocols tls1.3
		key_type p384
	}
}

keytype.example.org {
	tls {
		curves x25519mlkem768
		protocols tls1.3
		key_type {$KEY_TYPE}
	}
}

protocols.example.org {
	tls {
		curves x25519mlkem768
		protocols {$MIN_TLS}
		key_type p384
	}
}

maxproto.example.org {
	tls {
		protocols tls1.3 tls1.4
		key_type p384
	}
}
`
	f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": config})
	res := runCaddy(t, f, "/etc/caddy/Caddyfile")
	for _, tc := range []struct {
		label string
		want  []catalog.Reason
	}{
		{"curves.example.org", []catalog.Reason{catalog.ReasonCaddyTLSKeyTypeP384OrRSA4096, catalog.ReasonCaddyTLSProtocolsTLS13Only}},
		{"keytype.example.org", []catalog.Reason{catalog.ReasonCaddyTLSCurvesHybridP384Only, catalog.ReasonCaddyTLSProtocolsTLS13Only}},
		{"protocols.example.org", []catalog.Reason{catalog.ReasonCaddyTLSCurvesHybridP384Only, catalog.ReasonCaddyTLSKeyTypeP384OrRSA4096}},
		{"maxproto.example.org", []catalog.Reason{catalog.ReasonCaddyTLSCurvesUnset, catalog.ReasonCaddyTLSKeyTypeP384OrRSA4096}},
	} {
		got := caddyReasonsFor(res.Target, tc.label)
		sort.Strings(got)
		if !equal(got, want(tc.want...)) {
			t.Errorf("%s: reasons %v want %v", tc.label, got, tc.want)
		}
	}
	var msgs []string
	for _, e := range res.Target.Errors {
		if e.Code != codes.CodeUnsupported {
			t.Fatalf("code %s", e.Code)
		}
		msgs = append(msgs, e.Message)
	}
	sort.Strings(msgs)
	wantMsgs := []string{
		"/etc/caddy/Caddyfile: curves.example.org: curves has a value the audit cannot resolve; not graded",
		"/etc/caddy/Caddyfile: keytype.example.org: key_type has a value the audit cannot resolve; not graded",
		"/etc/caddy/Caddyfile: maxproto.example.org: protocols has a value the audit cannot resolve; not graded",
		"/etc/caddy/Caddyfile: protocols.example.org: protocols has a value the audit cannot resolve; not graded",
	}
	if !equal(msgs, wantMsgs) {
		t.Fatalf("errors %q", msgs)
	}
}

func TestCaddyUnresolvedGlobalKeyTypeAndJSON(t *testing.T) {
	f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": "{\n\tkey_type {$KT}\n}\n\nsite.example.org {\n}\n\nown.example.org {\n\ttls {\n\t\tkey_type p384\n\t}\n}\n"})
	res := runCaddy(t, f, "/etc/caddy/Caddyfile")
	if got := caddyReasonsFor(res.Target, "site.example.org"); strings.Contains(strings.Join(got, ","), string(caddyfile.DirectiveKeyType)) {
		t.Fatalf("inherited unresolved key type graded: %v", got)
	}
	if got := caddyReasonsFor(res.Target, "own.example.org"); !strings.Contains(strings.Join(got, ","), string(catalog.ReasonCaddyTLSKeyTypeP384OrRSA4096)) {
		t.Fatalf("own key type not graded: %v", got)
	}
	doc := `{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"tls_connection_policies":[
 {"match":{"sni":["x.example.org"]},"curves":["x25519mlkem768","{env.CURVE}"],"protocol_min":"tls1.9"}]}}},
 "tls":{"automation":{"policies":[{"subjects":["x.example.org"],"key_type":"p999"}]}}}}`
	f = newFixture(t, map[string]string{"/etc/caddy/caddy.json": doc})
	res = runCaddy(t, f, "/etc/caddy/caddy.json")
	if len(res.Target.Findings) != 0 || len(res.Target.Errors) != 3 || res.Target.Verdict != catalog.Error {
		t.Fatalf("findings %v errors %+v", reasons(res.Target), res.Target.Errors)
	}
}

func TestCaddyTokenLimitWithholdsGrades(t *testing.T) {
	filler := "filler.example.org {\n\trespond " + strings.Repeat("t ", 1<<16) + "\n}\n"
	late := "late.example.org {\n\ttls {\n\t\tcurves x25519\n\t}\n}\n"
	for name, files := range map[string]map[string]string{
		"main":     {"/etc/caddy/Caddyfile": filler + late},
		"imported": {"/etc/caddy/Caddyfile": "early.example.org {\n}\nimport conf.d/*\n", "/etc/caddy/conf.d/big": filler + late},
	} {
		t.Run(name, func(t *testing.T) {
			res := runCaddy(t, newFixture(t, files), "/etc/caddy/Caddyfile")
			if len(res.Target.Findings) != 0 || res.Target.Verdict != catalog.Error {
				t.Fatalf("graded a partial parse: %v", reasons(res.Target))
			}
			var msgs []string
			for _, e := range res.Target.Errors {
				msgs = append(msgs, e.Message)
			}
			joined := strings.Join(msgs, "|")
			if !strings.Contains(joined, string(caddyfile.ProblemParseBudget)) || !strings.Contains(joined, "configuration only partly read; caddy.tls not graded") {
				t.Fatalf("errors %q", msgs)
			}
		})
	}
}

func TestCaddyfileSingleSiteWithoutBraces(t *testing.T) {
	f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": "example.org\n\ntls {\n\tprotocols tls1.3\n\tcurves x25519mlkem768\n}\n"})
	res := runCaddy(t, f, "/etc/caddy/Caddyfile")
	if got := reasons(res.Target); !equal(got, want(catalog.ReasonCaddyTLSCurvesHybridP384Only, catalog.ReasonCaddyTLSProtocolsTLS13Only, catalog.ReasonCaddyTLSKeyTypeDefault)) {
		t.Fatalf("reasons %v", got)
	}
}

func TestCaddyfileCurvesWithoutHybrid(t *testing.T) {
	f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": "example.org {\n\ttls {\n\t\tcurves secp384r1\n\t}\n}\n"})
	res := runCaddy(t, f, "/etc/caddy/Caddyfile")
	if got := reasonsOf(catalog.CheckCaddyTLS, res.Target); !equal(got, want(catalog.ReasonCaddyTLSCurvesNoHybrid, catalog.ReasonCaddyTLSProtocolsAllowTLS12, catalog.ReasonCaddyTLSKeyTypeDefault)) {
		t.Fatalf("reasons %v", got)
	}
}

func TestCaddyfileHostileInput(t *testing.T) {
	for _, content := range []string{
		"example.org {\n\ttls {\n",
		"example.org {\n\trespond \"unterminated\n}\n",
		"(loop) {\n\timport loop\n}\nsite.example.org {\n\timport loop\n}\n",
		strings.Repeat("{\n", 5000),
		"\xff\xfe {\n}\n",
	} {
		f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": content})
		res := runCaddy(t, f, "/etc/caddy/Caddyfile")
		if res.Target == nil {
			t.Fatalf("no target for %q", content[:min(len(content), 20)])
		}
	}
}

func TestCaddyfileImportCycleIsBounded(t *testing.T) {
	f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": "import Caddyfile\nsite.example.org {\n}\n"})
	res := runCaddy(t, f, "/etc/caddy/Caddyfile")
	found := false
	for _, e := range res.Target.Errors {
		if strings.Contains(e.Message, "import_") {
			found = true
		}
	}
	if !found {
		t.Fatalf("errors %+v", res.Target.Errors)
	}
}

const caddyJSONFixture = `{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"tls_connection_policies":[
 {"match":{"sni":["x.example.org"]},"curves":["x25519mlkem768","secp384r1"],"protocol_min":"tls1.3"},{}]},
 "plain":{"listen":[":80"]}}},
 "tls":{"automation":{"policies":[{"subjects":["x.example.org"],"key_type":"rsa4096"}]}}}}`

func TestCaddyJSON(t *testing.T) {
	f := newFixture(t, map[string]string{"/etc/caddy/caddy.json": caddyJSONFixture})
	res := runCaddy(t, f, "/etc/caddy/caddy.json")
	got := observedSites(res.Target)
	wantSites := map[catalog.Reason]string{
		catalog.ReasonCaddyTLSCurvesHybridP384Only: "x.example.org",
		catalog.ReasonCaddyTLSCurvesUnset:          "server srv0 default policy",
		catalog.ReasonCaddyTLSProtocolsTLS13Only:   "x.example.org",
		catalog.ReasonCaddyTLSProtocolsAllowTLS12:  "server srv0 default policy",
		catalog.ReasonCaddyTLSKeyTypeP384OrRSA4096: "x.example.org",
	}
	if len(got) != len(wantSites) {
		t.Fatalf("findings %v", got)
	}
	for r, s := range wantSites {
		if got[r] != s {
			t.Errorf("%s: %q want %q", r, got[r], s)
		}
	}
	f = newFixture(t, map[string]string{"/etc/caddy/caddy.json": "{not json"})
	res = runCaddy(t, f, "/etc/caddy/caddy.json")
	if len(res.Target.Errors) != 2 || res.Target.Errors[0].Code != codes.CodeParseError || res.Target.Errors[1].Code != codes.CodeParseError {
		t.Fatalf("errors %+v", res.Target.Errors)
	}
}

func TestOversizeFileIsParseError(t *testing.T) {
	f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": strings.Repeat("#", 1<<20)})
	if res := runCaddy(t, f, "/etc/caddy/Caddyfile"); len(res.Target.Errors) != 0 {
		t.Fatalf("exactly 1 MiB rejected: %+v", res.Target.Errors)
	}
	f = newFixture(t, map[string]string{"/etc/caddy/Caddyfile": strings.Repeat("#", 1<<20+1)})
	res := runCaddy(t, f, "/etc/caddy/Caddyfile")
	if res.Target.Verdict != catalog.Error || res.Target.Errors[0].Code != codes.CodeParseError || !strings.HasSuffix(res.Target.Errors[0].Message, "larger than 1 MiB") {
		t.Fatalf("errors %+v", res.Target.Errors)
	}
}

func TestPathOutsideRootsIsUnchecked(t *testing.T) {
	f := newFixture(t, map[string]string{"/srv/caddy/Caddyfile": "example.org {\n}\n"})
	res := runCaddy(t, f, "/srv/caddy/Caddyfile")
	if res.Target != nil || len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedPathOutsideRoots || !strings.Contains(res.Unchecked[0].Detail, "--allow-root /srv/caddy") {
		t.Fatalf("result %+v", res)
	}
	opt := testOptions(f, 1000)
	opt.Path, opt.AllowRoots = "/srv/caddy/Caddyfile", []string{"/srv/caddy"}
	if res := RunCaddyfile(context.Background(), opt); res.Target == nil {
		t.Fatalf("--allow-root not honoured: %+v", res.Unchecked)
	}
}

func TestNotRegularFile(t *testing.T) {
	f := newFixture(t, nil)
	if err := os.MkdirAll(f.path("/etc/caddy/Caddyfile"), 0o755); err != nil {
		t.Fatal(err)
	}
	res := runCaddy(t, f, "/etc/caddy/Caddyfile")
	if res.Target != nil || len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedNotRegularFile {
		t.Fatalf("result %+v", res)
	}
}

func TestHostileFileNamesAreSanitized(t *testing.T) {
	f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": "example.org {\n}\n"})
	name := "/etc/caddy/Cad\x1b[31mdyfile"
	f.symlink(t, "Caddyfile", name)
	res := runCaddy(t, f, name)
	if res.Target == nil || strings.ContainsRune(res.Target.ID+res.Target.Address+res.Target.Name, 0x1b) {
		t.Fatalf("target %+v", res.Target)
	}
}

func TestCaddyUnreadableImportWithholdsGrades(t *testing.T) {
	site := "site.example.org {\n\ttls {\n\t\tcurves x25519mlkem768\n\t}\n}\n"
	partial := func(t *testing.T, res Result, problem caddyfile.ProblemKind) {
		t.Helper()
		if res.Target == nil || len(res.Target.Findings) != 0 || res.Target.Verdict != catalog.Error {
			t.Fatalf("graded a partly read configuration: %+v", res.Target)
		}
		var msgs []string
		for _, e := range res.Target.Errors {
			msgs = append(msgs, e.Message)
		}
		joined := strings.Join(msgs, "|")
		if !strings.Contains(joined, "line 1: "+string(problem)) || !strings.Contains(joined, "configuration only partly read; caddy.tls not graded") {
			t.Fatalf("errors %q", msgs)
		}
	}
	t.Run("escaping link", func(t *testing.T) {
		f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": "import extra\n" + site, "/root/extra": site})
		f.symlink(t, f.path("/root/extra"), "/etc/caddy/extra")
		res := runCaddy(t, f, "/etc/caddy/Caddyfile")
		partial(t, res, caddyfile.ProblemImportUnreadable)
		if len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedSymlinkEscape {
			t.Fatalf("unchecked %+v", res.Unchecked)
		}
	})
	t.Run("outside the roots", func(t *testing.T) {
		f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": "import /srv/caddy/extra\n" + site, "/srv/caddy/extra": site})
		res := runCaddy(t, f, "/etc/caddy/Caddyfile")
		partial(t, res, caddyfile.ProblemImportUnreadable)
		if len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedPathOutsideRoots {
			t.Fatalf("unchecked %+v", res.Unchecked)
		}
	})
	t.Run("too large", func(t *testing.T) {
		f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": "import big\n" + site, "/etc/caddy/big": strings.Repeat("#", 1<<20+1)})
		partial(t, runCaddy(t, f, "/etc/caddy/Caddyfile"), caddyfile.ProblemImportUnreadable)
	})
	t.Run("missing literal import", func(t *testing.T) {
		f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": "import absent\n" + site})
		partial(t, runCaddy(t, f, "/etc/caddy/Caddyfile"), caddyfile.ProblemImportMissing)
	})
	t.Run("unreadable file", func(t *testing.T) {
		skipAsRoot(t)
		f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": "import secret\n" + site})
		f.write(t, "/etc/caddy/secret", site, 0)
		res := runCaddy(t, f, "/etc/caddy/Caddyfile")
		partial(t, res, caddyfile.ProblemImportUnreadable)
		if len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedRootRequired {
			t.Fatalf("unchecked %+v", res.Unchecked)
		}
	})
	t.Run("unreadable glob directory", func(t *testing.T) {
		skipAsRoot(t)
		f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": "import conf.d/*\n" + site, "/etc/caddy/conf.d/x": site})
		if err := os.Chmod(f.path("/etc/caddy/conf.d"), 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(f.path("/etc/caddy/conf.d"), 0o755)
		partial(t, runCaddy(t, f, "/etc/caddy/Caddyfile"), caddyfile.ProblemImportUnreadable)
	})
	t.Run("glob without matches is complete", func(t *testing.T) {
		f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": "import conf.d/*\n" + site})
		res := runCaddy(t, f, "/etc/caddy/Caddyfile")
		if len(res.Target.Errors) != 0 || len(res.Target.Findings) == 0 {
			t.Fatalf("findings %v errors %+v", reasons(res.Target), res.Target.Errors)
		}
	})
}
