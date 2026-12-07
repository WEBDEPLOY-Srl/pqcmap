// SPDX-License-Identifier: Apache-2.0
package names

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"path"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

type fakeOpener struct {
	files map[string]string
	reads []string
	globs int
}

func (f *fakeOpener) under(p string, roots []string) bool {
	for _, r := range roots {
		if strings.HasPrefix(p, r+"/") {
			return true
		}
	}
	return false
}

func (f *fakeOpener) ReadFile(p string, roots []string) []byte {
	f.reads = append(f.reads, p)
	content, ok := f.files[p]
	if !ok || !f.under(p, roots) {
		return nil
	}
	return []byte(content)
}

func (f *fakeOpener) Glob(pattern string, roots []string) []string {
	f.globs++
	var out []string
	for p := range f.files {
		if ok, _ := path.Match(pattern, p); ok && f.under(p, roots) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func render(names []Name) string {
	var parts []string
	for _, n := range names {
		parts = append(parts, fmt.Sprintf("%s:%d/%s", n.Name, n.Port, n.Source))
	}
	return strings.Join(parts, " ")
}

func TestCaddyfileSiteAddresses(t *testing.T) {
	op := &fakeOpener{files: map[string]string{
		CaddyfilePath: `{
	email admin@example.org
}

(common) {
	encode gzip
}

example.org, www.example.org {
	import common
	reverse_proxy localhost:8080
}

https://api.example.org:8443/v1 {
	respond "ok"
}

:9000 {
	respond "port only"
}

http://plain.example.org {
}

localhost {
}

*.wild.example.org {
	tls internal
}

{$SITE_ADDRESS} {
}
import sites/*.caddy
`,
		"/etc/caddy/sites/a.caddy": "shop.example.org {\n}\n",
		"/etc/caddy/sites/b.caddy": "bad\xffname.example.org, blog.example.org:443 {\n}\n",
		"/etc/caddy/other.txt":     "never.example.org {\n}\n",
	}}
	res := Caddyfile(op)
	want := "example.org:443/caddyfile www.example.org:443/caddyfile api.example.org:8443/caddyfile shop.example.org:443/caddyfile blog.example.org:443/caddyfile"
	if got := render(res.Names); got != want || !res.Read {
		t.Fatalf("names %s\nwant  %s", got, want)
	}
	if fmt.Sprint(res.Wildcards) != "[*.wild.example.org]" {
		t.Fatalf("wildcards %v", res.Wildcards)
	}
}

func TestCaddyfileSingleSiteWithoutBraces(t *testing.T) {
	op := &fakeOpener{files: map[string]string{CaddyfilePath: "# comment\n" + "example.org\n\nreverse_proxy localhost:9000\n"}}
	if got := render(Caddyfile(op).Names); got != "example.org:443/caddyfile" {
		t.Fatalf("names %s", got)
	}
}

func TestCaddyfileImportLoopAndMissingFile(t *testing.T) {
	op := &fakeOpener{files: map[string]string{
		CaddyfilePath:           "import /etc/caddy/loop.caddy\n",
		"/etc/caddy/loop.caddy": "import /etc/caddy/Caddyfile\nloop.example.org {\n}\n",
	}}
	if got := render(Caddyfile(op).Names); got != "loop.example.org:443/caddyfile" {
		t.Fatalf("names %s", got)
	}
	if res := Caddyfile(&fakeOpener{files: map[string]string{}}); res.Read || len(res.Names) != 0 {
		t.Fatalf("missing Caddyfile: %+v", res)
	}
}

func TestCaddyfileImportBounds(t *testing.T) {
	var many strings.Builder
	for i := 0; i < 100; i++ {
		many.WriteString(fmt.Sprintf("import /etc/caddy/none%d/*.caddy\n", i))
	}
	op := &fakeOpener{files: map[string]string{CaddyfilePath: many.String() + "site.example.org {\n}\n"}}
	res := Caddyfile(op)
	if op.globs != maxImportsPerFile || res.OmittedImports != 100-maxImportsPerFile || render(res.Names) != "site.example.org:443/caddyfile" {
		t.Fatalf("globs=%d omitted=%d names=%s", op.globs, res.OmittedImports, render(res.Names))
	}
	files := map[string]string{CaddyfilePath: "import /etc/caddy/sites/*.caddy\n"}
	for i := 0; i < 80; i++ {
		files[fmt.Sprintf("/etc/caddy/sites/s%02d.caddy", i)] = fmt.Sprintf("import /etc/caddy/deeper/*.caddy\ns%02d.example.org {\n}\n", i)
	}
	op = &fakeOpener{files: files}
	res = Caddyfile(op)
	if op.globs > maxImportFiles || len(op.reads) > maxImportFiles || res.OmittedImports == 0 {
		t.Fatalf("globs=%d reads=%d omitted=%d", op.globs, len(op.reads), res.OmittedImports)
	}
}

func TestCaddyfileOverlongLineSkipped(t *testing.T) {
	op := &fakeOpener{files: map[string]string{CaddyfilePath: strings.Repeat("x", MaxLineBytes+1) + " {\n}\nok.example.org {\n}\n"}}
	if got := render(Caddyfile(op).Names); got != "ok.example.org:443/caddyfile" {
		t.Fatalf("names %s", got)
	}
}

func TestCaddyJSON(t *testing.T) {
	op := &fakeOpener{files: map[string]string{
		"/etc/caddy/caddy.json": `{"apps":{"tls":{"automation":{"policies":[{"subjects":["tls.example.org","*.wild.example.org"]}]}},
			"http":{"servers":{"srv0":{"listen":[":443",":8443",":80"],"routes":[{"match":[{"host":["route.example.org"]}]}]}}}}}`,
		CaddyAutosavePath:     `{"apps":{"tls":{"automation":{"policies":[{"subjects":["auto.example.org"]}]}}}}`,
		"/etc/caddy/bad.json": `{not json`,
	}}
	res := CaddyJSON(op, false)
	if got := render(res.Names); got != "tls.example.org:443/caddy-json route.example.org:443/caddy-json route.example.org:8443/caddy-json" {
		t.Fatalf("names %s", got)
	}
	if fmt.Sprint(res.Wildcards) != "[*.wild.example.org]" {
		t.Fatalf("wildcards %v", res.Wildcards)
	}
	for _, r := range op.reads {
		if r == CaddyAutosavePath {
			t.Fatal("autosave read in a non-root run")
		}
	}
	if got := render(CaddyJSON(op, true).Names); !strings.Contains(got, "auto.example.org:443") {
		t.Fatalf("root run names %s", got)
	}
}

func TestCaddyJSONCapsNameCandidatesAcrossPorts(t *testing.T) {
	var data strings.Builder
	data.WriteString(`{"apps":{"http":{"servers":{"s":{"listen":[`)
	for i := 0; i < 66; i++ {
		if i > 0 {
			data.WriteByte(',')
		}
		fmt.Fprintf(&data, "%q", fmt.Sprintf(":%d", 1000+i))
	}
	data.WriteString(`],"routes":[`)
	for i := 0; i < 66; i++ {
		if i > 0 {
			data.WriteByte(',')
		}
		fmt.Fprintf(&data, `{"match":[{"host":["name-%d.example.invalid"]}]}`, i)
	}
	data.WriteString(`]}}}}}`)
	op := &fakeOpener{files: map[string]string{"/etc/caddy/fuzz.json": data.String()}}
	result := CaddyJSON(op, false)
	if len(result.Names) != maxNameCandidates || result.OmittedNames == 0 {
		t.Fatalf("names=%d omitted=%d; want cap %d and truncation", len(result.Names), result.OmittedNames, maxNameCandidates)
	}
}

func TestNginxServerNames(t *testing.T) {
	op := &fakeOpener{files: map[string]string{
		"/etc/nginx/nginx.conf":            "http { include conf.d/*.conf; }\n",
		"/etc/nginx/sites-enabled/default": "server {\n listen 443 ssl;\n server_name _;\n}\nserver { server_name a.example.org b.example.org; # comment c.example.org\n}\n",
		"/etc/nginx/conf.d/x.conf":         "server_name ~^(?<sub>.+)\\.example\\.org$ *.wild.example.org .dot.example.org $hostname real.example.org;",
		"/etc/nginx/conf.d/skip.txt":       "server_name skip.example.org;",
	}}
	res := Nginx(op)
	if got := render(res.Names); got != "a.example.org:443/nginx b.example.org:443/nginx real.example.org:443/nginx" {
		t.Fatalf("names %s", got)
	}
	if len(res.Wildcards) != 2 {
		t.Fatalf("wildcards %v", res.Wildcards)
	}
}

func TestPostfixMyHostname(t *testing.T) {
	op := &fakeOpener{files: map[string]string{PostfixMainCF: "# myhostname = commented.example.org\nmyhostname = mail.example.org\nmydomain = example.org\nmyorigin = $mydomain\n"}}
	result := Postfix(op)
	if got := render(result.Names); got != "mail.example.org:25/postfix mail.example.org:465/postfix mail.example.org:587/postfix" {
		t.Fatalf("names %s", got)
	}
	if strings.Join(result.MailDomains, ",") != "example.org" {
		t.Fatalf("mail domains %v", result.MailDomains)
	}
	op = &fakeOpener{files: map[string]string{PostfixMainCF: "myhostname = host.$mydomain\n"}}
	if res := Postfix(op); len(res.Names) != 0 || !res.Read {
		t.Fatalf("parameter expansion accepted: %+v", res)
	}
}

func TestHostnameFallback(t *testing.T) {
	op := &fakeOpener{files: map[string]string{
		HostnamePath: "web1\n",
		HostsPath:    "127.0.0.1 localhost\n127.0.1.1 web1.example.org web1 # local\n",
	}}
	if got := render(Hostname(op).Names); got != "web1.example.org:443/hostname" {
		t.Fatalf("names %s", got)
	}
	op = &fakeOpener{files: map[string]string{HostnamePath: "web2\n"}}
	if got := render(Hostname(op).Names); got != "web2:443/hostname" {
		t.Fatalf("names %s", got)
	}
}

func TestCertificateSANs(t *testing.T) {
	var dns []string
	for i := 0; i < 30; i++ {
		dns = append(dns, fmt.Sprintf("s%02d.example.org", i))
	}
	dns = append(dns, "*.example.org", "S00.EXAMPLE.ORG", "192.0.2.1")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "s00.example.org"}, DNSNames: dns, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	got := CertificateSANs([]*x509.Certificate{cert})
	if len(got) != 30 || got[0] != "s00.example.org" {
		t.Fatalf("sans %d %v", len(got), got)
	}
	names := FromSANs(got, 8443)
	if len(names) != 30 || names[0].Port != 8443 || names[0].Source != report.NameSourceCertificateSANs {
		t.Fatalf("names %v", names[:1])
	}
}

func TestClean(t *testing.T) {
	for raw, want := range map[string]string{"Example.ORG.": "example.org", "a-b.example.org": "a-b.example.org"} {
		if got, ok := Clean(raw); !ok || got != want {
			t.Errorf("%q: %q %v", raw, got, ok)
		}
	}
	for _, raw := range []string{"", "*.example.org", "localhost", "192.0.2.1", "::1", "-a.example.org", "a_b.example.org", strings.Repeat("a", 64) + ".example.org", "\xff.example.org", strings.Repeat("a.", 130) + "org"} {
		if got, ok := Clean(raw); ok {
			t.Errorf("%q accepted as %q", raw, got)
		}
	}
}
