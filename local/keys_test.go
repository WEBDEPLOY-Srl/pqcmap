// SPDX-License-Identifier: Apache-2.0
package local

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

type keyKind int

const (
	keyP256 keyKind = iota
	keyP384
	keyRSA2048
	keyRSA3072
	keyEd25519
	keyMLDSA65
)

func newKey(t *testing.T, k keyKind) (crypto.Signer, crypto.PublicKey) {
	t.Helper()
	var signer crypto.Signer
	var err error
	switch k {
	case keyP256:
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case keyP384:
		signer, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case keyRSA2048:
		signer, err = rsa.GenerateKey(rand.Reader, 2048)
	case keyRSA3072:
		signer, err = rsa.GenerateKey(rand.Reader, 3072)
	case keyEd25519:
		_, signer, err = ed25519.GenerateKey(rand.Reader)
	case keyMLDSA65:
		var key *mldsa.PrivateKey
		key, err = mldsa.GenerateKey(mldsa.MLDSA65())
		if err == nil {
			signer = key
		}
	}
	if err != nil {
		t.Skipf("key generation unavailable: %v", err)
	}
	return signer, signer.Public()
}

// certPEM issues a certificate for pub, signed by parent (self-signed when
// parent is nil).
func certPEM(t *testing.T, signer crypto.Signer, pub crypto.PublicKey, parentKey crypto.Signer, parent *x509.Certificate) ([]byte, *x509.Certificate) {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "example.org"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: parent == nil, BasicConstraintsValid: true}
	if parent == nil {
		parent, parentKey = tmpl, signer
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
	if err != nil {
		t.Skipf("certificate creation unavailable: %v", err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), c
}

func keyPEM(t *testing.T, signer crypto.Signer) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// keyChunks are base64 fragments of a PEM key body; none may appear in any
// output.
func keyChunks(keyPEM []byte) []string {
	block, _ := pem.Decode(keyPEM)
	body := base64.StdEncoding.EncodeToString(block.Bytes)
	var out []string
	for i := 0; i+24 <= len(body); i += 24 {
		out = append(out, body[i:i+24])
	}
	return out
}

func runX509(t *testing.T, f fixture, p string, euid int) Result {
	opt := testOptions(f, euid)
	opt.Path = p
	return RunX509File(context.Background(), opt)
}

func TestX509CertificatesByKeyType(t *testing.T) {
	for _, tc := range []struct {
		kind   keyKind
		reason catalog.Reason
	}{
		{keyP256, catalog.ReasonTLSCertificateKeyP256},
		{keyP384, catalog.ReasonTLSCertificateKeyP384},
		{keyRSA2048, catalog.ReasonTLSCertificateKeyRSA2048To3071},
		{keyRSA3072, catalog.ReasonTLSCertificateKeyRSA3072OrMore},
		{keyEd25519, catalog.ReasonTLSCertificateKeyEd25519},
		{keyMLDSA65, catalog.ReasonTLSCertificateKeyMLDSA44Or65},
	} {
		signer, pub := newKey(t, tc.kind)
		cert, _ := certPEM(t, signer, pub, nil, nil)
		f := newFixture(t, map[string]string{"/etc/ssl/certs/site.pem": string(cert)})
		res := runX509(t, f, "/etc/ssl/certs/site.pem", 1000)
		if got := reasons(res.Target); !equal(got, want(tc.reason)) {
			t.Errorf("%s: reasons %v", tc.reason, got)
			continue
		}
		if src := res.Target.Findings[0].Observed[string(catalog.EvidenceSource)]; src != string(catalog.CertificateSourceFile) {
			t.Errorf("source %v", src)
		}
	}
}

func TestX509ChainAndDER(t *testing.T) {
	caKey, caPub := newKey(t, keyRSA2048)
	caPEM, ca := certPEM(t, caKey, caPub, nil, nil)
	leafKey, leafPub := newKey(t, keyP384)
	leafPEM, _ := certPEM(t, leafKey, leafPub, caKey, ca)
	f := newFixture(t, map[string]string{"/etc/ssl/certs/chain.pem": string(leafPEM) + string(caPEM)})
	res := runX509(t, f, "/etc/ssl/certs/chain.pem", 1000)
	if got := reasons(res.Target); !equal(got, want(catalog.ReasonTLSCertificateKeyP384, catalog.ReasonTLSCertificateChainBelowLeaf)) {
		t.Fatalf("reasons %v", got)
	}
	block, _ := pem.Decode(leafPEM)
	f = newFixture(t, map[string]string{"/etc/ssl/certs/leaf.der": string(block.Bytes)})
	if got := reasons(runX509(t, f, "/etc/ssl/certs/leaf.der", 1000).Target); !equal(got, want(catalog.ReasonTLSCertificateKeyP384)) {
		t.Fatalf("DER reasons %v", got)
	}
}

func TestX509CertificateCapIsReported(t *testing.T) {
	strongKey, strongPub := newKey(t, keyP384)
	strong, _ := certPEM(t, strongKey, strongPub, nil, nil)
	weakKey, weakPub := newKey(t, keyP256)
	weak, _ := certPEM(t, weakKey, weakPub, nil, nil)
	// 16 certificates with a weak 16th are fully read: the chain finding
	// appears and nothing is truncated.
	sixteen := strings.Repeat(string(strong), 15) + string(weak)
	f := newFixture(t, map[string]string{"/etc/ssl/certs/16.pem": sixteen, "/etc/ssl/certs/17.pem": strings.Repeat(string(strong), 16) + string(weak)})
	res := runX509(t, f, "/etc/ssl/certs/16.pem", 1000)
	if got := reasons(res.Target); !equal(got, want(catalog.ReasonTLSCertificateKeyP384, catalog.ReasonTLSCertificateChainBelowLeaf)) || len(res.Unchecked) != 0 {
		t.Fatalf("16: reasons %v unchecked %+v", got, res.Unchecked)
	}
	// With a weak 17th certificate the cap is reported and the chain grade
	// is marked incomplete instead of looking clean.
	res = runX509(t, f, "/etc/ssl/certs/17.pem", 1000)
	if len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedTruncated || res.Unchecked[0].Subject != "/etc/ssl/certs/17.pem" ||
		res.Unchecked[0].Detail != "omitted 1 certificates past the first 16; chain grading incomplete" {
		t.Fatalf("17: unchecked %+v", res.Unchecked)
	}
	if got := reasons(res.Target); !equal(got, want(catalog.ReasonTLSCertificateKeyP384)) {
		t.Fatalf("17: reasons %v", got)
	}
	if res.Target.Findings[0].Observed[string(catalog.EvidenceChainIncomplete)] != true {
		t.Fatalf("17: observed %v", res.Target.Findings[0].Observed)
	}
}

func TestX509LetsEncryptLiveLinks(t *testing.T) {
	signer, pub := newKey(t, keyP384)
	cert, _ := certPEM(t, signer, pub, nil, nil)
	f := newFixture(t, map[string]string{"/etc/letsencrypt/archive/example.org/cert1.pem": string(cert)})
	f.symlink(t, "../../archive/example.org/cert1.pem", "/etc/letsencrypt/live/example.org/cert.pem")
	entries, unchecked := DefaultEntries(catalog.ToolX509File, testOptions(f, 0))
	if len(entries) != 1 || entries[0] != "/etc/letsencrypt/live/example.org/cert.pem" || len(unchecked) != 0 {
		t.Fatalf("entries %v unchecked %v", entries, unchecked)
	}
	res := runX509(t, f, entries[0], 0)
	if got := reasons(res.Target); !equal(got, want(catalog.ReasonTLSCertificateKeyP384)) {
		t.Fatalf("reasons %v unchecked %v", got, res.Unchecked)
	}
}

func TestX509KeyFileFallbackOnlyAtEUIDZero(t *testing.T) {
	for _, tc := range []struct {
		kind   keyKind
		reason catalog.Reason
	}{{keyRSA3072, catalog.ReasonTLSCertificateKeyRSA3072OrMore}, {keyP256, catalog.ReasonTLSCertificateKeyP256}, {keyEd25519, catalog.ReasonTLSCertificateKeyEd25519}, {keyMLDSA65, catalog.ReasonTLSCertificateKeyMLDSA44Or65}} {
		signer, _ := newKey(t, tc.kind)
		key := keyPEM(t, signer)
		f := newFixture(t, nil)
		f.write(t, "/etc/ssl/private/bare.key", string(key), 0o600)
		res := runX509(t, f, "/etc/ssl/private/bare.key", 1000)
		if res.Target != nil || len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedRootRequired {
			t.Fatalf("non-root: result %+v", res)
		}
		if leaks(renderAll(t, res), keyChunks(key)...) {
			t.Fatal("private key bytes in unchecked output")
		}
		for _, p := range *f.opened {
			if p == "/etc/ssl/private/bare.key" {
				t.Fatal("non-root run opened the key file")
			}
		}
		res = runX509(t, f, "/etc/ssl/private/bare.key", 0)
		if got := reasons(res.Target); !equal(got, want(tc.reason)) {
			t.Fatalf("root reasons %v errors %+v", got, res.Target.Errors)
		}
		if src := res.Target.Findings[0].Observed[string(catalog.EvidenceSource)]; src != string(catalog.CertificateSourcePrivateKey) {
			t.Fatalf("source %v", src)
		}
		if leaks(renderAll(t, res), keyChunks(key)...) {
			t.Fatal("private key bytes in output")
		}
	}
}

func TestKeyLeakDetectorCatchesPlantedChunk(t *testing.T) {
	signer, pub := newKey(t, keyP256)
	cert, _ := certPEM(t, signer, pub, nil, nil)
	key := keyPEM(t, signer)
	f := newFixture(t, map[string]string{"/etc/ssl/certs/site.pem": string(cert)})
	outputs := renderAll(t, runX509(t, f, "/etc/ssl/certs/site.pem", 1000))
	chunks := keyChunks(key)
	if leaks(outputs, chunks...) {
		t.Fatal("clean output flagged")
	}
	planted := append([][]byte{}, outputs...)
	planted[0] = append(append([]byte{}, outputs[0]...), []byte(`"detail":"`+chunks[len(chunks)/2]+`"`)...)
	if !leaks(planted, chunks...) {
		t.Fatal("planted private-key chunk not detected")
	}
}

func TestX509SiblingCertificatePreferred(t *testing.T) {
	signer, pub := newKey(t, keyP384)
	cert, _ := certPEM(t, signer, pub, nil, nil)
	key := keyPEM(t, signer)
	f := newFixture(t, map[string]string{"/etc/ssl/certs/site.pem": string(cert)})
	f.write(t, "/etc/ssl/private/site.key", string(key), 0o600)
	res := runX509(t, f, "/etc/ssl/private/site.key", 1000)
	if got := reasons(res.Target); !equal(got, want(catalog.ReasonTLSCertificateKeyP384)) {
		t.Fatalf("reasons %v", got)
	}
	for _, p := range *f.opened {
		if p == "/etc/ssl/private/site.key" {
			t.Fatal("key file opened although a sibling certificate exists")
		}
	}
	if from := res.Target.Findings[0].Observed[string(catalog.EvidenceCertificateFile)]; from != "/etc/ssl/certs/site.pem" {
		t.Fatalf("certificate file %v", from)
	}
}

func TestX509EncryptedKeyAndGarbage(t *testing.T) {
	f := newFixture(t, nil)
	f.write(t, "/etc/ssl/private/enc.key", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n", 0o600)
	f.write(t, "/etc/ssl/certs/junk.pem", "not a certificate\n", 0o644)
	res := runX509(t, f, "/etc/ssl/private/enc.key", 0)
	if res.Target.Verdict != catalog.Error || res.Target.Errors[0].Code != codes.CodeUnsupported {
		t.Fatalf("encrypted: %+v", res.Target)
	}
	res = runX509(t, f, "/etc/ssl/certs/junk.pem", 0)
	if res.Target.Verdict != catalog.Error || res.Target.Errors[0].Code != codes.CodeParseError {
		t.Fatalf("garbage: %+v", res.Target)
	}
}

func runJWKS(t *testing.T, f fixture, p string) Result {
	opt := testOptions(f, 1000)
	opt.Path = p
	return RunJWKSFile(context.Background(), opt)
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestJWKS(t *testing.T) {
	rsa2048, _ := newKey(t, keyRSA2048)
	rsa3072, _ := newKey(t, keyRSA3072)
	secret := b64url([]byte("symmetric-secret-material"))
	privateD := b64url([]byte("private-exponent-material"))
	doc := `{"keys":[
 {"kty":"RSA","kid":"r2048","n":"` + b64url(rsa2048.Public().(*rsa.PublicKey).N.Bytes()) + `","e":"AQAB","d":"` + privateD + `"},
 {"kty":"RSA","kid":"r3072","n":"` + b64url(rsa3072.Public().(*rsa.PublicKey).N.Bytes()) + `","e":"AQAB"},
 {"kty":"EC","kid":"p256","crv":"P-256","x":"AA","y":"AA"},
 {"kty":"OKP","kid":"ed","crv":"Ed25519","x":"AA"},
 {"kty":"AKP","kid":"ml","alg":"ML-DSA-65","pub":"AA"},
 {"kty":"oct","kid":"hmac","k":"` + secret + `"},
 {"kty":"OKP","kid":"x","crv":"X25519","x":"AA"},
 {"kty":"RSA","kid":"bad","n":"!!!"}
]}`
	f := newFixture(t, map[string]string{"/srv/jwks/keys.json": doc})
	res := runJWKS(t, f, "/srv/jwks/keys.json")
	kids := map[string]catalog.Reason{}
	for _, finding := range res.Target.Findings {
		kids[finding.Observed[string(catalog.EvidenceKID)].(string)] = finding.Reason
		if finding.Observed[string(catalog.EvidenceSource)] != string(catalog.CertificateSourceJWKS) {
			t.Fatalf("source %v", finding.Observed)
		}
	}
	wantKids := map[string]catalog.Reason{
		"r2048": catalog.ReasonTLSCertificateKeyRSA2048To3071, "r3072": catalog.ReasonTLSCertificateKeyRSA3072OrMore,
		"p256": catalog.ReasonTLSCertificateKeyP256, "ed": catalog.ReasonTLSCertificateKeyEd25519, "ml": catalog.ReasonTLSCertificateKeyMLDSA44Or65,
	}
	if len(kids) != len(wantKids) {
		t.Fatalf("kids %v", kids)
	}
	for k, r := range wantKids {
		if kids[k] != r {
			t.Errorf("%s: %s want %s", k, kids[k], r)
		}
	}
	if len(res.Target.Errors) != 1 || res.Target.Errors[0].Code != codes.CodeUnsupported || !strings.Contains(res.Target.Errors[0].Message, "2 keys") {
		t.Fatalf("errors %+v", res.Target.Errors)
	}
	if leaks(renderAll(t, res), secret, privateD) {
		t.Fatal("private member in output")
	}
	f = newFixture(t, map[string]string{"/srv/jwks/bad.json": `{"keys": 3}`})
	res = runJWKS(t, f, "/srv/jwks/bad.json")
	if res.Target.Verdict != catalog.Error || res.Target.Errors[0].Code != codes.CodeParseError {
		t.Fatalf("malformed: %+v", res.Target)
	}
}
