// SPDX-License-Identifier: Apache-2.0
package tlsprobe

import (
	"context"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

func certificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example.org"}, DNSNames: []string{"example.org"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestScanUsesInjectedDialerForEveryHandshake(t *testing.T) {
	config := &tls.Config{Certificates: []tls.Certificate{certificate(t)}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}
	calls := 0
	obs := Scan(context.Background(), Options{SNI: "example.org", Timeout: 2 * time.Second, Dial: func(context.Context) (net.Conn, error) {
		calls++
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_ = tls.Server(server, config).Handshake()
		}()
		return client, nil
	}})
	if calls != 10 {
		t.Fatalf("dialer called %d times; want one per handshake", calls)
	}
	if obs.Baseline.Result != Accepted {
		t.Fatalf("baseline = %s, want accepted", obs.Baseline.Result)
	}
}

func TestScanClosesSuccessfulHandshakesWithCloseNotify(t *testing.T) {
	config := &tls.Config{Certificates: []tls.Certificate{certificate(t)}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}}
	serverResults := make(chan error, 10)
	obs := Scan(context.Background(), Options{SNI: "example.org", Timeout: 2 * time.Second, Dial: func(context.Context) (net.Conn, error) {
		client, peer := net.Pipe()
		go func() {
			defer peer.Close()
			server := tls.Server(peer, config)
			if err := server.Handshake(); err != nil {
				serverResults <- err
				return
			}
			var applicationData [1]byte
			_, err := server.Read(applicationData[:])
			serverResults <- err
		}()
		return client, nil
	}})
	if obs.Baseline.Result != Accepted {
		t.Fatalf("baseline = %s, want accepted", obs.Baseline.Result)
	}
	for i := 0; i < 10; i++ {
		if err := <-serverResults; !errors.Is(err, io.EOF) {
			t.Fatalf("handshake %d server read = %v; want clean close_notify", i+1, err)
		}
	}
}

func server(t *testing.T, cfg *tls.Config) (string, func()) {
	t.Helper()
	ln, e := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_ = tls.Server(c, cfg.Clone()).Handshake()
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close(); <-done }
}
func TestEachHybridAcceptedAlone(t *testing.T) {
	for _, g := range Groups[:4] {
		t.Run(g.Name, func(t *testing.T) {
			addr, stop := server(t, &tls.Config{Certificates: []tls.Certificate{certificate(t)}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{g.ID}})
			defer stop()
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			o := Scan(ctx, Options{Address: addr, SNI: "example.org", Timeout: 2 * time.Second})
			if o.Baseline.Result != Accepted {
				h := connect(context.Background(), Options{Address: addr, SNI: "example.org", Timeout: 2 * time.Second}, tls.VersionTLS12, tls.VersionTLS13, Groups)
				t.Fatalf("baseline: %+v, error=%v", o.Baseline, h.err)
			}
			if o.Baseline.Version != TLSVersion13 {
				t.Fatalf("baseline version %q", o.Baseline.Version)
			}
			wantClass := ClassificationHybridConfirmed
			if g.Name == "MLKEM1024" {
				wantClass = ClassificationPQCOnly
			}
			if o.Classification != wantClass {
				t.Fatalf("classification %q, want %q", o.Classification, wantClass)
			}
			found := false
			for _, p := range o.Probes {
				if p.Offered == g.Name {
					found = p.Result == Accepted && p.SelectedGroup == g.Name
				}
			}
			if !found {
				t.Fatalf("hybrid %s was not accepted alone: %+v", g.Name, o.Probes)
			}
		})
	}
}
func TestClassicalOnlyAndTLS12(t *testing.T) {
	addr, stop := server(t, &tls.Config{Certificates: []tls.Certificate{certificate(t)}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}})
	defer stop()
	o := Scan(context.Background(), Options{Address: addr, SNI: "example.org", Timeout: 2 * time.Second})
	if o.Baseline.Result != Accepted || o.TLS12.Result != Accepted {
		t.Fatalf("unexpected observation: %+v", o)
	}
	if len(o.HybridAccepted) > 0 {
		t.Fatalf("classical-only server accepted hybrid: %v", o.HybridAccepted)
	}
	if len(o.ClassicalAccepted) < 2 {
		t.Fatalf("classical memberships missing: %v", o.ClassicalAccepted)
	}
	if o.Classification != ClassificationClassicalOnly {
		t.Fatalf("classification %q", o.Classification)
	}
	for _, g := range Groups[:4] {
		found := false
		for _, p := range o.Probes {
			if p.Offered == g.Name {
				found = p.Result == Rejected
			}
		}
		if !found {
			t.Errorf("hybrid %s was not explicitly rejected", g.Name)
		}
	}
}

func TestTLS12ProbeIncludesRSAKeyExchangeSuites(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "example.org"}, DNSNames: []string{"example.org"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	tls13 := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	tls12 := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}}
	root := &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		for _, version := range hello.SupportedVersions {
			if version == tls.VersionTLS13 {
				return tls13, nil
			}
		}
		return tls12, nil
	}}
	addr, stop := server(t, root)
	defer stop()
	o := Scan(context.Background(), Options{Address: addr, SNI: "example.org", Timeout: 2 * time.Second})
	if o.Baseline.Result != Accepted || o.Baseline.Version != TLSVersion13 {
		t.Fatalf("TLS 1.3 baseline: %+v", o.Baseline)
	}
	if o.TLS12.Result != Accepted {
		t.Fatalf("RSA-only TLS 1.2 suite misclassified: %+v", o.TLS12)
	}
}

func TestLibraryDefaultSNIExcludesPort(t *testing.T) {
	seen := make(chan string, 16)
	cert := certificate(t)
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		seen <- hello.ServerName
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}, nil
	}
	addr, stop := server(t, config)
	defer stop()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	o := Scan(context.Background(), Options{Address: net.JoinHostPort("localhost", port), Timeout: 2 * time.Second})
	if o.Baseline.Result != Accepted {
		t.Fatalf("default library SNI failed: %+v, code=%s", o.Baseline, o.ErrorCode)
	}
	if got := <-seen; got != "localhost" {
		t.Fatalf("default SNI = %q, want localhost", got)
	}
}
func TestP384AndP521Only(t *testing.T) {
	for _, curve := range []tls.CurveID{tls.CurveP384, tls.CurveP521} {
		t.Run(groupName(curve), func(t *testing.T) {
			addr, stop := server(t, &tls.Config{Certificates: []tls.Certificate{certificate(t)}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{curve}})
			defer stop()
			o := Scan(context.Background(), Options{Address: addr, SNI: "example.org", Timeout: 2 * time.Second})
			want := groupName(curve)
			if o.Baseline.SelectedGroup != want {
				t.Fatalf("selected %s, want %s", o.Baseline.SelectedGroup, want)
			}
			found := false
			for _, p := range o.Probes {
				if p.Offered == want {
					found = p.Result == Accepted
				}
			}
			if !found {
				t.Fatalf("%s was not accepted alone", want)
			}
		})
	}
}
func TestClassicalPreferredWhileHybridAccepted(t *testing.T) {
	cert := certificate(t)
	hybrid := tls.X25519MLKEM768
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		hasX, hasHybrid := false, false
		for _, g := range hello.SupportedCurves {
			if g == tls.X25519 {
				hasX = true
			}
			if g == hybrid {
				hasHybrid = true
			}
		}
		selected := hybrid
		if hasX && hasHybrid {
			selected = tls.X25519
		}
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{selected}}, nil
	}
	addr, stop := server(t, cfg)
	defer stop()
	o := Scan(context.Background(), Options{Address: addr, SNI: "example.org", Timeout: 2 * time.Second})
	if o.Baseline.SelectedGroup != "X25519" {
		t.Fatalf("baseline selected %s", o.Baseline.SelectedGroup)
	}
	for _, p := range o.Probes {
		if p.Offered == "X25519MLKEM768" && p.Result == Accepted {
			return
		}
	}
	t.Fatal("hybrid-alone probe did not succeed")
}
func TestBaselineFailureStopsMembership(t *testing.T) {
	ln, e := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	go func() {
		c, e := ln.Accept()
		if e == nil {
			c.Close()
		}
	}()
	o := Scan(context.Background(), Options{Address: ln.Addr().String(), SNI: "example.org", Timeout: time.Second})
	if o.Baseline.Result != Inconclusive || len(o.Probes) != 0 {
		t.Fatalf("baseline failure was interpreted: %+v", o)
	}
	if o.ErrorCode == codes.CodeUnset {
		t.Fatal("missing stable error code")
	}
	encoded, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields[string(catalog.EvidenceTLS12)]; ok {
		t.Fatalf("baseline failure contains TLS 1.2 result: %s", encoded)
	}
	if _, ok := fields["classification"]; ok {
		t.Fatalf("baseline failure contains empty classification: %s", encoded)
	}
}
func TestHandshakeTimeoutIsInconclusive(t *testing.T) {
	ln, e := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	go func() {
		c, e := ln.Accept()
		if e == nil {
			defer c.Close()
			time.Sleep(150 * time.Millisecond)
		}
	}()
	o := Scan(context.Background(), Options{Address: ln.Addr().String(), SNI: "example.org", Timeout: 30 * time.Millisecond})
	if o.Baseline.Result != Inconclusive || o.ErrorCode != codes.CodeTimeout || len(o.Probes) != 0 {
		t.Fatalf("timeout was misclassified: %+v", o)
	}
}

func TestHelloRetryRequestForUnofferedGroupIsInconclusive(t *testing.T) {
	ln, e := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	cfg := &tls.Config{Certificates: []tls.Certificate{certificate(t)}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}}
	serverErrors := make(chan error, 32)
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				first, e := readTLSRecord(c)
				if e != nil {
					return
				}
				groups := clientGroups(first)
				if len(groups) == 1 && groups[0] == tls.X25519 {
					_, _ = c.Write(helloRetryRequest(23, clientSessionID(first)))
					return
				}
				wrapped := &replayConn{Conn: c, first: first}
				if e := tls.Server(wrapped, cfg.Clone()).Handshake(); e != nil {
					serverErrors <- e
				}
			}(c)
		}
	}()
	o := Scan(context.Background(), Options{Address: ln.Addr().String(), SNI: "example.org", Timeout: 2 * time.Second})
	if o.Baseline.Result != Accepted {
		select {
		case se := <-serverErrors:
			t.Fatalf("baseline failed: %+v; server=%v", o.Baseline, se)
		default:
			t.Fatalf("baseline failed: %+v; code=%s", o.Baseline, o.ErrorCode)
		}
	}
	for _, p := range o.Probes {
		if p.Offered == "X25519" {
			if p.Result != Inconclusive {
				t.Fatalf("unoffered HRR group was %s", p.Result)
			}
			if p.ErrorCode != codes.CodeProtocol {
				t.Fatalf("local HRR error code %q, want protocol", p.ErrorCode)
			}
			return
		}
	}
	t.Fatal("X25519 probe missing")
}

type replayConn struct {
	net.Conn
	first []byte
	off   int
}

func (c *replayConn) Read(p []byte) (int, error) {
	if c.off < len(c.first) {
		n := copy(p, c.first[c.off:])
		c.off += n
		return n, nil
	}
	return c.Conn.Read(p)
}
func readTLSRecord(c net.Conn) ([]byte, error) {
	var h [5]byte
	if _, e := io.ReadFull(c, h[:]); e != nil {
		return nil, e
	}
	n := int(binary.BigEndian.Uint16(h[3:]))
	body := make([]byte, n)
	if _, e := io.ReadFull(c, body); e != nil {
		return nil, e
	}
	return append(h[:], body...), nil
}
func clientSessionID(record []byte) []byte {
	if len(record) < 43 {
		return nil
	}
	b := record[9:]
	if len(b) < 35 {
		return nil
	}
	n := int(b[34])
	if 35+n > len(b) {
		return nil
	}
	return b[35 : 35+n]
}
func clientGroups(record []byte) []tls.CurveID {
	if len(record) < 44 {
		return nil
	}
	b := record[9:]
	if len(b) < 35 {
		return nil
	}
	sid := int(b[34])
	off := 35 + sid
	if off+2 > len(b) {
		return nil
	}
	cs := int(binary.BigEndian.Uint16(b[off:]))
	off += 2 + cs
	if off+1 > len(b) {
		return nil
	}
	cm := int(b[off])
	off += 1 + cm
	if off+2 > len(b) {
		return nil
	}
	extLen := int(binary.BigEndian.Uint16(b[off:]))
	off += 2
	end := min(len(b), off+extLen)
	for off+4 <= end {
		typ := binary.BigEndian.Uint16(b[off:])
		n := int(binary.BigEndian.Uint16(b[off+2:]))
		off += 4
		if off+n > end {
			return nil
		}
		if typ == 10 && n >= 2 {
			size := int(binary.BigEndian.Uint16(b[off:]))
			var groups []tls.CurveID
			for i := off + 2; i+1 < off+2+size && i+1 < off+n; i += 2 {
				groups = append(groups, tls.CurveID(binary.BigEndian.Uint16(b[i:])))
			}
			return groups
		}
		off += n
	}
	return nil
}
func helloRetryRequest(group uint16, sid []byte) []byte {
	body := []byte{3, 3}
	body = append(body, []byte{0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c}...)
	body = append(body, byte(len(sid)))
	body = append(body, sid...)
	body = append(body, 0x13, 0x01, 0)
	ext := []byte{0, 0x2b, 0, 2, 3, 4, 0, 0x33, 0, 2, byte(group >> 8), byte(group)}
	body = append(body, 0, byte(len(ext)))
	body = append(body, ext...)
	payload := []byte{2, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	payload = append(payload, body...)
	record := []byte{22, 3, 3, byte(len(payload) >> 8), byte(len(payload))}
	return append(record, payload...)
}

func TestMLDSACertificateAlgorithm(t *testing.T) {
	key, e := mldsa.GenerateKey(mldsa.MLDSA65())
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "example.org"}, DNSNames: []string{"example.org"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	if got := keyAlgorithm(parsed); got != "ML-DSA-65" {
		t.Fatalf("key algorithm %q", got)
	}
}

func TestCertificateKeyAlgorithms(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  any
		want string
	}{{"P-384", func() any {
		k, e := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		return &k.PublicKey
	}(), "ECDSA P-384"}, {"P-521", func() any {
		k, e := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		return &k.PublicKey
	}(), "ECDSA P-521"}, {"RSA-2048", func() any {
		k, e := rsa.GenerateKey(rand.Reader, 2048)
		if e != nil {
			t.Fatal(e)
		}
		return &k.PublicKey
	}(), "RSA-2048"}, {"RSA-3072", func() any {
		k, e := rsa.GenerateKey(rand.Reader, 3072)
		if e != nil {
			t.Fatal(e)
		}
		return &k.PublicKey
	}(), "RSA-3072"}, {"Ed25519", func() any {
		k, _, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		return k
	}(), "Ed25519"}} {
		t.Run(tc.name, func(t *testing.T) {
			cert := &x509.Certificate{PublicKey: tc.key}
			if got := keyAlgorithm(cert); got != tc.want {
				t.Fatalf("algorithm %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDSAPublicKeyAlgorithm(t *testing.T) {
	if got := keyAlgorithm(&x509.Certificate{PublicKey: &dsa.PublicKey{}}); got != "DSA" {
		t.Fatalf("algorithm %q, want DSA", got)
	}
}
func TestDNSRefusedAndUnrecognizedSNIErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resolver := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "pqcmap-host-does-not-exist.invalid"}
	}}
	dns := Scan(ctx, Options{Address: "pqcmap-host-does-not-exist.invalid:443", SNI: "pqcmap-host-does-not-exist.invalid", Timeout: time.Second, Resolver: resolver})
	if dns.ErrorCode != codes.CodeDNS {
		t.Fatalf("DNS code %q", dns.ErrorCode)
	}
	ln, e := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	refused := Scan(ctx, Options{Address: addr, SNI: "example.org", Timeout: time.Second})
	if refused.ErrorCode != codes.CodeConnectRefused {
		t.Fatalf("refused code %q", refused.ErrorCode)
	}
	sniListener, e := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer sniListener.Close()
	go func() {
		c, e := sniListener.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		var head [5]byte
		if _, e = io.ReadFull(c, head[:]); e != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(head[3:]))
		body := make([]byte, n)
		if _, e = io.ReadFull(c, body); e != nil {
			return
		}
		_, _ = c.Write([]byte{21, 3, 3, 0, 2, 2, 112})
	}()
	unknown := Scan(ctx, Options{Address: sniListener.Addr().String(), SNI: "unknown.example.org", Timeout: time.Second})
	if unknown.ErrorCode != codes.CodeSNIRejected {
		t.Fatalf("SNI code %q; baseline=%+v", unknown.ErrorCode, unknown.Baseline)
	}
}

func TestTLSProbeEnumParsers(t *testing.T) {
	if got, err := ParseResult(string(Accepted)); err != nil || got != Accepted {
		t.Fatalf("result=%q err=%v", got, err)
	}
	if _, err := ParseResult("invalid-result"); err == nil {
		t.Fatal("accepted invalid result")
	}
	if got, err := ParseTLSVersion(string(TLSVersion13)); err != nil || got != TLSVersion13 {
		t.Fatalf("version=%q err=%v", got, err)
	}
	if _, err := ParseTLSVersion("invalid-version"); err == nil {
		t.Fatal("accepted invalid TLS version")
	}
	if got, err := ParseClassification(string(ClassificationHybridConfirmed)); err != nil || got != ClassificationHybridConfirmed {
		t.Fatalf("classification=%q err=%v", got, err)
	}
	if _, err := ParseClassification("invalid-classification"); err == nil {
		t.Fatal("accepted invalid classification")
	}
}
