// SPDX-License-Identifier: Apache-2.0
package discover

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/ldap"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/pgwire"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

const testWait = 300 * time.Millisecond

// fakeServer accepts connections on 127.0.0.1 and runs handle for each one.
func fakeServer(t *testing.T, handle func(n int, c net.Conn)) string {
	t.Helper()
	l, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for n := 0; ; n++ {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(n int) {
				defer wg.Done()
				defer c.Close()
				handle(n, c)
			}(n)
		}
	}()
	t.Cleanup(func() { _ = l.Close(); <-done; wg.Wait() })
	return l.Addr().String()
}

// lineRecorder collects the client lines a fake server receives.
type lineRecorder struct {
	mu    sync.Mutex
	lines []string
}

func (r *lineRecorder) add(line string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, strings.TrimRight(line, "\r\n"))
}

func (r *lineRecorder) get() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.lines...)
}

func smtpFake(t *testing.T, greeting, ehloReply string, rec *lineRecorder) string {
	return fakeServer(t, func(_ int, c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c, greeting)
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			rec.add(line)
			if strings.HasPrefix(line, "EHLO") {
				_, _ = io.WriteString(c, ehloReply)
			}
			if strings.HasPrefix(line, "QUIT") {
				_, _ = io.WriteString(c, "221 bye\r\n")
				return
			}
		}
	})
}

func testCert(t *testing.T, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func tlsFake(t *testing.T, names ...string) string {
	cfg := &tls.Config{Certificates: []tls.Certificate{testCert(t, names...)}}
	return fakeServer(t, func(_ int, c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_ = tls.Server(c, cfg).Handshake()
	})
}

type recordingDialer struct {
	mu    sync.Mutex
	addrs []string
}

func (d *recordingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, address)
	d.mu.Unlock()
	var nd net.Dialer
	return nd.DialContext(ctx, network, address)
}

func (d *recordingDialer) dialed() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addrs...)
}

type sniffRouteDialer struct{ address string }

func (d sniffRouteDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, d.address)
}

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	sleeps []time.Duration
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(_ context.Context, d time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sleeps = append(c.sleeps, d)
	c.now = c.now.Add(d)
	return nil
}

func newTestSniffer() (*Sniffer, *recordingDialer) {
	d := &recordingDialer{}
	return &Sniffer{Dialer: d, Clock: &fakeClock{now: time.Unix(1000, 0)}, Wait: testWait}, d
}

func TestSniffBannerProtocols(t *testing.T) {
	cases := []struct {
		name     string
		banner   string
		want     report.SocketIdentified
		reason   Reason
		prefix   string
		connects int
	}{
		{"ssh banner", "SSH-2.0-OpenSSH_9.6\r\n", report.IdentifiedSSH, ReasonNone, "", 1},
		{"imap ok", "* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n", report.IdentifiedIMAP, ReasonNone, "", 1},
		{"imap preauth", "* PREAUTH ready\r\n", report.IdentifiedIMAP, ReasonNone, "", 1},
		{"pop3 banner", "+OK POP3 ready\r\n", report.IdentifiedPOP3, ReasonNoTool, "", 1},
		{"garbage", "\x00\x1b[2Jgarbage banner\r\n", report.IdentifiedUnknown, ReasonUnknownProtocol, "\\u{0}\\u{1b}[2Jgarbage banner", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := fakeServer(t, func(_ int, c net.Conn) {
				_, _ = io.WriteString(c, tc.banner)
				_, _ = io.Copy(io.Discard, c)
			})
			s, d := newTestSniffer()
			got := s.Sniff(context.Background(), addr, "")
			if got.Identified != tc.want || got.Reason != tc.reason || got.BannerPrefix != tc.prefix || len(d.dialed()) != tc.connects {
				t.Fatalf("got %+v after %d connections", got, len(d.dialed()))
			}
		})
	}
}

func TestSniffUsesLDAPPreludeFromCataloguedHint(t *testing.T) {
	requests := make(chan []byte, 1)
	address := fakeServer(t, func(_ int, connection net.Conn) {
		request := make([]byte, len(ldap.StartTLSRequestWire))
		_, _ = io.ReadFull(connection, request)
		requests <- request
		_, _ = connection.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
	})
	s, dialer := newTestSniffer()
	got := s.SniffWithHint(context.Background(), address, "", string(catalog.SchemeLDAP))
	if got.Identified != report.IdentifiedLDAP || got.Scheme != catalog.SchemeLDAP || got.Connections != 1 || len(dialer.dialed()) != 1 {
		t.Fatalf("LDAP hint sniff = %+v; dials %v", got, dialer.dialed())
	}
	if request := <-requests; string(request) != ldap.StartTLSRequestWire {
		t.Fatalf("LDAP request = % x", request)
	}
}

func TestSniffWithToolsDoesNotUseUnregisteredPrelude(t *testing.T) {
	firstConnection := make(chan error, 1)
	cfg := &tls.Config{Certificates: []tls.Certificate{testCert(t, "directory.example")}}
	address := fakeServer(t, func(n int, connection net.Conn) {
		_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
		if n == 0 {
			var firstByte [1]byte
			_, err := connection.Read(firstByte[:])
			firstConnection <- err
			return
		}
		_ = tls.Server(connection, cfg).Handshake()
	})
	tools := make([]catalog.Tool, 0, len(catalog.Default.Tools)-1)
	for _, tool := range catalog.Default.Tools {
		if tool.ID != catalog.ToolLDAPSTARTTLS {
			tools = append(tools, tool)
		}
	}
	s, _ := newTestSniffer()
	s.Dialer = sniffRouteDialer{address: address}
	got := s.SniffWithTools(context.Background(), "127.0.0.1:389", "", "", tools)
	if got.Identified != report.IdentifiedTLS || got.Connections != 2 {
		t.Fatalf("restricted-tools sniff = %+v", got)
	}
	if err := <-firstConnection; !errors.Is(err, io.EOF) {
		t.Fatalf("first connection sent bytes before banner timeout: %v", err)
	}
}

func TestSniffBannerDoesNotOverrideIdentifiedProtocol(t *testing.T) {
	rec := &lineRecorder{}
	address := smtpFake(t, "220 mail.example ESMTP\r\n", "250 mail.example\r\n", rec)
	s, _ := newTestSniffer()
	s.Dialer = sniffRouteDialer{address: address}
	got := s.SniffWithTools(context.Background(), "127.0.0.1:465", "", "", catalog.Default.Tools)
	if got.Identified != report.IdentifiedSMTP || got.Scheme != catalog.SchemeUnset {
		t.Fatalf("SMTP banner on TLS port = %+v; want SMTP with inferred scheme", got)
	}
}

func TestSniffPostgreSQLTLSClosesCleanlyWithoutStartupMessage(t *testing.T) {
	request := make(chan []byte, 1)
	type serverOutcome struct {
		handshake error
		read      error
		n         int
	}
	result := make(chan serverOutcome, 1)
	cfg := &tls.Config{Certificates: []tls.Certificate{testCert(t, "database.example")}}
	address := fakeServer(t, func(_ int, connection net.Conn) {
		_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
		wire := make([]byte, len(pgwire.SSLRequestWire))
		if _, err := io.ReadFull(connection, wire); err != nil {
			result <- serverOutcome{handshake: err}
			return
		}
		request <- wire
		if _, err := connection.Write([]byte(string(pgwire.SSLResponseAccepted))); err != nil {
			result <- serverOutcome{handshake: err}
			return
		}
		server := tls.Server(connection, cfg)
		if err := server.Handshake(); err != nil {
			result <- serverOutcome{handshake: err}
			return
		}
		var applicationData [1]byte
		n, err := server.Read(applicationData[:])
		result <- serverOutcome{read: err, n: n}
	})
	s, _ := newTestSniffer()
	s.Wait = 2 * time.Second
	s.Dialer = sniffRouteDialer{address: address}
	got := s.SniffWithTools(context.Background(), "127.0.0.1:5432", "", "", catalog.Default.Tools)
	if got.Identified != report.IdentifiedPostgreSQL || got.Scheme != catalog.SchemePGSQL || got.Connections != 1 {
		t.Fatalf("PostgreSQL sniff = %+v", got)
	}
	if wire := <-request; string(wire) != pgwire.SSLRequestWire {
		t.Fatalf("PostgreSQL SSLRequest = % x", wire)
	}
	if server := <-result; server.handshake != nil || server.read != io.EOF || server.n != 0 {
		t.Fatalf("PostgreSQL server outcome = %+v; want clean TLS close and no StartupMessage", server)
	}
}

func TestSniffSMTPRequiresEHLO250AndAlwaysQuits(t *testing.T) {
	ehlo := "EHLO " + EHLOName
	rec := &lineRecorder{}
	addr := smtpFake(t, "220-mail.example.org ESMTP\r\n220 ready\r\n", "250-mail.example.org\r\n250 STARTTLS\r\n", rec)
	s, d := newTestSniffer()
	if got := s.Sniff(context.Background(), addr, ""); got.Identified != report.IdentifiedSMTP || got.Reason != ReasonNone {
		t.Fatalf("smtp: %+v", got)
	}
	waitLines(t, rec, 2)
	if lines := rec.get(); fmt.Sprint(lines) != fmt.Sprint([]string{ehlo, "QUIT"}) || len(d.dialed()) != 1 {
		t.Fatalf("smtp client lines %q, %d connections", lines, len(d.dialed()))
	}
	ftp := &lineRecorder{}
	addr = smtpFake(t, "220 ftp server ready\r\n", "500 unknown command\r\n", ftp)
	s, _ = newTestSniffer()
	got := s.Sniff(context.Background(), addr, "")
	if got.Identified != report.IdentifiedUnknown || got.Reason != ReasonUnknownProtocol || got.BannerPrefix != "220 ftp server ready" {
		t.Fatalf("ftp-like: %+v", got)
	}
	waitLines(t, ftp, 2)
	if lines := ftp.get(); fmt.Sprint(lines) != fmt.Sprint([]string{ehlo, "QUIT"}) {
		t.Fatalf("ftp-like client lines %q", lines)
	}
}

func waitLines(t *testing.T, rec *lineRecorder, n int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for len(rec.get()) < n && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSniffTLS(t *testing.T) {
	addr := tlsFake(t, "example.org", "www.example.org", "*.example.org")
	s, d := newTestSniffer()
	got := s.Sniff(context.Background(), addr, "")
	if got.Identified != report.IdentifiedTLS || got.Reason != ReasonNone || fmt.Sprint(got.SANs) != "[example.org www.example.org]" || len(d.dialed()) != 2 {
		t.Fatalf("tls: %+v after %d connections", got, len(d.dialed()))
	}
	s, _ = newTestSniffer()
	if got := s.Sniff(context.Background(), addr, "example.org"); got.Identified != report.IdentifiedTLS {
		t.Fatalf("tls with sni: %+v", got)
	}
}

func TestSniffTLSRequiringSNI(t *testing.T) {
	addr := fakeServer(t, func(_ int, c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, alertUnrecognizedName})
	})
	s, _ := newTestSniffer()
	got := s.Sniff(context.Background(), addr, "")
	if got.Identified != report.IdentifiedTLS || !got.SNIRequired {
		t.Fatalf("sni required: %+v", got)
	}
}

func TestSniffNonTLSOutcomes(t *testing.T) {
	silent := fakeServer(t, func(_ int, c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.Copy(io.Discard, c)
	})
	slow := fakeServer(t, func(_ int, c net.Conn) {
		time.Sleep(3 * testWait)
		_, _ = io.WriteString(c, "SSH-2.0-late\r\n")
	})
	closer := fakeServer(t, func(_ int, c net.Conn) {})
	plaintext := fakeServer(t, func(n int, c net.Conn) {
		if n == 0 {
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = io.Copy(io.Discard, c)
			return
		}
		buf := make([]byte, 16)
		_, _ = c.Read(buf)
		_, _ = io.WriteString(c, "HTTP/1.0 400 Bad Request\r\n\r\n")
	})
	for _, tc := range []struct {
		name   string
		addr   string
		reason Reason
	}{
		{"silent", silent, ReasonSniffInconclusive},
		{"slow banner", slow, ReasonSniffInconclusive},
		{"closes at once", closer, ReasonPlaintextOrUnknown},
		{"plaintext reply", plaintext, ReasonPlaintextOrUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, d := newTestSniffer()
			got := s.Sniff(context.Background(), tc.addr, "")
			if got.Identified != report.IdentifiedUnknown || got.Reason != tc.reason || len(d.dialed()) != 2 {
				t.Fatalf("got %+v after %d connections", got, len(d.dialed()))
			}
		})
	}
}

func TestSniffRefusedIsUnreachable(t *testing.T) {
	l, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	s, _ := newTestSniffer()
	if got := s.Sniff(context.Background(), addr, ""); got.Reason != ReasonUnreachable {
		t.Fatalf("refused: %+v", got)
	}
}

func TestSniffNeverConnectsToCaddyAdmin(t *testing.T) {
	s, d := newTestSniffer()
	got := s.Sniff(context.Background(), "127.0.0.1:2019", "")
	if got.Identified != report.IdentifiedExcluded || got.Reason != ReasonNoTool || got.Detail != CaddyAdminDetail || len(d.dialed()) != 0 {
		t.Fatalf("2019: %+v dialed %v", got, d.dialed())
	}
}

func TestSnifferPacesConnections(t *testing.T) {
	addr := fakeServer(t, func(_ int, c net.Conn) { _, _ = io.WriteString(c, "SSH-2.0-x\r\n") })
	clock := &fakeClock{now: time.Unix(1000, 0)}
	s := &Sniffer{Dialer: &recordingDialer{}, Clock: clock, Wait: testWait, Interval: time.Second}
	for i := 0; i < 3; i++ {
		s.Sniff(context.Background(), addr, "")
	}
	if len(clock.sleeps) != 2 {
		t.Fatalf("sleeps %v", clock.sleeps)
	}
	for _, d := range clock.sleeps {
		if d < time.Second {
			t.Fatalf("interval %v below 1s", d)
		}
	}
}

func TestSniffTLSSendsNoCertificateAlertAndClosesCleanly(t *testing.T) {
	cfg := &tls.Config{Certificates: []tls.Certificate{testCert(t, "example.org")}}
	type outcome struct{ handshake, read error }
	results := make(chan outcome, 4)
	addr := fakeServer(t, func(n int, c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if n == 0 {
			_, _ = io.Copy(io.Discard, c)
			return
		}
		srv := tls.Server(c, cfg)
		herr := srv.Handshake()
		_, rerr := srv.Read(make([]byte, 1))
		results <- outcome{herr, rerr}
	})
	s, _ := newTestSniffer()
	if got := s.Sniff(context.Background(), addr, ""); got.Identified != report.IdentifiedTLS || fmt.Sprint(got.SANs) != "[example.org]" {
		t.Fatalf("sniff %+v", got)
	}
	select {
	case r := <-results:
		if r.handshake != nil || r.read != io.EOF {
			t.Fatalf("server saw handshake=%v read=%v; want a completed handshake and close_notify", r.handshake, r.read)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server outcome missing")
	}
}

func TestSniffLocalAlertIsNotTLS(t *testing.T) {
	addr := fakeServer(t, func(n int, c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if n == 0 {
			_, _ = io.Copy(io.Discard, c)
			return
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		// A well-formed record header carrying a malformed ServerHello makes
		// the client send a local alert; only a remote alert proves TLS.
		_, _ = c.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00})
		_, _ = io.Copy(io.Discard, c)
	})
	s, _ := newTestSniffer()
	got := s.Sniff(context.Background(), addr, "")
	if got.Identified == report.IdentifiedTLS {
		t.Fatalf("local alert classified as TLS: %+v", got)
	}
}
