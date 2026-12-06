// SPDX-License-Identifier: Apache-2.0
package discover

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/WEBDEPLOY-Srl/pqgrade/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

// Server-first banner prefixes used for identification (wire data).
const (
	bannerSSH         = "SSH-"
	bannerSMTP        = "220"
	bannerIMAPOK      = "* OK"
	bannerIMAPPreauth = "* PREAUTH"
	bannerPOP3        = "+OK"
	replySMTPOK       = "250"
)

// Sniff bounds.
const (
	maxBannerBytes    = 512
	maxSMTPLineBytes  = 1024
	maxSMTPLines      = 64
	maxSANs           = 1024
	DefaultSniffWait  = 2 * time.Second
	LocalMinInterval  = 250 * time.Millisecond
	RemoteMinInterval = time.Second
	// CaddyAdminPort is never connected to in any mode or input path.
	CaddyAdminPort   = 2019
	CaddyAdminDetail = "caddy admin api, never probed"
)

// Dialer opens TCP connections; tests inject recording fakes.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Clock paces connections; tests inject a fake that records sleeps.
type Clock interface {
	Now() time.Time
	Sleep(ctx context.Context, d time.Duration) error
}

// SystemClock is the production Clock.
type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now() }
func (SystemClock) Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// SniffResult is the identification of one TCP port. Identified is the
// inventory value; Reason is set when the port cannot be graded by a tool
// for an identification reason (unknown_protocol, plaintext_or_unknown,
// sniff_inconclusive, unreachable).
type SniffResult struct {
	Identified   report.SocketIdentified
	Reason       Reason
	Detail       string
	BannerPrefix string
	SANs         []string
	SNIRequired  bool
	Connections  int
}

// Sniffer identifies services with at most two connections per port: one
// that waits for a server-first banner and, when none arrives, one TLS
// ClientHello. It never sends HTTP and never connects to port 2019.
type Sniffer struct {
	Dialer   Dialer
	Clock    Clock
	Wait     time.Duration
	Interval time.Duration

	mu   sync.Mutex
	last time.Time
}

func (s *Sniffer) clock() Clock {
	if s.Clock == nil {
		return SystemClock{}
	}
	return s.Clock
}

func (s *Sniffer) wait() time.Duration {
	if s.Wait <= 0 {
		return DefaultSniffWait
	}
	return s.Wait
}

// pace enforces the minimum interval between connection starts.
func (s *Sniffer) pace(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.clock()
	if !s.last.IsZero() {
		if d := s.last.Add(s.Interval).Sub(c.Now()); d > 0 {
			if err := c.Sleep(ctx, d); err != nil {
				return err
			}
		}
	}
	s.last = c.Now()
	return nil
}

func (s *Sniffer) dial(ctx context.Context, address string) (net.Conn, error) {
	if err := s.pace(ctx); err != nil {
		return nil, err
	}
	d := s.Dialer
	if d == nil {
		d = &net.Dialer{}
	}
	dctx, cancel := context.WithTimeout(ctx, s.wait())
	defer cancel()
	return d.DialContext(dctx, string(report.SocketTCP), address)
}

// EHLOName is the name sent in the SMTP EHLO; .invalid never resolves.
var EHLOName = string(report.ScannerPQGrade) + ".invalid"

// Sniff identifies the service at address (host:port). sni is the first
// known name for the port, or empty.
func (s *Sniffer) Sniff(ctx context.Context, address, sni string) SniffResult {
	if isCaddyAdmin(address) {
		return SniffResult{Identified: report.IdentifiedExcluded, Reason: ReasonNoTool, Detail: CaddyAdminDetail}
	}
	res := SniffResult{}
	conn, err := s.dial(ctx, address)
	if err != nil {
		return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonUnreachable, Detail: "connection failed"}
	}
	res.Connections = 1
	banner, rest := s.readBanner(conn)
	if len(banner) > 0 {
		out := s.classifyBanner(conn, banner, rest)
		_ = conn.Close()
		out.Connections = 1
		return out
	}
	_ = conn.Close()
	out := s.sniffTLS(ctx, address, sni)
	out.Connections++
	return out
}

func isCaddyAdmin(address string) bool {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n == CaddyAdminPort
}

// readBanner waits up to the sniff timeout for server-first bytes and returns
// at most 512 bytes up to and including the first newline, plus any bytes
// read after it.
func (s *Sniffer) readBanner(conn net.Conn) ([]byte, []byte) {
	_ = conn.SetReadDeadline(time.Now().Add(s.wait()))
	buf := make([]byte, maxBannerBytes)
	n := 0
	for n < len(buf) {
		m, err := conn.Read(buf[n:])
		n += m
		if i := bytes.IndexByte(buf[:n], '\n'); i >= 0 {
			return buf[:i+1], buf[i+1 : n]
		}
		if err != nil {
			break
		}
	}
	return buf[:n], nil
}

func bannerPrefix(banner []byte) string {
	return sanitize.Remote(bytes.TrimRight(banner, "\r\n"), maxBanner)
}

func (s *Sniffer) classifyBanner(conn net.Conn, banner, rest []byte) SniffResult {
	text := string(banner)
	switch {
	case strings.HasPrefix(text, bannerSSH):
		return SniffResult{Identified: report.IdentifiedSSH}
	case strings.HasPrefix(text, bannerSMTP) && len(text) > len(bannerSMTP) && (text[len(bannerSMTP)] == ' ' || text[len(bannerSMTP)] == '-'):
		return s.smtpGate(conn, banner, rest)
	case strings.HasPrefix(text, bannerIMAPOK), strings.HasPrefix(text, bannerIMAPPreauth):
		return SniffResult{Identified: report.IdentifiedIMAP}
	case strings.HasPrefix(text, bannerPOP3):
		return SniffResult{Identified: report.IdentifiedPOP3, Reason: ReasonNoTool, Detail: string(report.IdentifiedPOP3)}
	}
	return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonUnknownProtocol, BannerPrefix: bannerPrefix(banner)}
}

func smtpLine(line []byte) string {
	return strings.TrimRight(string(line), "\r")
}

// smtpGate identifies SMTP only after a 250 reply to EHLO, and sends QUIT
// on every path before the connection is closed.
func (s *Sniffer) smtpGate(conn net.Conn, banner, rest []byte) SniffResult {
	unknown := SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonUnknownProtocol, BannerPrefix: bannerPrefix(banner)}
	defer func() {
		_ = conn.SetWriteDeadline(time.Now().Add(s.wait()))
		_, _ = io.WriteString(conn, "QUIT\r\n")
	}()
	_ = conn.SetDeadline(time.Now().Add(s.wait()))
	br := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(rest), conn), maxSMTPLineBytes)
	line := smtpLine(bytes.TrimRight(banner, "\n"))
	for i := 0; strings.HasPrefix(line, bannerSMTP+"-"); i++ {
		if i >= maxSMTPLines {
			return unknown
		}
		next, tooLong, err := readBoundedLine(br, maxSMTPLineBytes)
		if err != nil || tooLong {
			return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonSniffInconclusive, BannerPrefix: bannerPrefix(banner)}
		}
		line = smtpLine(next)
	}
	if !strings.HasPrefix(line, bannerSMTP+" ") {
		return unknown
	}
	if _, err := io.WriteString(conn, "EHLO "+EHLOName+"\r\n"); err != nil {
		return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonSniffInconclusive, BannerPrefix: bannerPrefix(banner)}
	}
	reply, tooLong, err := readBoundedLine(br, maxSMTPLineBytes)
	if (err != nil && len(reply) == 0) || tooLong {
		return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonSniffInconclusive, BannerPrefix: bannerPrefix(banner)}
	}
	if strings.HasPrefix(smtpLine(reply), replySMTPOK) {
		return SniffResult{Identified: report.IdentifiedSMTP}
	}
	return unknown
}

// alertCodes maps the text of every TLS alert to its code, so that a remote
// alert can be recognised without matching unexported types.
var alertCodes = func() map[string]uint8 {
	out := map[string]uint8{}
	for i := 0; i < 256; i++ {
		out[tls.AlertError(uint8(i)).Error()] = uint8(i)
	}
	return out
}()

const alertUnrecognizedName = 112

func remoteAlert(err error) (uint8, bool) {
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Err == nil {
		return 0, false
	}
	code, ok := alertCodes[opErr.Err.Error()]
	return code, ok
}

// sniffTLS sends one ClientHello. Verification runs against an empty root
// pool, so the handshake stops after the server's certificate with a
// verification error that carries the presented chain; that is enough to
// know the peer speaks TLS and to read the certificate's DNS SANs.
func (s *Sniffer) sniffTLS(ctx context.Context, address, sni string) SniffResult {
	conn, err := s.dial(ctx, address)
	if err != nil {
		return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonUnreachable, Detail: "connection failed"}
	}
	defer conn.Close()
	serverName := sni
	if serverName == "" {
		// An IP address as ServerName sends no SNI extension.
		host, _, _ := net.SplitHostPort(address)
		serverName = host
	}
	_ = conn.SetDeadline(time.Now().Add(s.wait()))
	client := tls.Client(conn, &tls.Config{ServerName: serverName, RootCAs: x509.NewCertPool()})
	hctx, cancel := context.WithTimeout(ctx, s.wait())
	defer cancel()
	err = client.HandshakeContext(hctx)
	if err == nil {
		return SniffResult{Identified: report.IdentifiedTLS, SANs: sans(client.ConnectionState().PeerCertificates)}
	}
	var verr *tls.CertificateVerificationError
	if errors.As(err, &verr) {
		return SniffResult{Identified: report.IdentifiedTLS, SANs: sans(verr.UnverifiedCertificates)}
	}
	if code, ok := remoteAlert(err); ok {
		return SniffResult{Identified: report.IdentifiedTLS, SNIRequired: code == alertUnrecognizedName}
	}
	if client.ConnectionState().Version != 0 {
		return SniffResult{Identified: report.IdentifiedTLS}
	}
	var rerr tls.RecordHeaderError
	if errors.As(err, &rerr) {
		return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonPlaintextOrUnknown}
	}
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonSniffInconclusive, Detail: "no answer before the sniff timeout"}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) {
		return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonPlaintextOrUnknown}
	}
	return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonSniffInconclusive}
}

func sans(chain []*x509.Certificate) []string {
	if len(chain) == 0 {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, name := range chain[0].DNSNames {
		clean, ok := CleanName(name)
		if !ok || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
		if len(out) >= maxSANs {
			break
		}
	}
	return out
}

// CleanName validates a DNS name for SNI use: lowercase letters, digits,
// hyphens and dots, labels of 1 to 63 bytes, at most 253 bytes. Wildcards,
// IP literals and localhost are rejected.
func CleanName(raw string) (string, bool) {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if name == "" || len(name) > maxName || name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return "", false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", false
			}
		}
	}
	return name, true
}
