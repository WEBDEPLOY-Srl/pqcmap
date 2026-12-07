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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover/names"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/ldap"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/mysql"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/pgwire"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/pop3"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

// Server-first banner prefixes used for identification (wire data).
const (
	bannerSSH         = "SSH-"
	bannerSMTP        = "220"
	bannerIMAPOK      = "* OK"
	bannerIMAPPreauth = "* PREAUTH"
	replySMTPOK       = "250"
)

// Sniff bounds.
const (
	maxBannerBytes    = 512
	maxSMTPLineBytes  = 1024
	maxSMTPLines      = 64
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
	Scheme       catalog.Scheme
	Reason       Reason
	Detail       string
	BannerPrefix string
	SANs         []string
	SNIRequired  bool
	Connections  int
}

type smtpCommand string

const smtpCommandQUIT smtpCommand = "QUIT\r\n"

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
var EHLOName = string(report.ScannerPQCMap) + ".invalid"

// Sniff identifies the service at address (host:port). sni is the first
// known name for the port, or empty.
func (s *Sniffer) Sniff(ctx context.Context, address, sni string) SniffResult {
	return s.SniffWithHint(ctx, address, sni, "")
}

// SniffWithHint may select a catalogued prelude only from its declared port or hint.
func (s *Sniffer) SniffWithHint(ctx context.Context, address, sni, hint string) SniffResult {
	return s.SniffWithTools(ctx, address, sni, hint, catalog.Default.Tools)
}

// SniffWithTools selects preludes only from the caller's registered network tools.
func (s *Sniffer) SniffWithTools(ctx context.Context, address, sni, hint string, tools []catalog.Tool) SniffResult {
	if isCaddyAdmin(address) {
		return SniffResult{Identified: report.IdentifiedExcluded, Reason: ReasonNoTool, Detail: CaddyAdminDetail}
	}
	tool, hasTool := sniffTool(address, hint, tools)
	res := SniffResult{}
	conn, err := s.dial(ctx, address)
	if err != nil {
		return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonUnreachable, Detail: "connection failed"}
	}
	res.Connections = 1
	if hasTool && tool.Detection.Prelude != catalog.PreludeNone {
		out := s.sniffPrelude(ctx, conn, tool)
		_ = conn.Close()
		out.Connections = 1
		return out
	}
	if hasTool && tool.ID == catalog.ToolMySQLTLS {
		out := s.sniffMySQL(conn, tool)
		_ = conn.Close()
		out.Connections = 1
		return out
	}
	banner, rest := s.readBanner(conn)
	if len(banner) > 0 {
		out := s.classifyBanner(conn, banner, rest)
		if hasTool && bannerToolMatches(tool, out.Identified) {
			out.Scheme = tool.Detection.Scheme
		}
		if hasTool && tool.ID == catalog.ToolPOP3STARTTLS && out.Identified == report.IdentifiedPOP3 {
			out.Reason = ReasonNone
			out.Detail = ""
		}
		_ = conn.Close()
		out.Connections = 1
		return out
	}
	_ = conn.Close()
	out := s.sniffTLS(ctx, address, sni)
	out.Connections += res.Connections + 1
	return out
}

func sniffTool(address, hint string, tools []catalog.Tool) (catalog.Tool, bool) {
	_, rawPort, err := net.SplitHostPort(address)
	if err == nil {
		if port, parseErr := strconv.Atoi(rawPort); parseErr == nil {
			if tool, ok := catalog.NetworkToolForPortHint(tools, port, catalog.NetworkTCP); ok {
				return tool, true
			}
		}
	}
	if hint != "" {
		for _, tool := range tools {
			if tool.Kind == catalog.KindLocal {
				continue
			}
			for _, port := range tool.Detection.Ports {
				if strings.EqualFold(hint, port.Hint) {
					return tool, true
				}
			}
		}
	}
	return catalog.Tool{}, false
}

func bannerToolMatches(tool catalog.Tool, identified report.SocketIdentified) bool {
	switch tool.Detection.STARTTLS {
	case catalog.UpgradeSMTP:
		return identified == report.IdentifiedSMTP
	case catalog.UpgradeIMAP:
		return identified == report.IdentifiedIMAP
	case catalog.UpgradePOP3:
		return identified == report.IdentifiedPOP3
	default:
		return false
	}
}

func (s *Sniffer) sniffPrelude(ctx context.Context, connection net.Conn, tool catalog.Tool) SniffResult {
	_ = connection.SetDeadline(time.Now().Add(s.wait()))
	switch tool.Detection.Prelude {
	case catalog.PreludeLDAPStartTLS:
		if err := writeSniffBytes(connection, []byte(ldap.StartTLSRequestWire)); err != nil {
			return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonSniffInconclusive, Detail: "LDAP StartTLS request failed"}
		}
		result, err := ldap.ReadExtendedResponse(connection)
		if err != nil {
			detail := "LDAP ExtendedResponse was inconclusive"
			if errors.Is(err, ldap.ErrParseError) {
				detail = "LDAP ExtendedResponse parse_error"
			}
			return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonSniffInconclusive, Detail: detail}
		}
		if result != ldap.ResultSuccess {
			_ = writeSniffBytes(connection, []byte(ldap.UnbindRequestWire))
		}
		return SniffResult{Identified: report.IdentifiedLDAP, Scheme: tool.Detection.Scheme}
	case catalog.PreludePGSQLSSLRequest:
		if err := writeSniffBytes(connection, []byte(pgwire.SSLRequestWire)); err != nil {
			return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonSniffInconclusive, Detail: "PostgreSQL SSLRequest failed"}
		}
		var response [1]byte
		if _, err := io.ReadFull(connection, response[:]); err != nil {
			return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonSniffInconclusive, Detail: "PostgreSQL SSLResponse was incomplete"}
		}
		sslResponse, err := pgwire.ParseSSLResponse(string(response[:]))
		if err != nil {
			return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonSniffInconclusive, Detail: "PostgreSQL SSLResponse was malformed"}
		}
		if sslResponse == pgwire.SSLResponseAccepted {
			hctx, cancel := context.WithTimeout(ctx, s.wait())
			defer cancel()
			_, _ = tlsprobe.Identify(hctx, connection, "")
		}
		return SniffResult{Identified: report.IdentifiedPostgreSQL, Scheme: tool.Detection.Scheme}
	default:
		return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonUnknownProtocol}
	}
}

func (s *Sniffer) sniffMySQL(connection net.Conn, tool catalog.Tool) SniffResult {
	_ = connection.SetDeadline(time.Now().Add(s.wait()))
	if _, err := mysql.ReadGreeting(connection); err != nil {
		detail := "MySQL greeting was incomplete"
		if errors.Is(err, mysql.ErrParseError) {
			detail = "MySQL greeting parse_error"
		} else if errors.Is(err, mysql.ErrServerError) {
			detail = "MySQL server returned an error packet"
		}
		return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonSniffInconclusive, Detail: detail}
	}
	return SniffResult{Identified: report.IdentifiedMySQL, Scheme: tool.Detection.Scheme}
}

func writeSniffBytes(connection net.Conn, data []byte) error {
	for len(data) > 0 {
		written, err := connection.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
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
	case strings.HasPrefix(text, string(pop3.ResponseOK)):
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
		_, _ = io.WriteString(conn, string(smtpCommandQUIT))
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

const alertUnrecognizedName = 112

// sniffTLS sends one ClientHello through tlsprobe.Identify, which skips
// verification so that no certificate alert reaches the server, reads the
// presented certificate's DNS SANs and closes the connection cleanly.
func (s *Sniffer) sniffTLS(ctx context.Context, address, sni string) SniffResult {
	conn, err := s.dial(ctx, address)
	if err != nil {
		return SniffResult{Identified: report.IdentifiedUnknown, Reason: ReasonUnreachable, Detail: "connection failed"}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.wait()))
	hctx, cancel := context.WithTimeout(ctx, s.wait())
	defer cancel()
	id, err := tlsprobe.Identify(hctx, conn, sni)
	if err == nil {
		return SniffResult{Identified: report.IdentifiedTLS, SANs: sans(id.Certificates)}
	}
	if id.RemoteAlert {
		return SniffResult{Identified: report.IdentifiedTLS, SNIRequired: id.AlertCode == alertUnrecognizedName}
	}
	if id.Version != 0 {
		return SniffResult{Identified: report.IdentifiedTLS, SANs: sans(id.Certificates)}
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

func sans(chain []*x509.Certificate) []string { return names.CertificateSANs(chain) }
