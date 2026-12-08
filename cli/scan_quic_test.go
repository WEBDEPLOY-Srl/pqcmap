// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	quicprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/quic"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
)

func TestParseQUICTargetUsesUDP443Default(t *testing.T) {
	target, err := parseTarget(string(catalog.SchemeQUIC)+"://example.org", "")
	if err != nil {
		t.Fatal(err)
	}
	if target.scheme != catalog.SchemeQUIC || target.address != "example.org:443" || target.sni != "example.org" {
		t.Fatalf("target=%+v", target)
	}
}

type timeoutUDPConn struct{}

func (timeoutUDPConn) Read([]byte) (int, error)         { return 0, timeoutNetError{} }
func (timeoutUDPConn) Write(b []byte) (int, error)      { return len(b), nil }
func (timeoutUDPConn) Close() error                     { return nil }
func (timeoutUDPConn) LocalAddr() net.Addr              { return fakeAddr("127.0.0.1:40000") }
func (timeoutUDPConn) RemoteAddr() net.Addr             { return fakeAddr("192.0.2.10:443") }
func (timeoutUDPConn) SetDeadline(time.Time) error      { return nil }
func (timeoutUDPConn) SetReadDeadline(time.Time) error  { return nil }
func (timeoutUDPConn) SetWriteDeadline(time.Time) error { return nil }

type timeoutNetError struct{}

func (timeoutNetError) Error() string   { return "timed out" }
func (timeoutNetError) Timeout() bool   { return true }
func (timeoutNetError) Temporary() bool { return true }

type fakeAddr string

func (a fakeAddr) Network() string { return string(catalog.NetworkUDP) }
func (a fakeAddr) String() string  { return string(a) }

type recordingQUICDialer struct {
	network, address string
	calls            int
}

func (d *recordingQUICDialer) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	d.network, d.address, d.calls = network, address, d.calls+1
	return timeoutUDPConn{}, nil
}

func TestQUICScannerUsesOnlyNamedUDPTargetAndReportsInconclusive(t *testing.T) {
	dialer := &recordingQUICDialer{}
	target, err := parseTarget(string(catalog.SchemeQUIC)+"://example.org:8443", "")
	if err != nil {
		t.Fatal(err)
	}
	out := scanQUIC(context.Background(), target, scanOptions{profile: catalog.Pragmatic, timeout: time.Second, quicSocket: dialer})
	if dialer.calls != 1 || dialer.network != string(catalog.NetworkUDP) || dialer.address != "example.org:8443" {
		t.Fatalf("dial calls=%d network=%s address=%s", dialer.calls, dialer.network, dialer.address)
	}
	if out.Tool != catalog.ToolQUIC || out.Observations.TLS.(quicprobe.Observation).Baseline.Result != tlsprobe.Inconclusive {
		t.Fatalf("target=%+v", out)
	}
	if len(out.Errors) != 1 || out.Errors[0].Stage != codes.StageQUIC || out.Errors[0].Code != codes.CodeTimeout {
		t.Fatalf("errors=%+v", out.Errors)
	}
	if len(out.Findings) != 1 || out.Findings[0].Reason != catalog.ReasonQUICInconclusive || out.Findings[0].Observed[string(catalog.EvidenceUnverified)] != true {
		t.Fatalf("findings=%+v", out.Findings)
	}
}
