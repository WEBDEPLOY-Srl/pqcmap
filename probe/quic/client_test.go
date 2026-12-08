// SPDX-License-Identifier: Apache-2.0

package quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"
)

func testCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"example.test"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestInitialClientAgainstTLSQUICServer(t *testing.T) {
	server, err := net.ListenUDP(string(catalog.NetworkUDP), &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	serverErr := make(chan error, 1)
	certificate := testCertificate(t)
	go func() { serverErr <- serveOneInitial(ctx, server, certificate) }()
	address := server.LocalAddr().String()
	got := runProbe(ctx, Options{Address: address, SNI: "example.test", Timeout: 2 * time.Second, Socket: &net.Dialer{}}, []tls.CurveID{tls.X25519})
	srvErr := <-serverErr
	if got.err != nil {
		t.Fatalf("probe err=%v code=%v cap=%s fake-server=%v", got.err, got.code, got.capName, srvErr)
	}
	if !got.accepted || got.selected != tlsprobe.Groups[4].Name {
		t.Fatalf("probe=%+v", got)
	}
	if got.clientDatagrams != 2 {
		t.Fatalf("client datagrams=%d, want Initial + CONNECTION_CLOSE", got.clientDatagrams)
	}
	if srvErr != nil {
		t.Fatal(srvErr)
	}
}

func TestScanBaselineHRRContinuesSingleGroupProbes(t *testing.T) {
	server, err := net.ListenUDP(string(catalog.NetworkUDP), &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	certificate := testCertificate(t)
	serverErr := make(chan error, 1)
	go func() { serverErr <- serveScanGroups(ctx, server, certificate) }()
	got := Scan(ctx, Options{Address: server.LocalAddr().String(), SNI: "example.test", Timeout: time.Second, Socket: &net.Dialer{}})
	if got.Baseline.Result != tlsprobe.Accepted || !got.Baseline.HelloRetryRequest || got.Baseline.SelectedGroup != tlsprobe.Groups[5].Name {
		t.Fatalf("baseline=%+v", got.Baseline)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("fake server=%v scan baseline=%+v probes=%+v inconclusive=%+v", err, got.Baseline, got.Probes, got.Inconclusive)
	}
	if len(got.Probes) != len(tlsprobe.Groups) {
		t.Fatalf("single-group probes=%d, want %d", len(got.Probes), len(tlsprobe.Groups))
	}
	for i, probe := range got.Probes {
		if probe.Result != tlsprobe.Accepted || probe.SelectedGroup != tlsprobe.Groups[i].Name {
			t.Errorf("probe %s=%+v", tlsprobe.Groups[i].Name, probe)
		}
	}
	if len(got.Inconclusive) != 0 {
		t.Fatalf("inconclusive probes=%+v", got.Inconclusive)
	}
}

func TestScanContinuesAfterRetryFlightOverflow(t *testing.T) {
	server, err := net.ListenUDP(string(catalog.NetworkUDP), &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	certificate := testCertificate(t)
	serverErr := make(chan error, 1)
	go func() { serverErr <- serveScanGroups(ctx, server, certificate, 2) }()
	got := Scan(ctx, Options{Address: server.LocalAddr().String(), SNI: "example.test", Timeout: time.Second, Socket: &net.Dialer{}})
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	if len(got.Probes) != len(tlsprobe.Groups) || len(got.CapHits) != 0 {
		t.Fatalf("probes=%d caps=%v", len(got.Probes), got.CapHits)
	}
	overflow := got.Probes[2]
	if overflow.Offered != "SecP384r1MLKEM1024" || overflow.Result != tlsprobe.Inconclusive || overflow.ErrorCode != codes.CodeProtocol {
		t.Fatalf("overflow probe=%+v", overflow)
	}
	if !slices.Contains(got.DroppedReasons, DropRetryFlightTooLarge) {
		t.Fatalf("retry overflow reason missing: %v", got.DroppedReasons)
	}
	for i, probe := range got.Probes {
		if i != 2 && (probe.Result != tlsprobe.Accepted || probe.SelectedGroup != tlsprobe.Groups[i].Name) {
			t.Errorf("probe %s=%+v", tlsprobe.Groups[i].Name, probe)
		}
	}
}

func TestValidRetryUsesRetrySCIDForKeysAndStaysWithinBudget(t *testing.T) {
	server, err := net.ListenUDP(string(catalog.NetworkUDP), &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	serverErr := make(chan error, 1)
	certificate := testCertificate(t)
	go func() { serverErr <- serveRetryThenInitial(ctx, server, certificate) }()
	got := runProbe(ctx, Options{Address: server.LocalAddr().String(), SNI: "example.test", Timeout: 2 * time.Second, Socket: &net.Dialer{}}, []tls.CurveID{tls.SecP384r1MLKEM1024})
	srvErr := <-serverErr
	if got.err != nil {
		t.Fatalf("probe err=%v code=%v cap=%s fake-server=%v", got.err, got.code, got.capName, srvErr)
	}
	if srvErr != nil {
		t.Fatal(srvErr)
	}
	if !got.accepted || !got.retry || got.clientDatagrams != MaxClientDatagrams {
		t.Fatalf("probe=%+v", got)
	}
}

func TestInvalidRetryIsNotAnswered(t *testing.T) {
	server, err := net.ListenUDP(string(catalog.NetworkUDP), &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
		flight, readErr := readClientInitialFlight(server, nil, nil, nil, 0)
		if readErr != nil {
			done <- readErr
			return
		}
		retrySCID := []byte{8, 7, 6, 5, 4, 3, 2, 1}
		retry := []byte{0xf0, 0, 0, 0, 1, byte(len(flight.header.SCID))}
		retry = append(retry, flight.header.SCID...)
		retry = append(retry, byte(len(retrySCID)))
		retry = append(retry, retrySCID...)
		retry = append(retry, 1)
		tag, tagErr := retryIntegrityTag(flight.header.DCID, retry)
		if tagErr != nil {
			done <- tagErr
			return
		}
		retry = append(retry, tag...)
		retry[len(retry)-1] ^= 1
		if _, readErr = server.WriteToUDP(retry, flight.peer); readErr != nil {
			done <- readErr
			return
		}
		_ = server.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, _, readErr = server.ReadFromUDP(buf); readErr == nil {
			done <- errors.New("client answered invalid Retry")
			return
		}
		done <- nil
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := runProbe(ctx, Options{Address: server.LocalAddr().String(), SNI: "example.test", Timeout: 500 * time.Millisecond, Socket: &net.Dialer{}}, []tls.CurveID{tls.X25519})
	if got.code != codes.CodeParseError || got.clientDatagrams != 1 {
		t.Fatalf("attempt=%+v", got)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestClientRejectsSecondRetryWithoutThirdFlight(t *testing.T) {
	conn := &scriptedQUICConn{retryTwice: true}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := runProbe(ctx, Options{Address: "example.test:443", SNI: "example.test", Timeout: time.Second, Socket: scriptedQUICDialer{conn}}, []tls.CurveID{tls.X25519})
	if got.code != codes.CodeParseError || !got.retry || got.clientDatagrams > 4 || len(conn.writes) != got.clientDatagrams {
		t.Fatalf("attempt=%+v writes=%d", got, len(conn.writes))
	}
	assertClientDatagramSizes(t, conn.writes)
}

func TestRetryTokenCapSurfacesParseError(t *testing.T) {
	conn := &scriptedQUICConn{retryTwice: true, retryToken: make([]byte, MaxRetryTokenBytes+1)}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := runProbe(ctx, Options{Address: "example.test:443", SNI: "example.test", Timeout: time.Second, Socket: scriptedQUICDialer{conn}}, []tls.CurveID{tls.X25519})
	if got.code != codes.CodeParseError || got.capName != CapRetryTokenBytes || !got.retry || got.clientDatagrams != 1 {
		t.Fatalf("attempt=%+v", got)
	}
	assertClientDatagramSizes(t, conn.writes)
}

func TestDecryptedFrameParseFailureReturnsParseError(t *testing.T) {
	conn := &scriptedQUICConn{serverFrames: []byte{0x1d}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := runProbe(ctx, Options{Address: "example.test:443", SNI: "example.test", Timeout: 500 * time.Millisecond, Socket: scriptedQUICDialer{conn}}, []tls.CurveID{tls.X25519})
	if got.code != codes.CodeParseError || got.capName != "" || got.dropped != 0 {
		t.Fatalf("attempt=%+v", got)
	}
	if len(conn.writes) != got.clientDatagrams || got.clientDatagrams > 2 {
		t.Fatalf("client writes=%d attempt=%+v", len(conn.writes), got)
	}
	assertClientDatagramSizes(t, conn.writes)
}

func TestACKRangeCapSurfacesAsParseError(t *testing.T) {
	conn := &scriptedQUICConn{serverFrames: []byte{byte(FrameAck), 0, 0, 0x41, 0x01, 0}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := runProbe(ctx, Options{Address: "example.test:443", SNI: "example.test", Timeout: 500 * time.Millisecond, Socket: scriptedQUICDialer{conn}}, []tls.CurveID{tls.X25519})
	if got.code != codes.CodeParseError || got.capName != CapAckRanges || got.clientDatagrams != 1 {
		t.Fatalf("attempt=%+v", got)
	}
	assertClientDatagramSizes(t, conn.writes)
}

func TestWrongInitialAEADTagIsDroppedThenTimesOut(t *testing.T) {
	conn := &scriptedQUICConn{serverFrames: []byte{byte(FramePing)}, corruptTag: true}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := runProbe(ctx, Options{Address: "example.test:443", SNI: "example.test", Timeout: 100 * time.Millisecond, Socket: scriptedQUICDialer{conn}}, []tls.CurveID{tls.X25519})
	if got.code != codes.CodeTimeout || got.dropped != 1 || len(got.dropReasons) != 1 || got.dropReasons[0] != DropInitialDecrypt {
		t.Fatalf("attempt=%+v", got)
	}
	if len(conn.writes) != got.clientDatagrams || got.clientDatagrams > 2 {
		t.Fatalf("client writes=%d attempt=%+v", len(conn.writes), got)
	}
	assertClientDatagramSizes(t, conn.writes)
}

func TestSingleGroupHRRRemainsInconclusive(t *testing.T) {
	group := uint16(tls.CurveP256)
	conn := &scriptedQUICConn{hrrGroup: &group}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := runProbe(ctx, Options{Address: "example.test:443", SNI: "example.test", Timeout: 500 * time.Millisecond, Socket: scriptedQUICDialer{conn}}, []tls.CurveID{tls.CurveP256})
	if !got.hrr || got.accepted || got.rejected || got.code != codes.CodeProtocol || got.clientDatagrams != 2 {
		t.Fatalf("attempt=%+v", got)
	}
	assertClientDatagramSizes(t, conn.writes)
}

func TestServerCanSelectClassicalWhileHybridIsOffered(t *testing.T) {
	classical := uint16(tls.CurveP384)
	conn := &scriptedQUICConn{serverGroup: &classical}
	got := runProbe(context.Background(), Options{Address: "example.test:443", SNI: "example.test", Timeout: time.Second, Socket: scriptedQUICDialer{conn}}, []tls.CurveID{tls.CurveP384, tls.X25519MLKEM768})
	if !got.accepted || got.selected != "P-384" || !conn.clientHelloInfo.SupportedGroups[uint16(tls.X25519MLKEM768)] {
		t.Fatalf("attempt=%+v err=%v offered=%v", got, got.err, conn.clientHelloInfo.SupportedGroups)
	}
	assertClientDatagramSizes(t, conn.writes)
}

func TestUnofferedServerHelloGroupDoesNotSendClose(t *testing.T) {
	group := uint16(tls.CurveP384)
	conn := &scriptedQUICConn{serverGroup: &group}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := runProbe(ctx, Options{Address: "example.test:443", SNI: "example.test", Timeout: 500 * time.Millisecond, Socket: scriptedQUICDialer{conn}}, []tls.CurveID{tls.CurveP256})
	if got.code != codes.CodeProtocol || got.accepted || got.clientDatagrams != 1 {
		t.Fatalf("attempt=%+v", got)
	}
	assertClientDatagramSizes(t, conn.writes)
}

func TestCoalescedHandshakePacketIgnoredAfterInitialServerHello(t *testing.T) {
	group := uint16(tls.CurveP256)
	conn := &scriptedQUICConn{serverGroup: &group, coalesceHandshake: true}
	got := runProbe(context.Background(), Options{Address: "example.test:443", SNI: "example.test", Timeout: time.Second, Socket: scriptedQUICDialer{conn}}, []tls.CurveID{tls.CurveP256})
	if !got.accepted || got.selected != tlsprobe.Groups[5].Name || got.dropped != 0 {
		t.Fatalf("attempt=%+v", got)
	}
	assertClientDatagramSizes(t, conn.writes)
}

func TestCoalescedHandshakeAfterIncompleteInitialIsNotDropped(t *testing.T) {
	group := uint16(tls.CurveP256)
	conn := &scriptedQUICConn{serverGroup: &group, incompleteServerHello: true}
	got := runProbe(context.Background(), Options{Address: "example.test:443", SNI: "example.test", Timeout: 100 * time.Millisecond, Socket: scriptedQUICDialer{conn}}, []tls.CurveID{tls.CurveP256})
	if got.accepted || got.code != codes.CodeTimeout || got.dropped != 0 || len(got.dropReasons) != 0 || got.clientDatagrams != 1 {
		t.Fatalf("attempt=%+v", got)
	}
	assertClientDatagramSizes(t, conn.writes)
}

func TestHandshakeOnlyReplyIsIgnoredWithoutClose(t *testing.T) {
	conn := &scriptedQUICConn{handshakeOnly: true}
	got := runProbe(context.Background(), Options{Address: "example.test:443", SNI: "example.test", Timeout: 100 * time.Millisecond, Socket: scriptedQUICDialer{conn}}, []tls.CurveID{tls.CurveP256})
	if got.accepted || got.code != codes.CodeTimeout || len(got.dropReasons) != 1 || got.dropReasons[0] != DropUnsupportedPacket {
		t.Fatalf("attempt=%+v", got)
	}
	if len(conn.writes) != got.clientDatagrams || got.clientDatagrams > 2 {
		t.Fatalf("writes=%d attempt=%+v", len(conn.writes), got)
	}
	assertClientDatagramSizes(t, conn.writes)
}

func TestAlertConnectionCloseCodesMapToExplicitRejections(t *testing.T) {
	for _, code := range []uint64{0x0128, 0x0147} {
		conn := &scriptedQUICConn{serverFrames: connectionCloseFrame(code)}
		got := runProbe(context.Background(), Options{Address: "example.test:443", SNI: "example.test", Timeout: time.Second, Socket: scriptedQUICDialer{conn}}, []tls.CurveID{tls.CurveP256})
		if !got.rejected || got.accepted || got.err != nil {
			t.Errorf("close %#x => %+v", code, got)
		}
		if got.clientDatagrams > 2 {
			t.Errorf("close %#x used %d client datagrams", code, got.clientDatagrams)
		}
		assertClientDatagramSizes(t, conn.writes)
	}
}

func assertClientDatagramSizes(t *testing.T, packets [][]byte) {
	t.Helper()
	for i, packet := range packets {
		if len(packet) < 1200 || len(packet) > MaxInitialDatagram {
			t.Errorf("client datagram %d size=%d, want 1200..%d", i, len(packet), MaxInitialDatagram)
		}
	}
}

func connectionCloseFrame(code uint64) []byte {
	frames := []byte{byte(FrameConnectionClose)}
	frames, _ = appendVarint(frames, code)
	frames, _ = appendVarint(frames, 0)
	frames, _ = appendVarint(frames, 0)
	return frames
}

func TestClientHelloFlightsFitTwoDatagramsForEveryGroup(t *testing.T) {
	probes := [][]tls.CurveID{nil}
	all := make([]tls.CurveID, 0, len(tlsprobe.Groups))
	for _, group := range tlsprobe.Groups {
		all = append(all, group.ID)
		probes = append(probes, []tls.CurveID{group.ID})
	}
	probes[0] = all
	for i, curves := range probes {
		conn := &flightRecordingConn{}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		got := runProbe(ctx, Options{Address: "example.test:443", SNI: "example.test", Timeout: 500 * time.Millisecond, Socket: flightRecordingDialer{conn}}, curves)
		cancel()
		if got.code != codes.CodeTimeout {
			t.Fatalf("probe %d result=%+v", i, got)
		}
		if len(conn.writes) == 0 || len(conn.writes) > 2 {
			t.Fatalf("probe %d Initial flight has %d datagrams", i, len(conn.writes))
		}
		for j, packet := range conn.writes {
			if len(packet) < 1200 || len(packet) > 1252 {
				t.Errorf("probe %d datagram %d size=%d", i, j, len(packet))
			}
		}
		if len(conn.writes) != got.clientDatagrams {
			t.Errorf("probe %d writes=%d budget=%d", i, len(conn.writes), got.clientDatagrams)
		}
		sizes := make([]int, len(conn.writes))
		for j := range conn.writes {
			sizes[j] = len(conn.writes[j])
		}
		name := "all groups"
		if i > 0 {
			name = tlsprobe.Groups[i-1].Name
		}
		t.Logf("group %s: datagram sizes %v", name, sizes)
	}
}

type flightRecordingDialer struct{ conn *flightRecordingConn }

func (d flightRecordingDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return d.conn, nil
}

type flightRecordingConn struct{ writes [][]byte }

func (c *flightRecordingConn) Read([]byte) (int, error) { return 0, quicTimeoutError{} }
func (c *flightRecordingConn) Write(p []byte) (int, error) {
	c.writes = append(c.writes, append([]byte(nil), p...))
	return len(p), nil
}
func (*flightRecordingConn) Close() error                     { return nil }
func (*flightRecordingConn) LocalAddr() net.Addr              { return quicTestAddr("127.0.0.1:40000") }
func (*flightRecordingConn) RemoteAddr() net.Addr             { return quicTestAddr("192.0.2.10:443") }
func (*flightRecordingConn) SetDeadline(time.Time) error      { return nil }
func (*flightRecordingConn) SetReadDeadline(time.Time) error  { return nil }
func (*flightRecordingConn) SetWriteDeadline(time.Time) error { return nil }

type scriptedQUICDialer struct{ conn *scriptedQUICConn }

func (d scriptedQUICDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return d.conn, nil
}

type scriptedQUICConn struct {
	serverFrames          []byte
	corruptTag            bool
	hrrGroup              *uint16
	versionNegotiation    func(LongHeader) []byte
	serverGroup           *uint16
	handshakeOnly         bool
	coalesceHandshake     bool
	incompleteServerHello bool
	retryTwice            bool
	retryToken            []byte
	clientHelloInfo       ClientHelloInfo
	originalDCID          []byte
	clientSCID            []byte
	firstRetrySCID        []byte
	responseQueue         [][]byte
	response              []byte
	responseRead          bool
	clientCrypto          *cryptoAssembly
	writes                [][]byte
}

func (c *scriptedQUICConn) Read(dst []byte) (int, error) {
	if len(c.responseQueue) > 0 {
		packet := c.responseQueue[0]
		c.responseQueue = c.responseQueue[1:]
		return copy(dst, packet), nil
	}
	if c.response != nil && !c.responseRead {
		c.responseRead = true
		return copy(dst, c.response), nil
	}
	return 0, quicTimeoutError{}
}
func (c *scriptedQUICConn) Write(packet []byte) (int, error) {
	c.writes = append(c.writes, append([]byte(nil), packet...))
	if c.response == nil {
		h, err := parseLongHeader(packet)
		if err != nil {
			return 0, err
		}
		if c.versionNegotiation != nil {
			c.response = c.versionNegotiation(h)
			return len(packet), nil
		}
		if c.retryTwice {
			if c.originalDCID == nil {
				c.originalDCID, c.clientSCID = append([]byte(nil), h.DCID...), append([]byte(nil), h.SCID...)
				c.firstRetrySCID = []byte{8, 7, 6, 5, 4, 3, 2, 1}
				token := c.retryToken
				if token == nil {
					token = []byte{1}
				}
				c.responseQueue = append(c.responseQueue, makeRetryPacketUnchecked(c.originalDCID, c.clientSCID, c.firstRetrySCID, token))
			} else if equalBytes(h.DCID, c.firstRetrySCID) {
				secondSCID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
				c.responseQueue = append(c.responseQueue, makeRetryPacketUnchecked(c.originalDCID, c.clientSCID, secondSCID, []byte{2}))
			}
			return len(packet), nil
		}
		if c.handshakeOnly {
			c.response = makeHandshakePacketForTest(h.SCID, []byte{8, 7, 6, 5, 4, 3, 2, 1})
			return len(packet), nil
		}
		clientKeys, serverKeys, err := initialSecrets(h.DCID)
		if err != nil {
			return 0, err
		}
		if c.hrrGroup != nil || c.serverGroup != nil {
			plain, _, _, err := openInitial(clientKeys, h.Packet, h.PacketNumberOffset)
			if err != nil {
				return 0, err
			}
			frames, err := parseClientInitialFrames(plain)
			if err != nil {
				return 0, err
			}
			if c.clientCrypto == nil {
				c.clientCrypto = newCryptoAssembly()
			}
			clientHello, err := c.clientCrypto.add(frames)
			if err != nil {
				return 0, err
			}
			if len(clientHello) < 4 {
				return len(packet), nil
			}
			if clientHello[0] != 1 {
				return 0, ErrClientHello
			}
			helloLength := 4 + int(clientHello[1])<<16 + int(clientHello[2])<<8 + int(clientHello[3])
			if helloLength > MaxCryptoBytes {
				return 0, ErrCryptoCap
			}
			if len(clientHello) < helloLength {
				return len(packet), nil
			}
			clientHello = clientHello[:helloLength]
			clientInfo, err := parseClientHello(clientHello)
			if err != nil {
				return 0, err
			}
			c.clientHelloInfo = clientInfo
			selectedGroup, hrr := uint16(0), false
			if c.serverGroup != nil {
				selectedGroup = *c.serverGroup
			}
			if c.hrrGroup != nil {
				selectedGroup, hrr = *c.hrrGroup, true
			}
			serverHello := serverHelloMessage(clientInfo, selectedGroup, hrr)
			if c.incompleteServerHello {
				partial := serverHello[:len(serverHello)/2]
				c.response, _, err = buildPacket(serverKeys, h.SCID, []byte{8, 7, 6, 5, 4, 3, 2, 1}, nil, cryptoFrame(0, partial), 1200, 0)
				if err == nil {
					c.response = append(c.response, makeHandshakePacketForTest(h.SCID, []byte{8, 7, 6, 5, 4, 3, 2, 1})...)
				}
				return len(packet), err
			}
			c.response, _, err = buildPacket(serverKeys, h.SCID, []byte{8, 7, 6, 5, 4, 3, 2, 1}, nil, cryptoFrame(0, serverHello), 1200, 0)
			if err == nil && c.coalesceHandshake {
				c.response = append(c.response, makeHandshakePacketForTest(h.SCID, []byte{8, 7, 6, 5, 4, 3, 2, 1})...)
			}
			return len(packet), err
		}
		c.response, _, err = buildPacket(serverKeys, h.SCID, []byte{8, 7, 6, 5, 4, 3, 2, 1}, nil, c.serverFrames, 1200, 0)
		if err != nil {
			return 0, err
		}
		if c.corruptTag {
			c.response[len(c.response)-1] ^= 1
		}
	}
	return len(packet), nil
}

func makeRetryPacketUnchecked(odcid, dcid, scid, token []byte) []byte {
	packet := []byte{0xf0, 0, 0, 0, 1, byte(len(dcid))}
	packet = append(packet, dcid...)
	packet = append(packet, byte(len(scid)))
	packet = append(packet, scid...)
	packet = append(packet, token...)
	tag, _ := retryIntegrityTag(odcid, packet)
	return append(packet, tag...)
}

func serverHelloMessage(client ClientHelloInfo, selectedGroup uint16, hrr bool) []byte {
	body := []byte{3, 3}
	if hrr {
		body = append(body, helloRetryRequestRandom[:]...)
	} else {
		body = append(body, make([]byte, 32)...)
	}
	body = append(body, byte(len(client.LegacySessionID)))
	body = append(body, client.LegacySessionID...)
	cipher := uint16(0x1301)
	if !client.CipherSuites[cipher] {
		for offered := range client.CipherSuites {
			cipher = offered
			break
		}
	}
	body = append(body, byte(cipher>>8), byte(cipher), 0)
	ext := []byte{0, 43, 0, 2, 3, 4}
	if hrr {
		ext = append(ext, 0, 51, 0, 2, byte(selectedGroup>>8), byte(selectedGroup))
	} else {
		ext = append(ext, 0, 51, 0, 5, byte(selectedGroup>>8), byte(selectedGroup), 0, 1, 1)
	}
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	message := []byte{2, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(message, body...)
}

func makeHandshakePacketForTest(dcid, scid []byte) []byte {
	header := []byte{0xe3, 0, 0, 0, 1, byte(len(dcid))}
	header = append(header, dcid...)
	header = append(header, byte(len(scid)))
	header = append(header, scid...)
	header, _ = appendVarint(header, 20)
	return append(header, make([]byte, 20)...)
}
func (*scriptedQUICConn) Close() error                     { return nil }
func (*scriptedQUICConn) LocalAddr() net.Addr              { return quicTestAddr("127.0.0.1:40000") }
func (*scriptedQUICConn) RemoteAddr() net.Addr             { return quicTestAddr("192.0.2.10:443") }
func (*scriptedQUICConn) SetDeadline(time.Time) error      { return nil }
func (*scriptedQUICConn) SetReadDeadline(time.Time) error  { return nil }
func (*scriptedQUICConn) SetWriteDeadline(time.Time) error { return nil }

type quicTimeoutError struct{}

func (quicTimeoutError) Error() string   { return "timed out" }
func (quicTimeoutError) Timeout() bool   { return true }
func (quicTimeoutError) Temporary() bool { return true }

type quicTestAddr string

func (a quicTestAddr) Network() string { return string(catalog.NetworkUDP) }
func (a quicTestAddr) String() string  { return string(a) }

func TestTimeoutDoesNotSendConnectionClose(t *testing.T) {
	server, err := net.ListenUDP(string(catalog.NetworkUDP), &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	serverRead := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, readErr := readClientInitialFlight(server, nil, nil, nil, 0)
		if readErr != nil {
			serverRead <- readErr
			return
		}
		_ = server.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, _, readErr = server.ReadFromUDP(buf); readErr == nil {
			serverRead <- errors.New("received post-timeout datagram")
			return
		}
		serverRead <- nil
	}()
	got := runProbe(ctx, Options{Address: server.LocalAddr().String(), SNI: "example.test", Timeout: 100 * time.Millisecond, Socket: &net.Dialer{}}, []tls.CurveID{tls.X25519})
	if got.code != codes.CodeTimeout || got.clientDatagrams != 1 {
		t.Fatalf("attempt=%+v", got)
	}
	if err := <-serverRead; err != nil {
		t.Fatal(err)
	}
}

func TestVersionNegotiationDoesNotRetryOrClose(t *testing.T) {
	server, err := net.ListenUDP(string(catalog.NetworkUDP), &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
		flight, readErr := readClientInitialFlight(server, nil, nil, nil, 0)
		if readErr != nil {
			done <- readErr
			return
		}
		response := makeVersionNegotiation(flight.header, nil, nil, []uint32{2})
		if _, readErr = server.WriteToUDP(response, flight.peer); readErr != nil {
			done <- readErr
			return
		}
		_ = server.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, _, readErr = server.ReadFromUDP(buf); readErr == nil {
			done <- errors.New("client sent a datagram after Version Negotiation")
			return
		}
		done <- nil
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := runProbe(ctx, Options{Address: server.LocalAddr().String(), SNI: "example.test", Timeout: 500 * time.Millisecond, Socket: &net.Dialer{}}, []tls.CurveID{tls.X25519})
	if !got.versionNegotiation || len(got.versions) != 1 || got.versions[0] != 2 || got.clientDatagrams < 1 || got.clientDatagrams > MaxInitialFlightDatagrams {
		t.Fatalf("attempt=%+v", got)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestVersionNegotiationCIDsAndVersionRules(t *testing.T) {
	clientDCID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	clientSCID := []byte{8, 7, 6, 5, 4, 3, 2, 1}
	valid := LongHeader{Version: 0, DCID: clientSCID, SCID: clientDCID, VersionNegotiation: []uint32{2}}
	if !validVersionNegotiation(valid, clientDCID, clientSCID) {
		t.Fatal("valid Version Negotiation rejected")
	}
	for _, invalid := range []LongHeader{
		{Version: 0, DCID: []byte{9}, SCID: clientDCID, VersionNegotiation: []uint32{2}},
		{Version: 0, DCID: clientSCID, SCID: []byte{9}, VersionNegotiation: []uint32{2}},
		{Version: 0, DCID: clientSCID, SCID: clientDCID, VersionNegotiation: []uint32{1, 2}},
		{Version: 0, DCID: clientSCID, SCID: clientDCID},
	} {
		if validVersionNegotiation(invalid, clientDCID, clientSCID) {
			t.Fatalf("invalid Version Negotiation accepted: %+v", invalid)
		}
	}
}

func TestInvalidVersionNegotiationIsDropped(t *testing.T) {
	tests := []struct {
		name       string
		dcid, scid []byte
		versions   []uint32
	}{
		{name: "wrong destination ID", dcid: []byte{9}, versions: []uint32{2}},
		{name: "wrong source ID", scid: []byte{9}, versions: []uint32{2}},
		{name: "v1 present", versions: []uint32{1, 2}},
		{name: "empty versions"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn := &scriptedQUICConn{versionNegotiation: func(client LongHeader) []byte { return makeVersionNegotiation(client, tc.dcid, tc.scid, tc.versions) }}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			got := runProbe(ctx, Options{Address: "example.test:443", SNI: "example.test", Timeout: 100 * time.Millisecond, Socket: scriptedQUICDialer{conn}}, []tls.CurveID{tls.X25519})
			if got.versionNegotiation || got.code != codes.CodeTimeout || len(got.dropReasons) == 0 || got.dropReasons[0] != DropInvalidVersionNegotiation {
				t.Fatalf("attempt=%+v", got)
			}
		})
	}
}

func makeVersionNegotiation(client LongHeader, dcidOverride, scidOverride []byte, versions []uint32) []byte {
	dcid, scid := dcidOverride, scidOverride
	if dcid == nil {
		dcid = client.SCID
	}
	if scid == nil {
		scid = client.DCID
	}
	out := []byte{0x80, 0, 0, 0, 0, byte(len(dcid))}
	out = append(out, dcid...)
	out = append(out, byte(len(scid)))
	out = append(out, scid...)
	for _, version := range versions {
		out = append(out, byte(version>>24), byte(version>>16), byte(version>>8), byte(version))
	}
	return out
}

func TestOversizeDatagramSurfacesCapWithoutClose(t *testing.T) {
	server, err := net.ListenUDP(string(catalog.NetworkUDP), &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	serverDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
		flight, e := readClientInitialFlight(server, nil, nil, nil, 0)
		if e != nil {
			serverDone <- e
			return
		}
		oversized := make([]byte, MaxDatagram+1)
		if _, e = server.WriteToUDP(oversized, flight.peer); e != nil {
			serverDone <- e
			return
		}
		_ = server.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, _, e = server.ReadFromUDP(buf); e == nil {
			serverDone <- errors.New("received datagram after cap hit")
			return
		}
		serverDone <- nil
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := runProbe(ctx, Options{Address: server.LocalAddr().String(), SNI: "example.test", Timeout: 500 * time.Millisecond, Socket: &net.Dialer{}}, []tls.CurveID{tls.X25519})
	if got.code != codes.CodeParseError || got.capName != CapDatagramBytes || got.clientDatagrams != 1 {
		t.Fatalf("attempt=%+v", got)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestReceiveDatagramCap(t *testing.T) {
	server, err := net.ListenUDP(string(catalog.NetworkUDP), &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	done := make(chan error, 1)
	go func() {
		_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
		flight, readErr := readClientInitialFlight(server, nil, nil, nil, 0)
		if readErr != nil {
			done <- readErr
			return
		}
		for i := 0; i < MaxDatagrams; i++ {
			if _, readErr = server.WriteToUDP([]byte{0}, flight.peer); readErr != nil {
				done <- readErr
				return
			}
		}
		done <- nil
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := runProbe(ctx, Options{Address: server.LocalAddr().String(), SNI: "example.test", Timeout: 500 * time.Millisecond, Socket: &net.Dialer{}}, []tls.CurveID{tls.X25519})
	if got.code != codes.CodeParseError || got.capName != CapReceivedDatagrams || got.receivedDatagrams != MaxDatagrams {
		t.Fatalf("attempt=%+v", got)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestReceivedByteCap(t *testing.T) {
	if got := receiveCap(MaxDatagrams+1, MaxReceivedBytes+1, MaxDatagram); got != CapReceivedBytes {
		t.Fatalf("cap=%s", got)
	}
}

func TestInitialPacketCap(t *testing.T) {
	if !initialPacketCap(MaxInitialPackets + 1) {
		t.Fatal("Initial packet cap not reached")
	}
}

type clientInitialFlight struct {
	header           LongHeader
	hello            []byte
	peer             *net.UDPAddr
	nextPacketNumber uint64
	packetSizes      []int
}

func readClientInitialFlight(socket *net.UDPConn, expectedDCID, expectedSCID, expectedToken []byte, firstPacketNumber uint64) (clientInitialFlight, error) {
	var flight clientInitialFlight
	buf := make([]byte, 2048)
	assembly := newCryptoAssembly()
	var keys packetKeys
	for packetIndex := 0; packetIndex < MaxInitialFlightDatagrams; packetIndex++ {
		n, peer, err := socket.ReadFromUDP(buf)
		if err != nil {
			return flight, err
		}
		if n < 1200 || n > MaxInitialDatagram {
			return flight, fmt.Errorf("client Initial datagram size=%d", n)
		}
		h, err := parseLongHeader(buf[:n])
		if err != nil {
			return flight, err
		}
		if h.Type != PacketInitial || h.Version != Version1 {
			return flight, errors.New("client flight contained non-Initial packet")
		}
		if packetIndex == 0 {
			if expectedDCID != nil && !equalBytes(h.DCID, expectedDCID) {
				return flight, errors.New("client Initial DCID mismatch")
			}
			if expectedSCID != nil && !equalBytes(h.SCID, expectedSCID) {
				return flight, errors.New("client Initial SCID changed")
			}
			if !equalBytes(h.Token, expectedToken) {
				return flight, errors.New("client Initial token mismatch")
			}
			flight.header, flight.peer = h, peer
			keys, _, err = initialSecrets(h.DCID)
			if err != nil {
				return flight, err
			}
		} else if !equalBytes(h.DCID, flight.header.DCID) || !equalBytes(h.SCID, flight.header.SCID) || !equalBytes(h.Token, flight.header.Token) {
			return flight, errors.New("client Initial flight changed IDs or token")
		}
		plain, pn, _, err := openInitial(keys, h.Packet, h.PacketNumberOffset)
		if err != nil {
			return flight, err
		}
		if pn != firstPacketNumber+uint64(packetIndex) {
			return flight, fmt.Errorf("client Initial packet number=%d", pn)
		}
		frames, err := parseClientInitialFrames(plain)
		if err != nil {
			return flight, err
		}
		flight.hello, err = assembly.add(frames)
		if err != nil {
			return flight, err
		}
		flight.packetSizes = append(flight.packetSizes, n)
		flight.nextPacketNumber = pn + 1
		if len(flight.hello) >= 4 {
			want := 4 + int(flight.hello[1])<<16 + int(flight.hello[2])<<8 + int(flight.hello[3])
			if flight.hello[0] != 1 || want > MaxCryptoBytes {
				return flight, errors.New("invalid client ClientHello framing")
			}
			if len(flight.hello) >= want {
				flight.hello = flight.hello[:want]
				return flight, nil
			}
		}
	}
	return flight, errors.New("ClientHello exceeded two Initial datagrams")
}

func parseClientInitialFrames(data []byte) ([]Frame, error) {
	frames := make([]Frame, 0, 4)
	for i := 0; i < len(data); {
		typ, err := readVarint(data, &i)
		if err != nil {
			return nil, err
		}
		switch FrameType(typ) {
		case FramePadding, FramePing:
		case FrameCrypto:
			offset, err := readVarint(data, &i)
			if err != nil {
				return nil, err
			}
			n, err := readVarint(data, &i)
			if err != nil || n > uint64(len(data)-i) {
				return nil, ErrMalformed
			}
			frames = append(frames, Frame{Type: FrameCrypto, Offset: offset, Data: append([]byte(nil), data[i:i+int(n)]...)})
			i += int(n)
		default:
			return nil, ErrMalformed
		}
	}
	return frames, nil
}

func serverInitialFlight(keys packetKeys, dcid, scid, cryptoData []byte) ([][]byte, error) {
	const chunkSize = 1000
	var packets [][]byte
	for offset, pn := 0, uint64(0); offset < len(cryptoData); pn++ {
		end := offset + chunkSize
		if end > len(cryptoData) {
			end = len(cryptoData)
		}
		packet, _, err := buildPacket(keys, dcid, scid, nil, cryptoFrame(uint64(offset), cryptoData[offset:end]), 1200, pn)
		if err != nil {
			return nil, err
		}
		if len(packet) > MaxDatagram {
			return nil, errors.New("fake server Initial exceeds datagram cap")
		}
		packets = append(packets, packet)
		offset = end
	}
	return packets, nil
}

func serveOneInitial(ctx context.Context, socket *net.UDPConn, certificate tls.Certificate) error {
	_ = socket.SetReadDeadline(time.Now().Add(2 * time.Second))
	flight, err := readClientInitialFlight(socket, nil, nil, nil, 0)
	if err != nil {
		return err
	}
	h, peer, clientHello := flight.header, flight.peer, flight.hello
	clientKeys, serverKeys, err := initialSecrets(h.DCID)
	if err != nil {
		return err
	}
	serverTLS := tls.QUICServer(&tls.QUICConfig{TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}})
	defer serverTLS.Close()
	serverTLS.SetTransportParameters([]byte{})
	if err := serverTLS.Start(ctx); err != nil {
		return err
	}
	if err := serverTLS.HandleData(tls.QUICEncryptionLevelInitial, clientHello); err != nil {
		return err
	}
	var serverHello []byte
	for {
		e := serverTLS.NextEvent()
		if e.Kind == tls.QUICNoEvent {
			break
		}
		if e.Kind == tls.QUICErrorEvent {
			return e.Err
		}
		if e.Kind == tls.QUICWriteData && e.Level == tls.QUICEncryptionLevelInitial {
			serverHello = append([]byte(nil), e.Data...)
		}
	}
	if len(serverHello) == 0 {
		return errors.New("fake QUIC TLS server produced no Initial data")
	}
	serverSCID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	split := len(serverHello) / 2
	first, _, err := buildPacket(serverKeys, h.SCID, serverSCID, nil, cryptoFrame(0, serverHello[:split]), 1200, 0)
	if err != nil {
		return err
	}
	second, _, err := buildPacket(serverKeys, h.SCID, serverSCID, nil, cryptoFrame(uint64(split), serverHello[split:]), 1200, 1)
	if err != nil {
		return err
	}
	if _, err = socket.WriteToUDP(first, peer); err != nil {
		return err
	}
	if _, err = socket.WriteToUDP(second, peer); err != nil {
		return err
	}
	buf := make([]byte, 2048)
	n, _, err := socket.ReadFromUDP(buf)
	if err != nil {
		return err
	}
	if n < 1200 || n > MaxInitialDatagram {
		return fmt.Errorf("client CONNECTION_CLOSE datagram size=%d", n)
	}
	closeHeader, err := parseLongHeader(buf[:n])
	if err != nil {
		return err
	}
	closePlain, closePN, _, err := openInitial(clientKeys, closeHeader.Packet, closeHeader.PacketNumberOffset)
	if err != nil {
		return err
	}
	if closePN != flight.nextPacketNumber {
		return fmt.Errorf("client CONNECTION_CLOSE packet number=%d want=%d", closePN, flight.nextPacketNumber)
	}
	if len(closePlain) < 4 || !equalBytes(closePlain[:4], []byte{byte(FrameConnectionClose), 0, 0, 0}) {
		return errors.New("client omitted CONNECTION_CLOSE")
	}
	for _, b := range closePlain[4:] {
		if b != 0 {
			return errors.New("client CONNECTION_CLOSE padding malformed")
		}
	}
	return nil
}

func serveScanGroups(ctx context.Context, socket *net.UDPConn, certificate tls.Certificate, retryOverflowGroupIndex ...int) error {
	_ = socket.SetReadDeadline(time.Now().Add(14 * time.Second))
	for attempt := 0; attempt < len(tlsprobe.Groups)+1; attempt++ {
		flight, err := readClientInitialFlight(socket, nil, nil, nil, 0)
		if err != nil {
			return err
		}
		clientHelloInfo, err := parseClientHello(flight.hello)
		if err != nil {
			return err
		}
		if len(retryOverflowGroupIndex) > 0 && attempt == retryOverflowGroupIndex[0]+1 {
			token := make([]byte, 600)
			retrySCID := append([]byte(nil), flight.header.DCID...)
			retrySCID[0] ^= 0xff
			retry := makeRetryPacketUnchecked(flight.header.DCID, flight.header.SCID, retrySCID, token)
			if _, err := socket.WriteToUDP(retry, flight.peer); err != nil {
				return err
			}
			continue
		}
		serverConfig := &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}
		serverConfig.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			var preference []tls.CurveID
			if len(clientHelloInfo.SupportedGroups) > 1 {
				preference = []tls.CurveID{tls.CurveP256}
			} else {
				for group := range clientHelloInfo.SupportedGroups {
					preference = []tls.CurveID{tls.CurveID(group)}
					break
				}
			}
			return &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"h3"}, CurvePreferences: preference}, nil
		}
		serverTLS := tls.QUICServer(&tls.QUICConfig{TLSConfig: serverConfig})
		serverTLS.SetTransportParameters([]byte{})
		if err := serverTLS.Start(ctx); err != nil {
			return err
		}
		if err := serverTLS.HandleData(tls.QUICEncryptionLevelInitial, flight.hello); err != nil {
			_ = serverTLS.Close()
			return err
		}
		var serverHello []byte
		for {
			event := serverTLS.NextEvent()
			if event.Kind == tls.QUICNoEvent {
				break
			}
			if event.Kind == tls.QUICErrorEvent {
				_ = serverTLS.Close()
				return event.Err
			}
			if event.Kind == tls.QUICWriteData && event.Level == tls.QUICEncryptionLevelInitial {
				serverHello = append(serverHello, event.Data...)
			}
		}
		if len(serverHello) == 0 {
			_ = serverTLS.Close()
			return errors.New("fake QUIC TLS server produced no ServerHello")
		}
		clientKeys, serverKeys, err := initialSecrets(flight.header.DCID)
		if err != nil {
			_ = serverTLS.Close()
			return err
		}
		responses, err := serverInitialFlight(serverKeys, flight.header.SCID, []byte{1, 2, 3, 4, 5, 6, 7, 8}, serverHello)
		if err != nil {
			_ = serverTLS.Close()
			return err
		}
		for _, response := range responses {
			if _, err := socket.WriteToUDP(response, flight.peer); err != nil {
				_ = serverTLS.Close()
				return err
			}
		}
		buf := make([]byte, 2048)
		n, _, err := socket.ReadFromUDP(buf)
		if err != nil {
			_ = serverTLS.Close()
			return err
		}
		if n < 1200 || n > MaxInitialDatagram {
			_ = serverTLS.Close()
			return fmt.Errorf("client CONNECTION_CLOSE datagram size=%d", n)
		}
		closeHeader, err := parseLongHeader(buf[:n])
		if err != nil {
			_ = serverTLS.Close()
			return err
		}
		closePlain, closePN, _, err := openInitial(clientKeys, closeHeader.Packet, closeHeader.PacketNumberOffset)
		if err != nil {
			_ = serverTLS.Close()
			return err
		}
		if closePN != flight.nextPacketNumber || len(closePlain) < 4 || !equalBytes(closePlain[:4], []byte{byte(FrameConnectionClose), 0, 0, 0}) {
			_ = serverTLS.Close()
			return errors.New("invalid client CONNECTION_CLOSE")
		}
		_ = serverTLS.Close()
	}
	return nil
}

func serveRetryThenInitial(ctx context.Context, socket *net.UDPConn, certificate tls.Certificate) error {
	_ = socket.SetReadDeadline(time.Now().Add(2 * time.Second))
	initialFlight, err := readClientInitialFlight(socket, nil, nil, nil, 0)
	if err != nil {
		return err
	}
	original, peer := initialFlight.header, initialFlight.peer
	serverSCID := []byte{8, 7, 6, 5, 4, 3, 2, 1}
	retry := []byte{0xf0, 0, 0, 0, 1, byte(len(original.SCID))}
	retry = append(retry, original.SCID...)
	retry = append(retry, byte(len(serverSCID)))
	retry = append(retry, serverSCID...)
	retry = append(retry, 0x74, 0x6f, 0x6b, 0x65, 0x6e)
	tag, err := retryIntegrityTag(original.DCID, retry)
	if err != nil {
		return err
	}
	retry = append(retry, tag...)
	if _, err := socket.WriteToUDP(retry, peer); err != nil {
		return err
	}
	token := []byte{0x74, 0x6f, 0x6b, 0x65, 0x6e}
	retriedFlight, err := readClientInitialFlight(socket, serverSCID, original.SCID, token, initialFlight.nextPacketNumber)
	if err != nil {
		return err
	}
	retried := retriedFlight.header
	if !equalBytes(retried.DCID, serverSCID) || !equalBytes(retried.Token, token) {
		return errors.New("retried Initial did not use Retry SCID and token")
	}
	clientKeys, serverKeys, err := initialSecrets(serverSCID)
	if err != nil {
		return err
	}
	clientHello := retriedFlight.hello
	serverTLS := tls.QUICServer(&tls.QUICConfig{TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}})
	defer serverTLS.Close()
	serverTLS.SetTransportParameters([]byte{})
	if err := serverTLS.Start(ctx); err != nil {
		return err
	}
	if err := serverTLS.HandleData(tls.QUICEncryptionLevelInitial, clientHello); err != nil {
		return err
	}
	var serverHello []byte
	for {
		e := serverTLS.NextEvent()
		if e.Kind == tls.QUICNoEvent {
			break
		}
		if e.Kind == tls.QUICErrorEvent {
			return e.Err
		}
		if e.Kind == tls.QUICWriteData && e.Level == tls.QUICEncryptionLevelInitial {
			serverHello = append([]byte(nil), e.Data...)
		}
	}
	if len(serverHello) == 0 {
		return errors.New("fake QUIC TLS server produced no Initial data after Retry")
	}
	responses, err := serverInitialFlight(serverKeys, retried.SCID, []byte{1, 2, 3, 4, 5, 6, 7, 8}, serverHello)
	if err != nil {
		return err
	}
	for _, response := range responses {
		if _, err = socket.WriteToUDP(response, peer); err != nil {
			return err
		}
	}
	buf := make([]byte, 2048)
	n, _, err := socket.ReadFromUDP(buf)
	if err != nil {
		return err
	}
	if n < 1200 || n > MaxInitialDatagram {
		return fmt.Errorf("client CONNECTION_CLOSE after Retry datagram size=%d", n)
	}
	closeHeader, err := parseLongHeader(buf[:n])
	if err != nil {
		return err
	}
	closePlain, closePN, _, err := openInitial(clientKeys, closeHeader.Packet, closeHeader.PacketNumberOffset)
	if err != nil {
		return err
	}
	if closePN != retriedFlight.nextPacketNumber {
		return fmt.Errorf("client CONNECTION_CLOSE packet number=%d want=%d", closePN, retriedFlight.nextPacketNumber)
	}
	if !equalBytes(closeHeader.Token, token) {
		return errors.New("client CONNECTION_CLOSE omitted the Retry token")
	}
	if len(closePlain) < 4 || !equalBytes(closePlain[:4], []byte{byte(FrameConnectionClose), 0, 0, 0}) {
		return errors.New("client omitted CONNECTION_CLOSE after Retry")
	}
	for _, b := range closePlain[4:] {
		if b != 0 {
			return errors.New("client CONNECTION_CLOSE padding malformed after Retry")
		}
	}
	return nil
}
