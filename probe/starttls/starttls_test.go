// SPDX-License-Identifier: Apache-2.0
package starttls

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/ldap"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/mysql"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/pgwire"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/pop3"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
)

func TestPOP3STLSHandsSameConnectionToTLS(t *testing.T) {
	listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	commands := make(chan string, 20)
	serverErrors := make(chan error, 10)
	config := &tls.Config{Certificates: []tls.Certificate{startTLSCertificate(t)}}
	go func() {
		for range 10 {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverErrors <- acceptErr
				return
			}
			go func(connection net.Conn) {
				defer connection.Close()
				_ = connection.SetDeadline(time.Now().Add(4 * time.Second))
				reader := bufio.NewReader(connection)
				_, _ = io.WriteString(connection, "+OK ready\r\n")
				line, readErr := reader.ReadString('\n')
				if readErr != nil {
					serverErrors <- readErr
					return
				}
				commands <- line
				_, _ = io.WriteString(connection, "+OK capabilities\r\nSTLS\r\nUSER\r\n.\r\n")
				line, readErr = reader.ReadString('\n')
				if readErr != nil {
					serverErrors <- readErr
					return
				}
				commands <- line
				_, _ = io.WriteString(connection, "+OK begin TLS\r\n")
				_ = tls.Server(connection, config).Handshake()
			}(connection)
		}
	}()
	dial := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, string(catalog.NetworkTCP), listener.Addr().String())
	}
	got := scanWithDial(context.Background(), Options{Address: "unused", SNI: "mail.invalid", Timeout: 3 * time.Second, Dial: dial}, catalog.UpgradePOP3, dial)
	if got.Outcome != OfferYes || got.TLS == nil || got.TLS.Baseline.Result != tlsprobe.Accepted {
		t.Fatalf("POP3 scan = %+v; TLS = %+v", got, got.TLS)
	}
	for i := 0; i < 20; i++ {
		line := <-commands
		want := string(pop3.CommandCAPA)
		if i%2 == 1 {
			want = string(pop3.CommandSTLS)
		}
		if line != want {
			t.Fatalf("command[%d] = %q, want %q", i, line, want)
		}
	}
	select {
	case serverErr := <-serverErrors:
		t.Fatalf("fake POP3 server: %v", serverErr)
	default:
	}
}

func TestMySQLSSLRequestHandoffAndNoAuthenticationPacket(t *testing.T) {
	listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	greetings := make(chan []byte, 10)
	requests := make(chan []byte, 10)
	serverErrors := make(chan error, 10)
	config := &tls.Config{Certificates: []tls.Certificate{startTLSCertificate(t)}}
	go func() {
		for session := range 10 {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverErrors <- acceptErr
				return
			}
			go func(session int, connection net.Conn) {
				defer connection.Close()
				_ = connection.SetDeadline(time.Now().Add(4 * time.Second))
				greeting := mysqlGreeting(mysql.ClientSSL|mysql.ClientProtocol41, "8.4-test")
				if _, writeErr := connection.Write(greeting); writeErr != nil {
					serverErrors <- writeErr
					return
				}
				greetings <- greeting
				request := make([]byte, len(mysql.SSLRequest()))
				if _, readErr := io.ReadFull(connection, request); readErr != nil {
					serverErrors <- readErr
					return
				}
				requests <- request
				tlsConnection := tls.Server(connection, config)
				if handshakeErr := tlsConnection.Handshake(); handshakeErr != nil {
					if session == 0 {
						serverErrors <- handshakeErr
					}
					return
				}
				var auth [1]byte
				n, readErr := tlsConnection.Read(auth[:])
				if n != 0 || readErr == nil {
					serverErrors <- errors.New("client sent a MySQL handshake response or authentication data")
				}
			}(session, connection)
		}
	}()
	dial := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, string(catalog.NetworkTCP), listener.Addr().String())
	}
	got := scanWithDial(context.Background(), Options{Address: "unused", SNI: "database.invalid", Timeout: 3 * time.Second, Dial: dial}, catalog.UpgradeMySQL, dial)
	if got.Outcome != OfferYes || got.Greeting != "8.4-test" || got.TLS == nil || got.TLS.Baseline.Result != tlsprobe.Accepted {
		t.Fatalf("MySQL scan = %+v; TLS = %+v", got, got.TLS)
	}
	for range 10 {
		if greeting := <-greetings; len(greeting) > mysql.MaxGreetingBytes {
			t.Fatalf("MySQL greeting length = %d", len(greeting))
		}
		if request := <-requests; string(request) != string(mysql.SSLRequest()) {
			t.Fatalf("SSL Request = % x, want % x", request, mysql.SSLRequest())
		}
	}
	select {
	case serverErr := <-serverErrors:
		t.Fatalf("fake MySQL server: %v", serverErr)
	default:
	}
}

func TestMySQLWithoutSSLAndHostileGreetingsSendNoRequest(t *testing.T) {
	for _, test := range []struct {
		name     string
		greeting []byte
		outcome  OfferOutcome
		code     codes.ErrorCode
	}{
		{name: "CLIENT_SSL absent", greeting: mysqlGreeting(mysql.ClientProtocol41, "8.4"), outcome: OfferNo},
		{name: "16 MiB packet length", greeting: []byte{0xff, 0xff, 0xff, mysql.GreetingSequence}, outcome: OfferInconclusive, code: codes.CodeParseError},
		{name: "1025 packet length field", greeting: []byte{0x01, 0x04, 0, mysql.GreetingSequence}, outcome: OfferInconclusive, code: codes.CodeParseError},
		{name: "1025 byte total packet", greeting: []byte{0xfd, 0x03, 0, mysql.GreetingSequence}, outcome: OfferInconclusive, code: codes.CodeParseError},
		{name: "65 byte version", greeting: mysqlGreeting(mysql.ClientSSL, strings.Repeat("v", mysql.MaxVersionBytes+1)), outcome: OfferInconclusive, code: codes.CodeParseError},
		{name: "capability halves absent", greeting: mysqlGreetingWithoutHighCapabilities(), outcome: OfferInconclusive, code: codes.CodeParseError},
		{name: "empty close", greeting: nil, outcome: OfferInconclusive, code: codes.CodeProtocol},
		{name: "server error packet", greeting: []byte{3, 0, 0, mysql.GreetingSequence, 0xff, 0x28, 0x04}, outcome: OfferInconclusive, code: codes.CodeProtocol},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			serverRead := make(chan error, 1)
			go func() {
				connection, acceptErr := listener.Accept()
				if acceptErr != nil {
					serverRead <- acceptErr
					return
				}
				defer connection.Close()
				_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
				if _, writeErr := connection.Write(test.greeting); writeErr != nil {
					serverRead <- writeErr
					return
				}
				if len(test.greeting) == 0 {
					_ = connection.Close()
					serverRead <- io.EOF
					return
				}
				var extra [1]byte
				_, readErr := connection.Read(extra[:])
				serverRead <- readErr
			}()
			dial := func(ctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, string(catalog.NetworkTCP), listener.Addr().String())
			}
			got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: 2 * time.Second, Dial: dial}, catalog.UpgradeMySQL, dial)
			if got.Outcome != test.outcome || got.ErrorCode != test.code {
				t.Fatalf("MySQL result = %+v", got)
			}
			if test.code == codes.CodeUnset {
				if got.TLS == nil || got.TLS.Baseline.Result != tlsprobe.Inconclusive {
					t.Fatalf("no-SSL greeting unexpectedly reached TLS: %+v", got.TLS)
				}
			} else if got.TLS != nil || got.ErrorStage != codes.StagePrelude {
				t.Fatalf("capped/malformed greeting produced TLS result: %+v", got)
			}
			if err := <-serverRead; !errors.Is(err, io.EOF) {
				t.Fatalf("server read after greeting = %v; want close without SSL/auth packet", err)
			}
		})
	}
}

func TestMySQLSecondaryServerErrorKeepsAcceptedBaseline(t *testing.T) {
	listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverResult := make(chan error, 1)
	requests := make(chan []byte, 1)
	serverConfig := &tls.Config{Certificates: []tls.Certificate{startTLSCertificate(t)}}
	go func() {
		first, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverResult <- acceptErr
			return
		}
		defer first.Close()
		_ = first.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := first.Write(mysqlGreeting(mysql.ClientSSL, "8.4")); err != nil {
			serverResult <- err
			return
		}
		request := make([]byte, 36)
		if _, err := io.ReadFull(first, request); err != nil {
			serverResult <- err
			return
		}
		requests <- request
		if err := tls.Server(first, serverConfig).Handshake(); err != nil {
			serverResult <- err
			return
		}
		second, err := listener.Accept()
		if err != nil {
			serverResult <- err
			return
		}
		defer second.Close()
		_ = second.SetDeadline(time.Now().Add(2 * time.Second))
		_, err = second.Write([]byte{3, 0, 0, mysql.GreetingSequence, 0xff, 0x28, 0x04})
		serverResult <- err
	}()
	dial := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, string(catalog.NetworkTCP), listener.Addr().String())
	}
	got := scanWithDial(context.Background(), Options{Address: "unused", SNI: "database.invalid", Timeout: 3 * time.Second, Dial: dial}, catalog.UpgradeMySQL, dial)
	if got.Outcome != OfferYes || got.ErrorCode != codes.CodeProtocol || got.ErrorStage != codes.StagePrelude || got.TLS == nil || got.TLS.Baseline.Result != tlsprobe.Accepted {
		t.Fatalf("second-session MySQL error = %+v; TLS = %+v", got, got.TLS)
	}
	if request := <-requests; string(request) != string(mysql.SSLRequest()) {
		t.Fatalf("initial SSLRequest = % x", request)
	}
	if err := <-serverResult; err != nil {
		t.Fatalf("fake MySQL server: %v", err)
	}
}

func mysqlGreeting(flags mysql.CapabilityFlag, version string) []byte {
	payload := []byte{mysql.HandshakeV10}
	payload = append(payload, []byte(version)...)
	payload = append(payload, 0)
	payload = append(payload, 1, 2, 3, 4)
	payload = append(payload, 1, 2, 3, 4, 5, 6, 7, 8, 0)
	payload = append(payload, byte(flags), byte(flags>>8), 33, 0, 0, byte(flags>>16), byte(flags>>24), 21)
	payload = append(payload, make([]byte, 10)...)
	packet := append([]byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), mysql.GreetingSequence}, payload...)
	return packet
}

func mysqlGreetingWithoutHighCapabilities() []byte {
	packet := mysqlGreeting(mysql.ClientSSL|mysql.ClientProtocol41, "8.4")
	packet = packet[:len(packet)-13]
	length := len(packet) - 4
	packet[0], packet[1], packet[2] = byte(length), byte(length>>8), byte(length>>16)
	return packet
}

func TestPGSQLSSLSameSocketHandoffAndNoStartupMessage(t *testing.T) {
	listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	requests := make(chan []byte, 10)
	serverErrors := make(chan error, 10)
	config := &tls.Config{Certificates: []tls.Certificate{startTLSCertificate(t)}}
	go func() {
		for session := range 10 {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverErrors <- acceptErr
				return
			}
			go func(session int, connection net.Conn) {
				defer connection.Close()
				_ = connection.SetDeadline(time.Now().Add(4 * time.Second))
				request := make([]byte, len(pgwire.SSLRequestWire))
				if _, readErr := io.ReadFull(connection, request); readErr != nil {
					serverErrors <- readErr
					return
				}
				requests <- request
				if _, writeErr := connection.Write([]byte(string(pgwire.SSLResponseAccepted))); writeErr != nil {
					serverErrors <- writeErr
					return
				}
				tlsConnection := tls.Server(connection, config)
				if handshakeErr := tlsConnection.Handshake(); handshakeErr != nil {
					if session == 0 {
						serverErrors <- handshakeErr
					}
					return
				}
				var appData [1]byte
				n, readErr := tlsConnection.Read(appData[:])
				if n != 0 || readErr == nil {
					serverErrors <- errors.New("client sent a PostgreSQL StartupMessage or application data")
				}
			}(session, connection)
		}
	}()
	dial := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, string(catalog.NetworkTCP), listener.Addr().String())
	}
	got := scanWithDial(context.Background(), Options{Address: "unused", SNI: "database.invalid", Timeout: 3 * time.Second, Dial: dial}, catalog.UpgradePGSQL, dial)
	if got.Outcome != OfferYes || got.PGSQLResponse != pgwire.SSLResponseAccepted || got.TLS == nil || got.TLS.Baseline.Result != tlsprobe.Accepted {
		t.Fatalf("PostgreSQL scan = %+v; TLS = %+v", got, got.TLS)
	}
	for range 10 {
		if request := <-requests; string(request) != pgwire.SSLRequestWire {
			t.Fatalf("SSLRequest = % x, want % x", request, []byte(pgwire.SSLRequestWire))
		}
	}
	select {
	case serverErr := <-serverErrors:
		t.Fatalf("fake PostgreSQL server: %v", serverErr)
	default:
	}
}

func TestPGSQLRefusalAndMalformedResponseSendNoStartupMessage(t *testing.T) {
	for _, test := range []struct {
		name     string
		response byte
		outcome  OfferOutcome
		code     codes.ErrorCode
	}{
		{name: "refused", response: byte(pgwire.SSLResponseRefused[0]), outcome: OfferNo},
		{name: "malformed", response: 'X', outcome: OfferInconclusive, code: codes.CodeProtocol},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			request := make(chan []byte, 1)
			serverRead := make(chan error, 1)
			go func() {
				connection, acceptErr := listener.Accept()
				if acceptErr != nil {
					serverRead <- acceptErr
					return
				}
				defer connection.Close()
				_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
				wire := make([]byte, len(pgwire.SSLRequestWire))
				_, _ = io.ReadFull(connection, wire)
				request <- wire
				_, _ = connection.Write([]byte{test.response})
				var extra [1]byte
				_, readErr := connection.Read(extra[:])
				serverRead <- readErr
			}()
			dial := func(ctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, string(catalog.NetworkTCP), listener.Addr().String())
			}
			got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: 2 * time.Second, Dial: dial}, catalog.UpgradePGSQL, dial)
			if got.Outcome != test.outcome || got.ErrorCode != test.code {
				t.Fatalf("PostgreSQL result = %+v", got)
			}
			if wire := <-request; string(wire) != pgwire.SSLRequestWire {
				t.Fatalf("SSLRequest = % x", wire)
			}
			if err := <-serverRead; !errors.Is(err, io.EOF) {
				t.Fatalf("fake server read after response = %v; want close without StartupMessage", err)
			}
		})
	}
}

func TestLDAPStartTLSSendsExactRequestAndNothingWhilePending(t *testing.T) {
	listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	requests := make(chan []byte, 10)
	serverErrors := make(chan error, 10)
	config := &tls.Config{Certificates: []tls.Certificate{startTLSCertificate(t)}}
	go func() {
		for range 10 {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverErrors <- acceptErr
				return
			}
			go func(connection net.Conn) {
				defer connection.Close()
				_ = connection.SetDeadline(time.Now().Add(4 * time.Second))
				request := make([]byte, len(ldap.StartTLSRequestWire))
				if _, readErr := io.ReadFull(connection, request); readErr != nil {
					serverErrors <- readErr
					return
				}
				requests <- request
				_ = connection.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
				var extra [1]byte
				n, readErr := connection.Read(extra[:])
				if n != 0 || readErr == nil {
					serverErrors <- errors.New("client wrote while ExtendedResponse was pending")
					return
				}
				if networkError, ok := readErr.(net.Error); !ok || !networkError.Timeout() {
					serverErrors <- readErr
					return
				}
				_ = connection.SetDeadline(time.Now().Add(4 * time.Second))
				if _, writeErr := connection.Write(ldapResponse(ldap.ResultSuccess)); writeErr != nil {
					serverErrors <- writeErr
					return
				}
				_ = tls.Server(connection, config).Handshake()
			}(connection)
		}
	}()
	dial := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, string(catalog.NetworkTCP), listener.Addr().String())
	}
	got := scanWithDial(context.Background(), Options{Address: "unused", SNI: "directory.invalid", Timeout: 3 * time.Second, Dial: dial}, catalog.UpgradeLDAP, dial)
	if got.Outcome != OfferYes || got.TLS == nil || got.TLS.Baseline.Result != tlsprobe.Accepted {
		t.Fatalf("LDAP scan = %+v; TLS = %+v", got, got.TLS)
	}
	for range 10 {
		if request := <-requests; string(request) != ldap.StartTLSRequestWire {
			t.Fatalf("LDAP request bytes = % x, want % x", request, []byte(ldap.StartTLSRequestWire))
		}
	}
	select {
	case serverErr := <-serverErrors:
		t.Fatalf("fake LDAP server: %v", serverErr)
	default:
	}
}

func TestLDAPNegativeResultSendsUnbindOnlyAfterResponse(t *testing.T) {
	for _, result := range []ldap.ResultCode{ldap.ResultProtocolError, ldap.ResultUnwillingToPerform, 12345} {
		t.Run(fmt.Sprint(result), func(t *testing.T) {
			listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			requests := make(chan []byte, 1)
			unbinds := make(chan []byte, 1)
			go func() {
				connection, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				defer connection.Close()
				_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
				request := make([]byte, len(ldap.StartTLSRequestWire))
				_, _ = io.ReadFull(connection, request)
				requests <- request
				_, _ = connection.Write(ldapResponse(result))
				unbind := make([]byte, len(ldap.UnbindRequestWire))
				_, _ = io.ReadFull(connection, unbind)
				unbinds <- unbind
			}()
			dial := func(ctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, string(catalog.NetworkTCP), listener.Addr().String())
			}
			got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: 2 * time.Second, Dial: dial}, catalog.UpgradeLDAP, dial)
			if got.Outcome != OfferNo || got.LDAPResultCode != result || got.ErrorCode != codes.CodeUnset {
				t.Fatalf("negative LDAP result = %+v", got)
			}
			if request := <-requests; string(request) != ldap.StartTLSRequestWire {
				t.Fatalf("LDAP request = % x", request)
			}
			if unbind := <-unbinds; string(unbind) != ldap.UnbindRequestWire {
				t.Fatalf("LDAP UnbindRequest = % x", unbind)
			}
		})
	}
}

func TestLDAPOverCapResponseClosesWithoutUnbindOrTLS(t *testing.T) {
	deep := []byte{0x04, 0}
	for range 50 {
		deep = ldapTestTLV(0xa0, deep)
	}
	var manyTLVs []byte
	for range ldap.MaxTLVs {
		manyTLVs = append(manyTLVs, 0x04, 0)
	}
	for _, test := range []struct {
		name     string
		response []byte
	}{
		{name: "4097 bytes", response: []byte{0x30, 0x82, 0x0f, 0xfd}},
		{name: "0xffffffff length", response: []byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff}},
		{name: "five length octets", response: []byte{0x30, 0x85, 0, 0, 0, 0, 1}},
		{name: "indefinite length", response: []byte{0x30, 0x80}},
		{name: "depth 50", response: ldapResponseWithExtra([]byte{0}, deep)},
		{name: "over 32 TLVs", response: ldapResponseWithExtra([]byte{0}, manyTLVs)},
		{name: "five-byte resultCode", response: ldapResponseWithExtra([]byte{0, 0, 0, 0, 53}, nil)},
	} {
		t.Run(test.name, func(t *testing.T) {
			type serverRead struct {
				request []byte
				n       int
				err     error
			}
			listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			serverResult := make(chan serverRead, 1)
			go func() {
				connection, acceptErr := listener.Accept()
				if acceptErr != nil {
					serverResult <- serverRead{err: acceptErr}
					return
				}
				defer connection.Close()
				_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
				request := make([]byte, len(ldap.StartTLSRequestWire))
				if _, err := io.ReadFull(connection, request); err != nil {
					serverResult <- serverRead{err: err}
					return
				}
				if _, err := connection.Write(test.response); err != nil {
					serverResult <- serverRead{request: request, err: err}
					return
				}
				var extra [1]byte
				n, err := connection.Read(extra[:])
				serverResult <- serverRead{request: request, n: n, err: err}
			}()
			dial := func(ctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, string(catalog.NetworkTCP), listener.Addr().String())
			}
			got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: 2 * time.Second, Dial: dial}, catalog.UpgradeLDAP, dial)
			if got.Outcome != OfferInconclusive || got.ErrorCode != codes.CodeParseError || got.ErrorStage != codes.StagePrelude || got.TLS != nil {
				t.Fatalf("LDAP result = %+v", got)
			}
			server := <-serverResult
			if server.err == nil && server.n != 0 {
				t.Fatalf("fake server read %d client bytes after malformed response", server.n)
			}
			if server.err == nil || server.n != 0 || string(server.request) != ldap.StartTLSRequestWire {
				t.Fatalf("fake server outcome = %+v; want exact request, no response bytes, and close", server)
			}
		})
	}
}

func ldapResponse(result ldap.ResultCode) []byte {
	value := uint32(result)
	var encoded []byte
	for value > 0 {
		encoded = append([]byte{byte(value)}, encoded...)
		value >>= 8
	}
	if len(encoded) == 0 {
		encoded = []byte{0}
	} else if encoded[0]&0x80 != 0 {
		encoded = append([]byte{0}, encoded...)
	}
	return ldapResponseWithExtra(encoded, nil)
}

func ldapResponseWithExtra(resultCode, extra []byte) []byte {
	result := ldapTestTLV(0x0a, resultCode)
	matched := []byte{0x04, 0}
	diagnostic := []byte{0x04, 0}
	response := ldapTestTLV(0x78, append(append(append(result, matched...), diagnostic...), extra...))
	return ldapTestTLV(0x30, append([]byte{0x02, 0x01, 0x01}, response...))
}

func ldapTestTLV(tag byte, value []byte) []byte {
	encoded := []byte{tag}
	if len(value) < 128 {
		encoded = append(encoded, byte(len(value)))
	} else {
		length := len(value)
		var suffix [4]byte
		count := 0
		for length > 0 {
			suffix[len(suffix)-1-count] = byte(length)
			length >>= 8
			count++
		}
		encoded = append(encoded, byte(0x80|count))
		encoded = append(encoded, suffix[len(suffix)-count:]...)
	}
	return append(encoded, value...)
}

func TestPOP3NoSTLSQuitsAndOverCapWithholdsTLS(t *testing.T) {
	for _, test := range []struct {
		name    string
		capa    string
		wantErr codes.ErrorCode
	}{
		{name: "not offered", capa: "+OK capabilities\r\nUSER\r\n.\r\n"},
		{name: "65 lines", capa: "+OK capabilities\r\n" + strings.Repeat("USER\r\n", pop3.MaxReplyLines), wantErr: codes.CodeParseError},
		{name: "10000 CAPA lines", capa: "+OK capabilities\r\n" + strings.Repeat("USER\r\n", 10000), wantErr: codes.CodeParseError},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			command := make(chan string, 2)
			go func() {
				connection, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				defer connection.Close()
				reader := bufio.NewReader(connection)
				_, _ = io.WriteString(connection, "+OK ready\r\n")
				_, _ = reader.ReadString('\n')
				_, _ = io.WriteString(connection, test.capa)
				line, _ := reader.ReadString('\n')
				command <- line
			}()
			dial := func(ctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, string(catalog.NetworkTCP), listener.Addr().String())
			}
			got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: 2 * time.Second, Dial: dial}, catalog.UpgradePOP3, dial)
			if test.wantErr == codes.CodeUnset {
				if got.Outcome != OfferNo || got.ErrorCode != codes.CodeUnset {
					t.Fatalf("not offered result = %+v", got)
				}
			} else if got.Outcome != OfferInconclusive || got.ErrorCode != codes.CodeParseError || got.ErrorStage != codes.StagePrelude || got.TLS != nil {
				t.Fatalf("over-cap result = %+v", got)
			}
			if line := <-command; line != string(pop3.CommandQUIT) {
				t.Fatalf("client final command = %q, want QUIT", line)
			}
		})
	}
}

func TestPOP3LineCapsWithholdTLSAndQuit(t *testing.T) {
	longOK := "+OK " + strings.Repeat("x", pop3.MaxLineBytes-5) + "\r\n"
	const (
		pop3GreetingStage = iota + 1
		pop3CAPAStage
		pop3STLSStage
	)
	for _, test := range []struct {
		name     string
		stage    int
		commands []string
	}{
		{name: "greeting line", stage: pop3GreetingStage, commands: []string{string(pop3.CommandQUIT)}},
		{name: "CAPA line", stage: pop3CAPAStage, commands: []string{string(pop3.CommandCAPA), string(pop3.CommandQUIT)}},
		{name: "STLS reply line", stage: pop3STLSStage, commands: []string{string(pop3.CommandCAPA), string(pop3.CommandSTLS), string(pop3.CommandQUIT)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			commands := make(chan string, len(test.commands))
			go func() {
				connection, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				defer connection.Close()
				reader := bufio.NewReader(connection)
				if test.stage == pop3GreetingStage {
					_, _ = io.WriteString(connection, longOK)
					line, _ := reader.ReadString('\n')
					commands <- line
					return
				}
				_, _ = io.WriteString(connection, "+OK ready\r\n")
				line, _ := reader.ReadString('\n')
				commands <- line
				if test.stage == pop3CAPAStage {
					_, _ = io.WriteString(connection, "+OK capabilities\r\n"+strings.Repeat("X", pop3.MaxLineBytes-1)+"\r\n")
				} else {
					_, _ = io.WriteString(connection, "+OK capabilities\r\nSTLS\r\n.\r\n")
					line, _ = reader.ReadString('\n')
					commands <- line
					_, _ = io.WriteString(connection, longOK)
				}
				line, _ = reader.ReadString('\n')
				commands <- line
			}()
			dial := func(ctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, string(catalog.NetworkTCP), listener.Addr().String())
			}
			got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: 2 * time.Second, Dial: dial}, catalog.UpgradePOP3, dial)
			if got.Outcome != OfferInconclusive || got.ErrorCode != codes.CodeParseError || got.ErrorStage != codes.StagePrelude || got.TLS != nil {
				t.Fatalf("over-cap POP3 result = %+v", got)
			}
			for _, want := range test.commands {
				if command := <-commands; command != want {
					t.Fatalf("client command = %q; want %q", command, want)
				}
			}
		})
	}
}

func TestPOP3AggregateReadCapWithholdsTLSAndQuits(t *testing.T) {
	longOK := "+OK " + strings.Repeat("g", pop3.MaxLineBytes-6) + "\r\n"
	dataLine := strings.Repeat("C", pop3.MaxLineBytes-2) + "\r\n"
	listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	commands := make(chan string, 2)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
		reader := bufio.NewReader(connection)
		_, _ = io.WriteString(connection, longOK)
		command, _ := reader.ReadString('\n')
		commands <- command
		_, _ = io.WriteString(connection, longOK+strings.Repeat(dataLine, pop3.MaxReplyLines-2)+"X")
		command, _ = reader.ReadString('\n')
		commands <- command
	}()
	dial := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, string(catalog.NetworkTCP), listener.Addr().String())
	}
	got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: 2 * time.Second, Dial: dial}, catalog.UpgradePOP3, dial)
	if got.Outcome != OfferInconclusive || got.ErrorCode != codes.CodeParseError || got.ErrorStage != codes.StagePrelude || got.TLS != nil {
		t.Fatalf("aggregate-cap POP3 result = %+v", got)
	}
	for _, want := range []string{string(pop3.CommandCAPA), string(pop3.CommandQUIT)} {
		if command := <-commands; command != want {
			t.Fatalf("POP3 command = %q; want %q", command, want)
		}
	}
}

func TestSMTPWithoutSTARTTLSQuitsAndReportsNo(t *testing.T) {
	dial, quit, _, _ := smtpFake(t, false, false, false)
	got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: 2 * time.Second}, catalog.UpgradeSMTP, dial)
	if got.Outcome != OfferNo {
		t.Fatalf("outcome = %s, want no", got.Outcome)
	}
	if got.TLS == nil || got.TLS.Baseline.Result != tlsprobe.Inconclusive {
		t.Fatalf("no-capability TLS observation missing: %+v", got.TLS)
	}
	if !<-quit {
		t.Fatal("SMTP client did not send QUIT")
	}
}

func TestSMTPSTARTTLSUsesFreshConnectionForEachTLSHandshake(t *testing.T) {
	dial, _, sessions, serverErrors := smtpFake(t, true, false, false)
	got := scanWithDial(context.Background(), Options{Address: "unused", SNI: "mail.example", Timeout: 3 * time.Second}, catalog.UpgradeSMTP, dial)
	if got.Outcome != OfferYes || got.TLS == nil || got.TLS.Baseline.Result != tlsprobe.Accepted {
		var serverErr any = "no server handshake result"
		select {
		case serverErr = <-serverErrors:
		case <-time.After(100 * time.Millisecond):
		}
		t.Fatalf("unexpected scan result: %+v; tls=%+v; server=%v; sessions=%d", got, got.TLS, serverErr, sessions.Load())
	}
	if n := sessions.Load(); n != 10 {
		t.Fatalf("sessions = %d, want one for each TLS handshake", n)
	}
	if len(got.EHLOExtensions) == 0 || !hasSMTPStartTLS(got.EHLOExtensions) {
		t.Fatalf("EHLO extensions = %#v", got.EHLOExtensions)
	}
}

func TestSMTPRejectedEHLOQuitsAndIsInconclusive(t *testing.T) {
	dial, quit, _, _ := smtpFake(t, false, true, false)
	got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: 2 * time.Second}, catalog.UpgradeSMTP, dial)
	if got.Outcome != OfferInconclusive {
		t.Fatalf("outcome = %s, want inconclusive", got.Outcome)
	}
	if !<-quit {
		t.Fatal("SMTP client did not send QUIT after refused EHLO")
	}
}

func TestSMTPHostileLongGreetingKeepsSameOfferFinding(t *testing.T) {
	clean := smtpWithoutSTARTTLS(t, "220 mail.example ready\r\n")
	var greeting strings.Builder
	for range 21 {
		greeting.WriteString("220-" + strings.Repeat("x", 90) + "\x1b\r\n")
	}
	greeting.WriteString("220 mail.example ready\r\n")
	hostile := smtpWithoutSTARTTLS(t, greeting.String())
	if clean.Outcome != OfferNo || hostile.Outcome != clean.Outcome {
		t.Fatalf("clean outcome=%s hostile=%s", clean.Outcome, hostile.Outcome)
	}
	if len(hostile.Greeting) > maxLineBytes || strings.ContainsRune(hostile.Greeting, '\x1b') {
		t.Fatalf("hostile greeting not bounded/sanitized: %q", hostile.Greeting)
	}
}

func TestSMTPReplyBoundSendsQUITAfter100Lines(t *testing.T) {
	quit := make(chan string, 1)
	dial := func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			_, _ = server.Write([]byte("220 mail.example ready\r\n"))
			if _, err := reader.ReadString('\n'); err != nil {
				return
			}
			go func() {
				for range 100 {
					if _, err := server.Write([]byte("250-extension\r\n")); err != nil {
						return
					}
				}
			}()
			line, _ := reader.ReadString('\n')
			quit <- line
		}()
		return client, nil
	}
	got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: 2 * time.Second}, catalog.UpgradeSMTP, dial)
	if got.Outcome != OfferInconclusive {
		t.Fatalf("outcome = %s, want inconclusive", got.Outcome)
	}
	if line := <-quit; line != string(smtpCommandQUIT) {
		t.Fatalf("QUIT = %q", line)
	}
}

func TestSMTPDropAfterSTARTTLSIsInconclusive(t *testing.T) {
	dial, _, _, _ := smtpFake(t, true, false, true)
	got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: 2 * time.Second}, catalog.UpgradeSMTP, dial)
	if got.Outcome != OfferInconclusive {
		t.Fatalf("outcome = %s, want inconclusive", got.Outcome)
	}
}

func TestSMTPSTARTTLSRefusalSendsQUIT(t *testing.T) {
	commands := make(chan string, 2)
	dial := func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			_, _ = server.Write([]byte("220 mail.example ready\r\n"))
			commands <- readWireLine(reader)
			_, _ = server.Write([]byte("250-mail.example\r\n250-STARTTLS\r\n250 HELP\r\n"))
			commands <- readWireLine(reader)
			_, _ = server.Write([]byte("454 TLS temporarily unavailable\r\n"))
			commands <- readWireLine(reader)
		}()
		return client, nil
	}
	got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: time.Second}, catalog.UpgradeSMTP, dial)
	if got.Outcome != OfferInconclusive || !got.Offered {
		t.Fatalf("outcome = %s, want inconclusive", got.Outcome)
	}
	if got.TLS == nil || got.TLS.Baseline.Result != tlsprobe.Inconclusive {
		t.Fatalf("unexpected TLS result: %+v", got.TLS)
	}
	if first, second, third := <-commands, <-commands, <-commands; first != string(smtpCommandEHLO) || second != string(smtpCommandSTARTTLS) || third != string(smtpCommandQUIT) {
		t.Fatalf("SMTP commands = %q, %q, %q", first, second, third)
	}
}

func TestSMTPBadGreetingSendsQUIT(t *testing.T) {
	command := make(chan string, 1)
	dial := func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_, _ = server.Write([]byte("554 service unavailable\r\n"))
			command <- readWireLine(bufio.NewReader(server))
		}()
		return client, nil
	}
	got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: time.Second}, catalog.UpgradeSMTP, dial)
	if got.Outcome != OfferInconclusive || <-command != string(smtpCommandQUIT) {
		t.Fatalf("bad greeting outcome=%s; command was not QUIT", got.Outcome)
	}
}

func TestSMTPGreetingOver1024BytesIsInconclusiveAtScanLevel(t *testing.T) {
	command := make(chan string, 1)
	dial := func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			written := make(chan struct{})
			go func() {
				_, _ = server.Write([]byte("220 " + strings.Repeat("x", maxLineBytes+1) + "\r\n"))
				close(written)
			}()
			command <- readWireLine(reader)
			<-written
		}()
		return client, nil
	}
	got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: time.Second}, catalog.UpgradeSMTP, dial)
	if got.Outcome != OfferInconclusive || <-command != string(smtpCommandQUIT) {
		t.Fatalf("oversized greeting outcome=%s; command was not QUIT", got.Outcome)
	}
}

func TestSMTPPreludeDoesNotCountEHLODomainAsExtension(t *testing.T) {
	reply := smtpReply{code: smtpReply250, lines: []string{"250-mail.example", "250-STARTTLS", "250 HELP"}}
	got := smtpExtensions(reply)
	if len(got) != 2 || got[0] != string(CapabilitySTARTTLS) || got[1] != "HELP" {
		t.Fatalf("EHLO extensions = %#v", got)
	}
}

func TestSMTPPreludeRejectsBufferedPlaintextAfter220(t *testing.T) {
	client, server := net.Pipe()
	command := make(chan string, 1)
	go func() {
		defer server.Close()
		reader := bufio.NewReader(server)
		_, _ = server.Write([]byte("220 mail.example ready\r\n"))
		_ = readWireLine(reader)
		_, _ = server.Write([]byte("250-mail.example\r\n250-STARTTLS\r\n250 HELP\r\n"))
		_ = readWireLine(reader)
		_, _ = server.Write([]byte("220 begin TLS\r\nplaintext\r\n"))
		command <- readWireLine(reader)
	}()
	_, err := smtpPrelude(client)
	if err == nil {
		t.Fatal("buffered plaintext after 220 accepted")
	}
	if got := <-command; got != string(smtpCommandQUIT) {
		t.Fatalf("command after protocol error = %q, want QUIT", got)
	}
}

func TestSMTPFirstSessionOfferSurvivesLaterSessionRefusal(t *testing.T) {
	cert := startTLSCertificate(t)
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}}
	var sessions atomic.Int32
	dial := func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		current := sessions.Add(1)
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			_, _ = server.Write([]byte("220 mail.example ready\r\n"))
			_ = readWireLine(reader)
			if current == 1 {
				_, _ = server.Write([]byte("250-mail.example\r\n250-STARTTLS\r\n250 HELP\r\n"))
				_ = readWireLine(reader)
				_, _ = server.Write([]byte("220 begin TLS\r\n"))
				_ = tls.Server(server, config).Handshake()
				return
			}
			_, _ = server.Write([]byte("250-mail.example\r\n250 HELP\r\n"))
			_ = readWireLine(reader)
		}()
		return client, nil
	}
	got := scanWithDial(context.Background(), Options{Address: "unused", SNI: "mail.example", Timeout: 3 * time.Second}, catalog.UpgradeSMTP, dial)
	if got.Outcome != OfferYes || got.TLS == nil || got.TLS.Baseline.Result != tlsprobe.Accepted || got.ErrorCode == "" || len(got.TLS.Inconclusive) == 0 {
		t.Fatalf("later refusal discarded baseline result: %+v", got)
	}
}

func TestIMAPPREAUTHLogsOutAndIsInconclusive(t *testing.T) {
	seen := make(chan string, 1)
	dial := func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_, _ = server.Write([]byte("* PREAUTH ready\r\n"))
			line, _ := bufio.NewReader(server).ReadString('\n')
			seen <- line
		}()
		return client, nil
	}
	got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: 2 * time.Second}, catalog.UpgradeIMAP, dial)
	if got.Outcome != OfferInconclusive {
		t.Fatalf("outcome = %s, want inconclusive", got.Outcome)
	}
	if line := <-seen; line != string(imapTagA001)+" "+string(imapCommandLOGOUT)+"\r\n" {
		t.Fatalf("logout = %q", line)
	}
}

func TestIMAPWithoutSTARTTLSLogsOut(t *testing.T) {
	dial, logout, _ := imapFake(t, false)
	got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: 2 * time.Second}, catalog.UpgradeIMAP, dial)
	if got.Outcome != OfferNo {
		t.Fatalf("outcome = %s, want no", got.Outcome)
	}
	if !<-logout {
		t.Fatal("IMAP client did not send LOGOUT")
	}
}

func TestIMAPSTARTTLSUsesFreshConnectionForEachTLSHandshake(t *testing.T) {
	dial, _, sessions := imapFake(t, true)
	got := scanWithDial(context.Background(), Options{Address: "unused", SNI: "mail.example", Timeout: 3 * time.Second}, catalog.UpgradeIMAP, dial)
	if got.Outcome != OfferYes || got.TLS == nil || got.TLS.Baseline.Result != tlsprobe.Accepted {
		t.Fatalf("unexpected scan result: %+v; tls=%+v", got, got.TLS)
	}
	if n := sessions.Load(); n != 10 {
		t.Fatalf("sessions = %d, want one for each TLS handshake", n)
	}
	if !hasIMAPStartTLS(got.Capabilities) {
		t.Fatalf("IMAP capabilities = %#v", got.Capabilities)
	}
}

func TestIMAPDropAfterSTARTTLSIsInconclusive(t *testing.T) {
	dial := func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			_, _ = server.Write([]byte("* OK mail.example ready\r\n"))
			_, _ = reader.ReadString('\n')
			_, _ = server.Write([]byte("* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK capabilities complete\r\n"))
			_, _ = reader.ReadString('\n')
			_, _ = server.Write([]byte("a002 OK begin TLS\r\n"))
		}()
		return client, nil
	}
	got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: 2 * time.Second}, catalog.UpgradeIMAP, dial)
	if got.Outcome != OfferInconclusive {
		t.Fatalf("outcome = %s, want inconclusive", got.Outcome)
	}
}

func TestIMAPSTARTTLSRefusalUsesTaggedLOGOUT(t *testing.T) {
	commands := make(chan string, 3)
	dial := func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			_, _ = server.Write([]byte("* OK mail.example ready\r\n"))
			commands <- readWireLine(reader)
			_, _ = server.Write([]byte("* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK capabilities complete\r\n"))
			commands <- readWireLine(reader)
			_, _ = server.Write([]byte("a002 NO TLS unavailable\r\n"))
			commands <- readWireLine(reader)
		}()
		return client, nil
	}
	got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: time.Second}, catalog.UpgradeIMAP, dial)
	if got.Outcome != OfferInconclusive || !got.Offered {
		t.Fatalf("outcome = %s, want inconclusive", got.Outcome)
	}
	if first, second, third := <-commands, <-commands, <-commands; first != string(imapTagA001)+" "+string(imapCommandCAPABILITY)+"\r\n" || second != string(imapTagA002)+" "+string(imapCommandSTARTTLS)+"\r\n" || third != string(imapTagA003)+" "+string(imapCommandLOGOUT)+"\r\n" {
		t.Fatalf("IMAP commands = %q, %q, %q", first, second, third)
	}
}

func TestIMAPSTARTTLSReplySkipsUntaggedLinesAndCapsCapabilities(t *testing.T) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		reader := bufio.NewReader(server)
		_, _ = server.Write([]byte("* OK mail.example ready\r\n"))
		_ = readWireLine(reader)
		first := "* CAPABILITY " + strings.Repeat("A ", 40) + string(CapabilitySTARTTLS) + "\r\n"
		second := "* CAPABILITY " + strings.Repeat("B ", 40) + "\r\n"
		_, _ = server.Write([]byte(first + second + "a001 OK capabilities complete\r\n"))
		_ = readWireLine(reader)
		_, _ = server.Write([]byte("* OK negotiating TLS\r\na002 OK begin TLS\r\n"))
		_ = readWireLine(reader)
	}()
	outcome, err := imapPrelude(client)
	if err != nil {
		t.Fatalf("IMAP prelude: %v", err)
	}
	if len(outcome.capabilities) != 64 || !outcome.offered {
		t.Fatalf("capabilities=%d offered=%t", len(outcome.capabilities), outcome.offered)
	}
}

func TestIMAPPreludeRejectsBufferedPlaintextAfterTaggedOK(t *testing.T) {
	client, server := net.Pipe()
	command := make(chan string, 1)
	go func() {
		defer server.Close()
		reader := bufio.NewReader(server)
		_, _ = server.Write([]byte("* OK mail.example ready\r\n"))
		_ = readWireLine(reader)
		_, _ = server.Write([]byte("* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK capabilities complete\r\n"))
		_ = readWireLine(reader)
		_, _ = server.Write([]byte("a002 OK begin TLS\r\nplaintext\r\n"))
		command <- readWireLine(reader)
	}()
	_, err := imapPrelude(client)
	if err == nil {
		t.Fatal("buffered plaintext after tagged OK accepted")
	}
	if got := <-command; got != string(imapTagA003)+" "+string(imapCommandLOGOUT)+"\r\n" {
		t.Fatalf("command after protocol error = %q", got)
	}
}

func TestSilentSMTPServerHitsDeadline(t *testing.T) {
	dial := func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() { defer server.Close(); _, _ = bufio.NewReader(server).ReadString('\n') }()
		return client, nil
	}
	started := time.Now()
	got := scanWithDial(context.Background(), Options{Address: "unused", Timeout: 50 * time.Millisecond}, catalog.UpgradeSMTP, dial)
	if got.Outcome != OfferInconclusive || got.ErrorCode == "" || time.Since(started) > time.Second {
		t.Fatalf("silent server result=%+v elapsed=%s", got, time.Since(started))
	}
}

func readWireLine(reader *bufio.Reader) string {
	line, _ := reader.ReadString('\n')
	return line
}

func smtpFake(t *testing.T, offered, rejectEHLO, drop bool) (func(context.Context) (net.Conn, error), <-chan bool, *atomic.Int32, <-chan error) {
	t.Helper()
	quit := make(chan bool, 1)
	serverErrors := make(chan error, 10)
	var sessions atomic.Int32
	cert := startTLSCertificate(t)
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}}
	dial := func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		sessions.Add(1)
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			_, _ = server.Write([]byte("220 mail.example ESMTP ready\r\n"))
			if _, err := reader.ReadString('\n'); err != nil {
				return
			}
			if rejectEHLO {
				_, _ = server.Write([]byte("500 no EHLO\r\n"))
				line, _ := reader.ReadString('\n')
				quit <- line == string(smtpCommandQUIT)
				return
			}
			if offered {
				_, _ = server.Write([]byte("250-mail.example\r\n250-STARTTLS\r\n250 HELP\r\n"))
			} else {
				_, _ = server.Write([]byte("250-mail.example\r\n250 HELP\r\n"))
			}
			line, _ := reader.ReadString('\n')
			if !offered {
				quit <- line == string(smtpCommandQUIT)
				return
			}
			if line != string(smtpCommandSTARTTLS) {
				return
			}
			_, _ = server.Write([]byte("220 begin TLS\r\n"))
			if drop {
				return
			}
			serverErrors <- tls.Server(server, config).Handshake()
		}()
		return client, nil
	}
	return dial, quit, &sessions, serverErrors
}

func imapFake(t *testing.T, offered bool) (func(context.Context) (net.Conn, error), <-chan bool, *atomic.Int32) {
	t.Helper()
	logout := make(chan bool, 1)
	var sessions atomic.Int32
	cert := startTLSCertificate(t)
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}}
	dial := func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		sessions.Add(1)
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			_, _ = server.Write([]byte("* OK mail.example ready\r\n"))
			line, err := reader.ReadString('\n')
			if err != nil || line != string(imapTagA001)+" "+string(imapCommandCAPABILITY)+"\r\n" {
				return
			}
			if offered {
				_, _ = server.Write([]byte("* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK capabilities complete\r\n"))
				line, err = reader.ReadString('\n')
				if err != nil || line != string(imapTagA002)+" "+string(imapCommandSTARTTLS)+"\r\n" {
					return
				}
				_, _ = server.Write([]byte("a002 OK begin TLS\r\n"))
				_ = tls.Server(server, config).Handshake()
				return
			}
			_, _ = server.Write([]byte("* CAPABILITY IMAP4rev1\r\na001 OK capabilities complete\r\n"))
			line, _ = reader.ReadString('\n')
			logout <- line == string(imapTagA002)+" "+string(imapCommandLOGOUT)+"\r\n"
		}()
		return client, nil
	}
	return dial, logout, &sessions
}

func smtpWithoutSTARTTLS(t *testing.T, greeting string) Observation {
	t.Helper()
	dial := func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			_, _ = server.Write([]byte(greeting))
			if _, err := reader.ReadString('\n'); err != nil {
				return
			}
			_, _ = server.Write([]byte("250 HELP\r\n"))
			_, _ = reader.ReadString('\n')
		}()
		return client, nil
	}
	return scanWithDial(context.Background(), Options{Address: "unused", Timeout: 2 * time.Second}, catalog.UpgradeSMTP, dial)
}

func startTLSCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail.example"}, DNSNames: []string{"mail.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	cert, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
