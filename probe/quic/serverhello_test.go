// SPDX-License-Identifier: Apache-2.0

package quic

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

func clientHelloFixture() []byte {
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, 3, 1, 2, 3, 0, 4, 0x13, 1, 0x13, 2, 1, 0)
	var exts []byte
	group := []byte{0, 4, 0, 0x1d, 0, 0x17}
	exts = append(exts, 0, 10, 0, byte(len(group)))
	exts = append(exts, group...)
	versions := []byte{4, 3, 4, 3, 3}
	exts = append(exts, 0, 43, 0, byte(len(versions)))
	exts = append(exts, versions...)
	var extLen [2]byte
	binary.BigEndian.PutUint16(extLen[:], uint16(len(exts)))
	body = append(body, extLen[:]...)
	body = append(body, exts...)
	message := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(message, body...)
}

func TestServerHelloMustMatchClientOffer(t *testing.T) {
	client, err := parseClientHello(clientHelloFixture())
	if err != nil {
		t.Fatal(err)
	}
	server, err := parseServerHello(serverHelloFixture())
	if err != nil {
		t.Fatal(err)
	}
	if err := validateServerHello(client, server); err != nil {
		t.Fatalf("valid ServerHello rejected: %v", err)
	}
	for name, mutate := range map[string]func(*ServerHello){
		"legacy version": func(s *ServerHello) { s.LegacyVersion = 0x0301 },
		"TLS version":    func(s *ServerHello) { s.SupportedVersion = 0x0303 },
		"cipher suite":   func(s *ServerHello) { s.CipherSuite = 0x1303 },
		"session ID":     func(s *ServerHello) { s.SessionID = []byte{9} },
		"group":          func(s *ServerHello) { s.Group, s.GroupID = catalog.GroupP384, 0x0018 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := server
			mutate(&bad)
			if err := validateServerHello(client, bad); !errors.Is(err, ErrServerHelloNegotiation) {
				t.Fatalf("validation error=%v", err)
			}
		})
	}
}

func TestHRRSelectedGroupMustBeOffered(t *testing.T) {
	client, err := parseClientHello(clientHelloFixture())
	if err != nil {
		t.Fatal(err)
	}
	server := ServerHello{LegacyVersion: 0x0303, CipherSuite: 0x1301, SupportedVersion: 0x0304, SessionID: []byte{1, 2, 3}, Group: catalog.GroupX25519, GroupID: 0x001d, HelloRetryRequest: true}
	if err := validateServerHello(client, server); err != nil {
		t.Fatal(err)
	}
	server.Group, server.GroupID = catalog.GroupP384, 0x0018
	if err := validateServerHello(client, server); !errors.Is(err, ErrServerHelloNegotiation) {
		t.Fatalf("unoffered HRR group accepted: %v", err)
	}
}
