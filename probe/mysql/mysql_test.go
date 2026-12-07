// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func greetingPacket(capabilities uint32, version string) []byte {
	payload := []byte{HandshakeV10}
	payload = append(payload, []byte(version)...)
	payload = append(payload, 0)
	payload = append(payload, 1, 2, 3, 4)
	payload = append(payload, 1, 2, 3, 4, 5, 6, 7, 8, 0)
	var low [2]byte
	binary.LittleEndian.PutUint16(low[:], uint16(capabilities))
	payload = append(payload, low[:]...)
	payload = append(payload, 33, 0, 0, byte(capabilities>>16), byte(capabilities>>24), 21)
	payload = append(payload, make([]byte, 10)...)
	payload = append([]byte{byte(len(payload)), byte(len(payload) >> 8), 0, GreetingSequence}, payload...)
	return payload
}

func TestParseGreetingAndSSLRequest(t *testing.T) {
	packet := greetingPacket(uint32(ClientSSL|ClientProtocol41), "8.4-test")
	got, err := ParseGreeting(packet)
	if err != nil || got.Version != "8.4-test" || !HasCapability(got.Capabilities, ClientSSL) {
		t.Fatalf("ParseGreeting = %+v, %v; packet len=%d header=% x", got, err, len(packet), packet[:4])
	}
	request := SSLRequest()
	if len(request) != 36 || request[0] != 32 || request[3] != SSLSequence || !HasCapability(CapabilityFlag(binary.LittleEndian.Uint32(request[4:8])), ClientSSL) {
		t.Fatalf("SSLRequest = % x", request)
	}
	want := append([]byte{32, 0, 0, SSLSequence, 0, 10, 0, 0, 0, 0, 0, 1, 33}, make([]byte, 23)...)
	if !bytes.Equal(request, want) {
		t.Fatalf("SSLRequest bytes = % x, want % x", request, want)
	}
	reader := bytes.NewReader(append(append([]byte(nil), packet...), 0xaa))
	if _, err := ReadGreeting(reader); err != nil || reader.Len() != 1 {
		t.Fatalf("ReadGreeting = %v, remaining bytes = %d", err, reader.Len())
	}
	if _, err := ReadGreeting(bytes.NewReader(packet[:len(packet)-1])); !errors.Is(err, ErrParseError) {
		t.Fatalf("truncated greeting error = %v", err)
	}
}

func TestGreetingBounds(t *testing.T) {
	for _, packet := range [][]byte{
		{0xff, 0xff, 0xff, 0},
		{0x01, 0x04, 0, 0, HandshakeV10},
		{0x01, 0, 0, 0},
		greetingPacket(uint32(ClientSSL), strings.Repeat("v", MaxVersionBytes+1)),
	} {
		if _, err := ParseGreeting(packet); err == nil {
			t.Fatalf("accepted invalid greeting % x", packet)
		}
	}
	missingCapabilities := append([]byte(nil), greetingPacket(uint32(ClientSSL), "8.4")...)
	missingCapabilities = missingCapabilities[:len(missingCapabilities)-12]
	setPacketLength(missingCapabilities)
	if _, err := ParseGreeting(missingCapabilities); err == nil {
		t.Fatal("accepted greeting missing capability flag halves")
	}
	exactCap := append([]byte(nil), greetingPacket(uint32(ClientSSL), "8.4")...)
	exactCap = append(exactCap, make([]byte, MaxGreetingBytes-len(exactCap))...)
	setPacketLength(exactCap)
	if _, err := ParseGreeting(exactCap); err != nil {
		t.Fatalf("rejected exact 1024-byte greeting: %v", err)
	}
	if _, err := ParseGreeting(append(exactCap, 0)); err == nil {
		t.Fatal("accepted over-cap 1025-byte greeting")
	}
}

func TestReadGreetingDistinguishesCloseAndServerError(t *testing.T) {
	if _, err := ReadGreeting(bytes.NewReader(nil)); !errors.Is(err, io.EOF) || errors.Is(err, ErrParseError) {
		t.Fatalf("empty close error = %v; want EOF, not parse_error", err)
	}
	serverError := []byte{3, 0, 0, GreetingSequence, 0xff, 0x28, 0x04}
	if _, err := ReadGreeting(bytes.NewReader(serverError)); !errors.Is(err, ErrServerError) || errors.Is(err, ErrParseError) {
		t.Fatalf("server error packet = %v; want ErrServerError", err)
	}
}

func setPacketLength(packet []byte) {
	payloadLength := len(packet) - 4
	packet[0] = byte(payloadLength)
	packet[1] = byte(payloadLength >> 8)
	packet[2] = byte(payloadLength >> 16)
}

func FuzzMySQLGreeting(f *testing.F) {
	f.Add(greetingPacket(uint32(ClientSSL|ClientProtocol41), "8.4"))
	f.Add([]byte{0xff, 0xff, 0xff, 0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		var greeting Greeting
		var err error
		fuzzcheck.CheckAllocations(t, raw, 16, 1<<20, func() {
			greeting, err = ReadGreeting(bytes.NewReader(raw))
		})
		if err != nil {
			if !errors.Is(err, ErrParseError) && !errors.Is(err, ErrServerError) && !errors.Is(err, io.EOF) {
				t.Fatalf("rejection lacks typed MySQL error: %T %v", err, err)
			}
			return
		}
		if len(greeting.Version) > MaxVersionBytes {
			t.Fatalf("version length = %d; max %d", len(greeting.Version), MaxVersionBytes)
		}
	})
}
