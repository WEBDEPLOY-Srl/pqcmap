// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
)

const (
	MaxGreetingBytes = 1024
	MaxVersionBytes  = 64
	HandshakeV10     = 10
	GreetingSequence = 0
	SSLSequence      = 1
	SSLRequestBytes  = 32
)

var ErrParseError = errors.New("invalid or capped MySQL greeting")
var ErrServerError = errors.New("MySQL server returned an error packet")

type Greeting struct {
	Version      string
	Capabilities CapabilityFlag
}

// ReadGreeting reads one server-first packet without crossing its total-byte cap.
func ReadGreeting(reader io.Reader) (Greeting, error) {
	var header [4]byte
	n, err := io.ReadFull(reader, header[:])
	if err != nil {
		if n == 0 && errors.Is(err, io.EOF) {
			return Greeting{}, err
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return Greeting{}, ErrParseError
		}
		return Greeting{}, err
	}
	length := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	if length > MaxGreetingBytes || length+len(header) > MaxGreetingBytes {
		return Greeting{}, ErrParseError
	}
	packet := make([]byte, len(header)+length)
	copy(packet, header[:])
	if _, err := io.ReadFull(reader, packet[len(header):]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return Greeting{}, ErrParseError
		}
		return Greeting{}, err
	}
	return ParseGreeting(packet)
}

// ParseGreeting parses a complete server-first Handshake V10 packet.
func ParseGreeting(packet []byte) (Greeting, error) {
	if len(packet) < 4 || len(packet) > MaxGreetingBytes {
		return Greeting{}, ErrParseError
	}
	length := int(packet[0]) | int(packet[1])<<8 | int(packet[2])<<16
	if length > MaxGreetingBytes || length != len(packet)-4 || packet[3] != GreetingSequence {
		return Greeting{}, ErrParseError
	}
	payload := packet[4:]
	if len(payload) == 0 || payload[0] != HandshakeV10 {
		if len(payload) > 0 && payload[0] == 0xff {
			return Greeting{}, ErrServerError
		}
		return Greeting{}, ErrParseError
	}
	versionEnd := strings.IndexByte(string(payload[1:]), 0)
	if versionEnd < 0 || versionEnd > MaxVersionBytes {
		return Greeting{}, ErrParseError
	}
	version := sanitize.Remote(payload[1:1+versionEnd], MaxVersionBytes)
	index := 1 + versionEnd + 1
	if len(payload)-index < 15 {
		return Greeting{}, ErrParseError
	}
	index += 4 // connection id
	index += 8 // auth-plugin-data-part-1
	if payload[index] != 0 {
		return Greeting{}, ErrParseError
	}
	index++
	lower := binary.LittleEndian.Uint16(payload[index : index+2])
	index += 2
	if len(payload)-index < 1+2+2+1+10 {
		return Greeting{}, ErrParseError
	}
	index++    // character set
	index += 2 // status flags
	upper := binary.LittleEndian.Uint16(payload[index : index+2])
	index += 2
	index++     // auth-plugin-data length
	index += 10 // reserved
	if index > len(payload) {
		return Greeting{}, ErrParseError
	}
	return Greeting{Version: version, Capabilities: CapabilityFlag(uint32(upper)<<16 | uint32(lower))}, nil
}

// SSLRequest returns the MySQL packet with its fixed 32-byte SSL Request payload.
func SSLRequest() []byte {
	packet := make([]byte, 4+SSLRequestBytes)
	packet[0] = SSLRequestBytes
	packet[1] = 0
	packet[2] = 0
	packet[3] = SSLSequence
	binary.LittleEndian.PutUint32(packet[4:8], uint32(ClientSSL|ClientProtocol41))
	binary.LittleEndian.PutUint32(packet[8:12], 1<<24)
	packet[12] = 33
	return packet
}

func ValidateLength(n int) error {
	if n < 0 || n > MaxGreetingBytes {
		return fmt.Errorf("%w: greeting length cap %d", ErrParseError, MaxGreetingBytes)
	}
	return nil
}
