// SPDX-License-Identifier: Apache-2.0

package quic

import "fmt"

type Version uint32
type PacketType uint8
type FrameType uint64
type TransportErrorCode uint64
type EncryptionLevel uint8

const (
	Version1 Version = 1
)

const (
	PacketInitial PacketType = iota
	PacketZeroRTT
	PacketHandshake
	PacketRetry
)

const (
	FramePadding         FrameType = 0x00
	FramePing            FrameType = 0x01
	FrameAck             FrameType = 0x02
	FrameAckECN          FrameType = 0x03
	FrameCrypto          FrameType = 0x06
	FrameConnectionClose FrameType = 0x1c
)

const (
	TransportNoError         TransportErrorCode = 0x00
	TransportCryptoErrorBase TransportErrorCode = 0x0100
)

const (
	LevelInitial EncryptionLevel = iota
	LevelHandshake
	LevelOneRTT
)

func ParseVersion(raw string) (Version, error) {
	switch raw {
	case "1", "0x00000001":
		return Version1, nil
	default:
		return 0, fmt.Errorf("unknown QUIC version %q", raw)
	}
}
func (v *Version) UnmarshalText(b []byte) error {
	x, e := ParseVersion(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func ParsePacketType(raw string) (PacketType, error) {
	switch raw {
	case "initial":
		return PacketInitial, nil
	case "0rtt":
		return PacketZeroRTT, nil
	case "handshake":
		return PacketHandshake, nil
	case "retry":
		return PacketRetry, nil
	default:
		return 0, fmt.Errorf("unknown QUIC packet type %q", raw)
	}
}
func (v *PacketType) UnmarshalText(b []byte) error {
	x, e := ParsePacketType(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func ParseFrameType(raw string) (FrameType, error) {
	switch raw {
	case "padding":
		return FramePadding, nil
	case "ping":
		return FramePing, nil
	case "ack":
		return FrameAck, nil
	case "ack-ecn":
		return FrameAckECN, nil
	case "crypto":
		return FrameCrypto, nil
	case "connection-close":
		return FrameConnectionClose, nil
	default:
		return 0, fmt.Errorf("unknown QUIC frame type %q", raw)
	}
}
func (v *FrameType) UnmarshalText(b []byte) error {
	x, e := ParseFrameType(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func ParseTransportErrorCode(raw string) (TransportErrorCode, error) {
	switch raw {
	case "no-error":
		return TransportNoError, nil
	default:
		return 0, fmt.Errorf("unknown QUIC transport error %q", raw)
	}
}
func (v *TransportErrorCode) UnmarshalText(b []byte) error {
	x, e := ParseTransportErrorCode(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func ParseEncryptionLevel(raw string) (EncryptionLevel, error) {
	switch raw {
	case "initial":
		return LevelInitial, nil
	case "handshake":
		return LevelHandshake, nil
	case "1-rtt":
		return LevelOneRTT, nil
	default:
		return 0, fmt.Errorf("unknown QUIC encryption level %q", raw)
	}
}
func (v *EncryptionLevel) UnmarshalText(b []byte) error {
	x, e := ParseEncryptionLevel(string(b))
	if e == nil {
		*v = x
	}
	return e
}
