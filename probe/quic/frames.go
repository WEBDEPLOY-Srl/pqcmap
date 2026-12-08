// SPDX-License-Identifier: Apache-2.0

package quic

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	MaxDatagram              = 1500
	MaxCryptoBytes           = 16_384
	MaxFrames                = 256
	MaxAckRanges             = 256
	MaxCloseReasonBytes      = 1024
	MaxServerHelloExtensions = 64
	MaxDatagrams             = 8
	MaxReceivedBytes         = 12_000
	MaxInitialPackets        = 4
)

var (
	ErrMalformed      = errors.New("malformed QUIC input")
	ErrCapExceeded    = errors.New("QUIC input cap exceeded")
	ErrInitialDecrypt = errors.New("QUIC Initial decrypt failed")
	ErrFrameCap       = fmt.Errorf("%w: frame count", ErrCapExceeded)
	ErrCryptoCap      = fmt.Errorf("%w: CRYPTO bytes", ErrCapExceeded)
	ErrExtensionCap   = fmt.Errorf("%w: ServerHello extensions", ErrCapExceeded)
	ErrCloseReasonCap = fmt.Errorf("%w: CONNECTION_CLOSE reason", ErrCapExceeded)
	ErrAckRangesCap   = fmt.Errorf("%w: ACK range count", ErrCapExceeded)
)

type LongHeader struct {
	First              byte
	Version            Version
	Type               PacketType
	DCID, SCID, Token  []byte
	Packet             []byte
	PayloadOffset      int
	PacketNumberOffset int
	VersionNegotiation []uint32
}

func readVarint(data []byte, offset *int) (uint64, error) {
	if *offset >= len(data) {
		return 0, ErrMalformed
	}
	n := 1 << (data[*offset] >> 6)
	if len(data)-*offset < n {
		return 0, ErrMalformed
	}
	first := data[*offset] & 0x3f
	var v uint64 = uint64(first)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(data[*offset+i])
	}
	*offset += n
	return v, nil
}

func parseLongHeader(data []byte) (LongHeader, error) {
	var h LongHeader
	if len(data) < 7 || data[0]&0x80 == 0 {
		return h, ErrMalformed
	}
	h.First = data[0]
	h.Version = Version(binary.BigEndian.Uint32(data[1:5]))
	i := 5
	dn := int(data[i])
	i++
	if dn > 20 || len(data)-i < dn+1 {
		return h, ErrMalformed
	}
	h.DCID = append([]byte(nil), data[i:i+dn]...)
	i += dn
	sn := int(data[i])
	i++
	if sn > 20 || len(data)-i < sn {
		return h, ErrMalformed
	}
	h.SCID = append([]byte(nil), data[i:i+sn]...)
	i += sn
	if h.Version == 0 {
		if (len(data)-i)%4 != 0 {
			return h, ErrMalformed
		}
		for i < len(data) {
			h.VersionNegotiation = append(h.VersionNegotiation, binary.BigEndian.Uint32(data[i:i+4]))
			i += 4
		}
		h.Packet = append([]byte(nil), data...)
		return h, nil
	}
	if data[0]&0x40 == 0 {
		return h, ErrMalformed
	}
	h.Type = PacketType((data[0] >> 4) & 3)
	if h.Type == PacketRetry {
		if len(data)-i < 16 {
			return h, ErrMalformed
		}
		h.Token = append([]byte(nil), data[i:len(data)-16]...)
		h.Packet = append([]byte(nil), data...)
		return h, nil
	}
	if h.Type == PacketInitial {
		tokenLen, err := readVarint(data, &i)
		if err != nil || tokenLen > uint64(len(data)-i) {
			return h, ErrMalformed
		}
		h.Token = append([]byte(nil), data[i:i+int(tokenLen)]...)
		i += int(tokenLen)
	}
	payloadLen, err := readVarint(data, &i)
	if err != nil || payloadLen > uint64(len(data)-i) || payloadLen < 1 {
		return h, ErrMalformed
	}
	end := i + int(payloadLen)
	h.PacketNumberOffset = i
	h.PayloadOffset = end
	h.Packet = append([]byte(nil), data[:end]...)
	return h, nil
}

type Frame struct {
	Type            FrameType
	Offset          uint64
	Data            []byte
	ErrorCode       TransportErrorCode
	TriggeringFrame uint64
}

func parseFrames(data []byte) ([]Frame, error) {
	frames := make([]Frame, 0, 8)
	i := 0
	for i < len(data) {
		if len(frames) >= MaxFrames {
			return nil, ErrFrameCap
		}
		typ, err := readVarint(data, &i)
		if err != nil {
			return nil, err
		}
		f := Frame{Type: FrameType(typ)}
		switch FrameType(typ) {
		case FramePadding:
			for i < len(data) && data[i] == 0 {
				i++
			}
			continue
		case FramePing:
		case FrameAck, FrameAckECN:
			for n := 0; n < 2; n++ {
				if _, err := readVarint(data, &i); err != nil {
					return nil, err
				}
			}
			ackRangeCount, err := readVarint(data, &i)
			if err != nil {
				return nil, err
			}
			if ackRangeCount > MaxAckRanges {
				return nil, ErrAckRangesCap
			}
			if _, err := readVarint(data, &i); err != nil {
				return nil, err
			} // first_ack_range
			for n := uint64(0); n < ackRangeCount; n++ {
				if _, err := readVarint(data, &i); err != nil {
					return nil, err
				}
				if _, err := readVarint(data, &i); err != nil {
					return nil, err
				}
			}
			if FrameType(typ) == FrameAckECN {
				for n := 0; n < 3; n++ {
					if _, err := readVarint(data, &i); err != nil {
						return nil, err
					}
				}
			}
		case FrameCrypto:
			f.Offset, err = readVarint(data, &i)
			if err != nil {
				return nil, err
			}
			n, e := readVarint(data, &i)
			if e != nil || n > MaxCryptoBytes || n > uint64(len(data)-i) {
				if n > MaxCryptoBytes {
					return nil, ErrCryptoCap
				}
				return nil, ErrMalformed
			}
			if f.Offset > MaxCryptoBytes || n > MaxCryptoBytes-f.Offset {
				return nil, ErrCryptoCap
			}
			f.Data = append([]byte(nil), data[i:i+int(n)]...)
			i += int(n)
		case FrameConnectionClose:
			var code uint64
			code, err = readVarint(data, &i)
			if err != nil {
				return nil, err
			}
			f.ErrorCode = TransportErrorCode(code)
			f.TriggeringFrame, err = readVarint(data, &i)
			if err != nil {
				return nil, err
			}
			n, e := readVarint(data, &i)
			if e != nil || n > MaxCloseReasonBytes || n > uint64(len(data)-i) {
				if n > MaxCloseReasonBytes {
					return nil, ErrCloseReasonCap
				}
				return nil, ErrMalformed
			}
			i += int(n)
		default:
			return nil, ErrMalformed
		}
		frames = append(frames, f)
	}
	return frames, nil
}

type cryptoAssembly struct {
	data     []byte
	seen     []bool
	end      int
	received int
}

func newCryptoAssembly() *cryptoAssembly {
	return &cryptoAssembly{data: make([]byte, MaxCryptoBytes), seen: make([]bool, MaxCryptoBytes)}
}

func (a *cryptoAssembly) add(frames []Frame) ([]byte, error) {
	for _, f := range frames {
		if f.Type != FrameCrypto {
			continue
		}
		if f.Offset > MaxCryptoBytes || uint64(len(f.Data)) > MaxCryptoBytes-f.Offset {
			return nil, ErrCryptoCap
		}
		a.received += len(f.Data)
		if a.received > MaxCryptoBytes {
			return nil, ErrCryptoCap
		}
		for j, b := range f.Data {
			at := int(f.Offset) + j
			if a.seen[at] && a.data[at] != b {
				return nil, ErrMalformed
			}
			a.seen[at], a.data[at] = true, b
		}
		if int(f.Offset)+len(f.Data) > a.end {
			a.end = int(f.Offset) + len(f.Data)
		}
	}
	contiguous := 0
	for contiguous < a.end && a.seen[contiguous] {
		contiguous++
	}
	return a.data[:contiguous], nil
}

func reassembleCrypto(frames []Frame) ([]byte, error) {
	a := newCryptoAssembly()
	data, err := a.add(frames)
	if err != nil {
		return nil, err
	}
	if len(data) != a.end {
		return nil, ErrMalformed
	}
	return data, nil
}

func serverHelloLength(data []byte) (int, bool, error) {
	if len(data) < 4 {
		return 0, false, nil
	}
	if data[0] != 2 {
		return 0, false, ErrServerHello
	}
	n := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if n > MaxCryptoBytes-4 {
		return 0, false, ErrCryptoCap
	}
	if n < 38 {
		return 0, false, ErrServerHello
	}
	total := n + 4
	if len(data) < total {
		return total, false, nil
	}
	return total, true, nil
}

func parseServerInitialWithLargest(packet []byte, keys packetKeys, largestReceived uint64) ([]Frame, uint64, error) {
	h, err := parseLongHeader(packet)
	if err != nil || h.Version != Version1 || h.Type != PacketInitial {
		return nil, 0, ErrMalformed
	}
	plain, pn, _, err := openInitialWithLargest(keys, h.Packet, h.PacketNumberOffset, largestReceived)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrInitialDecrypt, err)
	}
	frames, err := parseFrames(plain)
	return frames, pn, err
}

func verifyRetry(h LongHeader, originalDCID, expectedDCID []byte, retried bool) error {
	if retried || h.Type != PacketRetry || h.Version != Version1 || len(h.Token) == 0 || equalBytes(h.SCID, originalDCID) || !equalBytes(h.DCID, expectedDCID) {
		return ErrMalformed
	}
	if len(h.Packet) < 16 {
		return ErrMalformed
	}
	want, err := retryIntegrityTag(originalDCID, h.Packet[:len(h.Packet)-16])
	if err != nil || !equalBytes(want, h.Packet[len(h.Packet)-16:]) {
		return ErrMalformed
	}
	return nil
}
