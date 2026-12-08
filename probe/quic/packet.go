// SPDX-License-Identifier: Apache-2.0

package quic

import (
	"encoding/binary"
	"errors"
)

const quicV1 uint32 = 1
const MaxInitialDatagram = 1252
const MaxInitialFlightDatagrams = 2

func appendVarint(dst []byte, value uint64) ([]byte, error) {
	switch {
	case value < 1<<6:
		return append(dst, byte(value)), nil
	case value < 1<<14:
		return append(dst, byte(value>>8)|0x40, byte(value)), nil
	case value < 1<<30:
		return append(dst, byte(value>>24)|0x80, byte(value>>16), byte(value>>8), byte(value)), nil
	case value < 1<<62:
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], value|0xc000000000000000)
		return append(dst, buf[:]...), nil
	default:
		return nil, errors.New("QUIC varint exceeds 62 bits")
	}
}

func buildPacket(keys packetKeys, dcid, scid, token, frames []byte, padTo int, packetNumber uint64) ([]byte, int, error) {
	// The packet length field covers packet number and ciphertext, including tag.
	baseHeaderLen := 1 + 4 + 1 + len(dcid) + 1 + len(scid)
	tokenLen := make([]byte, 0, 8)
	tokenLen, _ = appendVarint(tokenLen, uint64(len(token)))
	baseHeaderLen += len(tokenLen) + len(token)
	// Length may require one to eight bytes. Iterate to stable value.
	lengthLen := 2
	for i := 0; i < 3; i++ {
		packetLen := lengthLen + 4 + len(frames) + 16
		if padTo > 0 && baseHeaderLen+packetLen < padTo {
			frames = append(frames, make([]byte, padTo-(baseHeaderLen+packetLen))...)
		}
		encoded, err := appendVarint(nil, uint64(lengthLen+4+len(frames)+16))
		if err != nil {
			return nil, 0, err
		}
		if len(encoded) == lengthLen {
			break
		}
		lengthLen = len(encoded)
	}
	header := []byte{0xc3}
	var version [4]byte
	binary.BigEndian.PutUint32(version[:], quicV1)
	header = append(header, version[:]...)
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, byte(len(scid)))
	header = append(header, scid...)
	header = append(header, tokenLen...)
	header = append(header, token...)
	header, _ = appendVarint(header, uint64(4+len(frames)+16))
	pnOffset := len(header)
	header = append(header, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(header[pnOffset:pnOffset+4], uint32(packetNumber))
	packet, err := sealInitial(keys, header, frames, pnOffset, packetNumber)
	return packet, pnOffset, err
}

func cryptoFrame(offset uint64, data []byte) []byte {
	frames := []byte{0x06}
	frames, _ = appendVarint(frames, offset)
	frames, _ = appendVarint(frames, uint64(len(data)))
	return append(frames, data...)
}
