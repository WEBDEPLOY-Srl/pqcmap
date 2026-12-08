// SPDX-License-Identifier: Apache-2.0

package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

var initialSaltV1 = [20]byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

type packetKeys struct {
	secret []byte
	key    []byte
	iv     []byte
	hp     []byte
}

func hkdfLabel(secret []byte, label string, size int) ([]byte, error) {
	full := "tls13 " + label
	info := make([]byte, 2+1+len(full)+1)
	binary.BigEndian.PutUint16(info, uint16(size))
	info[2] = byte(len(full))
	copy(info[3:], full)
	info[3+len(full)] = 0
	return hkdf.Expand(sha256.New, secret, string(info), size)
}

func derivePacketKeys(secret []byte) (packetKeys, error) {
	key, err := hkdfLabel(secret, "quic key", 16)
	if err != nil {
		return packetKeys{}, err
	}
	iv, err := hkdfLabel(secret, "quic iv", 12)
	if err != nil {
		return packetKeys{}, err
	}
	hp, err := hkdfLabel(secret, "quic hp", 16)
	if err != nil {
		return packetKeys{}, err
	}
	return packetKeys{secret: append([]byte(nil), secret...), key: key, iv: iv, hp: hp}, nil
}

func initialSecrets(dcid []byte) (client, server packetKeys, err error) {
	initial, err := hkdf.Extract(sha256.New, dcid, initialSaltV1[:])
	if err != nil {
		return packetKeys{}, packetKeys{}, err
	}
	c, err := hkdfLabel(initial, "client in", 32)
	if err != nil {
		return packetKeys{}, packetKeys{}, err
	}
	s, err := hkdfLabel(initial, "server in", 32)
	if err != nil {
		return packetKeys{}, packetKeys{}, err
	}
	client, err = derivePacketKeys(c)
	if err != nil {
		return packetKeys{}, packetKeys{}, err
	}
	server, err = derivePacketKeys(s)
	return client, server, err
}

func nonce(iv []byte, packetNumber uint64) []byte {
	out := append([]byte(nil), iv...)
	var pn [8]byte
	binary.BigEndian.PutUint64(pn[:], packetNumber)
	for i := range pn {
		out[len(out)-len(pn)+i] ^= pn[i]
	}
	return out
}

func headerMask(hpKey, sample []byte) ([]byte, error) {
	if len(sample) < aes.BlockSize {
		return nil, errors.New("short header protection sample")
	}
	block, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, err
	}
	mask := make([]byte, aes.BlockSize)
	block.Encrypt(mask, sample[:aes.BlockSize])
	return mask[:5], nil
}

func sealInitial(keys packetKeys, header, plaintext []byte, pnOffset int, pn uint64) ([]byte, error) {
	block, err := aes.NewCipher(keys.key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	packet := append([]byte(nil), header...)
	packet = aead.Seal(packet, nonce(keys.iv, pn), plaintext, header)
	if pnOffset+4+16 > len(packet) {
		return nil, errors.New("short packet for header protection")
	}
	mask, err := headerMask(keys.hp, packet[pnOffset+4:pnOffset+4+16])
	if err != nil {
		return nil, err
	}
	packet[0] ^= mask[0] & 0x0f
	pnLen := int(packet[0]&3) + 1
	for i := 0; i < pnLen; i++ {
		packet[pnOffset+i] ^= mask[i+1]
	}
	return packet, nil
}

func decodePacketNumber(truncated uint64, pnLen int, largestReceived uint64) uint64 {
	if pnLen < 1 || pnLen > 4 {
		return truncated
	}
	window := uint64(1) << uint(pnLen*8)
	half := window / 2
	expected := largestReceived + 1
	candidate := (expected & ^(window - 1)) | truncated
	if candidate <= expected && expected-candidate >= half && candidate < (1<<62)-window {
		return candidate + window
	}
	if candidate > expected && candidate-expected > half && candidate >= window {
		return candidate - window
	}
	return candidate
}

func openInitial(keys packetKeys, packet []byte, pnOffset int) (plain []byte, pn uint64, unprotected []byte, err error) {
	return openInitialWithLargest(keys, packet, pnOffset, 0)
}

func openInitialWithLargest(keys packetKeys, packet []byte, pnOffset int, largestReceived uint64) (plain []byte, pn uint64, unprotected []byte, err error) {
	if pnOffset+4+16 > len(packet) {
		return nil, 0, nil, errors.New("short packet for header protection")
	}
	copyPacket := append([]byte(nil), packet...)
	mask, err := headerMask(keys.hp, packet[pnOffset+4:pnOffset+4+16])
	if err != nil {
		return nil, 0, nil, err
	}
	copyPacket[0] ^= mask[0] & 0x0f
	pnLen := int(copyPacket[0]&3) + 1
	if pnOffset+pnLen > len(copyPacket) {
		return nil, 0, nil, errors.New("short packet number")
	}
	for i := 0; i < pnLen; i++ {
		copyPacket[pnOffset+i] ^= mask[i+1]
	}
	var truncated uint64
	for i := 0; i < pnLen; i++ {
		truncated = truncated<<8 | uint64(copyPacket[pnOffset+i])
	}
	pn = decodePacketNumber(truncated, pnLen, largestReceived)
	block, err := aes.NewCipher(keys.key)
	if err != nil {
		return nil, 0, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, 0, nil, err
	}
	plain, err = aead.Open(nil, nonce(keys.iv, pn), copyPacket[pnOffset+pnLen:], copyPacket[:pnOffset+pnLen])
	return plain, pn, copyPacket, err
}

func retryIntegrityTag(odcid, retry []byte) ([]byte, error) {
	key := []byte{0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e}
	nonceBytes := []byte{0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pseudo := []byte{byte(len(odcid))}
	pseudo = append(pseudo, odcid...)
	pseudo = append(pseudo, retry...)
	return aead.Seal(nil, nonceBytes, nil, pseudo), nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
