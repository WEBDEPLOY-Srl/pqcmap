// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
)

var ErrMalformedRecord = errors.New("malformed DNS resource record")

type DNSKey struct {
	Flags     KeyFlag
	Protocol  uint8
	Algorithm Algorithm
	PublicKey []byte `json:"-"`
	KeyTag    uint16
	RSABits   int
}
type DS struct {
	KeyTag     uint16
	Algorithm  Algorithm
	DigestType DigestType
	Digest     []byte
}

type ZoneObservation struct {
	Apex           string   `json:"apex,omitempty"`
	Keys           []DNSKey `json:"dnskeys"`
	Delegations    []DS     `json:"ds"`
	Inconclusive   bool     `json:"inconclusive,omitempty"`
	RevokedKeyTags []uint16 `json:"revoked_key_tags,omitempty"`
}

func ParseDNSKEY(b []byte) (DNSKey, error) {
	if len(b) < 5 {
		return DNSKey{}, fmt.Errorf("%w: short DNSKEY record", ErrMalformedRecord)
	}
	if len(b) > MaxMessage {
		return DNSKey{}, fmt.Errorf("%w: DNSKEY record cap exceeded", ErrCapExceeded)
	}
	k := DNSKey{Flags: KeyFlag(binary.BigEndian.Uint16(b)), Protocol: b[2], Algorithm: Algorithm(b[3]), PublicKey: append([]byte(nil), b[4:]...)}
	if k.Protocol != 3 {
		return DNSKey{}, fmt.Errorf("%w: invalid DNSKEY protocol", ErrMalformedRecord)
	}
	if k.Algorithm == AlgorithmRSAMD5 {
		_, modulus, err := rsaParts(k.PublicKey)
		if err != nil || len(modulus) < 3 {
			return DNSKey{}, fmt.Errorf("%w: invalid RSA/MD5 modulus", ErrMalformedRecord)
		}
		k.KeyTag = uint16(modulus[len(modulus)-3])<<8 | uint16(modulus[len(modulus)-2])
	} else {
		var sum uint32
		for i, x := range b {
			if i&1 == 0 {
				sum += uint32(x) << 8
			} else {
				sum += uint32(x)
			}
		}
		sum += (sum >> 16) & 0xffff
		k.KeyTag = uint16(sum)
	}
	if k.Algorithm == 8 || k.Algorithm == 10 {
		bits, err := rsaModulusBits(k.PublicKey)
		if err != nil {
			return DNSKey{}, fmt.Errorf("%w: invalid RSA modulus: %v", ErrMalformedRecord, err)
		}
		k.RSABits = bits
	}
	return k, nil
}
func rsaModulusBits(b []byte) (int, error) {
	_, n, err := rsaParts(b)
	if err != nil {
		return 0, err
	}
	for len(n) > 0 && n[0] == 0 {
		n = n[1:]
	}
	if len(n) == 0 {
		return 0, errors.New("empty RSA modulus")
	}
	bits := len(n) * 8
	for mask := byte(0x80); mask != 0 && n[0]&mask == 0; mask >>= 1 {
		bits--
	}
	return bits, nil
}
func rsaParts(b []byte) ([]byte, []byte, error) {
	if len(b) == 0 {
		return nil, nil, errors.New("empty RSA key")
	}
	i := 1
	elen := int(b[0])
	if elen == 0 {
		if len(b) < 3 {
			return nil, nil, errors.New("short RSA exponent length")
		}
		elen = int(binary.BigEndian.Uint16(b[1:3]))
		i = 3
	}
	if elen == 0 || elen > len(b)-i {
		return nil, nil, errors.New("invalid RSA exponent length")
	}
	i += elen
	if i >= len(b) {
		return nil, nil, errors.New("missing RSA modulus")
	}
	return b[:i], b[i:], nil
}
func ParseDS(b []byte) (DS, error) {
	if len(b) < 4 {
		return DS{}, fmt.Errorf("%w: short DS record", ErrMalformedRecord)
	}
	if len(b) > MaxMessage {
		return DS{}, fmt.Errorf("%w: DS record cap exceeded", ErrCapExceeded)
	}
	return DS{KeyTag: binary.BigEndian.Uint16(b), Algorithm: Algorithm(b[2]), DigestType: DigestType(b[3]), Digest: append([]byte(nil), b[4:]...)}, nil
}
