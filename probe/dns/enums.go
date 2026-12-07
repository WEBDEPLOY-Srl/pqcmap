// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"errors"
	"fmt"
	"strconv"
)

type RRType uint16
type RCode uint8
type Opcode uint8
type Algorithm uint8
type DigestType uint8
type KeyFlag uint16
type Transport string

var ErrResolverSERVFAIL = errors.New("DNS resolver returned SERVFAIL")
var ErrResolverREFUSED = errors.New("DNS resolver returned REFUSED")
var ErrResolverRCODE = errors.New("DNS resolver returned unsupported RCODE")

const (
	TypeCNAME  RRType = 5
	TypeSOA    RRType = 6
	TypeTXT    RRType = 16
	TypeDS     RRType = 43
	TypeDNSKEY RRType = 48
	TypeOPT    RRType = 41
)
const (
	RCodeSuccess        RCode = 0
	RCodeFormat         RCode = 1
	RCodeServerFailure  RCode = 2
	RCodeNameError      RCode = 3
	RCodeNotImplemented RCode = 4
	RCodeRefused        RCode = 5
)
const (
	OpcodeQuery Opcode = 0
)
const (
	FlagZone   KeyFlag = 0x0100
	FlagSEP    KeyFlag = 0x0001
	FlagRevoke KeyFlag = 0x0080
)
const (
	TransportUDP Transport = "udp"
	TransportTCP Transport = "tcp"
)
const (
	AlgorithmRSAMD5           Algorithm = 1
	AlgorithmDSA              Algorithm = 3
	AlgorithmRSASHA1          Algorithm = 5
	AlgorithmDSANSEC3SHA1     Algorithm = 6
	AlgorithmRSASHA1NSEC3SHA1 Algorithm = 7
	AlgorithmRSASHA256        Algorithm = 8
	AlgorithmRSASHA512        Algorithm = 10
	AlgorithmECCGOST          Algorithm = 12
	AlgorithmECDSAP256SHA256  Algorithm = 13
	AlgorithmECDSAP384SHA384  Algorithm = 14
	AlgorithmED25519          Algorithm = 15
	AlgorithmED448            Algorithm = 16
	AlgorithmSM2SM3           Algorithm = 17
	AlgorithmMLDSA44          Algorithm = 18
	AlgorithmMTLMLDSA44       Algorithm = 19
	AlgorithmECCGOST12        Algorithm = 23
	AlgorithmPrivateDNS       Algorithm = 253
	AlgorithmPrivateOID       Algorithm = 254
)
const (
	DigestSHA1   DigestType = 1
	DigestSHA256 DigestType = 2
	DigestGOST94 DigestType = 3
	DigestSHA384 DigestType = 4
	DigestGOST12 DigestType = 5
	DigestSM3    DigestType = 6
)

func ParseTransport(s string) (Transport, error) {
	v := Transport(s)
	if v == TransportUDP || v == TransportTCP {
		return v, nil
	}
	return "", fmt.Errorf("unknown DNS transport %q", s)
}

func ParseRRType(raw string) (RRType, error) {
	n, e := strconv.ParseUint(raw, 10, 16)
	v := RRType(n)
	if e != nil {
		return 0, e
	}
	switch v {
	case TypeCNAME, TypeSOA, TypeTXT, TypeDS, TypeDNSKEY, TypeOPT:
		return v, nil
	}
	return 0, fmt.Errorf("unknown DNS RR type %q", raw)
}
func (v *RRType) UnmarshalText(b []byte) error {
	x, e := ParseRRType(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func ParseRCode(raw string) (RCode, error) {
	n, e := strconv.ParseUint(raw, 10, 8)
	if e != nil || n > uint64(RCodeRefused) {
		return 0, fmt.Errorf("unknown DNS RCODE %q", raw)
	}
	return RCode(n), nil
}
func (v *RCode) UnmarshalText(b []byte) error {
	x, e := ParseRCode(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func ParseOpcode(raw string) (Opcode, error) {
	n, e := strconv.ParseUint(raw, 10, 4)
	if e != nil || n != uint64(OpcodeQuery) {
		return 0, fmt.Errorf("unknown DNS opcode %q", raw)
	}
	return Opcode(n), nil
}
func (v *Opcode) UnmarshalText(b []byte) error {
	x, e := ParseOpcode(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func ParseAlgorithm(raw string) (Algorithm, error) {
	n, e := strconv.ParseUint(raw, 10, 8)
	if e != nil {
		return 0, e
	}
	return Algorithm(n), nil
}
func (v *Algorithm) UnmarshalText(b []byte) error {
	x, e := ParseAlgorithm(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func ParseDigestType(raw string) (DigestType, error) {
	n, e := strconv.ParseUint(raw, 10, 8)
	if e != nil {
		return 0, e
	}
	return DigestType(n), nil
}
func (v *DigestType) UnmarshalText(b []byte) error {
	x, e := ParseDigestType(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func ParseKeyFlag(raw string) (KeyFlag, error) {
	n, e := strconv.ParseUint(raw, 10, 16)
	if e != nil {
		return 0, e
	}
	return KeyFlag(n), nil
}
func (v *KeyFlag) UnmarshalText(b []byte) error {
	x, e := ParseKeyFlag(string(b))
	if e == nil {
		*v = x
	}
	return e
}
