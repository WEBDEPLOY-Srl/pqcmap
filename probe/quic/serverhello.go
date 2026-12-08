// SPDX-License-Identifier: Apache-2.0

package quic

import (
	"encoding/binary"
	"errors"
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
)

var helloRetryRequestRandom = [32]byte{0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c}

var ErrServerHello = errors.New("malformed TLS ServerHello")
var ErrClientHello = errors.New("malformed TLS ClientHello")
var ErrServerHelloNegotiation = errors.New("ServerHello does not match ClientHello offer")

type ClientHelloInfo struct {
	LegacySessionID   []byte
	CipherSuites      map[uint16]bool
	SupportedGroups   map[uint16]bool
	SupportedVersions map[uint16]bool
}

type ServerHello struct {
	Group             catalog.Group
	GroupName         string
	GroupID           uint16
	LegacyVersion     uint16
	SessionID         []byte
	CipherSuite       uint16
	SupportedVersion  uint16
	HelloRetryRequest bool
}

func groupForID(id uint16) (catalog.Group, error) {
	for _, group := range tlsprobe.Groups {
		if uint16(group.ID) == id {
			value, err := catalog.ParseGroup(group.Name)
			if err != nil {
				return "", ErrServerHello
			}
			return value, nil
		}
	}
	return "", ErrServerHello
}

func parseClientHello(data []byte) (ClientHelloInfo, error) {
	out := ClientHelloInfo{CipherSuites: map[uint16]bool{}, SupportedGroups: map[uint16]bool{}, SupportedVersions: map[uint16]bool{}}
	if len(data) < 4 || data[0] != 1 || len(data) > MaxCryptoBytes {
		return out, ErrClientHello
	}
	n := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if n != len(data)-4 || n > MaxCryptoBytes-4 {
		return out, ErrClientHello
	}
	b := data[4:]
	i := 0
	if len(b) < 2+32+1 {
		return out, ErrClientHello
	}
	i += 2 + 32
	sidLen := int(b[i])
	i++
	if sidLen > 32 || len(b)-i < sidLen+2 {
		return out, ErrClientHello
	}
	out.LegacySessionID = append([]byte(nil), b[i:i+sidLen]...)
	i += sidLen
	cipherLen := int(binary.BigEndian.Uint16(b[i : i+2]))
	i += 2
	if cipherLen < 2 || cipherLen%2 != 0 || cipherLen > len(b)-i {
		return out, ErrClientHello
	}
	for end := i + cipherLen; i < end; i += 2 {
		out.CipherSuites[binary.BigEndian.Uint16(b[i:i+2])] = true
	}
	if len(b)-i < 1 {
		return out, ErrClientHello
	}
	compressionLen := int(b[i])
	i++
	if compressionLen == 0 || compressionLen > len(b)-i {
		return out, ErrClientHello
	}
	i += compressionLen
	if len(b)-i < 2 {
		return out, ErrClientHello
	}
	extLen := int(binary.BigEndian.Uint16(b[i : i+2]))
	i += 2
	if extLen != len(b)-i {
		return out, ErrClientHello
	}
	seenGroups, seenVersions := false, false
	count := 0
	for i < len(b) {
		if count >= MaxServerHelloExtensions || len(b)-i < 4 {
			return out, ErrClientHello
		}
		id := binary.BigEndian.Uint16(b[i : i+2])
		l := int(binary.BigEndian.Uint16(b[i+2 : i+4]))
		i += 4
		if l > len(b)-i {
			return out, ErrClientHello
		}
		switch id {
		case 10:
			if seenGroups || l < 2 {
				return out, ErrClientHello
			}
			seenGroups = true
			vectorLen := int(binary.BigEndian.Uint16(b[i : i+2]))
			if vectorLen != l-2 || vectorLen%2 != 0 {
				return out, ErrClientHello
			}
			for j := i + 2; j < i+l; j += 2 {
				out.SupportedGroups[binary.BigEndian.Uint16(b[j:j+2])] = true
			}
		case 43:
			if seenVersions || l < 3 {
				return out, ErrClientHello
			}
			seenVersions = true
			vectorLen := int(b[i])
			if vectorLen != l-1 || vectorLen%2 != 0 {
				return out, ErrClientHello
			}
			for j := i + 1; j < i+l; j += 2 {
				out.SupportedVersions[binary.BigEndian.Uint16(b[j:j+2])] = true
			}
		}
		i += l
		count++
	}
	if !seenGroups || !seenVersions || !out.SupportedVersions[0x0304] {
		return out, ErrClientHello
	}
	return out, nil
}

func validateServerHello(client ClientHelloInfo, server ServerHello) error {
	if server.LegacyVersion != 0x0303 || server.SupportedVersion != 0x0304 || !client.CipherSuites[server.CipherSuite] || !equalBytes(client.LegacySessionID, server.SessionID) || !client.SupportedGroups[server.GroupID] {
		return ErrServerHelloNegotiation
	}
	return nil
}

func parseServerHello(data []byte) (ServerHello, error) {
	var out ServerHello
	if len(data) < 4 || data[0] != 2 {
		return out, ErrServerHello
	}
	n := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if n > MaxCryptoBytes-4 || n != len(data)-4 || n < 38 {
		if n > MaxCryptoBytes-4 {
			return out, ErrCryptoCap
		}
		return out, ErrServerHello
	}
	b := data[4:]
	i := 0
	out.LegacyVersion = binary.BigEndian.Uint16(b[i : i+2])
	i += 2
	if len(b)-i < 34 {
		return out, ErrServerHello
	}
	out.HelloRetryRequest = string(b[i:i+32]) == string(helloRetryRequestRandom[:])
	i += 32
	sidLen := int(b[i])
	i++
	if sidLen > 32 || len(b)-i < sidLen+5 {
		return out, ErrServerHello
	}
	out.SessionID = append([]byte(nil), b[i:i+sidLen]...)
	i += sidLen
	out.CipherSuite = binary.BigEndian.Uint16(b[i : i+2])
	i += 2
	i++ // compression method
	extLen := int(binary.BigEndian.Uint16(b[i : i+2]))
	i += 2
	if extLen != len(b)-i {
		return out, ErrServerHello
	}
	count := 0
	seenSupportedVersion, seenKeyShare := false, false
	for i < len(b) {
		if count >= MaxServerHelloExtensions || len(b)-i < 4 {
			if count >= MaxServerHelloExtensions {
				return out, ErrExtensionCap
			}
			return out, ErrServerHello
		}
		id := binary.BigEndian.Uint16(b[i : i+2])
		l := int(binary.BigEndian.Uint16(b[i+2 : i+4]))
		i += 4
		if l > len(b)-i {
			return out, ErrServerHello
		}
		if id == 51 {
			if seenKeyShare {
				return out, ErrServerHello
			}
			seenKeyShare = true
			if out.HelloRetryRequest {
				if l != 2 {
					return out, ErrServerHello
				}
				out.GroupID = binary.BigEndian.Uint16(b[i : i+2])
			} else {
				if l < 4 {
					return out, ErrServerHello
				}
				out.GroupID = binary.BigEndian.Uint16(b[i : i+2])
				keyLen := int(binary.BigEndian.Uint16(b[i+2 : i+4]))
				if keyLen != l-4 {
					return out, ErrServerHello
				}
			}
			group, err := groupForID(out.GroupID)
			if err != nil {
				return out, err
			}
			out.Group = group
			out.GroupName = string(out.Group)
		} else if id == 43 {
			if seenSupportedVersion || l != 2 {
				return out, ErrServerHello
			}
			seenSupportedVersion = true
			out.SupportedVersion = binary.BigEndian.Uint16(b[i : i+2])
		}
		i += l
		count++
	}
	if out.HelloRetryRequest {
		if !seenSupportedVersion || !seenKeyShare {
			return out, ErrServerHello
		}
		return out, nil
	}
	if !seenSupportedVersion || !seenKeyShare {
		return out, ErrServerHello
	}
	return out, nil
}
