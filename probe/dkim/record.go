// SPDX-License-Identifier: Apache-2.0

package dkim

import (
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const MaxRecordBytes = 4096

var ErrRecordCap = errors.New("DKIM record cap exceeded")
var ErrMalformedRecord = errors.New("malformed DKIM record")
var ErrMalformedKey = errors.New("malformed DKIM public key")

type Record struct {
	Tags      map[Tag]string
	KeyType   KeyType
	PublicKey []byte
}

type Key struct {
	Type     KeyType
	RSABits  int
	Encoding Encoding
}

type Observation struct {
	Selector string `json:"selector"`
	Domain   string `json:"domain"`
	Records  int    `json:"records"`
	Keys     []Key  `json:"keys"`
	SHA1     bool   `json:"sha1,omitempty"`
	Revoked  bool   `json:"revoked,omitempty"`
	Testing  bool   `json:"testing,omitempty"`
	Invalid  bool   `json:"invalid,omitempty"`
}

func ParseRecord(raw string) (Record, error) {
	out := Record{Tags: map[Tag]string{}}
	if len(raw) > MaxRecordBytes {
		return out, ErrRecordCap
	}
	firstTag := true
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		i := strings.IndexByte(part, '=')
		if i <= 0 {
			return out, fmt.Errorf("%w: invalid tag", ErrMalformedRecord)
		}
		tag, err := ParseTag(strings.ToLower(strings.TrimSpace(part[:i])))
		if err != nil {
			firstTag = false
			continue
		}
		if tag == TagVersion && !firstTag {
			return out, fmt.Errorf("%w: version tag must appear first", ErrMalformedRecord)
		}
		firstTag = false
		val := strings.TrimSpace(part[i+1:])
		if _, ok := out.Tags[tag]; ok {
			return out, fmt.Errorf("%w: duplicate tag", ErrMalformedRecord)
		}
		out.Tags[tag] = val
	}
	if v, ok := out.Tags[TagVersion]; ok && v != "DKIM1" {
		return out, fmt.Errorf("%w: unsupported version", ErrMalformedRecord)
	}
	if _, ok := out.Tags[TagPublicKey]; !ok {
		return out, fmt.Errorf("%w: missing p tag", ErrMalformedRecord)
	}
	kt := KeyRSA
	if raw := out.Tags[TagKeyType]; raw != "" {
		parsed, e := ParseKeyType(strings.ToLower(raw))
		if e != nil {
			kt = KeyUnknown
		} else {
			kt = parsed
		}
	}
	out.KeyType = kt
	p := strings.Join(strings.Fields(out.Tags[TagPublicKey]), "")
	if p == "" {
		return out, nil
	}
	key, e := base64.StdEncoding.Strict().DecodeString(p)
	if e != nil {
		return out, fmt.Errorf("%w: public key encoding", ErrMalformedRecord)
	}
	out.PublicKey = key
	return out, nil
}

// InspectKey validates a supported DKIM public-key encoding without retaining
// or emitting the key material.
func (r Record) InspectKey() (Key, error) {
	if len(r.PublicKey) == 0 {
		return Key{}, fmt.Errorf("%w: empty key", ErrMalformedKey)
	}
	switch r.KeyType {
	case KeyRSA:
		if pub, err := x509.ParsePKIXPublicKey(r.PublicKey); err == nil {
			if k, ok := pub.(*rsa.PublicKey); ok {
				return Key{Type: KeyRSA, RSABits: k.N.BitLen(), Encoding: EncodingSPKI}, nil
			}
		}
		k, err := x509.ParsePKCS1PublicKey(r.PublicKey)
		if err != nil {
			return Key{}, fmt.Errorf("%w: invalid RSA key", ErrMalformedKey)
		}
		return Key{Type: KeyRSA, RSABits: k.N.BitLen(), Encoding: EncodingPKCS1}, nil
	case KeyEd25519:
		if len(r.PublicKey) != ed25519.PublicKeySize {
			return Key{}, fmt.Errorf("%w: invalid Ed25519 key length", ErrMalformedKey)
		}
		return Key{Type: KeyEd25519, Encoding: EncodingRaw}, nil
	default:
		return Key{}, fmt.Errorf("%w: unsupported key type", ErrMalformedKey)
	}
}

func (r Record) AllowsHash(hash HashAlgorithm) bool {
	value := hash.String()
	for _, candidate := range strings.Split(strings.ToLower(r.Tags[TagHash]), ":") {
		if strings.TrimSpace(candidate) == value {
			return true
		}
	}
	return false
}

func (r Record) HasFlag(flag Flag) bool {
	value := string([]byte{byte(flag)})
	for _, candidate := range strings.Split(strings.ToLower(r.Tags[TagFlags]), ":") {
		if strings.TrimSpace(candidate) == value {
			return true
		}
	}
	return false
}
