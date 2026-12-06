// SPDX-License-Identifier: Apache-2.0

// Package jwks classifies the public keys of a JSON Web Key Set. Only the
// members kty, kid, crv, alg and n are decoded; private members such as d,
// p, q or k are not declared and so never copied out of the input, which
// the caller clears afterwards.
package jwks

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"strings"
)

// KeyType is the closed set of JWK "kty" values.
type KeyType int

const (
	KeyTypeUnknown KeyType = iota
	KeyTypeRSA
	KeyTypeEC
	KeyTypeOKP
	KeyTypeAKP
	KeyTypeOct
)

// ParseKeyType maps a "kty" member to a KeyType.
func ParseKeyType(raw string) (KeyType, error) {
	switch raw {
	case "RSA":
		return KeyTypeRSA, nil
	case "EC":
		return KeyTypeEC, nil
	case "OKP":
		return KeyTypeOKP, nil
	case "AKP":
		return KeyTypeAKP, nil
	case "oct":
		return KeyTypeOct, nil
	}
	return KeyTypeUnknown, errors.New("unknown kty")
}

// Curve is the closed set of JWK "crv" values the audit grades.
type Curve int

const (
	CurveUnknown Curve = iota
	CurveP256
	CurveP384
	CurveP521
	CurveEd25519
)

// ParseCurve maps a "crv" member to a Curve.
func ParseCurve(raw string) (Curve, error) {
	switch raw {
	case "P-256":
		return CurveP256, nil
	case "P-384":
		return CurveP384, nil
	case "P-521":
		return CurveP521, nil
	case "Ed25519":
		return CurveEd25519, nil
	}
	return CurveUnknown, errors.New("unknown crv")
}

// MLDSA is the closed set of "alg" values of AKP keys (ML-DSA for JOSE).
type MLDSA int

const (
	MLDSAUnknown MLDSA = iota
	MLDSA44
	MLDSA65
	MLDSA87
)

// ParseMLDSA maps an AKP "alg" member to an MLDSA parameter set.
func ParseMLDSA(raw string) (MLDSA, error) {
	switch raw {
	case "ML-DSA-44":
		return MLDSA44, nil
	case "ML-DSA-65":
		return MLDSA65, nil
	case "ML-DSA-87":
		return MLDSA87, nil
	}
	return MLDSAUnknown, errors.New("unknown alg")
}

// Key is one graded JWK. Algorithm uses the TLS probe's key names.
type Key struct {
	Index     int
	KID       string
	Algorithm string
}

// Set is the parse result.
type Set struct {
	Keys []Key
	// Ungradable lists the indexes of asymmetric keys whose algorithm has no
	// grade (X25519, Ed448, unknown types, malformed members); Symmetric
	// counts "oct" keys, which are skipped; Omitted counts keys past the cap.
	Ungradable []int
	Symmetric  int
	Omitted    int
}

type member struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	Alg string `json:"alg"`
	N   string `json:"n"`
}

const (
	maxKeys = 256
	maxKID  = 128
)

// ErrInvalid means the document is not a JSON Web Key Set.
var ErrInvalid = errors.New("not a JSON Web Key Set")

// Parse reads {"keys": [...]}.
func Parse(data []byte) (Set, error) {
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &doc); err != nil || doc.Keys == nil {
		return Set{}, ErrInvalid
	}
	// Each RawMessage is a copy of its key object, private members
	// included; clear them once the public members are decoded.
	defer func() {
		for _, raw := range doc.Keys {
			clear(raw)
		}
	}()
	var out Set
	for i, raw := range doc.Keys {
		if len(out.Keys)+len(out.Ungradable) >= maxKeys {
			out.Omitted++
			continue
		}
		var m member
		if err := json.Unmarshal(raw, &m); err != nil {
			out.Ungradable = append(out.Ungradable, i)
			continue
		}
		if kty, _ := ParseKeyType(m.Kty); kty == KeyTypeOct {
			out.Symmetric++
			continue
		}
		alg, ok := algorithm(m)
		if !ok {
			out.Ungradable = append(out.Ungradable, i)
			continue
		}
		kid := m.Kid
		if len(kid) > maxKID {
			kid = kid[:maxKID]
		}
		out.Keys = append(out.Keys, Key{Index: i, KID: kid, Algorithm: alg})
	}
	return out, nil
}

func algorithm(m member) (string, bool) {
	kty, err := ParseKeyType(m.Kty)
	if err != nil {
		return "", false
	}
	switch kty {
	case KeyTypeRSA:
		n, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(m.N, "="))
		for len(n) > 0 && n[0] == 0 {
			n = n[1:]
		}
		if err != nil || len(n) == 0 {
			return "", false
		}
		return fmt.Sprintf("RSA-%d", (len(n)-1)*8+bits.Len8(n[0])), true
	case KeyTypeEC, KeyTypeOKP:
		crv, err := ParseCurve(m.Crv)
		if err != nil {
			return "", false
		}
		switch {
		case kty == KeyTypeEC && crv == CurveP256:
			return "ECDSA P-256", true
		case kty == KeyTypeEC && crv == CurveP384:
			return "ECDSA P-384", true
		case kty == KeyTypeEC && crv == CurveP521:
			return "ECDSA P-521", true
		case kty == KeyTypeOKP && crv == CurveEd25519:
			return "Ed25519", true
		}
	case KeyTypeAKP:
		switch p, _ := ParseMLDSA(m.Alg); p {
		case MLDSA44:
			return "ML-DSA-44", true
		case MLDSA65:
			return "ML-DSA-65", true
		case MLDSA87:
			return "ML-DSA-87", true
		}
	}
	return "", false
}
