// SPDX-License-Identifier: Apache-2.0

// Package gnupg classifies the public keys listed by
// "gpg --batch --no-tty --with-colons --list-keys". Only pub and sub
// records are read, and from them only the validity, key length, algorithm
// id, key id, creation and expiry dates, capabilities and curve name. User
// ID records (names and e-mail addresses) are skipped and never stored.
package gnupg

import (
	"strconv"
	"strings"
)

// RecordType is the closed set of colon records the parser reads.
type RecordType string

const (
	RecordPublicKey RecordType = "pub"
	RecordSubkey    RecordType = "sub"
)

// ParseRecordType maps field 1 of a colon line to a RecordType.
func ParseRecordType(raw string) (RecordType, bool) {
	switch RecordType(raw) {
	case RecordPublicKey:
		return RecordPublicKey, true
	case RecordSubkey:
		return RecordSubkey, true
	}
	return "", false
}

// Validity is the closed set of field 2 values that make a key unusable.
// It is an integer enum: single-letter string constants would collide with
// unrelated literals such as capability letters.
type Validity int

const (
	ValidityUsable Validity = iota
	ValidityRevoked
	ValidityExpired
	ValidityInvalid
)

// ParseValidity maps field 2 to a Validity; values other than revoked (r),
// expired (e) and invalid (i) are usable.
func ParseValidity(raw string) Validity {
	switch raw {
	case "r":
		return ValidityRevoked
	case "e":
		return ValidityExpired
	case "i":
		return ValidityInvalid
	}
	return ValidityUsable
}

// unusable reports whether field 2 marks a revoked, expired or invalid key.
func unusable(raw string) bool { return ParseValidity(raw) != ValidityUsable }

// AlgorithmID is an OpenPGP public key algorithm id as GnuPG prints it in
// field 4. The ids come from common/openpgpdefs.h; see the mapping table in
// docs/checks/gnupg.keys.md.
type AlgorithmID int

const (
	AlgoRSA          AlgorithmID = 1
	AlgoRSAEncrypt   AlgorithmID = 2
	AlgoRSASign      AlgorithmID = 3
	AlgoKyber        AlgorithmID = 8 // LibrePGP ML-KEM composite (GnuPG 2.5)
	AlgoElgamalE     AlgorithmID = 16
	AlgoDSA          AlgorithmID = 17
	AlgoECDH         AlgorithmID = 18
	AlgoECDSA        AlgorithmID = 19
	AlgoElgamal      AlgorithmID = 20
	AlgoEdDSA        AlgorithmID = 22
	AlgoX25519       AlgorithmID = 25 // RFC 9580
	AlgoEd25519      AlgorithmID = 27 // RFC 9580
	AlgoMLD65Ed25519 AlgorithmID = 30 // RFC 9980 ML-DSA-65+Ed25519
	AlgoMLD87Ed448   AlgorithmID = 31 // RFC 9980 ML-DSA-87+Ed448
	// 35 and 36 are ML-KEM-768+X25519 and ML-KEM-1024+X448 under RFC 9980
	// (GnuPG 2.5.23 and later); GnuPG 2.5.0 to 2.5.22 declared them as
	// Dilithium3+Ed25519 and Dilithium5+Ed448. The key's capabilities tell
	// the two apart: encryption means ML-KEM, signing means ML-DSA.
	AlgoID35          AlgorithmID = 35
	AlgoID36          AlgorithmID = 36
	AlgoMLK768NP384   AlgorithmID = 37
	AlgoMLK1024NP521  AlgorithmID = 38
	AlgoMLK768BP384   AlgorithmID = 39
	AlgoMLK1024BP512  AlgorithmID = 40
	maxAlgorithmValue AlgorithmID = 255
)

// Curve is the closed set of curve names GnuPG prints in field 17.
type Curve string

const (
	CurveCv25519  Curve = "cv25519"
	CurveEd25519  Curve = "ed25519"
	CurveNISTP256 Curve = "nistp256"
	CurveNISTP384 Curve = "nistp384"
	CurveNISTP521 Curve = "nistp521"
)

// ParseCurve maps field 17 to a Curve; other curves (Curve448, Brainpool,
// secp256k1, OIDs) are not in the mapping.
func ParseCurve(raw string) (Curve, bool) {
	for _, c := range []Curve{CurveCv25519, CurveEd25519, CurveNISTP256, CurveNISTP384, CurveNISTP521} {
		if raw == string(c) {
			return c, true
		}
	}
	return "", false
}

// Class is the classification of one key, mirroring the gnupg.keys reasons.
type Class string

const (
	ClassMLKEM1024    Class = "mlkem1024"
	ClassMLKEM768     Class = "mlkem768"
	ClassMLDSA87      Class = "mldsa87"
	ClassMLDSA65Or44  Class = "mldsa65_or_44"
	ClassUnknown      Class = "unknown"
	ClassRSA3072Plus  Class = "rsa_3072_or_more"
	ClassRSABelow3072 Class = "rsa_below_3072"
	ClassP384         Class = "p384"
	ClassP521         Class = "p521"
	ClassCurve25519   Class = "curve25519"
	ClassP256         Class = "p256"
	ClassDSAOrElgamal Class = "dsa_or_elgamal"
)

// Key is one pub or sub record. Every field is public key metadata.
type Key struct {
	Type         RecordType
	KeyID        string
	Algorithm    AlgorithmID
	Length       int
	Curve        string
	Capabilities string
	NoExpiry     bool
	Class        Class
}

// Listing is the parse result.
type Listing struct {
	Keys []Key
	// Skipped counts revoked, expired and invalid keys; Malformed counts
	// pub or sub lines that could not be read; Omitted counts keys past the cap.
	Skipped, Malformed, Omitted int
}

const (
	maxKeys      = 512
	maxLineBytes = 64 << 10
	maxCurveName = 64
)

// Parse reads colon-format output. Lines other than pub and sub are
// ignored; malformed pub or sub lines are counted, never echoed.
func Parse(data []byte) Listing {
	var out Listing
	for _, raw := range strings.Split(string(data), "\n") {
		if len(raw) > maxLineBytes {
			out.Malformed++
			continue
		}
		fields := strings.Split(strings.TrimSuffix(raw, "\r"), ":")
		typ, ok := ParseRecordType(fields[0])
		if !ok {
			continue
		}
		if len(fields) < 12 {
			out.Malformed++
			continue
		}
		if unusable(fields[1]) {
			out.Skipped++
			continue
		}
		key, ok := parseKey(typ, fields)
		if !ok {
			out.Malformed++
			continue
		}
		if len(out.Keys) >= maxKeys {
			out.Omitted++
			continue
		}
		out.Keys = append(out.Keys, key)
	}
	return out
}

func parseKey(typ RecordType, f []string) (Key, bool) {
	length, err1 := strconv.Atoi(f[2])
	algo, err2 := strconv.Atoi(f[3])
	if err1 != nil || err2 != nil || length < 0 || length > 1<<16 || algo < 0 || AlgorithmID(algo) > maxAlgorithmValue || !hexKeyID(f[4]) {
		return Key{}, false
	}
	k := Key{Type: typ, KeyID: strings.ToUpper(f[4]), Algorithm: AlgorithmID(algo), Length: length, NoExpiry: f[6] == ""}
	if capabilities := f[11]; validCapabilities(capabilities) {
		k.Capabilities = capabilities
	}
	if len(f) > 16 && len(f[16]) <= maxCurveName && printable(f[16]) {
		k.Curve = f[16]
	}
	k.Class = Classify(k)
	return k, true
}

func hexKeyID(s string) bool {
	if len(s) != 16 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'F' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validCapabilities(s string) bool {
	if len(s) > 16 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("escartgESCARTGD?", c) {
			return false
		}
	}
	return true
}

func printable(s string) bool {
	for _, c := range s {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

// usage reports whether the key itself (lower-case capability letters) can
// encrypt (e, r) and whether it can sign, certify, authenticate or timestamp
// (s, c, a, t).
func usage(capabilities string) (encrypt, sign bool) {
	for _, c := range capabilities {
		switch c {
		case 'e', 'r':
			encrypt = true
		case 's', 'c', 'a', 't':
			sign = true
		}
	}
	return encrypt, sign
}

// kyberSize reads the ML-KEM parameter from a LibrePGP Kyber key: the
// "ky<N>_<curve>" name in field 17 when present, else the key length.
func kyberSize(k Key) int {
	if rest, ok := strings.CutPrefix(k.Curve, "ky"); ok {
		if digits, _, found := strings.Cut(rest, "_"); found {
			if n, err := strconv.Atoi(digits); err == nil {
				if k.Length != 0 && k.Length != n {
					return 0
				}
				return n
			}
		}
	}
	return k.Length
}

// Classify maps a key to its class. Every algorithm id or curve outside the
// mapping is ClassUnknown, never a pass.
func Classify(k Key) Class {
	switch k.Algorithm {
	case AlgoRSA, AlgoRSAEncrypt, AlgoRSASign:
		if k.Length >= 3072 {
			return ClassRSA3072Plus
		}
		return ClassRSABelow3072
	case AlgoDSA, AlgoElgamal, AlgoElgamalE:
		return ClassDSAOrElgamal
	case AlgoECDH, AlgoECDSA, AlgoEdDSA:
		curve, ok := ParseCurve(k.Curve)
		if !ok {
			return ClassUnknown
		}
		switch curve {
		case CurveCv25519, CurveEd25519:
			return ClassCurve25519
		case CurveNISTP256:
			return ClassP256
		case CurveNISTP384:
			return ClassP384
		case CurveNISTP521:
			return ClassP521
		}
	case AlgoX25519, AlgoEd25519:
		return ClassCurve25519
	case AlgoKyber:
		switch kyberSize(k) {
		case 768:
			return ClassMLKEM768
		case 1024:
			return ClassMLKEM1024
		}
	case AlgoMLD65Ed25519:
		return ClassMLDSA65Or44
	case AlgoMLD87Ed448:
		return ClassMLDSA87
	case AlgoID35, AlgoID36:
		encrypt, sign := usage(k.Capabilities)
		switch {
		case encrypt && !sign && k.Algorithm == AlgoID35:
			return ClassMLKEM768
		case encrypt && !sign:
			return ClassMLKEM1024
		case sign && !encrypt && k.Algorithm == AlgoID35:
			return ClassMLDSA65Or44
		case sign && !encrypt:
			return ClassMLDSA87
		}
	case AlgoMLK768NP384, AlgoMLK768BP384:
		return ClassMLKEM768
	case AlgoMLK1024NP521, AlgoMLK1024BP512:
		return ClassMLKEM1024
	}
	return ClassUnknown
}
