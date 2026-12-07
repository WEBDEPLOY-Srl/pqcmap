// SPDX-License-Identifier: Apache-2.0

package dkim

import "fmt"

type Tag uint8
type KeyType uint8
type HashAlgorithm uint8
type Encoding uint8
type Flag uint8

const (
	TagVersion   Tag = 'v'
	TagKeyType   Tag = 'k'
	TagPublicKey Tag = 'p'
	TagHash      Tag = 'h'
	TagFlags     Tag = 't'
	TagService   Tag = 's'
	TagNotes     Tag = 'n'
)
const (
	KeyRSA KeyType = iota + 1
	KeyEd25519
	KeyUnknown
)
const (
	HashSHA1 HashAlgorithm = iota + 1
	HashSHA256
)
const (
	EncodingUnset Encoding = iota
	EncodingSPKI
	EncodingPKCS1
	EncodingRaw
)
const (
	FlagTesting Flag = 'y'
	FlagStrict  Flag = 's'
)

func ParseTag(raw string) (Tag, error) {
	switch raw {
	case "v":
		return TagVersion, nil
	case "k":
		return TagKeyType, nil
	case "p":
		return TagPublicKey, nil
	case "h":
		return TagHash, nil
	case "t":
		return TagFlags, nil
	case "s":
		return TagService, nil
	case "n":
		return TagNotes, nil
	default:
		return 0, fmt.Errorf("unknown DKIM tag %q", raw)
	}
}
func (v *Tag) UnmarshalText(b []byte) error {
	x, e := ParseTag(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func (t Tag) String() string { return string([]byte{byte(t)}) }

func (f Flag) String() string {
	if f == FlagTesting || f == FlagStrict {
		return string([]byte{byte(f)})
	}
	return ""
}
func ParseKeyType(raw string) (KeyType, error) {
	switch raw {
	case "rsa":
		return KeyRSA, nil
	case "ed25519":
		return KeyEd25519, nil
	default:
		return KeyUnknown, fmt.Errorf("unknown DKIM key type")
	}
}
func (v *KeyType) UnmarshalText(b []byte) error {
	x, e := ParseKeyType(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func ParseHashAlgorithm(raw string) (HashAlgorithm, error) {
	switch raw {
	case "sha1":
		return HashSHA1, nil
	case "sha256":
		return HashSHA256, nil
	default:
		return 0, fmt.Errorf("unknown DKIM hash algorithm %q", raw)
	}
}
func (h HashAlgorithm) String() string {
	switch h {
	case HashSHA1:
		return "sha1"
	case HashSHA256:
		return "sha256"
	default:
		return ""
	}
}
func (v *HashAlgorithm) UnmarshalText(b []byte) error {
	x, e := ParseHashAlgorithm(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func (e Encoding) String() string {
	switch e {
	case EncodingSPKI:
		return "spki"
	case EncodingPKCS1:
		return "pkcs1"
	case EncodingRaw:
		return "raw"
	default:
		return ""
	}
}
func ParseEncoding(raw string) (Encoding, error) {
	switch raw {
	case "spki":
		return EncodingSPKI, nil
	case "pkcs1":
		return EncodingPKCS1, nil
	case "raw":
		return EncodingRaw, nil
	default:
		return EncodingUnset, fmt.Errorf("unknown DKIM key encoding")
	}
}
func (v *Encoding) UnmarshalText(b []byte) error {
	x, e := ParseEncoding(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func ParseFlag(raw string) (Flag, error) {
	switch raw {
	case "y":
		return FlagTesting, nil
	case "s":
		return FlagStrict, nil
	default:
		return 0, fmt.Errorf("unknown DKIM flag %q", raw)
	}
}
func (v *Flag) UnmarshalText(b []byte) error {
	x, e := ParseFlag(string(b))
	if e == nil {
		*v = x
	}
	return e
}
