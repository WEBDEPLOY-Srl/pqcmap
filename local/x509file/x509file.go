// SPDX-License-Identifier: Apache-2.0

// Package x509file classifies certificates and, as a fallback, private key
// files at rest. A certificate is classified from its public key. A private
// key block is decoded only as far as its PEM label, the ASN.1 algorithm
// identifier and, for RSA, the length of the modulus; no other key field is
// parsed or copied, and the caller clears the input buffer afterwards.
package x509file

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/bits"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqgrade/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/tlsprobe"
)

// PEM block labels; they are free-form wire data, compared as strings.
const (
	labelCertificate        = "CERTIFICATE"
	labelTrustedCertificate = "TRUSTED CERTIFICATE"
	labelPKCS8              = "PRIVATE KEY"
	labelRSA                = "RSA PRIVATE KEY"
	labelEC                 = "EC PRIVATE KEY"
	labelDSA                = "DSA PRIVATE KEY"
	labelEncrypted          = "ENCRYPTED PRIVATE KEY"
	labelOpenSSH            = "OPENSSH PRIVATE KEY"
)

const (
	maxCertificates = 16
	maxText         = 256
)

// Certificates is the classification input of a certificate file.
type Certificates struct {
	Leaf  *tlsprobe.Leaf
	Chain []string
	// HasKeyBlock reports a private key block next to the certificates; it
	// is ignored, never decoded.
	HasKeyBlock bool
	// Omitted counts certificate blocks past the cap of 16; they are not
	// parsed, so the chain grade is incomplete.
	Omitted int
}

// ErrNoCertificate means the data holds no parseable certificate.
var ErrNoCertificate = errors.New("no certificate")

// ParseCertificates reads PEM certificates, or one DER certificate when the
// data is not PEM. The first certificate is the leaf; the key algorithms of
// the others form the chain. Private key blocks are noted but not decoded.
// Certificate blocks past the first 16 are counted in Omitted, not parsed.
// x509.ParseCertificate keeps references into its input (Raw), so each
// certificate is described before its decoded block is cleared.
func ParseCertificates(data []byte) (Certificates, error) {
	var out Certificates
	parsed := 0
	add := func(c *x509.Certificate) {
		if parsed == 0 {
			out.Leaf = describeLeaf(c)
		} else {
			out.Chain = append(out.Chain, KeyAlgorithm(c.PublicKey))
		}
		parsed++
	}
	rest := data
	sawPEM := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true
		switch block.Type {
		case labelCertificate, labelTrustedCertificate:
			if parsed >= maxCertificates {
				out.Omitted++
				break
			}
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				add(c)
			}
		default:
			if strings.HasSuffix(block.Type, labelPKCS8) {
				out.HasKeyBlock = true
			}
		}
		clear(block.Bytes)
	}
	if !sawPEM {
		if c, err := x509.ParseCertificate(data); err == nil {
			add(c)
		}
	}
	if parsed == 0 {
		return out, ErrNoCertificate
	}
	return out, nil
}

// describeLeaf builds the leaf observation; it reads c.Raw, so it runs while
// the certificate's input is still intact.
func describeLeaf(c *x509.Certificate) *tlsprobe.Leaf {
	fingerprint := sha256.Sum256(c.Raw)
	return &tlsprobe.Leaf{
		Subject:            sanitize.Remote([]byte(c.Subject.String()), maxText),
		Issuer:             sanitize.Remote([]byte(c.Issuer.String()), maxText),
		KeyAlgorithm:       KeyAlgorithm(c.PublicKey),
		SignatureAlgorithm: c.SignatureAlgorithm.String(),
		NotAfter:           c.NotAfter,
		SHA256:             fmt.Sprintf("%x", fingerprint),
	}
}

// KeyAlgorithm names a public key the way the TLS probe does, so the
// tls.certificate check classifies files and handshakes identically.
func KeyAlgorithm(pub any) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	case *dsa.PublicKey:
		return "DSA"
	case *mldsa.PublicKey:
		return k.Parameters().String()
	default:
		return fmt.Sprintf("%T", pub)
	}
}

// PEMBlocks reports whether data holds a certificate block and whether it
// holds a private key block, without decoding either.
func PEMBlocks(data []byte) (certificate, privateKey bool) {
	rest := data
	for i := 0; i < maxCertificates*2; i++ {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch {
		case block.Type == labelCertificate || block.Type == labelTrustedCertificate:
			certificate = true
		case strings.HasSuffix(block.Type, labelPKCS8):
			privateKey = true
		}
		clear(block.Bytes)
	}
	return certificate, privateKey
}

// Object identifiers of the key algorithms the fallback recognises.
var (
	oidRSA       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAPSS    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidEC        = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidDSA       = asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}
	oidEd25519   = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidMLDSA44   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
	oidCurveP256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidCurveP384 = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidCurveP521 = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
)

// ErrUnsupportedKey means the key's algorithm cannot be read: an encrypted
// or OpenSSH-format key, or an unknown algorithm.
var ErrUnsupportedKey = errors.New("private key algorithm not readable")

// pkcs8 aliases its fields into the input; RawValue never copies.
type pkcs8 struct {
	Version    int
	Algorithm  algorithmIdentifier
	PrivateKey asn1.RawValue
}

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// rsaPrefix reads only the version and the modulus of an RSAPrivateKey.
type rsaPrefix struct {
	Version int
	Modulus asn1.RawValue
}

// ecPrefix reads the version and the curve of a SEC 1 ECPrivateKey; the
// private scalar stays an aliased RawValue.
type ecPrefix struct {
	Version    int
	PrivateKey asn1.RawValue
	Curve      asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
}

// PrivateKeyAlgorithm returns the key algorithm name of the first private
// key block, decoding only its algorithm identifier and, for RSA, the
// modulus length. label is the PEM label of that block.
func PrivateKeyAlgorithm(data []byte) (algorithm, label string, err error) {
	rest := data
	for i := 0; i < maxCertificates*2; i++ {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if !strings.HasSuffix(block.Type, labelPKCS8) {
			clear(block.Bytes)
			continue
		}
		label = block.Type
		algorithm, err = keyBlockAlgorithm(block)
		clear(block.Bytes)
		return algorithm, label, err
	}
	return "", "", ErrUnsupportedKey
}

func keyBlockAlgorithm(block *pem.Block) (string, error) {
	switch block.Type {
	case labelPKCS8:
		var k pkcs8
		if _, err := asn1.Unmarshal(block.Bytes, &k); err != nil {
			return "", ErrUnsupportedKey
		}
		return pkcs8Algorithm(k)
	case labelRSA:
		return rsaAlgorithm(block.Bytes)
	case labelEC:
		var k ecPrefix
		if _, err := asn1.Unmarshal(block.Bytes, &k); err != nil {
			return "", ErrUnsupportedKey
		}
		return curveName(k.Curve)
	case labelDSA:
		return "DSA", nil
	case labelEncrypted, labelOpenSSH:
		return "", ErrUnsupportedKey
	}
	return "", ErrUnsupportedKey
}

func pkcs8Algorithm(k pkcs8) (string, error) {
	oid := k.Algorithm.Algorithm
	switch {
	case oid.Equal(oidRSA), oid.Equal(oidRSAPSS):
		if k.PrivateKey.Tag != asn1.TagOctetString {
			return "", ErrUnsupportedKey
		}
		return rsaAlgorithm(k.PrivateKey.Bytes)
	case oid.Equal(oidEC):
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(k.Algorithm.Parameters.FullBytes, &curve); err != nil {
			return "", ErrUnsupportedKey
		}
		return curveName(curve)
	case oid.Equal(oidEd25519):
		return "Ed25519", nil
	case oid.Equal(oidDSA):
		return "DSA", nil
	case oid.Equal(oidMLDSA44):
		return mldsa.MLDSA44().String(), nil
	case oid.Equal(oidMLDSA65):
		return mldsa.MLDSA65().String(), nil
	case oid.Equal(oidMLDSA87):
		return mldsa.MLDSA87().String(), nil
	}
	return "", ErrUnsupportedKey
}

func rsaAlgorithm(der []byte) (string, error) {
	var k rsaPrefix
	if _, err := asn1.Unmarshal(der, &k); err != nil || k.Modulus.Tag != asn1.TagInteger {
		return "", ErrUnsupportedKey
	}
	n := k.Modulus.Bytes
	for len(n) > 0 && n[0] == 0 {
		n = n[1:]
	}
	if len(n) == 0 {
		return "", ErrUnsupportedKey
	}
	return fmt.Sprintf("RSA-%d", (len(n)-1)*8+bits.Len8(n[0])), nil
}

func curveName(oid asn1.ObjectIdentifier) (string, error) {
	switch {
	case oid.Equal(oidCurveP256):
		return "ECDSA P-256", nil
	case oid.Equal(oidCurveP384):
		return "ECDSA P-384", nil
	case oid.Equal(oidCurveP521):
		return "ECDSA P-521", nil
	}
	return "", ErrUnsupportedKey
}

// Clear overwrites a buffer that held file content.
func Clear(b []byte) { clear(b) }
