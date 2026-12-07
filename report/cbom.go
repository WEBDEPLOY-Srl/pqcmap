// SPDX-License-Identifier: Apache-2.0

package report

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
)

type cbom struct {
	BOMFormat    BOMFormat        `json:"bomFormat"`
	SpecVersion  SpecVersion      `json:"specVersion"`
	SerialNumber string           `json:"serialNumber"`
	Version      int              `json:"version"`
	Metadata     cbomMetadata     `json:"metadata"`
	Components   []cbomComponent  `json:"components"`
	Dependencies []cbomDependency `json:"dependencies"`
}
type cbomMetadata struct {
	Tools cbomTools `json:"tools"`
}
type cbomTools struct {
	Components []cbomComponent `json:"components"`
}
type cbomComponent struct {
	Type             ComponentType          `json:"type"`
	Name             string                 `json:"name"`
	Version          string                 `json:"version,omitempty"`
	BOMRef           string                 `json:"bom-ref,omitempty"`
	Evidence         *cbomComponentEvidence `json:"evidence,omitempty"`
	Properties       []cbomProperty         `json:"properties,omitempty"`
	CryptoProperties *cbomCryptoProperties  `json:"cryptoProperties,omitempty"`
}
type cbomPropertyName string
type cbomPropertyValue string
type cbomProtocolName string

const cbomProtocolNameWireGuard cbomProtocolName = "WireGuard"

type cbomProperty struct {
	Name  cbomPropertyName  `json:"name"`
	Value cbomPropertyValue `json:"value"`
}
type cbomComponentEvidence struct {
	Occurrences []cbomOccurrence `json:"occurrences,omitempty"`
}
type cbomOccurrence struct {
	Location string `json:"location"`
}
type cbomCryptoProperties struct {
	AssetType       AssetType                  `json:"assetType"`
	OID             string                     `json:"oid,omitempty"`
	Algorithm       *cbomAlgorithm             `json:"algorithmProperties,omitempty"`
	Certificate     *cbomCertificate           `json:"certificateProperties,omitempty"`
	Protocol        *cbomProtocol              `json:"protocolProperties,omitempty"`
	RelatedMaterial *cbomRelatedCryptoMaterial `json:"relatedCryptoMaterialProperties,omitempty"`
}
type cbomRelatedCryptoMaterial struct {
	Type         RelatedCryptoMaterialType `json:"type"`
	AlgorithmRef string                    `json:"algorithmRef,omitempty"`
	Size         *int                      `json:"size,omitempty"`
}
type cbomAlgorithm struct {
	Primitive                Primitive `json:"primitive"`
	ParameterSetIdentifier   string    `json:"parameterSetIdentifier,omitempty"`
	Curve                    cbomCurve `json:"curve,omitempty"`
	NISTQuantumSecurityLevel *int      `json:"nistQuantumSecurityLevel,omitempty"`
}
type cbomCertificate struct {
	SubjectName           string            `json:"subjectName,omitempty"`
	IssuerName            string            `json:"issuerName,omitempty"`
	NotValidAfter         string            `json:"notValidAfter,omitempty"`
	CertificateFormat     CertificateFormat `json:"certificateFormat"`
	SubjectPublicKeyRef   string            `json:"subjectPublicKeyRef,omitempty"`
	SignatureAlgorithmRef string            `json:"signatureAlgorithmRef,omitempty"`
}
type cbomProtocol struct {
	Type         ProtocolType        `json:"type"`
	Version      cbomProtocolVersion `json:"version,omitempty"`
	CipherSuites []cbomCipherSuite   `json:"cipherSuites,omitempty"`
	CryptoRefs   []string            `json:"cryptoRefArray,omitempty"`
}
type cbomCipherSuite struct {
	Name string `json:"name,omitempty"`
}
type cbomDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type cbomAlgorithmName string

const (
	cbomAlgorithmMLKEM512                    cbomAlgorithmName = "ML-KEM-512"
	cbomAlgorithmMLKEM768                    cbomAlgorithmName = "ML-KEM-768"
	cbomAlgorithmMLKEM1024                   cbomAlgorithmName = "ML-KEM-1024"
	cbomAlgorithmMLDSA44                     cbomAlgorithmName = "ML-DSA-44"
	cbomAlgorithmMLDSA65                     cbomAlgorithmName = "ML-DSA-65"
	cbomAlgorithmMLDSA87                     cbomAlgorithmName = "ML-DSA-87"
	cbomAlgorithmX25519                      cbomAlgorithmName = "X25519"
	cbomAlgorithmECDHP256                    cbomAlgorithmName = "ECDH P-256"
	cbomAlgorithmECDHP384                    cbomAlgorithmName = "ECDH P-384"
	cbomAlgorithmECDHP521                    cbomAlgorithmName = "ECDH P-521"
	cbomAlgorithmECDSAP256                   cbomAlgorithmName = "ECDSA P-256"
	cbomAlgorithmECDSAP384                   cbomAlgorithmName = "ECDSA P-384"
	cbomAlgorithmECDSAP521                   cbomAlgorithmName = "ECDSA P-521"
	cbomAlgorithmECDSAWithSHA256             cbomAlgorithmName = "ECDSA with SHA-256"
	cbomAlgorithmECDSAWithSHA384             cbomAlgorithmName = "ECDSA with SHA-384"
	cbomAlgorithmECDSAWithSHA512             cbomAlgorithmName = "ECDSA with SHA-512"
	cbomAlgorithmRSA                         cbomAlgorithmName = "RSA"
	cbomAlgorithmRSAWithSHA256               cbomAlgorithmName = "RSA with SHA-256"
	cbomAlgorithmRSAWithSHA384               cbomAlgorithmName = "RSA with SHA-384"
	cbomAlgorithmRSAWithSHA512               cbomAlgorithmName = "RSA with SHA-512"
	cbomAlgorithmEd25519                     cbomAlgorithmName = "Ed25519"
	cbomAlgorithmSKSSHED25519                cbomAlgorithmName = "sk-ssh-ed25519@openssh.com"
	cbomAlgorithmSKECDSAP256                 cbomAlgorithmName = "sk-ecdsa-sha2-nistp256@openssh.com"
	cbomAlgorithmTLSX25519MLKEM768           cbomAlgorithmName = "X25519MLKEM768"
	cbomAlgorithmTLSP256MLKEM768             cbomAlgorithmName = "SecP256r1MLKEM768"
	cbomAlgorithmTLSP384MLKEM1024            cbomAlgorithmName = "SecP384r1MLKEM1024"
	cbomAlgorithmSSHMLKEM768X25519           cbomAlgorithmName = "mlkem768x25519-sha256"
	cbomAlgorithmSSHMLKEM768P256             cbomAlgorithmName = "mlkem768nistp256-sha256"
	cbomAlgorithmSSHSNTRUPX25519             cbomAlgorithmName = "sntrup761x25519-sha512"
	cbomAlgorithmSSHMLDSA44Ed25519           cbomAlgorithmName = "ssh-mldsa44-ed25519"
	cbomAlgorithmSntrup761                   cbomAlgorithmName = "sntrup761"
	cbomAlgorithmDSA                         cbomAlgorithmName = "DSA"
	cbomAlgorithmChaCha20Poly1305            cbomAlgorithmName = "ChaCha20-Poly1305"
	cbomAlgorithmBLAKE2s                     cbomAlgorithmName = "BLAKE2s"
	cbomAlgorithmElGamal                     cbomAlgorithmName = "Elgamal"
	cbomAlgorithmRSAEncryption               cbomAlgorithmName = "RSA-E"
	cbomAlgorithmX448                        cbomAlgorithmName = "X448"
	cbomAlgorithmEd448                       cbomAlgorithmName = "Ed448"
	cbomAlgorithmECDHBrainpoolP384           cbomAlgorithmName = "ECDH brainpoolP384r1"
	cbomAlgorithmECDHBrainpoolP512           cbomAlgorithmName = "ECDH brainpoolP512r1"
	cbomAlgorithmGnuPGMLKEM768X25519         cbomAlgorithmName = "ML-KEM-768+X25519"
	cbomAlgorithmGnuPGMLKEM768X448           cbomAlgorithmName = "ML-KEM-768+X448"
	cbomAlgorithmGnuPGMLKEM1024X448          cbomAlgorithmName = "ML-KEM-1024+X448"
	cbomAlgorithmGnuPGMLKEM1024X25519        cbomAlgorithmName = "ML-KEM-1024+X25519"
	cbomAlgorithmGnuPGMLKEM768P256           cbomAlgorithmName = "ML-KEM-768+ECDH P-256"
	cbomAlgorithmGnuPGMLKEM768P384           cbomAlgorithmName = "ML-KEM-768+ECDH P-384"
	cbomAlgorithmGnuPGMLKEM768P521           cbomAlgorithmName = "ML-KEM-768+ECDH P-521"
	cbomAlgorithmGnuPGMLKEM1024P256          cbomAlgorithmName = "ML-KEM-1024+ECDH P-256"
	cbomAlgorithmGnuPGMLKEM1024P384          cbomAlgorithmName = "ML-KEM-1024+ECDH P-384"
	cbomAlgorithmGnuPGMLKEM1024P521          cbomAlgorithmName = "ML-KEM-1024+ECDH P-521"
	cbomAlgorithmGnuPGMLKEM768BrainpoolP384  cbomAlgorithmName = "ML-KEM-768+ECDH brainpoolP384r1"
	cbomAlgorithmGnuPGMLKEM1024BrainpoolP512 cbomAlgorithmName = "ML-KEM-1024+ECDH brainpoolP512r1"
	cbomAlgorithmGnuPGMLDSA65Ed25519         cbomAlgorithmName = "ML-DSA-65+Ed25519"
	cbomAlgorithmGnuPGMLDSA87Ed448           cbomAlgorithmName = "ML-DSA-87+Ed448"
	cbomAlgorithmSSHMLKEM1024P384            cbomAlgorithmName = "mlkem1024nistp384-sha384"
	cbomAlgorithmDHGroup1                    cbomAlgorithmName = "DH group1"
	cbomAlgorithmDHGroup14                   cbomAlgorithmName = "DH group14"
	cbomAlgorithmDHGroup15                   cbomAlgorithmName = "DH group15"
	cbomAlgorithmDHGroup16                   cbomAlgorithmName = "DH group16"
	cbomAlgorithmDHGroup17                   cbomAlgorithmName = "DH group17"
	cbomAlgorithmDHGroup18                   cbomAlgorithmName = "DH group18"
	cbomAlgorithmDHGroupExchange             cbomAlgorithmName = "DH group-exchange"
)

type cbomAlgorithmSpec struct {
	name         cbomAlgorithmName
	primitive    Primitive
	parameter    string
	curve        cbomCurve
	oid          string
	keySize      int
	nistLevel    int
	hasNISTLevel bool
	parts        []cbomAlgorithmName
}

func cbomSpec(name cbomAlgorithmName, primitive Primitive, parameter string, curve cbomCurve, oid string, level int, known bool, parts ...cbomAlgorithmName) cbomAlgorithmSpec {
	return cbomAlgorithmSpec{name: name, primitive: primitive, parameter: parameter, curve: curve, oid: oid, nistLevel: level, hasNISTLevel: known, parts: parts}
}

var cbomAlgorithms = map[cbomAlgorithmName]cbomAlgorithmSpec{
	cbomAlgorithmMLKEM512:                    cbomSpec(cbomAlgorithmMLKEM512, PrimitiveKEM, string(cbomAlgorithmMLKEM512), cbomCurveUnset, "2.16.840.1.101.3.4.4.1", 1, true),
	cbomAlgorithmMLKEM768:                    cbomSpec(cbomAlgorithmMLKEM768, PrimitiveKEM, string(cbomAlgorithmMLKEM768), cbomCurveUnset, "2.16.840.1.101.3.4.4.2", 3, true),
	cbomAlgorithmMLKEM1024:                   cbomSpec(cbomAlgorithmMLKEM1024, PrimitiveKEM, string(cbomAlgorithmMLKEM1024), cbomCurveUnset, "2.16.840.1.101.3.4.4.3", 5, true),
	cbomAlgorithmMLDSA44:                     cbomSpec(cbomAlgorithmMLDSA44, PrimitiveSignature, string(cbomAlgorithmMLDSA44), cbomCurveUnset, "2.16.840.1.101.3.4.3.17", 2, true),
	cbomAlgorithmMLDSA65:                     cbomSpec(cbomAlgorithmMLDSA65, PrimitiveSignature, string(cbomAlgorithmMLDSA65), cbomCurveUnset, "2.16.840.1.101.3.4.3.18", 3, true),
	cbomAlgorithmMLDSA87:                     cbomSpec(cbomAlgorithmMLDSA87, PrimitiveSignature, string(cbomAlgorithmMLDSA87), cbomCurveUnset, "2.16.840.1.101.3.4.3.19", 5, true),
	cbomAlgorithmX25519:                      cbomSpec(cbomAlgorithmX25519, PrimitiveKeyAgree, "", cbomCurveOtherCurve25519, "1.3.101.110", 0, true),
	cbomAlgorithmECDHP256:                    cbomSpec(cbomAlgorithmECDHP256, PrimitiveKeyAgree, "", cbomCurveNISTP256, "1.3.132.1.12", 0, true),
	cbomAlgorithmECDHP384:                    cbomSpec(cbomAlgorithmECDHP384, PrimitiveKeyAgree, "", cbomCurveNISTP384, "1.3.132.1.12", 0, true),
	cbomAlgorithmECDHP521:                    cbomSpec(cbomAlgorithmECDHP521, PrimitiveKeyAgree, "", cbomCurveNISTP521, "1.3.132.1.12", 0, true),
	cbomAlgorithmECDSAP256:                   cbomSpec(cbomAlgorithmECDSAP256, PrimitiveSignature, "", cbomCurveNISTP256, "", 0, true),
	cbomAlgorithmECDSAP384:                   cbomSpec(cbomAlgorithmECDSAP384, PrimitiveSignature, "", cbomCurveNISTP384, "", 0, true),
	cbomAlgorithmECDSAP521:                   cbomSpec(cbomAlgorithmECDSAP521, PrimitiveSignature, "", cbomCurveNISTP521, "", 0, true),
	cbomAlgorithmECDSAWithSHA256:             cbomSpec(cbomAlgorithmECDSAWithSHA256, PrimitiveSignature, "", cbomCurveUnset, "1.2.840.10045.4.3.2", 0, true),
	cbomAlgorithmECDSAWithSHA384:             cbomSpec(cbomAlgorithmECDSAWithSHA384, PrimitiveSignature, "", cbomCurveUnset, "1.2.840.10045.4.3.3", 0, true),
	cbomAlgorithmECDSAWithSHA512:             cbomSpec(cbomAlgorithmECDSAWithSHA512, PrimitiveSignature, "", cbomCurveUnset, "1.2.840.10045.4.3.4", 0, true),
	cbomAlgorithmRSA:                         cbomSpec(cbomAlgorithmRSA, PrimitiveSignature, "", cbomCurveUnset, "1.2.840.113549.1.1.1", 0, true),
	cbomAlgorithmRSAWithSHA256:               cbomSpec(cbomAlgorithmRSAWithSHA256, PrimitiveSignature, "", cbomCurveUnset, "1.2.840.113549.1.1.11", 0, true),
	cbomAlgorithmRSAWithSHA384:               cbomSpec(cbomAlgorithmRSAWithSHA384, PrimitiveSignature, "", cbomCurveUnset, "1.2.840.113549.1.1.12", 0, true),
	cbomAlgorithmRSAWithSHA512:               cbomSpec(cbomAlgorithmRSAWithSHA512, PrimitiveSignature, "", cbomCurveUnset, "1.2.840.113549.1.1.13", 0, true),
	cbomAlgorithmEd25519:                     cbomSpec(cbomAlgorithmEd25519, PrimitiveSignature, "", cbomCurveOtherEd25519, "1.3.101.112", 0, true),
	cbomAlgorithmSKSSHED25519:                cbomSpec(cbomAlgorithmSKSSHED25519, PrimitiveSignature, "", cbomCurveOtherEd25519, "1.3.101.112", 0, true),
	cbomAlgorithmSKECDSAP256:                 cbomSpec(cbomAlgorithmSKECDSAP256, PrimitiveSignature, "", cbomCurveNISTP256, "", 0, true),
	cbomAlgorithmTLSX25519MLKEM768:           cbomSpec(cbomAlgorithmTLSX25519MLKEM768, PrimitiveCombiner, string(cbomAlgorithmTLSX25519MLKEM768), cbomCurveOtherCurve25519, "", 3, true, cbomAlgorithmX25519, cbomAlgorithmMLKEM768),
	cbomAlgorithmTLSP256MLKEM768:             cbomSpec(cbomAlgorithmTLSP256MLKEM768, PrimitiveCombiner, string(cbomAlgorithmTLSP256MLKEM768), cbomCurveNISTP256, "", 3, true, cbomAlgorithmECDHP256, cbomAlgorithmMLKEM768),
	cbomAlgorithmTLSP384MLKEM1024:            cbomSpec(cbomAlgorithmTLSP384MLKEM1024, PrimitiveCombiner, string(cbomAlgorithmTLSP384MLKEM1024), cbomCurveNISTP384, "", 5, true, cbomAlgorithmECDHP384, cbomAlgorithmMLKEM1024),
	cbomAlgorithmSSHMLKEM768X25519:           cbomSpec(cbomAlgorithmSSHMLKEM768X25519, PrimitiveCombiner, string(cbomAlgorithmSSHMLKEM768X25519), cbomCurveOtherCurve25519, "", 3, true, cbomAlgorithmX25519, cbomAlgorithmMLKEM768),
	cbomAlgorithmSSHMLKEM768P256:             cbomSpec(cbomAlgorithmSSHMLKEM768P256, PrimitiveCombiner, string(cbomAlgorithmSSHMLKEM768P256), cbomCurveNISTP256, "", 3, true, cbomAlgorithmECDHP256, cbomAlgorithmMLKEM768),
	cbomAlgorithmSSHSNTRUPX25519:             cbomSpec(cbomAlgorithmSSHSNTRUPX25519, PrimitiveCombiner, string(cbomAlgorithmSSHSNTRUPX25519), cbomCurveOtherCurve25519, "", 0, false, cbomAlgorithmSntrup761, cbomAlgorithmX25519),
	cbomAlgorithmSSHMLDSA44Ed25519:           cbomSpec(cbomAlgorithmSSHMLDSA44Ed25519, PrimitiveCombiner, string(cbomAlgorithmSSHMLDSA44Ed25519), cbomCurveOtherEd25519, "", 2, true, cbomAlgorithmMLDSA44, cbomAlgorithmEd25519),
	cbomAlgorithmSntrup761:                   cbomSpec(cbomAlgorithmSntrup761, PrimitiveKEM, string(cbomAlgorithmSntrup761), cbomCurveUnset, "", 0, false),
	cbomAlgorithmDSA:                         cbomSpec(cbomAlgorithmDSA, PrimitiveSignature, "", cbomCurveUnset, "", 0, true),
	cbomAlgorithmChaCha20Poly1305:            cbomSpec(cbomAlgorithmChaCha20Poly1305, PrimitiveAE, "", cbomCurveUnset, "", 0, false),
	cbomAlgorithmBLAKE2s:                     cbomSpec(cbomAlgorithmBLAKE2s, PrimitiveHash, "", cbomCurveUnset, "", 0, false),
	cbomAlgorithmElGamal:                     cbomSpec(cbomAlgorithmElGamal, PrimitivePKE, "", cbomCurveUnset, "", 0, false),
	cbomAlgorithmRSAEncryption:               cbomSpec(cbomAlgorithmRSAEncryption, PrimitivePKE, "", cbomCurveUnset, "1.2.840.113549.1.1.1", 0, false),
	cbomAlgorithmX448:                        cbomSpec(cbomAlgorithmX448, PrimitiveKeyAgree, "", cbomCurveOtherCurve448, "1.3.101.111", 0, true),
	cbomAlgorithmEd448:                       cbomSpec(cbomAlgorithmEd448, PrimitiveSignature, "", cbomCurveOtherEd448, "1.3.101.113", 0, true),
	cbomAlgorithmECDHBrainpoolP384:           cbomSpec(cbomAlgorithmECDHBrainpoolP384, PrimitiveKeyAgree, "", cbomCurveOtherBrainpoolP384, "1.3.132.1.12", 0, true),
	cbomAlgorithmECDHBrainpoolP512:           cbomSpec(cbomAlgorithmECDHBrainpoolP512, PrimitiveKeyAgree, "", cbomCurveOtherBrainpoolP512, "1.3.132.1.12", 0, true),
	cbomAlgorithmGnuPGMLKEM768X25519:         cbomSpec(cbomAlgorithmGnuPGMLKEM768X25519, PrimitiveCombiner, string(cbomAlgorithmGnuPGMLKEM768X25519), cbomCurveOtherCurve25519, "", 0, false, cbomAlgorithmMLKEM768, cbomAlgorithmX25519),
	cbomAlgorithmGnuPGMLKEM768X448:           cbomSpec(cbomAlgorithmGnuPGMLKEM768X448, PrimitiveCombiner, string(cbomAlgorithmGnuPGMLKEM768X448), cbomCurveOtherCurve448, "", 0, false, cbomAlgorithmMLKEM768, cbomAlgorithmX448),
	cbomAlgorithmGnuPGMLKEM1024X448:          cbomSpec(cbomAlgorithmGnuPGMLKEM1024X448, PrimitiveCombiner, string(cbomAlgorithmGnuPGMLKEM1024X448), cbomCurveOtherCurve448, "", 0, false, cbomAlgorithmMLKEM1024, cbomAlgorithmX448),
	cbomAlgorithmGnuPGMLKEM1024X25519:        cbomSpec(cbomAlgorithmGnuPGMLKEM1024X25519, PrimitiveCombiner, string(cbomAlgorithmGnuPGMLKEM1024X25519), cbomCurveOtherCurve25519, "", 0, false, cbomAlgorithmMLKEM1024, cbomAlgorithmX25519),
	cbomAlgorithmGnuPGMLKEM768P256:           cbomSpec(cbomAlgorithmGnuPGMLKEM768P256, PrimitiveCombiner, string(cbomAlgorithmGnuPGMLKEM768P256), cbomCurveNISTP256, "", 0, false, cbomAlgorithmMLKEM768, cbomAlgorithmECDHP256),
	cbomAlgorithmGnuPGMLKEM768P384:           cbomSpec(cbomAlgorithmGnuPGMLKEM768P384, PrimitiveCombiner, string(cbomAlgorithmGnuPGMLKEM768P384), cbomCurveNISTP384, "", 0, false, cbomAlgorithmMLKEM768, cbomAlgorithmECDHP384),
	cbomAlgorithmGnuPGMLKEM768P521:           cbomSpec(cbomAlgorithmGnuPGMLKEM768P521, PrimitiveCombiner, string(cbomAlgorithmGnuPGMLKEM768P521), cbomCurveNISTP521, "", 0, false, cbomAlgorithmMLKEM768, cbomAlgorithmECDHP521),
	cbomAlgorithmGnuPGMLKEM1024P256:          cbomSpec(cbomAlgorithmGnuPGMLKEM1024P256, PrimitiveCombiner, string(cbomAlgorithmGnuPGMLKEM1024P256), cbomCurveNISTP256, "", 0, false, cbomAlgorithmMLKEM1024, cbomAlgorithmECDHP256),
	cbomAlgorithmGnuPGMLKEM1024P384:          cbomSpec(cbomAlgorithmGnuPGMLKEM1024P384, PrimitiveCombiner, string(cbomAlgorithmGnuPGMLKEM1024P384), cbomCurveNISTP384, "", 0, false, cbomAlgorithmMLKEM1024, cbomAlgorithmECDHP384),
	cbomAlgorithmGnuPGMLKEM1024P521:          cbomSpec(cbomAlgorithmGnuPGMLKEM1024P521, PrimitiveCombiner, string(cbomAlgorithmGnuPGMLKEM1024P521), cbomCurveNISTP521, "", 0, false, cbomAlgorithmMLKEM1024, cbomAlgorithmECDHP521),
	cbomAlgorithmGnuPGMLKEM768BrainpoolP384:  cbomSpec(cbomAlgorithmGnuPGMLKEM768BrainpoolP384, PrimitiveCombiner, string(cbomAlgorithmGnuPGMLKEM768BrainpoolP384), cbomCurveOtherBrainpoolP384, "", 0, false, cbomAlgorithmMLKEM768, cbomAlgorithmECDHBrainpoolP384),
	cbomAlgorithmGnuPGMLKEM1024BrainpoolP512: cbomSpec(cbomAlgorithmGnuPGMLKEM1024BrainpoolP512, PrimitiveCombiner, string(cbomAlgorithmGnuPGMLKEM1024BrainpoolP512), cbomCurveOtherBrainpoolP512, "", 0, false, cbomAlgorithmMLKEM1024, cbomAlgorithmECDHBrainpoolP512),
	cbomAlgorithmGnuPGMLDSA65Ed25519:         cbomSpec(cbomAlgorithmGnuPGMLDSA65Ed25519, PrimitiveCombiner, string(cbomAlgorithmGnuPGMLDSA65Ed25519), cbomCurveOtherEd25519, "", 0, false, cbomAlgorithmMLDSA65, cbomAlgorithmEd25519),
	cbomAlgorithmGnuPGMLDSA87Ed448:           cbomSpec(cbomAlgorithmGnuPGMLDSA87Ed448, PrimitiveCombiner, string(cbomAlgorithmGnuPGMLDSA87Ed448), cbomCurveOtherEd448, "", 0, false, cbomAlgorithmMLDSA87, cbomAlgorithmEd448),
	cbomAlgorithmSSHMLKEM1024P384:            cbomSpec(cbomAlgorithmSSHMLKEM1024P384, PrimitiveCombiner, string(cbomAlgorithmSSHMLKEM1024P384), cbomCurveNISTP384, "", 5, true, cbomAlgorithmECDHP384, cbomAlgorithmMLKEM1024),
	cbomAlgorithmDHGroup1:                    cbomSpec(cbomAlgorithmDHGroup1, PrimitiveKeyAgree, string(cbomAlgorithmDHGroup1), cbomCurveUnset, "", 0, true),
	cbomAlgorithmDHGroup14:                   cbomSpec(cbomAlgorithmDHGroup14, PrimitiveKeyAgree, string(cbomAlgorithmDHGroup14), cbomCurveUnset, "", 0, true),
	cbomAlgorithmDHGroup15:                   cbomSpec(cbomAlgorithmDHGroup15, PrimitiveKeyAgree, string(cbomAlgorithmDHGroup15), cbomCurveUnset, "", 0, true),
	cbomAlgorithmDHGroup16:                   cbomSpec(cbomAlgorithmDHGroup16, PrimitiveKeyAgree, string(cbomAlgorithmDHGroup16), cbomCurveUnset, "", 0, true),
	cbomAlgorithmDHGroup17:                   cbomSpec(cbomAlgorithmDHGroup17, PrimitiveKeyAgree, string(cbomAlgorithmDHGroup17), cbomCurveUnset, "", 0, true),
	cbomAlgorithmDHGroup18:                   cbomSpec(cbomAlgorithmDHGroup18, PrimitiveKeyAgree, string(cbomAlgorithmDHGroup18), cbomCurveUnset, "", 0, true),
	cbomAlgorithmDHGroupExchange:             cbomSpec(cbomAlgorithmDHGroupExchange, PrimitiveKeyAgree, string(cbomAlgorithmDHGroupExchange), cbomCurveUnset, "", 0, true),
}

var cbomAlgorithmAliases = map[string]cbomAlgorithmName{
	"mlkem512": cbomAlgorithmMLKEM512, "ml-kem-512": cbomAlgorithmMLKEM512,
	"mlkem768": cbomAlgorithmMLKEM768, "ml-kem-768": cbomAlgorithmMLKEM768,
	"mlkem1024": cbomAlgorithmMLKEM1024, "ml-kem-1024": cbomAlgorithmMLKEM1024,
	"ml-dsa-44": cbomAlgorithmMLDSA44, "ml-dsa-65": cbomAlgorithmMLDSA65, "ml-dsa-87": cbomAlgorithmMLDSA87,
	"x25519": cbomAlgorithmX25519, "curve25519-sha256": cbomAlgorithmX25519, "curve25519-sha256@libssh.org": cbomAlgorithmX25519,
	"x25519mlkem768": cbomAlgorithmTLSX25519MLKEM768, "secp256r1mlkem768": cbomAlgorithmTLSP256MLKEM768, "secp384r1mlkem1024": cbomAlgorithmTLSP384MLKEM1024,
	"mlkem768x25519-sha256": cbomAlgorithmSSHMLKEM768X25519, "mlkem768nistp256-sha256": cbomAlgorithmSSHMLKEM768P256,
	"sntrup761x25519-sha512": cbomAlgorithmSSHSNTRUPX25519, "sntrup761x25519-sha512@openssh.com": cbomAlgorithmSSHSNTRUPX25519,
	"ssh-mldsa44-ed25519": cbomAlgorithmSSHMLDSA44Ed25519,
	"ed25519":             cbomAlgorithmEd25519, "pureed25519": cbomAlgorithmEd25519, "ssh-ed25519": cbomAlgorithmEd25519, "ssh-ed25519-cert-v01@openssh.com": cbomAlgorithmEd25519, "sk-ssh-ed25519@openssh.com": cbomAlgorithmSKSSHED25519,
	"ecdsa-sha2-nistp256": cbomAlgorithmECDSAP256, "ecdsa-sha2-nistp384": cbomAlgorithmECDSAP384, "ecdsa-sha2-nistp521": cbomAlgorithmECDSAP521,
	"ecdsa-sha2-nistp256-cert-v01@openssh.com": cbomAlgorithmECDSAP256, "ecdsa-sha2-nistp384-cert-v01@openssh.com": cbomAlgorithmECDSAP384, "ecdsa-sha2-nistp521-cert-v01@openssh.com": cbomAlgorithmECDSAP521,
	"sk-ecdsa-sha2-nistp256@openssh.com":                   cbomAlgorithmSKECDSAP256,
	"sk-ecdsa-sha2-nistp256":                               cbomAlgorithmSKECDSAP256,
	"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com":          cbomAlgorithmSKECDSAP256,
	"webauthn-sk-ecdsa-sha2-nistp256@openssh.com":          cbomAlgorithmSKECDSAP256,
	"webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com": cbomAlgorithmSKECDSAP256,
	"sk-ssh-ed25519":                                       cbomAlgorithmSKSSHED25519,
	"sk-ssh-ed25519-cert-v01@openssh.com":                  cbomAlgorithmSKSSHED25519,
	"webauthn-sk-ssh-ed25519@openssh.com":                  cbomAlgorithmSKSSHED25519,
	"webauthn-sk-ssh-ed25519-cert-v01@openssh.com":         cbomAlgorithmSKSSHED25519,
	"mlkem1024nistp384-sha384":                             cbomAlgorithmSSHMLKEM1024P384,
	"rsa-sha2-256":                                         cbomAlgorithmRSA, "rsa-sha2-512": cbomAlgorithmRSA, "ssh-rsa": cbomAlgorithmRSA,
	"rsa-sha2-256-cert-v01@openssh.com": cbomAlgorithmRSA, "rsa-sha2-512-cert-v01@openssh.com": cbomAlgorithmRSA,
	"ssh-rsa-cert-v01@openssh.com": cbomAlgorithmRSA,
	"ssh-dss":                      cbomAlgorithmDSA, "ssh-dss-cert-v01@openssh.com": cbomAlgorithmDSA, "dsa": cbomAlgorithmDSA,
	"elgamal":     cbomAlgorithmElGamal,
	"ecdsa p-256": cbomAlgorithmECDSAP256, "ecdsa p-384": cbomAlgorithmECDSAP384, "ecdsa p-521": cbomAlgorithmECDSAP521,
	"ecdh p-256": cbomAlgorithmECDHP256, "ecdh p-384": cbomAlgorithmECDHP384, "ecdh p-521": cbomAlgorithmECDHP521,
	"p-256": cbomAlgorithmECDHP256, "p-384": cbomAlgorithmECDHP384, "p-521": cbomAlgorithmECDHP521,
	"secp256r1": cbomAlgorithmECDHP256, "secp384r1": cbomAlgorithmECDHP384, "secp521r1": cbomAlgorithmECDHP521,
	"ecdh-sha2-nistp256": cbomAlgorithmECDHP256, "ecdh-sha2-nistp384": cbomAlgorithmECDHP384, "ecdh-sha2-nistp521": cbomAlgorithmECDHP521,
	"diffie-hellman-group1-sha1":  cbomAlgorithmDHGroup1,
	"diffie-hellman-group14-sha1": cbomAlgorithmDHGroup14, "diffie-hellman-group14-sha256": cbomAlgorithmDHGroup14,
	"diffie-hellman-group15-sha512": cbomAlgorithmDHGroup15, "diffie-hellman-group16-sha512": cbomAlgorithmDHGroup16,
	"diffie-hellman-group17-sha512": cbomAlgorithmDHGroup17, "diffie-hellman-group18-sha512": cbomAlgorithmDHGroup18,
	"diffie-hellman-group-exchange-sha1": cbomAlgorithmDHGroupExchange, "diffie-hellman-group-exchange-sha256": cbomAlgorithmDHGroupExchange,
}

var cbomSignatureAlgorithmAliases = map[string]cbomAlgorithmName{
	"ecdsa-sha256": cbomAlgorithmECDSAWithSHA256,
	"ecdsa-sha384": cbomAlgorithmECDSAWithSHA384,
	"ecdsa-sha512": cbomAlgorithmECDSAWithSHA512,
	"sha256-rsa":   cbomAlgorithmRSAWithSHA256,
	"sha384-rsa":   cbomAlgorithmRSAWithSHA384,
	"sha512-rsa":   cbomAlgorithmRSAWithSHA512,
	"pureed25519":  cbomAlgorithmEd25519,
	"p256":         cbomAlgorithmECDSAP256,
	"p384":         cbomAlgorithmECDSAP384,
	"p521":         cbomAlgorithmECDSAP521,
}

var rsaKeySize = regexp.MustCompile(`^rsa-?([0-9]{1,5})$`)

type tlsObservationData struct {
	Baseline tlsBaselineObservation `json:"baseline"`
	Probes   []tlsProbeObservation  `json:"probes"`
	TLS12    *tlsProbeObservation   `json:"tls12"`
	Leaf     *tlsLeafObservation    `json:"leaf"`
}
type tlsBaselineObservation struct {
	Result        tlsprobe.Result     `json:"result"`
	Version       cbomProtocolVersion `json:"version"`
	SelectedGroup string              `json:"selectedGroup"`
	CipherSuite   string              `json:"cipherSuite"`
}
type tlsProbeObservation struct {
	Offered       string          `json:"offered"`
	Result        tlsprobe.Result `json:"result"`
	SelectedGroup string          `json:"selectedGroup"`
}
type tlsLeafObservation struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	NotAfter           time.Time `json:"notAfter"`
	KeyAlgorithm       string    `json:"keyAlgorithm"`
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
}
type sshObservationData struct {
	Banner          string          `json:"banner"`
	KEXOffered      []string        `json:"kexOffered"`
	HostKeysOffered []string        `json:"hostKeysOffered"`
	CiphersOffered  []string        `json:"ciphersOffered"`
	ErrorCode       codes.ErrorCode `json:"errorCode"`
}
type cbomProtocolInstance struct {
	version    cbomProtocolVersion
	ciphers    []string
	negotiated []cbomAlgorithmSpec
	observed   []cbomAlgorithmSpec
	leaf       *tlsLeafObservation
}

// CBOM emits only completed TLS handshakes and parsed SSH KEXINIT observations.
func (r Report) CBOM(w io.Writer) error {
	var uuid [16]byte
	if _, err := rand.Read(uuid[:]); err != nil {
		return fmt.Errorf("generate CBOM serial number: %w", err)
	}
	uuid[6] = uuid[6]&0x0f | 0x40
	uuid[8] = uuid[8]&0x3f | 0x80
	uuidText := hex.EncodeToString(uuid[:])
	serial := fmt.Sprintf("urn:uuid:%s-%s-%s-%s-%s", uuidText[:8], uuidText[8:12], uuidText[12:16], uuidText[16:20], uuidText[20:])
	bom := cbom{BOMFormat: CBOMBOMFormat, SpecVersion: CBOMSpecVersion, SerialNumber: serial, Version: 1,
		Metadata:   cbomMetadata{Tools: cbomTools{Components: []cbomComponent{{Type: ComponentApplication, Name: string(r.Scanner.Name), Version: r.Scanner.Version}}}},
		Components: []cbomComponent{}, Dependencies: []cbomDependency{}}
	components := map[string]cbomComponent{}
	var dependencies []cbomDependency
	combinerDependencies := map[string][]string{}
	for targetIndex, target := range r.Targets {
		protocolType, protocolVersions := targetProtocolData(target)
		if protocolType == "" || len(protocolVersions) == 0 {
			continue
		}
		allAssets := map[string]cbomAlgorithmSpec{}
		var ensurePart func(cbomAlgorithmSpec)
		ensurePart = func(spec cbomAlgorithmSpec) {
			assetName := cbomAssetName(spec)
			ref := algorithmRef(assetName)
			if _, exists := components[ref]; !exists {
				level := (*int)(nil)
				if spec.hasNISTLevel {
					value := spec.nistLevel
					level = &value
				}
				components[ref] = cbomComponent{Type: ComponentCryptoAsset, Name: assetName, BOMRef: ref, CryptoProperties: &cbomCryptoProperties{AssetType: AssetAlgorithm, OID: spec.oid, Algorithm: &cbomAlgorithm{Primitive: spec.primitive, ParameterSetIdentifier: spec.parameter, Curve: spec.curve, NISTQuantumSecurityLevel: level}}}
			}
			allAssets[assetName] = spec
			for _, part := range spec.parts {
				if partSpec, ok := cbomAlgorithms[part]; ok {
					ensurePart(partSpec)
				}
			}
		}
		for _, instance := range protocolVersions {
			for _, spec := range append(append([]cbomAlgorithmSpec(nil), instance.negotiated...), instance.observed...) {
				ensurePart(spec)
			}
		}
		for versionIndex, instance := range protocolVersions {
			certRef := addCertificateAssets(components, &dependencies, target.ID, targetIndex, versionIndex, instance.leaf, ensurePart)
			protocolRef := fmt.Sprintf("protocol-%d-%d", targetIndex, versionIndex)
			name := fmt.Sprintf("%s %s", protocolType, instance.version)
			instanceRefs := make([]string, 0, len(instance.negotiated))
			for _, spec := range instance.negotiated {
				instanceRefs = append(instanceRefs, algorithmRef(cbomAssetName(spec)))
			}
			instanceRefs = uniqueSorted(instanceRefs)
			proto := &cbomProtocol{Type: protocolType, Version: instance.version, CryptoRefs: append([]string{}, instanceRefs...)}
			for _, cipher := range instance.ciphers {
				proto.CipherSuites = append(proto.CipherSuites, cbomCipherSuite{Name: cipher})
			}
			components[protocolRef] = cbomComponent{Type: ComponentCryptoAsset, Name: name, BOMRef: protocolRef, CryptoProperties: &cbomCryptoProperties{AssetType: AssetProtocol, Protocol: proto}}
			depends := append([]string(nil), instanceRefs...)
			for _, spec := range instance.observed {
				depends = append(depends, algorithmRef(cbomAssetName(spec)))
			}
			if certRef != "" {
				depends = append(depends, certRef)
			}
			dependencies = append(dependencies, cbomDependency{Ref: protocolRef, DependsOn: uniqueSorted(depends)})
		}
		for _, spec := range allAssets {
			if len(spec.parts) == 0 {
				continue
			}
			partRefs := []string{}
			for _, part := range spec.parts {
				if partSpec, ok := cbomAlgorithms[part]; ok {
					partRefs = append(partRefs, algorithmRef(cbomAssetName(partSpec)))
				}
			}
			combinerDependencies[algorithmRef(cbomAssetName(spec))] = uniqueSorted(partRefs)
		}
	}
	for ref, parts := range combinerDependencies {
		dependencies = append(dependencies, cbomDependency{Ref: ref, DependsOn: parts})
	}
	localComponents, localDependencies := collectLocalCrypto(r)
	for _, component := range localComponents {
		components[component.BOMRef] = mergeCBOMComponent(components[component.BOMRef], component)
	}
	dependencies = append(dependencies, localDependencies...)
	keys := make([]string, 0, len(components))
	for ref := range components {
		keys = append(keys, ref)
	}
	sort.Strings(keys)
	for _, ref := range keys {
		bom.Components = append(bom.Components, components[ref])
	}
	if dependencies == nil {
		dependencies = []cbomDependency{}
	}
	bom.Dependencies = canonicalDependencies(dependencies)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(bom)
}

func cbomAssetName(spec cbomAlgorithmSpec) string {
	if spec.name == cbomAlgorithmRSA && spec.parameter != "" {
		return string(spec.name) + "-" + spec.parameter
	}
	if spec.name == cbomAlgorithmRSAEncryption && spec.parameter != "" {
		return string(spec.name) + "-" + spec.parameter
	}
	return string(spec.name)
}

func addCertificateAssets(components map[string]cbomComponent, dependencies *[]cbomDependency, targetID string, targetIndex, versionIndex int, leaf *tlsLeafObservation, ensureAlgorithm func(cbomAlgorithmSpec)) string {
	if leaf == nil {
		return ""
	}
	publicKeyRef := ""
	certificateDependencies := []string{}
	if key, ok := cbomAlgorithmFor(leaf.KeyAlgorithm); ok {
		algorithmRefValue := algorithmRef(cbomAssetName(key))
		ensureAlgorithm(key)
		publicKeyRef = fmt.Sprintf("public-key-%d-%d", targetIndex, versionIndex)
		material := &cbomRelatedCryptoMaterial{Type: RelatedCryptoPublicKey, AlgorithmRef: algorithmRefValue}
		if key.keySize > 0 {
			size := key.keySize
			material.Size = &size
		}
		components[publicKeyRef] = cbomComponent{Type: ComponentCryptoAsset, Name: "public key " + targetID, BOMRef: publicKeyRef, CryptoProperties: &cbomCryptoProperties{AssetType: AssetRelatedCryptoMaterial, RelatedMaterial: material}}
		*dependencies = append(*dependencies, cbomDependency{Ref: publicKeyRef, DependsOn: []string{algorithmRefValue}})
		certificateDependencies = append(certificateDependencies, publicKeyRef)
	}
	signatureRef := ""
	if signature, ok := cbomSignatureAlgorithmFor(leaf.SignatureAlgorithm); ok {
		ensureAlgorithm(signature)
		signatureRef = algorithmRef(cbomAssetName(signature))
		certificateDependencies = append(certificateDependencies, signatureRef)
	}
	certificateRef := fmt.Sprintf("certificate-%d-%d", targetIndex, versionIndex)
	components[certificateRef] = cbomComponent{Type: ComponentCryptoAsset, Name: "X.509 certificate", BOMRef: certificateRef, CryptoProperties: &cbomCryptoProperties{AssetType: AssetCertificate, Certificate: &cbomCertificate{SubjectName: leaf.Subject, IssuerName: leaf.Issuer, NotValidAfter: leaf.NotAfter.UTC().Format("2006-01-02T15:04:05Z07:00"), CertificateFormat: CertificateX509, SubjectPublicKeyRef: publicKeyRef, SignatureAlgorithmRef: signatureRef}}}
	*dependencies = append(*dependencies, cbomDependency{Ref: certificateRef, DependsOn: uniqueSorted(certificateDependencies)})
	return certificateRef
}
func algorithmRef(name string) string { return "algorithm-" + stableRef(name) }
func stableRef(s string) string {
	var out strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			out.WriteRune(r)
		} else {
			out.WriteByte('-')
		}
	}
	return strings.Trim(out.String(), "-")
}
func stableTargetRef(rawID string) string {
	digest := sha256.Sum256([]byte(rawID))
	return stableRef(rawID) + "-" + hex.EncodeToString(digest[:4])
}
func uniqueSorted(values []string) []string {
	if values == nil {
		return []string{}
	}
	sort.Strings(values)
	out := values[:0]
	for _, value := range values {
		if len(out) == 0 || out[len(out)-1] != value {
			out = append(out, value)
		}
	}
	return out
}

func mergeCBOMComponent(existing, incoming cbomComponent) cbomComponent {
	if existing.BOMRef == "" {
		return incoming
	}
	if incoming.Evidence != nil {
		if existing.Evidence == nil {
			existing.Evidence = &cbomComponentEvidence{}
		}
		existing.Evidence.Occurrences = append(existing.Evidence.Occurrences, incoming.Evidence.Occurrences...)
		locations := make([]string, 0, len(existing.Evidence.Occurrences))
		for _, occurrence := range existing.Evidence.Occurrences {
			locations = append(locations, occurrence.Location)
		}
		locations = uniqueSorted(locations)
		existing.Evidence.Occurrences = make([]cbomOccurrence, 0, len(locations))
		for _, location := range locations {
			existing.Evidence.Occurrences = append(existing.Evidence.Occurrences, cbomOccurrence{Location: location})
		}
	}
	if len(incoming.Properties) > 0 {
		properties := map[string]cbomProperty{}
		for _, property := range append(existing.Properties, incoming.Properties...) {
			key := string(property.Name) + "\x00" + string(property.Value)
			properties[key] = property
		}
		keys := make([]string, 0, len(properties))
		for key := range properties {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		existing.Properties = make([]cbomProperty, 0, len(keys))
		for _, key := range keys {
			existing.Properties = append(existing.Properties, properties[key])
		}
	}
	return existing
}

func canonicalDependencies(values []cbomDependency) []cbomDependency {
	byRef := make(map[string][]string, len(values))
	for _, dependency := range values {
		byRef[dependency.Ref] = append(byRef[dependency.Ref], dependency.DependsOn...)
	}
	refs := make([]string, 0, len(byRef))
	for ref := range byRef {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	out := make([]cbomDependency, 0, len(refs))
	for _, ref := range refs {
		out = append(out, cbomDependency{Ref: ref, DependsOn: uniqueSorted(byRef[ref])})
	}
	return out
}

func cbomAlgorithmFor(raw string) (cbomAlgorithmSpec, bool) {
	normalized := strings.ToLower(strings.TrimSpace(raw))
	name, ok := cbomAlgorithmAliases[normalized]
	if ok {
		return cbomAlgorithms[name], true
	}
	if match := rsaKeySize.FindStringSubmatch(normalized); match != nil {
		spec := cbomAlgorithms[cbomAlgorithmRSA]
		spec.parameter = match[1]
		spec.keySize, _ = strconv.Atoi(match[1])
		return spec, true
	}
	return cbomAlgorithmSpec{}, false
}

func cbomSignatureAlgorithmFor(raw string) (cbomAlgorithmSpec, bool) {
	normalized := strings.ToLower(strings.TrimSpace(raw))
	if name, ok := cbomSignatureAlgorithmAliases[normalized]; ok {
		return cbomAlgorithms[name], true
	}
	if name, ok := cbomAlgorithmAliases[normalized]; ok {
		if spec := cbomAlgorithms[name]; spec.primitive == PrimitiveSignature {
			return spec, true
		}
	}
	if spec, ok := cbomAlgorithmFor(normalized); ok && spec.primitive == PrimitiveSignature {
		return spec, true
	}
	return cbomAlgorithmSpec{}, false
}

func targetProtocolData(target Target) (ProtocolType, []cbomProtocolInstance) {
	if target.Tool == catalog.ToolSMTPSTARTTLS || target.Tool == catalog.ToolIMAPSTARTTLS {
		if target.Observations.STARTTLS == nil || !target.Observations.STARTTLS.STARTTLSOffered {
			return "", nil
		}
		observation, ok := tlsObservationValue(target.Observations.STARTTLS.TLS)
		if !ok || ObservedResult(observation.Baseline.Result) != ObservedAccepted {
			return "", nil
		}
		return ProtocolTLS, tlsProtocolInstances(observation)
	}
	if observation, ok := tlsObservation(target); ok {
		if ObservedResult(observation.Baseline.Result) != ObservedAccepted {
			return "", nil
		}
		return ProtocolTLS, tlsProtocolInstances(observation)
	}
	if ssh, ok := sshObservation(target); ok && ssh.Banner != "" && len(ssh.KEXOffered) > 0 && ssh.ErrorCode == codes.CodeUnset {
		version, err := parseCBOMProtocolVersion(sshVersion(ssh.Banner))
		if err != nil {
			return "", nil
		}
		specs := []cbomAlgorithmSpec{}
		for _, raw := range append(append([]string(nil), ssh.KEXOffered...), ssh.HostKeysOffered...) {
			if spec, found := cbomAlgorithmFor(raw); found {
				specs = append(specs, spec)
			}
		}
		return ProtocolSSH, []cbomProtocolInstance{{version: version, observed: uniqueSpecs(specs), ciphers: ssh.CiphersOffered}}
	}
	return "", nil
}

func tlsProtocolInstances(observation *tlsObservationData) []cbomProtocolInstance {
	version, err := parseCBOMProtocolVersion(string(observation.Baseline.Version))
	if err != nil {
		return nil
	}
	groups := []cbomAlgorithmSpec{}
	if spec, ok := cbomAlgorithmFor(observation.Baseline.SelectedGroup); ok {
		groups = append(groups, spec)
	}
	for _, probe := range observation.Probes {
		if ObservedResult(probe.Result) == ObservedAccepted {
			if spec, ok := cbomAlgorithmFor(probe.Offered); ok {
				groups = append(groups, spec)
			}
		}
	}
	ciphers := []string{}
	if observation.Baseline.CipherSuite != "" {
		ciphers = append(ciphers, observation.Baseline.CipherSuite)
	}
	instances := []cbomProtocolInstance{{version: version, ciphers: ciphers, negotiated: uniqueSpecs(groups), leaf: observation.Leaf}}
	if observation.TLS12 != nil && ObservedResult(observation.TLS12.Result) == ObservedAccepted && version != cbomTLSVersion12 {
		groups12 := []cbomAlgorithmSpec{}
		if spec, ok := cbomAlgorithmFor(observation.TLS12.SelectedGroup); ok {
			groups12 = append(groups12, spec)
		}
		instances = append(instances, cbomProtocolInstance{version: cbomTLSVersion12, negotiated: uniqueSpecs(groups12)})
	}
	return instances
}

func uniqueSpecs(values []cbomAlgorithmSpec) []cbomAlgorithmSpec {
	sort.Slice(values, func(i, j int) bool { return cbomAssetName(values[i]) < cbomAssetName(values[j]) })
	out := values[:0]
	for _, value := range values {
		if len(out) == 0 || cbomAssetName(out[len(out)-1]) != cbomAssetName(value) {
			out = append(out, value)
		}
	}
	return out
}

func tlsObservation(target Target) (*tlsObservationData, bool) {
	return tlsObservationValue(target.Observations.TLS)
}
func tlsObservationValue(raw any) (*tlsObservationData, bool) {
	if raw == nil {
		return nil, false
	}
	data, err := json.Marshal(raw)
	if err != nil || len(data) == 0 || string(data) == "null" {
		return nil, false
	}
	var value tlsObservationData
	if err := json.Unmarshal(data, &value); err != nil {
		return nil, false
	}
	return &value, true
}
func sshObservation(target Target) (*sshObservationData, bool) {
	if target.Observations.SSH == nil {
		return nil, false
	}
	data, err := json.Marshal(target.Observations.SSH)
	if err != nil || len(data) == 0 || string(data) == "null" {
		return nil, false
	}
	var value sshObservationData
	if err := json.Unmarshal(data, &value); err != nil {
		return nil, false
	}
	return &value, true
}
func sshVersion(banner string) string {
	parts := strings.SplitN(banner, "-", 3)
	if len(parts) > 1 {
		return parts[1]
	}
	return ""
}
