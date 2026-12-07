// SPDX-License-Identifier: Apache-2.0

package report

import "fmt"

type AssetType string
type Primitive string
type ProtocolType string
type CertificateFormat string
type ComponentType string
type SpecVersion string
type BOMFormat string
type cbomCurve string
type cbomProtocolVersion string
type RelatedCryptoMaterialType string

const (
	AssetAlgorithm             AssetType = "algorithm"
	AssetCertificate           AssetType = "certificate"
	AssetProtocol              AssetType = "protocol"
	AssetRelatedCryptoMaterial AssetType = "related-crypto-material"
)

const (
	PrimitiveKEM       Primitive = "kem"
	PrimitiveKeyAgree  Primitive = "key-agree"
	PrimitiveCombiner  Primitive = "combiner"
	PrimitiveSignature Primitive = "signature"
	PrimitiveAE        Primitive = "ae"
	PrimitiveHash      Primitive = "hash"
	PrimitivePKE       Primitive = "pke"
)

const (
	ProtocolTLS ProtocolType = "tls"
	ProtocolSSH ProtocolType = "ssh"
	// ProtocolWireGuard maps to CycloneDX's "other" protocol type; 1.6 has no WireGuard value.
	ProtocolWireGuard ProtocolType = "other"
)

const RelatedCryptoPublicKey RelatedCryptoMaterialType = "public-key"

const (
	CertificateX509      CertificateFormat = "X.509"
	ComponentApplication ComponentType     = "application"
	ComponentCryptoAsset ComponentType     = "cryptographic-asset"
	CBOMSpecVersion      SpecVersion       = "1.6"
	CBOMBOMFormat        BOMFormat         = "CycloneDX"
)

const (
	cbomTLSVersion10  cbomProtocolVersion = "1.0"
	cbomTLSVersion11  cbomProtocolVersion = "1.1"
	cbomTLSVersion12  cbomProtocolVersion = "1.2"
	cbomTLSVersion13  cbomProtocolVersion = "1.3"
	cbomSSHVersion199 cbomProtocolVersion = "1.99"
	cbomSSHVersion20  cbomProtocolVersion = "2.0"
)

const (
	cbomCurveUnset              cbomCurve = ""
	cbomCurveNISTP256           cbomCurve = "nist/P-256"
	cbomCurveNISTP384           cbomCurve = "nist/P-384"
	cbomCurveNISTP521           cbomCurve = "nist/P-521"
	cbomCurveOtherCurve25519    cbomCurve = "other/Curve25519"
	cbomCurveOtherEd25519       cbomCurve = "other/Ed25519"
	cbomCurveOtherCurve448      cbomCurve = "other/Curve448"
	cbomCurveOtherEd448         cbomCurve = "other/Ed448"
	cbomCurveOtherBrainpoolP384 cbomCurve = "other/brainpoolP384r1"
	cbomCurveOtherBrainpoolP512 cbomCurve = "other/brainpoolP512r1"
)

func parseCBOMEnum[T ~string](raw string, allowed ...T) (T, error) {
	value := T(raw)
	for _, candidate := range allowed {
		if value == candidate {
			return value, nil
		}
	}
	var zero T
	return zero, fmt.Errorf("invalid CycloneDX value %q", raw)
}

func ParseAssetType(raw string) (AssetType, error) {
	return parseCBOMEnum(raw, AssetAlgorithm, AssetCertificate, AssetProtocol, AssetRelatedCryptoMaterial)
}
func ParseRelatedCryptoMaterialType(raw string) (RelatedCryptoMaterialType, error) {
	return parseCBOMEnum(raw, RelatedCryptoPublicKey)
}
func (v *RelatedCryptoMaterialType) UnmarshalText(b []byte) error {
	x, e := ParseRelatedCryptoMaterialType(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func (v *AssetType) UnmarshalText(b []byte) error {
	x, e := ParseAssetType(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func ParsePrimitive(raw string) (Primitive, error) {
	return parseCBOMEnum(raw, PrimitiveKEM, PrimitiveKeyAgree, PrimitiveCombiner, PrimitiveSignature, PrimitiveAE, PrimitiveHash, PrimitivePKE)
}
func (v *Primitive) UnmarshalText(b []byte) error {
	x, e := ParsePrimitive(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func ParseProtocolType(raw string) (ProtocolType, error) {
	return parseCBOMEnum(raw, ProtocolTLS, ProtocolSSH, ProtocolWireGuard)
}
func (v *ProtocolType) UnmarshalText(b []byte) error {
	x, e := ParseProtocolType(string(b))
	if e == nil {
		*v = x
	}
	return e
}

const (
	cbomPropertyWireGuardPSKConfigured cbomPropertyName  = "pqcmap:wireguard:preshared-key-configured"
	cbomPropertyAllPeersPresent        cbomPropertyValue = "all-peers-present"
	cbomPropertySomePeerMissing        cbomPropertyValue = "some-peer-missing"
)

func ParseCertificateFormat(raw string) (CertificateFormat, error) {
	return parseCBOMEnum(raw, CertificateX509)
}
func (v *CertificateFormat) UnmarshalText(b []byte) error {
	x, e := ParseCertificateFormat(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func ParseComponentType(raw string) (ComponentType, error) {
	return parseCBOMEnum(raw, ComponentApplication, ComponentCryptoAsset)
}
func (v *ComponentType) UnmarshalText(b []byte) error {
	x, e := ParseComponentType(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func ParseSpecVersion(raw string) (SpecVersion, error) { return parseCBOMEnum(raw, CBOMSpecVersion) }
func (v *SpecVersion) UnmarshalText(b []byte) error {
	x, e := ParseSpecVersion(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func ParseBOMFormat(raw string) (BOMFormat, error) { return parseCBOMEnum(raw, CBOMBOMFormat) }
func (v *BOMFormat) UnmarshalText(b []byte) error {
	x, e := ParseBOMFormat(string(b))
	if e == nil {
		*v = x
	}
	return e
}

func parseCBOMProtocolVersion(raw string) (cbomProtocolVersion, error) {
	return parseCBOMEnum(raw, cbomTLSVersion10, cbomTLSVersion11, cbomTLSVersion12, cbomTLSVersion13, cbomSSHVersion199, cbomSSHVersion20)
}
func (v *cbomProtocolVersion) UnmarshalText(b []byte) error {
	x, e := parseCBOMProtocolVersion(string(b))
	if e == nil {
		*v = x
	}
	return e
}
func parseCBOMCurve(raw string) (cbomCurve, error) {
	return parseCBOMEnum(raw, cbomCurveNISTP256, cbomCurveNISTP384, cbomCurveNISTP521, cbomCurveOtherCurve25519, cbomCurveOtherEd25519, cbomCurveOtherCurve448, cbomCurveOtherEd448, cbomCurveOtherBrainpoolP384, cbomCurveOtherBrainpoolP512)
}
func (v *cbomCurve) UnmarshalText(b []byte) error {
	x, e := parseCBOMCurve(string(b))
	if e == nil {
		*v = x
	}
	return e
}
