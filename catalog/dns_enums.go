// SPDX-License-Identifier: Apache-2.0

package catalog

const (
	SupportedDNSSEC SupportedProtocol = "dnssec"
	SupportedDKIM   SupportedProtocol = "dkim"
)

var dnsReasons = []Reason{
	ReasonDNSSECMLDSA44, ReasonDNSSECECDSAP384, ReasonDNSSECRSA3072, ReasonDNSSECRSA2048, ReasonDNSSECRSASmall, ReasonDNSSECECDSAP256, ReasonDNSSECEdDSA, ReasonDNSSECOld, ReasonDNSSECGostSM2, ReasonDNSSECUnknown, ReasonDNSSECNotRecommended, ReasonDNSSECMAY, ReasonDS_SHA1, ReasonDS_SHA256, ReasonDS_SHA384, ReasonDS_GOST94, ReasonDS_GOSTSM3, ReasonDS_Unknown, ReasonDS_Missing, ReasonZoneUnsigned, ReasonZoneDSWithoutKey, ReasonZoneInconclusive, ReasonDKIMRSA3072, ReasonDKIMRSA2048, ReasonDKIMRSASmall, ReasonDKIMEd25519, ReasonDKIMUnknown, ReasonDKIMSHA1, ReasonDKIMRevoked, ReasonDKIMTesting, ReasonDKIMMissing, ReasonDKIMMultiple, ReasonDKIMInvalid,
}

func init() { ReasonCodes = append(ReasonCodes, dnsReasons...) }
