// SPDX-License-Identifier: Apache-2.0

package catalog

func init() {
	keys := check(CheckDNSSECKeys, "DNSSEC signing algorithms", []int{1, 3},
		notes(spec(ReasonDNSSECMLDSA44, "ML-DSA DNSKEY algorithm", Pass, AnchorValsorda, Warn, AnchorCNSA20), "", "CNSA 2.0 specifies ML-DSA-87; DNSSEC algorithms 18 and 19 encode ML-DSA-44 variants"),
		notes(spec(ReasonDNSSECECDSAP384, "ECDSA P-384 DNSKEY", Pass, AnchorCNSA10, Warn, AnchorCNSA10), "", "CNSA 1.0 specifies P-384 for the transition; CNSA 2.0 specifies ML-DSA-87"),
		notes(spec(ReasonDNSSECRSA3072, "RSA DNSKEY at least 3072 bits", Pass, AnchorCNSA10, Warn, AnchorCNSA10), "", "CNSA 1.0 permits RSA-3072 for the transition; CNSA 2.0 specifies ML-DSA-87"),
		notes(spec(ReasonDNSSECRSA2048, "RSA DNSKEY from 2048 through 3071 bits", Warn, AnchorAdvisory3, Fail, AnchorCNSA10), "", "CNSA 1.0 specifies a 3072-bit RSA minimum"),
		spec(ReasonDNSSECRSASmall, "RSA DNSKEY below 2048 bits", Fail, AnchorLocalPolicy, Fail, AnchorCNSA10),
		notes(spec(ReasonDNSSECECDSAP256, "ECDSA P-256 DNSKEY", Warn, AnchorAdvisory1, Fail, AnchorAdvisory1), "", "PP-26-4956 action 1 flags P-256; CNSA 2.0 requires ML-DSA-87"),
		notes(spec(ReasonDNSSECEdDSA, "EdDSA DNSKEY", Warn, AnchorAdvisory1, Fail, AnchorAdvisory1), "", "PP-26-4956 action 1 flags EdDSA; CNSA 2.0 requires ML-DSA-87"),
		spec(ReasonDNSSECOld, "Deprecated DNSSEC signing algorithm", Fail, AnchorLocalPolicy, Fail, AnchorCNSA10),
		notes(spec(ReasonDNSSECGostSM2, "GOST or SM2 signing algorithm", Warn, AnchorLocalPolicy, Fail, AnchorCNSA10), "", "CNSA 1.0 does not specify these national algorithms"),
		spec(ReasonDNSSECUnknown, "Unknown DNSSEC signing algorithm", Error, AnchorUnset, Error, AnchorUnset),
		spec(ReasonDNSSECNotRecommended, "IANA does not recommend signing with algorithm 10", Info, AnchorIANADNSSEC, Info, AnchorIANADNSSEC),
		notes(spec(ReasonDNSSECMAY, "IANA assigns signing MAY to algorithm", Info, AnchorIANADNSSEC, Info, AnchorIANADNSSEC), "IANA assigns MAY; validators are RECOMMENDED to support algorithms 14 and 16. Check resolver support before deployment", "IANA assigns MAY; validators are RECOMMENDED to support algorithms 14 and 16. Check resolver support before deployment"),
	)
	ds := check(CheckDNSSECDS, "DNSSEC delegation digests", nil,
		spec(ReasonDS_SHA1, "DS uses SHA-1", Fail, AnchorLocalPolicy, Fail, AnchorCNSA10), notes(spec(ReasonDS_SHA256, "DS uses SHA-256", Info, AnchorLocalPolicy, Warn, AnchorCNSA10), "", "CNSA 1.0 specifies SHA-384 for DS"), spec(ReasonDS_SHA384, "DS uses SHA-384", Info, AnchorCNSA10, Info, AnchorCNSA10), spec(ReasonDS_GOST94, "DS uses GOST R 34.11-94", Fail, AnchorLocalPolicy, Fail, AnchorCNSA10), notes(spec(ReasonDS_GOSTSM3, "DS uses GOST 2012 or SM3", Warn, AnchorLocalPolicy, Fail, AnchorCNSA10), "", "CNSA 1.0 specifies SHA-384 for DS"), spec(ReasonDS_Unknown, "DS uses an unknown digest", Error, AnchorUnset, Error, AnchorUnset), spec(ReasonDS_Missing, "No DS record at zone apex", Info, AnchorLocalPolicy, Info, AnchorLocalPolicy))
	zone := check(CheckDNSSECZone, "DNSSEC zone state", nil, spec(ReasonZoneUnsigned, "Zone has no DNSKEY records", Info, AnchorLocalPolicy, Info, AnchorLocalPolicy), spec(ReasonZoneDSWithoutKey, "DS exists without DNSKEY", Error, AnchorUnset, Error, AnchorUnset), spec(ReasonZoneInconclusive, "DNSSEC query was inconclusive", Error, AnchorUnset, Error, AnchorUnset))
	dkimKey := check(CheckDKIMKey, "DKIM public keys", []int{1, 3}, notes(spec(ReasonDKIMRSA3072, "RSA DKIM key at least 3072 bits", Pass, AnchorCNSA10, Warn, AnchorCNSA10), "", "CNSA 1.0 permits RSA-3072 for the transition; CNSA 2.0 requires ML-DSA-87"), notes(spec(ReasonDKIMRSA2048, "RSA DKIM key from 2048 through 3071 bits", Warn, AnchorAdvisory3, Fail, AnchorCNSA10), "", "CNSA 1.0 specifies a 3072-bit RSA minimum; CNSA 2.0 requires ML-DSA-87"), spec(ReasonDKIMRSASmall, "RSA DKIM key below 2048 bits", Fail, AnchorLocalPolicy, Fail, AnchorCNSA10), notes(spec(ReasonDKIMEd25519, "Ed25519 DKIM key", Warn, AnchorAdvisory1, Fail, AnchorAdvisory1), "", "PP-26-4956 action 1 flags EdDSA; CNSA 2.0 requires ML-DSA-87"), spec(ReasonDKIMUnknown, "Unknown DKIM key type", Error, AnchorUnset, Error, AnchorUnset))
	dkimRecord := check(CheckDKIMRecord, "DKIM record properties", nil, spec(ReasonDKIMSHA1, "DKIM permits SHA-1", Fail, AnchorLocalPolicy, Fail, AnchorCNSA10), spec(ReasonDKIMRevoked, "DKIM key is revoked", Info, AnchorLocalPolicy, Info, AnchorLocalPolicy), spec(ReasonDKIMTesting, "DKIM key is in testing mode", Info, AnchorLocalPolicy, Info, AnchorLocalPolicy), spec(ReasonDKIMMissing, "DKIM record is missing", Info, AnchorLocalPolicy, Info, AnchorLocalPolicy), spec(ReasonDKIMMultiple, "Multiple DKIM records found", Error, AnchorUnset, Error, AnchorUnset), spec(ReasonDKIMInvalid, "DKIM record is invalid", Error, AnchorUnset, Error, AnchorUnset))
	Register(Tool{ID: ToolDNSSECZone, Name: "DNSSEC zone", Kind: KindDNS, Checks: []Check{keys, ds, zone}, Closes: []CoverageProtocol{ProtocolDNSSEC}, SupportedProtocol: SupportedDNSSEC, Detection: Detection{Scheme: SchemeDNSSEC, STARTTLS: UpgradeNone}})
	Register(Tool{ID: ToolDKIMRecord, Name: "DKIM record", Kind: KindDNS, Checks: []Check{dkimKey, dkimRecord}, Closes: []CoverageProtocol{ProtocolDKIM}, SupportedProtocol: SupportedDKIM, Detection: Detection{Scheme: SchemeDKIM, STARTTLS: UpgradeNone}})
}
