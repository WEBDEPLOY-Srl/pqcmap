// SPDX-License-Identifier: Apache-2.0

package catalog

import "fmt"

type SourceID string

const (
	SourceNSAAdvisory   SourceID = "nsa-pp-26-4956"
	SourceCNSA20        SourceID = "cnsa-2.0"
	SourceCNSA10        SourceID = "cnsa-1.0"
	SourceValsorda2026  SourceID = "valsorda-2026-12-02"
	SourceRFC10024      SourceID = "rfc-10024"
	SourceFIPS203       SourceID = "fips-203"
	SourceFIPS204       SourceID = "fips-204"
	SourceRFC8446       SourceID = "rfc-8446"
	SourceRFC4253       SourceID = "rfc-4253"
	SourceRFC9142       SourceID = "rfc-9142"
	SourceOpenSSHPQ     SourceID = "openssh-pq"
	SourceRFC9904       SourceID = "rfc-9904"
	SourceRFC9905       SourceID = "rfc-9905"
	SourceRFC9906       SourceID = "rfc-9906"
	SourceIANADNSSEC    SourceID = "iana-dnssec-algorithms"
	SourceIANADS        SourceID = "iana-ds-digest-algorithms"
	SourceRFC6376       SourceID = "rfc-6376"
	SourceRFC8301       SourceID = "rfc-8301"
	SourceRFC8463       SourceID = "rfc-8463"
	SourceRFC2595       SourceID = "rfc-2595"
	SourceRFC4511       SourceID = "rfc-4511"
	SourceRFC4513       SourceID = "rfc-4513"
	SourceRFC9370       SourceID = "rfc-9370"
	SourceRFC9000       SourceID = "rfc-9000"
	SourceRFC9001       SourceID = "rfc-9001"
	SourceCycloneDX16   SourceID = "cyclonedx-1.6"
	SourceNISTCSOR      SourceID = "nist-csor"
	SourceCatalogPolicy SourceID = "catalog-policy"
)

type Source struct {
	ID         SourceID
	Title      string
	Publisher  string
	DocumentID string
	Date       string
	URL        string
}

var SourceIDs = []SourceID{
	SourceNSAAdvisory, SourceCNSA20, SourceCNSA10, SourceValsorda2026,
	SourceRFC10024, SourceFIPS203, SourceFIPS204, SourceRFC8446, SourceRFC4253,
	SourceRFC9142, SourceOpenSSHPQ, SourceRFC9904, SourceRFC9905, SourceRFC9906,
	SourceIANADNSSEC, SourceIANADS, SourceRFC6376, SourceRFC8301, SourceRFC8463,
	SourceRFC2595, SourceRFC4511, SourceRFC4513, SourceRFC9370, SourceRFC9000,
	SourceRFC9001, SourceCycloneDX16, SourceNISTCSOR, SourceCatalogPolicy,
}

// Sources whose official metadata could not be verified at the 0.3.0 catalog review.
var unverifiedSources = map[SourceID]bool{
	SourceNSAAdvisory: true,
	SourceCNSA10:      true,
}

// Sources whose official pages do not state a publication date.
var undatedSources = map[SourceID]bool{
	SourceOpenSSHPQ: true,
	SourceNISTCSOR:  true,
}

// Sources intended for later phase 3 check guides or the CBOM documentation.
// The 0.3.0 integrator must clear this map before release.
var pendingCitation = map[SourceID]string{
	SourceRFC6376:     "C",
	SourceRFC8301:     "C",
	SourceRFC8463:     "C",
	SourceRFC4511:     "B",
	SourceRFC4513:     "B",
	SourceRFC9370:     "B",
	SourceRFC9000:     "Q",
	SourceRFC9001:     "Q",
	SourceCycloneDX16: "D",
	SourceNISTCSOR:    "D",
}

var Sources = map[SourceID]Source{
	SourceNSAAdvisory: {
		ID: SourceNSAAdvisory, Title: "Immediate Actions to Push Toward Post-Quantum",
		Publisher: "National Security Agency", DocumentID: "PP-26-4956, Version 1.0", Date: "2026-12",
		URL: "https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF",
	},
	SourceCNSA20: {
		ID: SourceCNSA20, Title: "Announcing the Commercial National Security Algorithm Suite 2.0",
		Publisher: "National Security Agency", DocumentID: "PP-22-1338, Version 1.0", Date: "2022-09",
		URL: "https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF",
	},
	SourceCNSA10: {
		ID: SourceCNSA10, Title: "Use of Public Standards for Secure Information Sharing",
		Publisher: "Committee on National Security Systems", DocumentID: "CNSSP 15 Annex B", Date: "",
		URL: "https://www.cnss.gov/CNSS/issuances/Policies.cfm",
	},
	SourceValsorda2026: {
		ID: SourceValsorda2026, Title: "What to Make of the NSA Advisory",
		Publisher: "Filippo Valsorda", DocumentID: "What to Make of the NSA Advisory", Date: "2026-12-02",
		URL: "https://words.filippo.io/nsa-advisory/",
	},
	SourceRFC10024:    {ID: SourceRFC10024, Title: "Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3", Publisher: "Internet Engineering Task Force", DocumentID: "RFC 10024", Date: "2026-08", URL: "https://www.rfc-editor.org/rfc/rfc10024.html"},
	SourceFIPS203:     {ID: SourceFIPS203, Title: "Module-Lattice-Based Key-Encapsulation Mechanism Standard", Publisher: "National Institute of Standards and Technology", DocumentID: "FIPS 203", Date: "2024-08-13", URL: "https://csrc.nist.gov/pubs/fips/203/final"},
	SourceFIPS204:     {ID: SourceFIPS204, Title: "Module-Lattice-Based Digital Signature Standard", Publisher: "National Institute of Standards and Technology", DocumentID: "FIPS 204", Date: "2024-08-13", URL: "https://csrc.nist.gov/pubs/fips/204/final"},
	SourceRFC8446:     {ID: SourceRFC8446, Title: "The Transport Layer Security (TLS) Protocol Version 1.3", Publisher: "Internet Engineering Task Force", DocumentID: "RFC 8446", Date: "2018-08", URL: "https://www.rfc-editor.org/rfc/rfc8446.html"},
	SourceRFC4253:     {ID: SourceRFC4253, Title: "The Secure Shell (SSH) Transport Layer Protocol", Publisher: "Internet Engineering Task Force", DocumentID: "RFC 4253", Date: "2006-01", URL: "https://www.rfc-editor.org/rfc/rfc4253.html"},
	SourceRFC9142:     {ID: SourceRFC9142, Title: "Key Exchange (KEX) Method Updates and Recommendations for Secure Shell (SSH)", Publisher: "Internet Engineering Task Force", DocumentID: "RFC 9142", Date: "2022-01", URL: "https://www.rfc-editor.org/rfc/rfc9142.html"},
	SourceOpenSSHPQ:   {ID: SourceOpenSSHPQ, Title: "OpenSSH Post-Quantum Cryptography", Publisher: "OpenBSD Project", DocumentID: "openssh.com/pq.html", Date: "", URL: "https://www.openssh.com/pq.html"},
	SourceRFC9904:     {ID: SourceRFC9904, Title: "DNSSEC Cryptographic Algorithm Recommendation Update Process", Publisher: "Internet Engineering Task Force", DocumentID: "RFC 9904", Date: "2025-11", URL: "https://www.rfc-editor.org/rfc/rfc9904.html"},
	SourceRFC9905:     {ID: SourceRFC9905, Title: "Deprecating the Use of SHA-1 in DNSSEC Signature Algorithms", Publisher: "Internet Engineering Task Force", DocumentID: "RFC 9905", Date: "2025-11", URL: "https://www.rfc-editor.org/rfc/rfc9905.html"},
	SourceRFC9906:     {ID: SourceRFC9906, Title: "Deprecate Usage of ECC-GOST within DNSSEC", Publisher: "Internet Engineering Task Force", DocumentID: "RFC 9906", Date: "2025-11", URL: "https://www.rfc-editor.org/rfc/rfc9906.html"},
	SourceIANADNSSEC:  {ID: SourceIANADNSSEC, Title: "Domain Name System Security (DNSSEC) Algorithm Numbers", Publisher: "Internet Assigned Numbers Authority", DocumentID: "DNS Security Algorithm Numbers registry", Date: "2026-12-03", URL: "https://www.iana.org/assignments/dns-sec-alg-numbers"},
	SourceIANADS:      {ID: SourceIANADS, Title: "DNSSEC Delegation Signer (DS) Resource Record (RR) Type Digest Algorithms", Publisher: "Internet Assigned Numbers Authority", DocumentID: "DS RR Type Digest Algorithms registry", Date: "2026-01-13", URL: "https://www.iana.org/assignments/ds-rr-types"},
	SourceRFC6376:     {ID: SourceRFC6376, Title: "DomainKeys Identified Mail (DKIM) Signatures", Publisher: "Internet Engineering Task Force", DocumentID: "RFC 6376", Date: "2011-09", URL: "https://www.rfc-editor.org/rfc/rfc6376.html"},
	SourceRFC8301:     {ID: SourceRFC8301, Title: "Cryptographic Algorithm and Key Usage Update to DomainKeys Identified Mail (DKIM)", Publisher: "Internet Engineering Task Force", DocumentID: "RFC 8301", Date: "2018-01", URL: "https://www.rfc-editor.org/rfc/rfc8301.html"},
	SourceRFC8463:     {ID: SourceRFC8463, Title: "A New Cryptographic Signature Method for DomainKeys Identified Mail (DKIM)", Publisher: "Internet Engineering Task Force", DocumentID: "RFC 8463", Date: "2018-09", URL: "https://www.rfc-editor.org/rfc/rfc8463.html"},
	SourceRFC2595:     {ID: SourceRFC2595, Title: "Using TLS with IMAP, POP3 and ACAP", Publisher: "Internet Engineering Task Force", DocumentID: "RFC 2595", Date: "1999-06", URL: "https://www.rfc-editor.org/rfc/rfc2595.html"},
	SourceRFC4511:     {ID: SourceRFC4511, Title: "Lightweight Directory Access Protocol (LDAP): The Protocol", Publisher: "Internet Engineering Task Force", DocumentID: "RFC 4511", Date: "2006-06", URL: "https://www.rfc-editor.org/rfc/rfc4511.html"},
	SourceRFC4513:     {ID: SourceRFC4513, Title: "Lightweight Directory Access Protocol (LDAP): Authentication Methods and Security Mechanisms", Publisher: "Internet Engineering Task Force", DocumentID: "RFC 4513", Date: "2006-06", URL: "https://www.rfc-editor.org/rfc/rfc4513.html"},
	SourceRFC9370:     {ID: SourceRFC9370, Title: "Multiple Key Exchanges in the Internet Key Exchange Protocol Version 2 (IKEv2)", Publisher: "Internet Engineering Task Force", DocumentID: "RFC 9370", Date: "2023-05", URL: "https://www.rfc-editor.org/rfc/rfc9370.html"},
	SourceRFC9000:     {ID: SourceRFC9000, Title: "QUIC: A UDP-Based Multiplexed and Secure Transport", Publisher: "Internet Engineering Task Force", DocumentID: "RFC 9000", Date: "2021-05", URL: "https://www.rfc-editor.org/rfc/rfc9000.html"},
	SourceRFC9001:     {ID: SourceRFC9001, Title: "Using TLS to Secure QUIC", Publisher: "Internet Engineering Task Force", DocumentID: "RFC 9001", Date: "2021-05", URL: "https://www.rfc-editor.org/rfc/rfc9001.html"},
	SourceCycloneDX16: {ID: SourceCycloneDX16, Title: "CycloneDX Specification 1.6", Publisher: "OWASP Foundation", DocumentID: "CycloneDX 1.6", Date: "2024-04", URL: "https://cyclonedx.org/docs/1.6/json/"},
	SourceNISTCSOR:    {ID: SourceNISTCSOR, Title: "Computer Security Objects Register", Publisher: "National Institute of Standards and Technology", DocumentID: "CSOR Algorithm Registration", Date: "", URL: "https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration"},
	SourceCatalogPolicy: {
		ID: SourceCatalogPolicy, Title: "Catalog maintenance policy",
		Publisher: "Repository maintainers", DocumentID: "docs/maintaining-the-catalog.md", Date: "2026-12-07",
	},
}

var AnchorValues = []Anchor{
	AnchorUnset, AnchorAdvisory1, AnchorAdvisory2, AnchorAdvisory3, AnchorAdvisory4,
	AnchorAdvisory5, AnchorAdvisory6, AnchorCNSA10, AnchorCNSA20, AnchorIANADNSSEC, AnchorLocalPolicy, AnchorValsorda,
}

func ParseSourceID(raw string) (SourceID, error) {
	for _, value := range SourceIDs {
		if raw == string(value) {
			return value, nil
		}
	}
	return "", fmt.Errorf("unknown catalog source %q", raw)
}

func (value *SourceID) UnmarshalText(data []byte) error {
	parsed, err := ParseSourceID(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}

var anchorSources = map[Anchor][]SourceID{
	AnchorAdvisory1:   {SourceNSAAdvisory},
	AnchorAdvisory2:   {SourceNSAAdvisory},
	AnchorAdvisory3:   {SourceNSAAdvisory},
	AnchorAdvisory4:   {SourceNSAAdvisory},
	AnchorAdvisory5:   {SourceNSAAdvisory},
	AnchorAdvisory6:   {SourceNSAAdvisory},
	AnchorCNSA10:      {SourceCNSA10},
	AnchorCNSA20:      {SourceCNSA20},
	AnchorIANADNSSEC:  {SourceRFC9904, SourceRFC9905, SourceRFC9906, SourceIANADNSSEC, SourceIANADS},
	AnchorLocalPolicy: {SourceCatalogPolicy},
	AnchorValsorda:    {SourceValsorda2026},
}
