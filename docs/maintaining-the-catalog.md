# Maintaining the catalog

The catalog is versioned data consumed by reports, check guides, and downstream
integrations. Keep its identifiers and source records traceable to the documents
that support them.

## Versioning

Bump `CatalogVersion` to the merge month whenever a catalog outcome, anchor,
note, or source changes. Add a `Catalog` heading to `CHANGELOG.md` for that
release. Source metadata or anchor changes count even when the report schema
does not change. The 0.3.0 integrator owns its release version bump.

## Sources

Each source has a typed `SourceID` in `catalog/sources.go`. Keep
`catalog.SourceIDs`, `catalog.Sources`, and this table in the same order and
aligned. `anchorSources` maps every non-empty `Anchor` to at least one source;
an anchor without an external authority maps to this guide's local policy
record. Dates are publication dates, except IANA rows, which use the registry's
`Last Updated` date. A blank date means the official page gives no date or its
date could not be independently confirmed. Verification describes the source
page fetched for this update; it is not a claim that every source document was
re-read in full.

| Source ID | Title | Publisher | Document ID | Date | URL | Verification |
|---|---|---|---|---|---|---|
| `nsa-pp-26-4956` | Immediate Actions to Push Toward Post-Quantum | National Security Agency | PP-26-4956, Version 1.0 | 2026-12 | https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF | Unverified: official PDF could not be fetched; metadata from phase plan |
| `cnsa-2.0` | Announcing the Commercial National Security Algorithm Suite 2.0 | National Security Agency | PP-22-1338, Version 1.0 | 2022-09 | https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF | Verified: NSA posting 2025-05-30; edition footer says PP-22-1338, September 2022, Version 1.0 |
| `cnsa-1.0` | Use of Public Standards for Secure Information Sharing | Committee on National Security Systems | CNSSP 15 Annex B | — | https://www.cnss.gov/CNSS/issuances/Policies.cfm | Unverified: official CNSS page unavailable; date left blank |
| `valsorda-2026-12-02` | What to Make of the NSA Advisory | Filippo Valsorda | What to Make of the NSA Advisory | 2026-12-02 | https://words.filippo.io/nsa-advisory/ | Verified: author's page, dated 2 Dec 2026 |
| `rfc-10024` | Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3 | Internet Engineering Task Force | RFC 10024 | 2026-08 | https://www.rfc-editor.org/rfc/rfc10024.html | Verified: RFC Editor |
| `fips-203` | Module-Lattice-Based Key-Encapsulation Mechanism Standard | National Institute of Standards and Technology | FIPS 203 | 2024-08-13 | https://csrc.nist.gov/pubs/fips/203/final | Verified: NIST CSRC |
| `fips-204` | Module-Lattice-Based Digital Signature Standard | National Institute of Standards and Technology | FIPS 204 | 2024-08-13 | https://csrc.nist.gov/pubs/fips/204/final | Verified: NIST CSRC |
| `rfc-8446` | The Transport Layer Security (TLS) Protocol Version 1.3 | Internet Engineering Task Force | RFC 8446 | 2018-08 | https://www.rfc-editor.org/rfc/rfc8446.html | Verified: RFC Editor |
| `rfc-4253` | The Secure Shell (SSH) Transport Layer Protocol | Internet Engineering Task Force | RFC 4253 | 2006-01 | https://www.rfc-editor.org/rfc/rfc4253.html | Verified: RFC Editor |
| `rfc-9142` | Key Exchange (KEX) Method Updates and Recommendations for Secure Shell (SSH) | Internet Engineering Task Force | RFC 9142 | 2022-01 | https://www.rfc-editor.org/rfc/rfc9142.html | Verified: RFC Editor |
| `openssh-pq` | OpenSSH Post-Quantum Cryptography | OpenBSD Project | openssh.com/pq.html | — | https://www.openssh.com/pq.html | Verified: official page; undated |
| `rfc-9904` | DNSSEC Cryptographic Algorithm Recommendation Update Process | Internet Engineering Task Force | RFC 9904 | 2025-11 | https://www.rfc-editor.org/rfc/rfc9904.html | Verified: RFC Editor |
| `rfc-9905` | Deprecating the Use of SHA-1 in DNSSEC Signature Algorithms | Internet Engineering Task Force | RFC 9905 | 2025-11 | https://www.rfc-editor.org/rfc/rfc9905.html | Verified: RFC Editor |
| `rfc-9906` | Deprecate Usage of ECC-GOST within DNSSEC | Internet Engineering Task Force | RFC 9906 | 2025-11 | https://www.rfc-editor.org/rfc/rfc9906.html | Verified: RFC Editor |
| `iana-dnssec-algorithms` | Domain Name System Security (DNSSEC) Algorithm Numbers | Internet Assigned Numbers Authority | DNS Security Algorithm Numbers registry | 2026-12-03 | https://www.iana.org/assignments/dns-sec-alg-numbers | Verified: IANA `Last Updated` 2026-12-03; fetched 2026-12-07 |
| `iana-ds-digest-algorithms` | DNSSEC Delegation Signer (DS) Resource Record (RR) Type Digest Algorithms | Internet Assigned Numbers Authority | DS RR Type Digest Algorithms registry | 2026-01-13 | https://www.iana.org/assignments/ds-rr-types | Verified: IANA `Last Updated` 2026-01-13; fetched 2026-12-07 |
| `rfc-6376` | DomainKeys Identified Mail (DKIM) Signatures | Internet Engineering Task Force | RFC 6376 | 2011-09 | https://www.rfc-editor.org/rfc/rfc6376.html | Verified: RFC Editor |
| `rfc-8301` | Cryptographic Algorithm and Key Usage Update to DomainKeys Identified Mail (DKIM) | Internet Engineering Task Force | RFC 8301 | 2018-01 | https://www.rfc-editor.org/rfc/rfc8301.html | Verified: RFC Editor |
| `rfc-8463` | A New Cryptographic Signature Method for DomainKeys Identified Mail (DKIM) | Internet Engineering Task Force | RFC 8463 | 2018-09 | https://www.rfc-editor.org/rfc/rfc8463.html | Verified: RFC Editor |
| `rfc-2595` | Using TLS with IMAP, POP3 and ACAP | Internet Engineering Task Force | RFC 2595 | 1999-06 | https://www.rfc-editor.org/rfc/rfc2595.html | Verified: RFC Editor |
| `rfc-4511` | Lightweight Directory Access Protocol (LDAP): The Protocol | Internet Engineering Task Force | RFC 4511 | 2006-06 | https://www.rfc-editor.org/rfc/rfc4511.html | Verified: RFC Editor |
| `rfc-4513` | Lightweight Directory Access Protocol (LDAP): Authentication Methods and Security Mechanisms | Internet Engineering Task Force | RFC 4513 | 2006-06 | https://www.rfc-editor.org/rfc/rfc4513.html | Verified: RFC Editor |
| `rfc-9370` | Multiple Key Exchanges in the Internet Key Exchange Protocol Version 2 (IKEv2) | Internet Engineering Task Force | RFC 9370 | 2023-05 | https://www.rfc-editor.org/rfc/rfc9370.html | Verified: RFC Editor |
| `rfc-9000` | QUIC: A UDP-Based Multiplexed and Secure Transport | Internet Engineering Task Force | RFC 9000 | 2021-05 | https://www.rfc-editor.org/rfc/rfc9000.html | Verified: RFC Editor |
| `rfc-9001` | Using TLS to Secure QUIC | Internet Engineering Task Force | RFC 9001 | 2021-05 | https://www.rfc-editor.org/rfc/rfc9001.html | Verified: RFC Editor |
| `cyclonedx-1.6` | CycloneDX Specification 1.6 | OWASP Foundation | CycloneDX 1.6 | 2024-04 | https://cyclonedx.org/docs/1.6/json/ | Verified: official specification index identifies April 2024 |
| `nist-csor` | Computer Security Objects Register | National Institute of Standards and Technology | CSOR Algorithm Registration | — | https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration | Verified: NIST CSRC; undated |
| `catalog-policy` | Catalog maintenance policy | Repository maintainers | docs/maintaining-the-catalog.md | 2026-12-07 | — | Repository record |

The NSA PP-26-4956 and CNSSP 15 official pages could not be fetched during
this update. `catalog.unverifiedSources` records them explicitly. Keep them
unverified until the official pages are accessible; do not infer a title,
edition, or date. `catalog.pendingCitation` lists uncited sources assigned to
phase 3 streams B, C, Q, and D. For the 0.3.0 release, the integrator requires
`pendingCitation` to be empty and its consistency test to pass.

## Change checklist

- Name the source clause in the commit body whenever a source or grading
  attribution changes.
- Run `go test ./cli -update` and review the `catalog.json` diff. Do not accept
  regenerated data without checking the outcome, anchor, note, and source
  changes it represents.
- Follow the [decision-21 PR checklist](adding-a-tool.md#what-a-pr-must-include)
  for closed types, catalog rows, and check documentation.
- Update this source table and `catalog/sources.go` together; run the catalog
  source and documentation consistency tests.
