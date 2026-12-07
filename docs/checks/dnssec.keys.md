# dnssec.keys: DNSSEC signing algorithms
Tool: dnssec-zone | Advisory actions: 1, 3

## What it checks

Queries DNSKEY at the confirmed zone apex and grades each distinct published signing algorithm. RSA key strength uses the modulus size decoded from RFC 3110 public-key data. The scan reports published metadata; it does not validate RRSIGs, delegation chains, or resolver support.

## How it checks it

The client asks the configured resolver for DNSKEY, uses EDNS0 with a 1232-byte payload and the DO bit clear, and retries over TCP when UDP is truncated or exceeds the response cap. It matches the response ID and question, filters records to the apex, and ignores keys without the ZONE flag. Revoked keys are evidence only and do not count as active signing keys. No DNSSEC validation is performed.

## Why it matters

A DNSKEY algorithm is part of the zone's externally visible cryptographic posture. A published key alone does not prove that a resolver can validate it or that the zone's signatures and DS chain are correct. Check authoritative and recursive resolver support before starting an algorithm rollover.

## What to do

### BIND

Use an explicit signing policy. ECDSAP384SHA384 is the transition target; RSA can use 3072-bit keys where P-384 is unsuitable. Keep the parent DS rollover coordinated with the key change.

```conf
dnssec-policy "p384-transition" {
    keys {
        ksk lifetime P1Y algorithm ecdsap384sha384;
        zsk lifetime 60d algorithm ecdsap384sha384;
    };
};

zone "example.org" {
    type primary;
    file "example.org.db";
    dnssec-policy "p384-transition";
    inline-signing yes;
};
```

For an RSA policy, set both key roles to `algorithm rsasha256 3072`.

### Knot DNS

Choose the P-384 algorithm in the zone's KASP policy, then follow Knot's DNSSEC rollover procedure.

```yaml
policy:
  - id: p384-transition
    algorithm: ecdsap384sha384
```

### PowerDNS

Select the algorithm explicitly with `pdnsutil zone add-key`; `pdnsutil zone secure` defaults to algorithm 13 (ECDSAP256SHA256). Stage the new keys and DS change using the documented rollover procedure.

```sh
pdnsutil zone add-key example.org KSK active unpublished ecdsa384
pdnsutil zone add-key example.org ZSK active unpublished ecdsa384
pdnsutil zone show example.org
```

For RSA, specify `rsasha256 3072` in place of `ecdsa384`.

## Results

### dnssec.keys.mldsa44
Catalog: dnssec-zone pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog note: dnssec-zone/cnsa: CNSA 2.0 specifies ML-DSA-87; DNSSEC algorithms 18 and 19 encode ML-DSA-44 variants

Algorithms 18 and 19 are ML-DSA-44 variants. IANA currently assigns signing MAY to these code points; the pragmatic pass is useful only where deployed validators support them. They are not ML-DSA-87. No DNSSEC code point for ML-DSA-87 exists, so CNSA 2.0 remains warn. Interim choices are ECDSAP384SHA384 or RSA-3072, consistent with the January rollout advice.

### dnssec.keys.ecdsa_p384
Catalog: dnssec-zone pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: dnssec-zone/cnsa: CNSA 1.0 specifies P-384 for the transition; CNSA 2.0 specifies ML-DSA-87

Algorithm 14 is ECDSA P-384 with SHA-384, the CNSA 1.0 transition choice. CNSA 2.0 calls for ML-DSA-87, so plan a later migration when a DNSSEC code point and validator support exist.

### dnssec.keys.rsa_3072_or_more
Catalog: dnssec-zone pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: dnssec-zone/cnsa: CNSA 1.0 permits RSA-3072 for the transition; CNSA 2.0 specifies ML-DSA-87

The smallest observed RSA modulus for this algorithm is at least 3072 bits. Keep the parent DS synchronized during rollover; CNSA 2.0's target is ML-DSA-87.

### dnssec.keys.rsa_2048_to_3071
Catalog: dnssec-zone pragmatic=warn@advisory-3; cnsa=fail@cnsa-1.0
Catalog note: dnssec-zone/cnsa: CNSA 1.0 specifies a 3072-bit RSA minimum

The smallest RSA key is below 3072 bits. Generate and publish a 3072-bit replacement, confirm authoritative and resolver support, then roll the parent DS safely.

### dnssec.keys.rsa_below_2048
Catalog: dnssec-zone pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0

An RSA DNSKEY below 2048 bits is below this tool's minimum acceptable threshold. Replace it and complete a staged key and DS rollover.

### dnssec.keys.ecdsa_p256
Catalog: dnssec-zone pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: dnssec-zone/cnsa: PP-26-4956 action 1 flags P-256; CNSA 2.0 requires ML-DSA-87

Algorithm 13 is ECDSA P-256. Move to ECDSAP384SHA384 for the CNSA 1.0 transition or plan for ML-DSA-87 once DNSSEC registries and resolvers support it.

### dnssec.keys.eddsa
Catalog: dnssec-zone pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: dnssec-zone/cnsa: PP-26-4956 action 1 flags EdDSA; CNSA 2.0 requires ML-DSA-87

Algorithms 15 and 16 are Ed25519 and Ed448. They are not the CNSA transition algorithms; use P-384 or RSA-3072 while preparing the CNSA 2.0 migration.

### dnssec.keys.sha1_md5_dsa_or_gost94
Catalog: dnssec-zone pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0

Algorithms 1, 3, 5, 6, 7, and 12 are RSAMD5, DSA, RSASHA1, DSA-NSEC3-SHA1, RSASHA1-NSEC3-SHA1, and ECC-GOST. The IANA DNS Security Algorithm Numbers registry marks these MUST NOT for DNSSEC signing under RFC 9905 and RFC 9906. Replace them with ECDSAP384SHA384 or RSA-3072 and coordinate the DS rollover.

### dnssec.keys.gost12_or_sm2
Catalog: dnssec-zone pragmatic=warn@local-policy; cnsa=fail@cnsa-1.0
Catalog note: dnssec-zone/cnsa: CNSA 1.0 does not specify these national algorithms

Algorithms 17 and 23 are SM2-SM3 and GOST 2012. IANA assigns MAY, but these national classical algorithms are outside the CNSA 1.0 set. Use P-384 or RSA-3072 for the transition.

### dnssec.keys.unknown_algorithm
Catalog: dnssec-zone pragmatic=error@none; cnsa=error@none

The algorithm number has no graded mapping, including private-use values 253 and 254. Check the registry and the authoritative server's implementation before deployment.

### dnssec.keys.iana_signing_not_recommended
Catalog: dnssec-zone pragmatic=info@iana-dnssec; cnsa=info@iana-dnssec

Algorithm 10 is RSASHA512. The key still receives the RSA size grade above; this separate information row records that IANA does not recommend algorithm 10 for signing.

### dnssec.keys.iana_signing_may
Catalog: dnssec-zone pragmatic=info@iana-dnssec; cnsa=info@iana-dnssec
Catalog note: dnssec-zone/cnsa: IANA assigns MAY; validators are RECOMMENDED to support algorithms 14 and 16. Check resolver support before deployment
Catalog note: dnssec-zone/pragmatic: IANA assigns MAY; validators are RECOMMENDED to support algorithms 14 and 16. Check resolver support before deployment

This evidence row covers algorithms 14, 16, 17, 18, 19, and 23. IANA assigns MAY; validators are RECOMMENDED to support 14 and 16. Confirm actual support across your resolver fleet before publishing these algorithms.

## References

- [Domain Name System Security (DNSSEC) Algorithm Numbers — IANA](https://www.iana.org/assignments/dns-sec-alg-numbers)
- [RFC 9904: DNSSEC Cryptographic Algorithm Recommendation Update Process](https://www.rfc-editor.org/rfc/rfc9904.html)
- [RFC 9905: Cryptographic Algorithm Recommendations for DNSSEC](https://www.rfc-editor.org/rfc/rfc9905.html)
- [RFC 9906: DNSSEC Algorithm Deprecation](https://www.rfc-editor.org/rfc/rfc9906.html)
- [RFC 3110: RSA/SHA-1 SIGs and RSA KEYs in the Domain Name System](https://www.rfc-editor.org/rfc/rfc3110.html)
- [BIND 9 Administrator Reference Manual: DNSSEC and dnssec-policy](https://bind9.readthedocs.io/en/stable/dnssec.inc.html)
- [Knot DNS Configuration Reference](https://knot.pages.nic.cz/knot-dns/master/html/reference.html)
- [PowerDNS pdnsutil and DNSSEC](https://doc.powerdns.com/authoritative/dnssec/pdnsutil.html)
