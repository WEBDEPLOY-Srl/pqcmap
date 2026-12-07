# dnssec.ds: DNSSEC delegation digests
Tool: dnssec-zone | Advisory actions: none

## What it checks

Queries DS at the confirmed zone apex and grades the digest type and its expected byte length. It does not recompute the DS from DNSKEY data or validate the parent-child chain.

## How it checks it

DS RDATA is bounded and decoded as key tag, DNSKEY algorithm, digest type, and digest. Supported digest lengths are checked before grading: type 1 is 20 bytes, 2 is 32, 3 is 32, 4 is 48, 5 is 32, and 6 is 32. A known digest with an incorrect length is reported as digest_unknown. The resolver and wire limits are shared with dnssec.keys.

## Why it matters

A DS record connects a child zone's DNSKEY to its parent delegation. SHA-1 digest type 1 is prohibited for delegation by current IANA guidance. SHA-256 type 2 is RECOMMENDED; SHA-384 type 4 is also permitted and is the CNSA 1.0 DS target. Publish a DS that matches the active key and keep the old DS until the rollover is safe.

## What to do

### BIND

Publish the DS generated from the active DNSKEY at the parent. Use digest type 2 or 4 and verify the tag, algorithm, digest, and parent-zone publication.

```zone
example.org. IN DS <key-tag> <dnskey-algorithm> 2 <sha256-digest>
; SHA-384 is digest type 4
```

### Knot DNS

Use the DNSKEY and DS export for the active key, then send the parent a DS using digest type 2 or 4. Do not remove the previous DS before the rollover completes.

```zone
example.org. IN DS <key-tag> <dnskey-algorithm> 4 <sha384-digest>
```

### PowerDNS

PowerDNS supports explicit CDS digest types. Review the output and the parent update before switching digest type.

```sh
pdnsutil zone set-publish-cds example.org 2,4
pdnsutil zone export-ds example.org
```

## Results

### dnssec.ds.digest_sha1
Catalog: dnssec-zone pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0

Digest type 1 uses SHA-1 and IANA marks it MUST NOT for delegation. Replace it with digest type 2 or 4, after confirming the matching key tag and DNSKEY algorithm.

### dnssec.ds.digest_sha256
Catalog: dnssec-zone pragmatic=info@local-policy; cnsa=warn@cnsa-1.0
Catalog note: dnssec-zone/cnsa: CNSA 1.0 specifies SHA-384 for DS

Digest type 2 uses SHA-256 and is IANA RECOMMENDED for delegation. CNSA 1.0 specifies SHA-384, so use digest type 4 when following that profile.

### dnssec.ds.digest_sha384
Catalog: dnssec-zone pragmatic=info@cnsa-1.0; cnsa=info@cnsa-1.0

Digest type 4 uses SHA-384 and is permitted by IANA. Confirm parent-zone and registrar support before a planned DS rollover.

### dnssec.ds.digest_gost94
Catalog: dnssec-zone pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0

Digest type 3 is GOST R 34.11-94, which IANA marks MUST NOT. Replace the DS with type 2 or 4.

### dnssec.ds.digest_gost12_or_sm3
Catalog: dnssec-zone pragmatic=warn@local-policy; cnsa=fail@cnsa-1.0
Catalog note: dnssec-zone/cnsa: CNSA 1.0 specifies SHA-384 for DS

Digest types 5 and 6 are GOST 2012 and SM3. IANA assigns MAY, but CNSA 1.0 specifies SHA-384 for DS. Prefer type 4 for that profile.

### dnssec.ds.digest_unknown
Catalog: dnssec-zone pragmatic=error@none; cnsa=error@none

The digest type is unrecognized or the digest length does not match its registered type. Recheck the parent DS generated for the currently published DNSKEY.

### dnssec.ds.missing
Catalog: dnssec-zone pragmatic=info@local-policy; cnsa=info@local-policy

No DS was returned at the apex. If the zone is intended to be secure, publish a matching DS in the parent after the DNSKEY has been published and validated operationally.

## References

- [DNSSEC Delegation Signer (DS) RR Type Digest Algorithms — IANA](https://www.iana.org/assignments/ds-rr-types)
- [RFC 4034: Resource Records for the DNS Security Extensions](https://www.rfc-editor.org/rfc/rfc4034.html)
- [RFC 9904: DNSSEC Cryptographic Algorithm Recommendation Update Process](https://www.rfc-editor.org/rfc/rfc9904.html)
- [RFC 9905: Cryptographic Algorithm Recommendations for DNSSEC](https://www.rfc-editor.org/rfc/rfc9905.html)
- [RFC 9906: DNSSEC Algorithm Deprecation](https://www.rfc-editor.org/rfc/rfc9906.html)
- [RFC 9558: Use of GOST 2012 Signature Algorithms in DNSKEY and RRSIG Resource Records for DNSSEC](https://www.rfc-editor.org/rfc/rfc9558.html)
- [RFC 9563: SM2 Digital Signature Algorithm for DNSSEC](https://www.rfc-editor.org/rfc/rfc9563.html)
- [PowerDNS pdnsutil manual](https://doc.powerdns.com/authoritative/manpages/pdnsutil.1.html)
