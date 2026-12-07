# DNS scanning

pqcmap has two DNS tools:

- `dnssec-zone` scans a zone name with `dnssec://ZONE`.
- `dkim-record` scans a selector record with `dkim://SELECTOR._domainkey.DOMAIN`.

Examples:

```sh
pqcmap scan --resolver 192.0.2.53 dnssec://example.org
pqcmap scan --resolver 192.0.2.53 dkim://mail2026._domainkey.example.org
pqcmap check --resolver 192.0.2.53 --dkim-selector mail2026
```

A DNS response is untrusted input. pqcmap reports published algorithms, keys, tags, and delegation metadata. It does not validate DNSSEC signatures, delegation chains, or message DKIM signatures. A forged or altered resolver response can therefore change the reported observation.

## Resolver and transport

The default resolver source is `/etc/resolv.conf`, opened through `discover.OpenUnderRoots` with these roots:

- `/etc`
- `/run/systemd/resolve`
- `/run/NetworkManager`
- `/run/resolvconf`

pqcmap accepts the first three numeric nameserver addresses. A malformed nameserver line is skipped and reported as a notice. The repeatable query client uses UDP, then TCP for a truncated or oversized UDP response. TCP uses the two-byte DNS message length prefix. It retries at most twice per transport and never changes resolver address during one query.

In `check`, operator-approved `--allow-root` directories are appended to these roots for the same handle-bound walk.

Use `--resolver IP[:port]` to select one numeric resolver. This bypasses `resolv.conf`. DNS scanning on non-Linux platforms requires `--resolver`; without it, pqcmap reports that the flag is required. The client does not use DoH, DoT, or port 853.

Each query uses one absolute deadline: the earlier of its timeout and the parent context deadline. A DNS target has a total budget of three times `--timeout`. Resolver reads are cached once for a multi-target `check` or `scan` run.

## Wire bounds

| Input | Bound or rule |
|---|---|
| DNS message | 65,535 bytes |
| Resource records | 64 per section |
| DNS name | 255 wire octets, 127 labels, 253 presentation bytes |
| Compression | backward pointers to known name boundaries; at most 32 hops |
| DKIM TXT RDATA | at most 64 character strings |
| OpenDKIM selector configuration | 1 MiB total input, 64 KiB per line, 10,000 lines, 8 files, 256 selectors |

The query ID comes from `crypto/rand`. Queries set EDNS0 size 1232 and clear the DO bit. The parser matches the transaction ID and echoed question, skips unknown RDATA by RDLENGTH, rejects malformed labels, and caps work before returning findings. A parser cap is a `parse_error`; malformed DNS wire data is `protocol`; silence is `timeout`. NXDOMAIN and NODATA are graded as DNS findings. SERVFAIL and REFUSED are reported as DNS errors.

## DNSSEC zone scan

`dnssec-zone` walks SOA answers toward a zone apex, bounded to 8 labels and 8 queries per name. An SOA owner is accepted only when it equals the queried name or is a label-wise ancestor, and is not root or a top-level domain. NXDOMAIN at any apex-walk step is inconclusive; the authority SOA in a negative response is never graded as the candidate zone apex. An unrelated SOA owner, including a CDN zone, is ignored while the walk continues. Reaching root or a top-level domain makes the scan inconclusive; `check` also adds an unchecked note. Single-label names are not DNSSEC candidates.

The apex's DNSKEY and DS answers are filtered by owner name. DNSKEYs without the ZONE flag are ignored. Keys with REVOKE are recorded as evidence and are not graded as active keys. RSA DNSKEY modulus sizes follow RFC 3110. DS digest types are checked against their registered digest lengths before classification.

In local `check` mode, zone candidates come from explicit names, Caddy and nginx site names, Postfix host and domain settings, and the system hostname. Names are normalized, sorted, deduplicated after apex resolution, and capped at 32 zones; extra candidates produce a `truncated` unchecked note.

The IANA algorithm and digest registries supply informational status rows. Strength outcomes follow pqcmap's catalog anchors. Algorithms 18 and 19 are ML-DSA-44 variants, not ML-DSA-87. No DNSSEC code point for ML-DSA-87 exists. The pragmatic ML-DSA-44 pass is reachable only where resolvers support those algorithms; the CNSA 2.0 row remains warn. Use ECDSAP384SHA384 or RSA-3072 for the interim transition.

See [dnssec.keys](checks/dnssec.keys.md), [dnssec.ds](checks/dnssec.ds.md), and [dnssec.zone](checks/dnssec.zone.md) for every reason, profile outcome, anchor, and remediation.

## DKIM record scan

`dkim-record` sends a TXT query for `SELECTOR._domainkey.DOMAIN`. It concatenates the TXT character strings, parses the bounded tag list, and decodes `p=` for supported `k=rsa` and `k=ed25519` records. RSA accepts SubjectPublicKeyInfo and PKCS#1 encodings; Ed25519 requires 32 raw public-key bytes. Public-key bytes are never included in the report.

The `v=` tag is optional; when present it must be first and equal `DKIM1`. Unknown tags are ignored. Duplicate known tags and a missing `p=` are invalid. An empty `p=` marks a revoked key. Failure to decode a known key type produces `dkim.record.invalid`.

For local `check`, pass `--dkim-selector` one or more times, or use selector metadata discovered from OpenDKIM, Rspamd, and Stalwart. DKIM candidates and `dkim_selector_unknown` are limited to mail domains: Postfix `mydomain` and the parent of `myhostname`, plus domains in selector configuration. Selector labels may contain dots. Dynamic or indirect values are reported as `value_unresolved`; they never become DNS names silently.

OpenDKIM configuration is read through approved roots. KeyTable files are restricted to `/etc/opendkim/` and `/etc/dkimkeys/`; external `dsn:` or `ldap:` lookups are not resolved. Rspamd global selectors that depend on `use_domain` and Stalwart macros are reported as unresolved. Stalwart 0.10 and later may keep active settings in its store, so its configuration file can omit the selector in use.

See [dkim.key](checks/dkim.key.md) and [dkim.record](checks/dkim.record.md) for each reason, profile outcome, anchor, and remediation.

## References

- [DNS Security Algorithm Numbers — IANA](https://www.iana.org/assignments/dns-sec-alg-numbers)
- [DS RR Type Digest Algorithms — IANA](https://www.iana.org/assignments/ds-rr-types)
- [RFC 2308: Negative Caching of DNS Queries](https://www.rfc-editor.org/rfc/rfc2308.html)
- [RFC 3110: RSA/SHA-1 SIGs and RSA KEYs in the Domain Name System](https://www.rfc-editor.org/rfc/rfc3110.html)
- [RFC 4034: Resource Records for the DNS Security Extensions](https://www.rfc-editor.org/rfc/rfc4034.html)
- [RFC 6376: DomainKeys Identified Mail (DKIM) Signatures](https://www.rfc-editor.org/rfc/rfc6376.html)
- [RFC 8301: Cryptographic Algorithm and Key Usage Update to DKIM](https://www.rfc-editor.org/rfc/rfc8301.html)
- [RFC 8463: A New Cryptographic Signature Method for DKIM](https://www.rfc-editor.org/rfc/rfc8463.html)
- [RFC 9904: DNSSEC Cryptographic Algorithm Recommendation Update Process](https://www.rfc-editor.org/rfc/rfc9904.html)
- [RFC 9905: Cryptographic Algorithm Recommendations for DNSSEC](https://www.rfc-editor.org/rfc/rfc9905.html)
- [RFC 9906: DNSSEC Algorithm Deprecation](https://www.rfc-editor.org/rfc/rfc9906.html)
