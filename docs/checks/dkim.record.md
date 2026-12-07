# dkim.record: DKIM record properties
Tool: dkim-record | Advisory actions: none

## What it checks

Queries the TXT RRset at selector._domainkey.domain and checks DKIM record count, tag syntax, hash permissions, testing and revocation state. This is a DNS publication check; it does not verify a DKIM-Signature on a message.

## How it checks it

TXT character strings are concatenated before parsing. The v= tag is optional; when present it must be first and equal DKIM1. Unknown tags are ignored, duplicate known tags are invalid, and p= is required. An empty p= marks a revoked key. The scanner reports separate findings for each record property and sends undecodable known key types to dkim.record.invalid.

## Why it matters

Receivers need one usable public key at the selector name. A SHA-1 permission, revoked key, test-mode marker, malformed value, or duplicate TXT record can undermine signing or verification. Publish the new record before retiring an old selector and allow for DNS cache expiry.

## What to do

### OpenDKIM

Generate and publish a replacement record with a 3072-bit RSA key. Remove h=sha1; use only SHA-256 where an h= tag is present. Keep the key table and DNS selector aligned.

```sh
opendkim-genkey -b 3072 -d example.org -D /etc/opendkim/keys -s mail2026
```

```zone
mail2026._domainkey IN TXT "v=DKIM1; k=rsa; h=sha256; p=<base64-public-key>"
```

### Rspamd

Generate a 3072-bit replacement key and publish the emitted TXT value. Remove h=sha1 from the published record and keep only one active record per selector.

```sh
rspamadm dkim_keygen -d example.org -s mail2026 -b 3072 -k mail2026.private > mail2026.txt
```

### Stalwart

Use the active domain's signing configuration and generated DNS record. Stalwart 0.10 and later may store these settings outside the configuration file.

```toml
[signature.example]
domain = "example.org"
selector = "mail2026"
```

## Results

### dkim.record.sha1_permitted
Catalog: dkim-record pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0

The record's h= tag permits SHA-1. Remove sha1 from h= and configure signing to use rsa-sha256; publish the updated TXT record at the active selector.

### dkim.record.revoked
Catalog: dkim-record pragmatic=info@local-policy; cnsa=info@local-policy

The record has an empty p= value, which revokes this public key. Publish a new selector and matching key if signing should continue; remove stale records after the transition.

### dkim.record.testing
Catalog: dkim-record pragmatic=info@local-policy; cnsa=info@local-policy

The t=y flag marks the key as testing. Remove the testing flag after validation if the selector is used for production signing.

### dkim.record.missing
Catalog: dkim-record pragmatic=info@local-policy; cnsa=info@local-policy

No TXT record was returned for the selector. Check the selector, domain, authoritative zone, and propagation state; publish the matching public key if this selector should sign mail.

### dkim.record.multiple
Catalog: dkim-record pragmatic=error@none; cnsa=error@none

More than one DKIM record was returned for the selector. Remove stale or duplicate records so the name publishes one intended key.

### dkim.record.invalid
Catalog: dkim-record pragmatic=error@none; cnsa=error@none

The tag list is malformed, a known tag is duplicated, p= is missing, or a supported key type cannot be decoded. Correct the TXT value and verify that the base64 key matches the signing key.

## References

- [RFC 6376: DomainKeys Identified Mail (DKIM) Signatures](https://www.rfc-editor.org/rfc/rfc6376.html)
- [RFC 8301: Cryptographic Algorithm and Key Usage Update to DKIM](https://www.rfc-editor.org/rfc/rfc8301.html)
- [RFC 8463: A New Cryptographic Signature Method for DKIM](https://www.rfc-editor.org/rfc/rfc8463.html)
- [opendkim-genkey(8) — DKIM filter key generation tool](https://manpages.debian.org/unstable/opendkim-tools/opendkim-genkey.8.en.html)
- [DKIM signing module — Rspamd documentation](https://docs.rspamd.com/modules/dkim_signing/)
- [DKIM overview — Stalwart documentation](https://www.stalwart.email/docs/mta/authentication/dkim/)
