# dkim.key: DKIM public keys
Tool: dkim-record | Advisory actions: 1, 3

## What it checks

Queries the TXT record at selector._domainkey.domain and grades the published key type and public-key strength. RSA keys are decoded as SubjectPublicKeyInfo with a PKCS#1 fallback. Ed25519 keys are decoded as 32 raw bytes. The tool never emits public-key bytes and does not verify message signatures.

## How it checks it

TXT character strings are concatenated before the bounded DKIM tag parser runs. The parser reads the p= value and key type, validates supported key encodings, and reports only key type, encoding, and RSA bit count. A known key type whose public key cannot be decoded makes dkim.record.invalid reachable. DNSSEC is not validated for the TXT answer.

For check, selector candidates come from --dkim-selector and supported OpenDKIM, Rspamd, and Stalwart settings. Dynamic or indirect values are reported as value_unresolved. Stalwart 0.10 and later keeps much configuration in its store, so the on-disk TOML file may not expose active selectors.

## Why it matters

Receivers use the published DKIM key to verify signatures. Short RSA keys or an unknown key encoding can make signatures weak or unusable. This check observes the DNS key; it does not test every signer, mail stream, receiver, or signature.

## What to do

### OpenDKIM

Generate a 3072-bit RSA key, publish its TXT record, and point the active selector configuration at the matching private key.

```sh
opendkim-genkey -b 3072 -d example.org -D /etc/opendkim/keys -s mail2026
```

```conf
Domain example.org
Selector mail2026
KeyTable file:/etc/opendkim/KeyTable
```

### Rspamd

Generate a 3072-bit key pair, publish the emitted TXT record, and keep the private key readable only by the signing service.

```sh
rspamadm dkim_keygen -d example.org -s mail2026 -b 3072 -k mail2026.private > mail2026.txt
```

### Stalwart

Check the active domain and selector in the Stalwart management store, publish the matching TXT record, and verify that the selector used for signing is the one queried here.

```toml
[signature.example]
domain = "example.org"
selector = "mail2026"
```

Stalwart 0.10 and later may keep these settings in its store rather than this file; use its active domain configuration and DNS record view.

## Results

### dkim.key.rsa_3072_or_more
Catalog: dkim-record pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: dkim-record/cnsa: CNSA 1.0 permits RSA-3072 for the transition; CNSA 2.0 requires ML-DSA-87

The decoded RSA modulus is at least 3072 bits. CNSA 2.0 requires ML-DSA-87, which DKIM does not currently define as a key type.

### dkim.key.rsa_2048_to_3071
Catalog: dkim-record pragmatic=warn@advisory-3; cnsa=fail@cnsa-1.0
Catalog note: dkim-record/cnsa: CNSA 1.0 specifies a 3072-bit RSA minimum; CNSA 2.0 requires ML-DSA-87

The RSA modulus is below 3072 bits. Rotate to an RSA-3072-or-larger key and publish it under a new selector before retiring the old record.

### dkim.key.rsa_below_2048
Catalog: dkim-record pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0

The RSA modulus is below 2048 bits. Replace it with at least RSA-3072 and confirm that the signer and DNS publish the same active selector.

### dkim.key.ed25519
Catalog: dkim-record pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: dkim-record/cnsa: PP-26-4956 action 1 flags EdDSA; CNSA 2.0 requires ML-DSA-87

The TXT record contains an Ed25519 public key. Keep compatibility with recipient software in view; this key type is not the CNSA 1.0 transition target.

### dkim.key.unknown_type
Catalog: dkim-record pragmatic=error@none; cnsa=error@none

The key type is unsupported or cannot be identified. Check the k= tag and publish a supported DKIM public-key encoding.

## References

- [RFC 6376: DomainKeys Identified Mail (DKIM) Signatures](https://www.rfc-editor.org/rfc/rfc6376.html)
- [RFC 8301: Cryptographic Algorithm and Key Usage Update to DKIM](https://www.rfc-editor.org/rfc/rfc8301.html)
- [RFC 8463: A New Cryptographic Signature Method for DKIM](https://www.rfc-editor.org/rfc/rfc8463.html)
- [opendkim-genkey(8) — DKIM filter key generation tool](https://manpages.debian.org/unstable/opendkim-tools/opendkim-genkey.8.en.html)
- [DKIM signing module — Rspamd documentation](https://docs.rspamd.com/modules/dkim_signing/)
- [DKIM overview — Stalwart documentation](https://www.stalwart.email/docs/mta/authentication/dkim/)
