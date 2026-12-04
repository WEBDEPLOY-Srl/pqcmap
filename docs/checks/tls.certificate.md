# tls.certificate: TLS certificate keys
Tool: tls | Advisory actions: 3, 4

## What this check does

The probe records the leaf certificate's public-key algorithm, signature algorithm, validity dates, subject and issuer. It records whether system-root verification succeeds. It does not report certificate validity as a finding. Intermediary keys are listed separately.

## Why it matters

The advisory calls for post-quantum roots of trust and replacement of certificates and signing keys. RSA-3072 and P-384 are interim classical options; P-256, Ed25519 and RSA-2048 receive weaker outcomes.

## Results

### tls.certificate.key_mldsa_87

Leaf uses ML-DSA-87. Pass in both profiles (cnsa-2.0).

### tls.certificate.key_mldsa_44_or_65

Leaf uses ML-DSA-44 or ML-DSA-65. Pragmatic pass (valsorda); cnsa warn (cnsa-2.0).

### tls.certificate.key_rsa_3072_or_more

Leaf uses RSA with at least 3072 bits. Pragmatic pass (cnsa-1.0); cnsa warn (cnsa-1.0).

### tls.certificate.key_p384

Leaf uses ECDSA P-384. Pragmatic pass (cnsa-1.0); cnsa warn (cnsa-1.0).

### tls.certificate.key_p521

Leaf uses ECDSA P-521. Pragmatic pass; cnsa warn (advisory-1).

### tls.certificate.key_p256

Leaf uses ECDSA P-256. Pragmatic warn; cnsa fail (advisory-1).

### tls.certificate.key_other_ecdsa

Leaf uses ECDSA on a curve other than P-256, P-384, or P-521. Fail in both profiles (advisory-1).

### tls.certificate.key_ed25519

Leaf uses Ed25519. Pragmatic warn; cnsa fail (advisory-1).

### tls.certificate.key_rsa_2048_to_3071

Leaf uses RSA from 2048 through 3071 bits. Pragmatic warn (advisory-3); cnsa fail (cnsa-1.0).

### tls.certificate.key_rsa_below_2048

Leaf uses RSA below 2048 bits. Fail in both profiles (local-policy and cnsa-1.0).

### tls.certificate.key_dsa

Leaf uses DSA. Fail in both profiles (local-policy and cnsa-1.0).

### tls.certificate.signature_sha1

Leaf certificate signature uses SHA-1. Fail in both profiles (local-policy and cnsa-1.0).

### tls.certificate.signature_md5

Leaf certificate signature uses MD5. Fail in both profiles (local-policy and cnsa-1.0).

### tls.certificate.chain_below_leaf

At least one recorded chain key is below the leaf key's local comparison rank. Informational in both profiles; the chain is reported for operator review.

## How to fix

### Caddy

For Caddy with ACME, configure `key_type p384` where supported. Coordinate certificate rotation with relying clients.

### nginx

Install a replacement certificate and key from an approved issuer. Check the current nginx and OpenSSL documentation for certificate format support.

### HAProxy

Install the replacement certificate bundle through the normal certificate deployment process. Verify the installed key type before reloading.

### Stalwart

Configure the ACME certificate key type if the installed release supports it; otherwise track the issuer limitation and check its current documentation.

## How to verify

Inspect the served leaf certificate with a TLS client and confirm its public-key type, bit size and signature algorithm. `pqgrade` does not transmit certificate PEM or private-key material.

## References

NSA advisory PP-26-4956 actions 3 and 4; CNSA 2.0 and CNSA 1.0 Table II; Filippo Valsorda, 2026-12-02.
