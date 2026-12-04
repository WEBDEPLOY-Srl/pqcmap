# ssh.kex: SSH key exchange algorithms
Tool: ssh | Advisory actions: 1, 2, 6

## What this check does

The probe reads the server banner and `SSH_MSG_KEXINIT`. It makes no key exchange and sends no authentication. Findings grade the offered set. `serverOrder` is descriptive only: RFC 4253 section 7.1 selects from the client's preference order. `predictedSelection` is a prediction using the OpenSSH 10.6 default profile, never an observed negotiation.

## Why it matters

Key exchange protects confidentiality. Traffic recorded before a server adopts a post-quantum hybrid may be decrypted later. DH group exchange's modulus is not visible without performing key exchange, so its result is fail-closed.

## Results

### ssh.kex.mlkem_hybrid_offered

The server offers `mlkem768x25519-sha256` or `mlkem768nistp256-sha256`. Pragmatic pass (valsorda); cnsa warn (cnsa-2.0).

### ssh.kex.mlkem1024_p384_offered

The server offers `mlkem1024nistp384-sha384`, the ML-KEM-1024/P-384 hybrid. Pass in both profiles (cnsa-2.0). The method is defined by informational [RFC 10042](https://datatracker.ietf.org/doc/rfc10042/).

### ssh.kex.sntrup_only_pq_offered

The server offers sntrup as its only post-quantum key exchange. Pragmatic warn (local-policy); cnsa fail (cnsa-2.0).

### ssh.kex.no_pq_kex_offered

No recognized post-quantum key exchange is offered. Fail in both profiles (advisory-2).

### ssh.kex.weak_curve_kex_offered

The server offers `curve25519-sha256`, `curve25519-sha256@libssh.org`, or `ecdh-sha2-nistp256`. Pragmatic info for compatibility; cnsa fail (advisory-1).

### ssh.kex.ecdh_p384_offered

The server offers `ecdh-sha2-nistp384`. Pragmatic info; cnsa warn (cnsa-1.0).

### ssh.kex.ecdh_p521_offered

The server offers `ecdh-sha2-nistp521`. Pragmatic info; cnsa warn (advisory-1).

### ssh.kex.ffdh_3072_or_more_offered

The server offers a finite-field DH group with at least a 3072-bit modulus. Pragmatic info; cnsa warn (cnsa-1.0).

### ssh.kex.dh_gex_offered

The server offers `diffie-hellman-group-exchange-sha256`; the modulus is not observed. Pragmatic warn and cnsa fail (local-policy, fail-closed).

### ssh.kex.weak_kex_offered

The server offers SHA-1 key exchange or a flagged weak finite-field group. Fail in both profiles (local-policy and cnsa-1.0).

## How to fix

### OpenSSH

On OpenSSH 9.9 or later, configure `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256` while older clients remain. Remove `diffie-hellman-group-exchange-sha256`. Gate new names by installed version; older servers reject unknown algorithms. OpenSSH 10.0 and later offers ML-KEM by default when `KexAlgorithms` is unset.

## How to verify

Run `pqgrade scan ssh://host:22`. On the server, inspect effective policy with `sshd -T`. A real negotiated algorithm requires a separate authenticated or unauthenticated SSH session and is outside this probe.

## References

NSA advisory PP-26-4956 actions 1, 2, and 6; RFC 4253 section 7.1; OpenSSH post-quantum documentation; Filippo Valsorda, 2026-12-02.
