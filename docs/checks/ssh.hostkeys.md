# ssh.hostkeys: SSH host key algorithms
Tool: ssh | Advisory actions: 3, 4

## What this check does

The probe reads host-key algorithm names from the server's `SSH_MSG_KEXINIT`. It does not request or receive a host key and cannot infer RSA key size from the algorithm name.

## Why it matters

Host keys authenticate SSH servers. The advisory calls for replacing vulnerable signing keys; a post-quantum host key is a distinct requirement from post-quantum key exchange.

## Results

### ssh.hostkeys.mldsa_hybrid_offered

The server offers `ssh-mldsa44-ed25519`. Pragmatic pass (valsorda); cnsa warn (cnsa-2.0).

### ssh.hostkeys.no_pq_hostkey_offered

The server offers no recognized post-quantum host key. Pragmatic warn (valsorda); cnsa fail (cnsa-2.0).

### ssh.hostkeys.ecdsa_p256_offered

The server offers ECDSA P-256. Pragmatic warn; cnsa fail (advisory-1).

### ssh.hostkeys.ecdsa_p384_offered

The server offers ECDSA P-384. Pragmatic info; cnsa warn (cnsa-1.0).

### ssh.hostkeys.ecdsa_p521_offered

The server offers ECDSA P-521. Pragmatic info; cnsa warn (advisory-1).

### ssh.hostkeys.ed25519_offered

The server offers Ed25519. Pragmatic info; cnsa fail (advisory-1).

### ssh.hostkeys.rsa_offered

The server offers an RSA host key. Its size is not observed by this read-only probe. Informational in both profiles.

### ssh.hostkeys.dsa_offered

The server offers DSA. Fail in both profiles (local-policy and cnsa-1.0).

## How to fix

### OpenSSH

OpenSSH 10.6 supports `ssh-mldsa44-ed25519` host keys. Create and deploy a supported host key, then allow it in `HostKeyAlgorithms`. Retain compatible algorithms only as long as required clients need them. Check the installed release documentation before changing server policy.

## How to verify

Run `pqgrade scan ssh://host:22` to inspect offered names. Inspect key files locally with OpenSSH tooling to confirm the configured key types and sizes; do not share private key contents.

## References

NSA advisory PP-26-4956 actions 3 and 4; CNSA 2.0 and CNSA 1.0 Table II; OpenSSH post-quantum documentation; Filippo Valsorda, 2026-12-02.
