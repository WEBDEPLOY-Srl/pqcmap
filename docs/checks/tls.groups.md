# tls.groups: TLS key exchange groups
Tool: tls | Advisory actions: 1, 2, 6

## What this check does

The probe records the group selected by a baseline TLS handshake, then makes one handshake for each of eight groups. A group is accepted only when the handshake completes and selects that group. Rejection requires an explicit server alert. Other failures are inconclusive. A failed baseline suppresses all membership findings.

## Why it matters

Hybrid key exchange protects recorded traffic against future quantum decryption. Classical-only groups remain downgrade paths when the server accepts them. Server preference and client key shares can affect the default selection.

## Results

### tls.groups.default_hybrid_cnsa

The default handshake selected SecP384r1MLKEM1024 or MLKEM1024. Target outcome: pass in both profiles, anchored to cnsa-2.0.

### tls.groups.default_hybrid

The default handshake selected X25519MLKEM768 or SecP256r1MLKEM768. Target outcome: pragmatic pass (valsorda); cnsa warn (cnsa-2.0).

### tls.groups.default_classical_pq_available

A classical group was selected while a hybrid was accepted alone. The server offers a hybrid but did not select it by default. Pragmatic warn (advisory-5); cnsa fail (advisory-2).

### tls.groups.default_classical_no_pq

A classical group was selected and all hybrid membership probes were explicitly rejected. Fail in both profiles (advisory-2).

### tls.groups.classical_accepted_alone

X25519 or P-256 completed a single-group handshake. Pragmatic warn; cnsa fail (advisory-2).

### tls.groups.p384_accepted_alone

P-384 completed a single-group handshake. Informational in both profiles (cnsa-1.0).

### tls.groups.p521_accepted_alone

P-521 completed a single-group handshake. Pragmatic info; cnsa warn (advisory-1). CNSA 1.0 Table II names P-384, not P-521.

### tls.groups.no_interim_fallback

Both P-384 and P-521 were explicitly rejected alone. Pragmatic info (local-policy); cnsa warn (cnsa-1.0).

### tls.groups.pq_only

All four classical groups were explicitly rejected alone. Pass in both profiles (advisory-2).

### tls.groups.inconclusive

At least one group probe did not complete or receive an explicit rejection. Outcome error. See the listed group and stable error code; no membership claim is made for it.

## How to fix

### Caddy

For Caddy 2.10 or later, configure `tls { curves x25519mlkem768 secp384r1 }` globally or per site.

### nginx

Configure `ssl_ecdh_curve X25519MLKEM768:secp384r1;`. Verify parameter support against the installed nginx and OpenSSL manuals before deployment.

### HAProxy

Configure `ssl-default-bind-curves X25519MLKEM768:secp384r1`. Verify the parameter against the installed HAProxy manual before deployment.

### Stalwart

Stalwart uses rustls. Group restriction support is unverified; check the installed version's configuration reference before changing it.

### Go servers

Set `tls.Config.CurvePreferences` to `[]tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}`.

## How to verify

Run `pqgrade scan tls://host:443`. Independently offer one group at a time with a TLS client and confirm the negotiated group or explicit alert. A group present in a ClientHello is not proof that the server accepts it.

## References

NSA advisory PP-26-4956 actions 1, 2, 5, and 6; CNSA 2.0 and CNSA 1.0 Table II; RFC 10024; Filippo Valsorda, 2026-12-02.
