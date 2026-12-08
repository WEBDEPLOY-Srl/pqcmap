# ssh.kex: SSH key exchange algorithms
Tool: ssh, ssh-client-config, sshd-config | Advisory actions: 1, 2, 6

## What it checks

The reason codes grade key exchange algorithms advertised by an SSH server. `serverOrder` is descriptive; RFC 4253 selects using the client's preference order. `predictedSelection` is a prediction under the OpenSSH 10.6 default profile, never a negotiated result.

## How it checks it

The probe opens one TCP connection, reads the server identification banner, then reads `SSH_MSG_KEXINIT`. If the server does not send KEXINIT before the read timeout, the client sends its KEXINIT and reads the server packet. It sends no key exchange, authentication, password, or application data. The identification line is bounded at 4096 bytes and the server may send at most 32 identification lines; the SSH packet parser bounds packet size and fields. Remote text is sanitized before it is recorded. The tool does not read server files.

The `sshd-config` local audit applies the same grades to the key exchange list derived from the server's configuration files (or from `sshd -T`), without connecting; see [sshd.config](sshd.config.md) for how the list is derived.

The `ssh-client-config` local audit grades the `KexAlgorithms` list the OpenSSH client proposes, derived from `/etc/ssh/ssh_config` and the files it includes, without connecting; see [sshconfig.config](sshconfig.config.md) for how the list is derived. For a client the list is what ssh is willing to propose or accept for every connection; the server still picks from it. The client defaults are `KEX_CLIENT_KEX`: from OpenSSH 10.0 they keep the finite-field methods the server default dropped, so a stock 10.x client lists `diffie-hellman-group-exchange-sha256`, `diffie-hellman-group16-sha512`, `diffie-hellman-group18-sha512` and `diffie-hellman-group14-sha256`.

## Why it matters

Key exchange protects confidentiality. Recorded traffic may be exposed to future quantum decryption when a connection negotiates only classical key exchange. Group exchange's negotiated modulus is unavailable without performing key exchange, so the grade treats it conservatively. Anchors: PP-26-4956 actions 1, 2 and 6; CNSA 1.0 and CNSA 2.0.

## What to do

### OpenSSH

Enable supported post-quantum methods for the deployed release; remove obsolete groups. Example for releases supporting these names:

```text
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
```

Check `sshd -T` and the installed OpenSSH release documentation before rollout. Older servers reject unknown names.

## Results

### ssh.kex.mlkem_hybrid_offered
Catalog: ssh pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog note: ssh/cnsa: CNSA 2.0 specifies ML-KEM-1024; offered hybrid uses ML-KEM-768
Catalog: sshd-config pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog: ssh-client-config pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog note: sshd-config/cnsa: CNSA 2.0 specifies ML-KEM-1024; offered hybrid uses ML-KEM-768
Catalog note: ssh-client-config/cnsa: CNSA 2.0 specifies ML-KEM-1024; offered hybrid uses ML-KEM-768

The server offers `mlkem768x25519-sha256` or `mlkem768nistp256-sha256`. Pragmatic: pass (valsorda); CNSA: warn (cnsa-2.0). Action: keep a supported hybrid enabled and assess whether a CNSA-sized method is required.

### ssh.kex.mlkem1024_p384_offered
Catalog: ssh pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: sshd-config pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: ssh-client-config pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0

The server offers `mlkem1024nistp384-sha384`. Pragmatic: pass (cnsa-2.0); CNSA: pass (cnsa-2.0). Action: retain the method while validating client compatibility.

### ssh.kex.sntrup_only_pq_offered
Catalog: ssh pragmatic=warn@local-policy; cnsa=fail@cnsa-2.0
Catalog note: ssh/cnsa: CNSA 2.0 specifies ML-KEM-1024; sntrup is not a CNSA 2.0 algorithm
Catalog: sshd-config pragmatic=warn@local-policy; cnsa=fail@cnsa-2.0
Catalog: ssh-client-config pragmatic=warn@local-policy; cnsa=fail@cnsa-2.0
Catalog note: sshd-config/cnsa: CNSA 2.0 specifies ML-KEM-1024; sntrup is not a CNSA 2.0 algorithm
Catalog note: ssh-client-config/cnsa: CNSA 2.0 specifies ML-KEM-1024; sntrup is not a CNSA 2.0 algorithm

sntrup is the only recognized post-quantum key exchange offered. Pragmatic: warn (local-policy); CNSA: fail (cnsa-2.0). Action: add a CNSA 2.0 method where the server supports it.

### ssh.kex.no_pq_kex_offered
Catalog: ssh pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: sshd-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: ssh-client-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2

No recognized post-quantum key exchange is offered. Pragmatic: fail (advisory-2); CNSA: fail (advisory-2). Action: upgrade or configure a server that offers a supported hybrid method.

### ssh.kex.weak_curve_kex_offered
Catalog: ssh pragmatic=info@advisory-1; cnsa=fail@advisory-1
Catalog note: ssh/cnsa: PP-26-4956 action 1 flags curves other than P-384/P-521
Catalog: sshd-config pragmatic=info@advisory-1; cnsa=fail@advisory-1
Catalog: ssh-client-config pragmatic=info@advisory-1; cnsa=fail@advisory-1
Catalog note: sshd-config/cnsa: PP-26-4956 action 1 flags curves other than P-384/P-521
Catalog note: ssh-client-config/cnsa: PP-26-4956 action 1 flags curves other than P-384/P-521

The server offers X25519 or P-256 classical key exchange. Pragmatic: info (advisory-1); CNSA: fail (advisory-1). Action: remove flagged groups when required clients support the remaining methods.

### ssh.kex.ecdh_p384_offered
Catalog: ssh pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: ssh/cnsa: CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-KEM-1024
Catalog: sshd-config pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: ssh-client-config pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: sshd-config/cnsa: CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-KEM-1024
Catalog note: ssh-client-config/cnsa: CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-KEM-1024

The server offers ECDH P-384. Pragmatic: info (cnsa-1.0); CNSA: warn (cnsa-1.0). Action: keep it as a classical interim option while enabling a post-quantum hybrid.

### ssh.kex.ecdh_p521_offered
Catalog: ssh pragmatic=info@advisory-1; cnsa=warn@advisory-1
Catalog note: ssh/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog: sshd-config pragmatic=info@advisory-1; cnsa=warn@advisory-1
Catalog: ssh-client-config pragmatic=info@advisory-1; cnsa=warn@advisory-1
Catalog note: sshd-config/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog note: ssh-client-config/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only

The server offers ECDH P-521. Pragmatic: info (advisory-1); CNSA: warn (advisory-1). Action: review the method against the applicable profile; enable P-384 or a supported hybrid as required.

### ssh.kex.ffdh_3072_or_more_offered
Catalog: ssh pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: ssh/cnsa: CNSA 1.0 permits 3072-bit DH; CNSA 2.0 specifies ML-KEM-1024
Catalog: sshd-config pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: ssh-client-config pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: sshd-config/cnsa: CNSA 1.0 permits 3072-bit DH; CNSA 2.0 specifies ML-KEM-1024
Catalog note: ssh-client-config/cnsa: CNSA 1.0 permits 3072-bit DH; CNSA 2.0 specifies ML-KEM-1024

The server offers finite-field DH with a modulus of at least 3072 bits. Pragmatic: info (cnsa-1.0); CNSA: warn (cnsa-1.0). Action: retain only as an interim classical method and enable a supported hybrid.

### ssh.kex.dh_gex_offered
Catalog: ssh pragmatic=warn@local-policy; cnsa=fail@local-policy
Catalog note: ssh/cnsa: Local policy: cannot confirm CNSA 1.0 3072-bit DH minimum
Catalog: sshd-config pragmatic=warn@local-policy; cnsa=fail@local-policy
Catalog: ssh-client-config pragmatic=warn@local-policy; cnsa=fail@local-policy
Catalog note: sshd-config/cnsa: Local policy: cannot confirm CNSA 1.0 3072-bit DH minimum
Catalog note: ssh-client-config/cnsa: Local policy: cannot confirm CNSA 1.0 3072-bit DH minimum

The server offers group exchange, but this probe cannot observe its modulus. Pragmatic: warn (local-policy); CNSA: fail (local-policy). Action: replace it with a fixed group whose size is known or a supported hybrid.

### ssh.kex.weak_kex_offered
Catalog: ssh pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: sshd-config pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: ssh-client-config pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0

The server offers SHA-1 key exchange or a flagged weak finite-field group. Pragmatic: fail (local-policy); CNSA: fail (cnsa-1.0). Action: remove the reported weak methods.

## References

[NSA advisory PP-26-4956](https://github.com/hmillerbakewell/pqc-immediate-actions-check/blob/main/pqc-immediate-actions-check/references/advisory.pdf); [RFC 4253 section 7.1](https://www.rfc-editor.org/rfc/rfc4253#section-7.1); [RFC 9142](https://www.rfc-editor.org/rfc/rfc9142.html); [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042); [OpenSSH post-quantum guidance](https://www.openssh.com/pq.html); [OpenSSH portable source](https://github.com/openssh/openssh-portable).
