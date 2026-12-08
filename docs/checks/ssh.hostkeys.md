# ssh.hostkeys: SSH host key algorithms
Tool: ssh, ssh-client-config, sshd-config | Advisory actions: 3, 4

## What it checks

The reason codes grade host-key algorithm names in the server's KEXINIT. Algorithm names do not prove that a key is installed, and the probe cannot infer RSA key size.

## How it checks it

The probe reads the server banner and `SSH_MSG_KEXINIT` over one TCP connection. It sends an SSH identification line and may send a client KEXINIT if the server has not sent one. It does not request a host key, complete key exchange, authenticate, or read files. The identification line is bounded at 4096 bytes, at most 32 identification lines are accepted, SSH packets and fields are bounded, and remote text is sanitized before recording.

The `sshd-config` local audit applies the same grades to the host key algorithms derived from the server's configuration and the public host key files, without connecting; see [sshd.config](sshd.config.md) for how the list is derived.

The `ssh-client-config` local audit grades the `HostKeyAlgorithms` list the OpenSSH client proposes, derived from `/etc/ssh/ssh_config` and the files it includes, without connecting; see [sshconfig.config](sshconfig.config.md) for how the list is derived. For a client the list is what ssh is willing to propose or accept for every connection; the server still picks from it.

## Why it matters

Host keys authenticate SSH servers. A post-quantum key exchange does not replace post-quantum authentication keys. PP-26-4956 actions 3 and 4 address signing keys and certificates; CNSA 1.0 and 2.0 specify different transition profiles.

## What to do

### OpenSSH

On an OpenSSH release that supports ML-DSA host keys, install an approved key and enable its algorithm. Example algorithm policy:

```text
HostKeyAlgorithms ssh-mldsa44-ed25519,ssh-ed25519,rsa-sha2-512
```

Confirm the installed release supports the name and inspect its effective policy with `sshd -T`. Keep compatible algorithms only while required clients need them.

## Results

### ssh.hostkeys.mldsa_hybrid_offered
Catalog: ssh pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog note: ssh/cnsa: CNSA 2.0 specifies ML-DSA-87; offered hybrid uses ML-DSA-44
Catalog: sshd-config pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog: ssh-client-config pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog note: sshd-config/cnsa: CNSA 2.0 specifies ML-DSA-87; offered hybrid uses ML-DSA-44
Catalog note: ssh-client-config/cnsa: CNSA 2.0 specifies ML-DSA-87; offered hybrid uses ML-DSA-44

The server offers `ssh-mldsa44-ed25519`. Pragmatic: pass (valsorda); CNSA: warn (cnsa-2.0). Action: retain the supported hybrid and assess whether CNSA 2.0 host keys are required.

### ssh.hostkeys.no_pq_hostkey_offered
Catalog: ssh pragmatic=warn@valsorda; cnsa=fail@cnsa-2.0
Catalog note: ssh/cnsa: CNSA 2.0 requires ML-DSA-87
Catalog: sshd-config pragmatic=warn@valsorda; cnsa=fail@cnsa-2.0
Catalog: ssh-client-config pragmatic=warn@valsorda; cnsa=fail@cnsa-2.0
Catalog note: sshd-config/cnsa: CNSA 2.0 requires ML-DSA-87
Catalog note: ssh-client-config/cnsa: CNSA 2.0 requires ML-DSA-87

No recognized post-quantum host key is offered. Pragmatic: warn (valsorda); CNSA: fail (cnsa-2.0). Action: deploy and enable a supported post-quantum host key.

### ssh.hostkeys.ecdsa_p256_offered
Catalog: ssh pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: ssh/cnsa: PP-26-4956 action 1 flags P-256 host keys
Catalog: sshd-config pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog: ssh-client-config pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: sshd-config/cnsa: PP-26-4956 action 1 flags P-256 host keys
Catalog note: ssh-client-config/cnsa: PP-26-4956 action 1 flags P-256 host keys

The server offers ECDSA P-256. Pragmatic: warn (advisory-1); CNSA: fail (advisory-1). Action: replace it where compatible with a stronger profile-approved key.

### ssh.hostkeys.ecdsa_p384_offered
Catalog: ssh pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: ssh/cnsa: CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-DSA-87
Catalog: sshd-config pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: ssh-client-config pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: sshd-config/cnsa: CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-DSA-87
Catalog note: ssh-client-config/cnsa: CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-DSA-87

The server offers ECDSA P-384. Pragmatic: info (cnsa-1.0); CNSA: warn (cnsa-1.0). Action: retain as an interim classical key while preparing post-quantum host keys.

### ssh.hostkeys.ecdsa_p521_offered
Catalog: ssh pragmatic=info@advisory-1; cnsa=warn@advisory-1
Catalog note: ssh/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog: sshd-config pragmatic=info@advisory-1; cnsa=warn@advisory-1
Catalog: ssh-client-config pragmatic=info@advisory-1; cnsa=warn@advisory-1
Catalog note: sshd-config/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog note: ssh-client-config/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only

The server offers ECDSA P-521. Pragmatic: info (advisory-1); CNSA: warn (advisory-1). Action: review against the chosen profile and deploy the required key type.

### ssh.hostkeys.ed25519_offered
Catalog: ssh pragmatic=info@advisory-1; cnsa=fail@advisory-1
Catalog note: ssh/cnsa: PP-26-4956 action 1 flags EdDSA host keys, including Ed25519
Catalog: sshd-config pragmatic=info@advisory-1; cnsa=fail@advisory-1
Catalog: ssh-client-config pragmatic=info@advisory-1; cnsa=fail@advisory-1
Catalog note: sshd-config/cnsa: PP-26-4956 action 1 flags EdDSA host keys, including Ed25519
Catalog note: ssh-client-config/cnsa: PP-26-4956 action 1 flags EdDSA host keys, including Ed25519

The server offers Ed25519. Pragmatic: info (advisory-1); CNSA: fail (advisory-1). Action: retain only for compatibility and enable a supported post-quantum host key.

### ssh.hostkeys.rsa_offered
Catalog: ssh pragmatic=info@none; cnsa=info@none
Catalog: sshd-config pragmatic=info@none; cnsa=info@none
Catalog: ssh-client-config pragmatic=info@none; cnsa=info@none

The server offers an RSA host key; its size is not observed. Pragmatic: info (no anchor); CNSA: info (no anchor). Action: inspect the configured public key's size locally.

### ssh.hostkeys.dsa_offered
Catalog: ssh pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: sshd-config pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: ssh-client-config pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0

The server offers DSA. Pragmatic: fail (local-policy); CNSA: fail (cnsa-1.0). Action: remove DSA host keys from the effective server configuration.

## References

[NSA advisory PP-26-4956](https://github.com/hmillerbakewell/pqc-immediate-actions-check/blob/main/pqc-immediate-actions-check/references/advisory.pdf); [RFC 4253](https://www.rfc-editor.org/rfc/rfc4253); [OpenSSH post-quantum source](https://github.com/openssh/openssh-portable); [RFC 8603 CNSA Suite certificate profile](https://www.rfc-editor.org/rfc/rfc8603).
