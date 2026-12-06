# ssh.version: SSH server version banner
Tool: ssh | Advisory action: 5

## What it checks

The check classifies a sanitized OpenSSH version banner as an upgrade hint. It does not claim the banner proves compiled features, configuration, or security fixes. The KEXINIT checks are the evidence for offered algorithms.

## How it checks it

The probe reads the server identification banner on the same single TCP connection used for SSH KEXINIT. It sends an SSH identification line and may send client KEXINIT if the server does not send one first. The probe does not authenticate or read server files. Identification lines are limited to 4096 bytes and 32 lines; the stored banner is sanitized and capped at 255 bytes.

## Why it matters

Software updates can add post-quantum algorithms, but distributions may backport changes and builds can alter banners. PP-26-4956 action 5 treats software versions as a triage signal, not proof of support.

## What to do

### OpenSSH

Install a supported update through the platform's normal maintenance process. Then inspect effective algorithm policy and verify the actual KEXINIT findings.

```text
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
```

Use only names supported by the installed release.

## Results

### ssh.version.openssh_10_6_or_later
Catalog: ssh pragmatic=info@advisory-5; cnsa=info@advisory-5

The banner indicates OpenSSH 10.6 or later. Pragmatic: info (advisory-5); CNSA: info (advisory-5). Action: verify KEXINIT and host-key results; the banner is not proof.

### ssh.version.openssh_9_9_to_10_5
Catalog: ssh pragmatic=info@advisory-5; cnsa=info@advisory-5

The banner indicates OpenSSH 9.9 through 10.5. Pragmatic: info (advisory-5); CNSA: info (advisory-5). Action: verify the deployed algorithms and plan an update when needed.

### ssh.version.openssh_below_9_9
Catalog: ssh pragmatic=info@advisory-5; cnsa=info@advisory-5

The banner indicates an earlier OpenSSH version. Pragmatic: info (advisory-5); CNSA: info (advisory-5). Action: update through the platform's supported process and re-check KEXINIT.

### ssh.version.not_openssh_or_hidden
Catalog: ssh pragmatic=info@none; cnsa=info@none

The banner is not a recognized OpenSSH version. Pragmatic: info (no anchor); CNSA: info (no anchor). Action: identify the implementation and assess its supported algorithms directly.

## References

[NSA advisory PP-26-4956](https://github.com/hmillerbakewell/pqc-immediate-actions-check/blob/main/pqc-immediate-actions-check/references/advisory.pdf); [OpenSSH release notes](https://www.openssh.com/releasenotes.html); [OpenSSH post-quantum source](https://github.com/openssh/openssh-portable).
