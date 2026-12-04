# ssh.version: SSH server version banner
Tool: ssh | Advisory action: 5

## What this check does

The check parses a sanitized `SSH-2.0-OpenSSH_x.y` banner. It does not treat the banner as authoritative evidence of compiled features or security fixes. Post-quantum grading comes from KEXINIT lists.

## Why it matters

Software updates can add post-quantum algorithms, but distributions backport fixes and builds can alter banners. Version findings remain informational upgrade hints.

## Results

### ssh.version.openssh_10_6_or_later

The banner indicates OpenSSH 10.6 or later, where ML-DSA host keys are available. Informational in both profiles (advisory-5).

### ssh.version.openssh_9_9_to_10_5

The banner indicates OpenSSH 9.9 through 10.5, where ML-KEM support exists. Informational in both profiles (advisory-5).

### ssh.version.openssh_below_9_9

The banner indicates an earlier OpenSSH version. Informational upgrade hint only (advisory-5); KEXINIT remains authoritative for offered algorithms.

### ssh.version.not_openssh_or_hidden

The banner is not a recognized OpenSSH version. Informational in both profiles.

## How to fix

### OpenSSH

Install a supported OpenSSH update using the platform's normal maintenance process. Confirm effective algorithms independently; banners can be changed or backported.

## How to verify

Run `pqgrade scan ssh://host:22` and inspect KEXINIT findings separately from the informational version result.

## References

NSA advisory PP-26-4956 action 5; OpenSSH release documentation.
