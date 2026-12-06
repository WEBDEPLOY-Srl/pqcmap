# sshd.config: OpenSSH server configuration evidence
Tool: sshd-config | Advisory actions: 1, 2, 6

## What it checks

The `sshd-config` audit reads the OpenSSH server configuration on the host and derives the key exchange and host key algorithms `sshd` offers, without connecting to it. The derived lists are graded by the [ssh.kex](ssh.kex.md) and [ssh.hostkeys](ssh.hostkeys.md) checks, exactly as for a remote SSH probe. This check records how trustworthy those lists are: whether they come from explicit directives, from the upstream defaults of the detected OpenSSH release, or from `sshd -T`, and which relevant directives could not be interpreted. Every result is informational.

## How it checks it

The audit opens `/etc/ssh/sshd_config` (or the file given as `PATH`) through the handle-bound path walk with the approved roots `/etc/ssh`, `/usr/lib/systemd/sshd_config.d` (the system drop-in directory that systemd 256 and later ships and distributions link into `/etc/ssh/sshd_config.d`), `/etc/crypto-policies/back-ends` and `/usr/share/crypto-policies` (Fedora and RHEL include the crypto-policies back-end `opensshserver.config` from `50-redhat.conf`, and the back-end links to the active policy under `/usr/share/crypto-policies`) plus `--allow-root` (a link leaving these roots is still `symlink_escape`), reads at most 1 MiB per file and follows `Include` directives in place, with globs expanded by the component-wise glob and sorted, relative paths resolved against `/etc/ssh`, at most 16 levels and 64 files. A missing included file is skipped, as `sshd` skips it. An `Include` that cannot be followed completely (a file or directory that cannot be read, a link leaving the roots, a file over 1 MiB, the depth or file limit) leaves the configuration partly read: the settings that decide the offered lists may be in the part not read, so `ssh.kex`, `ssh.hostkeys`, `sshd.config.explicit_lists` and `sshd.config.defaults_assumed` are withheld, the `Include` is reported as `sshd.config.unparsed_directive` with the problem `include_unreadable` (or the limit), the target carries `errors[] {code: parse_error}` with `configuration only partly read` and its verdict is error. The file itself is listed as an `unchecked` entry (for example `root_required` or `symlink_escape`). Keywords match case-insensitively, the first value of `KexAlgorithms` and `HostKeyAlgorithms` wins, as in `sshd`, and `HostKey` accumulates. A `Match` block lasts until the next `Match` line or the end of its file; `KexAlgorithms`, `HostKeyAlgorithms` and `HostKey` are not allowed inside one, so the audit ignores them there and reports `sshd.config.unparsed_directive`.

The offered key exchange list is the `KexAlgorithms` value with its modifiers applied to the defaults of the installed release: `+` appends, `-` removes (wildcards allowed), `^` prepends, and a plain list replaces the defaults. The release comes from the `openssh-server` (dpkg) or `openssh` (pacman) package version. The defaults table, transcribed from `KEX_SERVER_KEX` and `KEX_DEFAULT_PK_ALG` in `myproposal.h` at each portable release tag, is in [docs/audits.md](../audits.md#sshd-config). An unknown or older release uses the OpenSSH 9.0 row, the most conservative one (no ML-KEM); a newer release uses the 10.6 row. Distribution patches and system crypto policies are not modelled.

The offered host key algorithms are the `HostKeyAlgorithms` list (defaults and modifiers as above) restricted to the key types present: the first field of each `HostKey` file's `.pub` companion, or of `/etc/ssh/ssh_host_*_key.pub` when no `HostKey` is set. An RSA key serves `rsa-sha2-512`, `rsa-sha2-256` and `ssh-rsa`. Certificate algorithms are dropped because `HostCertificate` is not modelled. Private host keys are never opened.

With `--sshd-T` (effective uid 0 only) the audit runs `/usr/sbin/sshd -T` with a fixed minimal environment, a 20 s timeout and at most 1 MiB of output, and uses its `kexalgorithms`, `hostkeyalgorithms` and `hostkey` lines instead of parsing the files. As a non-root user `--sshd-T` exits 2 with `--sshd-T needs root; run under sudo` and nothing is run.

## Why it matters

A configuration audit sees what a probe cannot: the server's own files, drop-ins and the host keys on disk, including on hosts whose SSH port is not reachable from where the scan runs. It also shows when the offered lists depend on assumptions. Lists derived from defaults are only as accurate as the detected release, so `sshd.config.defaults_assumed` names the release whose defaults were used, and `sshd -T` gives the effective answer. Anchors for the graded algorithms: PP-26-4956 actions 1, 2 and 6 (see ssh.kex and ssh.hostkeys).

## What to do

### OpenSSH

Set the lists explicitly so the offer does not depend on the release defaults, and confirm the effective result as root:

```text
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
HostKeyAlgorithms ssh-mldsa44-ed25519,ssh-ed25519,rsa-sha2-512
```

```sh
sudo sshd -T | grep -E '^(kexalgorithms|hostkeyalgorithms|hostkey) '
sudo pqgrade audit sshd-config --sshd-T
```

Move any `KexAlgorithms`, `HostKeyAlgorithms` or `HostKey` line out of `Match` blocks: `sshd` rejects them there.

## Results

### sshd.config.explicit_lists
Catalog: sshd-config pragmatic=info@none; cnsa=info@none

`KexAlgorithms` or `HostKeyAlgorithms` is set in the configuration files (`observed.directives`). Pragmatic: info (no anchor); CNSA: info (no anchor). Action: none; keep the lists in sync with the installed release.

### sshd.config.defaults_assumed
Catalog: sshd-config pragmatic=info@none; cnsa=info@none

At least one list was derived, fully or through a modifier, from the defaults table (`observed.listsFromDefaults`). `observed.defaultsVersion` names the row used, `observed.detectedVersion` the installed release when it was found and `observed.versionDetected` whether it was. Pragmatic: info (no anchor); CNSA: info (no anchor). Action: rerun with `--sshd-T` as root, or set the lists explicitly, when the derived lists matter.

### sshd.config.effective_from_sshd_t
Catalog: sshd-config pragmatic=info@none; cnsa=info@none

The algorithm lists come from `sshd -T`; `observed.hostKeyTypes` lists the key types of the configured host keys. Pragmatic: info (no anchor); CNSA: info (no anchor). Action: none.

### sshd.config.unparsed_directive
Catalog: sshd-config pragmatic=info@none; cnsa=info@none

A relevant directive could not be interpreted: it sits in a `Match` block, has no value or extra arguments, has unbalanced quotes or an invalid algorithm list, an `Include` could not be read (`include_unreadable`), or an `Include` exceeded the depth or file limit; the last two leave the configuration partly read and withhold the algorithm grades. `observed.directive`, `observed.configFile`, `observed.configLine` and `observed.problem` locate it; the line's content is never reported. At most 32 are listed. Pragmatic: info (no anchor); CNSA: info (no anchor). Action: fix the directive; `sshd -t` reports the same lines.

## References

[NSA advisory PP-26-4956](https://github.com/hmillerbakewell/pqc-immediate-actions-check/blob/main/pqc-immediate-actions-check/references/advisory.pdf); [sshd_config manual source](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/sshd_config.5); [myproposal.h at V_10_6_P1](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/myproposal.h); [OpenSSH release notes](https://www.openssh.com/releasenotes.html); [servconf.c Include handling](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/servconf.c).
