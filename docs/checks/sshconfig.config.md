# sshconfig.config: OpenSSH client configuration evidence
Tool: ssh-client-config | Advisory actions: 1, 2, 6

## What it checks

The `ssh-client-config` audit reads the system-wide OpenSSH client configuration on the host and derives the key exchange and host key algorithms `ssh` proposes for every connection, without connecting anywhere. The derived lists are graded by the [ssh.kex](ssh.kex.md) and [ssh.hostkeys](ssh.hostkeys.md) checks, exactly as for a remote SSH probe. This check records how trustworthy those lists are: whether they come from explicit global directives or from the upstream defaults of the detected OpenSSH release, how many `Host` and `Match` blocks were not graded, and which relevant directives could not be interpreted. Every result is informational.

## How it checks it

The audit opens `/etc/ssh/ssh_config` (or the file given as `PATH`) through the handle-bound path walk with the approved roots `/etc/ssh`, `/usr/lib/systemd/ssh_config.d` (the client drop-in directory that systemd 256 and later ships and distributions link into `/etc/ssh/ssh_config.d`), `/etc/crypto-policies/back-ends` and `/usr/share/crypto-policies` (Fedora and RHEL include the crypto-policies back-end `openssh.config` from `50-redhat.conf`, and the back-end links to the active policy under `/usr/share/crypto-policies`) plus `--allow-root` (a link leaving these roots is still `symlink_escape`). Drop-ins are read only through `Include`; they are not audited as separate targets. `Include` globs are expanded by the component-wise glob and sorted, relative paths are resolved against `/etc/ssh`, and a missing included file is skipped, as `ssh` skips it.

One aggregate work budget covers the main file and everything it includes: 1 MiB of input, 128 files, include depth 4, 64 KiB per line, 10,000 lines and 10,000 directives, with the glob work counted in the same budget. A cap hit, an unreadable or unfollowable `Include` (a file or directory that cannot be read, a link leaving the roots, a file over the byte budget), a file with a NUL byte or invalid UTF-8, or an `Include` that is not plain text leaves the configuration partly read: the settings that decide the proposal lists may be in the part not read, so `ssh.kex`, `ssh.hostkeys`, `sshconfig.config.explicit_lists` and `sshconfig.config.defaults_assumed` are withheld, the cause is reported as `sshconfig.config.unparsed_directive` (with the problem `include_unreadable`, `include_depth_exceeded`, `include_file_limit`, `include_not_plain`, `work_budget_exceeded` or `invalid_encoding`), the target carries `errors[] {code: parse_error}` with `configuration only partly read` and its verdict is error. The file itself is listed as an `unchecked` entry (for example `root_required` or `symlink_escape`) without repeating the path of an included file.

Only the plain subset is graded. A `KexAlgorithms` or `HostKeyAlgorithms` value that is quoted, escaped or built from variables, tokens or home references is not interpreted: that dimension is withheld when that value is the effective one (the first obtained, see below); a non-plain value that an earlier plain value already overrides changes nothing, `sshconfig.config.value_unresolved` locates the line (file, line number and keyword only, never the value), the target carries `errors[] {code: parse_error}` and its verdict is error. A line with no value, extra arguments or an invalid algorithm list is reported as `sshconfig.config.unparsed_directive` and not used. An `Include` argument may be wrapped in one pair of double quotes when the path itself is plain; every other quote, escape, `$`, `%`, `~`, `[`, `]`, `{`, `}` or `!` is not plain.

`ssh` takes the first value it obtains for a keyword, so the first global `KexAlgorithms` and the first global `HostKeyAlgorithms` win, in file order with `Include` expanded in place. Outside any block, inside `Host *` and inside `Match all` a setting applies to every connection. A `Match final all` block (Fedora and RHEL put the crypto-policies include there) is evaluated in the final pass, after every global value: its value is used only when no global value exists, and a file included from such a block can only apply in that pass. Any other `Host` or `Match` block (a host pattern, `Match host`, `Match user`, `Match exec`, `Match canonical`, `Match final` with criteria) applies to some connections only: the audit does not grade it and reports `sshconfig.config.scoped_blocks_ignored` with the number of blocks and of `KexAlgorithms` and `HostKeyAlgorithms` lines in them. A file included from such a block is not opened, because `ssh` reads it with matching disabled. Per-user files (`~/.ssh/config`), `-o` options and `ssh -F` are read first by `ssh` and are outside this audit.

The proposed key exchange list is the `KexAlgorithms` value with its modifiers applied to the defaults of the installed release: `+` appends, `-` removes (wildcards allowed), `^` prepends, and a plain list replaces the defaults. The same applies to `HostKeyAlgorithms`. The release comes from the `openssh-client` (dpkg) or `openssh` (pacman) package version; RPM databases are not read, so on RHEL the release is not detected and the 9.0 row applies where the configuration sets no list. The defaults come from the table shared with [sshd.config](sshd.config.md) (documented in [docs/audits.md](../audits.md#sshd-config)), with one client difference. The host key list is `KEX_DEFAULT_PK_ALG` for both. The key exchange list is `KEX_CLIENT_KEX`: up to OpenSSH 9.9 it equals the server list `KEX_SERVER_KEX`; from 10.0 it is the server list followed by `diffie-hellman-group-exchange-sha256`, `diffie-hellman-group16-sha512`, `diffie-hellman-group18-sha512` and `diffie-hellman-group14-sha256`, which 10.0 removed from the server default only (`myproposal.h` at `V_10_0_P1` and later, checked at `V_10_0_P1`, `V_10_2_P1`, `V_10_3_P1` and `V_10_6_P1`; the `ssh_config(5)` default of 10.6 lists them). So a stock 10.x client proposes finite-field Diffie-Hellman and the `ssh.kex` rows for it (`dh_gex_offered`, `ffdh_3072_or_more_offered`, `weak_kex_offered` for group14-sha256) appear, and `+`, `-` and `^` start from that list. An unknown or older release uses the OpenSSH 9.0 row, the most conservative one (no ML-KEM); a newer release uses the 10.6 row. Distribution patches are not modelled. Unlike for `sshd`, the host key list is not filtered by installed keys: a client accepts any algorithm in its list, and `ssh` additionally prefers the algorithms of the host keys it already knows for a destination.

## Why it matters

The client decides which algorithms it offers, so a client that never offers a post-quantum key exchange keeps every outbound session exposed to recorded-traffic decryption even when the server supports one. A configuration audit sees what a probe cannot: the system files, drop-ins and crypto-policies back-end of hosts that mostly connect out, such as build servers, jump hosts and administration workstations. It also shows when the proposed lists depend on assumptions: lists derived from defaults are only as accurate as the detected release. Anchors for the graded algorithms: PP-26-4956 actions 1, 2 and 6 (see ssh.kex and ssh.hostkeys).

## What to do

### OpenSSH

Set the lists explicitly in a drop-in outside any `Host` block, or under `Host *`, so the proposal does not depend on the release defaults, and confirm the effective result for a destination:

```text
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
HostKeyAlgorithms ssh-mldsa44-ed25519,ssh-ed25519,rsa-sha2-512
```

```sh
ssh -G example.org | grep -E '^(kexalgorithms|hostkeyalgorithms) '
```

On Fedora and RHEL, change the system crypto policy (`update-crypto-policies`) rather than editing the generated back-end.

## Results

### sshconfig.config.explicit_lists
Catalog: ssh-client-config pragmatic=info@none; cnsa=info@none

`KexAlgorithms` or `HostKeyAlgorithms` is set in the global client configuration (`observed.directives`). Pragmatic: info (no anchor); CNSA: info (no anchor). Action: none; keep the lists in sync with the installed release.

### sshconfig.config.defaults_assumed
Catalog: ssh-client-config pragmatic=info@none; cnsa=info@none

At least one list was derived, fully or through a modifier, from the defaults table (`observed.listsFromDefaults`). `observed.defaultsVersion` names the row used, `observed.detectedVersion` the installed release when it was found and `observed.versionDetected` whether it was. Pragmatic: info (no anchor); CNSA: info (no anchor). Action: set the lists explicitly, or confirm them with `ssh -G`, when the derived lists matter.

### sshconfig.config.scoped_blocks_ignored
Catalog: ssh-client-config pragmatic=info@none; cnsa=info@none

`Host` or `Match` blocks that apply to some connections only were not graded: `observed.blocksIgnored` counts them and `observed.settingsIgnored` counts the `KexAlgorithms` and `HostKeyAlgorithms` lines inside them. Connections to the hosts those blocks match may propose other algorithms than the graded global lists. Pragmatic: info (no anchor); CNSA: info (no anchor). Action: review the counted blocks with `ssh -G HOST` for the destinations that matter.

### sshconfig.config.unparsed_directive
Catalog: ssh-client-config pragmatic=info@none; cnsa=info@none

A relevant directive could not be interpreted: it has no value, extra arguments or an invalid algorithm list, an `Include` could not be read (`include_unreadable`) or is not plain text (`include_not_plain`), an `Include` exceeded the depth or file limit, the aggregate work budget ran out (`work_budget_exceeded`), or a file has an invalid encoding. The `Include`, limit, budget and encoding problems leave the configuration partly read and withhold the algorithm grades. `observed.directive`, `observed.configFile`, `observed.configLine` and `observed.problem` locate it; the line's content is never reported. At most 32 are listed. Pragmatic: info (no anchor); CNSA: info (no anchor). Action: fix the directive; `ssh -G` reports the same lines.

### sshconfig.config.value_unresolved
Catalog: ssh-client-config pragmatic=info@none; cnsa=info@none

A global `KexAlgorithms` or `HostKeyAlgorithms` value is quoted, escaped or uses a variable, token or home reference, so it was not interpreted. The matching check (`ssh.kex` or `ssh.hostkeys`) is withheld and the target verdict is error; the other list is still graded. `observed.directive`, `observed.configFile`, `observed.configLine` and `observed.problem` locate the line; the value is never reported. Pragmatic: info (no anchor); CNSA: info (no anchor). Action: write the list as plain comma-separated algorithm names.

## References

[NSA advisory PP-26-4956](https://github.com/hmillerbakewell/pqc-immediate-actions-check/blob/main/pqc-immediate-actions-check/references/advisory.pdf); [ssh_config manual source](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/ssh_config.5); [myproposal.h at V_10_6_P1](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/myproposal.h); [readconf.c Include, Host and Match handling](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/readconf.c); [OpenSSH release notes](https://www.openssh.com/releasenotes.html).
