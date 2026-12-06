# Local audits

`pqgrade audit TOOL [PATH]` grades one local configuration, keyring or key file without any network connection. `pqgrade check` runs the same audits on the configuration files that discovery finds (see [discovery.md](discovery.md)). Six audits exist:

| Tool | What it grades | Check guides |
|---|---|---|
| `sshd-config` | the key exchange and host key algorithms the OpenSSH server offers, derived from its configuration | [sshd.config](checks/sshd.config.md), [ssh.kex](checks/ssh.kex.md), [ssh.hostkeys](checks/ssh.hostkeys.md) |
| `wireguard-config` | whether every WireGuard peer has a preshared key | [wireguard.psk](checks/wireguard.psk.md) |
| `caddyfile` | Caddy's TLS curves, minimum version and certificate key type, from a Caddyfile or Caddy JSON | [caddy.tls](checks/caddy.tls.md) |
| `gnupg-keyring` | the algorithms of the keys in the effective user's own GnuPG keyring | [gnupg.keys](checks/gnupg.keys.md) |
| `x509-file` | the key of a certificate file at rest, or of a private key file when no certificate exists (euid 0 only) | [tls.certificate](checks/tls.certificate.md) |
| `jwks-file` | the keys of a JSON Web Key Set | [tls.certificate](checks/tls.certificate.md) |

```text
pqgrade audit TOOL [PATH] [--format text|json] [--out FILE] [--profile pragmatic|cnsa]
                          [--fail-on fail|warn] [--allow-root DIR]... [--sshd-T]
```

Flags may follow `TOOL` and `PATH`. Without `PATH` an audit reads the tool's default files (below); `jwks-file` needs `PATH` and `gnupg-keyring` takes none. A relative `PATH` is resolved against the working directory; a `..` component is exit 2. Each audited file becomes one target with the id `audit://<tool><path>` (for example `audit://wireguard-config/etc/wireguard/wg0.conf`); an explicit `PATH` sets `source: argument`. Exit codes are those of `scan`. An `unchecked` entry is visibility, not an error, and never changes the exit code. The audits are Linux-only in this release; on other platforms the report carries `unchecked: unsupported_platform` and the command exits 3.

## Privilege and file access

The tier is the effective uid (`privilege: root` at euid 0, otherwise `default`); there is no flag. Every file is opened through the handle-bound walk of [discovery.md](discovery.md#path-containment) (`discover.OpenUnderRoots`, `OpenDirUnderRoots`, `GlobUnderRoots`), with the tool's approved roots plus `--allow-root DIR`, which passes the same safe-path rule as for `check` (exit 2 for a group- or other-writable chain). Every file is read up to 1 MiB; a larger file is `errors[] {code: parse_error}` with `larger than 1 MiB`. Every path, label or value taken from a file or from the command line is sanitized before it reaches a report, an error or standard error.

- A non-root run reads what the kernel allows. A file or directory it cannot open is `unchecked: root_required` naming the component, with `rerun with sudo`. Globs the catalog marks root-only (WireGuard configurations, the Let's Encrypt, `/etc/ssl/private` and Caddy data certificates, Caddy's `autosave.json`) are not attempted and are listed as `root_required` with `read only at euid 0; rerun with sudo`.
- A root run also reads those globs, may decode the algorithm of a private key file that has no certificate (`x509-file`) and may run `sshd -T` (`--sshd-T`). A permission error at euid 0 is `errors[] {code: permission_denied}`.
- An explicit file that does not exist is `errors[] {code: not_found}`; an included or globbed file that does not exist is skipped silently. A path outside every approved root is `unchecked: path_outside_roots` with the `--allow-root` remedy; links, special files and changes during the walk are `symlink_escape`, `not_regular_file` and `changed_during_walk`.

Only two external programs are ever run, each from a literal absolute path: `gpg` for `gnupg-keyring` and, on request at euid 0, `/usr/sbin/sshd -T`. Each is run only when its file and every directory the walk opened on the way, from `/` and through usrmerge links inside `/usr` such as `/usr/sbin -> bin`, are owned by root and not group- or other-writable, checked on the walk's descriptors; otherwise it is not run and the target carries `errors[] {code: unsupported}` naming the component. Both run with the environment `PATH=/usr/bin:/bin LANG=C`, the working directory `/`, no standard input, standard error discarded, a 20 s timeout and at most 1 MiB of output, read into one preallocated buffer (more is `errors[] {code: exec_failed}` with `output larger than 1 MiB`, the bytes read are cleared and the program is killed). `os/exec` is imported only by `local/`, and the policy test rejects any program name that is not a literal.

**Memory hygiene, not a guarantee.** Files that can hold key material (WireGuard configurations, private key files, JWKS files) and program output are read into one preallocated buffer of 1 MiB + 1 byte, with no reallocation, and that buffer is cleared after parsing. This is best-effort hygiene: parsers and decoders make their own copies (Go strings for configuration tokens, decoded PEM and JSON members), Go strings are immutable and cannot be cleared, and every such copy lives until the garbage collector reclaims it. The audits keep key values out of every output; they do not claim that no copy remains in process memory.

## sshd-config

- **Inputs:** `/etc/ssh/sshd_config` (or `PATH`) and every file it includes, in order; the `.pub` companions of the `HostKey` files, or `/etc/ssh/ssh_host_*_key.pub` when no `HostKey` is set; the installed release from `/var/lib/dpkg/status` (`openssh-server`) or `/var/lib/pacman/local/openssh-*/desc`. Approved roots: `/etc/ssh`; the system drop-in directory `/usr/lib/systemd/sshd_config.d` (systemd 256 and later ships `20-systemd-userdb.conf` there and distributions link it from `/etc/ssh/sshd_config.d`); the crypto-policies directories `/etc/crypto-policies/back-ends` and `/usr/share/crypto-policies` (Fedora and RHEL include `/etc/crypto-policies/back-ends/opensshserver.config` from `/etc/ssh/sshd_config.d/50-redhat.conf`, and that back-end is a link to the active policy under `/usr/share/crypto-policies`); plus `/var/lib/dpkg` and `/var/lib/pacman` for the version. Client-side directories such as `/usr/lib/systemd/ssh_config.d` are not approved roots; pass `--allow-root` to audit them. These directories are read only through the verified walk; a link leaving them is still `symlink_escape`. An `Include` that cannot be followed completely (unreadable, outside the roots, over 1 MiB, the depth or file limit) withholds the algorithm grades with `errors[] {code: parse_error}` `configuration only partly read`; a missing included file is skipped, as `sshd` skips it. Drop-ins that link anywhere else need that directory passed with `--allow-root`.
- **Tier:** every tier; `--sshd-T` needs euid 0 and otherwise exits 2 with `--sshd-T needs root; run under sudo` without running anything. `--sshd-T` takes no `PATH` (`sshd -T` reads the server's own configuration); both together exit 2.
- **Read:** the `Include`, `Match`, `KexAlgorithms`, `HostKeyAlgorithms` and `HostKey` lines; the first field of each `.pub` file.
- **Never read or shown:** private host keys; the content of any configuration line (uninterpreted directives are reported by file, line number and keyword only).
- **Verify:** `sudo sshd -T | grep -E '^(kexalgorithms|hostkeyalgorithms|hostkey) '`, or `sudo pqgrade audit sshd-config --sshd-T`.

The derived lists start from the upstream defaults of the detected release, transcribed from `KEX_SERVER_KEX` and `KEX_DEFAULT_PK_ALG` in `myproposal.h` at the portable release tags `V_9_0_P1` to `V_10_6_P1`. Distribution patches (for example system-wide crypto policies included from `/etc/crypto-policies`) are not modelled; use `--sshd-T` for the effective lists. An unknown or older release uses the 9.0 row, a newer release the 10.6 row, and `sshd.config.defaults_assumed` names the row used.

| Releases | Default `KexAlgorithms` (server) | Default `HostKeyAlgorithms` |
|---|---|---|
| 9.0 to 9.8 | `sntrup761x25519-sha512@openssh.com`, `curve25519-sha256`, `curve25519-sha256@libssh.org`, `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521`, `diffie-hellman-group-exchange-sha256`, `diffie-hellman-group16-sha512`, `diffie-hellman-group18-sha512`, `diffie-hellman-group14-sha256` | the `-cert-v01@openssh.com` forms of the following, then `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`, `rsa-sha2-512`, `rsa-sha2-256` |
| 9.9 | `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`, `mlkem768x25519-sha256`, then as 9.0 from `curve25519-sha256` | as 9.0 |
| 10.0 to 10.2 | `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`, `curve25519-sha256`, `curve25519-sha256@libssh.org`, `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521` (no finite-field Diffie-Hellman) | as 9.0 |
| 10.3 to 10.5 | as 10.0 | as 9.0 plus `webauthn-sk-ecdsa-sha2-nistp256@openssh.com` and its certificate form |
| 10.6 | as 10.0 | as 10.3 plus `ssh-mldsa44-ed25519` and `ssh-mldsa44-ed25519-cert` |

Host key algorithms are the effective `HostKeyAlgorithms` restricted to the present key types (an RSA key serves `rsa-sha2-512`, `rsa-sha2-256` and `ssh-rsa`); certificate algorithms are dropped because `HostCertificate` is not modelled. When no host key `.pub` file can be read, the host key grade is withheld and the target carries `errors[] {code: not_found}`.

## wireguard-config

- **Inputs:** `/etc/wireguard/*.conf` (or `PATH`). Approved root: `/etc/wireguard`.
- **Tier:** the default glob at euid 0 only; an explicit `PATH` in any tier.
- **Read:** section headers, key names and, for `PresharedKey` in a `[Peer]` section, the shape of the value (44 base64 characters ending in `=`).
- **Grading:** a peer has a preshared key only with exactly one well-formed `PresharedKey` line; a malformed or repeated one counts as missing. Past 4096 peers the list is incomplete and `all_peers_present` is withheld.
- **Never read or shown:** any key value. `PresharedKey` and `PrivateKey` values are inspected in place and dropped; they are never stored, compared, hashed, logged or printed. The file is read into one buffer that is cleared before grading, and the parser makes no string copy of a value (see memory hygiene above). Peers appear by index and count only; public keys, endpoints and allowed IPs are not reported. Parse problems carry a line number, never the line.
- **Verify:** `sudo wg show <interface> preshared-keys` (prints the keys; do not share the output).

## caddyfile

- **Inputs:** `/etc/caddy/Caddyfile`, `/etc/caddy/*.json` and, at euid 0, `/var/lib/caddy/.config/caddy/autosave.json` (or `PATH`); files under `/etc/caddy/conf.d/` through the `import` directives that reference them. Approved roots: `/etc/caddy`, `/var/lib/caddy`.
- **Tier:** every tier; `autosave.json` at euid 0 only.
- **Read:** the global `key_type` option, site addresses (as labels) and the `tls` directive's `curves`, `protocols`, `key_type` and `load` subdirectives; in JSON, the TLS connection policies and the TLS automation policies.
- **Never read or shown:** other directives, upstream addresses, credentials (for example DNS-provider tokens in `tls { dns ... }`) and environment variables; `{$VAR}` placeholders are listed as unknown values, not resolved.
- **Unresolved or partial input:** a setting with a value the audit cannot resolve is not graded for that site (`errors[] {code: unsupported}`); a configuration read only in part is not graded at all (`errors[] {code: parse_error}`). One parse budget covers the whole configuration: 65 536 tokens read from all files plus tokens emitted by `import` and snippet expansion, 4 MiB of file and substituted text, and 32 arguments per snippet import; running out of it is `parse_budget_exceeded`. An import that cannot be read (unreadable, outside the roots, over 1 MiB, a missing literal file, a blocked glob), unbalanced quotes or braces, the import limits and more than 256 sites count as partial reads too; the import's own problem is also listed as an `unchecked` entry.
- **Verify:** `caddy adapt --config /etc/caddy/Caddyfile` shows the JSON Caddy will run; `pqgrade scan tls://<site>` grades the live listener.

## gnupg-keyring

- **Inputs:** the effective user's own GnuPG home only: `$GNUPGHOME` when set, else `.gnupg` in the passwd home of the effective uid (`$HOME` is never used). The home is its own approved root, plus `--allow-root` for a home under a symlinked `/home`.
- **Tier:** every tier, always the effective user's own keyring; a root run audits root's keyring and never enumerates other users' homes. A home that is missing, not a directory, not owned by the effective uid, group- or other-writable, or without a `pubring.kbx` or `pubring.gpg` (which `gpg` would otherwise create) is `unchecked: foreign_keyring`, and `gpg` is not run. So is a home with an unsafe ancestor: every directory the walk opened from `/` down to the home, checked on the walk's own descriptors, must be owned by root or by the effective uid (by root only at euid 0) and must not be group- or other-writable, sticky world-writable directories such as `/tmp` included; the detail names the offending directory. A home that uses keyboxd (`public-keys.d/pubring.db` and no `pubring.kbx`) is not supported in this release and is `foreign_keyring` with a detail that says so.
- **Read:** the `pub` and `sub` records of `gpg --batch --no-tty --no-options --no-autostart --trust-model always --no-auto-check-trustdb --with-colons --homedir <home> --list-keys`: validity, length, algorithm id, key id, expiry, capabilities and curve.
- **Never read or shown:** user IDs (names and e-mail addresses), secret keys, signatures. `GNUPGHOME` is never passed through the environment; the home goes on the command line.
- **Side effects:** none on the home. `--no-options` keeps `gpg.conf` out (photo viewers, key retrieval); `--no-autostart` keeps gpg from starting gpg-agent or keyboxd, which `common.conf` (not covered by `--no-options`) can request with `use-keyboxd`, so such a home fails with `exec_failed` instead of spawning a daemon; `--trust-model always` means the listing needs no trustdb, so `trustdb.gpg` is never created and a read-only (0500) home lists. Tests run the real `gpg` on fixture homes to check all three.
- **Program:** `/usr/bin/gpg`; `/usr/local/bin/gpg` only when `/usr/bin/gpg` is absent. Either is run only when the file and every directory above it pass the root-owned, not group- or other-writable check described above; otherwise it is skipped with `errors[] {code: unsupported}` naming the component, and gpg is not run.
- **Residuals:** `gpg` opens its own keyring files by name, outside the handle-bound walk, after the checks. Because every ancestor must be owned by root or the effective uid and none may be group- or other-writable, only root or the effective user can rename or replace the home or anything above it in that window, which is equivalent to writing the keyring directly. A `pubring.kbx` that is a symlink leaving the home is `gpg`'s behaviour on a keyring the user owns and controls.
- **Verify:** `gpg --list-keys --with-colons`.

**`os/user` and cgo.** Release builds use `CGO_ENABLED=0`, so `os/user` reads `/etc/passwd` in pure Go. An embedding build with cgo (for example inwd) resolves the uid through NSS (`getpwuid_r`). That is acceptable: only the effective uid's own entry is read, and the result only locates a directory whose ownership and mode are then checked on its descriptor.

## x509-file

- **Inputs:** `PATH`, or at euid 0 the root-only globs `/etc/letsencrypt/live/*/cert.pem`, `/etc/ssl/private/*` and `/var/lib/caddy/.local/share/caddy/certificates/*/*/*.crt`. Approved roots: `/etc/letsencrypt`, `/etc/ssl`, `/etc/nginx`, `/etc/caddy`, `/var/lib/caddy`, `/etc/ssh`, `/etc/postfix`, `/etc/dovecot`. Valid in-root links such as `live/<name>/cert.pem -> ../../archive/<name>/cert1.pem` are followed.
- **Tier:** certificates in every tier; private key files only at euid 0.
- **Read:** PEM or DER certificates: the leaf's public key algorithm, signature algorithm, subject, issuer, expiry and SHA-256 fingerprint (of the certificate's DER, computed before the decoded block is cleared), and the key algorithms of further certificates in the file (the chain). At most 16 certificates are parsed; more are reported as `unchecked: truncated` and the findings carry `observed.chainIncomplete`. A file named like a private key (`*.key`, `privkey*`, or under a `private` directory) is replaced by its sibling certificate when one exists (`cert.pem` or `fullchain.pem` next to `privkey*`, the same stem with `.crt`, `.pem` or `.cer`, or `../certs/<stem>.pem` and `.crt` for `private/<stem>.key`); the key file is then never opened. Otherwise, and only at euid 0, the key's PEM label, ASN.1 algorithm identifier and, for RSA, the modulus length are decoded.
- **Never read or shown:** private key fields other than the algorithm identifier and the RSA modulus length. The file is read into one buffer; the decoded key block is parsed through aliases (`asn1.RawValue`) without copying key fields, and the decoded block and the file buffer are cleared after use (see memory hygiene above). No key byte reaches a finding, log line or error. Encrypted and OpenSSH-format keys are `errors[] {code: unsupported}`. A non-root run reports a key file without a sibling certificate as `root_required`.
- **Verify:** `openssl x509 -in <file> -noout -text`.

## jwks-file

- **Inputs:** `PATH` only. Approved root: the file's own directory, which must pass the same safe-path rule as `--allow-root` (exit 2 with `unsafe jwks-file directory DIR: <component> is group/other-writable`), plus `--allow-root`.
- **Tier:** every tier.
- **Read:** the `kty`, `kid`, `crv`, `alg` and `n` members of each key: RSA modulus length, EC and OKP curves, and the ML-DSA parameter set of `AKP` keys. Symmetric (`oct`) keys are skipped; X25519, Ed448 and unknown key types are listed as not graded.
- **Never read or shown:** private members (`d`, `p`, `q`, `dp`, `dq`, `qi`, `k`, `priv`); they are not decoded; the file buffer and the per-key copies the JSON decoder makes are cleared after parsing (see memory hygiene above).

## Testing note

`TestSystemGPGOnFixtureHomes` and `TestSystemProgramsAreTrustedOnThisHost` exercise the real `/usr/bin/gpg` and `/usr/sbin/sshd` on fixture homes (never a real keyring); CI images without gnupg or openssh skip or log those cases, and every other audit test uses the injected `Exec`.

## Audits in `check`

`check` turns each readable file a tool declares into a candidate, but runs an audit only on entry files: `/etc/ssh/sshd_config`, the Caddyfile and Caddy JSON files, each WireGuard configuration and each certificate file. Drop-ins (`sshd_config.d/*.conf`, `conf.d/*`) and host key files are inventoried and read as part of their main configuration. The audits use the same `--allow-root` directories as discovery, and their `unchecked` entries (for example an included file that escapes the roots) are added to the report's `unchecked` list, without duplicating an entry discovery already made. An audit that can only list its file as unchecked (the file became unreadable, escapes the roots, changed during the walk) adds no target and no error, so it never changes the exit code; only a real permission failure at euid 0 produces a target with `permission_denied`. `gnupg-keyring` and `jwks-file` have no discovery data and run only through `audit`.

## Report shape

Audit findings carry their evidence in `observed`; the keys are listed in each check guide. `observations.local` stays empty in this release because its schema is closed until the integrator adds the audit shapes before the 0.2.0 freeze; `x509-file` fills `observations.tls` with the synthesized leaf (`leaf`, `chainKeyAlgorithms`) for certificate files. Errors use the stage `audit`.
