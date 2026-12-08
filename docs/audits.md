# Local audits

`pqcmap audit TOOL [PATH]` grades one local configuration, keyring or key file without any network connection. `pqcmap check` runs the same audits on the configuration files that discovery finds (see [discovery.md](discovery.md)). Ten audits exist:

| Tool | What it grades | Check guides |
|---|---|---|
| `sshd-config` | the key exchange and host key algorithms the OpenSSH server offers, derived from its configuration | [sshd.config](checks/sshd.config.md), [ssh.kex](checks/ssh.kex.md), [ssh.hostkeys](checks/ssh.hostkeys.md) |
| `wireguard-config` | whether every WireGuard peer has a preshared key | [wireguard.psk](checks/wireguard.psk.md) |
| `caddyfile` | Caddy's TLS curves, minimum version and certificate key type, from a Caddyfile or Caddy JSON | [caddy.tls](checks/caddy.tls.md) |
| `gnupg-keyring` | the algorithms of the keys in the effective user's own GnuPG keyring | [gnupg.keys](checks/gnupg.keys.md) |
| `x509-file` | the key of a certificate file at rest, or of a private key file when no certificate exists (euid 0 only) | [tls.certificate](checks/tls.certificate.md) |
| `jwks-file` | the keys of a JSON Web Key Set | [tls.certificate](checks/tls.certificate.md) |
| `nginx-config` | NGINX groups, minimum protocol, certificate references and DH parameters | [tlsconf.groups](checks/tlsconf.groups.md), [tlsconf.protocols](checks/tlsconf.protocols.md), [tlsconf.dhparam](checks/tlsconf.dhparam.md) |
| `apache-config` | Apache mod_ssl groups, protocols, certificate references and DH parameters | same TLS configuration guides |
| `haproxy-config` | HAProxy bind groups, minimum protocol, certificate references and DH parameters | same TLS configuration guides |
| `openssl-cnf` | OpenSSL system_default groups and protocol floor | same TLS configuration guides |

```text
pqcmap audit TOOL [PATH] [--format text|json] [--out FILE] [--profile pragmatic|cnsa]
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
- **Verify:** `sudo sshd -T | grep -E '^(kexalgorithms|hostkeyalgorithms|hostkey) '`, or `sudo pqcmap audit sshd-config --sshd-T`.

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
- **Verify:** `caddy adapt --config /etc/caddy/Caddyfile` shows the JSON Caddy will run; `pqcmap scan tls://<site>` grades the live listener.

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

- **Inputs:** `PATH`, or at euid 0 the root-only globs `/etc/letsencrypt/live/*/cert.pem`, `/etc/ssl/private/*` and `/var/lib/caddy/.local/share/caddy/certificates/*/*/*.crt`. Approved roots: `/etc/letsencrypt`, `/etc/ssl`, `/etc/nginx`, `/etc/pki`, `/etc/apache2`, `/etc/httpd`, `/etc/haproxy`, `/etc/caddy`, `/var/lib/caddy`, `/etc/ssh`, `/etc/postfix`, `/etc/dovecot`. Valid in-root links such as `live/<name>/cert.pem -> ../../archive/<name>/cert1.pem` are followed.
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

Audit findings carry their evidence in `findings[].observed`; the keys are listed in each check guide. `observations.local` is absent (reserved) in report schema v1. `x509-file` fills `observations.tls` with the synthesized leaf (`leaf`, `chainKeyAlgorithms`) for certificate files. Errors use the stage `audit`.

## TLS configuration audits

The NGINX, Apache, HAProxy, OpenSSL and Postfix parsers share `local/tlsconf.Observation` and the `tlsconf.*` check family. Defaults are recorded as assumed unless explicit configuration is found. NGINX defaults are version-sensitive: upstream documentation says 1.23.4 through 1.27.2 defaults include TLSv1 and TLSv1.1, while 1.27.3 and later default to TLSv1.2 and TLSv1.3; this audit does not infer an installed NGINX version. HAProxy 3.2.28 documents `ssl-min-ver` default TLSv1.2. Apache mod_ssl defaults vary with version and SSL library; this audit does not claim a specific implicit protocol floor. OpenSSL uses provider and system configuration; without an active linked `system_default` section, emit `default_assumed` with system-default scope. Group defaults are not expanded into guessed group values.

These parsers grade only the plain subset of TLS statements. One enclosing pair of double quotes is accepted for path-valued tokens only when the path has no inner quote, backslash, `$` or `%{`; quoted protocol/group values, other escaped tokens, variables and non-SSL conditional branches are not evaluated. Affected grade dimensions are withheld and target verdict becomes `error`. Positive Apache `<IfModule mod_ssl.c>`, `<IfModule ssl_module>` and `<IfModule mod_ssl>` wrappers count as active SSL configuration.

NGINX backslash-newline is not a continuation; a joined relevant keyword fails closed. Apache, HAProxy and OpenSSL trailing-backslash continuations are joined but treated as non-plain; relevant grade, activation, structure or include statements fail closed, while non-grading lines are ignored. Repeated OpenSSL section names or activation-chain keys and unsupported include-glob characters (`[`, `]`, `{`, `}`, `!`) fail closed. OpenSSL compact `.include=path` and `.include = path` forms are expanded under the same path and work limits. Apache include globs matching directories fail closed; NGINX continues to ignore directory-only matches. These unusual forms remain scope limits; the audit does not emulate their syntax.

Default entry points are main files: `nginx.conf`, Apache `apache2.conf` or `httpd.conf`, HAProxy `haproxy.cfg`, OpenSSL `openssl.cnf` plus the crypto-policies back-end, and Postfix `main.cf`. Postfix `master.cf` is read as an auxiliary input. Drop-ins are read through main-file includes, not audited as separate targets. HAProxy `conf.d/*.cfg` is not a default standalone entry because startup `-f` arguments are not detected.

All four use a shared per-tree budget: 1 MiB total input, 128 files, include depth 4, block depth 64, 64 KiB per line, 10,000 lines and 10,000 directives. NGINX also caps lexical statements at 10,000. NGINX and Apache are evaluated as block trees: a serving context inherits only from its enclosing blocks, sibling contexts stay isolated, and NGINX `http`, `stream` and `mail` chains stay separate. Includes are evaluated at their tree position. Partial parses withhold grades. Findings contain directive names and classifications only, never directive values or referenced certificate paths. Certificate references are queued through the CLI for the existing `x509-file` audit, deduplicated and capped at 64; references outside its roots are counted without reading them.


### nginx-config

- **Entry:** `/etc/nginx/nginx.conf`. Included files: `/etc/nginx/conf.d/*.conf`, `/etc/nginx/sites-enabled/*`. **Roots:** `/etc/nginx`, `/usr/share/nginx`, `/etc/letsencrypt`.
- **Read:** `include`, `ssl_protocols`, `ssl_ecdh_curve`, `ssl_conf_command` (`Groups`, `Curves`, `MinProtocol`, `Protocol`), `ssl_certificate`, `ssl_dhparam`; main, `http`, `stream`, `mail` and `server` scopes. TLS serving contexts require their own `listen ... ssl` or `quic`, or inherited legacy `ssl on`. Relative includes resolve from the `/etc/nginx` prefix directory. An empty wildcard include is accepted as complete.
- **Defaults:** `ssl_ecdh_curve auto` uses the SSL library default. NGINX protocol default differs by version; see [tlsconf.protocols](checks/tlsconf.protocols.md).
- **Verify:** `nginx -T`.

### apache-config

- **Entries:** `/etc/apache2/apache2.conf`, `/etc/httpd/conf/httpd.conf`. Drop-ins are read through includes: `/etc/apache2/sites-enabled/*`, `conf-enabled/*`, `mods-enabled/ssl.conf`, `/etc/httpd/conf.d/*.conf`. **Roots:** `/etc/apache2`, `/etc/httpd`, `/etc/letsencrypt`.
- **Read:** `Include`, `IncludeOptional`, `ServerRoot`, `SSLEngine`, `SSLProtocol`, `SSLOpenSSLConfCmd` (`Groups`, `Curves`, `MinProtocol`, `Protocol`, `DHParameters`), `SSLCertificateFile`, main-server and `<VirtualHost>` scopes. `SSLEngine on` inherits from the main server. `<IfModule>` is treated as present; Debian and RHEL layouts are both catalogued. Relative includes use `ServerRoot`, or `/etc/apache2` and `/etc/httpd` for the matching distro entry. A missing wildcard is an error for `Include` and complete for `IncludeOptional`.
- **Defaults:** no exact implicit protocol or group default asserted; Apache and linked OpenSSL versions vary.
- **Verify:** `apachectl -t -D DUMP_VHOSTS`.

### haproxy-config

- **Entry:** `/etc/haproxy/haproxy.cfg`. **Root:** `/etc/haproxy`. `conf.d/*.cfg` is not audited separately by default; HAProxy startup `-f` arguments are not detected.
- **Read:** `ssl-default-bind-curves`, `ssl-default-bind-options` (minimum/maximum version and enabled-version options), `ssl-dh-param-file`; `bind` options `curves`, `ssl-min-ver`, `ssl-max-ver`, `force-tlsvXX`, `no-tlsvXX`, `crt`. Global and applicable `defaults` settings provide bind defaults; bind bounds replace one bound at a time and disabled-version flags combine. `ssl-default-bind-ciphers`, `ssl-default-bind-ciphersuites` and bind ciphersuite lists are ignored. Relative certificate paths use `crt-base` or `ca-base`; certificate directories are enumerated through the verified directory handle and capped for handoff without withholding TLS grades.
- **Defaults:** HAProxy 3.2.28 documents `ssl-min-ver TLSv1.2`; installed version is not inferred. Exact implicit group list is not verified.
- **Verify:** `haproxy -c -f /etc/haproxy/haproxy.cfg`.

### openssl-cnf

- **Entries:** `/etc/ssl/openssl.cnf`, `/etc/pki/tls/openssl.cnf`, `/etc/crypto-policies/back-ends/opensslcnf.config`. **Roots:** `/etc/ssl`, `/etc/crypto-policies`, `/usr/lib/ssl`, `/etc/pki/tls`, `/usr/share/crypto-policies`.
- **Read:** `openssl_conf` → `[openssl_init]` `ssl_conf` → `system_default`: `MinProtocol`, `Groups`, `Curves`, `CipherString`, `Ciphersuites`; `.include` files and `/etc/crypto-policies/back-ends/opensslcnf.config` as active system-default content. Relative `.include` paths resolve from the including file's directory.
- **Defaults:** without an active linked `system_default` section, emit `default_assumed` with `Scope: system-default`. Absence was verified on an Arch host; Debian behavior was not independently verified. Effective defaults can also come from the linked library or crypto policy.
- **Verify:** `openssl ciphers`; pqcmap runs no OpenSSL command.

### postfix-config

- **Entry:** `/etc/postfix/main.cf`. **Auxiliary file:** `/etc/postfix/master.cf`, read with the main file so per-service `-o` overrides apply. **Root:** `/etc/postfix`.
- **Read:** `smtpd_tls_security_level`, `smtpd_tls_wrappermode`, the legacy `smtpd_use_tls` and `smtpd_enforce_tls`, `smtpd_tls_protocols`, `smtpd_tls_mandatory_protocols`, `smtpd_tls_eecdh_grade`, `tls_eecdh_auto_curves`, `tls_ffdhe_auto_groups`, `smtpd_tls_cert_file`, `smtpd_tls_dh1024_param_file`, the client `smtp_tls_security_level`, `smtp_tls_protocols`, `smtp_tls_mandatory_protocols`, `smtp_tls_cert_file`, the legacy `smtp_use_tls` and `smtp_enforce_tls`, and `compatibility_level`. Parameter names are matched exactly (Postfix names are case-sensitive). `master.cf` `-o name=value` options override each smtp or smtpd service over the shared `main.cf` settings, for any valid parameter name including helper parameters read through `$name` (`-o tls_floor=TLSv1` changes `smtpd_tls_protocols = $tls_floor` for that service); a long-form `-o { name = value }` option for a graded parameter or for a helper that a graded value reads (the dependent values are withheld), and a service line or option carrying a trailing `#` word, is not read as plain and withholds that service's grades. Only a line whose first non-blank character is `#` is a comment; text after a value is part of it, so a value with a trailing `# ...` is non-plain. Any indented line continues the previous parameter. One-level `$name` and `${name}` expansion only; nested or unresolved variables withhold the affected dimension. An unresolved certificate path only skips the certificate handoff and reports `value_unresolved`; the other grades are kept. Paths resolve from `/etc/postfix`; certificates are handed off only under `x509-file` roots. `smtpd_tls_dh1024_param_file = auto` (like empty or `none`) reads no DH file.
- **Scopes:** each smtpd service has one TLS context. Enforced services (level `encrypt`, `smtpd_tls_wrappermode = yes`, or no level and `smtpd_enforce_tls = yes`) are scope `mandatory` and graded from `smtpd_tls_mandatory_protocols`; level `may`, or no level and `smtpd_use_tls = yes`, is scope `server` and graded from `smtpd_tls_protocols`; anything else has no TLS context. The smtp client is scope `client`: `smtp_tls_protocols` at level `may`, `smtp_tls_mandatory_protocols` at `encrypt`, `verify`, `secure`, `fingerprint` or `dane`. TLS 1.2 on the opportunistic `server` scope is `tlsconf.protocols.tls12_opportunistic` (`info` in both profiles); TLS 1.2 on `mandatory` or `client` is `tls12_allowed` (`warn`). At most 256 smtp and smtpd services are read; more is a `parse_error` with verdict `error`.
- **Defaults:** upstream documents SMTP server TLS activation off by default; SMTP client security defaults to none before Postfix 3.11 and may when `compatibility_level` is 3.11 or higher. Explicit compatibility level parsed. Postfix 3.6+ protocol default `>=TLSv1`; older 3.x uses SSLv2/SSLv3 exclusions. Both mean TLSv1 minimum (basis `postfix_3x_effective_tls1_minimum`). Basis: upstream `postconf(5)`; local `postconf -d` is not run. The ECDH curve list stays SSL-library-dependent and unexpanded; `tls_ffdhe_auto_groups` defaults to ffdhe2048 and ffdhe3072 from Postfix 3.8 with OpenSSL 3 and joins an explicit curve list (an explicitly empty value adds none).
- **Version caveat:** hybrid group names in `tls_eecdh_auto_curves` are graded only with positive evidence of both a Postfix release of 3.8 or later and a linked OpenSSL of 3.5 or later (ML-KEM groups); `tls_ffdhe_auto_groups` exists from Postfix 3.8. Both releases come from the package database (dpkg `postfix` and `libssl3t64`, `libssl3` or `openssl`; pacman `postfix` and `openssl`; best effort, no command is run; the RPM database is not read). The libssl package wins over the `openssl` tool package, and the lowest of several records is used. If either release is missing or older, the hybrid name is withheld as `value_unresolved` (verdict `error`) instead of passing, and the error names the missing evidence: `postfix release unknown`, `postfix release older than 3.8`, `openssl release unknown` or `openssl release older than 3.5`. `compatibility_level` selects defaults and is not release evidence. Classical-only curve lists are graded whatever the releases. Confirm with `postconf -d mail_version` and `openssl version`.
- **Verify:** `postfix check`; `postconf -d mail_version`; pqcmap runs no Postfix command.

- **Inputs and roots:** see each tool's `catalog/tool_<id>.go` detection metadata.
- **Verify:** `nginx -T`, `apachectl -t -D DUMP_VHOSTS`, `haproxy -c -f /etc/haproxy/haproxy.cfg`, or `openssl ciphers` inspect effective settings with tool-specific caveats; pqcmap itself runs none of these commands.
