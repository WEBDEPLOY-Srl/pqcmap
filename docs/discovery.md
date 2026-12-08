# Discovery and check

`pqcmap discover` and `pqcmap check` let an administrator run the tool on their own host without knowing in advance what to check. Discovery finds what uses cryptography on the host, `check` grades everything a tool exists for, and both say plainly what was found but not checked, in the `unchecked` list and the [coverage manifest](coverage.md).

| Command | What it does | Network |
|---|---|---|
| `pqcmap discover [flags]` | local inventory only, no grading: listening sockets, identified protocols, names, configuration files, package versions, the unchecked list and the coverage manifest | connections to the host's own listeners only |
| `pqcmap check [flags]` | discover, then grade every identified service (probes against the host's own listeners, with the discovered names) and every readable audit file | connections to the host's own listeners only |
| `pqcmap check --from-nmap -` | read an nmap XML document from standard input, identify open TCP ports with pqcmap's own sniff and map open UDP ports to registered tools | only the addresses and ports listed in the file |

`discover`, `check` and the local audits are Linux-only in this release: they read `/proc/net` and use the raw-descriptor path walk described below. On other platforms the report carries one `unchecked` entry of kind `platform` with reason `unsupported_platform` and the command exits 3; use `pqcmap scan` with explicit targets there.

An `unchecked` entry is visibility, not an error: it never changes the exit code. `check` uses the exit codes of `scan`.

## Privilege: who runs it decides

The privilege tier is the effective uid and nothing else; there is no flag. Effective uid 0 is reported as `privilege: root`, anything else as `privilege: default`. The tool never escalates.

- A non-root run reads what the kernel lets the invoking user read. When any directory or file on the way to a configuration file cannot be opened (`EACCES` or `EPERM`), the file is listed as `unchecked: root_required`; the `detail` names the component that failed and ends with `rerun with sudo`. Root-only sources (WireGuard configurations, `/etc/letsencrypt/live`, `/etc/ssl/private`, the Caddy data directory) are not attempted and appear in `coverage.sourcesSkipped` with reason `root_required`. The process-to-socket map and other network namespaces are not read, so `process` is `null`.
- A root run reads the same files with root's permissions and adds the process map (`/proc/<pid>/fd` links to `socket:[inode]`, names from `/proc/<pid>/comm`), the listening sockets of other network namespaces (distinct `/proc/<pid>/ns/net` inodes, read through `/proc/<pid>/net`; inventoried, never dialled), and the root-only sources. A permission error under euid 0 (special filesystems, immutable files) is an operator notice on standard error with code `permission_denied`, not `root_required`.

`sudo pqcmap check` and `pqcmap check` therefore read different files and produce different reports on purpose. The non-root report lists every `root_required` path, so the operator knows exactly what a root run would add.

## Sources

1. **Listening sockets** from `/proc/net/tcp`, `/proc/net/tcp6` (state LISTEN) and `/proc/net/udp`, `/proc/net/udp6` (unconnected). Lines are bounded at 512 bytes and 65 536 per table; at most 500 sockets are inventoried. Each socket gets a `scope`: `loopback`, `link_local`, `private` (the RFC 1918 ranges, the RFC 6598 shared address space and IPv6 unique local addresses), `reserved` (multicast, broadcast, the documentation and benchmarking ranges, IPv4-mapped and IPv4-compatible IPv6 forms and the other IANA special-purpose blocks) or `public` (globally routable unicast, plus the any-address binds `0.0.0.0` and `::`, which listen on every interface; `bind` keeps the literal address).
2. **Protocol identification** by polite sniffing of TCP listeners (next section). UDP listeners are inventoried and never probed (`udp_not_probeable`, with a hint such as `wireguard` or `ipsec-ike`).
3. **Names for TLS targets** from `--name`, the Caddyfile, Caddy JSON, nginx, Postfix, the certificate a port returns and the host name (see [Names](#names)). Dedicated TLS ports such as LDAPS 636, DNS-over-TLS 853 and MQTT-TLS 8883 are graded by the `tls` tool regardless of application protocol.
4. **Configuration and audit files** declared by the local audit tools in the catalog, found with the component-wise glob and opened through the path walk.
5. **Package versions** from `/var/lib/dpkg/status` or `/var/lib/pacman/local/*/desc` for the packages the catalog declares. Versions are hints (for example, OpenSSH below 9.9 has no ML-KEM key exchange) and are never graded. Other package managers give `unsupported_package_manager`.

## Identification by polite sniffing

Each TCP listener of the host namespace is identified against its bound address (`0.0.0.0` and `::` become `127.0.0.1` and `::1`) with at most two connections, but only when that bind is the any-address, a loopback address or an address assigned to one of the host's interfaces (read once per run). Any other bound address, which an unprivileged user can create with `IP_FREEBIND` or a host can allow with `net.ipv4.ip_nonlocal_bind`, would make the tool connect to a remote party chosen by whoever opened the socket; it is reported as `unreachable` with the detail `bound address is not assigned to this host; not probed`. Link-local binds (`169.254.0.0/16`, `fe80::/10`) are never dialled, even when assigned, because they need an interface zone and may reach a neighbour: `unreachable` with the detail `link-local address; not probed`. When the interface addresses cannot be read (a sandbox or seccomp filter denying the netlink listing), the run continues, probes only loopback and any-address listeners, reports every other listener as `unreachable` with the detail `interface addresses unavailable; not probed`, and prints a notice on standard error. Identification uses:

Registered UDP tools are candidates only on their catalogued ports. The current UDP probe is QUIC on port 443; it dials only the host's own bound address. Other UDP listeners remain `udp_not_probeable`. In `check --from-nmap`, only UDP entries with state `open` become registered-tool candidates; `open|filtered` entries remain unchecked. The dial address stays the nmap host address, and nmap hostnames are reused for SNI.

1. A registered tool's `Detection.Prelude` runs only on a declared port or matching hint. LDAP sends its StartTLS `ExtendedRequest` and reads one bounded `ExtendedResponse`; PostgreSQL sends its 8-byte `SSLRequest` and reads one byte. On `S`, discovery completes one TLS handshake on that same connection and closes it with `close_notify`; neither path sends a bind, login, authentication or startup message. A MySQL Handshake V10 greeting is parsed passively. Otherwise, the sniffer waits up to `--sniff-timeout` (2 s) for a server-first banner of at most 512 bytes. `SSH-` is `ssh`. `220` followed by a space or a hyphen starts the SMTP check: the sniffer sends `EHLO pqcmap.invalid` on the same connection, identifies `smtp` only when the reply starts with `250`, and sends `QUIT` before closing in every case, so FTP and other `220` speakers become `unknown_protocol`. `* OK` or `* PREAUTH` is `imap`; `+OK` is `pop3`. Any other bytes are `unknown_protocol`, and a sanitized 64-byte `bannerPrefix` is kept.
2. With no banner or prelude, a second connection sends one TLS ClientHello with the default groups and the first known name as SNI, through the same TLS client code as the TLS probe. The handshake is used only to identify the service and read the DNS SANs of the presented certificate, never to grade it, so the chain is not verified and no certificate alert reaches the server; the connection is closed with `close_notify`. Any TLS alert from the peer also means `tls` (`unrecognized name` means the server needs SNI). A non-TLS reply or a close without a TLS record is `plaintext_or_unknown`; a timeout is `sniff_inconclusive`; a refused connection is `unreachable`.

Connections to one host start at least `--min-interval` apart: 250 ms locally (a lower value is raised to 250 ms) and 1 s for hosts from an nmap file. No HTTP request is ever sent. Port hints such as `https` for TCP 443 label sockets; they never identify a service.

### Hard exclusion and skip list

Port 2019 (the Caddy admin API) is never connected to, in any mode, from any input, under any flag. It is inventoried as `excluded` with `unchecked: no_tool` and the detail `caddy admin api, never probed`; `scan`, `--name` and every derived target reject it with exit 2.

The default skip list is inventoried as `skipped` with `unchecked: no_tool` and not connected to unless `--sniff-all` is given: 3306, 6379, 11211, 27017, 9090, 9100, 3100 and 12345, plus every port named with `--skip-port`. PostgreSQL port 5432 is default-on and uses only its SSLRequest prelude. MySQL remains skipped by default; its greeting is identified passively and `--sniff-all` opts into MySQL grading. MySQL may log pre-authentication TLS closes as `Aborted connection`. Remaining database and monitoring ports have no probe. `--sniff-all` never lifts the exclusion of port 2019.

Sockets in another network namespace (root runs only) are never dialled from the host namespace: they are reported as `unreachable` with the detail `bound in network namespace <inode>; not probed from the host namespace`. A container port that is published on the host is still probed through its host-namespace listener (docker-proxy or the host bind); unpublished container ports are inventoried only, and the coverage manifest says so.

## Names

TLS targets need a name for SNI and for the certificate. Names are collected in this order and recorded with their source in `inventory.names`:

1. `--name NAME[:PORT]` (repeatable);
2. Caddyfile site addresses (`/etc/caddy/Caddyfile` and its top-level `import` globs, at most 32 imports per file and 64 files in total, the rest reported as `truncated`; snippets, `http://` and port-only addresses and `localhost` are skipped; wildcard addresses become `unchecked: tls_name_unknown` with detail `wildcard`);
3. Caddy JSON (`/etc/caddy/*.json`, and `/var/lib/caddy/.config/caddy/autosave.json` at euid 0): TLS automation subjects and route hosts;
4. nginx `server_name` tokens from `/etc/nginx/nginx.conf`, `/etc/nginx/sites-enabled/*` and `/etc/nginx/conf.d/*.conf` (`_`, regular expressions, wildcards and variables are skipped);
5. Postfix `myhostname` from `/etc/postfix/main.cf` (values that expand parameters are skipped);
6. the DNS SANs of the certificate a TLS port returns to a no-SNI handshake, used only for a port that has no name from the sources above;
7. the FQDN for the name in `/etc/hostname` from `/etc/hosts`, as the last resort for port 443.

A name with an explicit port (`:8443`) attaches to that port. Names without a port attach to 443, except the Postfix name, which attaches to the mail ports 25, 465 and 587. SAN-derived names attach to the port they came from. Every configuration file is read through the path walk, bounded at 1 MiB (a larger file is skipped with a `parse_error` notice on standard error and its source is listed in `coverage.sourcesSkipped` with reason `parse_error`) and 64 KiB per line. At most `--max-names` (20) names are probed per port; the rest are reported as `unchecked: truncated` (kind `name`) with the omitted count. A TLS port with no name at all becomes `unchecked: tls_name_unknown` with the hint `pass --name`.

## Targets

`check` turns identified services into targets with `source: discovery` and `host` set to the host name:

- TLS: `tls://<name>:<port>` per name, with `address` the dial address (`127.0.0.1:<port>`);
- SSH: `ssh://<host name>:<port>`, one target per port for the loopback and any-address listeners of the host namespace;
- SMTP, IMAP, POP3, LDAP, PostgreSQL and MySQL: graded by their registered tools when identified;
- local audits: `audit://<tool><path>` for every readable file of a tool whose audit is registered.

All network targets go through the same parser as `scan`, so port 2019 is rejected there as well. At most `--max-targets` (256) targets are built; the rest are reported as `unchecked: truncated` with the omitted count. The `unchecked` list itself holds at most 500 entries plus one overflow marker of kind `unchecked`.

## Path containment

Every configuration, certificate, key and audit input is opened through a handle-bound walk on raw descriptors (`discover.OpenUnderRoots`, `OpenDirUnderRoots` and `GlobUnderRoots`); `/proc` is read directly and is never an approved root.

- **Approved roots.** Each tool declares the directories its files may live in (for example `/etc/ssh` or `/etc/letsencrypt`); `--allow-root DIR` adds more. A path outside every approved root is `path_outside_roots`.
- **Raw descriptors from `/`.** The walk opens `/`, every ancestor of the root and every component below it with `openat(O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|O_NOCTTY)` relative to the previous descriptor, and the final file with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC`. Every descriptor is checked with `fstat` before use. A FIFO, device or socket in directory position fails at once with `ENOTDIR`; in final position it opens without blocking and is rejected on the descriptor before a byte is read (`not_regular_file`). `..` never reaches `openat`; a `..` in operator input is an error.
- **Symlinks.** When an open fails with `ELOOP` or `ENOTDIR`, `readlinkat` on the parent descriptor tells a symlink from a non-directory. The target is resolved lexically (`..` folded away) and the walk restarts from `/` on the result only if it lies under an approved root; otherwise the result is `symlink_escape`, with the target's directory as the detail and never any content. At most 8 links are followed; the ninth is `symlink_escape` with detail `too many links`. Valid links inside the roots, such as Let's Encrypt `live/<name>/cert.pem -> ../../archive/<name>/cert1.pem` and nginx `sites-enabled/x -> /etc/nginx/sites-available/x`, are followed.
- **Symlinked roots.** An approved root, or an ancestor of it, that is itself a symlink is followed only when its target is also under an approved root. Otherwise the result is `symlink_escape` with the detail `root <dir> is a symlink; pass --allow-root <target>`. This is policy: containment is defined over the real directory tree, so the operator names the real location (for example `--allow-root /usr/share/ssl` on an image where `/etc/ssl` is a link).
- **Post-open re-walk and `changed_during_walk`.** A directory opened under a root can be renamed away while its descriptor is held. After the final open, and before anything is read, the walk runs again from `/` with the same flags and the same symlink rules. Both walks record the `(st_dev, st_ino)` of every directory and file they open and every link target they read; when the two records differ, when the second walk meets `ENOENT` or a new symlink, or when a link target changed, the file is `changed_during_walk`, every descriptor is closed and nothing is read.
- **Globs.** `GlobUnderRoots` expands patterns component by component on held descriptors: a component with a metacharacter is listed with `ReadDir` in batches of 256 and matched with `path.Match`, and every match is descended through the same walk. A pattern may have at most 3 wildcard components and never `**`; at most 4096 entries are read per directory, at most 256 matches are returned per glob, and one expansion descends at most 4096 directories and lists at most 65 536 entries in total; each cap emits `truncated`. An unreadable directory at any level is `root_required` naming that directory, so a blind spot never looks like "no matches".
- **Bounded reads.** Every bounded read accepts exactly the cap and rejects the cap plus one byte, so a full-size input is told apart from a larger one.

### `--allow-root` safe-path rule

`--allow-root DIR` is walked from `/` like any directory before it is accepted: a FIFO or a file given as `DIR` is exit 2 with `not a directory`. `DIR` and every ancestor, checked by `fstat` on the held descriptors, must be neither group- nor other-writable (`mode & 0o022 == 0`). Sticky world-writable directories such as `/tmp` are rejected too, because the sticky bit does not stop a user from renaming their own entries. Otherwise the run is exit 2 with `unsafe --allow-root DIR: <component> is group/other-writable`. The check is mode-based by design and does not look at ownership: a `0755` directory owned by an unprivileged user passes, because that owner can already place any content there and the check grants them nothing new. The default approved roots are root-owned system directories and are not checked this way.

### Guarantee and threat model

What the walk guarantees:

- no symlink is followed to a location outside the approved roots;
- no special file is opened in a way that blocks or acts;
- the identity of every directory component and of the file is re-verified after the open, before anything is read.

What it does not guarantee: anyone with write permission on a directory in the chain (root, or a service user that owns that directory) can influence which file is read, which is equivalent to writing content there directly. With `O_NOFOLLOW` on every component and the kernel's `fs.protected_hardlinks`, they cannot make the tool read a file they could not already place there. The default approved roots are root-owned system directories, so on a typical host that party is root. The walk does not make the file opens of external programs (such as `gpg` in the GnuPG audit) handle-bound.

Directories are opened for reading, so a directory that grants search but not read permission (for example `0710 root:ssl-cert`) is reported as `root_required` to a non-root user even where the kernel would allow traversal.

## Remote hosts from nmap

pqcmap ships no port scanner. Run nmap against hosts you own or are authorised to test and pipe its XML output to `check`:

```sh
nmap -sT -p- --open -oX - HOST | pqcmap check --from-nmap -
```

Scan only systems you own or are authorised to test. Each open TCP port receives up to two identification connections and then the connections of the matching probe (ten TLS handshakes or one SSH connection per target).

- `-sV` is optional: nmap's service identification is recorded as a hint in the `unchecked` detail and never selects a tool, skips the sniff or changes a verdict. A port nmap calls `http` that completes a TLS handshake is graded as TLS.
- The document is read up to 16 MiB (a larger one is exit 2 with `nmap XML larger than 16 MiB`) with a strict XML parser: no entity expansion beyond the five predefined entities, no external entities or DTDs, no non-UTF-8 encodings, element depth at most 16, at most 256 `host` elements in any state (the rest are reported as `truncated` with the omitted count), and per host at most 64 hostnames, 1024 open TCP ports and 1024 `open|filtered` or UDP rows, each cap reported the same way. Port numbers must be in 1..65535. Every host needs a `status` and every port a `state`; a missing or unknown value is exit 2. Every value is sanitized and bounded.
- Only `tcp` ports in state `open` are identified. `open|filtered` TCP ports are `sniff_inconclusive`, UDP ports are `udp_not_probeable` and hosts that are not up are `unreachable` with detail `nmap: host down`. Port 2019 is never connected to and the skip list applies (`--sniff-all` lifts it).
- SNI candidates are the host's `user` hostnames, then its PTR names, then the `--name` values for that port; as in local mode, a `--name` without a port attaches to 443 only. Targets carry `source: nmap` and `host` set to the first `user` hostname or the address.
- Connections to each host start at least 1 s apart; a lower `--min-interval` is raised with a notice on standard error.
- `--from-nmap` performs no local discovery and no local audit; every local source is listed in the coverage manifest with reason `disabled_by_flag`, and `inventory` is omitted.

In this build `--from-nmap` reads standard input (`-`); reading a named file is wired with the shared operator-file helper at integration.

## How Detection data drives discovery

Contributors add detection data to a catalog tool; the engine is generic and reads only that data.

- `Ports` are hints for labels and ordering; they never identify a service.
- `Banners` and `TLS` describe the proof the sniffer looks for: a server-first banner or a TLS handshake. A new server-first protocol needs a banner rule in `discover/sniff.go` and a tool that registers its scheme.
- `ConfigFiles` are globs attempted in every tier, `RootOnly` globs only when the effective uid is 0 (a non-root run lists their coverage source as `root_required`), and `Roots` are the approved roots for both. Every glob is expanded by `GlobUnderRoots`, so it may have at most 3 wildcard components and never `**`; the catalog test `TestDetectionGlobsAreBounded` enforces this.
- `Packages` are the package names the software inventory looks for in dpkg and pacman.
- `check` turns an identified port into a target only when a scanner is registered for its scheme (`registerScanner` in package `cli`), and a readable configuration file into an `audit://` target only when `audit:<tool>` is registered. Until then the port or file is listed as `unchecked: no_tool` or inventoried without a target.
- A protocol that becomes supported moves from `protocolsNotSupported` (static rows in `catalog.CoverageRows`) to `protocolsSupported`, which lists the schemes with a registered scanner; a new coverage source needs a value in `catalog/coverage.go`, the schema and [coverage.md](coverage.md).
