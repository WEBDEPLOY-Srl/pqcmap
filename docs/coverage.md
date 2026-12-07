# Coverage manifest

Every `discover` and `check` report carries a `coverage` object that states what this run examined, what it skipped and why, which protocols pqcmap can grade and which it cannot. The manifest is built from the same catalog data as this page; a test keeps the two in step. The schema is `$defs.coverage` in [report-v1.schema.json](schema/report-v1.schema.json).

## `sourcesExamined` and `sourcesSkipped`

`sourcesExamined` lists the sources whose input was read in this run. `sourcesSkipped` lists `{source, reason}` for sources that were not read, or not read completely. The two lists are aggregates per source: a source with several files, of which some were read and at least one was rejected as larger than the read bound, appears in `sourcesExamined` and in `sourcesSkipped` with reason `parse_error`.

| Source | What it is |
|---|---|
| `proc-net-tcp` | TCP listeners from `/proc/net/tcp` and `/proc/net/tcp6` |
| `proc-net-udp` | UDP listeners from `/proc/net/udp` and `/proc/net/udp6` |
| `sniff-tcp` | polite identification of TCP listeners (banner, then one TLS ClientHello) |
| `process-map` | process names for sockets from `/proc/<pid>/fd` (euid 0 only) |
| `netns` | listeners of other network namespaces from `/proc/<pid>/net` (euid 0 only) |
| `nmap-xml` | open ports from an nmap XML document (`check --from-nmap`) |
| `caddyfile` | Caddyfile site addresses and Caddyfile audits |
| `caddy-json` | Caddy JSON configuration (the autosave file at euid 0 only) |
| `nginx` | nginx `server_name` directives |
| `postfix` | Postfix `myhostname` |
| `certificate-sans` | DNS SANs of the certificate a TLS port returns |
| `hostname` | the host's FQDN from `/etc/hostname` and `/etc/hosts` |
| `dpkg` | package versions from `/var/lib/dpkg/status` |
| `pacman` | package versions from `/var/lib/pacman/local` |
| `ssh-hostkeys-pub` | SSH host public keys `/etc/ssh/ssh_host_*_key.pub` |
| `sshd-config` | `/etc/ssh/sshd_config` and its drop-in files |
| `wireguard-config` | WireGuard configurations `/etc/wireguard/*.conf` (euid 0 only) |
| `gnupg-keyring` | the effective user's own GnuPG keyring |
| `letsencrypt` | Let's Encrypt certificates `/etc/letsencrypt/live/*/cert.pem` (euid 0 only) |
| `ssl-private` | `/etc/ssl/private/*` (euid 0 only) |
| `caddy-data` | certificates in the Caddy data directory (euid 0 only) |

| Skip reason | Meaning |
|---|---|
| `root_required` | the source needs euid 0; a non-root run never attempts it |
| `unsupported_platform` | local discovery is Linux-only in this release |
| `unsupported_package_manager` | no supported package database on this host |
| `not_present` | the source was attempted and its input does not exist on this host |
| `disabled_by_flag` | a flag turned the source off; `--from-nmap` disables every local source |
| `foreign_keyring` | the GnuPG home is not the effective user's own |
| `parse_error` | at least one file of the source was larger than the 1 MiB read bound and was not read (the path is also printed on standard error); the row is listed even when other files of the same source were read, so a source can appear in both lists |

## `protocolsSupported`

The protocols with a registered tool in this build: `tls` and `ssh`, plus `smtp-starttls` and `imap-starttls` once the STARTTLS tools are registered.

## `protocolsNotSupported`

Rows from `catalog.OpenGaps()`, derived from registered tools' `Closes` metadata against `catalog.CoverageRows`. A discovered listener on one of these ports is reported as `unchecked` (`no_tool`, `udp_not_probeable` or on the skip list) and is not graded.

| Protocol | Ports | Transport | Reason |
|---|---|---|---|
| `ldaps` | 636 | `tcp` | `no_tool` |
| `mqtt-tls` | 8883 | `tcp` | `no_tool` |
| `dns-over-tls` | 853 | `tcp` | `no_tool` |
| `postgresql-tls` | 5432 | `tcp` | `no_tool` |
| `mysql-tls` | 3306 | `tcp` | `no_tool` |
| `ipsec-ike` | 500, 4500 | `udp` | `no_tool` |
| `openvpn` | 1194 | `tcp+udp` | `no_tool` |
| `quic-http3` | 443 | `udp` | `no_tool` |
| `pop3-stls` | 110 | `tcp` | `no_tool` |
| `dnssec` | none | `dns` | `planned` |
| `dkim` | none | `dns` | `planned` |
| `haproxy-config` | none | `file` | `no_tool` |

`planned` marks DNS records planned for a later release; `no_tool` marks protocols for which pqcmap has no tool yet. `dkim_selector_unknown` is reserved for 0.3.0 DNS support (`kind: name`; hint: `pass --dkim-selector`); no producer emits it yet.

## `notes`

Every manifest carries these fixed sentences:

- containers in other network namespaces are visible only when pqcmap runs as root
- UDP listeners are inventoried, not probed
- listeners in other network namespaces (unpublished container ports) are inventoried, not probed; published ports are probed through their host listener
- port hints and nmap service names never identify a service
- files the invoking user cannot read are listed as root_required; rerun with sudo to include them
- pqcmap never scans ports; remote hosts come from an nmap XML file

See [discovery.md](discovery.md) for how each source is read and why an item ends up in `unchecked`.
