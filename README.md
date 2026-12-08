# pqcmap

`pqcmap` helps operators and security teams check post-quantum readiness on hosts they own or are authorised to test.

**Status:** `0.3.0` is the latest release.

`pqcmap` is an open-source Go CLI and importable library for grading TLS, SSH, QUIC, mail, directory, and database TLS upgrades, DNSSEC, DKIM, and local configuration against NSA advisory PP-26-4956 and the pragmatic and CNSA profiles. It records what a server selects or offers, applies closed reason codes and outcomes, and emits text, Markdown, Prometheus, versioned JSON, and CycloneDX 1.6 CBOM reports.

## Install

Requires Go 1.27.0 or later. Install the published `0.3.0` release or the latest release:

```sh
go install github.com/WEBDEPLOY-Srl/pqcmap/cmd/pqcmap@v0.3.0
go install github.com/WEBDEPLOY-Srl/pqcmap/cmd/pqcmap@latest
```

Both commands work after the `v0.3.0` tag is published.

## Building

Build the current checkout:

```sh
GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath -o pqcmap ./cmd/pqcmap
```

The binary builds on Windows. `scan` with explicit targets works there; `discover`, `check`, and `audit` require Linux and report `unsupported_platform` (exit 3) elsewhere.

Binaries built from a module version or a VCS checkout report that version and revision. Override the reported build metadata with linker flags, for example `-ldflags "-X github.com/WEBDEPLOY-Srl/pqcmap/cli.version=0.3.0 -X github.com/WEBDEPLOY-Srl/pqcmap/cli.commit=<commit>"`.

## Usage

Quick start:

```sh
pqcmap scan --profile pragmatic tls://example.net:443
```

Example text output (in-process loopback fake; no live host scanned):

```text
tls://127.0.0.1:<port>  WARN  example.org
  warn  tls.certificate.key_p256  Leaf uses ECDSA P-256 [cnsa: fail]
                                  issuer CN: "example.org"
  warn  tls.groups.classical_accepted_alone  X25519 or P-256 accepted alone [cnsa: fail]
                                             accepted alone: X25519, P-256
  warn  tls.versions.tls12_accepted  TLS 1.2 accepted
  pass  tls.groups.default_hybrid  Post-quantum hybrid selected
                                   selected: X25519MLKEM768
  info  tls.groups.no_interim_fallback  P-384 and P-521 both rejected alone
                                        P-384: rejected, P-521: rejected
Run "pqcmap explain <reason>" for what it means and how to fix it.
Summary: 1 target, 0 pass, 1 warn, 0 fail, 0 error
```

See [pqcmap.org](https://pqcmap.org) for the project site and [docs/README.md](docs/README.md) for the documentation index.

```sh
pqcmap --help
pqcmap help scan
pqcmap scan --profile pragmatic tls://example.org:443 ssh://example.org:22
pqcmap scan --format json --out report.json tls://example.org
pqcmap scan --targets targets.txt --format markdown
pqcmap render --format prom report.json
pqcmap catalog --json
pqcmap explain tls.groups
pqcmap explain tls.groups.classical_accepted_alone
pqcmap version --json
```

TLS scanning performs one baseline handshake, eight single-group handshakes, and one TLS 1.2 handshake per target. It sends no application data and no ALPN. SSH scanning reads a banner and `SSH_MSG_KEXINIT`; it performs no key exchange or authentication. Probes use a default 250 ms minimum interval between connections to one host. `--timeout` limits each TLS dial and handshake; SSH can take one dial timeout plus up to two read timeouts when a server waits for the client's KEXINIT.

Scan only systems you own or are authorised to test. A single scan may create ten TLS connections or one SSH connection per target. Do not use the tool to scan systems without permission.

## Discovery and check

On a Linux host, `pqcmap discover` lists what uses cryptography without grading it: listening sockets and the protocols they speak, the TLS names found in Caddy, nginx and Postfix configuration, configuration files, package versions, everything it found but could not check, and a coverage manifest of what it did not examine. `pqcmap check` does the same, then grades identified TLS, SSH, SMTP, and IMAP services plus readable audit files. Discovery connects only to the host's own listeners, never scans ports, never connects to the Caddy admin port 2019 and skips database and monitoring ports unless `--sniff-all` is given. What it reads depends on who runs it: `sudo pqcmap check` also reads root-only files, other network namespaces and the process map, and a non-root report lists every file it could not read as `root_required`. See [docs/discovery.md](docs/discovery.md) and [docs/coverage.md](docs/coverage.md). `pqcmap audit TOOL [PATH]` runs one local audit without any network connection; see [docs/audits.md](docs/audits.md) for what each audit reads and never shows.

For other hosts, pqcmap reads an nmap XML document instead of scanning: `nmap -sT -p- --open -oX - HOST | pqcmap check --from-nmap -`. Each open TCP port is identified with pqcmap's own polite sniff, at least one second apart, and nmap's service names are recorded as hints only. Scan only systems you own or are authorised to test.

## Mail targets

SMTP and IMAP targets use protocol STARTTLS upgrades:

```sh
pqcmap scan smtp://mail.example.org:25 imap://mail.example.org:143
```

Use `--targets FILE` for a target list. Each non-comment line contains optional `host=LABEL` and `sni=NAME` tokens followed by one target URL:

```text
host=mail smtp://mail.example.org:25
host=mail sni=mail.example.org imap://192.0.2.10:143
```

The file accepts `-` for standard input. SMTP and IMAP scans make one fresh STARTTLS session per TLS handshake. They send no message, authentication, login, or mailbox-selection command.

## Configuration audits

`pqcmap audit` grades what a configuration allows without connecting to the service. Besides the OpenSSH server, WireGuard, Caddy, GnuPG keyring, certificate, and JWKS audits, it reads the TLS settings of NGINX, Apache HTTP Server, HAProxy, OpenSSL, Postfix, Dovecot, and OpenVPN, and the OpenSSH client's key exchange and host key lists:

```sh
pqcmap audit nginx-config
pqcmap audit postfix-config --profile cnsa
pqcmap audit ssh-client-config
```

Each audit grades TLS groups, the minimum protocol, and finite-field DH sizes, and fails closed when an include or directive cannot be read completely. `pqcmap check` runs the same audits on the files that discovery finds. See [docs/audits.md](docs/audits.md).

## Protocols

Besides TLS, SSH, SMTP, and IMAP, `scan` grades POP3 `STLS`, LDAP StartTLS, PostgreSQL `SSLRequest`, and MySQL `SSLRequest` upgrades:

```sh
pqcmap scan pop3://mail.example.org:110 ldap://dir.example.org:389
pqcmap scan pgsql://db.example.org:5432 mysql://db.example.org:3306
```

Probes are bounded and send no credentials, queries, or authentication. Discovery identifies these services and LDAPS, DNS-over-TLS, and MQTT-TLS ports. See [docs/coverage.md](docs/coverage.md).

## DNS

`dnssec://ZONE` reports the signing algorithms and DS digests a zone publishes, and `dkim://SELECTOR._domainkey.DOMAIN` reports DKIM key types and sizes. Both use the system resolver or `--resolver IP[:port]`:

```sh
pqcmap scan --resolver 192.0.2.53 dnssec://example.org
pqcmap check --resolver 192.0.2.53 --dkim-selector mail2026
```

pqcmap does not validate DNSSEC signatures or DKIM message signatures; DNS responses are untrusted input. See [docs/dns.md](docs/dns.md).

## QUIC

`quic://HOST[:PORT]` sends one QUIC v1 Initial on UDP (443 by default) and grades the HTTP/3 key exchange through the TLS group check. It does not complete the handshake, so certificates are graded through a TCP `tls://` target. See [docs/quic.md](docs/quic.md).

## Platforms

`scan`, `render`, `catalog`, `explain`, and `version` run on every supported Go target; `discover`, `check`, and `audit` require Linux. See [docs/platforms.md](docs/platforms.md).

## Output formats

`scan --format` accepts `text`, `json`, `markdown`, and `prom`. Markdown includes target findings, inventory, unchecked items, and coverage when those fields are present. Prometheus exports target verdicts, findings, errors, and unchecked counts. It includes one active `pqcmap_target_verdict` series per target; the documented alert expression is `pqcmap_target_verdict{verdict="fail"} == 1` under the pragmatic profile.

Use `render` to re-render a stored report without network access:

```sh
pqcmap render --format markdown report.json
pqcmap render --format prom report.json
```

See the [output format and targets-file contract](docs/formats.md).

## Profiles

- `pragmatic` (default): targets widely deployable post-quantum hybrids and ML-DSA, while identifying classical fallbacks.
- `cnsa`: grades against CNSA 2.0 targets and the CNSA 1.0 interim path.

`pqcmap catalog --json` lists tools, checks, coverage rows, report identifier sets, declared reasons, outcomes and anchors for both profiles. `pqcmap explain` prints the operator guidance.

## Checks and contributor guide

Browse the [check guide index](docs/checks/README.md) for every check's method, results, and remediation. Contributors: see [Adding a tool](docs/adding-a-tool.md).

## How pqcmap relates to other tools

Several open-source tools check remote TLS and SSH endpoints for post-quantum support, for example [pqcscan](https://github.com/anvilsecure/pqcutils), [testssl.sh](https://github.com/testssl/testssl.sh) and [ssh-audit](https://github.com/jtesta/ssh-audit). For cryptographic assets in directories and container images, see [cbomkit-theia](https://github.com/cbomkit/cbomkit-theia).

pqcmap's role is host-side inventory, including sockets, network namespaces, and configuration audits; advisory grading with two profiles and anchors; and coverage honesty through explicit unchecked results and a coverage manifest. See the check guides and output-format documentation for the grading and report contracts.

`--format cbom` emits CycloneDX 1.6 CBOM JSON.

## Exit codes

- `0`: no finding at or above `--fail-on`.
- `1`: at least one finding at or above `--fail-on`.
- `2`: usage error.
- `3`: one or more targets could not be probed and no finding crossed the threshold.
- `4`: internal or report-output error.

Precedence: `2 > 4 > 1 > 3 > 0`. Default threshold: `--fail-on fail`; set `--fail-on warn` to include warnings.

## License

Apache-2.0. Copyright 2026 WEBDEPLOY Srl. See [LICENSE](LICENSE).
