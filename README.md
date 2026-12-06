# pqgrade

`pqgrade` is an open-source Go CLI and importable library for grading TLS, SSH, SMTP STARTTLS, and IMAP STARTTLS against NSA advisory PP-26-4956 and the pragmatic and CNSA profiles. It records what a server selects or offers, applies closed reason codes and outcomes, and emits text, Markdown, Prometheus, or versioned JSON reports.

The project is developed at `git.webdeploy.it` and mirrored to GitHub. Issues are welcome on GitHub.

## Install

Requires Go 1.27.0 or later. Install the latest published version:

```sh
go install github.com/WEBDEPLOY-Srl/pqgrade/cmd/pqgrade@latest
```

## Building

Build the current checkout:

```sh
GOTOOLCHAIN=local CGO_ENABLED=0 go build -o pqgrade ./cmd/pqgrade
```

Set reported build metadata with linker flags, for example `-ldflags "-X github.com/WEBDEPLOY-Srl/pqgrade/cli.version=0.2.0 -X github.com/WEBDEPLOY-Srl/pqgrade/cli.commit=<commit>"`.

## Usage

```sh
pqgrade --help
pqgrade help scan
pqgrade scan --profile pragmatic tls://example.org:443 ssh://example.org:22
pqgrade scan --format json --out report.json tls://example.org
pqgrade scan --targets targets.txt --format markdown
pqgrade render --format prom report.json
pqgrade catalog --json
pqgrade explain tls.groups
pqgrade explain tls.groups.classical_accepted_alone
pqgrade version --json
```

TLS scanning performs one baseline handshake, eight single-group handshakes, and one TLS 1.2 handshake per target. It sends no application data and no ALPN. SSH scanning reads a banner and `SSH_MSG_KEXINIT`; it performs no key exchange or authentication. Probes use a default 250 ms minimum interval between connections to one host. `--timeout` limits each TLS dial and handshake; SSH can take one dial timeout plus up to two read timeouts when a server waits for the client's KEXINIT.

Scan only systems you own or are authorised to test. A single scan may create ten TLS connections or one SSH connection per target. Do not use the tool to scan systems without permission.

## Discovery and check

On a Linux host, `pqgrade discover` lists what uses cryptography without grading it: listening sockets and the protocols they speak, the TLS names found in Caddy, nginx and Postfix configuration, configuration files, package versions, everything it found but could not check, and a coverage manifest of what it did not examine. `pqgrade check` does the same, then grades identified TLS, SSH, SMTP, and IMAP services plus readable audit files. Discovery connects only to the host's own listeners, never scans ports, never connects to the Caddy admin port 2019 and skips database and monitoring ports unless `--sniff-all` is given. What it reads depends on who runs it: `sudo pqgrade check` also reads root-only files, other network namespaces and the process map, and a non-root report lists every file it could not read as `root_required`. See [docs/discovery.md](docs/discovery.md) and [docs/coverage.md](docs/coverage.md). `pqgrade audit TOOL [PATH]` runs one local audit (OpenSSH server configuration, WireGuard, Caddy, the user's GnuPG keyring, certificate and key files, JWKS files) without any network connection; see [docs/audits.md](docs/audits.md) for what each audit reads and never shows.

For other hosts, pqgrade reads an nmap XML document instead of scanning: `nmap -sT -p- --open -oX - HOST | pqgrade check --from-nmap -`. Each open TCP port is identified with pqgrade's own polite sniff, at least one second apart, and nmap's service names are recorded as hints only. Scan only systems you own or are authorised to test.

## Mail targets

SMTP and IMAP targets use protocol STARTTLS upgrades:

```sh
pqgrade scan smtp://mail.example.org:25 imap://mail.example.org:143
```

Use `--targets FILE` for a target list. Each non-comment line contains optional `host=LABEL` and `sni=NAME` tokens followed by one target URL:

```text
host=mail smtp://mail.example.org:25
host=mail sni=mail.example.org imap://192.0.2.10:143
```

The file accepts `-` for standard input. SMTP and IMAP scans make one fresh STARTTLS session per TLS handshake. They send no message, authentication, login, or mailbox-selection command.

## Output formats

`scan --format` accepts `text`, `json`, `markdown`, and `prom`. Markdown includes target findings, inventory, unchecked items, and coverage when those fields are present. Prometheus exports target verdicts, findings, errors, and unchecked counts. It includes one active `pqgrade_target_verdict` series per target; the documented alert expression is `pqgrade_target_verdict{verdict="fail"} == 1` under the pragmatic profile.

Use `render` to re-render a stored report without network access:

```sh
pqgrade render --format markdown report.json
pqgrade render --format prom report.json
```

See the [output format and targets-file contract](docs/formats.md).

## Profiles

- `pragmatic` (default): targets widely deployable post-quantum hybrids and ML-DSA, while identifying classical fallbacks.
- `cnsa`: grades against CNSA 2.0 targets and the CNSA 1.0 interim path.

`pqgrade catalog --json` lists the declared reasons, outcomes and anchors for both profiles. `pqgrade explain` prints the operator guidance.

## Checks and contributor guide

Browse the [check guide index](docs/checks/README.md) for every check's method, results, and remediation. Contributors: see [Adding a tool](docs/adding-a-tool.md).

## How pqgrade relates to other tools

Several open-source tools check remote TLS and SSH endpoints for post-quantum support, for example [pqcscan](https://github.com/anvilsecure/pqcutils), [testssl.sh](https://github.com/testssl/testssl.sh) and [ssh-audit](https://github.com/jtesta/ssh-audit). For cryptographic assets in directories and container images, see [cbomkit-theia](https://github.com/cbomkit/cbomkit-theia).

pqgrade's role is host-side inventory, including sockets, network namespaces, and configuration audits; advisory grading with two profiles and anchors; and coverage honesty through explicit unchecked results and a coverage manifest. See the check guides and output-format documentation for the grading and report contracts.

CBOM output (CycloneDX 1.6) is planned for 0.2.0.

## Exit codes

- `0`: no finding at or above `--fail-on`.
- `1`: at least one finding at or above `--fail-on`.
- `2`: usage error.
- `3`: one or more targets could not be probed and no finding crossed the threshold.
- `4`: internal or report-output error.

Precedence: `2 > 4 > 1 > 3 > 0`. Default threshold: `--fail-on fail`; set `--fail-on warn` to include warnings.

## License

Apache-2.0. See [LICENSE](LICENSE).
