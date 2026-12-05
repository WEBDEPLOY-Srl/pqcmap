# pqgrade

`pqgrade` is an open-source Go CLI and importable library for grading TLS and SSH cryptography against NSA advisory PP-26-4956 and a pragmatic post-quantum profile. It records what a server selects or offers, applies closed reason codes and outcomes, and emits text or versioned JSON reports.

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
pqgrade catalog --json
pqgrade explain tls.groups
pqgrade explain tls.groups.classical_accepted_alone
pqgrade version --json
```

TLS scanning performs one baseline handshake, eight single-group handshakes, and one TLS 1.2 handshake per target. It sends no application data and no ALPN. SSH scanning reads a banner and `SSH_MSG_KEXINIT`; it performs no key exchange or authentication. Probes use a default 250 ms minimum interval between connections to one host. `--timeout` limits each TLS dial and handshake; SSH can take one dial timeout plus up to two read timeouts when a server waits for the client's KEXINIT.

Scan only systems you own or are authorised to test. A single scan may create ten TLS connections or one SSH connection per target. Do not use the tool to scan systems without permission.

## Profiles

- `pragmatic` (default): targets widely deployable post-quantum hybrids and ML-DSA, while identifying classical fallbacks.
- `cnsa`: grades against CNSA 2.0 targets and the CNSA 1.0 interim path.

`pqgrade catalog --json` lists the declared reasons, outcomes and anchors for both profiles. `pqgrade explain` prints the operator guidance.

## Exit codes

- `0`: no finding at or above `--fail-on`.
- `1`: at least one finding at or above `--fail-on`.
- `2`: usage error.
- `3`: one or more targets could not be probed and no finding crossed the threshold.
- `4`: internal or report-output error.

Precedence: `2 > 4 > 1 > 3 > 0`. Default threshold: `--fail-on fail`; set `--fail-on warn` to include warnings.

## License

Apache-2.0. See [LICENSE](LICENSE).
