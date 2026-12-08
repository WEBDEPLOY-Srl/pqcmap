# Changelog

All notable changes to this project are documented here.

## [Unreleased]

### Added

- Identify LDAPS, DNS-over-TLS and MQTT-TLS ports as TLS targets.
- Add bounded POP3 STLS probing and TLS grading.
- Add bounded LDAP StartTLS probing with result-code evidence.
- Add silent PostgreSQL SSLRequest probing and TLS grading.
- Add bounded MySQL greeting parsing and SSLRequest TLS probing.
- Add QUIC v1 Initial scanning on UDP 443 with HTTP/3 key-exchange grading and bounded Retry support.
- Run registered protocol preludes during bounded network discovery.
- Document IKEv2 active-probe feasibility and draft ML-KEM identifier status.
- Audit NGINX, Apache HTTP Server, HAProxy and OpenSSL configuration trees for TLS groups, protocol floors and finite-field DH sizes; grade weakest effective serving contexts.
- Resolve includes under one bounded work budget; fail closed on incomplete, ambiguous or unsupported grade-relevant syntax.
- Hand in-root certificate references to the existing X.509 audit; document configuration inputs, defaults and remediation.
- Audit Postfix `main.cf` and `master.cf` per smtp and smtpd service: grade the mandatory protocol list where TLS is enforced and the opportunistic list otherwise, grade TLS 1.2 on the opportunistic server list as informational only, include `tls_ffdhe_auto_groups` in the group set, withhold hybrid groups unless a Postfix release of 3.8 or later and a linked OpenSSL of 3.5 or later are detected, apply `master.cf` overrides of helper parameters to the values that read them, and read the lowest enabled version of protocol lists; bound services at 256.
- Audit OpenVPN configurations for TLS groups, protocol floors, finite-field DH sizes and tls-crypt control channel protection; skip inline key blocks without retaining them.
- Audit the OpenSSH client configuration (`ssh-client-config`) for key exchange and host key algorithms; grade the global lists, count `Host` and `Match` blocks left ungraded.
- Audit Dovecot TLS configuration (`dovecot-config`) for TLS groups, protocol floors and finite-field DH sizes.

### Changed

- Include Apache and HAProxy certificate directories in the X.509 audit roots.
- Derive supported protocols and open coverage gaps from registered tool metadata.
- Register local audit runners from per-tool initialization files.
- Add typed preludes and metadata-driven UDP discovery with shared socket gates.
- Restrict DNS and QUIC probe socket calls to injected dialers at exact paths.
- Complete catalog source provenance, verification status, and pending citations.
- Fuzz phase 2 parsers with allocation budgets and fixture-derived corpora.
- Run parser fuzz targets serially in Woodpecker.
- Add hand-written Debian 13 and Arch configuration fixtures with hostile parser samples.
- Add sentinel errors for malformed SSH, target-file, stored-report, and STARTTLS inputs; cap extracted names.
- Add bounded DNS message and DKIM record parsers with fuzz targets.
- Add root-confined resolver selection and bounded DKIM selector metadata parsers.
- Add DNSSEC and DKIM catalog rows, check functions, and grading guides.
- Wire DNSSEC and DKIM scans into checks with bounded zone and selector candidates.
- Document DNS resolver behavior and DNS tool contributions.

### Fixed

- Raise inconclusive protocol verdicts to error without masking fail or warn.

- Validate name-only targets and reject host-port targets with an empty host.
- Report the module version and VCS revision from build information in binaries installed with `go install`; `-ldflags` still take precedence.

## [0.2.0] - 2026-12-07

### Added

- Add Linux host discovery and checking for local listeners, configuration files, package versions, and coverage gaps; accept nmap XML for remote inventory.
- Add local audits for OpenSSH, Caddy, WireGuard, GnuPG keyrings, X.509 files, and JWKS files.
- Add SMTP and IMAP STARTTLS scanning, bounded target files, stored-report rendering, and Markdown and Prometheus output.
- Add CycloneDX 1.6 CBOM output for observed network cryptography and local audit evidence.
- Publish report identifier sets in `pqcmap catalog --json`.
- Include the catalog version in `pqcmap catalog --json`.

### Changed

- Rename pqgrade to pqcmap (module path, binary, metric prefix, SSH identification, report scanner name).
- Reserve `observations.local` in report schema v1 and keep local-audit evidence in `findings[].observed`.
- Omit `observations.starttls` from JSON reports when STARTTLS has no TLS observation.
- Amend report schema v1 for catalog identifiers; keep catalog identifier fields open and reserve `dkim_selector_unknown` for future DNS support.
- Support Windows builds and explicit-target scans; require Linux for local discovery and audits.

### Fixed

- Support Windows operator-file checks and open stored reports without following reparse points.
- Explain stored reports containing identifiers from newer catalogs.
- Map local GnuPG algorithms by recognized curve names and composite reasons; omit failed WireGuard inventories.
- Use stable local TLS protocol references and namespaced WireGuard PSK properties.
- Bound discovery work and input parsing, verify walked paths, sanitize remote input, and retain incomplete discovery results in the coverage manifest.
- Verify Windows vet and 386 builds in CI; fail Unix FIFO tests when `mkfifo` fails.

## [0.1.1] - 2026-12-04

### Added

- Add command-specific help, text and Markdown report guidance, and profile-specific evidence.

### Changed

- Refine text report wrapping and evidence selection; correct catalog attributions and hybrid and P-521 guidance.
- Set the RSA certificate size range to 3072 bits and above.

### Fixed

- Quote remote report values and wrap report headers safely.

## [0.1.0] - 2026-12-04

### Added

- Add TLS and SSH posture checks against the pragmatic profile, with bounded probes and versioned JSON reports.
- Add a catalog and CLI for scanning TLS and SSH targets, with text and JSON output.
- Add source-policy checks and normalized golden-report tests.

[Unreleased]: https://github.com/WEBDEPLOY-Srl/pqcmap/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/WEBDEPLOY-Srl/pqcmap/releases/tag/v0.2.0
