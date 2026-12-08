# Changelog

All notable changes to this project are documented here.

## [Unreleased]

## [0.3.0] - 2026-12-08

### Added

- Add configuration audits for NGINX, Apache HTTP Server, HAProxy, OpenSSL, Postfix, Dovecot, OpenVPN, and the OpenSSH client (`nginx-config`, `apache-config`, `haproxy-config`, `openssl-cnf`, `postfix-config`, `dovecot-config`, `openvpn-config`, `ssh-client-config`). They grade TLS groups, protocol floors, and finite-field DH sizes, grade the weakest effective serving context, and hand certificate references in the audited root to the X.509 audit.
- Resolve configuration includes within one bounded work budget, and fail closed on incomplete, ambiguous, or unsupported grade-relevant syntax.
- Grade Postfix per smtp and smtpd service from `main.cf` and `master.cf`, using the mandatory protocol list where TLS is enforced and the opportunistic list otherwise; apply `master.cf` overrides, including helper parameters; withhold hybrid groups unless Postfix 3.8+ and OpenSSL 3.5+ are detected.
- Read Dovecot DH parameters from `/usr/share/dovecot`, resolve relative certificate and DH paths from the file that sets them, and treat `ssl` in an `inet_listener` as implicit TLS for that port.
- Check OpenVPN `tls-crypt` control channel protection; skip inline key blocks without retaining them.
- Grade the global OpenSSH client key exchange and host key lists, and count `Host` and `Match` blocks left ungraded.
- Scan POP3 STLS, LDAP StartTLS, PostgreSQL SSLRequest, and MySQL SSLRequest services, and identify LDAPS, DNS-over-TLS, and MQTT-TLS ports as TLS targets. Probes are bounded and send no credentials.
- Scan QUIC v1 on UDP 443 and grade the HTTP/3 key exchange, with bounded Retry support.
- Add DNSSEC zone and DKIM record checks (`dnssec-zone`, `dkim-record`) with bounded DNS message and record parsers, resolver selection through `--resolver`, and DKIM selector candidates through `--dkim-selector`.
- Run registered protocol preludes during bounded network discovery.
- Document DNS scanning, QUIC scanning, platform support, catalog maintenance, and the IKEv2 active-probe feasibility study.

### Changed

- Include Apache and HAProxy certificate directories in the X.509 audit roots.
- Derive supported protocols and open coverage gaps from registered tool metadata.
- Add sentinel errors for malformed SSH, target-file, stored-report, and STARTTLS inputs, and cap extracted names.
- Fuzz the new parsers with allocation budgets and fixture-derived corpora, and run the fuzz targets serially in CI.
- Add hand-written Debian 13 and Arch configuration fixtures with hostile parser samples.

### Fixed

- Raise inconclusive protocol verdicts to error without masking fail or warn.
- Validate name-only targets and reject host-port targets with an empty host.
- Report the module version from build information in binaries installed with `go install`, and the VCS revision when the build records one; print no revision otherwise, and `-ldflags` still take precedence.

### Catalog

- Catalog version `2027.01`.
- Add tools, checks, reasons, and coverage rows for the new audits, protocols, DNS checks, and QUIC; the `quic-http3`, POP3, LDAP, PostgreSQL, MySQL, DNSSEC, and DKIM coverage gaps are now closed.
- Record the source, verification status, and pending citations for every catalog anchor, and publish them in `docs/maintaining-the-catalog.md`.
- Add the `iana-dnssec` anchor.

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

[Unreleased]: https://github.com/WEBDEPLOY-Srl/pqcmap/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/WEBDEPLOY-Srl/pqcmap/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/WEBDEPLOY-Srl/pqcmap/releases/tag/v0.2.0
