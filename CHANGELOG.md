# Changelog

## [Unreleased]

### Added

- Add CycloneDX 1.6 CBOM output for observed network cryptography.
- Map local cryptographic audits into CBOM assets and occurrences.

### Fixed

- Support Windows builds; validate operator files with `Lstat` and `os.SameFile` on non-Unix platforms.
- Open stored reports on Windows without following reparse points; remove `report.Observations.Local` so schema-v1 omits the reserved field.
- Explain stored reports with identifiers from newer catalogs.
- Fail Unix FIFO tests on `mkfifo` errors; verify Windows vet and 386 builds in CI; document catalog identifier lookup.
- Map local GnuPG algorithms by recognized curve names and composite reasons; omit failed WireGuard inventories.
- Use stable local TLS protocol references and namespaced WireGuard PSK properties.

### Changed

- Omit `observations.starttls` from JSON reports when STARTTLS has no TLS observation.
- Publish report identifier sets in `pqcmap catalog --json`.
- Renamed from pqgrade to pqcmap (module path, binary, metric prefix, SSH identification, report scanner name).
- `observations.local` is absent and reserved in report schema v1; local-audit evidence stays in `findings[].observed`.
- Amend report schema v1 for catalog identifiers; reserve `dkim_selector_unknown` for 0.3.0 DNS support.
- Omit `observations.starttls` from JSON reports when STARTTLS has no TLS observation.
