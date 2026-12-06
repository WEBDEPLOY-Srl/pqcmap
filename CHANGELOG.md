# Changelog

## [Unreleased]

### Fixed

- Support Windows builds; validate operator files with `Lstat` and `os.SameFile` on non-Unix platforms.
- Open stored reports on Windows without following reparse points; remove `report.Observations.Local` so schema-v1 omits the reserved field.
- Explain stored reports with identifiers from newer catalogs.

### Changed

- Publish report identifier sets in `pqcmap catalog --json`.
- Renamed from pqgrade to pqcmap (module path, binary, metric prefix, SSH identification, report scanner name).
- Reserve `observations.local` as null in report schema v1; local-audit evidence stays in `findings[].observed`.
- Amend report schema v1 for catalog identifiers; reserve `dkim_selector_unknown` for 0.3.0 DNS support.
