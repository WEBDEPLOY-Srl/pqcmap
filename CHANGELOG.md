# Changelog

## [Unreleased]

### Fixed

- Support Windows builds; validate operator files with `Lstat` and `os.SameFile` on non-Unix platforms.

### Changed

- Renamed from pqgrade to pqcmap (module path, binary, metric prefix, SSH identification, report scanner name).
- Reserve `observations.local` as null in report schema v1; local-audit evidence stays in `findings[].observed`.
