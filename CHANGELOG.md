# Changelog

## [Unreleased]

### Fixed

- Support Windows builds; validate operator files with `Lstat` and `os.SameFile` on non-Unix platforms.

### Changed

- Renamed from pqgrade to pqcmap (module path, binary, metric prefix, SSH identification, report scanner name).
