# Dependencies

The `pqgrade` core module uses only the Go standard library. The scanner binary has no third-party runtime dependencies.

| Module | Purpose | License |
| --- | --- | --- |
| Go standard library (`go1.27.3`) | CLI, networking, TLS probes, report encoding | BSD-3-Clause |

The separate `tools/` module uses `github.com/santhosh-tekuri/jsonschema/v6` (Apache-2.0) only in schema tests. It is not imported by the core module or linked into `pqgrade`.
