# Synthetic validation example

Machine-verifiable JSON examples come from the CLI integration tests using in-process loopback TLS and SSH fakes. TLS uses reserved `example.org` for SNI and certificate names; the SSH banner is synthetic. No deployed-system results are included.

Excerpt from the generated `integration-caddy-pragmatic.json` golden:

```json
{
  "scanner": {
    "name": "pqcmap",
    "version": "0.2.0",
    "catalogVersion": "2026.12.1"
  },
  "profile": "pragmatic",
  "generatedAt": "2026-12-04T10:00:00Z",
  "target": {
    "id": "tls://127.0.0.1:<port>",
    "name": "example.org",
    "verdict": "warn",
    "findings": [
      {"check": "tls.groups", "reason": "tls.groups.default_hybrid", "outcome": "pass"},
      {"check": "tls.groups", "reason": "tls.groups.classical_accepted_alone", "outcome": "warn"},
      {"check": "tls.versions", "reason": "tls.versions.tls12_accepted", "outcome": "warn"}
    ]
  }
}
```

See `testdata/golden/integration-caddy-pragmatic.json` and `testdata/golden/integration-ssh-fleet-pragmatic.json` for complete generated reports.
