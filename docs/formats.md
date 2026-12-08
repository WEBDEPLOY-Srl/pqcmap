# Report formats

> Report schema v1 frozen for 0.2.0 on `2026-12-07`; closed sets are listed in the schema; new closed-set values require schema v2. Catalog identifier fields are open within v1; values for each `catalogVersion` are listed by `pqcmap catalog --json` and the release asset `catalog-<version>.json`.

The `pqcmap-report/v1` schema is frozen at the 0.2.0 tag. After that tag, any field addition, enum extension, or removal requires `pqcmap-report/v2` and a new schema file. The `render` command accepts every report version it knows.

`cli.version` and `cli.commit` hold the build metadata; when unset they come from the Go build information. Override them with `-ldflags "-X github.com/WEBDEPLOY-Srl/pqcmap/cli.version=0.3.0 -X github.com/WEBDEPLOY-Srl/pqcmap/cli.commit=<commit>"` when building the embedding binary.

`observations.local` is absent (reserved) in report schema v1; local-audit evidence is in `findings[].observed`. STARTTLS observations always emit `ehloExtensions` or `capabilities` arrays, including empty arrays.

## Catalog JSON

`pqcmap catalog --json` emits `catalogVersion`, `tools`, `coverage`, `coverageSources`, `supportedProtocols`, `socketIdentified`, `nameSources`, and `softwareSources`. The last five lists publish the open report-schema-v1 identifier sets for their corresponding fields. Consumers validate those values against the schema pattern and the lists for the report's `catalogVersion`; release assets use `catalog-<version>.json`.

## Target files

`scan --targets FILE` reads one target per line. Blank lines and lines whose first non-space character is `#` are ignored. Before one target URL, a line may contain `host=LABEL` and `sni=NAME` in either order. Unknown or repeated keys, invalid UTF-8, control characters, a line over 1024 bytes, more than 1000 lines, and port 2019 are errors. The target count uses `--max-targets` (default 256); the line-count limit is a parser bound, not a scan limit. `--targets` and positional targets are mutually exclusive. Use `--targets -` to read standard input.

Operator-named files are opened with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC`, checked as regular files, and read with a max-plus-one-byte cap. Targets files are capped at 1 MiB; stored reports at 32 MiB; nmap XML at `cli.MaxNmapXMLBytes` (16 MiB). The byte immediately beyond a cap produces a typed `cli.ErrInputTooLarge`.

## Markdown output

`scan --format markdown` writes a Markdown report with target and finding tables, plus inventory, unchecked, and coverage sections when those report fields are present. It retains a row for every target, including repeated IDs with different names. Values are sanitized and Markdown table delimiters and metacharacters are escaped. `render --format markdown FILE.json` reads a stored report locally and writes the same format.

## Prometheus exposition

`scan --format prom` and `render --format prom FILE.json` write deterministic Prometheus text exposition. Each metric has a `# TYPE` declaration before its first sample. Label values escape backslashes (`\\`), quotes (`\"`), and newlines (`\n`). The block below preserves the contract notation from the phase 2 plan; alternatives and angle-bracket values describe series and are expanded in actual output.

```text
# HELP pqcmap_info Scanner build and run information.
# TYPE pqcmap_info gauge
pqcmap_info{version="0.3.0",commit="<sha>",catalogVersion="<v>",profile="pragmatic",mode="scan"} 1
# TYPE pqcmap_scan_timestamp_seconds gauge        (generatedAt, unix seconds)
# HELP pqcmap_scan_duration_seconds Sum of target probe durations in seconds.
# TYPE pqcmap_scan_duration_seconds gauge
# TYPE pqcmap_targets gauge                       {verdict="pass|warn|fail|error"} count from summary
# TYPE pqcmap_target_verdict gauge
pqcmap_target_verdict{target="tls://host.example.net:443",tool="tls",host="host.example.net",name="host.example.net",verdict="fail"} 0
   (four series per target, one per verdict value, exactly one of them 1)
# TYPE pqcmap_finding gauge
pqcmap_finding{target="...",tool="...",host="...",name="...",check="tls.groups",reason="tls.groups.classical_accepted_alone",outcome="warn",anchor="advisory-2"} 1
# TYPE pqcmap_target_errors gauge                 {target,tool,host,name} count of errors[]
pqcmap_target_errors{target="...",tool="...",host="...",name="..."} 0
# TYPE pqcmap_unchecked gauge                     {host,kind,reason} count
```

`pqcmap_info` identifies the build and run. `pqcmap_scan_timestamp_seconds` is the report generation time; `pqcmap_scan_duration_seconds` is the sum of target probe durations. `pqcmap_targets` exports the report summary counts. There are four `pqcmap_target_verdict` samples per target identity `(id,name)`, exactly one with value 1. Every per-target metric carries the target `name` label; this distinguishes virtual hosts when one address is scanned with multiple SNI names. An exact duplicate `(id,name)` is rejected before metrics are written. Markdown retains a row for every target. `pqcmap_finding` exports one sample per finding. `pqcmap_target_errors` counts each target's `errors[]`; `pqcmap_unchecked` groups by `inventory.hostname` (empty when absent), `kind`, and `reason`, not by `subject`. Output order is stable. The pragmatic alert contract is `pqcmap_target_verdict{verdict="fail"} == 1`.

`render` accepts stored reports with a known `schemaVersion`, rejects invalid JSON and unknown schema versions with exit 2, and makes no network connections. A syntactically valid but unknown open catalog identifier fails with exit 2 and identifies the field and value as coming from a newer catalog; upgrade pqcmap to render it. It rejects unknown struct fields and requires top-level `schemaVersion`, `scanner`, `profile`, `generatedAt`, `targets`, and `summary`. It also requires scanner and summary members, and each target, finding, error, observation, and STARTTLS object's report-v1 required members; optional `unchecked`, `inventory`, and `coverage` sections are validated when present. Closed enum values are parsed through their typed parsers. It enforces renderer-relevant limits: finding titles and error messages 256 characters; STARTTLS greetings 1024 characters, at most 64 capabilities of 128 characters each; unchecked rows 501 with subject 128 and detail 256; inventory sockets and files 500 each, software 100, socket target lists 20 with target strings 256, hostname 253, platform 128, socket bind/process/netns/hint 128 and banner prefix 64, file paths/resolved paths 4096 and file tool 128, software package/version/hint 128; coverage arrays 64 examined sources, 64 skipped sources, 32 supported protocols, 32 unsupported protocols, and 8 notes of 200 characters, with at most 4 ports per unsupported protocol. It does not invoke a general JSON Schema engine or reconcile summary counts against target records.

## CycloneDX CBOM

`scan --format cbom` and `render --format cbom FILE.json` emit a CycloneDX 1.6 JSON CBOM. TLS assets require an accepted baseline handshake; STARTTLS assets also require a positive offer and an accepted TLS handshake. TLS `cryptoRefArray` lists accepted or negotiated groups only. Hybrid combiners reference their constituent algorithms through `dependencies[]`; parts are not listed as negotiated groups. Accepted TLS 1.2 support appears as a separate protocol component when observed.

STARTTLS-not-offered targets carry no protocol component.

SSH output contains the parsed server banner version, recognized advertised KEX and host-key algorithm assets, and advertised cipher names. Unknown algorithm names are omitted. SSH algorithms are observations from KEXINIT; pqcmap does not claim a negotiated SSH algorithm. SSH offer assets link through `dependencies[]`; `cryptoRefArray` is omitted for SSH because no algorithm was negotiated. Algorithm assets include ML-KEM/ML-DSA and supported classical key-agreement/signature algorithms. Classical curves use CycloneDX names such as `nist/P-384`; RSA key sizes use `parameterSetIdentifier`.

Local audit targets add configuration evidence to the same inventory. `sshd-config` contributes recognized configured KEX and host-key algorithms, including the key types found in host-key public files. `caddyfile` contributes configured TLS curves, the minimum TLS version, and the configured certificate key type. `wireguard-config` contributes a WireGuard protocol component and its fixed X25519, ChaCha20-Poly1305, and BLAKE2s algorithms; the component records only whether a preshared key is configured. CycloneDX 1.6 has no WireGuard protocol type, so this component uses type `other` and name `WireGuard`. `gnupg-keyring` contributes recognized public-key algorithms; known composite keys are represented as combiners with dependencies on their known parts. `x509-file` contributes the leaf key and signature algorithms, while `jwks-file` contributes recognized key algorithms derived from JWK `kty`, `crv`, and `alg` members. Local components include file-path occurrences, with a line number when the finding records one. Unknown algorithm names are omitted.

The local inventory never includes file contents, private or preshared key material, WireGuard peer data, GnuPG user IDs, email addresses, key IDs or fingerprints, JWKS `kid` values, or public-key values. Local-audit evidence comes from `findings[].observed`; no separate `observations.local` field is emitted.

Certificate assets contain X.509 subject, issuer, expiry, and `subjectPublicKeyRef` to a related-crypto-material public-key component; that component's `algorithmRef` links the key algorithm asset. Known certificate signature algorithms use `signatureAlgorithmRef`. RSA public-key material includes its key size in bits. CBOM contains no certificate fingerprint, PEM, or private-key material. Findings are not part of a CBOM. Each protocol target has a dependency entry; hybrid algorithm parts have their own dependency entries. The serial number is a random RFC 4122 UUID; all other output derives deterministically from the report. The component fields are checked against the vendored CycloneDX 1.6 schema in `tools/schema/cyclonedx/`.
