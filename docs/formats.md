# Report formats

The `pqgrade-report/v1` schema is frozen at the 0.2.0 tag. After that tag, any field addition, enum extension, or removal requires `pqgrade-report/v2` and a new schema file. The `render` command accepts every report version it knows.

`cli.version` and `cli.commit` hold the build metadata. Override them with `-ldflags "-X github.com/WEBDEPLOY-Srl/pqgrade/cli.version=0.2.0 -X github.com/WEBDEPLOY-Srl/pqgrade/cli.commit=<commit>"` when building the embedding binary.

Local observations are closed until W2b audit shapes land; integrator extends before the 0.2.0 freeze. W1 must always emit `ehloExtensions` or `capabilities` arrays, including empty arrays.

## Target files

`scan --targets FILE` reads one target per line. Blank lines and lines whose first non-space character is `#` are ignored. Before one target URL, a line may contain `host=LABEL` and `sni=NAME` in either order. Unknown or repeated keys, invalid UTF-8, control characters, a line over 1024 bytes, more than 1000 lines, and port 2019 are errors. The target count uses `--max-targets` (default 256); the line-count limit is a parser bound, not a scan limit. `--targets` and positional targets are mutually exclusive. Use `--targets -` to read standard input.

Operator-named files are opened with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC`, checked as regular files, and read with a max-plus-one-byte cap. Targets files are capped at 1 MiB; stored reports at 32 MiB; nmap XML at `cli.MaxNmapXMLBytes` (16 MiB). The byte immediately beyond a cap produces a typed `cli.ErrInputTooLarge`.

## Markdown output

`scan --format markdown` writes a Markdown report with target and finding tables, plus inventory, unchecked, and coverage sections when those report fields are present. Values are sanitized and Markdown table delimiters and metacharacters are escaped. `render --format markdown FILE.json` reads a stored report locally and writes the same format.

## Prometheus exposition

`scan --format prom` and `render --format prom FILE.json` write deterministic Prometheus text exposition. Each metric has a `# TYPE` declaration before its first sample. Label values escape backslashes (`\\`), quotes (`\"`), and newlines (`\n`). The block below preserves the contract notation from the phase 2 plan; alternatives and angle-bracket values describe series and are expanded in actual output.

```text
# HELP pqgrade_info Scanner build and run information.
# TYPE pqgrade_info gauge
pqgrade_info{version="0.2.0",commit="<sha>",catalogVersion="<v>",profile="pragmatic",mode="scan"} 1
# TYPE pqgrade_scan_timestamp_seconds gauge        (generatedAt, unix seconds)
# TYPE pqgrade_scan_duration_seconds gauge
# TYPE pqgrade_targets gauge                       {verdict="pass|warn|fail|error"} count from summary
# TYPE pqgrade_target_verdict gauge
pqgrade_target_verdict{target="tls://ms.example.org:443",tool="tls",host="gp-wd",name="ms.example.org",verdict="fail"} 0
   (four series per target, one per verdict value, exactly one of them 1)
# TYPE pqgrade_finding gauge
pqgrade_finding{target="...",tool="...",host="...",check="tls.groups",reason="tls.groups.classical_accepted_alone",outcome="warn",anchor="advisory-2"} 1
# TYPE pqgrade_target_errors gauge                 {target,tool,host} count of errors[]
# TYPE pqgrade_unchecked gauge                     {host,kind,reason} count
```

`pqgrade_info` identifies the build and run. `pqgrade_targets` exports the report summary counts. There are four `pqgrade_target_verdict` samples per target, exactly one with value 1. `pqgrade_finding` exports one sample per finding. `pqgrade_target_errors` counts each target's `errors[]`; `pqgrade_unchecked` aggregates by subject as `host`, `kind`, and `reason`. Output order is stable and duplicate series are omitted. The pragmatic alert contract is `pqgrade_target_verdict{verdict="fail"} == 1`.

`render` accepts stored reports with a known `schemaVersion`, rejects invalid JSON and unknown schema versions with exit 2, and makes no network connections.
