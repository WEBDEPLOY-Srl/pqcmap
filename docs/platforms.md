# Platform support

Version 0.3.0 supports local discovery and audits on Linux. `scan` runs on all supported Go targets. Other commands are platform-independent.

| Command | Linux | macOS | FreeBSD | Windows |
|---|---|---|---|---|
| `discover` | Supported | Unsupported | Unsupported | Unsupported |
| `check` | Supported | Unsupported | Unsupported | Unsupported |
| `audit` | Supported | Unsupported | Unsupported | Unsupported |
| `scan` | Supported | Supported | Supported | Supported |
| `render` | Supported | Supported | Supported | Supported |
| `catalog` | Supported | Supported | Supported | Supported |
| `explain` | Supported | Supported | Supported | Supported |
| `version` | Supported | Supported | Supported | Supported |
| `help` | Supported | Supported | Supported | Supported |

On non-Linux systems, `discover`, `check`, and `audit` return a report with an `unchecked` platform entry whose reason is `unsupported_platform`; exit status is 3. `scan` accepts explicit targets everywhere. Local DNS configuration on non-Linux systems requires `--resolver IP[:port]`; otherwise DNS scanning reports that `--resolver` is required.

The core module uses only the Go standard library; `tools/` has a test-only third-party dependency.

CI builds the host target, `windows` (host architecture), `darwin/arm64`, and host `GOARCH=386`.

## Future work

FreeBSD discovery could use `sockstat -46l`, but that requires an exception to the literal-exec policy in [dependencies](dependencies.md). macOS could use `lsof` or `netstat`; its port walk needs verification through libc trampolines. macOS `audit sshd-config` is a candidate for 0.4.0 (P3-7). These are candidates, not commitments.
