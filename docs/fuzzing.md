# Parser fuzzing

Each parser fuzz target has an on-disk seed corpus under the package's
`testdata/fuzz/<Target>/` directory. The target skips inputs above its stated
input cap. `fuzzcheck.CheckAllocations` samples `/gc/heap/allocs:bytes` around
each parser call; the budget is `k*len(input)+C`. `C` covers fixed parser setup,
metric sampling, and Go fuzz coverage bookkeeping. Output caps and typed rejection
errors are asserted inside the target where that parser returns errors.

| Package | Target | Input cap | k | C bytes |
|---|---|---:|---:|---:|
| `./discover` | `FuzzProcNetTable` | 1 MiB | 16 | 1048576 |
| `./discover` | `FuzzReadNmapXML` | 1 MiB | 96 | 1048576 |
| `./discover` | `FuzzCheckPattern` | 4096 bytes | 8 | 1048576 |
| `./discover/names` | `FuzzCaddyfileNames` | 1 MiB | 48 | 1048576 |
| `./discover/names` | `FuzzCaddyJSONNames` | 1 MiB | 256 | 1048576 |
| `./discover/names` | `FuzzNginxNames` | 1 MiB | 32 | 1048576 |
| `./discover/names` | `FuzzPostfixNames` | 1 MiB | 24 | 1048576 |
| `./discover/software` | `FuzzDPKG` | 1 MiB | 24 | 1048576 |
| `./discover/software` | `FuzzPacmanDesc` | 1 MiB | 32 | 1048576 |
| `./local/sshdconfig` | `FuzzSSHDConfig` | 1 MiB | 512 | 1048576 |
| `./local/sshdconfig` | `FuzzParseSSHDT` | 1 MiB | 32 | 1048576 |
| `./local/wireguard` | `FuzzWireGuardConfig` | 1 MiB | 16 | 1048576 |
| `./local/caddyfile` | `FuzzCaddyfileConfig` | 1 MiB | 128 | 1048576 |
| `./local/caddyfile` | `FuzzCaddyJSONConfig` | 1 MiB | 256 | 1048576 |
| `./local/gnupg` | `FuzzGnuPGColonOutput` | 1 MiB | 32 | 1048576 |
| `./local/x509file` | `FuzzX509PEMAndDER` | 1 MiB | 128 | 1048576 |
| `./local/jwks` | `FuzzJWKS` | 1 MiB | 192 | 1048576 |
| `./probe/sshprobe` | `FuzzParseKEXINIT` | 256 KiB | 64 | 1048576 |
| `./probe/sshprobe` | `FuzzReadPacket` | 256 KiB + 4 bytes | 8 | 2097152 |
| `./probe/sshprobe` | `FuzzReadIdentificationBanner` | 4096 bytes | 8 | 1048576 |
| `./probe/starttls` | `FuzzStartTLSLineReader` | 2048 bytes | 8 | 1048576 |
| `./probe/starttls` | `FuzzSMTPReply` | 64 KiB | 32 | 1048576 |
| `./probe/starttls` | `FuzzSMTPExtensions` | 64 KiB | 24 | 1048576 |
| `./probe/starttls` | `FuzzIMAPGreeting` | 1024 bytes | 16 | 1048576 |
| `./probe/starttls` | `FuzzIMAPCapabilities` | 64 KiB | 24 | 1048576 |
| `./probe/quic` | `FuzzQUICLongHeader` | 2048 bytes | 16 | 1048576 |
| `./probe/quic` | `FuzzQUICFrames` | 1500 bytes | 32 | 1048576 |
| `./probe/quic` | `FuzzServerHello` | 16 KiB | 32 | 1048576 |
| `./probe/quic` | `FuzzRetry` | 1500 bytes | 24 | 1048576 |
| `./internal/sanitize` | `FuzzRemoteSanitizer` | 1 MiB | 16 | 1048576 |
| `./cli` | `FuzzTargetsFile` | 1 MiB | 48 | 1048576 |
| `./cli` | `FuzzDecodeStoredReport` | 1 MiB | 256 | 1048576 |

CI reads `tools/fuzz-targets.txt` serially. Keep each target present in both
that list and the corpus completeness test. A new phase 2 parser must add a
target, corpus, output/error assertions, and an allocation-budget row here.
