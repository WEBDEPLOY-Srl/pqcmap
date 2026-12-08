# Adding a tool

This guide follows the repository layout. A network tool adds a probe, catalog rows, checks, a CLI scanner registration, check documentation, and deterministic goldens. A local audit uses `local/`; its differences are in [Adding a local audit](#adding-a-local-audit).

Start with the [check guide index](checks/README.md) and read the relevant probe and catalog code before editing.

## 1. Name the type first

For every closed set, define a named Go type and typed constants before adding fields or parsing input. Add one validating parser for each externally supplied closed set. Wire banners, protocol capabilities, hostnames, file paths, and other free-form data remain strings.

## 2. Add the catalog entry

Add typed tool and check identifiers in `catalog/enums.go`. Add one tool registration file under `catalog/` with its `Detection` data, checks, reason codes, profile outcomes, anchors, and notes for profile differences. Do not add a reason without an outcome and anchor for each profile where an anchor applies.

Enforced by `TestCatalogOutcomesAndAnchorsAreClosed`, `TestDifferentProfileOutcomesHaveNotes`, the string-field policy test, and the `catalog.json` golden. Regenerate goldens after an intentional catalog change with `go test ./cli -update` and review the result.

## 3. Add the probe

Put a network probe under `probe/<protocol>/`. Bound every network read, apply deadlines, sanitize remote text before storing it, and send only the protocol bytes required for the observation. Do not add `net/http` or `net/smtp`; file reads belong in the approved input/path helpers.

The SMTP `smtp-starttls` and IMAP `imap-starttls` implementations in `probe/starttls/` are the worked example. Each TLS handshake gets a fresh plaintext protocol session and upgrades that same connection before `tlsprobe` takes over. STARTTLS probes send no message, authentication, login, or mailbox-selection commands.

## 4. Add check functions and bind them

Write pure functions from typed observations to `[]catalog.Finding` under `checks/<tool>/`. Bind each new check in `checks/registry.go`. Emit every declared reason in a test, including inconclusive and malformed-input cases; do not create a fallback reason.

Enforced by `TestEveryCatalogCheckHasRunner`, `TestEveryDeclaredReasonIsEmitted`, and `TestCatalogDocsConsistent`.

## 5. Register the scanner

Register the network scheme in `cli/scan.go` with `registerScanner(catalog.Scheme..., defaultPort, fn)`. The scanner must build a typed observation map, use the tool-specific catalog reason rows, and preserve the target's source and host metadata. The shared `parseTarget` is the sole parser for command-line targets and `--targets` entries; it rejects port 2019 for every scheme.

The SMTP and IMAP scanners register `smtp` on port 25 and `imap` on port 143. Their check variants reuse TLS groups, versions, and certificate checks. SMTP changes the `tls.versions.tls12_accepted` row to info and carries its own explanatory note; IMAP keeps the TLS version warning.

## 6. Write the check guide and index row

Add `docs/checks/<check-id>.md` using the exact six-section structure required below. Write one `### <reason-code>` subsection under `## Results` for each catalog reason and no others. Include accurate probe details, remediation snippets for supported server software, profile outcomes, anchors, and linked references.

Add the check to the [check guide index](checks/README.md). `TestCatalogDocsConsistent` verifies title and metadata, the six H2 headings and their order, exact result reasons, and the index row. `explain` reads these reason subsections directly.

## 7. Add golden and acceptance evidence

Add or update a golden for each new target/report behavior. Run the acceptance commands for the assigned workstream. Commit the catalog, probe, check, CLI, docs, and golden changes as coherent commits.

## Adding a local audit

A local audit reads files or runs a fixed program on the host and grades what it finds, with no network connection. The steps follow the network-tool guide; the differences are below.

1. **Name the types first.** Every closed set the audit meets (directive or key names, record types, algorithm ids, curve names) is a named Go type with typed constants and one validating parser. Use an integer enum where single-letter or common words would collide with other constants (the policy test rejects a string literal equal to any typed constant's value outside its declaration). File content, paths and labels stay `string`.
2. **Catalog entry.** Add `catalog/tool_<id>.go` with `Register(Tool{Kind: KindLocal, ...})`. `Detection.ConfigFiles` lists globs read in every tier, `RootOnly` globs read only at euid 0, and `Roots` the approved roots; globs have at most 3 wildcard components and no `**` (`TestDetectionGlobsAreBounded`). A check reused from another tool is added as `check.With()` (no replaced rows), which delegates to the runner bound to the original; its guide then lists the new tool on its Tool line and in its `Catalog:` rows. New check ids, reasons and evidence keys go in `catalog/local_enums.go`.
3. **Parser under `local/<tool>/`.** A pure package: it takes bytes or a `Source` (for includes and imports) and returns a typed observation. It never opens a file itself. Bound everything (files, lines, includes, records), and report problems with a file and line number, never the line.
4. **Runner in `local/`.** Add `Run<Tool>(ctx, Options) Result` and list it in `local.Runners`. Open files only through the auditor (`a.read`, `a.readSecret` for files that can hold key material, `a.glob`), which uses `discover.OpenUnderRoots` and `GlobUnderRoots` with the tool's roots plus `--allow-root`, reads at most 1 MiB with the max+1 rule and turns every failure into `root_required`, `not_found`, `symlink_escape`, `path_outside_roots`, `not_regular_file` or `changed_during_walk`. Use `discover.OpenDirUnderRoots` for directories. Sanitize every path and label before it goes into an observation, and clear buffers that held secrets. If the entry has drop-ins or companion files, make `local.IsEntry` return false for them so `check` audits them through their entry.
5. **External programs.** Only `local/` may import `os/exec`, and every `exec.CommandContext` names its program as a string literal: add a `Program` constant and one `case` with a literal absolute path in `SystemExec.Run`. Pass fixed arguments, never a shell, never an environment variable; output is bounded at 1 MiB. Tests inject a recording `Exec`.
6. **Checks.** Pure functions from the typed observation to `[]catalog.Finding` under `checks/<tool>/`, bound with `bindLocal` in `checks/registry.go`. Runners grade through `catalog.RunChecks` and `report.Target.AppendFindings`, the same path the network scanners use. Add an emitting case for every reason to `TestEveryDeclaredReasonIsEmitted` and the observed fields the text report shows to `report/local_evidence.go`.
7. **CLI.** `cli/audit.go` registers `audit:<tool>` for every runner in `local.Runners`, so `check` and `audit` pick the tool up without further code.
8. **What never reaches the report.** No file content, key material, preshared key, user ID or environment value; paths and labels sanitized; parse errors by line number. Add a test that renders every output format and asserts that the fixture's secrets appear in none, with a planted-leak test proving the assertion works.
9. **Docs and goldens.** One `docs/checks/<check>.md` per new check in the six-section standard (section 6 above, with a `What to do` subsection per software listed in `requiredSoftwareSections` in `catalog/docs_test.go`), a section in [audits.md](audits.md) (inputs, tier, roots, what is read, what is never read or shown, a verification command), the check index row, and an `audit-<tool>.json` golden generated with `go test ./cli -update`.

## What a PR adding a check must include

- [ ] Typed catalog constants for the tool, check, and every reason; one parser for each new external closed set.
- [ ] Detection data for the tool, with typed schemes, ports, and protocols; free-form wire banners and hints only where appropriate.
- [ ] Catalog rows with an outcome per profile, an anchor per applicable outcome, and notes for profile differences.
- [ ] A check function and an emitting test for every declared reason, including error or inconclusive results.
- [ ] Scanner registration through `registerScanner` in `cli/`, preserving source and host metadata.
- [ ] Bounded reads and protocol lines, deadlines, remote-string sanitization, policy compliance, and no unnecessary protocol commands.
- [ ] A check guide with `What it checks`, `How it checks it`, `Why it matters`, `What to do`, `Results`, and `References`, in that order; one remediation subsection with a configuration snippet per supported server software.
- [ ] One result subsection per reason, no extra result subsections, and a matching row in `docs/checks/README.md`.
- [ ] A README mention and a `docs/coverage.md` row when the tool changes supported-protocol coverage.
- [ ] Golden reports regenerated with `go test ./cli -update` and the diff reviewed.
- [ ] Acceptance commands completed for the workstream, with any unavailable command and its exact error recorded in the PR.
- [ ] For a local audit: every file opened through the auditor (`a.read`, `a.readSecret`, `a.glob`) with the tool's approved roots, no file-open code of its own, programs only from literal paths in `SystemExec.Run`, a section in `docs/audits.md`, and no-leak tests over JSON, text, Markdown and Prometheus output.

## Adding a DNS tool

A DNS tool reads hostile resolver responses. Keep the wire client in `probe/dns/`, protocol-specific record parsing in a small package, pure reason mapping in `checks/<tool>/`, and the name-only scanner registration in `cli/`. Use typed RR types, RCODEs, algorithms, digest types, flags, transports, tags, key types, and encodings.

### Wire client

Route every socket through the injected `probe/dns.Dialer`; never call `net.Dial*`, `net.Listen*`, `net.Resolver`, or `net.DefaultResolver` from the probe. Read the numeric resolver selected by `--resolver` or `/etc/resolv.conf` opened through `discover.OpenUnderRoots`. Do not add DoH or DoT.

Document numeric caps beside each parser. Use one query deadline across UDP and TCP, honor the parent context deadline, and bound total target work. Generate transaction IDs with `crypto/rand`; validate response ID, question, class, type, and name pointers before using answer data. Surface cap failures as `parse_error`, malformed wire as `protocol`, and silence as `timeout`.

### Record parsing and grading

Parsers accept bytes or strings and return typed errors. Unknown RDATA is skipped by RDLENGTH; unknown extensible tags follow their protocol's rules. Decode only public metadata needed by grading. Never include DNSKEY, DS digest, or DKIM public-key bytes in output.

Keep DNSSEC publication grading separate from cryptographic DNSSEC validation. Map every row to a profile outcome and the applicable anchor. For DKIM, query TXT at `selector._domainkey.domain`, concatenate character strings before parsing, and do not validate message signatures.

### Discovery and tests

Read local selector configuration only through approved roots. A KeyTable path must be contained by its explicit roots; never open a configured private-key path. Preserve the reason and detail from a rejected file walk. A value that depends on a runtime macro, external lookup, or unresolved file emits `value_unresolved` and produces no guessed DNS candidate.

Use an injected fake resolver on an ephemeral loopback UDP port, and an ephemeral TCP listener for truncation tests. Never listen on port 53. Add tests for both profiles, every declared reason, owner and apex containment, ID and question matching, TC fallback, RCODEs, timeouts, path roots, dynamic values, and secret-free reports.

Add a fuzz target and seed corpus for every parser under `testdata/fuzz/Fuzz<Parser>/`. Use `internal/fuzzcheck.CheckAllocations` and assert that rejected input returns the parser's typed error. Append the target to `tools/fuzz-targets.txt` and run the configured fuzz duration.

Add one decision-21 guide per check and update `docs/checks/README.md`. Include resolver policy, numeric caps, profile outcomes and anchors, remediation, references with titles and links, and the statement that DNSSEC signatures are not validated.
## Adding a UDP tool

Register UDP ports in `catalog.Tool.Detection.Ports` with a typed scheme, protocol, and hint. Discovery maps only declared UDP ports to enabled registered scanners. Other UDP sockets stay inventoried with `udp_not_probeable`.

Keep every socket call behind an injected `Dialer` in `probe/<protocol>/dial.go`; pass the named target address unchanged. Tests use ephemeral loopback listeners and recording dialers. Never scan a port range or infer a service from a hint. For `--from-nmap`, retain only UDP entries with `state="open"` as candidate ports, map them through the same tool registry, and preserve the nmap address and source. Leave `open|filtered` entries unchecked.

Read into a buffer larger than the datagram cap so oversized datagrams cannot be silently truncated. Declare aggregate byte, datagram, packet, frame, and reassembly caps. Surface cap hits as `parse_error` and withhold grades from partial input.

For QUIC Initial clients, derive Initial keys from the destination connection ID. Split CRYPTO over at most two client Initial datagrams per flight, each 1200–1252 bytes; total budget at most five datagrams, including two Retry-flight packets and one close. After a valid Retry, keep the original destination ID for the integrity tag and derive new keys from the Retry source connection ID. Verify Retry integrity; reject an empty token, a Retry source ID equal to the original destination ID, or a second Retry. Test that close packets use fresh packet numbers and follow only accepted server Initial packets.

Add RFC packet-key and Retry-integrity vectors, Retry acceptance and rejection tests, cap tests, datagram-budget tests, discovery mapping tests, and one bounded fuzz target with a seed corpus per wire parser. State whether a reported value is authenticated; QUIC Initial keys are public and do not authenticate the peer.

## Adding a tlsconf parser

Add a pure parser under `local/<tool>/` returning `local/tlsconf.Observation`. Use typed software, scope, value-source and per-parser directive enums; normalize known group spellings through `catalog.ParseGroup` and protocol names through `catalog.ParseTLSVersion`. A parser accepts bytes only and returns include patterns; its runner resolves every file through `OpenUnderRoots`/the audited `Files.Open` adapter and every directory expansion through `GlobUnderRoots`/`Files.Glob`. One total tree budget: 1 MiB, 128 files, depth 4, 64 KiB per line, 10,000 lines and 10,000 directives. Resolve relative paths from the software's documented base, then pass every result through the helpers and approved roots. Unresolved values emit `tlsconf.value_unresolved` for affected dimensions; partial parses emit no grade. Never retain or report directive values or certificate paths. Queue in-root certificate references for the CLI's capped `x509-file` handoff. Use `catalog.Tool*` registration and a `local/run_<tool>.go` runner. Add a fuzz target and list it in `tools/fuzz-targets.txt`, add a row to `docs/audits.md`, append its software subsection to all three `tlsconf.*` guides, and add tool-specific catalog rows to each guide.
