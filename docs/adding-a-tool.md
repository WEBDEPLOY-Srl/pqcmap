# Adding a tool

This guide follows the repository layout. A network tool adds a probe, catalog rows, checks, a CLI scanner registration, check documentation, and deterministic goldens. A local audit uses `local/` and is outside this network-tool walkthrough.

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
