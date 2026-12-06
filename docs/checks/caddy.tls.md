# caddy.tls: Caddy TLS configuration
Tool: caddyfile | Advisory actions: 1, 2, 3, 5

## What it checks

The `caddyfile` audit reads the TLS settings of a Caddy configuration and grades, per site, the key exchange curves, the minimum TLS version and the key type of the certificates Caddy obtains. Each reason appears once per configuration file and lists the sites it applies to in `observed.sites`.

## How it checks it

Without `PATH` the audit reads `/etc/caddy/Caddyfile` and `/etc/caddy/*.json`, plus `/var/lib/caddy/.config/caddy/autosave.json` (the configuration the admin API last saved) when the effective uid is 0. Files under `/etc/caddy/conf.d/` are read through the `import` directives that reference them, not on their own. Every file goes through the handle-bound path walk with the approved roots `/etc/caddy` and `/var/lib/caddy` plus `--allow-root` and is read up to 1 MiB.

For a Caddyfile the audit tokenizes the file (quoted tokens, `#` comments), expands `import` of snippets (`(name) { ... }`, with `{args[N]}` substitution) and of file globs relative to the importing file (at most 10 levels and 64 files), and takes the global options block's `key_type`. For each site block whose addresses are not all `http://` or port 80, it reads the `tls` directive, also inside nested blocks: the `curves`, `protocols` (minimum version) and `key_type` subdirectives. A site-level `key_type` overrides the global one. A site that loads its own certificate (`tls <cert> <key>` or `load`) has no managed key type and is listed in `observed.manualCertificateSites`; grade those files with the `x509-file` audit. For a JSON configuration the audit reads `apps.http.servers.*.tls_connection_policies[]` (`curves`, `protocol_min`, labelled by `match.sni`) and `apps.tls.automation.policies[]` (`key_type`, labelled by `subjects`); a server with no connection policy that listens on port 443 uses the defaults.

Placeholders such as `{$CURVES}` cannot be resolved without the process environment, which the audit does not read. A `curves`, `protocols` or `key_type` setting (site, global or JSON policy) that holds such a value, an unrecognised name or no value at all is not graded for that site: the grade of that one setting is withheld, the value is listed in `observed.unknownValues`, and the target carries `errors[] {code: unsupported}` naming the site and the setting. A configuration that could only be read in part (an import that cannot be read, leaves the roots, exceeds 1 MiB or is a missing literal file, a blocked import glob, the parse budget of 65 536 tokens read and emitted by import and snippet expansion, 4 MiB of text and 32 arguments per snippet import exhausted as `parse_budget_exceeded`, unbalanced quotes or braces, the import depth or file limit, more than 256 sites or policies, invalid JSON) gets no `caddy.tls` grade at all, and the target carries `errors[] {code: parse_error}` with the problem and `configuration only partly read`. Site addresses are used as labels only and are sanitized.

## Why it matters

The curves decide whether connections get a post-quantum hybrid key exchange and whether classical-only curves remain acceptable; the minimum version decides whether TLS 1.2 stays available; the key type decides the certificate signature algorithm. Caddy's defaults accept X25519 and P-256 alone, allow TLS 1.2 and issue ECDSA P-256 certificates. Anchors: PP-26-4956 actions 1, 2, 3 and 5; CNSA 1.0 and CNSA 2.0.

## What to do

### Caddy

Set the curves, the minimum version and the key type per site, and the key type globally:

```caddyfile
{
	key_type p384
}

example.org {
	tls {
		curves x25519mlkem768 secp384r1
		protocols tls1.3
	}
}
```

In JSON, set `"curves": ["x25519mlkem768", "secp384r1"]` and `"protocol_min": "tls1.3"` on each TLS connection policy and `"key_type": "p384"` on the automation policies. Reload with `caddy reload` and confirm with `pqgrade scan tls://example.org`.

## Results

### caddy.tls.curves_unset
Catalog: caddyfile pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog note: caddyfile/cnsa: PP-26-4956 action 2: remove weaker curves; the default list accepts X25519 and P-256 alone

No `curves` setting: Caddy's default list accepts X25519 and P-256 alone. Pragmatic: warn (advisory-5); CNSA: fail (advisory-2). Action: list `x25519mlkem768` and, where classical fallback is needed, `secp384r1` only.

### caddy.tls.curves_hybrid_p384_only
Catalog: caddyfile pragmatic=pass@advisory-2; cnsa=warn@cnsa-2.0
Catalog note: caddyfile/cnsa: CNSA 2.0 specifies ML-KEM-1024; x25519mlkem768 uses ML-KEM-768

`x25519mlkem768` is listed and no classical curve weaker than P-384 is (`secp384r1` and `secp521r1` are accepted). Pragmatic: pass (advisory-2); CNSA: warn (cnsa-2.0). Action: none for the pragmatic profile; CNSA 2.0 specifies ML-KEM-1024, for which the audit knows no Caddy curve name (unrecognised names are listed in `observed.unknownValues` and not graded).

### caddy.tls.curves_include_weak
Catalog: caddyfile pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog note: caddyfile/cnsa: PP-26-4956 action 2: remove weaker curves; X25519 and P-256 are not CNSA-approved

`x25519` or `secp256r1` is listed (`observed.curves`). Pragmatic: warn (advisory-2); CNSA: fail (advisory-2). Action: remove both once clients support the hybrid.

### caddy.tls.curves_no_hybrid
Catalog: caddyfile pragmatic=fail@advisory-2; cnsa=fail@advisory-2

`curves` is set but lists no post-quantum hybrid. This row fills a gap in the plan's table: such a site offers classical key exchange only. Pragmatic: fail (advisory-2); CNSA: fail (advisory-2). Action: add `x25519mlkem768`.

### caddy.tls.key_type_default
Catalog: caddyfile pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: caddyfile/cnsa: PP-26-4956 action 1 flags curves other than P-384/P-521, including P-256

No `key_type`, or `p256`: certificates use ECDSA P-256. Pragmatic: warn (advisory-1); CNSA: fail (advisory-1). Action: set `key_type p384` (or `rsa4096`).

### caddy.tls.key_type_p384_or_rsa4096
Catalog: caddyfile pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: caddyfile/cnsa: CNSA 1.0 permits P-384 and RSA-4096 keys; CNSA 2.0 specifies ML-DSA-87

`key_type p384` or `rsa4096`. Pragmatic: pass (cnsa-1.0); CNSA: warn (cnsa-1.0). Action: none for the pragmatic profile; CNSA 2.0 specifies ML-DSA-87 certificates once available.

### caddy.tls.key_type_ed25519
Catalog: caddyfile pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: caddyfile/cnsa: PP-26-4956 action 1 flags EdDSA, including Ed25519

`key_type ed25519`. This row fills a gap in the plan's table and mirrors `tls.certificate.key_ed25519`. Pragmatic: warn (advisory-1); CNSA: fail (advisory-1). Action: use `p384`.

### caddy.tls.key_type_rsa2048
Catalog: caddyfile pragmatic=warn@advisory-3; cnsa=fail@cnsa-1.0
Catalog note: caddyfile/cnsa: CNSA 1.0 specifies a 3072-bit RSA minimum; this key is smaller

`key_type rsa2048`. This row fills a gap in the plan's table and mirrors `tls.certificate.key_rsa_2048_to_3071`. Pragmatic: warn (advisory-3); CNSA: fail (cnsa-1.0). Action: use `p384` or `rsa4096`.

### caddy.tls.protocols_allow_tls12
Catalog: caddyfile pragmatic=warn@advisory-2; cnsa=warn@cnsa-1.0

No `protocols` setting, or a minimum of `tls1.2`. Pragmatic: warn (advisory-2); CNSA: warn (cnsa-1.0). Action: set `protocols tls1.3` where clients allow it.

### caddy.tls.protocols_tls13_only
Catalog: caddyfile pragmatic=pass@advisory-2; cnsa=pass@advisory-2

`protocols tls1.3`. Pragmatic: pass (advisory-2); CNSA: pass (advisory-2). Action: none.

## References

[NSA advisory PP-26-4956](https://github.com/hmillerbakewell/pqc-immediate-actions-check/blob/main/pqc-immediate-actions-check/references/advisory.pdf); [Caddy tls directive source](https://github.com/caddyserver/website/blob/master/src/docs/markdown/caddyfile/directives/tls.md); [Caddy global options source](https://github.com/caddyserver/website/blob/master/src/docs/markdown/caddyfile/options.md); [Caddy JSON TLS connection policy](https://github.com/caddyserver/caddy/blob/master/modules/caddytls/connpolicy.go); [Caddyfile import and snippets source](https://github.com/caddyserver/website/blob/master/src/docs/markdown/caddyfile/concepts.md).
