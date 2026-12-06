# starttls.offered: STARTTLS availability
Tool: imap-starttls, smtp-starttls | Advisory action: 2

## What it checks

The check records whether the mail server offers a STARTTLS upgrade, refuses it, or gives an inconclusive response. It never sends a message or authenticates.

## How it checks it

For SMTP, each session reads `220-` continuation lines through the final `220 ` greeting, sends `EHLO pqgrade.invalid`, requires a `250` reply, and checks its extension keywords. If `STARTTLS` is present, it sends `STARTTLS`, requires `220`, then hands the same connection to the TLS probe. If absent or the session exits before TLS, it attempts `QUIT`.

For IMAP, each session reads `* OK`, sends `a001 CAPABILITY`, reads through the tagged `a001 OK`, and checks `* CAPABILITY` values. A `* PREAUTH` greeting is inconclusive and causes `a001 LOGOUT`. If `STARTTLS` is present, it sends `a002 STARTTLS` and requires `a002 OK`; pre-TLS exits attempt `LOGOUT`.

Every line must end in CRLF and is limited to 1024 bytes; each reply is limited to 64 lines. After a successful baseline, the scan uses a fresh protocol session for every TLS handshake: one baseline, eight single-group probes, and one TLS 1.2 probe, for ten sessions total. A failed prelude or baseline ends the scan early. `--timeout` (default 10 seconds) bounds each dial and session; `--min-interval` (default 250 ms) spaces sessions to one host. Every received line is sanitized before recording. No `MAIL FROM`, `AUTH`, `LOGIN`, `SELECT`, mail body, or local file is sent or read.

## Why it matters

Without STARTTLS, SMTP or IMAP traffic remains plaintext on that connection. An available extension only establishes that the server accepted the upgrade request; TLS findings separately grade the resulting TLS behavior. Anchor: PP-26-4956 action 2.

## What to do

### Postfix

Advertise opportunistic TLS on the SMTP server and configure a certificate and key:

```text
smtpd_tls_security_level = may
smtpd_tls_cert_file = /etc/postfix/fullchain.pem
smtpd_tls_key_file = /etc/postfix/privkey.pem
```

### Dovecot

Enable TLS and configure a certificate and key for IMAP:

```text
ssl = yes
ssl_server_cert_file = /etc/ssl/certs/dovecot.pem
ssl_server_key_file = /etc/ssl/private/dovecot.pem
```

### Stalwart

The listener defaults to TLS enabled with implicit TLS disabled, which offers STARTTLS. For a listener on port 143 or 587, use a plain protocol listener with TLS enabled and implicit TLS disabled:

```json
{
  "name": "imap",
  "protocol": "imap",
  "bind": {"[::]:143": true},
  "useTls": true,
  "implicitTls": false
}
```

Install a certificate object separately and verify the listener's effective settings.

## Results

### starttls.offered.yes
Catalog: imap-starttls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: smtp-starttls pragmatic=pass@advisory-2; cnsa=pass@advisory-2

The server advertised STARTTLS and accepted the protocol upgrade request. Pragmatic: pass (advisory-2); CNSA: pass (advisory-2). Action: keep STARTTLS enabled and review the related TLS findings.

### starttls.offered.no
Catalog: imap-starttls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: smtp-starttls pragmatic=fail@advisory-2; cnsa=fail@advisory-2

The server completed its plaintext greeting and capability exchange without offering STARTTLS. Pragmatic: fail (advisory-2); CNSA: fail (advisory-2). Action: enable STARTTLS on the mail listener and configure its certificate.

### starttls.offered.inconclusive
Catalog: imap-starttls pragmatic=error@none; cnsa=error@none
Catalog: smtp-starttls pragmatic=error@none; cnsa=error@none

The server did not complete the expected greeting, capability exchange, or upgrade response; this includes an IMAP `* PREAUTH` greeting and a dropped connection after STARTTLS. Pragmatic: error (no grade); CNSA: error (no grade). Action: inspect the protocol error and server logs, then repeat the scan.

## References

[NSA advisory PP-26-4956](https://github.com/hmillerbakewell/pqc-immediate-actions-check/blob/main/pqc-immediate-actions-check/references/advisory.pdf); [Postfix TLS documentation source](https://github.com/vdukhovni/postfix/tree/master/README_FILES); [Dovecot source](https://github.com/dovecot/core/tree/main/doc); [Stalwart listener documentation source](https://github.com/stalwartlabs/website/tree/main/src/content/docs); [RFC 3207](https://www.rfc-editor.org/rfc/rfc3207); [RFC 2595](https://www.rfc-editor.org/rfc/rfc2595).
