# starttls.offered: STARTTLS availability
Tool: imap-starttls, ldap-starttls, mysql-tls, pgsql-tls, pop3-starttls, smtp-starttls | Advisory action: 2

## What it checks

The check records whether SMTP, IMAP, POP3, LDAP, PostgreSQL or MySQL accepts a StartTLS-style TLS upgrade, refuses it, or gives an inconclusive response. It never sends mail, binds, logs in, or starts a database session.

## How it checks it

For SMTP, each session reads `220-` continuation lines through the final `220 ` greeting, sends `EHLO pqcmap.invalid`, requires a `250` reply, and checks its extension keywords. If `STARTTLS` is present, it sends `STARTTLS`, requires `220`, then hands the same connection to the TLS probe. If absent or the session exits before TLS, it attempts `QUIT`.

For IMAP, each session reads `* OK`, sends `a001 CAPABILITY`, reads through the tagged `a001 OK`, and checks `* CAPABILITY` values. A `* PREAUTH` greeting is inconclusive and causes `a001 LOGOUT`. If `STARTTLS` is present, it sends `a002 STARTTLS` and requires `a002 OK`; pre-TLS exits attempt `LOGOUT`.

For POP3, each session reads a `+OK` greeting, sends `CAPA`, reads through the terminating dot, and checks for the exact `STLS` capability. When present, it sends `STLS`, requires `+OK`, and hands the same connection to TLS; every plaintext exit attempts `QUIT`. POP3 lines are limited to 512 bytes, the CAPA reply to 64 lines, and pre-TLS reads to 32 KiB. This is stricter than the phase 3 plan's 40 KiB total cap; the lower cap is reachable before the 64-line limit.

SMTP and IMAP lines must end in CRLF, are limited to 1024 bytes, and each reply is limited to 64 lines. POP3 uses the stricter 512-byte line cap above. After a successful baseline, the scan uses a fresh protocol session for every TLS handshake: one baseline, eight single-group probes, and one TLS 1.2 probe, for ten sessions total. A failed prelude or baseline ends the scan early. `--timeout` (default 10 seconds) bounds each dial and session; `--min-interval` (default 250 ms) spaces sessions to one host. Every received line is sanitized before recording. No `MAIL FROM`, `AUTH`, `LOGIN`, `SELECT`, mail body, or local file is sent or read.
For LDAP, the probe sends one 31-byte `ExtendedRequest` with message ID 1 and the StartTLS OID `1.3.6.1.4.1.1466.20037`, then reads one bounded `ExtendedResponse`. It sends nothing while that response is pending. Result code 0 hands the same connection to TLS; a negative result code is recorded and followed by the 7-byte `UnbindRequest`. A malformed or oversized response is inconclusive and closes without another LDAP PDU.

For PostgreSQL, the probe sends the 8-byte `SSLRequest`, reads exactly one response byte, and starts TLS on the same connection only after `S`. `N` is recorded as an unavailable upgrade and closed. Any other byte is a protocol error. No `StartupMessage` is sent.

For MySQL, the server sends a bounded Handshake V10 greeting first. Identification reads that greeting passively. A scan sends the 32-byte SSL Request payload only when its capability flags include `CLIENT_SSL`, then hands the same connection to TLS. It sends no username, handshake response, `LOGIN`, or `AUTH` packet. A greeting without `CLIENT_SSL` is recorded as unavailable; a server ERR packet is protocol refusal. MySQL may log these pre-authentication TLS closes as `Aborted connection`.



### Protocol prelude limits

The following caps apply before TLS starts. A POP3, LDAP or MySQL cap violation is reported as `parse_error` at `prelude`, yields `starttls.offered.inconclusive`, and emits no graded TLS row.

| Tool | Limits |
|---|---|
| `pop3-starttls` | Each line is at most 512 bytes; `CAPA` is at most 64 lines; pre-TLS reads total at most 32 KiB. This stricter aggregate cap is reachable before the phase 3 plan's 40 KiB cap. |
| `ldap-starttls` | One `ExtendedResponse` is at most 4096 bytes; BER lengths are definite with at most 4 length octets; TLV nesting depth is at most 4; at most 32 TLVs; `resultCode` is a non-negative integer of at most 4 bytes. |
| `pgsql-tls` | Exactly 1 response byte read after the 8-byte `SSLRequest`; no over-cap case. |
| `mysql-tls` | Handshake V10 greeting is at most 1024 bytes; version string is at most 64 bytes. |

## Why it matters

Without StartTLS, SMTP, IMAP, POP3, LDAP, PostgreSQL or MySQL traffic remains plaintext on that connection. A successful request only establishes that the server accepted the upgrade; TLS findings separately grade the resulting TLS behavior. Anchor: PP-26-4956 action 2.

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

### LDAP server

For OpenLDAP, configure the certificate and matching private key used by the LDAP listener, then verify that clients can use StartTLS:

```text
TLSCertificateFile /etc/ldap/tls/fullchain.pem
TLSCertificateKeyFile /etc/ldap/tls/privkey.pem
```

### PostgreSQL server

Enable TLS and configure the server certificate and key in `postgresql.conf`:

```text
ssl = on
ssl_cert_file = 'server.crt'
ssl_key_file = 'server.key'
```

### MySQL server

Configure the server certificate and key in the `[mysqld]` section, then confirm the installed server reports TLS support:

```text
[mysqld]
ssl_cert = server-cert.pem
ssl_key = server-key.pem
tls_version = TLSv1.2,TLSv1.3
```

### POP3 server

Enable POP3 and TLS on the POP3 listener. For Dovecot, configure a certificate and key, then confirm that `CAPA` advertises `STLS`:

```text
protocols = pop3
ssl = yes
ssl_server_cert_file = /etc/ssl/certs/dovecot.pem
ssl_server_key_file = /etc/ssl/private/dovecot.pem
```

## Results

### starttls.offered.yes
Catalog: imap-starttls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: smtp-starttls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: ldap-starttls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: pgsql-tls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: mysql-tls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: pop3-starttls pragmatic=pass@advisory-2; cnsa=pass@advisory-2

The server accepted the protocol upgrade request. LDAP's result code 0 is recorded as observed evidence. Pragmatic: pass (advisory-2); CNSA: pass (advisory-2). Action: keep StartTLS enabled and review the related TLS findings.

### starttls.offered.no
Catalog: imap-starttls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: smtp-starttls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: ldap-starttls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: pgsql-tls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: mysql-tls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: pop3-starttls pragmatic=fail@advisory-2; cnsa=fail@advisory-2

The server refused the upgrade or completed its plaintext capability exchange without offering it. LDAP's nonzero result code is recorded as observed evidence. Pragmatic: fail (advisory-2); CNSA: fail (advisory-2). Action: enable StartTLS on the directory or mail listener and configure its certificate.

### starttls.offered.inconclusive
Catalog: imap-starttls pragmatic=error@none; cnsa=error@none
Catalog: smtp-starttls pragmatic=error@none; cnsa=error@none
Catalog: ldap-starttls pragmatic=error@none; cnsa=error@none
Catalog: pgsql-tls pragmatic=error@none; cnsa=error@none
Catalog: mysql-tls pragmatic=error@none; cnsa=error@none
Catalog: pop3-starttls pragmatic=error@none; cnsa=error@none

The server did not complete the expected greeting, capability exchange or upgrade response; LDAP malformed and over-cap responses are closed without grading TLS. This also includes an IMAP `* PREAUTH` greeting and a dropped connection after upgrade. Pragmatic: error (no grade); CNSA: error (no grade). Action: inspect the protocol error and server logs, then repeat the scan.

## References

[NSA advisory PP-26-4956](https://github.com/hmillerbakewell/pqc-immediate-actions-check/blob/main/pqc-immediate-actions-check/references/advisory.pdf); [MySQL protocol handshake V10](https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase_packets_protocol_handshake_v10.html); [MySQL SSL Request packet](https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase_packets_protocol_ssl_request.html); [MySQL 9.7 server system variables](https://dev.mysql.com/doc/refman/9.7/en/server-system-variables.html); [OpenLDAP 2.6 Administrator's Guide](https://www.openldap.org/doc/admin26/guide.html); [slapd-config(5)](https://man7.org/linux/man-pages/man5/slapd-config.5.html); [PostgreSQL protocol flow](https://www.postgresql.org/docs/current/protocol-flow.html); [PostgreSQL SSL settings](https://www.postgresql.org/docs/current/runtime-config-connection.html); [RFC 1939](https://www.rfc-editor.org/rfc/rfc1939); [RFC 2449](https://www.rfc-editor.org/rfc/rfc2449); [RFC 2595](https://www.rfc-editor.org/rfc/rfc2595); [RFC 3207](https://www.rfc-editor.org/rfc/rfc3207); [RFC 4511](https://www.rfc-editor.org/rfc/rfc4511); [RFC 4513](https://www.rfc-editor.org/rfc/rfc4513).
