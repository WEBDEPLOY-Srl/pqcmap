# tls.versions: TLS protocol versions
Tool: tls, imap-starttls, ldap-starttls, mysql-tls, pgsql-tls, pop3-starttls, smtp-starttls | Advisory actions: 2, 5

## What it checks

The check reports whether the baseline supports TLS 1.3 and whether a separate TLS 1.2 handshake completes. An explicit protocol-version or handshake-failure alert is required to classify TLS 1.2 as rejected.

## How it checks it

The baseline handshake is shared with `tls.groups` and `tls.certificate`. One separate TLS 1.2-only handshake uses every cipher suite exposed by Go's `tls.CipherSuites()` and `tls.InsecureCipherSuites()`, including RSA key-exchange suites. Go's standard library has no DHE cipher suites, so a DHE-only TLS 1.2 server may appear to reject TLS 1.2. After a successful baseline, the complete target scan makes ten handshakes total; a failed baseline ends early. Dials and handshakes use `--timeout` (default 10 seconds) and a default 250 ms minimum interval per host. No application data or ALPN is sent, no server files are read, and observed evidence is capped at 4 KiB.

For `pop3-starttls`, each TLS handshake uses a separate POP3 connection and performs `CAPA` and `STLS` before the TLS handshake; no POP3 mailbox command is sent.

For `ldap-starttls`, the version probes use separate connections and begin only after the LDAP StartTLS ExtendedResponse returns result code 0.

For `pgsql-tls`, each version probe uses a separate connection and begins after an `S` response to the SSLRequest. The client sends no PostgreSQL startup or authentication message.

For `mysql-tls`, each TLS version probe uses a separate server-first connection and sends the SSL Request only when `CLIENT_SSL` is advertised.

## Why it matters

The advisory recommends TLS 1.3 and allows TLS 1.2 where TLS 1.3 is not possible. TLS 1.2 acceptance alone does not prove TLS 1.2-only support; the baseline must also succeed. Anchors: PP-26-4956 actions 2 and 5; CNSA 1.0.

## What to do

### Caddy

After confirming client compatibility, restrict a site to TLS 1.3:

```caddyfile
example.org {
    tls {
        protocols tls1.3
    }
}
```

### nginx

Use the protocols supported by the installed OpenSSL build:

```nginx
ssl_protocols TLSv1.3;
```

### HAProxy

Set the bind's minimum version using syntax supported by the deployed release:

```haproxy
bind :443 ssl crt /etc/haproxy/site.pem ssl-min-ver TLSv1.3
```

### Postfix

Set the server-side protocols in `main.cf`; account for clients that still require TLS 1.2:

```text
smtpd_tls_protocols = >=TLSv1.2
```

### Dovecot

Set a minimum version supported by the installed release:

```text
ssl_min_protocol = TLSv1.2
```

### LDAP server

For OpenLDAP, require TLS 1.3 with the minimum protocol version value documented by `slapd-config(5)`:

```text
olcTLSProtocolMin: 3.4
```

### PostgreSQL server

Set a minimum of TLS 1.3 in `postgresql.conf`:

```text
ssl_min_protocol_version = 'TLSv1.3'
```

### MySQL server

Set the permitted TLS versions in the `[mysqld]` section. The server's OpenSSL build must support each listed version:

```text
[mysqld]
tls_version = TLSv1.3
```

### Stalwart

Set disabled versions per listener. For a TLS 1.3-only listener, disable TLS 1.2 after compatibility review:

```json
{"tlsDisableProtocols": ["tls12"]}
```

### POP3 server

For Dovecot POP3, set a minimum protocol version supported by the installed release:

```text
ssl_min_protocol = TLSv1.2
```

## Results

### tls.versions.tls13_only
Catalog: tls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: ldap-starttls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: pgsql-tls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: mysql-tls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: pop3-starttls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: imap-starttls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: smtp-starttls pragmatic=pass@advisory-2; cnsa=pass@advisory-2

TLS 1.3 completed and TLS 1.2 was explicitly rejected. Pragmatic: pass (advisory-2); CNSA: pass (advisory-2). Action: retain the TLS 1.3 configuration and check client compatibility.

### tls.versions.tls12_accepted
Catalog: tls pragmatic=warn@advisory-2; cnsa=warn@cnsa-1.0
Catalog: ldap-starttls pragmatic=warn@advisory-2; cnsa=warn@cnsa-1.0
Catalog: pgsql-tls pragmatic=warn@advisory-2; cnsa=warn@advisory-2
Catalog: mysql-tls pragmatic=warn@advisory-2; cnsa=warn@advisory-2
Catalog: pop3-starttls pragmatic=warn@advisory-2; cnsa=warn@cnsa-1.0
Catalog: imap-starttls pragmatic=warn@advisory-2; cnsa=warn@cnsa-1.0
Catalog: smtp-starttls pragmatic=info@advisory-2; cnsa=info@advisory-2
Catalog note: smtp-starttls/cnsa: PP-26-4956 action 2: SMTP peers negotiate TLS opportunistically and many senders still need TLS 1.2; the advisory allows TLS 1.2 where TLS 1.3 is not possible
Catalog note: smtp-starttls/pragmatic: PP-26-4956 action 2: SMTP peers negotiate TLS opportunistically and many senders still need TLS 1.2; the advisory allows TLS 1.2 where TLS 1.3 is not possible

The TLS 1.2 handshake completed. For `tls`, `imap-starttls`, `ldap-starttls` and `pop3-starttls`, Pragmatic: warn (advisory-2); CNSA: warn (cnsa-1.0). `pgsql-tls` and `mysql-tls` use warn (advisory-2) in both profiles. For `smtp-starttls`, Pragmatic and CNSA: info (advisory-2), with the catalog note above explaining SMTP interoperability. Action: enable TLS 1.3 and retain TLS 1.2 only where interoperability requires it; for SMTP, plan TLS 1.3 rollout while preserving required TLS 1.2 compatibility.

### tls.versions.tls13_unsupported
Catalog: tls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: ldap-starttls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: pgsql-tls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: mysql-tls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: pop3-starttls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: imap-starttls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: smtp-starttls pragmatic=fail@advisory-2; cnsa=fail@advisory-2

The baseline completed below TLS 1.3. Pragmatic: fail (advisory-2); CNSA: fail (advisory-2). Action: upgrade or reconfigure the TLS stack to support TLS 1.3.

### tls.versions.inconclusive
Catalog: tls pragmatic=error@none; cnsa=error@none
Catalog: ldap-starttls pragmatic=error@none; cnsa=error@none
Catalog: pgsql-tls pragmatic=error@none; cnsa=error@none
Catalog: mysql-tls pragmatic=error@none; cnsa=error@none
Catalog: pop3-starttls pragmatic=error@none; cnsa=error@none
Catalog: imap-starttls pragmatic=error@none; cnsa=error@none
Catalog: smtp-starttls pragmatic=error@none; cnsa=error@none

No explicit alert or completed handshake determined the version result. Pragmatic: error (no grade); CNSA: error (no grade). Action: inspect `errors[]` and the stable probe code, then repeat the check.

## References

[NSA advisory PP-26-4956](https://github.com/hmillerbakewell/pqc-immediate-actions-check/blob/main/pqc-immediate-actions-check/references/advisory.pdf); [MySQL 9.7 server system variables](https://dev.mysql.com/doc/refman/9.7/en/server-system-variables.html); [OpenLDAP 2.6 Administrator's Guide](https://www.openldap.org/doc/admin26/guide.html); [slapd-config(5)](https://man7.org/linux/man-pages/man5/slapd-config.5.html); [PostgreSQL SSL settings](https://www.postgresql.org/docs/current/runtime-config-connection.html); [RFC 9151 CNSA TLS profile](https://www.rfc-editor.org/rfc/rfc9151); [RFC 2595](https://www.rfc-editor.org/rfc/rfc2595); [RFC 4511](https://www.rfc-editor.org/rfc/rfc4511); [RFC 4513](https://www.rfc-editor.org/rfc/rfc4513); [Caddy TLS directive source](https://github.com/caddyserver/website/blob/master/src/docs/markdown/caddyfile/directives/tls.md); [nginx documentation source](https://github.com/nginx/documentation); [HAProxy configuration manual](https://github.com/haproxy/haproxy/blob/master/doc/configuration.txt); [Postfix TLS documentation source](https://github.com/vdukhovni/postfix/tree/master/README_FILES); [Dovecot source](https://github.com/dovecot/core/tree/main/doc); [Stalwart TLS documentation source](https://github.com/stalwartlabs/website/tree/master/src/content/docs).
