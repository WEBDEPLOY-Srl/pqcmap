# tls.groups: TLS key exchange groups
Tool: tls, imap-starttls, ldap-starttls, mysql-tls, pgsql-tls, pop3-starttls, quic, smtp-starttls | Advisory actions: 1, 2, 6

## What it checks

The check classifies the baseline-selected group and whether each implemented group is accepted alone. For TLS and STARTTLS, acceptance requires a completed handshake selecting that group; rejection requires an explicit server alert. QUIC acceptance uses the ServerHello `key_share` parsed from Initial space; it is unverified. Other failures remain inconclusive.

## How it checks it

After a successful TLS baseline, a complete target scan makes ten handshakes: one baseline, eight single-group ClientHellos, and one TLS 1.2 handshake. QUIC uses nine Initial probes instead: baseline plus eight single-group ClientHellos, with no TLS 1.2 probe. A failed TLS baseline ends early and suppresses membership claims. QUIC baseline HRR records the requested group and continues; single-group HRR is inconclusive. SNI uses the target name. Each dial and handshake is bounded by `--timeout` (default 10 seconds), with a default 250 ms minimum interval between sessions to one host. Remote certificate and protocol text is sanitized; observed evidence is capped at 4 KiB. No server files are read.

For `pop3-starttls`, every connection reads the POP3 greeting and bounded `CAPA` reply, sends `STLS` only when advertised, and starts TLS on that same connection after `+OK`. The ten TLS handshakes use separate POP3 sessions.

For `ldap-starttls`, each connection sends the StartTLS `ExtendedRequest` and reads one bounded `ExtendedResponse` before starting TLS on that connection. No bind request is sent.

For `pgsql-tls`, each connection sends an `SSLRequest`, reads one response byte, and starts TLS on the same connection only after `S`. The probe sends no `StartupMessage`.

For `mysql-tls`, each connection reads a bounded Handshake V10 greeting and sends the SSL Request only when the server advertises `CLIENT_SSL`. It does not send a handshake response or authentication packet.

For `quic`, the probe sends TLS 1.3 ClientHello CRYPTO in Initial packets with ALPN `h3`. It validates the ServerHello `supported_versions`, cipher suite, echoed legacy session ID, and `key_share` group against its ClientHello. It never feeds server bytes to the TLS state machine, derives Handshake keys, parses a certificate, opens a stream, or sends HTTP. Initial keys are public; findings mark the group `observed.unverified: true`, and an on-path party can forge them. It sends CONNECTION_CLOSE only after accepting a ServerHello, HRR, or peer CONNECTION_CLOSE.

## Why it matters

Hybrid key exchange protects recorded traffic against future quantum decryption. Accepted classical groups remain possible fallbacks. QUIC observations use the same key-exchange guidance; see “How it checks it” for their authenticity limit. Default selection depends on client key shares and server preference. Anchors: PP-26-4956 actions 1, 2 and 6; CNSA 1.0 and CNSA 2.0.

## What to do

### Caddy

For Caddy versions supporting the group names, set approved groups globally or per site:

```caddyfile
example.org {
    tls {
        curves x25519mlkem768 secp384r1
    }
}
```

### nginx

Configure the installed nginx/OpenSSL build with the hybrid first and its classical fallback:

```nginx
ssl_ecdh_curve X25519MLKEM768:secp384r1;
```

The hybrid group requires OpenSSL >= 3.5; confirm the installed nginx build exposes that group.

### HAProxy

Set the bind groups supported by the installed TLS library:

```haproxy
ssl-default-bind-curves X25519MLKEM768:secp384r1
```

The hybrid group requires OpenSSL >= 3.5; confirm HAProxy and its TLS library accept it.

### Stalwart

Confirm the installed version exposes group restrictions before changing policy. Its documented listener TLS settings cover protocol versions and cipher suites; the listener fragment below enables TLS for SMTP but does not set groups:

```json
{"name": "smtp", "protocol": "smtp", "bind": {"[::]:25": true}, "useTls": true, "implicitTls": false}
```

Use a server release with an explicit supported group setting if the group list must be restricted.

### Postfix

Postfix with a compatible OpenSSL build can set its automatically negotiated ECDH curve list:

```text
tls_eecdh_auto_curves = X25519MLKEM768, X25519, P-384
```

The hybrid group requires Postfix 3.10 or later with OpenSSL >= 3.5. Keep it first; retain the classical groups only as client-compatibility fallbacks. Postfix accepts whitespace- or comma-separated list values.

### Dovecot

Dovecot's `ssl_curve_list` orders elliptic curves supported by its SSL library:

```text
ssl_curve_list = X25519MLKEM768:P-384
```

### LDAP server

For an OpenLDAP server using OpenSSL, set the elliptic-curve groups supported by its TLS backend, keeping a hybrid first and P-384 as a classical fallback:

```text
olcTLSECName: X25519MLKEM768:P-384
```

### PostgreSQL server

On PostgreSQL 18 or later, set the server's TLS groups with a hybrid first and P-384 fallback:

```text
ssl_groups = 'X25519MLKEM768:secp384r1'
```

### MySQL server

The MySQL server system-variable interface does not expose a separate TLS group-list setting. Check the groups provided by the MySQL build's TLS library, and use a server build or library configuration that offers the required groups. On OpenSSL versions that provide the listing command:

```sh
openssl list -tls1_3 -tls-groups
```

The hybrid group requires OpenSSL >= 3.5 and a Dovecot/TLS-library build that exposes it. Keep it first and retain P-384 as a classical compatibility fallback.

### Go servers

Set an explicit curve preference list when appropriate:

```go
&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}}
```

### QUIC

HTTP/3 uses the server's TLS group policy. Keep a supported hybrid first and a classical fallback:

```caddyfile
example.org {
    tls {
        curves x25519mlkem768 secp384r1
    }
}
```

For nginx HTTP/3, enable the QUIC listener and set the TLS group policy:

```nginx
listen 443 quic reuseport;
ssl_ecdh_curve X25519MLKEM768:secp384r1;
```

### POP3 server

For Dovecot POP3, set the TLS curve list supported by the installed TLS library, with the hybrid first and P-384 as a compatibility fallback:

```text
ssl_curve_list = X25519MLKEM768:P-384
```

## Results

### tls.groups.default_hybrid_cnsa
Catalog: tls pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: quic pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: ldap-starttls pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: pgsql-tls pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: mysql-tls pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: pop3-starttls pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: imap-starttls pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: smtp-starttls pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0

The baseline selected SecP384r1MLKEM1024 or MLKEM1024. Pragmatic: pass (cnsa-2.0); CNSA: pass (cnsa-2.0). Action: retain the CNSA-sized hybrid.

### tls.groups.default_hybrid
Catalog: tls pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog: quic pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog: ldap-starttls pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog: pgsql-tls pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog: mysql-tls pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog: pop3-starttls pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog note: tls/cnsa: CNSA 2.0 specifies ML-KEM-1024; the selected hybrid uses ML-KEM-768
Catalog note: quic/cnsa: CNSA 2.0 specifies ML-KEM-1024; the selected hybrid uses ML-KEM-768
Catalog note: ldap-starttls/cnsa: CNSA 2.0 specifies ML-KEM-1024; the selected hybrid uses ML-KEM-768
Catalog note: pgsql-tls/cnsa: CNSA 2.0 specifies ML-KEM-1024; the selected hybrid uses ML-KEM-768
Catalog note: mysql-tls/cnsa: CNSA 2.0 specifies ML-KEM-1024; the selected hybrid uses ML-KEM-768
Catalog note: pop3-starttls/cnsa: CNSA 2.0 specifies ML-KEM-1024; the selected hybrid uses ML-KEM-768
Catalog: imap-starttls pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog note: imap-starttls/cnsa: CNSA 2.0 specifies ML-KEM-1024; the selected hybrid uses ML-KEM-768
Catalog: smtp-starttls pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog note: smtp-starttls/cnsa: CNSA 2.0 specifies ML-KEM-1024; the selected hybrid uses ML-KEM-768

The baseline selected X25519MLKEM768 or SecP256r1MLKEM768. Pragmatic: pass (valsorda); CNSA: warn (cnsa-2.0). Action: use a CNSA 2.0 method when that profile applies.

### tls.groups.default_classical_pq_available
Catalog: tls pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog: quic pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog: ldap-starttls pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog: pgsql-tls pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog: mysql-tls pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog: pop3-starttls pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog note: tls/cnsa: PP-26-4956 action 2: enable PQC where available; server selected classical although a hybrid is accepted
Catalog note: quic/cnsa: PP-26-4956 action 2: enable PQC where available; server selected classical although a hybrid is accepted
Catalog note: ldap-starttls/cnsa: PP-26-4956 action 2: enable PQC where available; server selected classical although a hybrid is accepted
Catalog note: pgsql-tls/cnsa: PP-26-4956 action 2: enable PQC where available; server selected classical although a hybrid is accepted
Catalog note: mysql-tls/cnsa: PP-26-4956 action 2: enable PQC where available; server selected classical although a hybrid is accepted
Catalog note: pop3-starttls/cnsa: PP-26-4956 action 2: enable PQC where available; server selected classical although a hybrid is accepted
Catalog: imap-starttls pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog note: imap-starttls/cnsa: PP-26-4956 action 2: enable PQC where available; server selected classical although a hybrid is accepted
Catalog: smtp-starttls pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog note: smtp-starttls/cnsa: PP-26-4956 action 2: enable PQC where available; server selected classical although a hybrid is accepted

A classical group was selected although a hybrid completed alone. Pragmatic: warn (advisory-5); CNSA: fail (advisory-2). Action: review server preference and enable the required hybrid by default.

### tls.groups.default_classical_no_pq
Catalog: tls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: quic pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: ldap-starttls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: pgsql-tls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: mysql-tls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: pop3-starttls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: imap-starttls pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: smtp-starttls pragmatic=fail@advisory-2; cnsa=fail@advisory-2

A classical group was selected and every hybrid membership probe was explicitly rejected. Pragmatic: fail (advisory-2); CNSA: fail (advisory-2). Action: upgrade or configure a TLS stack that supports a hybrid.

### tls.groups.classical_accepted_alone
Catalog: tls pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog: quic pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog: ldap-starttls pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog: pgsql-tls pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog: mysql-tls pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog: pop3-starttls pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog note: tls/cnsa: PP-26-4956 action 2: remove weaker curves; X25519 and P-256 are not CNSA-approved
Catalog note: quic/cnsa: PP-26-4956 action 2: remove weaker curves; X25519 and P-256 are not CNSA-approved
Catalog note: ldap-starttls/cnsa: PP-26-4956 action 2: remove weaker curves; X25519 and P-256 are not CNSA-approved
Catalog note: pgsql-tls/cnsa: PP-26-4956 action 2: remove weaker curves; X25519 and P-256 are not CNSA-approved
Catalog note: mysql-tls/cnsa: PP-26-4956 action 2: remove weaker curves; X25519 and P-256 are not CNSA-approved
Catalog note: pop3-starttls/cnsa: PP-26-4956 action 2: remove weaker curves; X25519 and P-256 are not CNSA-approved
Catalog: imap-starttls pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog note: imap-starttls/cnsa: PP-26-4956 action 2: remove weaker curves; X25519 and P-256 are not CNSA-approved
Catalog: smtp-starttls pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog note: smtp-starttls/cnsa: PP-26-4956 action 2: remove weaker curves; X25519 and P-256 are not CNSA-approved

X25519 or P-256 completed a single-group handshake. Pragmatic: warn (advisory-2); CNSA: fail (advisory-2). Action: remove the flagged groups when required clients support the remaining groups.

### tls.groups.p384_accepted_alone
Catalog: tls pragmatic=info@cnsa-1.0; cnsa=info@cnsa-1.0
Catalog: quic pragmatic=info@cnsa-1.0; cnsa=info@cnsa-1.0
Catalog: ldap-starttls pragmatic=info@cnsa-1.0; cnsa=info@cnsa-1.0
Catalog: pgsql-tls pragmatic=info@cnsa-1.0; cnsa=info@cnsa-1.0
Catalog: mysql-tls pragmatic=info@cnsa-1.0; cnsa=info@cnsa-1.0
Catalog: pop3-starttls pragmatic=info@cnsa-1.0; cnsa=info@cnsa-1.0
Catalog: imap-starttls pragmatic=info@cnsa-1.0; cnsa=info@cnsa-1.0
Catalog: smtp-starttls pragmatic=info@cnsa-1.0; cnsa=info@cnsa-1.0

P-384 completed a single-group handshake. Pragmatic: info (cnsa-1.0); CNSA: info (cnsa-1.0). Action: retain as a classical interim option while enabling post-quantum groups.

### tls.groups.p521_accepted_alone
Catalog: tls pragmatic=info@advisory-1; cnsa=warn@advisory-1
Catalog: quic pragmatic=info@advisory-1; cnsa=warn@advisory-1
Catalog: ldap-starttls pragmatic=info@advisory-1; cnsa=warn@advisory-1
Catalog: pgsql-tls pragmatic=info@advisory-1; cnsa=warn@advisory-1
Catalog: mysql-tls pragmatic=info@advisory-1; cnsa=warn@advisory-1
Catalog: pop3-starttls pragmatic=info@advisory-1; cnsa=warn@advisory-1
Catalog note: tls/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog note: quic/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog note: ldap-starttls/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog note: pgsql-tls/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog note: mysql-tls/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog note: pop3-starttls/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog: imap-starttls pragmatic=info@advisory-1; cnsa=warn@advisory-1
Catalog note: imap-starttls/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog: smtp-starttls pragmatic=info@advisory-1; cnsa=warn@advisory-1
Catalog note: smtp-starttls/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only

P-521 completed a single-group handshake. Pragmatic: info (advisory-1); CNSA: warn (advisory-1). Action: follow the selected profile and prefer P-384 where CNSA 1.0 applies.

### tls.groups.no_interim_fallback
Catalog: tls pragmatic=info@local-policy; cnsa=warn@cnsa-1.0
Catalog: quic pragmatic=info@local-policy; cnsa=warn@cnsa-1.0
Catalog: ldap-starttls pragmatic=info@local-policy; cnsa=warn@cnsa-1.0
Catalog: pgsql-tls pragmatic=info@local-policy; cnsa=warn@cnsa-1.0
Catalog: mysql-tls pragmatic=info@local-policy; cnsa=warn@cnsa-1.0
Catalog: pop3-starttls pragmatic=info@local-policy; cnsa=warn@cnsa-1.0
Catalog note: tls/cnsa: CNSA 1.0 Table II specifies P-384; P-384 and P-521 both rejected alone
Catalog note: quic/cnsa: CNSA 1.0 Table II specifies P-384; P-384 and P-521 both rejected alone
Catalog note: ldap-starttls/cnsa: CNSA 1.0 Table II specifies P-384; P-384 and P-521 both rejected alone
Catalog note: pgsql-tls/cnsa: CNSA 1.0 Table II specifies P-384; P-384 and P-521 both rejected alone
Catalog note: mysql-tls/cnsa: CNSA 1.0 Table II specifies P-384; P-384 and P-521 both rejected alone
Catalog note: pop3-starttls/cnsa: CNSA 1.0 Table II specifies P-384; P-384 and P-521 both rejected alone
Catalog: imap-starttls pragmatic=info@local-policy; cnsa=warn@cnsa-1.0
Catalog note: imap-starttls/cnsa: CNSA 1.0 Table II specifies P-384; P-384 and P-521 both rejected alone
Catalog: smtp-starttls pragmatic=info@local-policy; cnsa=warn@cnsa-1.0
Catalog note: smtp-starttls/cnsa: CNSA 1.0 Table II specifies P-384; P-384 and P-521 both rejected alone

P-384 and P-521 were both explicitly rejected alone. Pragmatic: info (local-policy); CNSA: warn (cnsa-1.0). Action: enable P-384 when the CNSA 1.0 interim path applies.

### tls.groups.pq_only
Catalog: tls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: quic pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: ldap-starttls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: pgsql-tls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: mysql-tls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: pop3-starttls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: imap-starttls pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: smtp-starttls pragmatic=pass@advisory-2; cnsa=pass@advisory-2

All four classical groups were explicitly rejected alone. Pragmatic: pass (advisory-2); CNSA: pass (advisory-2). Action: retain the accepted post-quantum configuration and verify client interoperability.

### tls.groups.inconclusive
Catalog: tls pragmatic=error@none; cnsa=error@none
Catalog: quic pragmatic=error@none; cnsa=error@none
Catalog: ldap-starttls pragmatic=error@none; cnsa=error@none
Catalog: pgsql-tls pragmatic=error@none; cnsa=error@none
Catalog: mysql-tls pragmatic=error@none; cnsa=error@none
Catalog: pop3-starttls pragmatic=error@none; cnsa=error@none
Catalog: imap-starttls pragmatic=error@none; cnsa=error@none
Catalog: smtp-starttls pragmatic=error@none; cnsa=error@none

At least one group probe neither completed nor received an explicit rejection. Pragmatic: error (no grade); CNSA: error (no grade). Action: inspect the group and stable error code, then repeat under reachable network conditions.

## References

[NSA advisory PP-26-4956](https://github.com/hmillerbakewell/pqc-immediate-actions-check/blob/main/pqc-immediate-actions-check/references/advisory.pdf); [MySQL 9.7 server system variables](https://dev.mysql.com/doc/refman/9.7/en/server-system-variables.html); [OpenSSL list command](https://docs.openssl.org/master/man1/openssl-list/); [OpenLDAP 2.6 Administrator's Guide](https://www.openldap.org/doc/admin26/guide.html); [slapd-config(5)](https://man7.org/linux/man-pages/man5/slapd-config.5.html); [PostgreSQL SSL settings](https://www.postgresql.org/docs/current/runtime-config-connection.html); [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024); [RFC 2595](https://www.rfc-editor.org/rfc/rfc2595); [RFC 4511](https://www.rfc-editor.org/rfc/rfc4511); [RFC 4513](https://www.rfc-editor.org/rfc/rfc4513); [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html); [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000); [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001); [Caddy TLS directive source](https://github.com/caddyserver/website/blob/master/src/docs/markdown/caddyfile/directives/tls.md); [nginx SSL module source](https://github.com/nginx/nginx/blob/master/src/http/modules/ngx_http_ssl_module.c); [HAProxy configuration manual](https://github.com/haproxy/haproxy/blob/master/doc/configuration.txt); [Postfix TLS documentation source](https://github.com/vdukhovni/postfix/tree/master/README_FILES); [Dovecot source](https://github.com/dovecot/core/tree/main/doc); [Stalwart TLS documentation source](https://github.com/stalwartlabs/website/tree/main/src/content/docs).
