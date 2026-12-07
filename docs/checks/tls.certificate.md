# tls.certificate: TLS certificate keys
Tool: tls, imap-starttls, jwks-file, ldap-starttls, mysql-tls, pgsql-tls, pop3-starttls, smtp-starttls, x509-file | Advisory actions: 3, 4

## What it checks

The check classifies the remote leaf certificate's public-key algorithm and size, signature algorithm, and any recorded chain key that ranks below the leaf. It records validity dates, subject, issuer, and whether system-root verification succeeds; validity itself is not graded.

## How it checks it

It reads the peer certificates from the baseline TLS handshake already made for the target. It sends no application data or ALPN and reads no local certificate or private-key files. It reports bounded, sanitized public metadata and a certificate fingerprint; certificate PEM and private-key bytes are not included in the report. TLS dials and handshakes use `--timeout` (default 10 seconds). After a successful baseline the complete target scan makes ten handshakes, but this check reads the baseline result only; if the baseline fails, the scan ends early. Evidence is capped at 4 KiB.

For `pop3-starttls`, the baseline certificate is read only after the server advertises `STLS` in `CAPA` and accepts `STLS` with `+OK`.

For `ldap-starttls`, the baseline certificate is read only after a successful LDAP StartTLS ExtendedResponse; the probe does not bind.

For `pgsql-tls`, the baseline certificate is read only after the server accepts the SSLRequest with `S`; no PostgreSQL startup message follows the TLS inspection.

For `mysql-tls`, the baseline certificate is read only after the server-first greeting advertises `CLIENT_SSL` and TLS begins after the SSL Request.

The `x509-file` and `jwks-file` local audits apply the same grades to keys at rest: the leaf and chain of a PEM or DER certificate file, the algorithm identifier of a private key file when no certificate exists (effective uid 0 only), or each key of a JSON Web Key Set. They open no connection; their findings carry `observed.source` (`certificate-file`, `private-key-file` or `jwks`) and, for JWKS, `observed.kid`. What they read and never show is in [audits.md](../audits.md).

## Why it matters

Certificates carry the public keys used to authenticate services. PP-26-4956 actions 3 and 4 call for migration of public-key signing and key-establishment algorithms. RSA-3072 and P-384 are classical interim choices; weaker algorithms receive stricter outcomes in the CNSA profile.

## What to do

### Caddy

Select a supported key type for managed certificates where the installed Caddy version supports it:

```caddyfile
example.org {
    tls {
        key_type p384
    }
}
```

### nginx

Deploy a replacement certificate and matching private key through the normal certificate process. Confirm formats and algorithms with the installed nginx and OpenSSL documentation.

```nginx
ssl_certificate     /etc/nginx/tls/fullchain.pem;
ssl_certificate_key /etc/nginx/tls/privkey.pem;
```

### HAProxy

Deploy the replacement certificate bundle and reload only after confirming the bundle matches:

```haproxy
bind :443 ssl crt /etc/haproxy/site.pem
```

### Postfix

Configure the server certificate and key paths in `main.cf`:

```text
smtpd_tls_cert_file = /etc/postfix/fullchain.pem
smtpd_tls_key_file = /etc/postfix/privkey.pem
```

### Dovecot

Configure a certificate chain and matching key in the Dovecot TLS settings:

```text
ssl = yes
ssl_server_cert_file = /etc/ssl/certs/dovecot.pem
ssl_server_key_file = /etc/ssl/private/dovecot.pem
```

### LDAP server

For OpenLDAP, configure the server certificate and matching key used by the StartTLS listener:

```text
olcTLSCertificateFile: /etc/ldap/tls/fullchain.pem
olcTLSCertificateKeyFile: /etc/ldap/tls/privkey.pem
```

### PostgreSQL server

Configure the certificate and matching private key in `postgresql.conf`:

```text
ssl = on
ssl_cert_file = 'server.crt'
ssl_key_file = 'server.key'
```

### MySQL server

Configure the server certificate and key in `[mysqld]`:

```text
[mysqld]
ssl_cert = server-cert.pem
ssl_key = server-key.pem
```

### Stalwart

Install a certificate object with a chain and matching unencrypted private key; this JSON fragment shows file-backed fields:

```json
{
  "certificate": {"@type": "File", "filePath": "/etc/stalwart/tls/fullchain.pem"},
  "privateKey": {"@type": "File", "filePath": "/etc/stalwart/tls/privkey.pem"}
}
```

### POP3 server

For Dovecot POP3, configure the certificate chain and matching key used after STLS:

```text
ssl_server_cert_file = /etc/ssl/certs/dovecot.pem
ssl_server_key_file = /etc/ssl/private/dovecot.pem
```

## Results

### tls.certificate.key_mldsa_87
Catalog: tls pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: ldap-starttls pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: pgsql-tls pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: mysql-tls pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: pop3-starttls pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: imap-starttls pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: jwks-file pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: smtp-starttls pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: x509-file pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0

The leaf key is ML-DSA-87. Pragmatic: pass (cnsa-2.0); CNSA: pass (cnsa-2.0). Action: retain the approved key and certificate chain.

### tls.certificate.key_mldsa_44_or_65
Catalog: tls pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog: ldap-starttls pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog: pgsql-tls pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog: mysql-tls pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog: pop3-starttls pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog note: tls/cnsa: CNSA 2.0 requires ML-DSA-87
Catalog note: ldap-starttls/cnsa: CNSA 2.0 requires ML-DSA-87
Catalog note: pgsql-tls/cnsa: CNSA 2.0 requires ML-DSA-87
Catalog note: mysql-tls/cnsa: CNSA 2.0 requires ML-DSA-87
Catalog note: pop3-starttls/cnsa: CNSA 2.0 requires ML-DSA-87
Catalog: imap-starttls pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog note: imap-starttls/cnsa: CNSA 2.0 requires ML-DSA-87
Catalog: jwks-file pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog note: jwks-file/cnsa: CNSA 2.0 requires ML-DSA-87
Catalog: smtp-starttls pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog note: smtp-starttls/cnsa: CNSA 2.0 requires ML-DSA-87
Catalog: x509-file pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog note: x509-file/cnsa: CNSA 2.0 requires ML-DSA-87

The leaf key is ML-DSA-44 or ML-DSA-65. Pragmatic: pass (valsorda); CNSA: warn (cnsa-2.0). Action: use ML-DSA-87 when CNSA 2.0 applies.

### tls.certificate.key_rsa_3072_or_more
Catalog: tls pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: ldap-starttls pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: pgsql-tls pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: mysql-tls pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: pop3-starttls pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: tls/cnsa: CNSA 1.0 permits RSA at 3072 bits; CNSA 2.0 specifies ML-DSA-87
Catalog note: ldap-starttls/cnsa: CNSA 1.0 permits RSA at 3072 bits; CNSA 2.0 specifies ML-DSA-87
Catalog note: pgsql-tls/cnsa: CNSA 1.0 permits RSA at 3072 bits; CNSA 2.0 specifies ML-DSA-87
Catalog note: mysql-tls/cnsa: CNSA 1.0 permits RSA at 3072 bits; CNSA 2.0 specifies ML-DSA-87
Catalog note: pop3-starttls/cnsa: CNSA 1.0 permits RSA at 3072 bits; CNSA 2.0 specifies ML-DSA-87
Catalog: imap-starttls pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: imap-starttls/cnsa: CNSA 1.0 permits RSA at 3072 bits; CNSA 2.0 specifies ML-DSA-87
Catalog: jwks-file pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: jwks-file/cnsa: CNSA 1.0 permits RSA at 3072 bits; CNSA 2.0 specifies ML-DSA-87
Catalog: smtp-starttls pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: smtp-starttls/cnsa: CNSA 1.0 permits RSA at 3072 bits; CNSA 2.0 specifies ML-DSA-87
Catalog: x509-file pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: x509-file/cnsa: CNSA 1.0 permits RSA at 3072 bits; CNSA 2.0 specifies ML-DSA-87

The leaf uses RSA with at least 3072 bits. Pragmatic: pass (cnsa-1.0); CNSA: warn (cnsa-1.0). Action: retain as an interim key and plan post-quantum certificate support.

### tls.certificate.key_p384
Catalog: tls pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: ldap-starttls pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: pgsql-tls pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: mysql-tls pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: pop3-starttls pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: tls/cnsa: CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-DSA-87
Catalog note: ldap-starttls/cnsa: CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-DSA-87
Catalog note: pgsql-tls/cnsa: CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-DSA-87
Catalog note: mysql-tls/cnsa: CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-DSA-87
Catalog note: pop3-starttls/cnsa: CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-DSA-87
Catalog: imap-starttls pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: imap-starttls/cnsa: CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-DSA-87
Catalog: jwks-file pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: jwks-file/cnsa: CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-DSA-87
Catalog: smtp-starttls pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: smtp-starttls/cnsa: CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-DSA-87
Catalog: x509-file pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: x509-file/cnsa: CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-DSA-87

The leaf uses ECDSA P-384. Pragmatic: pass (cnsa-1.0); CNSA: warn (cnsa-1.0). Action: retain as an interim key and plan post-quantum certificate support.

### tls.certificate.key_p521
Catalog: tls pragmatic=pass@advisory-1; cnsa=warn@advisory-1
Catalog: ldap-starttls pragmatic=pass@advisory-1; cnsa=warn@advisory-1
Catalog: pgsql-tls pragmatic=pass@advisory-1; cnsa=warn@advisory-1
Catalog: mysql-tls pragmatic=pass@advisory-1; cnsa=warn@advisory-1
Catalog: pop3-starttls pragmatic=pass@advisory-1; cnsa=warn@advisory-1
Catalog note: tls/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog note: ldap-starttls/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog note: pgsql-tls/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog note: mysql-tls/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog note: pop3-starttls/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog: imap-starttls pragmatic=pass@advisory-1; cnsa=warn@advisory-1
Catalog note: imap-starttls/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog: jwks-file pragmatic=pass@advisory-1; cnsa=warn@advisory-1
Catalog note: jwks-file/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog: smtp-starttls pragmatic=pass@advisory-1; cnsa=warn@advisory-1
Catalog note: smtp-starttls/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only
Catalog: x509-file pragmatic=pass@advisory-1; cnsa=warn@advisory-1
Catalog note: x509-file/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only

The leaf uses ECDSA P-521. Pragmatic: pass (advisory-1); CNSA: warn (advisory-1). Action: follow the selected profile's migration path.

### tls.certificate.key_p256
Catalog: tls pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog: ldap-starttls pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog: pgsql-tls pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog: mysql-tls pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog: pop3-starttls pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: tls/cnsa: PP-26-4956 action 1 flags curves other than P-384/P-521, including P-256
Catalog note: ldap-starttls/cnsa: PP-26-4956 action 1 flags curves other than P-384/P-521, including P-256
Catalog note: pgsql-tls/cnsa: PP-26-4956 action 1 flags curves other than P-384/P-521, including P-256
Catalog note: mysql-tls/cnsa: PP-26-4956 action 1 flags curves other than P-384/P-521, including P-256
Catalog note: pop3-starttls/cnsa: PP-26-4956 action 1 flags curves other than P-384/P-521, including P-256
Catalog: imap-starttls pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: imap-starttls/cnsa: PP-26-4956 action 1 flags curves other than P-384/P-521, including P-256
Catalog: jwks-file pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: jwks-file/cnsa: PP-26-4956 action 1 flags curves other than P-384/P-521, including P-256
Catalog: smtp-starttls pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: smtp-starttls/cnsa: PP-26-4956 action 1 flags curves other than P-384/P-521, including P-256
Catalog: x509-file pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: x509-file/cnsa: PP-26-4956 action 1 flags curves other than P-384/P-521, including P-256

The leaf uses ECDSA P-256. Pragmatic: warn (advisory-1); CNSA: fail (advisory-1). Action: replace it with a profile-approved certificate key.

### tls.certificate.key_other_ecdsa
Catalog: tls pragmatic=fail@advisory-1; cnsa=fail@advisory-1
Catalog: ldap-starttls pragmatic=fail@advisory-1; cnsa=fail@advisory-1
Catalog: pgsql-tls pragmatic=fail@advisory-1; cnsa=fail@advisory-1
Catalog: mysql-tls pragmatic=fail@advisory-1; cnsa=fail@advisory-1
Catalog: pop3-starttls pragmatic=fail@advisory-1; cnsa=fail@advisory-1
Catalog: imap-starttls pragmatic=fail@advisory-1; cnsa=fail@advisory-1
Catalog: jwks-file pragmatic=fail@advisory-1; cnsa=fail@advisory-1
Catalog: smtp-starttls pragmatic=fail@advisory-1; cnsa=fail@advisory-1
Catalog: x509-file pragmatic=fail@advisory-1; cnsa=fail@advisory-1

The leaf uses ECDSA on a curve other than P-256, P-384, or P-521. Pragmatic: fail (advisory-1); CNSA: fail (advisory-1). Action: replace it with a supported profile-approved key.

### tls.certificate.key_ed25519
Catalog: tls pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog: ldap-starttls pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog: pgsql-tls pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog: mysql-tls pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog: pop3-starttls pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: tls/cnsa: PP-26-4956 action 1 flags EdDSA, including Ed25519
Catalog note: ldap-starttls/cnsa: PP-26-4956 action 1 flags EdDSA, including Ed25519
Catalog note: pgsql-tls/cnsa: PP-26-4956 action 1 flags EdDSA, including Ed25519
Catalog note: mysql-tls/cnsa: PP-26-4956 action 1 flags EdDSA, including Ed25519
Catalog note: pop3-starttls/cnsa: PP-26-4956 action 1 flags EdDSA, including Ed25519
Catalog: imap-starttls pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: imap-starttls/cnsa: PP-26-4956 action 1 flags EdDSA, including Ed25519
Catalog: jwks-file pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: jwks-file/cnsa: PP-26-4956 action 1 flags EdDSA, including Ed25519
Catalog: smtp-starttls pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: smtp-starttls/cnsa: PP-26-4956 action 1 flags EdDSA, including Ed25519
Catalog: x509-file pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: x509-file/cnsa: PP-26-4956 action 1 flags EdDSA, including Ed25519

The leaf uses Ed25519. Pragmatic: warn (advisory-1); CNSA: fail (advisory-1). Action: deploy a supported post-quantum signing certificate where required.

### tls.certificate.key_rsa_2048_to_3071
Catalog: tls pragmatic=warn@advisory-3; cnsa=fail@cnsa-1.0
Catalog: ldap-starttls pragmatic=warn@advisory-3; cnsa=fail@cnsa-1.0
Catalog: pgsql-tls pragmatic=warn@advisory-3; cnsa=fail@cnsa-1.0
Catalog: mysql-tls pragmatic=warn@advisory-3; cnsa=fail@cnsa-1.0
Catalog: pop3-starttls pragmatic=warn@advisory-3; cnsa=fail@cnsa-1.0
Catalog note: tls/cnsa: CNSA 1.0 specifies a 3072-bit RSA minimum; this key is smaller
Catalog note: ldap-starttls/cnsa: CNSA 1.0 specifies a 3072-bit RSA minimum; this key is smaller
Catalog note: pgsql-tls/cnsa: CNSA 1.0 specifies a 3072-bit RSA minimum; this key is smaller
Catalog note: mysql-tls/cnsa: CNSA 1.0 specifies a 3072-bit RSA minimum; this key is smaller
Catalog note: pop3-starttls/cnsa: CNSA 1.0 specifies a 3072-bit RSA minimum; this key is smaller
Catalog: imap-starttls pragmatic=warn@advisory-3; cnsa=fail@cnsa-1.0
Catalog note: imap-starttls/cnsa: CNSA 1.0 specifies a 3072-bit RSA minimum; this key is smaller
Catalog: jwks-file pragmatic=warn@advisory-3; cnsa=fail@cnsa-1.0
Catalog note: jwks-file/cnsa: CNSA 1.0 specifies a 3072-bit RSA minimum; this key is smaller
Catalog: smtp-starttls pragmatic=warn@advisory-3; cnsa=fail@cnsa-1.0
Catalog note: smtp-starttls/cnsa: CNSA 1.0 specifies a 3072-bit RSA minimum; this key is smaller
Catalog: x509-file pragmatic=warn@advisory-3; cnsa=fail@cnsa-1.0
Catalog note: x509-file/cnsa: CNSA 1.0 specifies a 3072-bit RSA minimum; this key is smaller

The leaf uses RSA from 2048 through 3071 bits. Pragmatic: warn (advisory-3); CNSA: fail (cnsa-1.0). Action: rotate to at least RSA-3072 for the CNSA 1.0 interim path or to a post-quantum key.

### tls.certificate.key_rsa_below_2048
Catalog: tls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: ldap-starttls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: pgsql-tls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: mysql-tls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: pop3-starttls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: imap-starttls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: jwks-file pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: smtp-starttls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: x509-file pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0

The leaf uses RSA below 2048 bits. Pragmatic: fail (local-policy); CNSA: fail (cnsa-1.0). Action: replace it with a supported stronger key.

### tls.certificate.key_dsa
Catalog: tls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: ldap-starttls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: pgsql-tls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: mysql-tls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: pop3-starttls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: imap-starttls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: jwks-file pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: smtp-starttls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: x509-file pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0

The leaf uses DSA. Pragmatic: fail (local-policy); CNSA: fail (cnsa-1.0). Action: replace the DSA certificate.

### tls.certificate.signature_sha1
Catalog: tls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: ldap-starttls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: pgsql-tls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: mysql-tls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: pop3-starttls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: imap-starttls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: jwks-file pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: smtp-starttls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: x509-file pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0

The leaf certificate signature uses SHA-1. Pragmatic: fail (local-policy); CNSA: fail (cnsa-1.0). Action: reissue the certificate with a supported signature algorithm.

### tls.certificate.signature_md5
Catalog: tls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: ldap-starttls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: pgsql-tls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: mysql-tls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: pop3-starttls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: imap-starttls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: jwks-file pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: smtp-starttls pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: x509-file pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0

The leaf certificate signature uses MD5. Pragmatic: fail (local-policy); CNSA: fail (cnsa-1.0). Action: reissue the certificate with a supported signature algorithm.

### tls.certificate.chain_below_leaf
Catalog: tls pragmatic=info@none; cnsa=info@none
Catalog: ldap-starttls pragmatic=info@none; cnsa=info@none
Catalog: pgsql-tls pragmatic=info@none; cnsa=info@none
Catalog: mysql-tls pragmatic=info@none; cnsa=info@none
Catalog: pop3-starttls pragmatic=info@none; cnsa=info@none
Catalog: imap-starttls pragmatic=info@none; cnsa=info@none
Catalog: jwks-file pragmatic=info@none; cnsa=info@none
Catalog: smtp-starttls pragmatic=info@none; cnsa=info@none
Catalog: x509-file pragmatic=info@none; cnsa=info@none

At least one recorded chain key ranks below the leaf key under the local comparison. Pragmatic: info (no anchor); CNSA: info (no anchor). Action: review the reported chain keys and replace weaker certificates where required.

## References

[NSA advisory PP-26-4956](https://github.com/hmillerbakewell/pqc-immediate-actions-check/blob/main/pqc-immediate-actions-check/references/advisory.pdf); [MySQL 9.7 server system variables](https://dev.mysql.com/doc/refman/9.7/en/server-system-variables.html); [OpenLDAP 2.6 Administrator's Guide](https://www.openldap.org/doc/admin26/guide.html); [slapd-config(5)](https://man7.org/linux/man-pages/man5/slapd-config.5.html); [PostgreSQL SSL settings](https://www.postgresql.org/docs/current/runtime-config-connection.html); [RFC 8603 CNSA Suite certificate profile](https://www.rfc-editor.org/rfc/rfc8603); [RFC 2595](https://www.rfc-editor.org/rfc/rfc2595); [RFC 4511](https://www.rfc-editor.org/rfc/rfc4511); [RFC 4513](https://www.rfc-editor.org/rfc/rfc4513); [Caddy TLS directive source](https://github.com/caddyserver/website/blob/master/src/docs/markdown/caddyfile/directives/tls.md); [nginx SSL module source](https://github.com/nginx/nginx/blob/master/src/http/modules/ngx_http_ssl_module.c); [HAProxy configuration manual](https://github.com/haproxy/haproxy/blob/master/doc/configuration.txt); [Postfix TLS documentation source](https://github.com/vdukhovni/postfix/tree/master/README_FILES); [Dovecot source](https://github.com/dovecot/core/tree/main/doc); [Stalwart certificate documentation source](https://www.stalwartlabs/website/tree/main/src/content/docs).
