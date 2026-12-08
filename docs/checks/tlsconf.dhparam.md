# tlsconf.dhparam: Finite-field DH parameters in server configuration
Tool: nginx-config, apache-config, haproxy-config, openssl-cnf, postfix-config, openvpn-config, dovecot-config | Advisory actions: 2

## What it checks

The audit grades configured TLS groups, protocol versions and finite-field DH parameter sizes from host-side files. It reports reason codes and directive names only; directive values and certificate paths never enter findings. Referenced certificates are handled by the existing `x509-file` audit.

## How it checks it

Every primary file and include is opened through the audited path helpers beneath the tool roots. One budget covers each config tree: 1 MiB total bytes, 128 files, include depth 4, block depth 64, 10,000 lines, 10,000 directives, 10,000 NGINX structural statements, 4,096 include/glob operations, 10,000 aggregate glob directory/entry operations and 64 KiB per line. Invalid UTF-8, NUL, byte/line/directive/statement limits or an incomplete include withhold grades. Includes are resolved through `GlobUnderRoots`; no shell or external configuration command runs. One enclosing pair of double quotes is accepted only for path-valued tokens with no inner quote, backslash, `$` or `%{`; quoted TLS grades, other escaped tokens and variables fail closed. Apache, HAProxy and OpenSSL trailing-backslash lines join as non-plain; relevant grade, activation, structure or include statements fail closed, non-grading lines are ignored. NGINX backslash-newline is not a continuation; fail closed only when the joined first keyword could affect TLS. Repeated OpenSSL section names or activation-chain keys, unsupported include-glob characters (`[`, `]`, `{`, `}`, `!`) and Apache include globs matching directories fail closed with verdict `error`. OpenSSL compact `.include=path` and `.include = path` forms expand under the same budget. NGINX ignores directory-only include-glob matches. Unusual syntax remains a scope limit; no grammar emulation. A partial tree emits no grades.

TLS grade values must use the plain subset; quoted, escaped or variable grade values and non-SSL conditional branches emit `tlsconf.value_unresolved` and target verdict `error`. The path-only double-quote allowance is described above. Positive Apache SSL `IfModule` wrappers are treated as active.

Only TLS-serving contexts are graded. NGINX and Apache settings inherit from the nearest enclosing block; sibling contexts never inherit from each other, and NGINX `http`, `stream` and `mail` chains stay separate. Includes are evaluated at their tree position, and relative DH paths are resolved where declared before inheritance. Each context is graded independently; one worst row per dimension is emitted for the active profile. Equal outcomes use catalog reason declaration order; identical effective values collapse. If one context is unresolved, a worse resolvable row remains; an all-pass set with an unknown context emits no pass. Evidence reports `contextsGraded`, `contextsWithheld` and `contextsSkippedNonTLS` counts.

## Why it matters

The groups determine whether post-quantum hybrid key establishment is configured; protocol floors determine whether legacy TLS remains enabled; static finite-field DH below 3072 bits does not meet the CNSA 1.0 minimum. The audit does not claim effective runtime settings when package versions or external configuration sources are unknown.

## What to do
### nginx

Prefer ECDHE or hybrid TLS groups and omit `ssl_dhparam` when static finite-field DH is not required. If static DH is required, configure parameters of at least 3072 bits. TLS groups such as `ffdhe3072` are named groups and do not replace a configured DH parameter file.

```nginx
server {
    listen 443 ssl;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve x25519mlkem768:secp384r1;
    # Add only when static finite-field DH is required.
    # ssl_dhparam /etc/nginx/dhparams.pem;
}
```
### Apache HTTP Server

Prefer ECDHE or hybrid TLS groups. Remove `SSLOpenSSLConfCmd DHParameters` when static finite-field DH is not required; otherwise point it at parameters of at least 3072 bits.

```apache
<VirtualHost *:443>
    SSLEngine on
    SSLProtocol -all +TLSv1.3
    SSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1
    # Add only when static finite-field DH is required.
    # SSLOpenSSLConfCmd DHParameters /etc/httpd/dhparams.pem
</VirtualHost>
```
### HAProxy

Prefer ECDHE or hybrid TLS groups. Remove `ssl-dh-param-file` when static finite-field DH is not required; otherwise use a parameter file of at least 3072 bits.

```haproxy
frontend tls
    bind :443 ssl crt /path/to/cert.pem curves X25519MLKEM768:secp384r1 ssl-min-ver TLSv1.3
    # Add only when static finite-field DH is required.
    # ssl-dh-param-file /path/to/dhparams.pem
```
### OpenSSL

Prefer ECDHE or hybrid TLS groups. Remove `DHParameters` when static finite-field DH is not required; otherwise generate parameters of at least 3072 bits, for example with `openssl dhparam -out dhparams.pem 3072`.

```ini
openssl_conf = init

[init]
ssl_conf = tls

[tls]
system_default = tls_default

[tls_default]
MinProtocol = TLSv1.2
Groups = X25519MLKEM768:secp384r1
```
### Postfix

Prefer ECDHE or hybrid TLS groups. Leave `smtpd_tls_dh1024_param_file` unset when static finite-field DH is not required; otherwise use parameters of at least 3072 bits. Postfix reads no DH file when the parameter is unset, empty, `none` or `auto` (the 3.7+ OpenSSL 3 spelling for built-in groups); only an explicit file path is read. Postfix 3.8 and later negotiate finite-field groups from `tls_ffdhe_auto_groups`, which the groups check grades.

```ini
tls_eecdh_auto_curves = X25519MLKEM768:secp384r1
tls_ffdhe_auto_groups =
# Add only when static finite-field DH is required.
# smtpd_tls_dh1024_param_file = /etc/postfix/dhparams.pem
```

### Dovecot

Prefer ECDHE or hybrid TLS groups. Leave the DH file unset when static finite-field DH is not required; otherwise use at least 3072 bits. Dovecot 2.3 uses `ssl_dh`; Dovecot 2.4 uses `ssl_server_dh_file`.

```conf
ssl = yes
ssl_curve_list = X25519MLKEM768:secp384r1
# Dovecot 2.3, only when static DH is required:
# ssl_dh = </etc/dovecot/dhparams.pem
# Dovecot 2.4, only when static DH is required:
# ssl_server_dh_file = /etc/dovecot/dhparams.pem
```

### OpenVPN

Disable static finite-field DH and rely on ECDH or a hybrid group. If a `dh` file is required, use parameters of at least 3072 bits (`openssl dhparam -out dh3072.pem 3072`). An inline `<dh>` block is not sized and withholds the dimension.

```text
dh none
# Add only when static finite-field DH is required.
# dh dh3072.pem
```

## Results

### tlsconf.dhparam.below_3072

Configured finite-field DH parameters are smaller than 3072 bits.
Catalog: nginx-config pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: apache-config pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: haproxy-config pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: openssl-cnf pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: postfix-config pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: openvpn-config pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: dovecot-config pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0

### tlsconf.dhparam.3072_or_more

Configured finite-field DH parameters are at least 3072 bits.
Catalog: nginx-config pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: apache-config pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: haproxy-config pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: openssl-cnf pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: postfix-config pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: openvpn-config pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: dovecot-config pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: dovecot-config/cnsa: CNSA 1.0 specifies 3072-bit finite-field DH; transition to post-quantum key establishment remains necessary
Catalog note: postfix-config/cnsa: CNSA 1.0 specifies 3072-bit finite-field DH; transition to post-quantum key establishment remains necessary
Catalog note: nginx-config/cnsa: CNSA 1.0 specifies 3072-bit finite-field DH; transition to post-quantum key establishment remains necessary
Catalog note: apache-config/cnsa: CNSA 1.0 specifies 3072-bit finite-field DH; transition to post-quantum key establishment remains necessary
Catalog note: haproxy-config/cnsa: CNSA 1.0 specifies 3072-bit finite-field DH; transition to post-quantum key establishment remains necessary
Catalog note: openssl-cnf/cnsa: CNSA 1.0 specifies 3072-bit finite-field DH; transition to post-quantum key establishment remains necessary
Catalog note: openvpn-config/cnsa: CNSA 1.0 specifies 3072-bit finite-field DH; transition to post-quantum key establishment remains necessary

## References

[NGINX ngx_http_ssl_module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html); [Apache mod_ssl 2.4](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html); [HAProxy 3.2.28 Configuration Manual](https://docs.haproxy.org/3.2/configuration.html); [OpenSSL 3.0 config](https://docs.openssl.org/3.0/man5/config/). [OpenVPN 2.6 reference manual](https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/).
[Dovecot 2.3 Core Settings](https://doc.dovecot.org/2.3/settings/core/) and [Dovecot 2.4 All Settings](https://doc.dovecot.org/2.4.2/core/summaries/settings).
