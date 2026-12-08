# tlsconf.protocols: TLS protocol versions in server configuration
Tool: nginx-config, apache-config, haproxy-config, openssl-cnf, postfix-config, openvpn-config, dovecot-config | Advisory actions: 1, 2, 5

## What it checks

The audit grades configured TLS groups, protocol versions and finite-field DH parameter sizes from host-side files. It reports reason codes and directive names only; directive values and certificate paths never enter findings. Referenced certificates are handled by the existing `x509-file` audit.

## How it checks it

Every primary file and include is opened through the audited path helpers beneath the tool roots. One budget covers each config tree: 1 MiB total bytes, 128 files, include depth 4, block depth 64, 10,000 lines, 10,000 directives, 10,000 NGINX structural statements, 4,096 include/glob operations, 10,000 aggregate glob directory/entry operations and 64 KiB per line. Invalid UTF-8, NUL, byte/line/directive/statement limits or an incomplete include withhold grades. Includes are resolved through `GlobUnderRoots`; no shell or external configuration command runs. One enclosing pair of double quotes is accepted only for path-valued tokens with no inner quote, backslash, `$` or `%{`; quoted TLS grades, other escaped tokens and variables fail closed. Apache, HAProxy and OpenSSL trailing-backslash lines join as non-plain; relevant grade, activation, structure or include statements fail closed, non-grading lines are ignored. NGINX backslash-newline is not a continuation; fail closed only when the joined first keyword could affect TLS. Repeated OpenSSL section names or activation-chain keys, unsupported include-glob characters (`[`, `]`, `{`, `}`, `!`) and Apache include globs matching directories fail closed with verdict `error`. OpenSSL compact `.include=path` and `.include = path` forms expand under the same budget. NGINX ignores directory-only include-glob matches. Unusual syntax remains a scope limit; no grammar emulation. A partial tree emits no grades.

TLS grade values must use the plain subset; quoted, escaped or variable grade values and non-SSL conditional branches emit `tlsconf.value_unresolved` and target verdict `error`. The path-only double-quote allowance is described above. Positive Apache SSL `IfModule` wrappers are treated as active.

Only TLS-serving contexts are graded: NGINX `server` blocks with their own `listen ... ssl`, `listen ... quic` or inherited legacy `ssl on`; Apache main-server or `<VirtualHost>` contexts with effective `SSLEngine on`; and HAProxy binds with `ssl`. Placeholder TLS activation marks the context TLS-enabled and withholds every dimension. Plain HTTP contexts are counted in `contextsSkippedNonTLS`. A parsed tree with no TLS-serving context is unchecked only when the full tree is complete. NGINX and Apache settings inherit from the nearest enclosing block; sibling contexts never inherit from each other, and NGINX `http`, `stream` and `mail` chains stay separate. Includes are spliced at their tree position. NGINX `ssl_conf_command` and Apache `SSLOpenSSLConfCmd` apply after native directives; NGINX command lists replace inherited lists, while Apache main-server commands append before vhost commands. Each TLS context is graded independently; one worst row per dimension is emitted for the active profile. Equal outcomes use catalog reason declaration order; identical effective values collapse. If any TLS context has an unresolved grade dimension, the target verdict is `error`. Evidence reports `contextsGraded`, `contextsWithheld` and `contextsSkippedNonTLS` counts.
| Software | Documented default | Source/version and parser handling |
|---|---|---|
| NGINX | The oldest supported basis is 1.23.4; upstream defaults include TLSv1, TLSv1.1, TLSv1.2 and TLSv1.3 when supported. Later releases differ. | [NGINX SSL module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html). Parser does not identify installed NGINX version; emits `default_assumed` with the oldest-supported basis. |
| Apache HTTP Server | Relative `SSLProtocol` expressions begin with the documented default set, `all -SSLv3`; that set includes TLSv1 and TLSv1.1 where the linked OpenSSL build supports them. | [mod_ssl 2.4](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html). Relative expressions record `apache_build_dependent`; installed Apache/OpenSSL versions are not detected. |
| HAProxy | TLSv1.2 for `ssl-min-ver` in HAProxy 3.2.28 | [Configuration Manual 3.2.28](https://docs.haproxy.org/3.2/configuration.html). Parser does not identify installed version; emits `default_assumed` only. |
| OpenSSL | Not verified; effective defaults may come from library build and system policy | [OpenSSL config 3.0](https://docs.openssl.org/3.0/man5/config/). No active linked `system_default` section emits `default_assumed` with `system-default` scope. |
| Postfix | TLSv1.0 minimum effective default for `smtpd_tls_protocols`, `smtpd_tls_mandatory_protocols`, `smtp_tls_protocols` and `smtp_tls_mandatory_protocols`. Postfix 3.6+ spells it `>=TLSv1`; earlier 3.x uses SSLv2/SSLv3 exclusions. | [Postfix `postconf(5)`](https://www.postfix.org/postconf.5.html) and [TLS_README](https://www.postfix.org/TLS_README.html). Basis `postfix_3x_effective_tls1_minimum`; no local `postconf -d` query. |
| OpenVPN | TLS 1.2 minimum from OpenVPN 2.6.0 (`tls-version-min`); TLS 1.0 before that. | [OpenVPN 2.6 manual, `--tls-version-min`](https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/): "default in 2.6.0 and later is 1.2". Version basis `openvpn_2_6_min_tls12`; installed OpenVPN is not detected. `tls-version-min 1.3 or-highest` is withheld (`value_unresolved`): the manual says "If or-highest is specified and version is not recognized, we will only accept the highest TLS version supported by the local SSL implementation", so on a library whose maximum is TLS 1.2 the floor silently becomes 1.2. `or-highest` after 1.2 or lower is graded as that floor. |
| Dovecot | TLSv1.2 since 2.3.15; TLSv1 before 2.3.15. Dovecot 2.4 default TLSv1.2. | [Dovecot 2.3 Core Settings](https://doc.dovecot.org/2.3/settings/core/) and [Dovecot 2.4 All Settings](https://doc.dovecot.org/2.4.2/core/summaries/settings). The installed `dovecot-core` (dpkg) or `dovecot` (pacman) version selects the basis: 2.3.15 or later and 2.4 record `dovecot_2_3_15_and_2_4_tls12`, an older release records `dovecot_pre_2_3_15_tls1`, and an unknown or unparseable version records `dovecot_unknown_version_tls1` (TLSv1 assumed). The row stays `default_assumed` in every case. |

`default_assumed` evidence names its basis: `nginx_1_23_4_oldest_supported`, `apache_build_dependent`, `haproxy_3_2_min_tls12`, `openssl_no_system_default`, `postfix_3x_effective_tls1_minimum`, `openvpn_2_6_min_tls12`, `dovecot_2_3_15_and_2_4_tls12`, `dovecot_pre_2_3_15_tls1` or `dovecot_unknown_version_tls1`. No installed NGINX, Apache, HAProxy, OpenSSL or OpenVPN version is detected; the Postfix release is read from the dpkg or pacman database only to decide the group basis (see the groups check), and the Dovecot release only to name the protocol-default basis.

Postfix protocol lists use the Postfix syntax: tokens separated by commas, spaces or colons, `>=` and `<=` bounds, and `!` exclusions. The effective minimum is the lowest enabled version, so `TLSv1.3, TLSv1` enables TLS 1.0. Each smtpd service reads exactly one list: `smtpd_tls_mandatory_protocols` when TLS is enforced (`smtpd_tls_security_level = encrypt`, `smtpd_tls_wrappermode = yes`, or no level and `smtpd_enforce_tls = yes`), and `smtpd_tls_protocols` when it is opportunistic (`may`, or no level and `smtpd_use_tls = yes`). A service with neither has no TLS context. The smtp client reads `smtp_tls_protocols` at level `may` and `smtp_tls_mandatory_protocols` at `encrypt`, `verify`, `secure`, `fingerprint` and `dane`. TLS 1.2 on the opportunistic smtpd list is `tlsconf.protocols.tls12_opportunistic` (info); TLS 1.2 on the mandatory smtpd list or on a client list is `tlsconf.protocols.tls12_allowed` like every other tool.

HAProxy bind-level protocol options replace global minimum and maximum settings; bind-level protocol-disable options combine with the effective range. A bind using `crt-list` has unresolved protocol and group settings because per-entry TLS options are not expanded. NGINX and Apache `Protocol` commands are reduced to their lowest enabled TLS version.

## Why it matters

The groups determine whether post-quantum hybrid key establishment is configured; protocol floors determine whether legacy TLS remains enabled; static finite-field DH below 3072 bits does not meet the CNSA 1.0 minimum. The audit does not claim effective runtime settings when package versions or external configuration sources are unknown.

## What to do
### nginx

Set a hybrid group and TLS 1.3 where supported. Review the vendor documentation for the installed release before changing defaults.

```nginx
server {
    listen 443 ssl;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve x25519mlkem768:secp384r1;
}
```
### Apache HTTP Server

Set a hybrid group and TLS 1.3 where supported. Review the vendor documentation for the installed release before changing defaults.

```apache
<VirtualHost *:443>
    SSLEngine on
    SSLProtocol -all +TLSv1.3
    SSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1
</VirtualHost>
```
### HAProxy

Set a hybrid group and TLS 1.3 where supported. Review the vendor documentation for the installed release before changing defaults.

```haproxy
frontend tls
    bind :443 ssl crt /path/to/cert.pem curves X25519MLKEM768:secp384r1 ssl-min-ver TLSv1.3
```
### OpenSSL

Set a hybrid group and TLS 1.3 where supported. Review the vendor documentation for the installed release before changing defaults.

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

Allow TLS 1.2 for opportunistic SMTP; require TLS 1.3 on services where policy requires mandatory encryption, such as a submission service set to `encrypt` in `master.cf`.

```ini
smtpd_tls_protocols = >=TLSv1.2
smtpd_tls_mandatory_protocols = >=TLSv1.3
smtp_tls_protocols = >=TLSv1.3
smtp_tls_mandatory_protocols = >=TLSv1.3
```

### OpenVPN

Set an explicit floor; OpenVPN 2.6 and later defaults to TLS 1.2, earlier releases to TLS 1.0. Use `tls-version-min 1.3` once every client supports it.

```text
tls-version-min 1.3
```

### Dovecot

Set TLS 1.3 minimum where all clients support it; keep SSL enabled for services that accept TLS.

```conf
ssl = yes
ssl_min_protocol = TLSv1.3
```

## Results

### tlsconf.protocols.tls13_only

TLS 1.3 is the only configured protocol.
Catalog: nginx-config pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: apache-config pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: haproxy-config pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: openssl-cnf pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: postfix-config pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: openvpn-config pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: dovecot-config pragmatic=pass@advisory-2; cnsa=pass@advisory-2

### tlsconf.protocols.tls12_allowed

TLS 1.2 is enabled.
Catalog: nginx-config pragmatic=warn@advisory-2; cnsa=warn@cnsa-1.0
Catalog: apache-config pragmatic=warn@advisory-2; cnsa=warn@cnsa-1.0
Catalog: haproxy-config pragmatic=warn@advisory-2; cnsa=warn@cnsa-1.0
Catalog: openssl-cnf pragmatic=warn@advisory-2; cnsa=warn@cnsa-1.0
Catalog: postfix-config pragmatic=warn@advisory-2; cnsa=warn@cnsa-1.0
Catalog: openvpn-config pragmatic=warn@advisory-2; cnsa=warn@cnsa-1.0
Catalog: dovecot-config pragmatic=warn@advisory-2; cnsa=warn@cnsa-1.0

### tlsconf.protocols.tls12_opportunistic

TLS 1.2 is enabled for opportunistic server TLS (Postfix `smtpd_tls_protocols` at level `may`).
Catalog: postfix-config pragmatic=info@local-policy; cnsa=info@local-policy

### tlsconf.protocols.tls11_or_lower_allowed

TLS 1.1 or older is enabled.
Catalog: nginx-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: apache-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: haproxy-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: openssl-cnf pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: postfix-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: openvpn-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: dovecot-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2

### tlsconf.protocols.default_assumed

No explicit protocol setting was found; the effective default is not resolved to an installed package build.
Catalog: nginx-config pragmatic=info@advisory-5; cnsa=info@advisory-5
Catalog: apache-config pragmatic=info@advisory-5; cnsa=info@advisory-5
Catalog: haproxy-config pragmatic=info@advisory-5; cnsa=info@advisory-5
Catalog: openssl-cnf pragmatic=info@advisory-5; cnsa=info@advisory-5
Catalog: postfix-config pragmatic=info@advisory-5; cnsa=info@advisory-5
Catalog: openvpn-config pragmatic=info@advisory-5; cnsa=info@advisory-5
Catalog: dovecot-config pragmatic=info@advisory-5; cnsa=info@advisory-5

## References

[NGINX ngx_http_ssl_module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html) (current documentation; 1.23.4–1.27.2 defaults include TLSv1 and TLSv1.1; 1.27.3+ defaults TLSv1.2 and TLSv1.3); [Apache mod_ssl 2.4](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html); [HAProxy 3.2.28 Configuration Manual](https://docs.haproxy.org/3.2/configuration.html) (`ssl-min-ver` default TLSv1.2); [OpenSSL 3.0 config](https://docs.openssl.org/3.0/man5/config/) and [SSL_CONF_cmd](https://docs.openssl.org/3.0/man3/SSL_CONF_cmd/). [OpenVPN 2.6 reference manual](https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/).
[Dovecot 2.3 Core Settings](https://doc.dovecot.org/2.3/settings/core/), [Dovecot 2.3.15 upgrade notes](https://doc.dovecot.org/2.3/installation_guide/upgrading/from-2.3-to-2.3.x/), [Dovecot 2.4 All Settings](https://doc.dovecot.org/2.4.2/core/summaries/settings).
