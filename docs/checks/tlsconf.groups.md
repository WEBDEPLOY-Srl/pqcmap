# tlsconf.groups: TLS key exchange groups in server configuration
Tool: nginx-config, apache-config, haproxy-config, openssl-cnf, postfix-config, openvpn-config, dovecot-config | Advisory actions: 1, 2, 5

## What it checks

The audit grades configured TLS groups, protocol versions and finite-field DH parameter sizes from host-side files. It reports reason codes and directive names only; directive values and certificate paths never enter findings. Referenced certificates are handled by the existing `x509-file` audit.

## How it checks it

Every primary file and include is opened through the audited path helpers beneath the tool roots. One budget covers each config tree: 1 MiB total bytes, 128 files, include depth 4, block depth 64, 10,000 lines, 10,000 directives, 10,000 NGINX structural statements, 4,096 include/glob operations, 10,000 aggregate glob directory/entry operations and 64 KiB per line. Invalid UTF-8, NUL, byte/line/directive/statement limits or an incomplete include withhold grades. Includes are resolved through `GlobUnderRoots`; no shell or external configuration command runs. One enclosing pair of double quotes is accepted only for path-valued tokens with no inner quote, backslash, `$` or `%{`; quoted TLS grades, other escaped tokens and variables fail closed. Apache, HAProxy and OpenSSL trailing-backslash lines join as non-plain; relevant grade, activation, structure or include statements fail closed, non-grading lines are ignored. NGINX backslash-newline is not a continuation; fail closed only when the joined first keyword could affect TLS. Repeated OpenSSL section names or activation-chain keys, unsupported include-glob characters (`[`, `]`, `{`, `}`, `!`) and Apache include globs matching directories fail closed with verdict `error`. OpenSSL compact `.include=path` and `.include = path` forms expand under the same budget. NGINX ignores directory-only include-glob matches. Unusual syntax remains a scope limit; no grammar emulation. A partial tree emits no grades.

TLS grade values must use the plain subset; quoted, escaped or variable grade values and non-SSL conditional branches emit `tlsconf.value_unresolved` and target verdict `error`. The path-only double-quote allowance is described above. Positive Apache SSL `IfModule` wrappers are treated as active.

Only TLS-serving contexts are graded: NGINX `server` blocks with their own `listen ... ssl`, `listen ... quic` or inherited legacy `ssl on`; Apache main-server or `<VirtualHost>` contexts with effective `SSLEngine on`; and HAProxy binds with `ssl`. Plain HTTP contexts are counted in `contextsSkippedNonTLS`. A parsed tree with no TLS-serving context is unchecked only when the full tree is complete. NGINX and Apache settings inherit from the nearest enclosing block; sibling contexts never inherit from each other, and NGINX `http`, `stream` and `mail` chains stay separate. Includes are evaluated at their tree position. NGINX `ssl_conf_command` and Apache `SSLOpenSSLConfCmd` apply after native directives in the same block. Each TLS context is graded independently; one worst row per dimension is emitted for the active profile. Equal outcomes use catalog reason declaration order; identical effective values collapse. If one context is unresolved, a worse resolvable row remains; an all-pass set with an unknown context emits no pass. Evidence reports `contextsGraded`, `contextsWithheld` and `contextsSkippedNonTLS` counts.

| Software | Documented group default | Source/version and parser handling |
|---|---|---|
| NGINX | `ssl_ecdh_curve auto` | [NGINX SSL module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html), `auto` supported since 1.11.0. Recorded as system default; group members are not guessed. |
| Apache HTTP Server | Not verified | [mod_ssl 2.4](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html). Emits `default_assumed`; group members are not guessed. |
| HAProxy | Delegated to SSL library when no curve list is set; exact list not verified | [Configuration Manual 3.2.28](https://docs.haproxy.org/3.2/configuration.html). Emits `default_assumed`; group members are not guessed. |
| OpenSSL | Depends on system configuration and SSL library | [OpenSSL config 3.0](https://docs.openssl.org/3.0/man5/config/) and [SSL_CONF_cmd](https://docs.openssl.org/3.0/man3/SSL_CONF_cmd/). No active linked `system_default` section emits `default_assumed` with `system-default` scope. |
| OpenVPN | `tls-groups` unset: the 2.6 manual documents `X25519:secp256r1:X448:secp521r1:secp384r1` for OpenSSL 1.1+ and every known curve for mbed TLS; neither contains a hybrid group | [OpenVPN 2.6 manual, `--tls-groups`](https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/). Emits `default_assumed`; the installed OpenVPN and library are not detected. A lone `ecdh-curve` is read as a one-curve list. When `tls-groups` and `ecdh-curve` are both set, which one applies is not evaluated and the groups dimension is withheld. |

Postfix 3.2 and later uses automatic ECDH curve negotiation (`tls_eecdh_auto_curves`); its default candidate list is library-dependent. The parser records absent explicit curves as `default_assumed` and does not guess list members. See [Postfix TLS Forward Secrecy](https://www.postfix.org/FORWARD_SECRECY_README.html) and [postconf(5)](https://www.postfix.org/postconf.5.html).

Postfix 3.8 and later with OpenSSL 3 also negotiates finite-field groups from `tls_ffdhe_auto_groups`, whose documented default enables the RFC 7919 groups ffdhe2048 and ffdhe3072. When curves are listed explicitly, the group set is the curve list plus `tls_ffdhe_auto_groups`: absent means the default two groups, a list adds those groups, and an explicitly empty value (`tls_ffdhe_auto_groups =`) adds none. A hybrid list that leaves the default in place therefore also contains ffdhe2048, which is `hybrid_with_weak`. An empty `tls_eecdh_auto_curves` hands the choice to the OpenSSL configuration, which is not read, and stays `default_assumed`. `smtpd_tls_eecdh_grade = strong` or `ultra` replaces the auto curves with one fixed classical curve (`no_hybrid_listed`).

Hybrid names in `tls_eecdh_auto_curves` are graded only with positive evidence of both Postfix 3.8 or later and a linked OpenSSL 3.5 or later. Otherwise the group dimension is withheld as `tlsconf.value_unresolved` and the verdict is `error`, never a pass; the error names the missing evidence (`postfix release unknown`, `postfix release older than 3.8`, `openssl release unknown`, `openssl release older than 3.5`). The releases come from the dpkg or pacman database only (`postfix`, and `libssl3t64`, `libssl3` or `openssl`); on RPM-based hosts they are unknown. `compatibility_level` is not release evidence and is not used. The `tls_ffdhe_auto_groups` default joins the group set only when that evidence is present. Classical-only lists are graded whatever the releases. Verify with `postconf -d mail_version` and `postconf tls_eecdh_auto_curves tls_ffdhe_auto_groups`.

Dovecot uses the SSL library default curve list unless `ssl_curve_list` is set. Parser records `default_assumed`; group members are not guessed. See [Dovecot 2.3 Core Settings](https://doc.dovecot.org/2.3/settings/core/) and [Dovecot 2.4 SSL](https://doc.dovecot.org/2.4.2/core/config/ssl.html).

The group parser accepts OpenSSL 3.5 and 4.x TLS group names and aliases, including ML-KEM hybrids and pure ML-KEM groups, P-521, TLS 1.3 brainpool names, X448 and FFDHE-2048 through FFDHE-8192. It also recognizes the RHEL crypto-policy spellings for DEFAULT, FUTURE and FIPS groups. An unrecognized name stays `unknown_name`; the audit does not guess.

HAProxy bind-level `curves` replace the global `ssl-default-bind-curves` list. A bind using `crt-list` has unresolved protocol and group settings because per-entry TLS options are not expanded.

[OpenSSL 3.5 SSL_CONF_cmd](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/), [OpenSSL current SSL_CONF_cmd](https://docs.openssl.org/master/man3/SSL_CONF_cmd/), [IANA TLS Supported Groups](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8), [RHEL crypto-policies DEFAULT](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/master/policies/DEFAULT.pol), [FUTURE](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/master/policies/FUTURE.pol), [FIPS](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/master/policies/FIPS.pol).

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

Set a hybrid curve list. Keep opportunistic TLS interoperable; set mandatory TLS floors explicitly for services that require encryption.

```ini
smtpd_tls_protocols = >=TLSv1.2
smtpd_tls_mandatory_protocols = >=TLSv1.3
tls_eecdh_auto_curves = X25519MLKEM768:secp384r1
tls_ffdhe_auto_groups =
```

### OpenVPN

Set an explicit group list that starts with a hybrid group (OpenVPN 2.6 with OpenSSL 3.5 or later) and keep a P-384 fallback. `tls-groups` governs both signatures and the TLS 1.3 key exchange; an improper list disables TLS 1.3.

```text
tls-version-min 1.3
tls-groups X25519MLKEM768:secp384r1
```

### Dovecot

Set a hybrid curve list and TLS 1.3 minimum. Keep `ssl` enabled for any listener that should accept TLS.

```conf
ssl = yes
ssl_min_protocol = TLSv1.3
ssl_curve_list = X25519MLKEM768:secp384r1
```

## Results

### tlsconf.groups.hybrid_cnsa_listed

A CNSA 2.0 hybrid group is configured.
Catalog: nginx-config pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: apache-config pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: haproxy-config pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: openssl-cnf pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: postfix-config pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: openvpn-config pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: dovecot-config pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0

### tlsconf.groups.hybrid_p384_only

A hybrid group is configured with no classical group weaker than P-384. A hybrid-only list also satisfies this row.
Catalog: nginx-config pragmatic=pass@advisory-2; cnsa=warn@cnsa-2.0
Catalog: apache-config pragmatic=pass@advisory-2; cnsa=warn@cnsa-2.0
Catalog: haproxy-config pragmatic=pass@advisory-2; cnsa=warn@cnsa-2.0
Catalog: openssl-cnf pragmatic=pass@advisory-2; cnsa=warn@cnsa-2.0
Catalog: postfix-config pragmatic=pass@advisory-2; cnsa=warn@cnsa-2.0
Catalog: openvpn-config pragmatic=pass@advisory-2; cnsa=warn@cnsa-2.0
Catalog: dovecot-config pragmatic=pass@advisory-2; cnsa=warn@cnsa-2.0
Catalog note: nginx-config/cnsa: CNSA 2.0 specifies an ML-KEM-1024 hybrid
Catalog note: apache-config/cnsa: CNSA 2.0 specifies an ML-KEM-1024 hybrid
Catalog note: haproxy-config/cnsa: CNSA 2.0 specifies an ML-KEM-1024 hybrid
Catalog note: openssl-cnf/cnsa: CNSA 2.0 specifies an ML-KEM-1024 hybrid
Catalog note: postfix-config/cnsa: CNSA 2.0 specifies an ML-KEM-1024 hybrid
Catalog note: openvpn-config/cnsa: CNSA 2.0 specifies an ML-KEM-1024 hybrid
Catalog note: dovecot-config/cnsa: CNSA 2.0 specifies an ML-KEM-1024 hybrid

### tlsconf.groups.hybrid_with_weak

A hybrid group is configured alongside a weak classical fallback. Weak fallbacks are X25519, X448, P-256, brainpool curves, SM2 and ffdhe2048. Strong fallbacks are secp384r1, secp521r1 and ffdhe3072 or larger.
Catalog: nginx-config pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog: apache-config pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog: haproxy-config pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog: openssl-cnf pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog: postfix-config pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog: openvpn-config pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog: dovecot-config pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog note: nginx-config/cnsa: PP-26-4956 action 2 flags X25519 and P-256; weak fallbacks also include X448, brainpool curves, SM2 and ffdhe2048
Catalog note: apache-config/cnsa: PP-26-4956 action 2 flags X25519 and P-256; weak fallbacks also include X448, brainpool curves, SM2 and ffdhe2048
Catalog note: haproxy-config/cnsa: PP-26-4956 action 2 flags X25519 and P-256; weak fallbacks also include X448, brainpool curves, SM2 and ffdhe2048
Catalog note: openssl-cnf/cnsa: PP-26-4956 action 2 flags X25519 and P-256; weak fallbacks also include X448, brainpool curves, SM2 and ffdhe2048
Catalog note: postfix-config/cnsa: PP-26-4956 action 2 flags X25519 and P-256; weak fallbacks also include X448, brainpool curves, SM2 and ffdhe2048
Catalog note: openvpn-config/cnsa: PP-26-4956 action 2 flags X25519 and P-256; weak fallbacks also include X448, brainpool curves, SM2 and ffdhe2048
Catalog note: dovecot-config/cnsa: PP-26-4956 action 2 flags X25519 and P-256; weak fallbacks also include X448, brainpool curves, SM2 and ffdhe2048

### tlsconf.groups.no_hybrid_listed

No supported hybrid group is configured.
Catalog: nginx-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: apache-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: haproxy-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: openssl-cnf pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: postfix-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: openvpn-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: dovecot-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2

### tlsconf.groups.default_assumed

No explicit group list was found; software defaults apply.
Catalog: nginx-config pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog: apache-config pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog: haproxy-config pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog: openssl-cnf pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog: postfix-config pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog: openvpn-config pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog: dovecot-config pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog note: nginx-config/cnsa: PP-26-4956 action 2 requires a hybrid group
Catalog note: apache-config/cnsa: PP-26-4956 action 2 requires a hybrid group
Catalog note: haproxy-config/cnsa: PP-26-4956 action 2 requires a hybrid group
Catalog note: openssl-cnf/cnsa: PP-26-4956 action 2 requires a hybrid group
Catalog note: postfix-config/cnsa: PP-26-4956 action 2 requires a hybrid group
Catalog note: openvpn-config/cnsa: PP-26-4956 action 2 requires a hybrid group
Catalog note: dovecot-config/cnsa: PP-26-4956 action 2 requires a hybrid group

### tlsconf.groups.unknown_name

A group name could not be mapped to a known catalog group; no group grade is emitted.
Catalog: nginx-config pragmatic=error@none; cnsa=error@none
Catalog: apache-config pragmatic=error@none; cnsa=error@none
Catalog: haproxy-config pragmatic=error@none; cnsa=error@none
Catalog: openssl-cnf pragmatic=error@none; cnsa=error@none
Catalog: postfix-config pragmatic=error@none; cnsa=error@none
Catalog: openvpn-config pragmatic=error@none; cnsa=error@none
Catalog: dovecot-config pragmatic=error@none; cnsa=error@none

### tlsconf.directive_unparsed

A recognized TLS directive was not interpreted.
Catalog: nginx-config pragmatic=info@none; cnsa=info@none
Catalog: apache-config pragmatic=info@none; cnsa=info@none
Catalog: haproxy-config pragmatic=info@none; cnsa=info@none
Catalog: openssl-cnf pragmatic=info@none; cnsa=info@none
Catalog: postfix-config pragmatic=info@none; cnsa=info@none
Catalog: openvpn-config pragmatic=info@none; cnsa=info@none
Catalog: dovecot-config pragmatic=info@none; cnsa=info@none

### tlsconf.value_unresolved

A value contains an unresolved variable or include; affected grades are withheld.
Catalog: nginx-config pragmatic=info@none; cnsa=info@none
Catalog: apache-config pragmatic=info@none; cnsa=info@none
Catalog: haproxy-config pragmatic=info@none; cnsa=info@none
Catalog: openssl-cnf pragmatic=info@none; cnsa=info@none
Catalog: postfix-config pragmatic=info@none; cnsa=info@none
Catalog: openvpn-config pragmatic=info@none; cnsa=info@none
Catalog: dovecot-config pragmatic=info@none; cnsa=info@none

## References

[NGINX ngx_http_ssl_module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html) (current documentation; TLS defaults changed at 1.23.4 and 1.27.3); [Apache mod_ssl 2.4](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html); [HAProxy 3.2.28 Configuration Manual](https://docs.haproxy.org/3.2/configuration.html); [OpenSSL 3.0 config](https://docs.openssl.org/3.0/man5/config/) and [SSL_CONF_cmd](https://docs.openssl.org/3.0/man3/SSL_CONF_cmd/). [OpenVPN 2.6 reference manual](https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/).
[Dovecot 2.3 Core Settings](https://doc.dovecot.org/2.3/settings/core/), [Dovecot 2.3.15 upgrade notes](https://doc.dovecot.org/2.3/installation_guide/upgrading/from-2.3-to-2.3.x/), [Dovecot 2.4 SSL](https://doc.dovecot.org/2.4.2/core/config/ssl.html).
