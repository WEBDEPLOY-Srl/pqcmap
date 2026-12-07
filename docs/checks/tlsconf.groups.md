# tlsconf.groups: TLS key exchange groups in server configuration
Tool: nginx-config, apache-config, haproxy-config, openssl-cnf | Advisory actions: 1, 2, 5

## What it checks

The audit grades configured TLS groups, protocol versions and finite-field DH parameter sizes from host-side files. It reports reason codes and directive names only; directive values and certificate paths never enter findings. Referenced certificates are handled by the existing `x509-file` audit.

## How it checks it

Every primary file and include is opened through the audited path helpers beneath the tool roots. One budget covers each config tree: 1 MiB total bytes, 128 files, include depth 4, 10,000 lines, 10,000 directives and 64 KiB per line. Invalid UTF-8, NUL, byte/line/directive limits or an incomplete include withhold grades. Includes are resolved through `GlobUnderRoots`; no shell or external configuration command runs. `${VAR}` and `$name` are unresolved only in active TLS settings; affected dimensions emit `tlsconf.value_unresolved`. A partial tree emits no grades.


| Software | Documented group default | Source/version and parser handling |
|---|---|---|
| NGINX | `ssl_ecdh_curve auto` | [NGINX SSL module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html), `auto` supported since 1.11.0. Recorded as system default; group members are not guessed. |
| Apache HTTP Server | Not verified | [mod_ssl 2.4](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html). Emits `default_assumed`; group members are not guessed. |
| HAProxy | Delegated to SSL library when no curve list is set; exact list not verified | [Configuration Manual 3.2.28](https://docs.haproxy.org/3.2/configuration.html). Emits `default_assumed`; group members are not guessed. |
| OpenSSL | Depends on system configuration and SSL library | [OpenSSL config 3.0](https://docs.openssl.org/3.0/man5/config/) and [SSL_CONF_cmd](https://docs.openssl.org/3.0/man3/SSL_CONF_cmd/). No active linked `system_default` section emits `default_assumed` with `system-default` scope. |

The group parser accepts OpenSSL 3.5 and 4.x TLS group names and aliases, including ML-KEM hybrids and pure ML-KEM groups, P-521, TLS 1.3 brainpool names, X448 and FFDHE-2048 through FFDHE-8192. It also recognizes the RHEL crypto-policy spellings for DEFAULT, FUTURE and FIPS groups. An unrecognized name stays `unknown_name`; the audit does not guess.

[OpenSSL 3.5 SSL_CONF_cmd](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/), [OpenSSL current SSL_CONF_cmd](https://docs.openssl.org/master/man3/SSL_CONF_cmd/), [IANA TLS Supported Groups](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8), [RHEL crypto-policies DEFAULT](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/master/policies/DEFAULT.pol), [FUTURE](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/master/policies/FUTURE.pol), [FIPS](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/master/policies/FIPS.pol).

## Why it matters

The groups determine whether post-quantum hybrid key establishment is configured; protocol floors determine whether legacy TLS remains enabled; static finite-field DH below 3072 bits does not meet the CNSA 1.0 minimum. The audit does not claim effective runtime settings when package versions or external configuration sources are unknown.

## What to do
### nginx

Set a hybrid group and TLS 1.3 where supported. Review the vendor documentation for the installed release before changing defaults.

```nginx
server {
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve x25519mlkem768:secp384r1;
}
```
### Apache HTTP Server

Set a hybrid group and TLS 1.3 where supported. Review the vendor documentation for the installed release before changing defaults.

```apache
<VirtualHost *:443>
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

## Results

### tlsconf.groups.hybrid_cnsa_listed

A CNSA 2.0 hybrid group is configured.
Catalog: nginx-config pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: apache-config pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: haproxy-config pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0
Catalog: openssl-cnf pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0

### tlsconf.groups.hybrid_p384_only

A hybrid group is configured with no classical group weaker than P-384. A hybrid-only list also satisfies this row.
Catalog: nginx-config pragmatic=pass@advisory-2; cnsa=warn@cnsa-2.0
Catalog: apache-config pragmatic=pass@advisory-2; cnsa=warn@cnsa-2.0
Catalog: haproxy-config pragmatic=pass@advisory-2; cnsa=warn@cnsa-2.0
Catalog: openssl-cnf pragmatic=pass@advisory-2; cnsa=warn@cnsa-2.0
Catalog note: nginx-config/cnsa: CNSA 2.0 specifies an ML-KEM-1024 hybrid
Catalog note: apache-config/cnsa: CNSA 2.0 specifies an ML-KEM-1024 hybrid
Catalog note: haproxy-config/cnsa: CNSA 2.0 specifies an ML-KEM-1024 hybrid
Catalog note: openssl-cnf/cnsa: CNSA 2.0 specifies an ML-KEM-1024 hybrid

### tlsconf.groups.hybrid_with_weak

A hybrid group is configured alongside X25519 or P-256.
Catalog: nginx-config pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog: apache-config pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog: haproxy-config pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog: openssl-cnf pragmatic=warn@advisory-2; cnsa=fail@advisory-2
Catalog note: nginx-config/cnsa: PP-26-4956 action 2 flags X25519 and P-256; weak fallbacks also include X448, brainpool curves, SM2 and ffdhe2048
Catalog note: apache-config/cnsa: PP-26-4956 action 2 flags X25519 and P-256; weak fallbacks also include X448, brainpool curves, SM2 and ffdhe2048
Catalog note: haproxy-config/cnsa: PP-26-4956 action 2 flags X25519 and P-256; weak fallbacks also include X448, brainpool curves, SM2 and ffdhe2048
Catalog note: openssl-cnf/cnsa: PP-26-4956 action 2 flags X25519 and P-256; weak fallbacks also include X448, brainpool curves, SM2 and ffdhe2048

### tlsconf.groups.no_hybrid_listed

No supported hybrid group is configured.
Catalog: nginx-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: apache-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: haproxy-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: openssl-cnf pragmatic=fail@advisory-2; cnsa=fail@advisory-2

### tlsconf.groups.default_assumed

No explicit group list was found; software defaults apply.
Catalog: nginx-config pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog: apache-config pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog: haproxy-config pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog: openssl-cnf pragmatic=warn@advisory-5; cnsa=fail@advisory-2
Catalog note: nginx-config/cnsa: PP-26-4956 action 2 requires a hybrid group
Catalog note: apache-config/cnsa: PP-26-4956 action 2 requires a hybrid group
Catalog note: haproxy-config/cnsa: PP-26-4956 action 2 requires a hybrid group
Catalog note: openssl-cnf/cnsa: PP-26-4956 action 2 requires a hybrid group

### tlsconf.groups.unknown_name

A group name could not be mapped to a known catalog group; no group grade is emitted.
Catalog: nginx-config pragmatic=error@none; cnsa=error@none
Catalog: apache-config pragmatic=error@none; cnsa=error@none
Catalog: haproxy-config pragmatic=error@none; cnsa=error@none
Catalog: openssl-cnf pragmatic=error@none; cnsa=error@none

### tlsconf.directive_unparsed

A recognized TLS directive was not interpreted.
Catalog: nginx-config pragmatic=info@none; cnsa=info@none
Catalog: apache-config pragmatic=info@none; cnsa=info@none
Catalog: haproxy-config pragmatic=info@none; cnsa=info@none
Catalog: openssl-cnf pragmatic=info@none; cnsa=info@none

### tlsconf.value_unresolved

A value contains an unresolved variable or include; affected grades are withheld.
Catalog: nginx-config pragmatic=info@none; cnsa=info@none
Catalog: apache-config pragmatic=info@none; cnsa=info@none
Catalog: haproxy-config pragmatic=info@none; cnsa=info@none
Catalog: openssl-cnf pragmatic=info@none; cnsa=info@none

## References

[NGINX ngx_http_ssl_module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html) (current documentation; TLS defaults changed at 1.23.4 and 1.27.3); [Apache mod_ssl 2.4](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html); [HAProxy 3.2.28 Configuration Manual](https://docs.haproxy.org/3.2/configuration.html); [OpenSSL 3.0 config](https://docs.openssl.org/3.0/man5/config/) and [SSL_CONF_cmd](https://docs.openssl.org/3.0/man3/SSL_CONF_cmd/).
