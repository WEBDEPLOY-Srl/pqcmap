# tlsconf.protocols: TLS protocol versions in server configuration
Tool: nginx-config, apache-config, haproxy-config, openssl-cnf | Advisory actions: 1, 2, 5

## What it checks

The audit grades configured TLS groups, protocol versions and finite-field DH parameter sizes from host-side files. It reports reason codes and directive names only; directive values and certificate paths never enter findings. Referenced certificates are handled by the existing `x509-file` audit.

## How it checks it

Every primary file and include is opened through the audited path helpers beneath the tool roots. One budget covers each config tree: 1 MiB total bytes, 128 files, include depth 4, 10,000 lines, 10,000 directives and 64 KiB per line. Invalid UTF-8, NUL, byte/line/directive limits or an incomplete include withhold grades. Includes are resolved through `GlobUnderRoots`; no shell or external configuration command runs. `${VAR}` and `$name` are unresolved only in active TLS settings; affected dimensions emit `tlsconf.value_unresolved`. A partial tree emits no grades.

| Software | Documented default | Source/version and parser handling |
|---|---|---|
| NGINX | The oldest supported basis is 1.23.4; upstream defaults include TLSv1, TLSv1.1, TLSv1.2 and TLSv1.3 when supported. Later releases differ. | [NGINX SSL module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html). Parser does not identify installed NGINX version; emits `default_assumed` with the oldest-supported basis. |
| Apache HTTP Server | Not verified across Apache/OpenSSL builds | [mod_ssl 2.4](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html). No implicit version is asserted; emits `default_assumed`. |
| HAProxy | TLSv1.2 for `ssl-min-ver` in HAProxy 3.2.28 | [Configuration Manual 3.2.28](https://docs.haproxy.org/3.2/configuration.html). Parser does not identify installed version; emits `default_assumed` only. |
| OpenSSL | Not verified; effective defaults may come from library build and system policy | [OpenSSL config 3.0](https://docs.openssl.org/3.0/man5/config/). No active linked `system_default` section emits `default_assumed` with `system-default` scope. |

`default_assumed` evidence names its basis: `nginx_1_23_4_oldest_supported`, `apache_build_dependent`, `haproxy_3_2_min_tls12` or `openssl_no_system_default`. No installed software version is detected.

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

### tlsconf.protocols.tls13_only

TLS 1.3 is the only configured protocol.
Catalog: nginx-config pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: apache-config pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: haproxy-config pragmatic=pass@advisory-2; cnsa=pass@advisory-2
Catalog: openssl-cnf pragmatic=pass@advisory-2; cnsa=pass@advisory-2

### tlsconf.protocols.tls12_allowed

TLS 1.2 is enabled.
Catalog: nginx-config pragmatic=warn@advisory-2; cnsa=warn@cnsa-1.0
Catalog: apache-config pragmatic=warn@advisory-2; cnsa=warn@cnsa-1.0
Catalog: haproxy-config pragmatic=warn@advisory-2; cnsa=warn@cnsa-1.0
Catalog: openssl-cnf pragmatic=warn@advisory-2; cnsa=warn@cnsa-1.0

### tlsconf.protocols.tls11_or_lower_allowed

TLS 1.1 or older is enabled.
Catalog: nginx-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: apache-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: haproxy-config pragmatic=fail@advisory-2; cnsa=fail@advisory-2
Catalog: openssl-cnf pragmatic=fail@advisory-2; cnsa=fail@advisory-2

### tlsconf.protocols.default_assumed

No explicit protocol setting was found; the effective default is not resolved to an installed package build.
Catalog: nginx-config pragmatic=info@advisory-5; cnsa=info@advisory-5
Catalog: apache-config pragmatic=info@advisory-5; cnsa=info@advisory-5
Catalog: haproxy-config pragmatic=info@advisory-5; cnsa=info@advisory-5
Catalog: openssl-cnf pragmatic=info@advisory-5; cnsa=info@advisory-5

## References

[NGINX ngx_http_ssl_module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html) (current documentation; 1.23.4–1.27.2 defaults include TLSv1 and TLSv1.1; 1.27.3+ defaults TLSv1.2 and TLSv1.3); [Apache mod_ssl 2.4](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html); [HAProxy 3.2.28 Configuration Manual](https://docs.haproxy.org/3.2/configuration.html) (`ssl-min-ver` default TLSv1.2); [OpenSSL 3.0 config](https://docs.openssl.org/3.0/man5/config/) and [SSL_CONF_cmd](https://docs.openssl.org/3.0/man3/SSL_CONF_cmd/).
