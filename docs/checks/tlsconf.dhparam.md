# tlsconf.dhparam: Finite-field DH parameters in server configuration
Tool: nginx-config, apache-config, haproxy-config, openssl-cnf | Advisory actions: 2

## What it checks

The audit grades configured TLS groups, protocol versions and finite-field DH parameter sizes from host-side files. It reports reason codes and directive names only; directive values and certificate paths never enter findings. Referenced certificates are handled by the existing `x509-file` audit.

## How it checks it

Every primary file and include is opened through the audited path helpers beneath the tool roots. One budget covers each config tree: 1 MiB total bytes, 128 files, include depth 4, 10,000 lines, 10,000 directives and 64 KiB per line. Invalid UTF-8, NUL, byte/line/directive limits or an incomplete include withhold grades. Includes are resolved through `GlobUnderRoots`; no shell or external configuration command runs. `${VAR}` and `$name` are unresolved only in active TLS settings; affected dimensions emit `tlsconf.value_unresolved`. A partial tree emits no grades.

## Why it matters

The groups determine whether post-quantum hybrid key establishment is configured; protocol floors determine whether legacy TLS remains enabled; static finite-field DH below 3072 bits does not meet the CNSA 1.0 minimum. The audit does not claim effective runtime settings when package versions or external configuration sources are unknown.

## What to do
### nginx

Prefer ECDHE or hybrid TLS groups and omit `ssl_dhparam` when static finite-field DH is not required. If static DH is required, configure parameters of at least 3072 bits. TLS groups such as `ffdhe3072` are named groups and do not replace a configured DH parameter file.

```nginx
server {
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

## Results

### tlsconf.dhparam.below_3072

Configured finite-field DH parameters are smaller than 3072 bits.
Catalog: nginx-config pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: apache-config pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: haproxy-config pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0
Catalog: openssl-cnf pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0

### tlsconf.dhparam.3072_or_more

Configured finite-field DH parameters are at least 3072 bits.
Catalog: nginx-config pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: apache-config pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: haproxy-config pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog: openssl-cnf pragmatic=info@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: nginx-config/cnsa: CNSA 1.0 specifies 3072-bit finite-field DH; transition to post-quantum key establishment remains necessary
Catalog note: apache-config/cnsa: CNSA 1.0 specifies 3072-bit finite-field DH; transition to post-quantum key establishment remains necessary
Catalog note: haproxy-config/cnsa: CNSA 1.0 specifies 3072-bit finite-field DH; transition to post-quantum key establishment remains necessary
Catalog note: openssl-cnf/cnsa: CNSA 1.0 specifies 3072-bit finite-field DH; transition to post-quantum key establishment remains necessary

## References

[NGINX ngx_http_ssl_module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html); [Apache mod_ssl 2.4](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html); [HAProxy 3.2.28 Configuration Manual](https://docs.haproxy.org/3.2/configuration.html); [OpenSSL 3.0 config](https://docs.openssl.org/3.0/man5/config/).
