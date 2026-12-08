# quic.transport: QUIC transport support
Tool: quic | Advisory actions: 2

## What it checks

Reports whether a QUIC server accepts version 1, requests address validation with Retry, offers no version 1, or leaves the Initial probe inconclusive.

## How it checks it

The QUIC client sends a TLS 1.3 ClientHello in up to two Initial datagrams per flight; every client Initial datagram is 1200–1252 bytes. A valid Retry starts a second flight of at most two datagrams with the Retry token and source connection ID. The probe never derives Handshake keys, completes TLS, opens a stream, or sends HTTP. It sends one CONNECTION_CLOSE only after accepting a server Initial; maximum client budget five datagrams.

Initial keys use public values and do not authenticate the server. Every result is an unverified observation (`observed.unverified: true`) that an on-path party can forge. QUIC does not expose the certificate in Initial packets.

## Why it matters

The transport result shows whether the endpoint supports the protocol and whether it requires address validation. Treat QUIC group observations as discovery evidence; use the TCP TLS probe for authenticated key-exchange and certificate results.

## What to do

### Caddy

Keep HTTP/3 enabled and configure TLS groups through the site's TLS policy:

```caddyfile
example.org {
    tls {
        curves x25519mlkem768 secp384r1
    }
}
```

### nginx

Enable the HTTP/3 listener and set groups on the TLS server:

```nginx
listen 443 quic reuseport;
ssl_ecdh_curve X25519MLKEM768:secp384r1;
```

### HAProxy

Enable QUIC on the bind and configure the same TLS group policy:

```haproxy
bind quic4@:443 ssl crt /etc/haproxy/cert.pem alpn h3
ssl-default-bind-curves X25519MLKEM768:secp384r1
```

### Go servers

Advertise the HTTP/3 ALPN and set the TLS group preference:

```go
&tls.Config{NextProtos: []string{"h3"}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}}
```

## Results

### quic.transport.v1_accepted
Catalog: quic pragmatic=info@none; cnsa=info@none

QUIC version 1 produced a ServerHello in Initial space. Informational only; selected groups remain unverified.

### quic.transport.retry_required
Catalog: quic pragmatic=info@none; cnsa=info@none

The server sent a valid Retry packet; the probe retried once with its token. Informational only.

### quic.transport.version_negotiation
Catalog: quic pragmatic=error@none; cnsa=error@none

The server sent Version Negotiation and did not offer QUIC version 1. No retry or close packet was sent.

### quic.transport.inconclusive
Catalog: quic pragmatic=error@none; cnsa=error@none

The Initial observation timed out, was malformed, exceeded a receive cap, or returned an unclassified transport response. No group grade is emitted when a cap is hit.

## References

[RFC 9000: QUIC transport](https://www.rfc-editor.org/rfc/rfc9000); [RFC 9001: Using TLS to secure QUIC](https://www.rfc-editor.org/rfc/rfc9001); [RFC 8446: TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html); [NSA advisory PP-26-4956](https://github.com/hmillerbakewell/pqc-immediate-actions-check/blob/main/pqc-immediate-actions-check/references/advisory.pdf).
