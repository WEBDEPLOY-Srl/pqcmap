# QUIC and HTTP/3

`pqcmap scan quic://example.org` probes UDP 443. A port can be specified explicitly as `quic://example.org:8443`. Discovery creates `quic://<name>:443` only for a registered UDP 443 listener; `--from-nmap` maps only `state="open"` UDP entries.

## Scope

The client sends a QUIC v1 Initial with a TLS 1.3 ClientHello advertising ALPN `h3`. It observes the ServerHello `key_share` and reuses the `tls.groups` catalog check. One baseline offers all implemented groups; eight later probes offer one group each. QUIC has no TLS 1.2 probe.

The probe never derives Handshake keys, completes TLS, opens a stream, or sends HTTP. The certificate is carried in Handshake-level packets, so QUIC does not observe or grade it. Use a TCP `tls://` target for certificate results.

## Initial keys and packets

For QUIC v1, `initial_secret = HKDF-Extract(SHA-256, dcid, 38762cf7f55934b34d179ae6a4c80cadccbb7f0a)`. HKDF-Expand-Label derives `client in` and `server in` secrets (32 bytes), then `quic key` (16 bytes), `quic iv` (12 bytes), and `quic hp` (16 bytes). TLS labels use the `tls13 ` prefix. Packet protection uses AES-128-GCM; header protection uses AES-ECB.

The first Initial keys use the client-chosen destination connection ID. After a valid Retry, the retried Initial uses the Retry source connection ID as its destination ID and derives new Initial keys from it. Retry integrity keeps the original destination ID. Its v1 key is `be0c690b9f66575a1d766b54e368c84e`; its nonce is `461599d35d632bf2239825bb`.

The ClientHello carries `initial_source_connection_id` equal to the first client source ID, plus the conventional small transport-parameter set: `max_idle_timeout` 10,000 ms, `max_udp_payload_size` 1200, `initial_max_data` 16,384, stream data limits 4096, initial stream counts 0, and `active_connection_id_limit` 2. ClientHello CRYPTO splits across at most two Initial datagrams per flight; each is padded to 1200–1252 bytes to avoid IP fragmentation.

## Retry and receive rules

The client accepts one Retry only when its integrity tag verifies, its token is non-empty, and its source connection ID differs from the original destination connection ID. Its destination connection ID must match the client's source ID. A second Retry or any failed condition is `parse_error` and is not answered.

The receive buffer is 2048 bytes. A datagram over 1500 bytes is surfaced as `parse_error`, not parsed. The parser accepts long headers with bounded connection IDs and length-checked varints; it splits coalesced packets by their length field, uses Initial packets, and ignores other packet types. It parses only PADDING, PING, ACK, ACK_ECN, CRYPTO, and CONNECTION_CLOSE frames. CRYPTO data is reassembled by offset across Initial packets in a 16 KiB bound. ServerHello parsing caps extensions at 64 and identifies HelloRetryRequest; a single-group HRR is inconclusive.

| Receive or work cap | Limit | Cap test |
|---|---:|---|
| UDP datagram | 1500 bytes | `TestOversizeDatagramSurfacesCapWithoutClose` |
| Receive buffer | 2048 bytes | `TestOversizeDatagramSurfacesCapWithoutClose` |
| Received datagrams | 8 | `TestReceiveDatagramCap` |
| Total received bytes | 12,000 bytes | `TestReceivedByteCap` |
| Decrypted Initial packets | 4 | `TestInitialPacketCap` |
| Parsed frames | 256 | `TestFrameCountCap` |
| ACK ranges per frame | 256 | `TestACKRangesAreConsumedAndBounded` |
| CONNECTION_CLOSE reason | 1024 bytes | `TestConnectionCloseReasonCap` |
| Reassembled CRYPTO bytes | 16,384 bytes | `TestParseFramesAndCryptoCaps` |
| ServerHello extensions | 64 | `TestServerHelloExtensionCap` |
| Accepted Retry packets | 1 | `TestRetryAcceptanceRejectsRequiredInvalidCases` |
| Retry token | 1200 bytes | `TestRetryTokenCapSurfacesParseError` |

Every receive cap sets the QUIC error stage and `parse_error`, makes the target inconclusive, and withholds `tls.groups` findings. Dropped datagrams are counted with a bounded reason enum.

## Send budget and authenticity

Per-probe client budget: initial flight at most 2 datagrams; flight after valid Retry at most 2; CONNECTION_CLOSE at most 1; total at most 5. Every client Initial datagram is 1200–1252 bytes. Packet numbers continue after Retry; the close uses the next packet number, current Initial keys, and the Retry token when present. Close follows only a decrypted Initial parsed to ServerHello, HRR, or CONNECTION_CLOSE. No close after timeout, Version Negotiation, invalid Retry, dropped input, or malformed data.

Initial keys derive from public wire values. The Initial AEAD tag detects accidental corruption but provides no attacker-resistant integrity. An on-path party can forge the ServerHello and selected group. Findings include `observed.unverified: true`; this observation is not an authenticated result.

## Checks

`tls.groups` grades the baseline group and single-group acceptance using the existing pragmatic and CNSA outcomes. `quic.transport` reports `v1_accepted`, `retry_required`, `version_negotiation`, or `inconclusive`. Cap hits do not produce a group grade.

## References

[RFC 9000: QUIC transport](https://www.rfc-editor.org/rfc/rfc9000); [RFC 9001: Using TLS to Secure QUIC](https://www.rfc-editor.org/rfc/rfc9001); [RFC 8446: TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html); [NSA advisory PP-26-4956](https://github.com/hmillerbakewell/pqc-immediate-actions-check/blob/main/pqc-immediate-actions-check/references/advisory.pdf).
