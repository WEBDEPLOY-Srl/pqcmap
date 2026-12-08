# openvpn.tlscrypt: OpenVPN control channel encryption
Tool: openvpn-config | Advisory actions: 2, 6

## What it checks

The `openvpn-config` audit reads an OpenVPN server or client configuration and records whether its TLS context wraps the control channel with `tls-crypt` or `tls-crypt-v2`, either as a file directive or as an inline `<tls-crypt>` or `<tls-crypt-v2>` block. Both wrap the TLS handshake in a symmetric layer keyed with a pre-shared key. The OpenVPN manual describes `tls-crypt` as providing "poor-man's" post-quantum security against attackers who never learn the pre-shared key, and notes that it gives no forward secrecy. The check records only that the directive is present. It does not read the key file, verify the key's strength or distribution, or confirm that the running daemon uses it. `tls-auth` authenticates control channel packets without encrypting them and is not counted as `tls-crypt`.

## How it checks it

Without `PATH` the audit lists `/etc/openvpn/server/*.conf` and `/etc/openvpn/*.conf`, and `/etc/openvpn/client/*.conf` only when the effective uid is 0 (client profiles commonly hold private keys); a non-root run reports that glob as `unchecked: root_required`. An explicit `PATH` is opened in either tier. Every file goes through the handle-bound path walk with the approved root `/etc/openvpn` plus `--allow-root`.

The parser follows the OpenVPN configuration reader: one option per line, `#` and `;` start a comment at the beginning of a token, an optional leading `--` is accepted, option names are case-sensitive, and the `config` option includes another file. A TLS context exists when `tls-server`, `server`, `server-bridge`, `tls-client` or `client` is set; a configuration with none of them (for example a static-key tunnel) is reported as `unchecked: plaintext_or_unknown`. The directive that sets the wrapper is recognised by name and its file path is never opened or reported. Inline `<tag>` blocks are skipped by tag: the lines between `<tls-crypt>` and `</tls-crypt>` (and every other inline block such as `<key>`, `<ca>` or `<cert>`) are never copied into a string, a finding or the report; the buffer that held the file is cleared after grading, which is memory hygiene and not a guarantee that no copy remains.

The check fails closed. A `tls-crypt`, `tls-crypt-v2` or activation statement that is quoted beyond a single double-quoted path, escaped or contains a variable, a combination of wrappers the manual does not allow (see below), a wrapper that appears only inside a `<connection>` block (it covers one remote), a failed `config` include, or any exceeded budget limit (1 MiB, 128 files, include depth 4, 64 KiB per line, 10,000 lines or directives) withholds the row, emits `tlsconf.value_unresolved` and sets the target verdict to `error`.

The 2.6 manual allows one combination: for `tls-crypt-v2` it says "On servers, this option can be used together with the --tls-auth or --tls-crypt option. In that case, the server will detect whether the client is using client-specific keys, and automatically select the right mode." A server that sets `tls-crypt-v2` together with `tls-crypt` or with `tls-auth` is graded: `present` (the server accepts a wrapped handshake; clients without a client-specific key fall back to the other option, which for `tls-auth` is not encrypted). `tls-auth` alone is `absent`. Any other mix (a client with two wrappers, `tls-auth` with `tls-crypt` and no `tls-crypt-v2`, or all three) is not covered by the manual, so which wrapper applies is not established and the row is withheld.

## Why it matters

An OpenVPN handshake is an ordinary TLS handshake, so a recorded session is exposed to a future quantum attacker unless the key exchange is post-quantum. The `tls-crypt` wrapper hides the handshake (including the certificates) from anyone without the pre-shared key and adds a symmetric layer that a quantum computer does not break, which is why it counts as a mitigation. It is not a key-establishment mechanism and a group key shared by every client protects only as long as it stays secret. Anchors: PP-26-4956 actions 2 and 6 (local policy rows); CNSA 2.0 does not recognise a pre-shared-key wrapper (it uses HMAC-SHA256), so the CNSA profile keeps a warning.

## What to do

### OpenVPN

Generate a key per server (or per client with `tls-crypt-v2`) and set it on both ends:

```sh
openvpn --genkey tls-crypt tc.key
```

```text
# server
tls-crypt tc.key
# client
tls-crypt tc.key
```

Use `tls-crypt-v2` to give each client its own key (`openvpn --genkey tls-crypt-v2-server v2-server.key`, then `openvpn --tls-crypt-v2 v2-server.key --genkey tls-crypt-v2-client client1.key`). Restart the service and confirm that clients still connect. Keep the key file readable by root only; the audit never opens it.

## Results

### openvpn.tlscrypt.present
Catalog: openvpn-config pragmatic=pass@local-policy; cnsa=warn@local-policy
Catalog note: openvpn-config/cnsa: Local policy: tls-crypt is a symmetric pre-shared-key wrapper (AES-256-CTR, HMAC-SHA256), not a CNSA 2.0 key-establishment mechanism

`tls-crypt` or `tls-crypt-v2` is set (`observed.directive` names which). Key strength, distribution and runtime use are not verified. Pragmatic: pass (local-policy); CNSA: warn (local-policy). Action: keep the key secret and rotate it; plan a post-quantum key exchange (see `tlsconf.groups`) where the CNSA profile applies.

### openvpn.tlscrypt.absent
Catalog: openvpn-config pragmatic=info@none; cnsa=info@none

The TLS context sets neither `tls-crypt` nor `tls-crypt-v2`. `tls-auth` alone does not encrypt the control channel. Pragmatic: info (no anchor); CNSA: info (no anchor). Action: add `tls-crypt` unless a policy decision rules it out.

## References

[NSA advisory PP-26-4956](https://github.com/hmillerbakewell/pqc-immediate-actions-check/blob/main/pqc-immediate-actions-check/references/advisory.pdf); [OpenVPN 2.6 reference manual](https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/) (`--tls-crypt`, `--tls-crypt-v2`, inline file support).
