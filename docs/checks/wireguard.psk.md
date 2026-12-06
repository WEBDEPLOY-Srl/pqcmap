# wireguard.psk: WireGuard preshared keys
Tool: wireguard-config | Advisory actions: 2, 6

## What it checks

The `wireguard-config` audit reads a WireGuard configuration and checks whether every `[Peer]` section sets a `PresharedKey`. WireGuard's handshake uses X25519 only; a preshared key mixed into it is the protocol's documented mitigation against a future quantum attacker who records traffic today. The check records only that a well-formed key is present on each peer. It does not verify the key's strength, that it differs between peers, or that the running interface uses it.

## How it checks it

Without `PATH` the audit reads `/etc/wireguard/*.conf`, and only when the effective uid is 0: these files are mode 0600 root on every known layout. A non-root run does not attempt them and reports the glob as `unchecked: root_required` with `rerun with sudo`. An explicit `PATH` is opened in either tier; a permission error is `root_required`. Every file goes through the handle-bound path walk with the approved root `/etc/wireguard` plus `--allow-root` and is read up to 1 MiB.

The parser follows the `wg(8)` and `wg-quick(8)` format: `[Interface]` and `[Peer]` headers and `Key = Value` lines, case-insensitive, `#` comments. Unknown sections and keys are skipped. A `PresharedKey` line is recognised by its key name; its value is checked in place for the shape of a base64-encoded 32-byte key (44 characters ending in `=`) and then dropped. A peer counts as having a preshared key only with exactly one well-formed `PresharedKey` line: a malformed or repeated assignment invalidates it and is reported as a parse error. At most 4096 peers are read; past that the peer list is incomplete, `wireguard.psk.all_peers_present` is withheld and the target carries `errors[] {code: parse_error}` with `too_many_peers`. A key value is never stored, compared, hashed, logged or printed, and the same holds for `PrivateKey`. The file is read into one buffer that is cleared before grading; this is memory hygiene, not a guarantee that no copy remains (see [audits](../audits.md#privilege-and-file-access)). Peers are reported by index and count only; no public key, endpoint or allowed IP is reported. Parse problems are reported with the file and line number, never the line.

## Why it matters

Traffic protected only by X25519 can be recorded now and decrypted once a cryptographically relevant quantum computer exists. A preshared key on every peer keeps the session keys out of reach of that attacker as long as the preshared key itself stays secret. Anchors: PP-26-4956 actions 2 and 6 (local policy rows, decision 4); CNSA 2.0 does not recognise a preshared key as a key-establishment mechanism.

## What to do

### WireGuard

Generate one key per peer pair and set it on both ends:

```sh
wg genpsk > peer1.psk
```

```text
[Peer]
PublicKey = <peer public key>
PresharedKey = <contents of peer1.psk>
AllowedIPs = 192.0.2.2/32
```

Apply with `wg syncconf wg0 <(wg-quick strip wg0)` or restart the interface, and confirm with `wg show wg0 preshared-keys` as root (the output contains the keys; do not paste it into tickets).

## Results

### wireguard.psk.all_peers_present
Catalog: wireguard-config pragmatic=pass@local-policy; cnsa=warn@local-policy
Catalog note: wireguard-config/cnsa: Local policy: X25519 is flagged by advisory action 1; a PSK is not a CNSA mechanism

Every peer has exactly one well-formed `PresharedKey` and the peer list is complete (`observed.peerCount`). Strength and runtime use are not verified. Pragmatic: pass (local-policy); CNSA: warn (local-policy). Action: keep the keys secret and rotate them with the peer keys; plan a post-quantum key exchange where the CNSA profile applies.

### wireguard.psk.missing_on_peers
Catalog: wireguard-config pragmatic=fail@local-policy; cnsa=fail@local-policy

One or more peers have no `PresharedKey`, a malformed one or more than one. `observed.peerCount`, `observed.peersWithoutPSK` and `observed.peerIndexesWithoutPSK` (zero-based, at most 64) identify them by position; `observed.peersOmitted` counts peers past the cap of 4096, which were not read. Pragmatic: fail (local-policy); CNSA: fail (local-policy). Action: add a preshared key to each listed peer.

### wireguard.psk.no_peers
Catalog: wireguard-config pragmatic=info@none; cnsa=info@none

The file has no `[Peer]` section. Pragmatic: info (no anchor); CNSA: info (no anchor). Action: none, unless peers are added at run time (for example with `wg set`), in which case grade the configuration that adds them.

## References

[NSA advisory PP-26-4956](https://github.com/hmillerbakewell/pqc-immediate-actions-check/blob/main/pqc-immediate-actions-check/references/advisory.pdf); [wg(8) manual source](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg.8); [wg-quick(8) manual source](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg-quick.8).
