# gnupg.keys: GnuPG key algorithms
Tool: gnupg-keyring | Advisory actions: 1, 3, 4

## What it checks

The `gnupg-keyring` audit lists the public keys in the effective user's own GnuPG keyring and grades the algorithm of each primary key and subkey: post-quantum composites, RSA by size, the elliptic curves and the legacy DSA and Elgamal algorithms. Keys without an expiry date get an additional informational finding. Each finding names the key by its public 16-hex key id (`observed.keyId`).

## How it checks it

The audit only ever reads the keyring of the user it runs as. The candidate home is `$GNUPGHOME` when set, otherwise `.gnupg` in the home directory of the effective uid's passwd entry; `$HOME` is never consulted. The candidate is opened with `OpenDirChainUnderRoots` as its own approved root (plus `--allow-root`, for a home under a symlinked `/home`), so a FIFO or a file in its place returns at once. It must be a directory owned by the effective uid with no group or other write bit, holding a `pubring.kbx` or `pubring.gpg`, and every directory the walk opened from `/` down to it must be owned by root or by the effective uid (root only at euid 0) and must not be group- or other-writable; the stats come from the walk's own descriptors. Anything else, including a missing home, a home without a public keyring (where `gpg` would create one), a keyboxd home (`public-keys.d/pubring.db`, not supported in this release) or a home under `/tmp` or another shared directory, is `unchecked: foreign_keyring` with the reason in the detail, and `gpg` is not run. A root run audits root's own keyring and never another user's.

Then the audit runs `/usr/bin/gpg` (or `/usr/local/bin/gpg` when only that exists and it and every directory above it are root-owned and not group- or other-writable) with `--no-options` (so `gpg.conf` cannot add side effects such as a photo viewer or key retrieval), `--no-autostart` (so neither gpg-agent nor keyboxd is started, even when `common.conf` asks for keyboxd) and `--trust-model always` (so no trustdb is needed or created and a read-only home lists), as `gpg --batch --no-tty --no-options --no-autostart --trust-model always --no-auto-check-trustdb --with-colons --homedir <home> --list-keys`, with the environment `PATH=/usr/bin:/bin LANG=C`, no standard input, standard error discarded, a 20 s timeout and at most 1 MiB of output (more is `errors[] {code: exec_failed}` with `output larger than 1 MiB`). Only `pub` and `sub` records are read: field 2 (validity; revoked, expired and invalid keys are skipped), 3 (length), 4 (algorithm id), 5 (key id), 7 (expiry), 12 (capabilities) and 17 (curve or composite name). User ID records, which hold names and e-mail addresses, are skipped and never stored. At most 512 keys are graded.

The algorithm ids come from `common/openpgpdefs.h` of GnuPG 2.5 (verified at the tags gnupg-2.5.0 to gnupg-2.5.24 and on master) and RFC 9980. Every id or curve outside this mapping is `pq_composite_unknown`, never a pass:

| Algorithm id (field 4) | GnuPG name | Field 17 or capability | Reason |
|---|---|---|---|
| 1, 2, 3 | RSA | length below 3072 | `gnupg.keys.rsa_below_3072` |
| 1, 2, 3 | RSA | length 3072 or more | `gnupg.keys.rsa_3072_or_more` |
| 16, 20 | Elgamal | any | `gnupg.keys.dsa_or_elgamal` |
| 17 | DSA | any | `gnupg.keys.dsa_or_elgamal` |
| 18, 19, 22 | ECDH, ECDSA, EdDSA | `cv25519`, `ed25519` | `gnupg.keys.curve25519` |
| 18, 19, 22 | ECDH, ECDSA, EdDSA | `nistp256` | `gnupg.keys.p256` |
| 18, 19, 22 | ECDH, ECDSA, EdDSA | `nistp384` | `gnupg.keys.p384` |
| 18, 19, 22 | ECDH, ECDSA, EdDSA | `nistp521` | `gnupg.keys.p521` |
| 18, 19, 22 | ECDH, ECDSA, EdDSA | any other curve (Curve448, Brainpool, secp256k1, an OID) | `gnupg.keys.pq_composite_unknown` |
| 25, 27 | X25519, Ed25519 (RFC 9580, `ietf25`, `ietf27`) | any | `gnupg.keys.curve25519` |
| 8 | Kyber, the LibrePGP ML-KEM composite (GnuPG 2.5.1 and later) | `ky768_<curve>` or length 768 | `gnupg.keys.pq_composite_mlkem768` |
| 8 | Kyber | `ky1024_<curve>` or length 1024 | `gnupg.keys.pq_composite_mlkem1024` |
| 8 | Kyber | any other size, or name and length disagree | `gnupg.keys.pq_composite_unknown` |
| 30 | ML-DSA-65+Ed25519 (RFC 9980, `mld65`) | any | `gnupg.keys.pq_composite_mldsa65_or_44` |
| 31 | ML-DSA-87+Ed448 (RFC 9980, `mld87`) | any | `gnupg.keys.pq_composite_mldsa87` |
| 35 | ML-KEM-768+X25519 (RFC 9980, `mlk768`, GnuPG 2.5.23 and later) | encryption capability only (`e` or `r`) | `gnupg.keys.pq_composite_mlkem768` |
| 35 | Dilithium3+Ed25519 (declared by GnuPG 2.5.0 to 2.5.22) | signing capability only (`s`, `c`, `a` or `t`) | `gnupg.keys.pq_composite_mldsa65_or_44` |
| 36 | ML-KEM-1024+X448 (RFC 9980, `mlk1024`, GnuPG 2.5.23 and later) | encryption capability only (`e` or `r`) | `gnupg.keys.pq_composite_mlkem1024` |
| 36 | Dilithium5+Ed448 (declared by GnuPG 2.5.0 to 2.5.22) | signing capability only (`s`, `c`, `a` or `t`) | `gnupg.keys.pq_composite_mldsa87` |
| 35, 36 | either meaning | both or neither kind of capability | `gnupg.keys.pq_composite_unknown` |
| 37, 39 | ML-KEM-768+P-384, ML-KEM-768+brainpoolP384r1 | any | `gnupg.keys.pq_composite_mlkem768` |
| 38, 40 | ML-KEM-1024+P-521, ML-KEM-1024+brainpoolP512r1 | any | `gnupg.keys.pq_composite_mlkem1024` |
| 9, 26, 28, 29, 41 and every other id | Dilithium (FIPS 204, master), X448, Ed448, GnuPG 2.5.0's Kyber, SPHINX+ | any | `gnupg.keys.pq_composite_unknown` |

Ids 35 and 36 changed meaning within the GnuPG 2.5 series, so the capability letters in field 12 decide; both readings carry the same outcomes in both profiles.

## Why it matters

Encryption keys protect messages that can be recorded now and decrypted later; signing keys protect authenticity for as long as signatures are trusted. PP-26-4956 actions 3 and 4 call for migrating both to post-quantum algorithms, and action 1 flags curves other than P-384 and P-521. GnuPG 2.5 can add ML-KEM composite encryption subkeys today. Anchors: PP-26-4956 actions 1, 3 and 4; CNSA 1.0 and CNSA 2.0; the valsorda anchor (Filippo Valsorda, 2026-12-02) for ML-KEM-768 and ML-DSA-65.

## What to do

### GnuPG

With GnuPG 2.5 or later, add a post-quantum encryption subkey to an existing key and publish the updated key. The algorithm name below is the LibrePGP ML-KEM-768 composite as GnuPG 2.5 prints it; confirm the names your release accepts in its documentation before use:

```sh
gpg --quick-add-key <fingerprint> ky768_cv25519 encr 2y
gpg --export --armor <fingerprint> > key.asc
```

Set an expiry on keys that have none (`gpg --quick-set-expire <fingerprint> 2y '*'`), and retire DSA, Elgamal and RSA keys below 3072 bits. Run the audit as each user whose keyring should be graded; it never reads another user's keyring.

## Results

### gnupg.keys.pq_composite_mlkem1024
Catalog: gnupg-keyring pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0

An encryption composite with ML-KEM-1024 (ids 8, 36, 38, 40; see the table). Pragmatic: pass (cnsa-2.0); CNSA: pass (cnsa-2.0). Action: none.

### gnupg.keys.pq_composite_mlkem768
Catalog: gnupg-keyring pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog note: gnupg-keyring/cnsa: CNSA 2.0 specifies ML-KEM-1024; this composite uses ML-KEM-768

An encryption composite with ML-KEM-768 (ids 8, 35, 37, 39). Pragmatic: pass (valsorda); CNSA: warn (cnsa-2.0). Action: none for the pragmatic profile; add an ML-KEM-1024 subkey where CNSA 2.0 applies.

### gnupg.keys.pq_composite_mldsa87
Catalog: gnupg-keyring pragmatic=pass@cnsa-2.0; cnsa=pass@cnsa-2.0

A signing composite with ML-DSA-87 (ids 31, 36). Pragmatic: pass (cnsa-2.0); CNSA: pass (cnsa-2.0). Action: none.

### gnupg.keys.pq_composite_mldsa65_or_44
Catalog: gnupg-keyring pragmatic=pass@valsorda; cnsa=warn@cnsa-2.0
Catalog note: gnupg-keyring/cnsa: CNSA 2.0 specifies ML-DSA-87; this composite uses ML-DSA-65 or ML-DSA-44

A signing composite with ML-DSA-65 or ML-DSA-44 (ids 30, 35). Pragmatic: pass (valsorda); CNSA: warn (cnsa-2.0). Action: none for the pragmatic profile; use ML-DSA-87 where CNSA 2.0 applies.

### gnupg.keys.pq_composite_unknown
Catalog: gnupg-keyring pragmatic=error@none; cnsa=error@none

An algorithm id, curve or composite size the mapping does not know (`observed.algorithmId`, `observed.curveName`, `observed.keyLength`). Pragmatic: error (no grade); CNSA: error (no grade). Action: check the key with `gpg --list-keys`; report the id so the mapping can be extended.

### gnupg.keys.rsa_3072_or_more
Catalog: gnupg-keyring pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: gnupg-keyring/cnsa: CNSA 1.0 permits RSA at 3072 bits; CNSA 2.0 specifies ML-KEM-1024 and ML-DSA-87

RSA with at least 3072 bits. Pragmatic: pass (cnsa-1.0); CNSA: warn (cnsa-1.0). Action: plan a post-quantum composite subkey.

### gnupg.keys.rsa_below_3072
Catalog: gnupg-keyring pragmatic=warn@advisory-3; cnsa=fail@cnsa-1.0
Catalog note: gnupg-keyring/cnsa: CNSA 1.0 specifies a 3072-bit RSA minimum; this key is smaller

RSA below 3072 bits. Pragmatic: warn (advisory-3); CNSA: fail (cnsa-1.0). Action: replace the key.

### gnupg.keys.p384
Catalog: gnupg-keyring pragmatic=pass@cnsa-1.0; cnsa=warn@cnsa-1.0
Catalog note: gnupg-keyring/cnsa: CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-KEM-1024 and ML-DSA-87

An ECC key on NIST P-384. Pragmatic: pass (cnsa-1.0); CNSA: warn (cnsa-1.0). Action: plan a post-quantum composite subkey.

### gnupg.keys.p521
Catalog: gnupg-keyring pragmatic=pass@advisory-1; cnsa=warn@advisory-1
Catalog note: gnupg-keyring/cnsa: PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only

An ECC key on NIST P-521. Pragmatic: pass (advisory-1); CNSA: warn (advisory-1). Action: plan a post-quantum composite subkey.

### gnupg.keys.curve25519
Catalog: gnupg-keyring pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: gnupg-keyring/cnsa: PP-26-4956 action 1 flags curves other than P-384/P-521, including Ed25519 and Curve25519

An Ed25519 or Curve25519 key. Pragmatic: warn (advisory-1); CNSA: fail (advisory-1). Action: add an ML-KEM composite encryption subkey and plan the signing key's replacement.

### gnupg.keys.p256
Catalog: gnupg-keyring pragmatic=warn@advisory-1; cnsa=fail@advisory-1
Catalog note: gnupg-keyring/cnsa: PP-26-4956 action 1 flags curves other than P-384/P-521, including P-256

An ECC key on NIST P-256. Pragmatic: warn (advisory-1); CNSA: fail (advisory-1). Action: replace the key.

### gnupg.keys.dsa_or_elgamal
Catalog: gnupg-keyring pragmatic=fail@local-policy; cnsa=fail@cnsa-1.0

A DSA or Elgamal key. Pragmatic: fail (local-policy); CNSA: fail (cnsa-1.0). Action: retire the key.

### gnupg.keys.no_expiry
Catalog: gnupg-keyring pragmatic=info@none; cnsa=info@none

The key has no expiry date. Pragmatic: info (no anchor); CNSA: info (no anchor). Action: set an expiry so that keys are revisited.

## References

[NSA advisory PP-26-4956](https://github.com/hmillerbakewell/pqc-immediate-actions-check/blob/main/pqc-immediate-actions-check/references/advisory.pdf); [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final); [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final); [GnuPG openpgpdefs.h](https://github.com/gpg/gnupg/blob/master/common/openpgpdefs.h); [GnuPG keyid.c pubkey_string](https://github.com/gpg/gnupg/blob/master/g10/keyid.c); [GnuPG colon listing format](https://github.com/gpg/gnupg/blob/master/doc/DETAILS); [GnuPG NEWS (2.5.23 RFC 9980 support)](https://github.com/gpg/gnupg/blob/master/NEWS); [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580); [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980).
