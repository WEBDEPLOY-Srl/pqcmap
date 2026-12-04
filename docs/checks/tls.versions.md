# tls.versions: TLS protocol versions
Tool: tls | Advisory actions: 2, 5

## What this check does

The baseline handshake establishes TLS 1.3 support. A separate handshake capped at TLS 1.2 tests whether TLS 1.2 remains accepted. TLS 1.2 rejection requires an explicit protocol-version or handshake-failure alert; other failures are inconclusive.

## Why it matters

The advisory calls for TLS 1.3 with approved profiles and permits TLS 1.2 where TLS 1.3 is not possible.

The TLS 1.2 probe offers every cipher suite exposed by Go's `tls.CipherSuites()` and `tls.InsecureCipherSuites()`, including RSA key-exchange suites. Go's standard library has no DHE cipher suites; a TLS 1.2 endpoint that only supports DHE may therefore appear to reject TLS 1.2. This check does not establish TLS 1.2-only support by itself: the baseline must also succeed.

## Results

### tls.versions.tls13_only

TLS 1.3 works and TLS 1.2 was explicitly rejected. Pass in both profiles (advisory-2).

### tls.versions.tls12_accepted

The TLS 1.2 handshake completed. Warn in pragmatic (advisory-2) and cnsa (cnsa-1.0).

### tls.versions.tls13_unsupported

The baseline completed below TLS 1.3. Fail in both profiles (advisory-2).

### tls.versions.inconclusive

The version result could not be determined from an explicit alert or completed handshake. Outcome error; consult `errors[]` and the probe result.

## How to fix

### Caddy

Set the site's `protocols tls1.3` only after confirming all required clients support TLS 1.3.

### nginx

Use `ssl_protocols TLSv1.3;` when TLS 1.2 compatibility is no longer required. Verify the installed OpenSSL build supports TLS 1.3.

### HAProxy

Set the bind configuration's minimum TLS version to TLS 1.3 after checking client compatibility. Parameter spelling is version dependent and must be verified.

### Stalwart

Check the installed release's TLS version configuration. Keep TLS 1.2 if required for mail interoperability.

## How to verify

Run `pqgrade scan tls://host:443`, then test TLS 1.2 and TLS 1.3 separately with a standards-compliant TLS client.

## References

NSA advisory PP-26-4956 actions 2 and 5; CNSA 1.0.
