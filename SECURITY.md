# Security policy

Supported versions: latest stable release only. Pre-release snapshots are unsupported. Until 0.2.0, report issues against main.

Report vulnerabilities by email to `security@webdeploy.it` or using [GitHub private vulnerability reporting](https://github.com/WEBDEPLOY-Srl/pqcmap/security/advisories/new). Do not include credentials, private keys, or production scan output in a public issue.

`pqcmap` makes network connections to targets supplied by the operator. Run it only against systems you own or are authorised to test. TLS scans send handshakes only; SSH scans read the server banner and key-exchange initialization message without negotiating keys or authenticating.

Reports may describe a target's cryptographic weaknesses. Store and share them accordingly.
