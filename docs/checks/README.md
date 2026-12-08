# Check guides

Each check guide documents what is checked, the probe or parse method, why the result matters, remediation, every catalog reason, and references.

| Check ID | Title | Tool(s) | Advisory actions | Summary | Documentation |
|---|---|---|---|---|---|
| ssh.kex | SSH key exchange algorithms | ssh, ssh-client-config, sshd-config | 1, 2, 6 | Grades SSH key exchange algorithms advertised in KEXINIT. | [Guide](ssh.kex.md) |
| ssh.hostkeys | SSH host key algorithms | ssh, ssh-client-config, sshd-config | 3, 4 | Grades host-key algorithm names advertised in KEXINIT. | [Guide](ssh.hostkeys.md) |
| ssh.version | SSH server version banner | ssh | 5 | Uses the SSH implementation banner as an informational upgrade hint. | [Guide](ssh.version.md) |
| tls.certificate | TLS certificate keys | tls, smtp-starttls, imap-starttls, pop3-starttls, ldap-starttls, pgsql-tls, mysql-tls, x509-file, jwks-file | 3, 4 | Grades the remote leaf public key, signature algorithm, and recorded chain keys. | [Guide](tls.certificate.md) |
| tls.groups | TLS key exchange groups | tls, smtp-starttls, imap-starttls, pop3-starttls, ldap-starttls, pgsql-tls, mysql-tls, quic | 1, 2, 6 | Grades the selected group and single-group acceptance. | [Guide](tls.groups.md) |
| quic.transport | QUIC transport support | quic | 2 | Reports QUIC v1 acceptance, address-validation Retry, version negotiation, or inconclusive observation. | [Guide](quic.transport.md) |
| tls.versions | TLS protocol versions | tls, smtp-starttls, imap-starttls, pop3-starttls, ldap-starttls, pgsql-tls, mysql-tls | 2, 5 | Checks TLS 1.3 baseline and TLS 1.2 acceptance. | [Guide](tls.versions.md) |
| starttls.offered | STARTTLS availability | smtp-starttls, imap-starttls, pop3-starttls, ldap-starttls, pgsql-tls, mysql-tls | 2 | Checks advertised SMTP, IMAP STARTTLS, POP3 STLS, LDAP StartTLS or database TLS support. | [Guide](starttls.offered.md) |
| sshd.config | OpenSSH server configuration evidence | sshd-config | 1, 2, 6 | Records how the offered SSH algorithm lists were derived from the server configuration. | [Guide](sshd.config.md) |
| sshconfig.config | OpenSSH client configuration evidence | ssh-client-config | 1, 2, 6 | Records how the proposed SSH algorithm lists were derived from the client configuration. | [Guide](sshconfig.config.md) |
| wireguard.psk | WireGuard preshared keys | wireguard-config | 2, 6 | Checks that every WireGuard peer has a preshared key. | [Guide](wireguard.psk.md) |
| caddy.tls | Caddy TLS configuration | caddyfile | 1, 2, 3, 5 | Grades Caddy's curves, minimum TLS version and certificate key type per site. | [Guide](caddy.tls.md) |
| gnupg.keys | GnuPG key algorithms | gnupg-keyring | 1, 3, 4 | Grades the algorithm of each key in the effective user's GnuPG keyring. | [Guide](gnupg.keys.md) |
| dnssec.keys | DNSSEC signing algorithms | dnssec-zone | 1, 3 | Grades DNSKEY signing algorithms and RSA modulus sizes; IANA status is evidence. | [Guide](dnssec.keys.md) |
| dnssec.ds | DNSSEC delegation digests | dnssec-zone | none | Grades published DS digest types and reports absent DS records. | [Guide](dnssec.ds.md) |
| dnssec.zone | DNSSEC zone state | dnssec-zone | none | Reports unsigned zones, inconsistent DS/DNSKEY publication, and inconclusive queries. | [Guide](dnssec.zone.md) |
| dkim.key | DKIM public keys | dkim-record | 1, 3 | Grades supported DKIM RSA and Ed25519 public keys. | [Guide](dkim.key.md) |
| dkim.record | DKIM record properties | dkim-record | none | Reports SHA-1 permission, revoked or testing keys, missing records, and invalid or multiple records. | [Guide](dkim.record.md) |
| tlsconf.groups | TLS key exchange groups in server configuration | nginx-config, apache-config, haproxy-config, openssl-cnf | 1, 2, 5 | Grades host-side TLS policy and finite-field DH settings. | [Guide](tlsconf.groups.md) |
| tlsconf.protocols | TLS protocol versions in server configuration | nginx-config, apache-config, haproxy-config, openssl-cnf | 1, 2, 5 | Grades host-side TLS policy and finite-field DH settings. | [Guide](tlsconf.protocols.md) |
| tlsconf.dhparam | Finite-field DH parameters in server configuration | nginx-config, apache-config, haproxy-config, openssl-cnf | 2 | Grades host-side TLS policy and finite-field DH settings. | [Guide](tlsconf.dhparam.md) |
| openvpn.tlscrypt | OpenVPN control channel encryption | openvpn-config | 2, 6 | Checks that an OpenVPN TLS context wraps its control channel with tls-crypt or tls-crypt-v2. | [Guide](openvpn.tlscrypt.md) |
