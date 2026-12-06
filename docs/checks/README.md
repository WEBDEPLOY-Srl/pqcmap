# Check guides

Each check guide documents what is checked, the probe or parse method, why the result matters, remediation, every catalog reason, and references.

| Check ID | Title | Tool(s) | Advisory actions | Summary | Documentation |
|---|---|---|---|---|---|
| ssh.kex | SSH key exchange algorithms | ssh | 1, 2, 6 | Grades SSH key exchange algorithms advertised in KEXINIT. | [Guide](ssh.kex.md) |
| ssh.hostkeys | SSH host key algorithms | ssh | 3, 4 | Grades host-key algorithm names advertised in KEXINIT. | [Guide](ssh.hostkeys.md) |
| ssh.version | SSH server version banner | ssh | 5 | Uses the SSH implementation banner as an informational upgrade hint. | [Guide](ssh.version.md) |
| tls.certificate | TLS certificate keys | tls, smtp-starttls, imap-starttls | 3, 4 | Grades the remote leaf public key, signature algorithm, and recorded chain keys. | [Guide](tls.certificate.md) |
| tls.groups | TLS key exchange groups | tls, smtp-starttls, imap-starttls | 1, 2, 6 | Grades the selected group and single-group acceptance. | [Guide](tls.groups.md) |
| tls.versions | TLS protocol versions | tls, smtp-starttls, imap-starttls | 2, 5 | Checks TLS 1.3 baseline and TLS 1.2 acceptance. | [Guide](tls.versions.md) |
| starttls.offered | STARTTLS availability | smtp-starttls, imap-starttls | 2 | Checks the advertised SMTP or IMAP STARTTLS upgrade. | [Guide](starttls.offered.md) |
