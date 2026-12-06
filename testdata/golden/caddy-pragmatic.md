# pqgrade report

Profile: **pragmatic**

Generated: 2026-12-04T10:00:00Z

## Targets

| Target | Host | Name | Tool | Verdict | Findings |
|---|---|---|---|---|---|
| tls&#58;//127.0.0.1:&lt;port&gt; |  | example.org | tls | warn | 5 |

## Findings

| Target | Check | Reason | Outcome | Guidance |
|---|---|---|---|---|
| tls&#58;//127.0.0.1:&lt;port&gt; | tls.certificate | tls.certificate.key\_p256 | warn | Leaf uses ECDSA P-256; issuer CN: "example.org" |
| tls&#58;//127.0.0.1:&lt;port&gt; | tls.groups | tls.groups.classical\_accepted\_alone | warn | X25519 or P-256 accepted alone; accepted alone: X25519, P-256 |
| tls&#58;//127.0.0.1:&lt;port&gt; | tls.groups | tls.groups.default\_hybrid | pass | Post-quantum hybrid selected; selected: X25519MLKEM768 |
| tls&#58;//127.0.0.1:&lt;port&gt; | tls.groups | tls.groups.no\_interim\_fallback | info | P-384 and P-521 both rejected alone; P-384: rejected, P-521: rejected |
| tls&#58;//127.0.0.1:&lt;port&gt; | tls.versions | tls.versions.tls12\_accepted | warn | TLS 1.2 accepted |

## Summary

1 targets: 0 pass, 1 warn, 0 fail, 0 error
