# dnssec.zone: DNSSEC zone state
Tool: dnssec-zone | Advisory actions: none

## What it checks

Finds the zone apex for a DNSSEC name and reports whether the apex publishes DNSKEY and DS records. The check distinguishes an unsigned zone, a DS without an apex DNSKEY, and an inconclusive query.

## How it checks it

The client walks toward the apex with SOA queries, bounded to 8 labels and 8 queries per candidate. It accepts an SOA owner only when it is the queried name or a label-wise ancestor; root and top-level SOAs are rejected. NXDOMAIN at any apex-walk step is inconclusive; its authority SOA is never treated as the candidate zone apex. This avoids grading a CNAME target or an unrelated CDN zone. Reaching a root or top-level boundary produces dnssec.zone.inconclusive. The resolved apex is queried for DNSKEY and DS. Results are observations only: the client does not validate signatures or the chain of trust.

## Why it matters

DNSSEC status depends on both the child zone and its parent delegation. A DNSKEY without a DS may be intentionally unsigned at the parent; a DS without a matching published key can break validation. An inconclusive walk or resolver error is not evidence that the zone is secure or unsigned.

## What to do

### BIND

Enable an explicit DNSSEC policy only after confirming that the zone data is writable for inline signing and the parent DS can be rolled over safely.

```conf
zone "example.org" {
    type primary;
    file "example.org.db";
    dnssec-policy "p384-transition";
    inline-signing yes;
};
```

### Knot DNS

Review the zone's KASP state and parent DS before enabling signing or changing algorithms.

```yaml
policy:
  - id: p384-transition
    algorithm: ecdsap384sha384
```

### PowerDNS

Inspect the key state, then stage a key and DS rollover with an explicit algorithm.

```sh
pdnsutil zone show example.org
pdnsutil zone list-keys example.org
```

## Results

### dnssec.zone.unsigned
Catalog: dnssec-zone pragmatic=info@local-policy; cnsa=info@local-policy

No DNSKEY was returned and no DS was found at the confirmed apex. If DNSSEC is intended, enable signing, publish DNSKEY, and add the corresponding DS at the parent after checking the rollout plan.

### dnssec.zone.ds_without_dnskey
Catalog: dnssec-zone pragmatic=error@none; cnsa=error@none

The parent-side DS exists but the apex query returned no DNSKEY. Verify that the DS names the active key and that all authoritative servers publish the same DNSKEY set.

### dnssec.zone.inconclusive
Catalog: dnssec-zone pragmatic=error@none; cnsa=error@none

The apex could not be established or the DNS query was inconclusive, including NXDOMAIN at any apex-walk step. Check the configured resolver, authoritative SOA answers, network reachability, and the supplied zone name. The tool withholds DNSSEC grades for this target.

## References

- [RFC 2308: Negative Caching of DNS Queries](https://www.rfc-editor.org/rfc/rfc2308.html)
- [RFC 4034: Resource Records for the DNS Security Extensions](https://www.rfc-editor.org/rfc/rfc4034.html)
- [DNSSEC zone records — BIND 9 Administrator Reference Manual](https://bind9.readthedocs.io/en/stable/dnssec.inc.html)
- [Knot DNS Configuration Reference](https://knot.pages.nic.cz/knot-dns/master/html/reference.html)
- [PowerDNS pdnsutil and DNSSEC](https://doc.powerdns.com/authoritative/dnssec/pdnsutil.html)
