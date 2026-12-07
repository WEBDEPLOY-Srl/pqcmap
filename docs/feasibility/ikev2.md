# IKEv2 feasibility

Status checked 2026-12-07.

## Decision

No active IKEv2 probe in pqcmap 0.3.0 or 0.4.0 unless IPsec enters the assessed fleet. The coverage row `ipsec-ike` remains `no_tool`. A local audit of strongSwan's `swanctl.conf` proposals is the safer host-side direction if IPsec configuration becomes part of the fleet.

## Why an active probe is different

An IKEv2 initiator does not get a useful key-exchange observation from a banner. It must send a real `IKE_SA_INIT` request containing a proposal, a `KE` payload and a nonce. A responder can allocate a half-open IKE SA while waiting for the exchange to finish. The probe would then abandon that state without sending IKE_AUTH or establishing a CHILD SA. [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296.html) describes the IKE_SA_INIT payloads and the COOKIE response used for denial-of-service protection. [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html) adds up to seven further key exchanges, carried in IKE_INTERMEDIATE exchanges after IKE_SA_INIT.

For a concrete implementation, strongSwan documents a 30 second default `charon.half_open_timeout`. Its cookie mechanism activates at a configured number of half-open IKE SAs; the current documented default `charon.cookie_threshold` is 30, with a per-peer threshold of 3. These are daemon defaults, not protocol requirements, and administrators can change them. Repeated probes can therefore consume responder state or exercise load-triggered cookie behavior even when the client never authenticates. [strongSwan job priority and half-open SA limits](https://docs.strongswan.org/docs/latest/config/jobPriority.html), [strongswan.conf cookie settings](https://docs2.strongswan.org/docs/latest/config/strongswanConf.html).

## ML-KEM identifier status

`RFC 9370` assigns Transform Types 6 through 12 to ADDKE1 through ADDKE7; those values identify additional-exchange positions, not ML-KEM algorithms. The current `draft-ietf-ipsecme-ikev2-mlkem-09` proposes Key Exchange Method IDs 35 for ML-KEM-512, 36 for ML-KEM-768 and 37 for ML-KEM-1024. The July 2026 draft allows ML-KEM-512 in IKE_SA_INIT (MAY). It warns that ML-KEM-768 and ML-KEM-1024 payloads may exceed typical path MTUs; for UDP without PMTU discovery, it says implementations SHOULD NOT use those variants in IKE_SA_INIT where the PMTU is unknown or restricted. RFC 9370 provides IKE_INTERMEDIATE exchanges for additional key exchanges, where IKEv2 fragmentation can be used.

As of this check, the IANA registry lists those three values with draft -09 as their reference, while the Datatracker reports IANA review as “Version Changed - Review Needed” and the RFC Editor status as “In Progress (First Edit)”. Treat the numbers here as **draft-associated identifiers**, not assignments defined by a published ML-KEM IKEv2 RFC.

Sources: [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html); [current IANA IKEv2 parameters registry](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml); [Datatracker status for draft -09](https://datatracker.ietf.org/doc/draft-ietf-ipsecme-ikev2-mlkem/); [draft -09 text](https://datatracker.ietf.org/doc/html/draft-ietf-ipsecme-ikev2-mlkem-09).

## Host-side alternative

When the fleet uses strongSwan, a local `swanctl.conf` audit could inspect configured IKE proposals without sending IKE_SA_INIT or creating responder state. The proposal syntax includes the encryption, integrity, PRF and key-exchange methods, and supports the ADDKE proposal keywords described by strongSwan. Such an audit would need its own parser, bounds, defaults and check design; it is not included in this feasibility study. [strongSwan proposal configuration](https://docs.strongswan.org/docs/latest/config/proposals.html), [swanctl.conf](https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html).
