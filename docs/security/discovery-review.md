# Scoped peer-location review

Date: 2026-11-16. First-party review of signed peer locations, the bounded local directory and Direct-mode candidate dialing. Not an independent review or the final full-system audit.

Follow-up November 17: D03 is addressed for plans/links issued by a single live native owner in the [local revocation review](local-revocation-review.md). The original findings below remain historical; GUI integration and cross-process policy remain incomplete.

Follow-up: [encrypted cache review](discovery-cache-review.md) addresses D01's normal-restart loss and part of D04's persistence gap for the new persistent API. The raw memory directory, complete-backup rollback and other limitations below remain as scoped. This document records the preceding implementation.

## Audit and controls

The existing identity advertisement had no signed address field, so a caller had to supply an unrelated socket address. The new outer record binds the full advertisement and address order to the same expected Ed25519 identity. The underlying certificate/key-package binding and exact TLS certificate pin remain required. Network/application cryptography is unchanged. A signed address is a peer proposal, not proof of address ownership or reachability.

Strict bounded JSON parsing, exact field sets, at most eight literal addresses, canonical encodings, a positive sequence and bounded expiry precede signature acceptance. The maximum JSON size is 40,000 bytes. Scoped IPv6, IPv4-mapped IPv6, unspecified, multicast, limited broadcast and zero-port destinations are rejected. IPv4 subnet-directed broadcast cannot be identified without local subnet knowledge; exact local authorization remains required for every address. There is no DNS lookup or hostname/URL input.

The directory accepts an externally supplied expected identity, rejects older sequences and equal-sequence conflicts, and never silently evicts a valid entry to make space. Expired records lose address/key metadata on access/purge, but retain a bounded identity/sequence/block entry. Blocking clears usable records; unblocking requires a higher sequence. A successful old connection cannot overwrite a newer record through health feedback.

Exact local destination approval is consumed to construct a dial plan. No remote packet can construct that authorization object through deserialization. It is still a trusted-host contract: a future UI/API must enforce real local operator authorization. Import alone creates no socket. Privacy mode refuses before socket creation, including when valid Direct candidates exist. Every attempt uses the same pinned peer/certificate, with freshness checked before binding, each attempt and returned success. Candidate failure never changes identity, routing mode or application transport.

The dial owns an endpoint guard; failure/cancellation closes it and prevents further candidates. Quinn may retain UDP resources while QUIC connections drain; immediate OS-port release is not guaranteed. The test waits for eventual release and verifies that the next candidate receives no probe. Application data still goes through the shared A/B/C coordinator after mutual TLS and MLS confirmation.

## Remaining findings and deployment gates

| ID  | Scope                     | Disposition                                                                                                                                                                                                                                                                                                                 |
| --- | ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| D01 | Replay/freshness          | Sequence watermarks and address health are memory-only. Forgetting/restart loses anti-rollback history. Publishers must persist increasing sequence values themselves; no integrated sequence store exists yet. A signed record may be replayed within its lifetime on a fresh directory.                                   |
| D02 | Metadata and consent      | A location record associates public identity, IP/port, public TLS/MLS material, sequence and times. Do not publish it as anonymous discovery or distribute it by default. No GUI consent flow, private address exchange or automatic jurisdiction check was implemented.                                                    |
| D03 | Revocation                | A dial plan is an immutable snapshot. Contact blocking/record replacement does not revoke already-issued plans or close existing connections automatically. The host must discard/close them; integration with the desktop's block list remains absent.                                                                     |
| D04 | Abuse and resource limits | The directory is locally bounded (1–4096 entries), with eight candidates per record and existing five-second handshake limits per candidate. No public query listener is installed. A future network discovery service still needs rate limits, abuse controls, authenticated cache persistence and broader parser fuzzing. |
| D05 | Reachability and privacy  | No DHT, bootstrap network, WebRTC signaling, NAT traversal, relay routing, independent-device Internet validation or network-wide username search exists. Direct addresses require appropriate connectivity and expose peer IP information.                                                                                 |

Existing release blockers remain: Linux dependency advisories, incomplete key lifecycle/device revocation, full privacy/consent enforcement, independent security/legal review, separate Normal/Developer distributions and release signing. No collector, universal decryption key, account recovery, destructive response or remote administration feature was added.

See [peer-location protocol](../protocols/peer-locations.md) and [discovery validation](../architecture/discovery-validation.md) for actual test evidence.
