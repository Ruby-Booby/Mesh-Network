# Scoped persistence security review

Updated: 2026-11-12. First-party implementation review, not an independent assessment or the required final integrated audit. No agent-facing API or desktop network listener was added.

## DP01: saved-ratchet rollback

Original severity: **High for consumer deployment.** The v1 authenticated SQLite snapshot could be restored/forked with old MLS state. Its revision was not a trusted freshness anchor. Warning users about backups was insufficient.

Implemented mitigation: v2 never persists live MLS ratchets. Every open requires a newly established authenticated MLS session before sending, exporting packets, processing received packets or returning a cached ACK. The compatibility validator checks v1 snapshots but returns no Conversation; migration removes the serialized keys. New session construction uses the existing MLS library and authenticated identity binding. It is not an invented encryption scheme or hardware anti-rollback claim.

Tests restore an authentic pre-send database and copy a vault to another path. Neither can emit/accept traffic before fresh establishment. Copied vaults establish different group IDs and cannot interchange packets. Old-session packets/ACKs fail after recovery. Logical conversation IDs stay stable and are bound inside encrypted application envelopes.

Disposition: the **saved-ratchet reactivation path is fixed within the tested Rust API**. This does not close every rollback threat or establish consumer readiness. See R01/R02 below.

## Current transaction controls

- Candidate live ratchets are adopted only after encrypted database commits; failed sends/receives/recovery expose no new packet/ACK/success and lock held state.
- New records contain no ratchet snapshot. Expected identities, versioned schema, per-record limits and legacy canonical snapshot validation fail closed.
- Exact duplicates use an authenticated current-record lookup. Fresh-session retries authenticate before comparing stable IDs/digests and generating fresh ACKs; they do not recreate deleted history.
- TPD2 binds the logical conversation ID, message type, message ID and original time inside MLS. Wrong-conversation, altered-ID content, unsupported types and malformed packets fail without consuming the legitimate packet's ratchet key.
- Sender retention is not bypassed by a hidden plaintext outbox. Unavailable content remains visible in queue diagnostics, with explicit cancellation or original expiration.
- Clock-skew-aware received-ID deadlines cover the entire accepted text lifetime, up to 24 hours plus five minutes; duplicate traffic does not extend content retention or the original ID deadline.
- No collector, remote execution, remote administration or destructive response was introduced.

## Remaining findings

| ID  | Severity / scope                   | Finding and disposition                                                                                                                                                                                                                                                                                                                                                     |
| --- | ---------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| R01 | Medium / historical integrity      | Whole-database restoration can lose receipts/history or undo deletion. Freshly re-encrypted content may appear again if the restored database predates its receipt. No trusted monotonic history anchor, rollback detection or exactly-once guarantee across restoration exists. Restoring a running VM/process and copied identity revocation are outside this mitigation. |
| R02 | Medium / recovery availability     | Both peers must be online after loss of live state. Retention-deleted outgoing text cannot be re-encrypted. The subsequent network coordinator handles confirmed fresh exchange, but partial initial vault creation, persistent invitations/pre-keys, membership changes, device revocation and a PCS guarantee remain absent. See coordinator-review.md.                   |
| R03 | Medium / deployment evidence       | Synthetic storage fault injection and local socket tests do not prove power-loss durability, resistance to sustained flooding, cross-device Internet delivery or parser safety for all malformed inputs. Fuzzing, resource benchmarks and independent review remain required.                                                                                               |
| R04 | Low / clock trust                  | The host supplies time. Mutation timestamps prevent ordinary reads from reviving already-purged records, but no trusted-clock or whole-history rollback protection exists. Remote callers must not choose host timestamps.                                                                                                                                                  |
| R05 | Existing platform/release blockers | Five inherited Linux-side dependency warnings, including glib unsoundness, remain in the last audit. Separate editions, legal agreement flows, signed releases, notices, counsel approval and independent assessment remain unfinished.                                                                                                                                     |

Current evidence: [recovery validation](../architecture/recovery-validation.md). [V1 validation](../architecture/durable-validation.md) remains historical. This review is scoped to encrypted delivery records and recovery, not a final full-system security audit.
