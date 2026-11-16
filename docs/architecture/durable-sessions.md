# Durable delivery records and fresh-session recovery

Updated: 2026-11-13. Native experimental Rust API only; the desktop remains local-only. The v3 record format adds an explicit history-gap marker for authorized empty-vault repair while preserving the v2 process-local ratchet design. This does not complete discovery, privacy routing, volunteer mailboxes or the unified network stage.

## Audit and decision

The v1 encrypted SQLite snapshot could be restored or copied with valid authentication and an old revision. A revision counter inside the same database cannot prove freshness. Restoring that state for encryption could reuse an MLS generation. A separate equally restorable file would not solve this.

Version 2 therefore keeps MLS ratchets in process memory only. Every open starts with no usable encryption session. A caller must establish a new two-member MLS group using fresh key packages, root-signed peer advertisements and authenticated connection establishment, then explicitly call recover on both peers. There is no custom encryption or replacement for MLS. The standard's key-schedule state requirements and reuse guard do not establish whole-database freshness: [RFC 9420 section 6.3.1](https://www.rfc-editor.org/rfc/rfc9420.html#section-6.3.1). The library's own [security notice](https://github.com/awslabs/mls-rs#security-notice) still reports no complete third-party security audit; this adapter is not independently audited either.

## Persistent and volatile state

One conversation uses a separate Argon2id/XChaCha20-Poly1305 encrypted SQLite vault. The current v3 payload contains:

- A stable logical conversation ID, current MLS group ID, expected local and peer identities.
- Retention, last persisted local mutation time, retained history and pending ciphertext.
- Current-session exact-packet receipts and encrypted ACKs.
- Stable received-message IDs, encrypted payload digests and original local receipt times for bounded duplicate suppression.
- An optional history-gap timestamp when local records were explicitly rebuilt empty; it persists for the conversation's lifetime and contains no message content.

New records contain no MLS snapshot or ratchet secrets. Identity keys remain in the separate identity vault. The stable conversation ID starts as the first MLS group ID; fresh sessions change the MLS ID without changing the logical ID.

An unlocked reopened vault supports history, retention, queue diagnostics and cancellation. It rejects new encryption, packet export and receive processing with RecoveryRequired. This check precedes the cached-ACK shortcut. Closing, locking or losing live state always requires another fresh session; changing only a QUIC connection while the live MLS state remains can still retry identical packets.

## Transaction boundary

Send stages an internal MLS clone, encrypts a typed envelope, and commits pending ciphertext and local history before exposing the packet. Receive stages authenticated decryption and validates author/type/conversation/ID/time/text before committing history, duplicate records and an encrypted ACK. The candidate live ratchet replaces the active ratchet only after the database write succeeds.

An integrity, stale-writer or commit failure locks the object. Invalid remote content cannot change committed state, authorize tools, delete files or trigger wiping. Input/quota failures publish no candidate packet. Cached reads authenticate the current encrypted row. No mutation serializes a live ratchet into a v2/v3 record.

## Recovery and retention

recover consumes a newly constructed Conversation, verifies the same owner and peer and a different current group ID, clears old per-packet receipt/ACK caches, and commits the new session ID. Old MLS ciphertext and ACKs cannot be processed in the new group.

Pending text still present in retained local history is encrypted under the fresh session with the same message ID and original creation time. No lifetime extension occurs. A receiver with its current delivery records suppresses the already accepted ID, verifies the original payload digest, and generates a fresh-session ACK without recreating content or extending its retention.

No extra plaintext outbox bypasses history retention. If expiration or manual deletion removed the sender's content, recovery discards the old packet, retains minimal queue metadata and reports ContentUnavailable/needs_resend. It never calls that delivered. The caller may explicitly cancel local retries; cancellation is not remote unsend. While the original session remains live, already committed ciphertext can still be retried after local history deletion.

Recovered sessions require both endpoints online for the new authenticated exchange. Partial recovery can temporarily leave the peers on different groups; another fresh exchange repairs this without reusing a group snapshot. This is an explicit availability tradeoff until a reviewed offline/pre-key protocol exists.

## Wire format and bounds

MLS ApplicationData contains magic TPD2, a one-byte kind, SHA-256 of the stable conversation ID (32 bytes), and a random 16-byte message ID. Text (kind 1) then carries an eight-byte big-endian creation time and validated UTF-8. ACK (kind 2) ends after the ID. The entire envelope is authenticated by MLS; the digest binds the logical conversation and is not a cryptographic protocol of its own. Unknown kinds, extra ACK bytes, invalid UTF-8/controls and mismatched conversation bindings are rejected.

Bounds: 32 pending entries, 128 history entries, 256 current-packet receipts, 256 received-ID records, 16 KiB per text and 8 MiB per vault payload. These protect this local prototype and are not network-wide file quotas. Pending entries expire at 24 hours from original creation; per-packet receipts expire at 24 hours from local receipt. Received-ID records last until 24 hours after the later of receipt or authenticated creation, at most 24 hours plus the allowed five-minute clock skew. Imported legacy IDs use that conservative maximum because their original creation time is unavailable. Duplicate content does not renew the received-ID deadline. History is independently retained for 1 hour, 1 day, 7 days or 30 days. Minimal encrypted delivery metadata may outlive text. No seven-day missed-message notice exists.

Reads, writes and reopen enforce expiry. No background retention worker runs in this adapter while closed/locked. Time must come from the host, never a remote API argument. There is no trusted-clock or secure-erasure guarantee.

## Compatibility

Version 3 keeps version 2's process-local ratchet design and adds only optional history-gap metadata for explicitly approved empty-vault repair. V2 migration preserves records without inventing a gap; v1 migration below also writes v3. Older binaries cannot read v3. See [repair protocol](../protocols/initial-repair.md) for the authorization boundary and marker retention.

Opening v1 validates its authenticated schema, canonical mls-rs 0.57.0 snapshot, membership and expected identities. The validation function returns no Conversation. Migration removes the snapshot, preserves history/pending metadata and imports incoming receipt IDs before an atomic save. Legacy receipts lack a content digest, so they suppress a matching ID without re-delivering content. A malformed legacy snapshot or failed migration is rejected.

Migration is one-way and the TPD2 wire format is incompatible with the unreleased TPD1 experiment. Both peers must upgrade and establish a fresh group. No existing local desktop vault format changes. Restorable copies of old backups may still contain old encrypted secrets; migration cannot erase those copies.

## Remaining security and availability limits

This prevents reactivating a ratchet from a persisted vault through the implemented API. It does not detect historical rollback, prevent restoration of an entire running VM/process, protect a compromised endpoint/RNG, or revoke copied identity keys. Restoring an older database can lose sent/received records, undo deletion, or let a freshly re-encrypted logical message appear again if its receipt is absent. Exact-once behavior is bounded by intact current records and their retention; it is not a guarantee across malicious rollback.

The separate tripath-network coordinator now confirms fresh sessions, handles application ACKs and bounds early reordered data; see ../protocols/session-coordinator.md. No membership update, asynchronous pre-key recovery, device revocation, post-compromise recovery guarantee, discovery/reconnect worker, sender-offline delivery or GUI networking exists. Current tests include restored/copied vaults, migration, failed commits, reorder, cancellation and real local QUIC recovery. They do not prove power-loss behavior, external-network interoperability, global anonymity or production security.
