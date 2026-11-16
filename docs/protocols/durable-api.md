# Experimental native durable-session API

Rust library only: tripath_messaging::durable. No desktop IPC, REST, MCP or public agent API exposes these calls. See [recovery design](../architecture/durable-sessions.md) for trust boundaries.

This low-level API is synchronous. Async hosts should use [the coordinator](session-coordinator.md), including `open_vault(...).await`, to run explicit storage and message crypto work through the bounded worker layer. Calling raw durable methods directly can block the calling thread.

## Lifecycle

DurableConversation::create(path, passphrase, conversation, retention_seconds, now) consumes an authenticated two-member Conversation and creates an encrypted vault without overwriting a file. Establish the session using PendingConversation::new/start/join and root-signed VerifiedPeer records first. Authenticate the peer connection separately. Never put passphrases in source, CLI arguments or logs.

open(path, passphrase, expected_owner_id, expected_peer_id, now) authenticates stored data, checks expected identities, migrates v1 if applicable and purges expired records. **Every open requires a fresh session before networking.** It never restores an encrypting/decrypting ratchet.

lock() drops held state and storage keys. is_unlocked() reports local vault access, not networking readiness. recovery_required(now) reports the separate session gate. conversation_id(now) returns the persistent logical conversation ID; session_id(now) returns the last/current MLS group ID. None proves current peer connectivity.

The host supplies local Unix seconds as now and must implement idle lock, local authentication and periodic retention processing. No background service is created.

## Fresh-session recovery

1. Generate new PendingConversation objects on both peers, new signed advertisements and an authenticated connection. Never restore a serialized pending signer or replay an old Welcome as recovery.
2. Use start/join to establish a fresh MLS group. Each party consumes its resulting Conversation with recover(conversation, now).
3. Inspect RecoveryReport { requeued, needs_resend }. Retained pending text is re-encrypted with its original message ID and time. Missing content is reported, not recreated or marked delivered.
4. Send packets returned by pending(now). The receiver uses stable received-ID records to suppress known content after authenticated decryption and returns a fresh-session ACK.

recover rejects a different owner/peer or the current group ID. It may also replace a still-live session when the peer restarted. Logical-conversation bindings inside MLS prevent a session from silently delivering into another local conversation. The raw API requires the host to coordinate the exchange and select the same logical conversation on each side. The new [session coordinator](session-coordinator.md) implements that exchange and typed queue/ACK traffic for an already authenticated connection; discovery and a reconnect worker remain absent.

An older authenticated vault is not proof of current history, deletion or delivery status. Fresh session construction prevents old-ratchet reuse, not loss of receipts absent from a backup.

## Send, receive and queue controls

- queue_text(text, now) requires a live session. It returns a random MessageId only after ciphertext and local Pending history commit.
- pending(now) requires a live session and returns only sendable PendingMessage { id, ciphertext, expires_at } records. Retry these exact bytes within that session through the shared A/B/C transport. A QUIC write is not delivery.
- queued(now) works before recovery and lists QueueEntry { id, expires_at, status }. Status is Ready, AwaitingSession or ContentUnavailable. This includes unsendable pending work that pending deliberately excludes.
- cancel_pending(id, now) stops local retries and marks retained Pending history Cancelled. It cannot recall content already received elsewhere.
- receive(ciphertext, now) requires a live session. TextStored(id) means content and ACK were committed; Acknowledged(id) removes matching pending work and marks retained history Delivered; Duplicate(id) causes no new history. If acknowledgement is present, return it to the same authenticated peer.

Exact-packet duplicates return the saved ACK within a live session. A fresh-session retry of the same ID and content creates a new ACK. Altered content reusing a known v2 ID is rejected. Migration of v1 receipts can suppress IDs but lacks a prior digest for comparison. Neither kind of duplicate recreates deleted history.

ReceiveOutcome returns no plaintext. Read committed content with history(now). A commit/integrity failure locks the vault and returns no newly created ciphertext, plaintext or success. Invalid remote packets leave the existing live ratchet intact.

## History and limits

history(now) returns LocalMessage with id, text, local timestamp and Pending/Delivered/Expired/Received/Cancelled status. Owned fields zeroize on drop; callers must not log or retain unauthorized copies.

set_retention(seconds, now) accepts 3600, 86400, 604800 or 2592000 and purges immediately. delete_history(id, now) removes local content. Already encrypted packets can still be retried during the current session, but deleted text cannot be re-encrypted after recovery. Minimal delivery records keep their separate bounded lifetime.

MAX_PENDING, MAX_HISTORY, MAX_RECEIPTS and MESSAGE_TTL describe local bounds. Capacity rejects new work rather than discarding older records. Pending work expires after 24 hours from original creation; recovery does not renew it. Per-packet receipts expire after 24 hours from receipt. Received-ID records cover 24 hours after the later of receipt or creation, at most 24 hours plus five minutes of allowed clock skew; imported v1 IDs use that maximum. No volunteer storage or missed-message notices exist.

## Errors and compatibility

Locked requires authenticated open; RecoveryRequired requires fresh-session establishment; Invalid rejects schema/identity/envelope mismatches; Capacity signals a local bound; Expired rejects old incoming text; Clock rejects timestamp overflow. Messaging and Storage contain bounded underlying errors.

Current v3 records contain no MLS snapshot and add an optional persistent history-gap timestamp for explicitly repaired empty vaults. V2 records migrate without inventing a gap; v1 snapshots are validated solely for migration and removed. Migration is one-way and cannot undo copied backups. TPD2 remains the message envelope. See initial-repair.md and ../architecture/initial-repair-validation.md for the repair API and latest evidence.

Tests: crates/messaging/src/durable.rs and crates/transport/tests/recovery.rs. Real QUIC recovery currently runs on loopback; no separate-device Internet claim is made.
