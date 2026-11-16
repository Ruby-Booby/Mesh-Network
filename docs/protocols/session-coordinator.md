# Experimental session coordinator

Updated: 2026-11-13. Implemented native Rust library: `tripath-network`, now with an owned blocking-work boundary. No desktop listener, public API, agent daemon, discovery or relay service is started. The existing synchronous raw library interfaces remain available for lower-level callers.

## Audit and boundary

The previous increment removed saved-ratchet restoration but left every caller to exchange a Welcome, choose recovery roles, verify both sides' context, install the fresh group and process acknowledgments. The coordinator owns those steps for an already authenticated `PeerConnection`. It does not create connections, infer permission for Direct mode or trust a username as an identity.

Create `PendingConversation` objects and current root-signed advertisements on each endpoint, independently verify expected stable IDs, and use the existing pinned TLS connection interface. Use fresh pending objects/advertisements on every retry. Privacy mode still refuses to bind because relay routing is unavailable; no downgrade is added.

The subsequent [peer-location API](peer-locations.md) can create that connection from manually exchanged signed address records and exact local destination approval. It tries only approved candidates for the same pinned identity; it is not a distributed discovery or privacy-routing service.

`crates/messaging/src/establishment.rs` implements application-level confirmations using the existing MLS encryption/author checks. `crates/network` composes messaging, encrypted storage and transport. Neither encryption nor the scheduler depends on the coordinator hiding its behavior.

## Exchange

The lower stable identity ID initiates, regardless of which endpoint opened the transport connection. Both peers choose the purpose locally: new conversation, or recovery of a specific existing logical conversation. A remote packet cannot select local creation, an on-disk path, credentials, retention or a new trust identity.

| Stage    | Sender    | Body                                                         |
| -------- | --------- | ------------------------------------------------------------ |
| OFFER    | Initiator | Existing MLS Welcome for a fresh two-member group            |
| READY    | Responder | MLS application message confirming the local purpose/binding |
| CONFIRM  | Initiator | MLS application message confirming the same binding          |
| FINISHED | Responder | MLS application message completing key/context confirmation  |
| DATA     | Either    | Existing TPD2 encrypted text or delivery ACK                 |

The confirmation plaintext is `TPS1`, a one-byte stage and a 32-byte SHA-256 digest over a domain separator, purpose, length and logical binding. New conversations bind the fresh MLS group ID; recovery binds the existing logical conversation ID. The entire proof is authenticated/encrypted by MLS, with the expected peer author and fresh group keys. No custom key agreement, encryption algorithm, MAC or signature primitive is introduced. Confirmation does not authorize ordinary-group collection or change membership.

Each handshake state is consumed once, has no public clone/serialization, and exposes the usable Conversation only after the expected proof. Wrong stages, bindings, authors, replays and corrupt ciphertext fail closed. Quinn supplies packet retransmission inside a connection; an interrupted application handshake is discarded and retried with fresh packages, not a saved ratchet or old Welcome.

## Framing and resource bounds

TNS1 envelopes carry a one-byte kind and body through `PeerConnection::send_ciphertext`, hence through the existing A/B/C scheduler and fixed 32 KiB transport frame. Coordinator messages are not sent on a bypass socket. Outer kinds are lifecycle framing; sensitive confirmations/text remain MLS encrypted. The mutual TLS hop also protects the envelope.

An envelope is at most 32,751 bytes including its five-byte header. Control bodies are at most 8,192 bytes. Unknown kinds/versions, empty bodies and oversized controls are rejected before MLS processing. While the initiator awaits FINISHED, it can buffer at most four DATA bodies (at most 130,984 bytes) that overtook FINISHED on separate QUIC streams. Buffered data is not decrypted or delivered before confirmation and local storage installation. A fifth early body or another unexpected control aborts the exchange. Full memory use also includes library/transport buffers; this is not an overall process-memory benchmark.

The network exchange has a 20-second deadline. Connection handshake and started-frame reads retain five-second limits. Waiting for a new application stream no longer expires at five seconds; the separate QUIC idle timeout is 30 seconds. No periodic keepalive, reconnect worker or background relay is installed. Long quiet connections can close and require fresh coordinated recovery. Deadline values are current local prototype defaults, not network-wide traffic policy. Explicit vault operations and MLS confirmation crypto now use an [owned blocking-work boundary](../architecture/blocking-work.md): at most 16 admitted jobs and two submitted to the blocking pool per process. Cancellation cannot stop an already-running commit. Configurable resource policies and deployment measurements remain required.

## Actual Rust API

`ConnectedConversation::create(connection, pending, path, passphrase, retention).await` confirms a new session, then creates the encrypted vault without overwriting an existing file. Local caller authorization is required; this is not automatic acceptance of a remote request.

`ConnectedConversation::recover(connection, pending, vault).await` consumes an unlocked existing durable vault, suspends its old live state, checks the pending local identity and connection's verified peer, confirms a fresh group for the existing logical ID, and installs it atomically. `recovery_report()` exposes the existing requeued/needs_resend report. The host remains responsible for finding/authenticating the peer and exchanging current advertisements.

`queue_text(text).await` persists a message locally. `send_pending().await` sends committed queued packets and returns the number handed to transport, **not delivered**. `receive().await` authenticates and commits received content/ACKs, sends a saved encrypted ACK when needed and returns ReceiveEvent. If ACK transmission fails, text may already be stored; a subsequent retry is deduplicated. Use `history().await` and `queued().await` to inspect committed state. Clocks come from the local host in this layer, not a remote request.

`set_retention`, `delete_history`, `cancel_pending`, `conversation_id`, `session_id`, `history_gap` and `repair_invitation` are also async. `disconnect()` closes the link and suspends a locally held live ratchet. `into_vault()` disconnects and returns a Result containing that vault, or `Worker` if a cancelled job took ownership. Use `open_vault(path, passphrase, expected_owner, expected_peer).await` to unlock existing records off the async thread. Every reopen still requires fresh session establishment.

Cancellation/error closes the link; pending committed work remains on disk. A running worker may finish its current commit, then drops its owned state without sending any packet or ACK. It cannot reattach to the cancelled caller. Reopen rather than treating cancellation as rollback; inspect the queue before repeating the user action. Ordinary dropping closes the connection; worker-owned secrets survive only until that running job completes. No bounded OS I/O or shutdown deadline is promised.

Errors are bounded Protocol, Timeout, Disconnected, ExistingVault, WorkerBusy, Worker, Transport, Messaging or Vault variants. Returned errors contain no plaintext or credentials. Worker panic payloads are not returned, but the process's normal panic hook is unchanged. No command interpreter, file opener, destructive wipe or remote setting change is connected to protocol bodies.

## Limits that remain material

FINISHED proves MLS key/context confirmation, not that both databases committed. Each local database commit is atomic; the pair is not a distributed transaction. A recovery storage failure can leave one endpoint on a newer group, repaired by another fresh exchange using both existing vaults. A partial initial creation can leave only one valid vault. The subsequent [signed missing-vault repair](initial-repair.md) provides an explicit local-approval workflow that creates an empty counterpart with the same logical ID. It does not recreate lost history or automatically discard the successful side.

Both peers must be online for establishment/recovery. Old backups can lose history/receipts; retention-deleted text cannot be recreated. No device revocation, asynchronous pre-key service, forward-secrecy/PCS deployment guarantee, full parser fuzzing, standalone OS-process crash test, separate-device Internet test or independent review is supplied by this coordinator. It is not a final full-system audit or production-ready messaging client.

The future networking host must also connect core contact blocking, first-run agreements, local authorization, idle locking and resource controls. This native library is not a public API that implements those host policies. Agent-facing and desktop integration remain gated on them.

Run the disposable real-socket example with:

```powershell
. .\scripts\Use-Toolchain.ps1
cargo run -p tripath-network --example coordinated -- --allow-direct
```

The example uses two synthetic identities, a disclosed fixture passphrase and temporary vaults on loopback only. It does not read a user account, persist a service or represent a second-device demonstration. Never use its fixture passphrase for real data.
