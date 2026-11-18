# Owned blocking-work boundary

Updated 2026-11-13. Implemented in the experimental `tripath-network` coordinator, outside the local desktop. This addresses the execution-boundary part of SC02; it does not establish GUI readiness, network scalability or a hard disk-operation deadline.

November 16 extension: [DiscoveryCache](../protocols/discovery-cache.md) now uses this same admission/execution pool and owned-state boundary for its encrypted directory and publisher counter. The 16/2 limits are shared with conversation work, not added per cache. Its workers also own no network handles; cancelled operations require reopening even when a commit completes.

November 17 extension: the cache retains a [local revocation capability](../protocols/local-dial-revocation.md) outside its worker. Cancelling a polled cache operation invalidates issued dial permissions immediately without waiting for worker-owned state to be dropped. This permission change does not interrupt a running disk commit or promise immediate key erasure.

## Ownership and resource limits

Explicit coordinator database operations, Argon2id create/unlock, durable message encryption/decryption and MLS confirmation steps execute through Tokio `spawn_blocking`. The networking task retains the connection and awaits the result. A worker never owns a transport handle and cannot send a packet, receipt or acknowledgment itself. The existing MLS, TLS, A/B/C framing, atomic storage and message protocols are unchanged.

The process admits at most 16 coordinator blocking jobs, including at most two submitted to Tokio's blocking pool at a time. Excess admission returns `WorkerBusy`; waiting for an execution slot is asynchronous. These are conservative local prototype limits, not network-wide bandwidth/file quotas. They are not yet exposed as user-configurable settings. They cover this coordinator, not every OS thread, raw low-level library caller, TLS operation or desktop command. Caller-created conversations and completed result buffers remain outside the admitted-job count; no whole-process memory benchmark is claimed.

`Owned<DurableConversation>` moves the entire vault into one job. No live ratchet or SQLite handle is shared with another command. The value returns only to the same successfully awaited operation. Borrowing the coordinator mutably prevents concurrent calls on that object. Plaintext/passphrase copies made for jobs are bounded and use existing zeroizing types; signing identity copies use their existing zeroize-on-drop implementation. This is not a total-memory-erasure guarantee.

## Cancellation and errors

Cancelling admitted work before it is submitted drops the operation and its owned data. A submitted job has an abort handle and a cancellation flag checked before invoking its operation. Once blocking work has started, cancellation cannot interrupt it safely: [Tokio spawn_blocking documentation](https://docs.rs/tokio/latest/tokio/task/fn.spawn_blocking.html). A SQL commit already underway may finish after cancellation. Its result and owned secrets are then dropped rather than reattached to a live session. No output packet or ACK is sent by that cancelled operation.

Cancellation/error of an active coordinator operation closes its connection. If the worker owned the vault when cancellation occurred, `into_vault()` returns `Worker`; reopen the encrypted file and establish fresh sessions. If no worker owns it, ordinary disconnect suspends the live ratchet and keeps local records available. A successfully committed message can remain pending even when its caller never received the message ID. Inspect reopened history/queue before retrying a user action; cancellation is not transaction rollback or remote unsend.

Worker panics become a bounded `Worker` error and do not return the owned state. The normal process panic hook is not replaced; hosts must keep diagnostics free of sensitive inputs. The existing durable layer still locks on integrity or persistence errors. A full admission limit refuses work before taking vault ownership; a coordinator error also closes its connection, so retry with fresh connection/session establishment as needed.

The 20-second protocol deadline covers the handshake including awaited crypto steps. It cannot kill an already-running worker. Create/unlock and later storage calls have no hard OS I/O deadline. Runtime shutdown may wait for blocking jobs, and a stuck filesystem can retain a worker slot. Final object destruction/SQLite handle closure and small identity checks are not a claimed asynchronous real-time boundary. A production host still needs shutdown policy, configurable budgets and resource measurements.

## API compatibility

This changes the unreleased coordinator Rust API only; the wire protocol and v3 vault format do not change. Add `.await` to `queue_text`, `history`, `queued`, `set_retention`, `delete_history`, `cancel_pending`, `conversation_id`, `session_id`, `history_gap` and `repair_invitation`. Creation, recovery, repair, send and receive remain async. `recovery_report()` and `disconnect()` remain synchronous; `into_vault()` now returns a Result.

Use `tripath_network::open_vault(path, passphrase, expected_owner, expected_peer).await` to perform the existing authenticated unlock/migration off an async thread. The returned low-level vault still has synchronous methods and no live session; pass it to `ConnectedConversation::recover` or `resume_repair`. Calling the raw `DurableConversation` API directly remains an explicit synchronous responsibility. No desktop IPC, public API, background service or agent authorization endpoint was added.

Tests use controlled gates solely to exercise worker timing, cancellation and admission. The integration test then performs a real encrypted SQLite commit and proves the cancelled connection cannot deliver it. This is not a throughput, disk-latency, flooding or large-network benchmark. See [validation](blocking-work-validation.md) for executed results.
