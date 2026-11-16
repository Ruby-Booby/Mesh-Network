# Durable-session increment validation

Historical v1 results. V2 deliberately removes saved-ratchet restoration and requires fresh sessions; see [current recovery validation](recovery-validation.md). The results below describe the earlier implementation, not current recovery guarantees.

Date: 2026-11-12, Windows x86_64 MSVC. This increment extends the experimental native library. The desktop remains local-only, unified stage 4 remains partial and no consumer release was published.

## Tests completed

- Baseline messaging/storage/transport tests passed before changes: `.local/persistence-baseline.log`.
- `cargo test --workspace`: **39 passed, zero failed, zero ignored**. Log: `.local/durable-workspace-tests.log`. Breakdown: core 11, crypto 1, identity 3, messaging 15 (including ten new durable-session tests), scheduler 2, storage 1, transport 2, peer integration 3 and recovery integration 1. Empty doc-test targets are not counted as tests.
- `cargo clippy --workspace --all-targets -- -D warnings`: passed. Log: `.local/durable-clippy.log`.
- TypeScript/Vite production build and all five renderer tests passed. The rebuilt native debug app passed all 15 WebView2 smoke checks, including identity/contact/draft/retention/lock behavior and the 390px layout. Evidence: `.local/native-test-U1zg1h/result.json`.
- Real QUIC recovery integration passed independently: `.local/durable-network-tests.log`. It establishes MLS over a real socket, saves both sides, loses an ACK, drops live session/transport objects, reloads from encrypted SQLite, uses fresh TLS credentials and new QUIC endpoints, retries the exact ciphertext, returns the saved ACK and sends new text in the same MLS conversation.
- `cargo audit --json`: zero known vulnerabilities, five inherited advisory warnings, exit zero. Evidence: `.local/durable-rustsec.json`. Warnings remain unresolved and are not security clearance.
- `npm audit --json`: zero vulnerabilities, exit zero; evidence `.local/durable-npm-audit.json`. Rust formatting and repository Prettier checks passed after the final documentation changes.
- Updated license inventory remains 451 declared-license records and 18 missing root-notice investigations. The change introduces no new resolved third-party package versions. Direct use of existing SHA-256 and MLS storage types is recorded in the manifests/lockfile.

The recovered sessions run within one test process after all live session objects are dropped. This is not a forced operating-system crash, power-loss simulation or separate-device Internet test. The induced SQLite write errors are explicitly test-only triggers; production code has no simulated storage or networking path.

Current unsigned debug desktop SHA-256: `ac298e062fda55c7c60a11cb1b9631e0419a0a6ee46a7809edc11f7589c0d476`. Cargo.lock SHA-256: `4b2317bdc5f6a7268548a7fa118f32f215ca22c9ba38c11b94fa53c79c199a9e`. These identify tested local artifacts, not approved release packages.

## Behaviors proved by this test suite

1. Sender restart after commit preserves the exact queued ciphertext and conversation ID; generating the next message after recovery works.
2. Recipient restart after committing content but before transmitting its ACK returns the same saved ACK, without duplicate history.
3. Authenticated ACKs clear pending packets and mark retained history delivered; damaged ACKs cannot report delivery. Duplicate ACKs survive restart without repeated effects.
4. Message and ACK reordering survive snapshot reload. Corrupted MLS packets do not burn the legitimate packet's ratchet key.
5. A failed sender or receiver commit locks the durable object, exposes no new ciphertext/ACK/plaintext result, and allows a clean retry after authenticated reopen of the last committed state.
6. Wrong passphrases/identity expectations, incompatible snapshot schema, trailing snapshot bytes, storage corruption and stale writers are rejected.
7. Retention and manual deletion remove local text without reintroducing it on a packet retry. Outbox expiration marks retained outgoing history expired. Old ciphertext cannot be decrypted again after its retry receipt has expired.
8. The pending-message quota rejects new work without consuming a send generation or silently dropping existing entries. Malformed/unsupported authenticated envelopes do not become executable instructions or history.
9. Synthetic private text, the local identity ID and conversation ID are absent from raw SQLite file bytes. This supplements the existing authenticated-encryption tests; substring checks alone are not a proof of confidentiality.

## Unfinished and blocked

No discovery, privacy relays, automatic retry daemon, initial Welcome/pre-key persistence, volunteer offline mailbox, missed-message notices, rotating group membership, file transfer, public API, desktop networking or Developer Edition has been completed. Whole-database rollback/forking remains a high-priority consumer-release blocker; see [scoped security review](../security/persistence-review.md). No independent security review, legal approval or full-system final audit is claimed. No scale benchmarks were performed.

## Changed areas

- `crates/messaging/src/durable.rs`: encrypted persistence, outbox, history, receipts, retention and ten adversarial/recovery tests. `src/lib.rs`: supported MLS snapshot import/export, validated restore and shared bounded payload processing. The crate manifest adds direct use of already-resolved storage/crypto/serialization dependencies.
- `crates/storage/src/lib.rs`: integrity-checked current-row reads before exposing cached queue data. Existing vault format and local-account workflows are preserved.
- `crates/transport/tests/recovery.rs` and its dev manifest: real connection replacement and lost-ACK recovery test. Transport production behavior and privacy refusal are preserved.
- `Cargo.lock`, README, architecture/protocol/security documents, legal operating-model/privacy/retention drafts, dependency inventory and adversarial-test mapping now reflect this increment. No renderer behavior, privileged collector or external service was added.

## Reproduce

```powershell
. .\scripts\Use-Toolchain.ps1
cargo test -p tripath-messaging durable::tests
cargo test -p tripath-transport --test recovery
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

These commands use fresh synthetic vaults in temporary directories. They do not modify the normal desktop account. Library usage is documented in [durable API](../protocols/durable-api.md); the desktop can still be launched with `scripts/Start-TriPath.ps1`.
