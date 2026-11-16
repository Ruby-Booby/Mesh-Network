# Fresh-session recovery validation

Date: 2026-11-12. Windows x86_64 MSVC, development only. This supersedes v1 saved-ratchet recovery; historical results remain in durable-validation.md. No source or release was published.

## Implemented behavior

- New encrypted vault records omit MLS ratchet secrets. Every reopen permits local history/queue management but blocks network encryption, packet export and receive processing until a fresh authenticated MLS session is installed.
- V1 snapshots are validated for migration, never returned as active conversations, then removed from the new record. Malformed snapshots and unsupported formats fail closed.
- Logical conversation IDs survive while MLS group IDs change. TPD2 authenticates the logical binding, type, message ID, creation time and text through MLS.
- Pending retained text is encrypted under fresh keys with its original ID/time. Lost-ACK retries suppress already received content and return fresh-session ACKs. Exact repeats within a live session return the saved ACK.
- Retention/deleted content is not secretly kept in a second plaintext outbox. Missing outgoing content is reported through queue diagnostics and RecoveryReport; cancellation stops local retries without claiming remote deletion or delivery.
- Stable received-ID deadlines cover allowed sender clock skew. Duplicate traffic neither recreates deleted text nor extends its original retention.

## Executed verification

- `cargo test --workspace`: **46 passed, 0 failed, 0 ignored**. Log: `.local/recovery-final-tests.log`. Core 11; crypto 1; identity 3; messaging 22 (17 durable/recovery tests); scheduler 2; storage 1; transport 2; peer integration 3; recovery integration 1. Empty doc-test targets are not counted.
- `cargo clippy --workspace --all-targets -- -D warnings`: passed. Log: `.local/recovery-final-clippy.log`.
- `cargo fmt --all -- --check`: passed.
- TypeScript type checking and all **5 UI tests passed**. No renderer, IPC or desktop networking behavior changed in this increment.
- Actual QUIC recovery test passed independently and in the workspace suite. It drops both sides' live session/transport objects after losing an ACK, reopens encrypted records, constructs fresh TLS credentials and MLS key packages, exchanges a Welcome through real loopback sockets, installs new groups, rejects old traffic and completes a duplicate-safe retry plus reverse-direction message.
- RustSec audit: zero reported vulnerabilities and five inherited warnings. Snapshot: `.local/recovery-rustsec.json`. npm audit: zero reported vulnerabilities, `.local/recovery-npm-audit.json`. Audit results are known advisory matches, not proof of safety.

Adversarial tests cover authentic backup restoration, copied vaults, wrong identities, same-session recovery rejection, different logical-conversation bindings, altered content reusing an ID, invalid/tampered traffic, quota rejection, expiry, storage corruption, conflicting writers, failed send/receive/recovery writes and canonical legacy migration. Fault injection is test-only SQLite triggers. The migration fixture reconstructs the prior schema with the same pinned library; it is not an old released-binary interoperability claim.

## Preserved and intentionally changed

Local account creation, contact/name management, draft UI, encrypted account vault and local retention remain intact. The desktop remains local-only. A/B/C framing, pinned TLS, default Privacy-mode refusal and explicit Direct-mode IP consent are unchanged. No collector or privileged developer credential exists.

Recovery intentionally changes the experimental Rust API and wire behavior. `open` no longer resumes a saved ratchet; callers must handle RecoveryRequired, establish a new group and inspect requeued/needs_resend. TPD2 is incompatible with unreleased TPD1. The separate desktop account vault format is unchanged. Missing outgoing content can prevent resend after restart; the adapter reports that tradeoff rather than retaining text beyond its configured lifetime.

## Unverified and release-blocking limits

No separate operating-system-process crash, real power loss or two-device Internet test was performed. The loopback test drops and reloads objects in one test process. No scalability, throughput or resource-exhaustion benchmarks were run. Test durations are not performance claims. Full fuzzing and independent security review are outstanding.

An older valid backup can lose delivery/history records or undo deletion. Re-encrypted content may appear again when the restored receiver has no receipt. Fresh-session recovery prevents the implemented API from reusing persisted ratchets; it does not detect rollback, reconstruct missing records, prevent running-VM restoration or revoke copied identities. See the updated scoped persistence review.

Networking coordination, asynchronous session establishment, discovery, privacy relays, volunteer mailboxes, group permissions, files, agent APIs and separate Normal/Developer distributions remain unfinished. Developer collection remains unavailable; legally reviewed policy and consent prerequisites do not exist. The five inherited Linux advisory warnings and professional security/legal reviews remain release gates.

The native executable was not rebuilt or re-smoked for this library-only change; the prior 15 native checks and build remain historical evidence in durable-validation.md. Cargo.lock is unchanged (SHA-256 `4b2317bdc5f6a7268548a7fa118f32f215ca22c9ba38c11b94fa53c79c199a9e`). No dependencies were added, so the existing license inventory remains applicable, with its unresolved notice work.

## Files and reproduction

Changed implementation: crates/messaging/src/durable.rs, crates/messaging/src/lib.rs, crates/transport/tests/recovery.rs. Updated architecture, API, security, README, adversarial-test mapping and actual legal/privacy/retention drafts. No final integrated audit or attorney approval is claimed.

```powershell
. .\scripts\Use-Toolchain.ps1
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
npm run typecheck
npm test
npm run format:check
```

Launch the existing local desktop with `scripts/Start-TriPath.ps1`. Exercise recovery through the documented Rust API or `cargo test -p tripath-transport --test recovery`. This is not a public daemon or working agent onboarding procedure.
