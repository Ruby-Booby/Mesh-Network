# Missing-vault repair validation

Date: 2026-11-13. Windows x86_64 MSVC; incremental development only. No external publication or consumer release occurred.

This records the repair checkpoint before the subsequent [blocking-work follow-up](blocking-work-validation.md), which changes the coordinator API and lockfile hash and adds four Rust tests. The evidence below is preserved as executed at this checkpoint.

## Working changes

- The surviving conversation owner can issue a signed 24-hour proposal for its exact peer and logical conversation. Both sides explicitly select repair; the missing side also supplies a local empty-history approval.
- Fresh MLS confirmations bind the invitation ID and logical ID. The existing A/B/C transport, TLS pinning, fixed two-member roster and default Privacy-mode refusal are preserved.
- Repair creates a new encrypted vault, preserves the surviving history/queue, and records a local history-gap timestamp. Existing files cannot be overwritten. Lost history, receipts and private keys are not reconstructed.
- Record v3 supports the marker and migrates v2 without inventing one. V1 still validates and removes saved ratchets. The separate desktop account format is unchanged.
- A repair that creates one file but fails the survivor's commit can subsequently use ordinary recovery once both files exist.

## Executed checks

**71 Rust tests passed, 0 failed, 0 ignored** in cargo test --workspace. Log: .local/repair-workspace-tests.log. Breakdown: core 11, crypto 1, identity 5, messaging 29, network 15, scheduler 2, storage 1, transport 3, peer integration 3, recovery integration 1. Empty doc-test targets are excluded.

New coverage includes tampering with every signed invitation field; bounded/strict parsing; expiry and post-verification freshness; wrong identities, conversations and invitations; repair-purpose separation; older-format migration; persistent gap metadata; and existing-file protection. Real QUIC tests exercise both missing endpoint roles after actual initial filesystem failures, restarting the survivor, pending-ID/history preservation, bidirectional messaging after repair and a second failure during repair commit.

The initial-failure tests deliberately hold the failed peer's real authenticated connection long enough for its counterpart to persist, controlling the partial-success ordering. The filesystem failure is real, with an absent destination parent. Commit errors use explicitly test-only SQLite triggers. Cryptography and networking are not mocked. These are one-process object/reopen tests, not OS crashes or power-loss tests.

Formatting and Clippy with warnings denied passed (.local/repair-final-clippy.log). TypeScript/Vite build and **5 UI tests passed** (.local/repair-web-build.log, .local/repair-ui-tests.log). The rebuilt native Windows executable passed **15 real Tauri/WebView2 checks**: .local/native-test-I2rEYy/result.json, with launch/build logs in .local/repair-native-tests.log and .local/repair-native-build.log. The smoke uses isolated synthetic data and verifies accounts, signed cards, rename identity stability, contacts, drafts, escaping, retention, lock/unlock, wrong-password rejection, blocking, encrypted SQLite and responsive layout. No existing user app or occupied debug port was touched.

Current RustSec audit reports zero vulnerability entries and five inherited warnings (.local/repair-rustsec.json); npm reports zero vulnerabilities (.local/repair-npm-audit.json). The Rust warnings include Linux glib unsoundness and unmaintained components and remain release blockers. No advisory suppression was added. The regenerated license inventory remains 451 third-party package records with declared licenses, with 18 unresolved notice investigations; it is not counsel approval or a final binary SBOM.

Cargo.lock is unchanged: SHA-256 eb7b72ed6246ca5a0a5bcc00b505495039047f8d9fd0697591b2fa805dd7ee6b. Rebuilt debug executable SHA-256: 9ed1606838b838eb58f677732d94261c47ac68107d4154b28f51e11f8bb89abc. It is not a signed consumer artifact or Developer Edition.

## Remaining limits

Repair is an explicit Rust API, not an automatic remote recovery command or implemented GUI approval screen. The host must protect local authorization, independently verify identities and manage one local path per conversation. Invitations are not globally one-use, and the same locally approved proposal can be attempted at a different unused path. An expired invitation cannot start new repair work; already-authorized synchronous storage can finish after expiry. Missing history and receipt records remain missing, so exactly-once behavior across lost data is not guaranteed.

No distinct-device Internet, separate-process crash, power-loss, scalability or full parser-fuzz tests were run. No independent security/legal review is claimed. Synchronous storage-worker integration, discovery, privacy relays, offline mailboxes, groups, files, agent APIs and Normal/Developer distributions remain unfinished. Collection remains unavailable. See [scoped review](../security/initial-repair-review.md).

## Changes and reproduction

Added crates/identity/src/repair.rs and exported its signed/verified invitation types. Updated crates/messaging/src/durable.rs and establishment.rs for v3 metadata, local approval and repair binding; updated crates/network's coordinator/tests/manifest. No third-party package was added. Architecture, protocol, privacy/retention disclosures and security status were updated.

```powershell
. .\scripts\Use-Toolchain.ps1
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
npm run build
npm test
npm run format:check
```

The specific network repair tests can be run with cargo test -p tripath-network repair. [Protocol/API instructions](../protocols/initial-repair.md) document the caller's authorization obligations. The existing local desktop launches through scripts/Start-TriPath.ps1; repair is not yet exposed there.
