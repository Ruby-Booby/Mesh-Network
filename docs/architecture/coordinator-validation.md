# Session coordinator validation

Date: 2026-11-12, Windows x86_64 MSVC. Incremental library work; unified networking remains partial. No external publication or consumer release occurred.

## Implemented and preserved

The new tripath-network crate coordinates fresh MLS establishment/recovery over an existing authenticated connection. It confirms local purpose and conversation binding, owns connection cleanup, handles queued encrypted traffic/ACKs, bounds early reordered data and suspends live keys on interrupted operations. Existing low-level interfaces remain available. Every coordinator frame uses the existing A/B/C transport; no fourth channel or Direct-mode fallback was added.

Waiting for a message now differs from reading an incomplete packet. Started-frame reads retain a five-second limit, QUIC has a separate 30-second idle deadline and lifecycle exchange has a 20-second deadline. A disposable loopback executable exercises the coordinator.

Desktop accounts, usernames, contacts, encrypted drafts and retention remain unchanged. Cargo tree confirms that the desktop does not depend on messaging, transport or network crates (.local/coordinator-desktop-tree.txt). This is not proof of completed Normal/Developer isolation; separate editions remain unfinished. No collector, enrollment credential or master key was introduced.

## Executed checks

- **61 Rust tests passed, 0 failed, 0 ignored.** .local/coordinator-workspace-tests.log. Core 11, crypto 1, identity 3, messaging 25, network 11, scheduler 2, storage 1, transport 3, peer integration 3, recovery integration 1. Empty doc-test targets are excluded.
- Three confirmation tests cover success, mismatched purposes/IDs, wrong steps, tampering and cross-session replay (.local/coordinator-confirmation-tests.log).
- Eleven coordinator tests cover real QUIC creation/recovery, lost-ACK deduplication, wrong identity/purpose, malformed controls, early-data reorder/overflow, polled/unpolled cancellation, interrupted application operations, failed recovery commits and quiet periods beyond five seconds (.local/coordinator-network-final-tests.log).
- Transport additionally tests a started frame that never completes. Existing certificate rejection, privacy refusal, frame/replay and all-track tests pass.
- Clippy with warnings denied passed for all workspace targets, including the example (.local/coordinator-final-clippy.log). Rust formatting passed.
- TypeScript checking and **5 UI tests passed** (.local/coordinator-ui-tests.log). Desktop/renderer implementation did not change; prior native smoke results remain historical, not newly executed checks.
- RustSec reports zero vulnerability entries and five inherited warnings (.local/coordinator-rustsec.json), including Linux glib unsoundness and unmaintained components. They remain release blockers, with no suppression.
- npm audit reports zero vulnerability entries (.local/coordinator-npm-audit.json).
- Updated Windows license inventory still has **451 third-party package records**, all with declared licenses; **18 need notice investigation**. No new third-party library was added. This is not legal clearance or a final binary SBOM. Cargo.lock SHA-256: eb7b72ed6246ca5a0a5bcc00b505495039047f8d9fd0697591b2fa805dd7ee6b.

The diagnostic exited with code 2 without explicit Direct consent (.local/coordinator-demo-refusal.log). With --allow-direct it passed session confirmation, encrypted content persistence, authenticated ACK processing and queue removal (.local/coordinator-demo.log). It uses synthetic identities and disposable vaults; it does not read an existing user account.

## Evidence limits and open issues

Tests use real loopback sockets in one process. No separate Internet-device, OS-process crash, power-loss, parser-fuzz, independent-review or scalability/throughput test was performed. Expensive fixtures are serialized to avoid CPU contention masquerading as network timeouts. Durations are not performance measurements.

FINISHED confirms keys/context, not a distributed database commit. Recovery can repair partial group replacement when both vaults exist; initial creation that saves only one vault still needs a durable invitation or authorized rebuilding design. Synchronous storage/KDF work needs a blocking-worker boundary before GUI/daemon integration. There is no discovery, periodic keepalive or reconnect service. Backup/history rollback and retention limits remain.

No privacy relays, volunteer mailboxes, groups, files, signed updater, agent API/MCP/A2A, jurisdiction/consent engine or Developer Edition is completed. Core contact blocking and legal acceptance are not yet integrated into a networking host. Collection remains unavailable. Professional legal/security reviews and release approval remain outstanding. See [scoped review](../security/coordinator-review.md), not a final integrated audit.

## Files and reproduction

Added crates/network (manifest, coordinator, tests and example) and crates/messaging/src/establishment.rs. Updated workspace manifests/lock, messaging lifecycle helpers, transport timing/ownership, documentation and license inventory. No desktop/renderer implementation changed.

```powershell
. .\scripts\Use-Toolchain.ps1
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
npm run typecheck
npm test
npm run format:check
cargo run -p tripath-network --example coordinated -- --allow-direct
```

The existing local desktop launches through scripts/Start-TriPath.ps1. [Coordinator API and limitations](../protocols/session-coordinator.md) describe actual usage. The diagnostic is not a user messenger or agent onboarding procedure.
