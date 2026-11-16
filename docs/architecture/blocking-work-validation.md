# Blocking-work validation

Date: 2026-11-13. Windows x86_64 MSVC. This follows the [missing-vault repair increment](initial-repair-validation.md). No release or external publication occurred.

## Implemented and preserved

The native coordinator now moves explicit encrypted-vault operations and MLS confirmation steps into owned blocking jobs. Admission is bounded to 16 jobs per process and submission to two at a time. Cancellation closes the connection; a running worker may complete its local commit but cannot send a packet/ACK or return its vault to the cancelled operation. Async unlock is available through `open_vault`.

Existing signed repair proposals, local empty-history approval, fixed two-member MLS, pinned mutual TLS, A/B/C framing, stable message IDs, queue/ACK recovery, retention and no-overwrite storage remain covered. No wire or v3 database format changed. The unreleased coordinator methods for local records now require `.await`; `into_vault` returns a Result. The synchronous raw adapter remains available and explicitly documented.

Changed implementation: `crates/network/src/worker.rs` (new), `src/lib.rs`, `src/tests.rs`, `examples/coordinated.rs`, `Cargo.toml` and workspace `Cargo.lock`. The already-used zeroize package is now a direct network dependency, and Tokio sync is an explicit production feature. No third-party package version changed. Protocol, architecture, scoped security review and actual-operating/retention documents were updated.

## Executed verification

- Focused network tests: **19 passed, 0 failed, 0 ignored** (`.local/worker-network-tests.log`).
- Full Rust workspace: **75 passed, 0 failed, 0 ignored** (`.local/worker-workspace-tests.log`). Breakdown: core 11, crypto 1, identity 5, messaging 29, network 19, scheduler 2, storage 1, transport 3, peer integration 3, recovery integration 1. Empty doc-test targets are not counted.
- Clippy across workspace/all targets with warnings denied passed (`.local/worker-clippy.log`). Rust formatting and repository Prettier checks passed (`.local/worker-final-format.log`).
- Updated real-QUIC coordinator example passed with explicit `--allow-direct`: fresh confirmation, encrypted storage, ACK processing and cleared queue (`.local/worker-example.log`). This uses synthetic temporary loopback data only.
- The earlier repair increment in this work session passed five UI tests, TypeScript/Vite build and 15 real native Windows checks. No desktop/renderer implementation changed in the worker follow-up, so those checks were not unnecessarily repeated. Exact logs and native evidence are linked from the repair validation report.

Four new worker tests cover async timers while a blocking operation is held, capacity refusal before ownership transfer, cancellation of waiting work without executing it, loss/drop of in-flight ownership, worker panic handling and an actual encrypted SQLite commit after cancellation. The integration test checks that the peer receives nothing, async wrong-password unlock fails, and a correct reopen requires fresh sessions while preserving the pending message. Controlled gates/panics are test-only; the vault and QUIC communication are real. These tests are not OS crashes, power failures or production load benchmarks.

RustSec reports zero vulnerability entries and five inherited warnings: four unmaintained components and one Linux glib unsoundness warning (`.local/worker-rustsec.json`). No suppression was added. Earlier unchanged npm dependencies reported zero vulnerabilities (`.local/repair-npm-audit.json`). The regenerated licensing inventory remains 451 declared-license package records and 18 unresolved notice investigations; professional licensing review remains required.

Current Cargo.lock SHA-256: `768d0b74ce3ed922caa9d1904fd6d36ed17714faad96f5b28fa35f654cee2ea7`. The unchanged local-only debug executable remains `9ed1606838b838eb58f677732d94261c47ac68107d4154b28f51e11f8bb89abc`; it is not a signed consumer or Developer Edition artifact.

## Limits and next work

The worker boundary addresses the execution part of SC02, not all deployment resource behavior. Kernel/SQLite stalls cannot be forcibly cancelled; jobs already running may delay shutdown. Budgets are prototype process constants, not operator settings. Raw low-level APIs, final object cleanup and total retained process memory remain outside the offload/admission guarantees. See [design](blocking-work.md) and [scoped review](../security/blocking-work-review.md).

Discovery/address exchange, reviewed privacy relays, independent-device Internet tests, reconnect/keepalive policy, offline storage, groups/files, GUI network integration, legal consent, separate Normal/Developer distributions and collector prerequisites remain incomplete. No independent security/legal review, full parser fuzzing, scalability benchmark or developer-independent network acceptance is claimed. Public release remains blocked.

## Reproduce

```powershell
. .\scripts\Use-Toolchain.ps1
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
npm run format:check
cargo run -p tripath-network --example coordinated -- --allow-direct
```

The existing local desktop runs with `scripts/Start-TriPath.ps1`. It still saves local drafts only; the experimental network API is documented in [session coordinator](../protocols/session-coordinator.md). No public agent/Developer Edition setup procedure exists yet.
