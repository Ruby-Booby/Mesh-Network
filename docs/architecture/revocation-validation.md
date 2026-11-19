# Local permission revocation validation

Validation concluded: 2026-11-18 client date. Windows x86_64 MSVC. Existing native libraries only; no desktop network integration or consumer release.

November 19 follow-up: the [dial-budget report](dial-budget-validation.md) contains current test and advisory status. Upstream withdrawal of the picomatch advisory changes the current npm result to zero findings; the earlier failed audit below is retained as historical evidence.

## Implemented behavior

Plans now observe process-local entry and owner permissions. Block, forget, replacement and expiry cleanup invalidate affected plans; cache lock/drop and detected storage failures invalidate that owner's plans. Dials refuse revoked plans before socket creation, stop during handshake/backoff and attach an owned cancellation watcher to successful connections. The watcher remains with a connection transferred into the messaging coordinator. Reopening cannot revive old handles. Harmless cache commits retain unchanged permissions; rejected staged edits cannot revoke them.

The async cache retains a separate irreversible revocation capability outside worker-owned state. Cancelling a polled operation invalidates issued permissions before a blocked worker exits. Running commits can still finish and keys can remain in worker memory until it exits. No remote command grants this capability; it cannot authorize, reopen, delete files or decrypt content.

## Executed checks

- Focused discovery/network/transport and real-socket integration run: **63 passed, 0 failed, 0 ignored**, `.local/revocation-focused-tests.log`. This preceded the additional independent root-handle test and stale-writer permission assertion.
- Initial full workspace run: **FAILED**, 10 core tests passed and one failed with `Locked`; Cargo stopped before the other targets. `.local/revocation-workspace-tests.log` records 3,009.36 seconds elapsed. The persistence test retained an unlocked account across the long interruption and hit the existing five-minute idle expiry. No inactivity protection was disabled or changed to obtain a pass.
- Targeted rerun of that unchanged failing test: **1 passed**, `.local/revocation-idle-recheck.log`, 7.47 seconds test time.
- Full workspace rerun: **116 passed, 0 failed, 0 ignored**, `.local/revocation-workspace-recheck.log`. Breakdown: core 11, crypto 1, discovery 18, identity 8, messaging 29, network 33, scheduler 2, storage 1, transport 9, peer integration 3, recovery integration 1. Empty doc-test targets are excluded. The unchanged core target passed all 11 tests in 22.70 seconds on this run.
- Workspace/all-target Clippy with warnings denied passed, `.local/revocation-clippy.log`.
- Rust formatting and repository Prettier passed, `.local/revocation-format.log`.
- TypeScript/Vite build and **five UI tests passed**, `.local/revocation-web-build.log`, `.local/revocation-ui-tests.log`. No native UI smoke or signed installer was produced; the desktop does not call the changed APIs.
- Refreshed full npm audit: **FAILED**, six high-severity package entries, `.local/revocation-npm-audit.json`. Production-only manifest audit passed with zero findings, `.local/revocation-npm-production-audit.json`; it does not clear the full audit. Registry check still reports picomatch 4.0.7, `.local/revocation-picomatch-version.json`.
- Refreshed Rust advisory scan: zero vulnerability-category entries and **six warnings** (five unmaintained, one unsound), `.local/revocation-rustsec.json`. It completed with no stderr errors. See [dependency review](../security/liveness-review.md); zero vulnerability-category entries do not establish a clean security bill.
- License inventory regenerated: **451 records, 18 unresolved root-notice investigations**, `.local/revocation-license-summary.json`. Tokio is now an explicit discovery dependency and transport explicitly enables its existing sync feature. No third-party version changed. Inventory is not final-artifact SBOM or professional license clearance.

Cargo.lock SHA-256: `f2b3cc2251d4332fefdf8a6cf587c41985c21ec1bf7f80084cfa45b80dbcf5b6`.

The real coordinator test verifies delivery/ACK first, queues another local message, then blocks the peer through its issuing encrypted cache. Both links reject subsequent receive operations; the sender's committed queue and recipient's earlier history remain intact. Other real-socket tests count QUIC attempts through handshake/backoff cancellation. Transport tests deliberately complete, abort and panic synthetic watcher futures to verify closure; these fixtures exist only in tests. Timing windows are assertions on this machine, not production latency or load benchmarks.

## Limits and release gates

Local revocation is scoped to the issuing owner. Independently cloned directories and separately opened caches/processes are not automatically synchronized. Database tampering or stale state is detected on the next authenticated access, not by a filesystem watcher. Runtime scheduling and QUIC draining can delay closure. Already sent content cannot be recalled. Full backup rollback remains undetectable without an external freshness anchor. Low-level direct transport users must supply their own trusted local cancellation guard. Keep the issuing owner alive for each plan/link.

No new encryption algorithm, wire format, cache format, collector module, credential, remote administration endpoint or destructive deletion path was introduced. GUI block integration, public API parity, privacy relays, two-device Internet acceptance, offline volunteer delivery, user groups, 200 GB transfers, separate Normal/Developer distributions, collection/consent/jurisdiction controls, independent reviews and signed releases remain incomplete. No scalability or developer-independent network claim is established by these tests.

The [scoped review](../security/local-revocation-review.md) narrows earlier D03/DC04/L03 findings for native owners. The high build-tool advisory remains open; no agent-facing expansion or public release is justified by functional passes. Legal drafts still require qualified counsel.

## Reproduce and changed files

```powershell
. .\scripts\Use-Toolchain.ps1
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
npm.cmd run build
npm.cmd test
npm.cmd run format:check
cargo audit
npm.cmd audit
```

The full npm audit currently returns nonzero as documented. Run tests without suspending the host; real idle/expiry tests use operating-system clocks. Launch the existing local desktop through `scripts/Start-TriPath.ps1`. Native API usage and lifetime requirements are in [local dial revocation](../protocols/local-dial-revocation.md); no headless/agent or Developer Edition launch is implemented.

Added `crates/discovery/src/authorization.rs` and protocol/review/validation documentation. Updated discovery directory and cache ownership, async cache cancellation, approved dialing, transport connection guards and tests, crate manifests/lockfile, dependency inventory, current architecture/protocol/legal descriptions and README. Historical reviews retain their original findings with follow-up links.
