# Connection liveness validation

Date: 2026-11-17. Windows x86_64 MSVC, experimental native libraries. The desktop remains a local draft application; this is not completed unattended recovery or Internet-device validation.

Subsequent [revocation validation](revocation-validation.md) supersedes the immutable-plan limitation for a single live native owner. This report preserves its original test results and limitations; dependency release gates remain open.

## Implemented

Local connection policy configures bounded handshake/idle durations and optional keepalive, OFF by default. An owned runtime guard closes connections when signed peer bindings expire, even while transport control traffic continues. A monotonic lifetime bound prevents clock rollback extending the original connection lifetime. Existing application frame limits, replay/reordering checks, TLS pins and MLS establishment remain in force.

Approved dialing now supports explicit local retry/time budgets and bounded randomized backoff between rounds. The default remains one round. Only the signed and exactly approved candidates are attempted; success reports attempts/rounds. Privacy refusal, cancellation ownership and fresh-record checks remain intact. Retry does not obtain new MLS packages or restart a consumed application handshake.

## Executed checks

- Focused dialing/policy tests: **10 passed, 0 failed**, `.local/liveness-dial-tests.log`.
- Focused transport tests: **7 passed, 0 failed**, `.local/liveness-transport-tests.log`.
- Full Rust workspace: **105 passed, 0 failed, 0 ignored**, `.local/liveness-workspace-tests.log`. Breakdown: core 11, crypto 1, discovery 11, identity 8, messaging 29, network 31, scheduler 2, storage 1, transport 7, peer integration 3, recovery integration 1. Empty doc-test targets are excluded.
- Workspace/all-target Clippy with warnings denied passed, `.local/liveness-clippy.log`.
- Rust formatting and repository Prettier checks passed, `.local/liveness-format.log`.
- TypeScript/Vite build and **five UI tests** passed, `.local/liveness-web-build.log`, `.local/liveness-ui-tests.log`.
- **Full npm audit FAILED:** six high-severity package entries for one underlying picomatch advisory, `.local/liveness-npm-audit.json`. Production-only manifest audit passed with zero findings, `.local/liveness-npm-production-audit.json`; this is not proof that a final artifact is unaffected.
- Cargo advisory scan: zero vulnerability entries, **six warnings**, `.local/liveness-rustsec.json`. The newly issued chrono maintenance warning is an optional inactive serde_with dependency in the inspected default Windows/all-target graphs; five earlier warnings remain, including Linux glib unsoundness. The initial run reported a registry timeout while checking yanked packages. A recheck with the already-refreshed advisory database (`cargo audit --no-fetch --json`) completed with the same findings, no yanked-package warnings and no stderr errors: `.local/liveness-rustsec-recheck.json` and `.local/liveness-rustsec-recheck.stderr.log`.
- License inventory regenerated: 451 records, 18 unresolved root-notice investigations. No third-party version changed. `rand` is now an explicit network-crate dependency using its existing locked version. The inventory remains a review aid, not legal clearance or a final artifact SBOM.

The returning-peer test first sends a real QUIC Initial to an unavailable UDP service, then brings up the correctly pinned peer at the approved address. A later bounded attempt succeeds and carries real MLS text/ACKs through the existing A/B/C coordinator and encrypted vault. Silent-peer tests count distinct QUIC destination connection IDs, distinguishing attempts from retransmissions, to verify attempt caps, deadlines, cancellation during backoff and expiry before a retry. Test-only opaque MLS bytes appear only in transport fixtures that never establish a messaging session.

Keepalive tests wait beyond the configured idle interval, verify that no application message was produced, exchange a framed payload, and check guard shutdown on drop. Other tests observe normal idle expiry and signed-binding expiry while keepalive remains enabled. Timings are observation windows on this machine, not production performance or shutdown guarantees. Focused functional tests passed on their first executed runs; the failing npm audit is retained as a failure.

Cargo.lock SHA-256: `a6bb328db11221b782fb6293354e724c2d93ea650ea584a537026a02a425eeeb`. No native UI smoke or signed installer was produced in this increment. The desktop is not connected to the new APIs.

## Security findings and limits

[GHSA-fc5q-39xc-vjpf](https://github.com/advisories/GHSA-fc5q-39xc-vjpf) was expanded on November 17 to include picomatch through 4.0.7; no patched release is listed and 4.0.7 is the registry's current latest. It propagates through existing Vite/Vitest build/test dependencies. The development server is already loopback-only and project globs are locally configured, with no message-to-glob path found. These narrow current exposure but do not fix the dependency. No unsafe downgrade or advisory suppression was applied. Public release and agent-facing expansion remain blocked pending remediation/review. See the [scoped review](../security/liveness-review.md) for this finding and the new optional chrono warning.

Outstanding plans remain snapshots; contact-policy changes must cancel their host-owned operations and close affected connections. There is no public retry service, GUI/API consent screen, automatic key rendezvous, relay path or periodic reconnection daemon. An expired binding requires an authorized fresh connection and MLS lifecycle. Failed/timed-out QUIC attempts may retain draining state temporarily. Runtime/OS stalls can delay timers. Parallel callers still require host rate/admission controls. Bandwidth, battery, whole-process memory and large-scale timers have not been benchmarked.

No two-device/different-Internet test, DHT, mailbox replication, 200 GB file transfer, group privacy/consent engine, Normal/Developer distribution split, collection capability or independent final audit is claimed. No high-security release gate is waived by passing functional tests. The previous [cache validation](discovery-cache-validation.md) remains historical evidence with its earlier advisory database.

## Reproduce and changed files

```powershell
. .\scripts\Use-Toolchain.ps1
cargo test -p tripath-network dial
cargo test -p tripath-transport --lib
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
npm run build
npm test
npm run format:check
cargo audit
npm audit
```

The full npm audit currently returns nonzero as described above; do not substitute `--omit=dev` and call the full audit clean. The existing local desktop launches through `scripts/Start-TriPath.ps1`. Native API usage is described in [connection liveness](../protocols/connection-liveness.md).

Added `crates/transport/src/policy.rs`, `crates/network/src/dial_policy.rs` and retry tests. Updated transport bind/authentication/drop behavior, approved dialing, network exports/manifest/lockfile, dependency inventory, protocol/security/operating-model/privacy documentation and progress. Existing wire formats, encrypted vault schemas and cryptographic algorithms are unchanged.
