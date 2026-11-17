# Encrypted discovery cache validation

Reviewed: 2026-11-17; test runs began November 16. Windows x86_64 MSVC. Incremental native-library work following [manual discovery](discovery-validation.md); the desktop remains local-only.

## Implemented

An owner-bound encrypted SQLite cache preserves signed peer records, sequence watermarks, blocking and authenticated-address preference across normal restarts. It commits publisher sequence increments before returning signed locations. Strict snapshot validation, current-row authentication, staged writes, entry/byte quotas, expiration and local clock regression checks fail closed. An async adapter uses the existing bounded worker pool. Cache work owns no sockets and does not bypass fresh destination approval or Direct-mode consent.

The existing real-QUIC fallback/coordinator test now creates and reopens the cache before dialing. It rejects a wrong TLS certificate, connects to the approved expected peer, and exchanges MLS text plus an acknowledgment using existing logical A/B/C framing. No mock transport or cryptography replaces that production path.

## Executed checks

- Focused identity/discovery tests: **19 passed, 0 failed**, `.local/discovery-cache-focused.log`.
- Focused async cache and real-socket integration: **3 passed, 0 failed**, `.local/discovery-cache-network-focused.log`.
- Full Rust workspace: **95 passed, 0 failed, 0 ignored**, `.local/discovery-cache-workspace-tests.log`. Breakdown: core 11, crypto 1, discovery 11, identity 8, messaging 29, network 25, scheduler 2, storage 1, transport 3, peer integration 3, recovery integration 1. Empty doc-test targets are excluded.
- Workspace/all-targets Clippy with warnings denied passed, `.local/discovery-cache-clippy.log`.
- Rust formatting and repository Prettier checks passed, `.local/discovery-cache-format.log`.
- TypeScript/Vite build and **five UI tests** passed, `.local/discovery-cache-web-build.log` and `.local/discovery-cache-ui-tests.log`.
- Cargo audit: **zero vulnerability entries, five inherited warnings**, `.local/discovery-cache-rustsec.json`. These include the unresolved Linux glib unsoundness and four unmaintained dependency warnings. npm audit: **zero vulnerabilities**, `.local/discovery-cache-npm-audit.json`. No advisory was suppressed.
- Third-party inventory regenerated: **451 records**, **18 unresolved root-notice investigations**. No third-party package versions changed. This inventory remains a review aid, not licensing clearance or a final artifact SBOM.

New tests cover encrypted on-disk metadata, correct-owner/passphrase checks, restart persistence, expiry cleanup with retained watermarks, block/unblock/forget behavior, new approval intersection, authenticated-address ordering, publisher counter restart/overflow, failed-commit withholding, competing writers, tampering, quota refusal, no-clobber creation, contradictory/duplicate/unknown snapshot data, weak/noncanonical identifiers, and cancellation of owned real storage work. Test-only timing gates do not replace the real storage operation. Synthetic directory fixtures explicitly use non-TLS/non-MLS byte placeholders solely in unit tests; the network integration uses real credentials and MLS key packages.

A regression test deliberately restores a complete valid older file and observes the older publisher counter. This is a documented security limitation, not a failed test or a claim of rollback prevention. There is no external trusted monotonic anchor. Original focused tests passed on their first run in this increment.

Cargo.lock SHA-256: `6ff36f5e93a3e6ea5edc6d53461cdc8de046f80e5c29a18a9e05cab048537e38`. No desktop behavior changed, no native UI smoke was repeated and no signed installer was produced. Prior native results remain historical, not evidence of a discovery UI.

## Changes and remaining work

Added `crates/discovery/src/persistent.rs`, its tests and `crates/network/src/discovery_cache.rs`. Updated common directory signed-record retention, identity validation/record-size export, shared storage limit export, network exports/integration test, manifest/lockfile and architecture/protocol/security/privacy documentation. Existing messaging and location wire formats, account/conversation vault versions and cryptographic algorithms remain unchanged.

This is a separate host-created cache, not a running discovery service, GUI/API permission flow or distributed registry. Exact approval is a trusted-host contract. Already-issued plans are not revoked by cache blocking/locking; hosts must discard them and close connections. Clock regression refuses operations without an automatic reset. Locked/offline caches clean expired metadata on next access after reopen; minimal watermarks/blocks persist until explicit forgetting. Physical disk usage is not capped by the serialized-byte quota. Whole-backup rollback and independent publisher copies remain unresolved.

No Internet-device exchange, independent-process crash/fault campaign, complete parser fuzzing, 10/100/1,000/10,000-node benchmark, privacy relay, mailbox replication, file transfer, agent API or separate Normal/Developer build is validated here. Collection remains absent, with no approved legal policy or consent engine. Public release remains blocked by unfinished functionality, inherited dependency/licensing findings and missing independent security/counsel review. See [design/API](../protocols/discovery-cache.md) and [scoped security review](../security/discovery-cache-review.md).

## Reproduce

```powershell
. .\scripts\Use-Toolchain.ps1
cargo test -p tripath-discovery -p tripath-identity
cargo test -p tripath-network discovery
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
npm run build
npm test
npm run format:check
cargo audit
npm audit
```

Launch the existing local desktop with `scripts/Start-TriPath.ps1`. The new cache is available only through the native Rust APIs described above. Private source hosting is authorized; this milestone does not authorize public source, consumer releases or registry publication.
