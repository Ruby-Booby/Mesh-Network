# Manual peer discovery validation

Date: 2026-11-16. Windows x86_64 MSVC. This is an incremental native-library milestone, not completed distributed discovery or a consumer release.

Historical checkpoint before encrypted directory persistence. The subsequent [cache validation](discovery-cache-validation.md) supersedes memory-only restart limitations for callers using that new API; results below describe this earlier revision.

## Implemented

Signed location records bind a peer's existing identity/TLS/MLS advertisement to at most eight literal socket addresses, a positive sequence and expiry within one hour. The memory-only directory enforces capacity, signature/expected-identity validation, freshness, sequence order, equal-sequence conflict detection, local blocking and exact destination approval. Authenticated-success feedback can reorder only currently eligible addresses.

The native dialer tries approved candidates using the same pinned mutual-TLS transport. It preserves Direct-mode consent and Privacy refusal, rechecks expiry and closes its owned endpoint on failure/cancellation. The tested connection then carries real MLS messages through the existing A/B/C coordinator, encrypted vault and acknowledgment path. No DHT, DNS, bootstrap service, NAT traversal, relay or public listener for discovery was introduced.

## Executed checks

- Full Rust workspace: **86 passed, 0 failed, 0 ignored**, `.local/discovery-workspace-tests.log`. Breakdown: core 11, crypto 1, discovery 4, identity 8, messaging 29, network 23, scheduler 2, storage 1, transport 3, peer integration 3, recovery integration 1. Empty doc-test targets are excluded.
- Focused identity/discovery checks: 12 passed, `.local/discovery-record-tests.log`. Focused real-socket dial checks: four passed, `.local/discovery-dial-tests.log`.
- Workspace/all-targets Clippy with warnings denied passed, `.local/discovery-clippy.log`. Rust formatting and repository Prettier checks passed, `.local/discovery-format.log`.
- TypeScript/Vite build and five UI tests passed, `.local/discovery-web-build.log` and `.local/discovery-ui-tests.log`.
- Cargo audit reports zero vulnerability entries and five inherited warnings (four unmaintained components, one Linux glib unsoundness), `.local/discovery-rustsec.json`. npm audit reports zero vulnerabilities, `.local/discovery-npm-audit.json`. No advisory was suppressed.
- Third-party inventory regenerated: 451 package records with declared licenses, 18 unresolved notice investigations. No new third-party package version was introduced. This is not legal approval or a final binary SBOM.

New tests cover every location signature field, nested-advertisement substitution, malformed/oversized JSON, canonical address restrictions, expiry and clock rechecks, sequence rollback/conflict, bounded cache behavior, blocking, approval intersection and stale health feedback. Real QUIC tests reject an incorrect TLS certificate before succeeding at another approved address; verify encrypted delivery/ACK through the coordinator; prove an unapproved signed destination receives no probe; refuse Privacy/expired plans without a socket runtime; and prevent further candidates after cancellation.

The first cancellation test failed because its two-second deadline incorrectly assumed immediate UDP port release. Inspection of Quinn's shutdown behavior showed the endpoint retains its socket during QUIC drain. The corrected test waits up to ten seconds for observed release and also verifies the next candidate receives no packet. It passed focused and full-suite runs. This is not a promised production shutdown deadline. No mock networking or cryptography replaces the real transport in these tests.

Current Cargo.lock SHA-256: `aa8d0643a9c1c231c067ccbbccb405a9ab92787b557d529b9be3c5945baceeeb`. No new native GUI smoke test or signed installer was produced in this increment; the November 13 native result remains historical evidence. The desktop is still local-only.

## Source changes and limits

Added `crates/identity/src/location.rs`, `crates/discovery` and `crates/network/src/dial.rs`; updated workspace/manifests/lockfile, identity exports and verified-peer clock rechecks, network exports/errors and documentation. Existing wire formats and encrypted-vault version remain unchanged. Git ignore rules exclude local databases, environment credentials, key containers, toolchains and build/test output; source-only private hosting was explicitly authorized by the owner.

Watermarks and cached address health disappear on restart/forget. Publishers must persist their increasing sequence themselves; that store is not implemented here. A plan is a snapshot and must be discarded when local contact policy changes. Records expose identity/IP associations; exact approval is a trusted-host contract, not a completed GUI or agent authorization flow. Raw import methods remain synchronous and require appropriate host scheduling/rate limits before a public API exists.

No distinct-device Internet exchange, separate-process fault test, full parser fuzzing, load/scalability benchmark, independent security assessment, legal approval or completed Normal/Developer split is claimed. Developer collection remains unavailable. Public release remains blocked by these gaps and inherited dependency/licensing findings. See [protocol/API](../protocols/peer-locations.md) and [scoped review](../security/discovery-review.md).

## Reproduce locally

```powershell
. .\scripts\Use-Toolchain.ps1
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
npm run build
npm test
npm run format:check
```

The local desktop still runs with `scripts/Start-TriPath.ps1`. The new dial tests can be run with `cargo test -p tripath-network dial::tests`. There is no completed discovery UI or public agent setup procedure.
