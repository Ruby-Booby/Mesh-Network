# Hybrid native transport validation

Date: 2026-12-03. Windows x86_64 MSVC development checkpoint. This is a bounded transport upgrade, not completion of quantum-resistant messaging or a consumer release. [Threat boundaries and migration](quantum-migration.md); [scoped security review](../security/quantum-transport-review.md).

## Implemented

Native QUIC connections require rustls/AWS-LC X25519MLKEM768 and AES-256-GCM/SHA-384. Classical-only or AES-128-only traffic profiles cannot connect in either direction. Fresh TLS handshakes are required; tickets, resumption and 0-RTT are disabled. QUIC Initial protection is configured separately using its required AES-128 suite, not exposed as a negotiated traffic option. Both native endpoints must upgrade; local identity and vault formats remain compatible.

Cryptographic operations execute locally on participating devices. The AWS-LC dependency does not contact AWS. Existing mutual certificate checks, exact pins, signed expiry, admission quotas, A/B/C framing, MLS delivery/recovery, direct-mode consent and Privacy-mode refusal remain. The desktop stays local-only; no developer collection or network daemon is added.

## Executed checks

- Initial focused transport run: **21 unit tests passed, one failed** before integration targets ran (`.local/quantum-transport-tests.log`). The stalled-handshake test assumed exactly two admission requests; the fragmented hybrid ClientHello produced three. Quinn cleans up the incoming index when issuing Retry, allowing another unvalidated fragment to surface separately. Updated tests capture the actual bounded request count and verify no refund; quota and permit-release assertions remain enforced. No production limit was increased.
- Corrected locked workspace run: **138 passed, zero failed, zero ignored** (`.local/quantum-workspace-tests.log`). Breakdown: core 11, crypto 1, discovery 18, identity 9, messaging 29, network 41, scheduler 2, storage 1, transport 22, peer integration 3, recovery integration 1. Empty targets/doc-tests are not counted.
- New tests exercise real rustls handshakes with the production configurations, verify the negotiated hybrid group, AES-256 suite, TLS 1.3, ALPN, certificate pins and full-handshake status across three connections reusing configurations. Real QUIC rejects both incompatible profiles as client and server and releases reservations. We do not enable Quinn's internal post-quantum-test feature to inspect its handshake internals. Existing real QUIC/MLS tests exercise message delivery on A/B/C, pin failures, replay rejection, encrypted queues, recovery and resource lifetimes.
- After adding positive controls proving the incompatible test profiles can complete real QUIC with matching peers, reran the entire transport package: **26 passed, zero failed, zero ignored** (`.local/quantum-transport-final-tests.log`). This rerun is a subset of the 138 tests, not additional unique tests. Production code was unchanged after the full workspace run.
- Workspace/all-target Clippy with warnings denied passed, including a final rerun after the test enhancement (`.local/quantum-clippy.log`, `.local/quantum-final-clippy.log`).
- Rust formatting, repository Prettier and Git whitespace checks passed (`.local/quantum-rust-format.log`, `.local/quantum-format-check.log`, `.local/quantum-diff-check.log`).
- TypeScript/Vite build and **five interface tests passed** (`.local/quantum-ui-build.log`, `.local/quantum-ui-tests.log`). No UI change is part of this increment. The December 2 native desktop build and 15 real WebView2 checks remain historical evidence; they were not rerun here. The changed transport crate is not a desktop runtime dependency.

These tests use real cryptography and real loopback UDP, with synthetic test identities. Deliberately incompatible configurations, opaque transport-only key-package fixtures and packet-loss proxies exist only in labeled tests. This is not a real Internet-device test, performance benchmark, fuzzing campaign, independent assessment or cryptographic security proof.

## Dependencies and remaining risks

Fresh npm audit: **zero findings** (`.local/quantum-npm-audit.json`). Fresh Rust audit: **zero vulnerability-category entries, six warnings** (`.local/quantum-rustsec.json`); nothing suppressed. Five maintenance advisories and the glib Linux unsoundness release blocker remain. Library versions are unchanged: rustls 0.23.46, Quinn 0.11.12, quinn-proto 0.11.19, aws-lc-rs 1.18.1 / aws-lc-sys 0.45.0. The lock changes provider dependency edges. Windows manifest/license regeneration yields **452 records, no missing manifest license declarations, 18 unresolved root-notice investigations** (`.local/quantum-license-summary.json`). Existing notice text is unchanged. This is not all-platform or binary licensing clearance.

- Cargo.lock SHA-256: `b0867b5db3159eab9fdf2c4cf5ad354683809b6107ca72abbc3c0b9db88f29b2`.
- package-lock.json SHA-256: `5d75bad36c8afe094daf8934b6cf2a140ebd3b4ede9132979754d6cf17788cd4`.

MLS still uses X25519/AES-128/Ed25519 and signatures remain classical. Independently exposed MLS ciphertext, future mailbox/relay use and active future quantum impersonation need a separate reviewed migration. Old captures are not retroactively protected. The pinned MLS PQ feature remains disabled because its suite/provider integration is experimental. Upstream draft status and primary references are recorded in the migration document, not presented as application certification.

No completed privacy relay, distributed discovery service, Internet-device demonstration, volunteer offline mailbox, user group/consent system, separate Normal/Developer artifacts, collection archive, 200 GB transfer, agent API or authenticated updater is added. Unknown/unreviewed jurisdiction policy still cannot authorize collection. Professional legal review, independent security review and the remaining functionality/platform gates still block release.

## Reproduce

Changed implementation: transport provider features, explicit TLS configuration and tests, QUIC Initial configuration, and admission-test accounting documentation. Updated the dependency lock/inventory, architecture/protocol/security reports, README, progress and actual operating/privacy disclosures. The local app, MLS suite, identity/storage formats, collection settings and existing possible-future proposal are unchanged.

From the repository root in PowerShell:

```powershell
. .\scripts\Use-Toolchain.ps1
cargo test --locked --workspace
cargo test --locked -p tripath-transport
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
npm.cmd run build
npm.cmd test
npm.cmd run format:check
cargo audit
npm.cmd audit
```

The existing local application starts with `scripts/Start-TriPath.ps1`. The real-socket synthetic diagnostic remains `cargo run --locked -p tripath-transport --example loopback -- --allow-direct`; the flag explicitly acknowledges direct-mode IP exposure. It does not provide a real-account messenger or privacy routing. Both peers in that diagnostic run on this computer.
