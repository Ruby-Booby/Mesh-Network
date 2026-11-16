# Phase 0 / Phase 1 validation

Date: November 11, 2026. Windows x86_64, Rust 1.99.1 MSVC, Node 24.13.0, WebView2 157.0.4341.46. Development build only; no independent security review, release signing or installer validation.

## Phase 0 outcome

Architecture, trust boundaries, threat model, technology choices, local protocol specification, future protocol contracts, platform matrix, module map, requirement traceability, milestones and test strategy were written before application implementation. Documents passed Prettier checking. Full-spec conflicts and limits are explicit: partitioned username uniqueness, replica/operator independence, hostile-peer deletion, traffic analysis, web background/storage limits, 200 GB validation, endpoint compromise and forensic erasure cannot be guaranteed.

## Phase 1 automated checks

| Check                                                       | Result                                                                   |
| ----------------------------------------------------------- | ------------------------------------------------------------------------ |
| `cargo fmt --all -- --check`                                | PASS                                                                     |
| `cargo clippy --workspace --all-targets -- -D warnings`     | PASS                                                                     |
| `cargo test --workspace`                                    | PASS: 12 tests, 0 failures, 0 ignored                                    |
| `npm run format:check`                                      | PASS                                                                     |
| `npm run build` (TypeScript + Vite)                         | PASS                                                                     |
| `npm test`                                                  | PASS: 4 renderer tests, 0 failures                                       |
| `cargo build -p tripath-desktop --features custom-protocol` | PASS: real Windows executable with bundled UI                            |
| `npm run test:native`                                       | PASS: real native end-to-end scenario, 15 recorded checks                |
| `npm audit`                                                 | PASS: 0 reported vulnerabilities                                         |
| `cargo audit`                                               | Exit 0; 0 vulnerability errors, **5 unresolved warnings** detailed below |

Rust coverage: account generation without personal data; separate device keys; signature validation and all 512 single-bit signature changes rejected; unknown card fields/future claims; username normalization, expiration, name reuse/conflicts, stale claim rejection and stable contact IDs; private name-history deletion; vault ciphertext/header authentication; random nonces; wrong passphrase; persistence/reopen; stale-writer rejection; failed writes do not publish state; tampered stored ciphertext cannot be overwritten; invalid inputs; blocked contacts; draft quota and total-size cap; retention boundary, shortening and expiration before unlock exposure; contact removal cascades drafts.

Renderer coverage uses explicitly mocked IPC in test files: browser capability refusal, matching passphrase and explicit volunteer choice, escaped text/local-not-sent labeling, clearing visible content on lock, authentication error without unlocked content. This does not substitute for the real native test.

Native smoke testing uses the actual Windows executable, WebView2, real Rust IPC, real signed contact cards and real SQLite. It checks account creation, stable identity through rename, deleting own name history, importing a signature produced by Node's Ed25519 implementation, saving escaped local drafts, desktop and 390px layouts, retention setting, wrong passphrase rejection, lock/unlock persistence, blocking, no plaintext marker/name/passphrase in the database file, and absence of renderer errors. Every run uses synthetic data in a fresh ignored `.local/native-test-*` directory. Screenshots have been visually inspected; mobile view is desktop WebView emulation, not an Android/iOS device test.

The final post-SQLite-upgrade run passed in `.local/native-test-kJF543`. [Machine-readable result and binary hash](native-test-result.json) record the delivered development executable. Local captures: [desktop](../../.local/native-test-kJF543/desktop.png), [390px layout](../../.local/native-test-kJF543/mobile.png), [onboarding](../../.local/native-test-kJF543/onboarding.png).

## Audit findings and fixes

Initial npm audit identified vulnerable Vitest tooling. Updated Vite, its React plugin and Vitest; final npm audit has no reported vulnerabilities. The UI suite initially exposed a label-selector mismatch; fixed the test's accessible-name match. A repeated run during parallel compilation timed out at five seconds; the UI test timeout is now 15 seconds, with the same assertions. No tests were removed or ignored.

Initial Rust audit identified [RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459) in bundled SQLite. Upgraded rusqlite from 0.37 to 0.42 and libsqlite3-sys from 0.35 to 0.40; adapted SQL revision values to checked positive signed SQLite integers. Re-ran Rust static analysis, all tests, native build and audit. Windows resource compiler discovery was made explicit in the PowerShell toolchain helper after a build failed to locate RC.EXE.

Remaining Cargo.lock warnings, not suppressed:

- `proc-macro-error` 1.0.4: [RUSTSEC-2024-0370](https://rustsec.org/advisories/RUSTSEC-2024-0370), unmaintained, through GTK/glib macros.
- `glib` 0.18.5: [RUSTSEC-2024-0429](https://rustsec.org/advisories/RUSTSEC-2024-0429), unsound iterator implementation, through Tauri's GTK/WebKit dependencies.
- `zvariant` 5.15.1, `zvariant_derive` 5.15.1 and `zbus_names` 4.3.5: RUSTSEC-2026-0370/0372/0371, unmaintained, through the Linux single-instance plugin's zbus dependency.

`cargo tree --workspace --target all -i <crate>` verified these chains. The corresponding queries for `x86_64-pc-windows-msvc` print no dependency paths. These are **Linux release blockers requiring upstream remediation or a reviewed alternative**, not a clean cross-platform audit. A zero-error audit does not prove safety.

## Not implemented / not tested

No Phase 2 code was started. No network E2EE, peer discovery, IP privacy, network username registry or availability lookup, online presence, friend-request delivery, pairing/revocation, disposable identities, offline replicas, group encryption, global chat, file transfers, cover traffic, decoys, monitoring, emergency wipe or secure update delivery. Their acceptance tests are NOT RUN. No 200 GB benchmark, fuzz campaign, network partition exercise or independent cryptographic integration review was performed. macOS/Linux/mobile/browser-vault/PWA are not validated products.

The implemented encrypted history consists only of local drafts, never sent or auto-queued. UI inactivity locking is not an OS-level secure lock. Vault rollback, malicious administrators, a compromised renderer/OS, weak passphrases, plaintext memory copies, backups and SSD remnants remain outside the established guarantees. Local expiration while closed/locked is enforced before next display, not by deleting ciphertext while the key is unavailable.

## Phase gate

Phase 1 is a bounded Windows local-development milestone. Continue to Phase 2 only in a separately authorized implementation task after reviewing this baseline. Protocol/library licensing and production distribution licensing remain undecided; workspace crates are marked non-publishable. No developer/master identity or backdoor exists.
