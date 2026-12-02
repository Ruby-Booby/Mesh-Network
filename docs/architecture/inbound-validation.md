# Incoming admission validation

Date: 2026-12-02. Windows x86_64 MSVC, Rust 1.99.1 stable. Development checkpoint; public release remains blocked.

## Implemented and preserved

Shared incoming request, handshake and connection admission now applies to the experimental native transport, including default bind helpers. Standard QUIC address validation precedes server TLS; pending-packet buffers are bounded. Incoming reservations survive coordinator handoff and release on connection close, local revocation, controller shutdown or last-owner drop. Failed/cancelled handshakes retain their consumed rate entries but release capacity. [Protocol/API and limits](../protocols/inbound-admission.md).

Identity pins, signed expiry, MLS, A/B/C framing, encrypted queues, explicit Direct consent and Privacy-mode refusal remain. The desktop still saves local drafts; it has no network listener or privileged collection. Compatible security patches and a tested identity-library migration remove newly reported dependency findings. [Scoped review and remaining risks](../security/inbound-admission-review.md).

## Actual checks

- Initial focused admission run: **9 passed, 1 failed** (`.local/inbound-focused-tests.log`). Silently ignoring a validated capacity-rejected request allowed retransmissions to delay recovery. Changed validated rejection to standard QUIC refusal while retaining silent drops for unvalidated rate-exhausted sources.
- Corrected focused run: **10 passed, 0 failed**, nine unrelated unit tests and four integration tests filtered, not counted (`.local/inbound-focused-recheck.log`). Tests use real loopback QUIC, including an explicitly test-only packet-loss proxy to stall validated TLS. No production network mock is added.
- Full admission run before dependency migration: **134 Rust tests passed** (`.local/inbound-workspace-tests.log`). This is historical intermediate evidence, not the final dependency state.
- Before migration, captured and verified a synthetic signed card using dalek 2.2.0 (`.local/inbound-identity-v2-fixture.log`). After migration, **nine identity tests passed**, including exact legacy-card verification/signature equality and an RFC 8032 public vector (`.local/inbound-identity-upgrade-tests.log`). Synthetic public fixture seeds are not credentials.
- Final locked Rust workspace: **135 passed, 0 failed, 0 ignored** (`.local/inbound-final-workspace-tests.log`). Breakdown: core 11, crypto 1, discovery 18, identity 9, messaging 29, network 41, scheduler 2, storage 1, transport 19, peer integration 3, recovery integration 1. Empty targets/doc-tests are not counted. The existing discovery-to-coordinator test also checks that an incoming reservation survives actual MLS delivery/ACK and releases after revocation while retained records remain.
- Workspace/all-target Clippy with warnings denied passed (`.local/inbound-final-clippy.log`). Rust formatting, repository Prettier and Git whitespace checks are recorded in `.local/inbound-final-format.log`.
- TypeScript/Vite build and **five interface tests passed** (`.local/inbound-final-web-build.log`, `.local/inbound-final-ui-tests.log`).
- Rebuilt the Windows desktop with embedded UI and updated dependencies (`.local/inbound-native-build.log`). Actual WebView2/Rust/SQLite smoke: **15 checks passed**, `.local/native-test-NKhSQG/result.json`; runner log `.local/inbound-native-tests.log`. Includes identity/contact signatures, rename identity continuity, encrypted drafts, retention, restart-style lock/unlock persistence, blocking, escaped text and 390px layout. Tests use a separate synthetic account directory.

The standalone full Windows runner was not invoked as one command; the individual checks above were run and their outputs captured. These are functional regressions, not performance/scale benchmarks, fuzzing results, an Internet-device demonstration or an independent security audit.

## Dependency and licensing evidence

Initial scans failed: one high npm finding (`ws`), three Rust vulnerability-category entries (`cookie`, `curve25519-dalek`, `url`), six inherited warnings and a yanked `pin-project-lite`. Raw evidence: `.local/inbound-npm-audit.json`, `.local/inbound-rustsec.json`. The initial Rust summary helper failed on a yanked entry without an advisory object; the raw scan was valid and was inspected. Its temporary database-lock warning did not prevent the database refresh.

Final full npm audit: **zero findings**, `.local/inbound-final-npm-audit.json`. Final Rust audit: **zero vulnerability-category entries and six warnings** (five unmaintained, one unsound), `.local/inbound-final-rustsec.json`; no final stderr errors. Nothing is suppressed. The six warnings still include the glib Linux release blocker. A clean vulnerability-category count does not mean an all-clear audit.

Changed versions: ws 8.23.1; cookie 0.18.3; url 2.5.9 / form_urlencoded 1.2.3; ed25519-dalek 3.0.0 / curve25519-dalek 5.1.0 and their required dependencies; pin-project-lite 0.2.19. Identity seed and signed-contact formats are unchanged. Detailed advisory applicability is in the review.

Refreshed the Windows manifest/license inventory: **452 records**, no missing manifest license declarations, **18 unresolved root-notice investigations** (`.local/inbound-license-summary.json`). Collected notices and original-file hashes were regenerated; the generator normalizes only trailing whitespace in the combined text. This is not artifact-level licensing clearance or an all-platform inventory.

- Cargo.lock SHA-256: `4bd96d6f9473dfc47d18e131906b34b0ae93b95b00b7dca82dee0cbd548dd242`.
- package-lock.json SHA-256: `5d75bad36c8afe094daf8934b6cf2a140ebd3b4ede9132979754d6cf17788cd4`.

## Reproduce and remaining work

Run the local application with `scripts/Start-TriPath.ps1` or the rebuilt unsigned `target/debug/tripath-desktop.exe`. It remains the local draft application, not a consumer network messenger. From the repository root:

```powershell
. .\scripts\Use-Toolchain.ps1
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
npm.cmd run build
npm.cmd test
npm.cmd run format:check
cargo build --locked -p tripath-desktop --features custom-protocol
npm.cmd run test:native
npm.cmd audit
cargo audit
```

No privacy relay, distributed discovery/bootstrap service, asynchronous sender-offline mailbox, group privacy/consent engine, separate Normal/Developer artifacts, collection archive, file transfer, agent API or signed updater is completed by this change. No active legally reviewed jurisdiction policy exists. Endpoint/task creation, malicious request fairness and raw flood/bandwidth controls still need work. Preserve professional legal/security review, platform validation and owner publication approval as release gates.

Changed implementation: transport controller/tests, transport bind/accept/watchers, identity dependency/compatibility test and coordinator admission assertions. Updated locks, license generator/inventory/notices, protocol/review/validation, README, progress and actual operating/privacy descriptions. The earlier possible-future collection note remains a proposal only.
