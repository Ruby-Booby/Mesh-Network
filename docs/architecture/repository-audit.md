# Unified specification — mandatory repository audit

Audit date: 2026-11-11. Scope: all repository-authored Rust crates, Tauri host/configuration, React renderer/styles, manifests/lockfiles, tests, scripts, generated capability schemas, icon assets and documentation. Third-party sources are inventoried through manifests and advisories, not independently code-audited. Ignored toolchains, caches, generated binaries and synthetic test vaults are not proprietary application source. No Git remote is configured; no external source repository or release was created.

The previous reminder task is complete: `editions.md` and root `AGENTS.md` now persist the two-edition requirement using the unified collection scope. This report precedes new feature work. Historical “Phase 1” refers to the local milestone; the unified eighteen-stage plan starts with this audit.

Snapshot boundary: the inventory below is the mandatory pre-change audit. Subsequent local fixes, network transport, recovery and session coordination are recorded in unified-progress.md and the network/recovery/coordinator validation reports. Their existence does not retroactively change the original findings.

## Implementation inventory

| Required inspection       | Evidence and current classification                                                                                                                                                                                                            |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Networking architecture   | **Missing.** Workspace has core/identity/crypto/storage/desktop only. No application socket transport, network daemon or network protocol handler. GUI calls local Tauri IPC.                                                                  |
| Three tracks              | **Missing implementation.** A/B/C exist in architecture/UI decoration only; no scheduler crate or traffic. Cannot preserve nonexistent runtime behavior or claim physical path independence. Preserve the planned logical-channel abstraction. |
| Encryption                | **Working local scope.** RustCrypto Argon2id + XChaCha20-Poly1305 protects a SQLite vault; Ed25519 signs contact cards. No messaging E2EE, ratchet, MLS, file encryption or routing-layer encryption exists.                                   |
| Peer discovery/handshakes | **Missing.** Contacts are manually imported signed JSON cards with no network addresses. No DHT, bootstrap, NAT traversal, signaling or authenticated network handshake.                                                                       |
| Routing/relaying          | **Missing.** No relay process/circuit code. Privacy-default text is a stated future invariant, not an operating privacy network.                                                                                                               |
| Message queues            | **Missing.** `Draft` records are local drafts, never delivery queues. No retry, acknowledgment, sequence/replay window or remote message ID handling.                                                                                          |
| Offline delivery          | **Missing.** No volunteer deposits, receipts, replication, repair or tombstones. Local retention must not be represented as mailbox expiry.                                                                                                    |
| Files                     | **Missing.** No upload/download/open/extraction path. File-manager UI explains unavailability. No 200 GB verification.                                                                                                                         |
| Groups/membership         | **Missing.** No group record, role policy, group keys or epoch transitions. Neither public nor private group semantics are implemented.                                                                                                        |
| API                       | **Partial.** Fifteen local Tauri commands expose local account/contact/draft/retention actions. No public/headless API, CLI, SDK, auth scopes or streaming subscriptions.                                                                      |
| Humans/agents             | **Human local GUI working. Agent integration missing.** No MCP/A2A server, capability directory, Discovery, task protocol or daemon.                                                                                                           |
| Collection                | **Absent.** No collector, archive or enrollment code. No content egress. Developer/Normal split is documented but not yet built. Ordinary local drafts are not a collection archive.                                                           |
| Security controls         | **Partial.** Strict card parsing/signatures, bounded records, authenticated encryption, encrypted transactional persistence, no shell/file plugins, CSP and tests. See initial security review for gaps.                                       |
| Dependencies/licenses     | Lockfiles present; patched bundled SQLite. Current audits: npm reports no vulnerabilities; RustSec reports no vulnerability errors and five Linux-path warnings. License inventory and counsel review required; see legal documents.           |
| Releases/updates          | **Missing production mechanism.** Unsigned development executable, no verified updater, no signed release workflow, no installer/release verification.                                                                                         |
| Developer infrastructure  | **None configured in runtime.** This is a local client. Does not establish network independence because no network exists.                                                                                                                     |
| External services         | Development installs use npm/crates.io/Rust distribution/GitHub advisory sources. Windows runtime relies on installed WebView2/OS. No configured telemetry, analytics, signaling or developer server in application code.                      |
| Platform validation       | **Windows local functionality verified historically.** Browser capability notice only. macOS/Linux/mobile/PWA and real Internet exchanges are unverified.                                                                                      |

Evidence files: `Cargo.toml`, crate manifests and `src/lib.rs`; `apps/desktop/src/main.rs`, `tauri.conf.json`, `gen/schemas/capabilities.json`; `apps/web/src/api.ts`, `App.tsx`; `tests/integration/native-ui.mjs`; `docs/architecture/validation.md`. Source search for network APIs found no application transport; URLs found were schema references, loopback development/test endpoints and documentation. `cargo metadata` confirmed five workspace packages. Existing tests cover local behavior only.

## Working code to preserve

Persistent anonymous local identity, independent device signing key, signed expiring contact claims, stable identity across renaming, editable private name history, local contact import/block/removal, encrypted drafts, retention, transactional writes, desktop lock/unlock, bounded storage and responsive UI. Previous test evidence: 12 Rust tests, four renderer tests and native workflow; fresh results must be reported separately after changes.

## Conflicts and breaking changes

1. The newest specification permits Global text/structured messages plus approved P2P attachments and optional local retention. It supersedes older “text only/no local history” wording, but does not create shared replay/history or authorize developer collection there. No current runtime behavior needs migration.
2. Ordinary groups may authorize a separate developer recipient; private groups and DMs exclude developer privileges. This supersedes the old own-message-only monitor. Group text must have separate key scope from attachments: putting a collector into the same encryption group as files could violate the exclusion. A reviewed design is required before key distribution.
3. Developer access defaults OFF until current reviewed jurisdiction policy and valid consent exist. An ON UI preference without effective cryptographic authorization is insufficient. No policy classifications or attorney approvals exist.
4. Closed-source distribution makes the previously proposed libsignal candidate a licensing blocker until counsel approves compatible terms or an alternative implementation. It was never installed. Do not change the cryptographic protocol silently to evade licensing.
5. First-run agreement acceptance is not implemented in the current account-creation flow. Future acceptance must be core-enforced for GUI and agent callers, with explicit authorized agent decisions; a GUI checkbox alone is insufficient. Existing vaults need a migration path that does not destroy data.
6. New Normal/Developer application IDs require explicit vault migration or separate accounts; silently changing the current identifier would make existing data appear lost.
7. The existing single volunteering preference expresses interest only. It is not consent for separate storage/relay/background permissions or quotas.
8. The existing 8 MiB vault/2,000-draft bounds are local implementation quotas, not network-wide limits or a file-size policy.
9. Jurisdiction estimation conflicts with IP privacy if implemented as an undisclosed remote geolocation call. Use local data or user correction with uncertain status; no automatic IP lookup is currently implemented.
10. Raw developer membership keys for a store-and-forward group could enable prohibited historical retrieval. Collection needs a live-only recipient path, no mailbox deposit for collector recipients, no background subscriber on another device, and authorization/epoch checks at receipt and commit.

## Vulnerable, unverified and legally sensitive

Five RustSec warnings remain in Linux dependency paths (glib unsound iterator plus four unmaintained dependencies); Linux release is blocked. Local vault rollback, RAM copies, UI-only inactivity lock, unsigned delivery and missing agreement acceptance remain gaps. No application critical/high exploit was established by source inspection alone; absence of findings is not proof of safety.

Developer group-text processing, mixed jurisdictions, participant consent/withdrawal, minors, relays, export controls, intellectual property and dependency distribution require counsel review. Free pricing, pseudonymous identities, private source and decentralization provide no legal immunity claim. There is no approved policy authority or legal contact identity to publish.

## Ordered next stages

Complete the actual operating-model record and draft review materials; perform the initial security review and fix confirmed issues; then design/implement the currently absent networking layers with real libraries and tests. Keep agent exposure, group access, collection and publication disabled until their prerequisite stages pass. Never describe future functionality as “preserved” when it does not exist.
