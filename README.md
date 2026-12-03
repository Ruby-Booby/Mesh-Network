# Tri-Path — local app and experimental peer transport

The native application implements the local milestone: conversation entries are encrypted local drafts and are never transmitted. Separate experimental Rust libraries now exchange MLS-encrypted text over authenticated QUIC in real loopback tests. **The desktop app is not yet a network messenger; privacy routing and Internet-device acceptance remain incomplete.** This is development software, not an independently reviewed secure messenger.

The newer unified specification starts with the [repository audit](docs/architecture/repository-audit.md), [actual operating model](docs/legal/operating-model.md) and [initial security checkpoint](docs/security/pre-expansion-audit.md). See [current staged progress](docs/architecture/unified-progress.md); the old phase numbers below describe historical local-app validation, not completion of the unified roadmap.

The native libraries keep encrypted history, queues and delivery records while requiring fresh authenticated MLS sessions after reopening a vault. New vaults never persist MLS ratchet secrets; older snapshots are removed during migration. The [session coordinator](docs/protocols/session-coordinator.md) confirms both peers' session context, handles queued sends/ACKs, bounds reordered traffic and closes interrupted operations. It remains separate from the desktop. An explicit [missing-vault repair API](docs/protocols/initial-repair.md) now uses signed proposals and local approval to rebuild empty records without overwriting the surviving vault. It does not restore lost history, receipts or keys; read the [recovery limits](docs/architecture/durable-sessions.md).

## Implemented

The coordinator's [owned worker boundary](docs/architecture/blocking-work.md) now keeps explicit storage and message-crypto operations off async network threads, with bounded job admission and cancellation tests. Its local-record methods are async; `into_vault()` now returns a Result. This does not connect the desktop to the network.

The experimental [peer-location API](docs/protocols/peer-locations.md) supports manually exchanged signed addresses, sequence checks, exact destination approval and fallback among approved addresses for the same pinned peer. The [encrypted cache](docs/protocols/discovery-cache.md) preserves blocks, sequence watermarks and address health across normal restarts, and commits publisher counters before releasing signed records. Complete older backups can still roll state back. This is not a DHT, NAT traversal or private discovery service. Privacy mode still refuses to connect until relay routing exists.

The [connection policy API](docs/protocols/connection-liveness.md) adds explicitly configured, bounded retries for approved destinations and optional keepalive (OFF by default). Signed peer authorization still expires and closes the link. Retrying TLS establishment does not automate fresh MLS key exchange or conversation recovery.

[Local permission revocation](docs/protocols/local-dial-revocation.md) now interrupts pending dials and closes established native connections when their issuing directory/cache blocks a peer, replaces its record, locks or drops. Cancelled cache work revokes permissions without waiting for the worker to exit. Keep the owner alive; independently opened caches/processes and desktop contacts are not automatically synchronized.

The [outbound dial controller](docs/protocols/local-dial-budgets.md) now bounds concurrent calls, pending/established connections and repeated attempts across a locally configured pool. Free dial helpers share process defaults. Reservations survive messaging handoff; local shutdown stops associated connections while keeping committed messages. These controls do not bound inbound traffic or replace bandwidth/CPU quotas.

The [incoming admission controller](docs/protocols/inbound-admission.md) now bounds incoming requests, concurrent server handshakes and live incoming connections across shared listeners. Standard QUIC address validation precedes TLS; bounded buffering and lifecycle cleanup preserve capacity after failures. These limits do not stop raw packet floods or guarantee fair access under attack.

Native links now require the maintained rustls/AWS-LC **X25519MLKEM768 hybrid key exchange and AES-256-GCM**. Classical-only peers are rejected; fresh connections cannot resume old TLS sessions or use 0-RTT. This targets passive recording of newly established links. **MLS message encryption and identity signatures remain classical**, so this is not complete post-quantum E2EE or protection against future quantum impersonation. Both native peers must upgrade. See the [migration boundaries](docs/architecture/quantum-migration.md) and [validation](docs/architecture/quantum-validation.md). The desktop remains local-only.

The December 2 dependency refresh fixes newly reported ws, cookie, URL and curve25519 findings, plus a yanked dependency. The identity-library upgrade preserves existing signed contact cards and identity formats in regression tests. Final scans report zero npm findings and zero Rust vulnerability-category entries; **six Rust advisory warnings remain**, including the Linux release blocker. See [current security review](docs/security/inbound-admission-review.md); passing an advisory scan does not establish production security.

- Locally generated Ed25519 identity and separate device key; no email/phone/account server.
- Passphrase-encrypted SQLite vault using Argon2id + XChaCha20-Poly1305 from RustCrypto; keys stay in Rust.
- Signed 30-day local username claims, renewal, stable identity IDs, editable private name history.
- Import/update signed contact cards, name conflict indicators, identity-bound contacts, blocking and removal.
- Responsive React interface in Tauri, encrypted conversation drafts, manual lock and five-minute backend-enforced inactivity expiry. Periodic reads do not renew the session; explicit local interaction does.
- Persistence failures lock credentials; owned draft/vault buffers are zeroized on drop (this does not guarantee total memory erasure).
- Configurable local retention (1 hour/1 day/7 days/30 days), purge on access and every 30 seconds while unlocked.
- Explicit future-volunteering consent preference, without running network services.

## Run on Windows

Prerequisites: Node.js 22.12+ with npm (tested with Node 24), Rust stable MSVC, Microsoft C++ Build Tools and WebView2. This workspace includes a local Rust toolchain in ignored `.tools`; it is not part of source distribution.

From the repository root in PowerShell:

```powershell
.\scripts\Start-TriPath.ps1
```

The launcher installs npm dependencies if missing, selects this workspace's Rust toolchain when present, finds the Windows SDK resource compiler, and runs Tauri development mode. For manual commands, first dot-source `.\scripts\Use-Toolchain.ps1` and run `npm.cmd ci`.

The tested, unsigned development executable with bundled UI is `target/debug/tripath-desktop.exe`; it can also run directly. `npm run desktop:build` builds a release executable under `target/release` (release packaging and signing are not validated here). App data is stored in the OS application data directory for `org.tripath.local` (Windows: `%APPDATA%\org.tripath.local\vault.db`). The vault is never written to browser localStorage. One persistent identity per data directory. Do not delete the vault unless you intend to lose its identity and drafts. Forgotten passphrases cannot be recovered.

For browser capability notice only: `npm run dev` and open `http://127.0.0.1:1420`. The browser does not pretend to offer a vault or messaging. Native mobile and browser/PWA implementations are deferred.

## Use

Create an identity, choose a strong passphrase, retention and Accept/Decline for future volunteering. In Account, copy the public contact card. Import a second user's signed card in Contacts. Verify the full cryptographic ID independently; signatures alone do not prove the person's identity. Open their conversation and save local drafts. These are not sent or automatically queued for later transmission. Account lets you sign another username/renewal and delete local name history. Privacy changes retention immediately. Lock to close sensitive access.

## Validation

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
npm.cmd run format:check
npm.cmd run build
npm.cmd test
npm.cmd audit
```

See [hybrid transport validation](docs/architecture/quantum-validation.md) for the December 3 checks: 138 Rust tests and five interface tests passed, with six remaining Rust advisory warnings. Native UI checks were not repeated for this transport-only increment. The December 2 [incoming admission validation](docs/architecture/inbound-validation.md) records 135 Rust tests, five interface tests and 15 native checks. The earlier [dial-budget validation](docs/architecture/dial-budget-validation.md) and original local-app [validation results](docs/architecture/validation.md) remain historical evidence. Source unit tests sit beside Rust modules; cross-crate lifecycle tests are in `crates/core`. UI mocks are isolated to `.test.tsx` files and never used by application code.

For the experimental networking slice, read [protocol decisions](docs/architecture/network-slice.md) and [network validation](docs/architecture/network-validation.md). Run a real loopback-only demonstration with ephemeral identities:

```powershell
. .\scripts\Use-Toolchain.ps1
cargo run -p tripath-transport --example loopback -- --allow-direct
```

The newer coordinator diagnostic also creates disposable encrypted vaults and verifies delivery acknowledgments:

```powershell
cargo run -p tripath-network --example coordinated -- --allow-direct
```

Both are synthetic loopback diagnostics, not user clients. See [coordinator validation](docs/architecture/coordinator-validation.md) for actual results and limitations.

The explicit flag acknowledges Direct-mode IP exposure. The example sends synthetic text over each logical A/B/C track and verifies encrypted replies. Both peers run in one process on real UDP sockets; this is not a two-device Internet demonstration. Nothing is archived. The toolchain helper enables upstream crate-provided AWS-LC NASM objects on Windows when NASM is absent; this setting affects only the current process and does not establish FIPS validation. Normal desktop workflows do not start these networking libraries.

The full Windows check runner is `.\scripts\Test-TriPath.ps1` (requires `cargo install cargo-audit --locked`). `npm run test:native` tests the bundled debug executable using real WebView2, Rust commands and SQLite, with a fresh directory under ignored `.local/`. It enables loopback WebView debugging only in the spawned test process. Never use test debugging with a real account. Test accounts and screenshots are synthetic; no normal application account is created by this test. The debug-only data-directory override is absent from release builds.

## Architecture and limitations

The newer unified specification requires separate Normal and Developer distributions. See [edition requirements](docs/architecture/editions.md). These distributions and authorized ordinary-group collection are not implemented in the current local milestone. Collection is forbidden until its cryptographic authorization, consent and reviewed jurisdiction-policy gates exist. Source and distribution are to remain proprietary; external publication requires explicit approval.

Read [Phase 0](docs/architecture/phase-0.md), [protocol boundaries](docs/protocols/boundaries.md), [threat model](docs/security/threat-model.md), [modules](docs/architecture/modules.md), and [test strategy](docs/architecture/test-strategy.md).

No distributed discovery service, desktop peer conversations, online presence, network friend requests, global username registry/search, multi-device pairing, disposable accounts, offline replicas, user groups, files, privacy relays, cover traffic, deception, monitoring, emergency wipe or signed updater exists. Manual signed address exchange is limited to the experimental native libraries. Only Windows is validated here. Experimental channels are logical labels on one QUIC connection, not independent routes. Entire local account vault is limited to 8 MiB, 500 contacts and 2,000 drafts; durable session vaults have separately documented local quotas. File transfer will need separate disk-backed storage. Encryption does not prevent access from a compromised unlocked endpoint. Logical retention does not erase backups, SSD remnants or snapshots; while locked, expiration is enforced on next unlock. This application has not undergone independent security review.
