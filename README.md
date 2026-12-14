# Mesh Network

**Rust · TypeScript · React · Tauri · QUIC · MLS · SQLite**

Mesh Network (internally named Tri-Path) is a **personal hobby project built for fun, learning, and experimentation** with Rust, cryptography, and peer-to-peer networking. It combines a working Windows application for encrypted local data with experimental Rust libraries for peer messaging.

This repository shares a learning project, not a company product or an operated messaging service. The roadmap, edition concepts, and legal drafts are exploratory design notes, not launch commitments or active customer agreements. See the [project context](docs/README.md).

> **Development prototype.** The desktop currently saves encrypted local drafts. Separate native libraries demonstrate real encrypted peer communication over loopback UDP. Distributed mesh discovery, multi-hop routing, and communication between devices on different Internet connections remain future milestones.

[Engineering](#engineering-highlights) · [Architecture](#architecture) · [Validation](#validation) · [Run locally](#run-locally) · [Roadmap](#roadmap-and-release-boundaries)

## Engineering highlights

- **Explicit trust boundaries.** Local identities sign expiring peer records; native connections require mutual TLS and exact certificate pins. Privacy mode refuses to connect while relay routing is unavailable. Direct mode requires explicit acknowledgment of IP exposure. [Transport design](docs/architecture/network-slice.md).
- **Recovery without restoring old encryption state.** Encrypted history, queues, and delivery records survive normal restarts, while live MLS ratchet secrets remain process-local. Recovery establishes a fresh authenticated session, handles duplicate delivery and lost acknowledgments, and reports unavailable content instead of recreating expired messages. [Persistence and recovery](docs/architecture/durable-sessions.md).
- **Resource control across connection lifetimes.** Shared admission budgets bound incoming requests, handshakes, and live connections. Outbound budgets constrain dialing and retries. Cancellation, timeout, revocation, and shutdown release capacity; bounded workers keep explicit storage and message-crypto operations off async network threads. [Admission](docs/protocols/inbound-admission.md) · [Dial budgets](docs/protocols/local-dial-budgets.md) · [Worker design](docs/architecture/blocking-work.md).
- **Cryptographic migration with downgrade rejection.** Native transport requires the library-provided X25519MLKEM768 hybrid exchange and AES-256-GCM. Tests reject incompatible peers in both directions. MLS message encryption and identity signatures remain classical; complete post-quantum protection is still a separate migration. [Decision and limitations](docs/architecture/quantum-migration.md).
- **A testable desktop application.** React and Tauri provide local account creation, signed username claims, identity-bound contacts, blocking, encrypted drafts, configurable retention, and backend-enforced inactivity locking. Native smoke tests exercise the actual WebView2, Rust commands, and SQLite storage. [Local application validation](docs/architecture/validation.md).

## Architecture

The repository separates local application behavior, cryptography, persistent storage, and untrusted networking. The desktop and experimental network libraries are distinct consumers of shared components; the desktop does not yet start a network service.

| Layer                      | Implementation                                                                              | Responsibility                                                                             |
| -------------------------- | ------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| Interface and host         | [React / TypeScript](apps/web), [Tauri](apps/desktop)                                       | Responsive local workflows and a Rust command boundary                                     |
| Local application          | [core](crates/core), [identity](crates/identity)                                            | Account lifecycle, Ed25519 identities, signed names and contact records                    |
| Encrypted persistence      | [crypto](crates/crypto), [storage](crates/storage)                                          | Argon2id-derived keys, XChaCha20-Poly1305 encryption, SQLite storage                       |
| Messaging and coordination | [messaging](crates/messaging), [network](crates/network)                                    | mls-rs two-member conversations, delivery acknowledgments, queues and recovery             |
| Peer connectivity          | [discovery](crates/discovery), [transport](crates/transport), [scheduler](crates/scheduler) | Signed manual peer locations, Quinn/rustls transport, admission controls and A/B/C framing |

The three tracks are **logical channels on one QUIC connection**, not three independent physical routes. Cryptography executes on participating devices; AWS-LC is a local library and adds no AWS service dependency. Application code uses established cryptographic libraries rather than custom encryption algorithms.

Protocol decisions, trust assumptions, and staged reviews live in [`docs/architecture`](docs/architecture), [`docs/protocols`](docs/protocols), and [`docs/security`](docs/security).

## Validation

The latest recorded implementation checkpoint is **December 3, 2026**, with native desktop validation recorded separately on December 2.

| Check                       | Recorded result                                                                                    | Evidence                                                               |
| --------------------------- | -------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| Rust workspace              | 138 tests passed; zero failed or ignored                                                           | [Hybrid transport validation](docs/architecture/quantum-validation.md) |
| Interface and static checks | Five interface tests; TypeScript/Vite build, workspace Clippy and formatting passed                | [December 3 checkpoint](docs/architecture/quantum-validation.md)       |
| Native Windows application  | 15 WebView2/Rust/SQLite checks passed on December 2; not repeated for the transport-only increment | [Native validation](docs/architecture/inbound-validation.md)           |

Coverage includes invalid certificates, replay and duplicate rejection, malformed frames, reordered traffic, lost acknowledgments, interrupted handshakes, permission revocation, storage tampering, retention, and connection-capacity recovery. Networking tests use real cryptography and UDP sockets. Mocks and deliberate packet-loss fixtures are confined to tests.

The December 3 dependency scans recorded zero npm findings and zero Rust vulnerability-category entries, with **six Rust advisory warnings still open**, including a Linux release blocker. Third-party license review also remains incomplete. These results establish bounded functional evidence, not production security, anonymity, scalability, or an independent audit. [Security review](docs/security/quantum-transport-review.md).

## Run locally

### Windows desktop

Windows is the currently validated platform. Install Node.js 22.12+ with npm (tested with Node 24), Rust stable MSVC, Microsoft C++ Build Tools, and WebView2. From the repository root in PowerShell:

```powershell
.\scripts\Start-TriPath.ps1
```

The launcher installs npm dependencies if needed, configures the available Rust toolchain and Windows SDK tools, and starts Tauri development mode. The workspace's optional `.tools` directory is ignored and is not included in source distribution.

Create an identity, choose a passphrase and retention period, import a signed contact card, and save a local conversation draft. Verify a contact's full cryptographic ID independently. Renaming preserves identity linkage; blocking, locking, and retention controls are available in the interface. Drafts are not transmitted or automatically queued for later sending. Volunteering is currently a stored preference, without a running relay or storage service.

The account vault is stored at `%APPDATA%\org.tripath.local\vault.db`, never in browser localStorage. Forgotten passphrases cannot be recovered. Retention performs logical deletion; it cannot erase backups or storage remnants, and locked accounts apply expiration on the next unlock. The local account vault is limited to 8 MiB, 500 contacts, and 2,000 drafts; network-session storage has separate documented quotas.

`npm.cmd run dev` serves a browser capability notice only. It does not provide a browser vault or messenger. `npm.cmd run desktop:build` creates a native release executable; release packaging and signing remain unvalidated.

### Experimental peer demonstrations

These examples create disposable identities and exchange synthetic messages over real loopback sockets:

```powershell
. .\scripts\Use-Toolchain.ps1
cargo run --locked -p tripath-transport --example loopback -- --allow-direct
cargo run --locked -p tripath-network --example coordinated -- --allow-direct
```

The first exercises encrypted exchange across A/B/C; the second adds disposable encrypted vaults and delivery acknowledgments. Both peers run on one computer. The required flag acknowledges Direct-mode IP exposure. These are diagnostics, not real-account clients or an Internet-device demonstration. [Coordinator validation](docs/architecture/coordinator-validation.md).

### Reproduce the checks

```powershell
. .\scripts\Use-Toolchain.ps1
npm.cmd ci
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
npm.cmd run format:check
npm.cmd run build
npm.cmd test
```

The full Windows runner, `.\scripts\Test-TriPath.ps1`, also builds the native application, runs native smoke tests, and checks dependencies. Install `cargo-audit` first with `cargo install cargo-audit --locked`. Native tests use a separate synthetic account under ignored `.local/` and enable WebView debugging only in the spawned test process; do not run that debugging setup against a real account.

## Roadmap and release boundaries

These are ideas for further hobby experimentation. There is no launch schedule, customer offering, or service commitment.

Remaining integration work includes connecting desktop conversations to the native networking core and demonstrating communication between devices on different Internet connections. The broader roadmap includes:

- Distributed discovery, NAT traversal, privacy relays, and adaptive mesh routing.
- Volunteer store-and-forward mailboxes with authenticated replication and expiration.
- Global and Discovery chat, user groups, device pairing, and resumable file transfers up to the 200 GB native target.
- API/CLI parity, headless agents, and mobile/browser implementations with explicit platform limits.
- Reviewed post-quantum message and identity migration, signed updates, and independent security assessment.

These are planned capabilities. The current project does not claim full anonymity, complete quantum resistance, production readiness, or support across all target platforms.

Separate Normal and Developer editions are specified but not implemented. **No developer collection exists today.** Future collection requires group-specific authorization, required consent, and current legally reviewed policy; it must exclude DMs, private groups, Global/Discovery content, files, and relay transit. Unknown or unreviewed policy means access disabled. [Edition boundaries](docs/architecture/editions.md).

For a deeper review, start with the [repository audit](docs/architecture/repository-audit.md), [threat model](docs/security/threat-model.md), [current progress](docs/architecture/unified-progress.md), and [actual operating model](docs/legal/operating-model.md). Professional legal review and independent security review remain release gates.

The [December 14 repository hygiene review](docs/security/repository-hygiene-review.md) records a scan of the published history and the disposition of scanner findings. It is a limited check, not a guarantee that every possible secret or vulnerability has been detected.

## License and access

The owner has authorized public source visibility at [Ruby-Booby/Mesh-Network](https://github.com/Ruby-Booby/Mesh-Network). The existing proprietary [LICENSE](LICENSE) remains in place; no open-source license is added by this visibility change. Third-party components retain their own licenses and attribution requirements. Legal documents remain drafts awaiting qualified counsel, and consumer releases remain blocked by the documented review and implementation gates.
