# Tri-Path architecture — Phase 0

Reading context, clarified 2026-12-14: this is a historical design document within a personal hobby project built for fun and learning. Its proposed platforms, services and phases are exploratory requirements, not a commercial offering or launch commitment. See [project context](../README.md).

Status: historical design baseline from the original Phase 0/1 scope. The later unified specification authorizes continued staged work. Protocols below are original contracts and release gates; consult the current progress and network-slice documents for implemented behavior. No production-security claim is made.

Historical baseline: the unified specification now supersedes this document's roadmap and collection scope. Read `repository-audit.md`, `editions.md` and `unified-progress.md` for current status. In particular Global attachments/local retention are now planned, and the developer recipient is limited to authorized ordinary-group text under policy/consent gates. Neither change implies a network implementation exists.

Implementation update: the Windows local milestone uses Tauri 2.12, React 19, RustCrypto Argon2 0.5 / XChaCha20-Poly1305 0.10, ed25519-dalek 2.2 and rusqlite 0.42 with bundled SQLite. Account creation publishes a fully encrypted temporary database without replacing existing files; updates authenticate the existing ciphertext and commit transactionally. The desktop/native test runner uses a debug-only isolated data directory. See [validation](validation.md) for actual tests and Linux dependency blockers. No future protocol has been implemented.

## System and trust boundaries

```text
React view (untrusted strings; no secrets persisted here)
  | narrow, typed local Tauri IPC commands
Rust application core (validation, identity, retention, contacts)
  | RustCrypto cryptography                       | public DTOs only
Encrypted SQLite vault                           UI

Future network process -> bounded frame parser -> authentication ->
privacy router -> messaging protocol -> authorized domain operations
                      |                       |
             ciphertext-only mailbox   quarantine file worker

Future decoys: separate OS principals/processes; synthetic data only
Future monitor: local enrolled device only; disabled, no network API
```

The renderer is a sensitive surface while unlocked: injection or compromised UI code could read visible plaintext and invoke allowed operations. IPC validation, restrictive CSP, text rendering, no shell/filesystem plugins, and no remote UI content reduce attack surface; they are not protection against a fully compromised endpoint. Network code must never call the secret-storage or destructive-operation interfaces directly.

## Technology decisions

- Rust workspace for core, identity, cryptography and storage. React/TypeScript with Vite for shared UI; Tauri 2 for the first Windows desktop build. No loopback HTTP service carrying secrets.
- SQLite stores a versioned, authenticated encrypted vault snapshot. Entire sensitive payload, including identity seeds, device seeds, contacts, names, drafts and timestamps, is encrypted with RustCrypto XChaCha20-Poly1305. Random 192-bit nonce on every write. A 128-bit random salt and Argon2id v19 (64 MiB, three iterations, one lane) derive the vault key from a user passphrase. SQLite schema, salt, nonce, encrypted size and file access patterns remain visible. This is application-level encryption, not SQLCipher/full database-page encryption.
- Vault is bounded to 8 MiB in Phase 1. Snapshot rewrites are acceptable for this bounded local milestone, not a 200 GB transfer design. Later storage migration must be versioned and authenticated; files use a separate streaming store.
- Ed25519 identities and separately generated device signing keys via ed25519-dalek; stable ID is the full public key with a version prefix. No usernames in identity IDs. OS CSPRNG for keys, salts and nonces. No private key crosses IPC.
- Phase 2 protocol candidate: maintained libsignal integration (PQXDH/Double Ratchet, subject to API, platform, licensing and security review). No homegrown ratchet. MLS via a maintained implementation such as OpenMLS for Phase 4, gated on integration review. Neither is implemented or represented as established in Phase 1.
- Future native transport: libp2p/QUIC; browser: WebRTC with explicit multi-operator signaling and relay-only ICE in privacy mode. Multi-hop onion routing requires a separately reviewed protocol/implementation, independent of transport TLS and E2EE. Do not ship improvised onion cryptography.
- No hosted Sites deployment: this is a local native application, not a centralized website service. Browser/PWA runtime and mobile builds remain later deliverables.

## Phase 1 behavior

One persistent account per application data directory. Account creation requires no personal data. A passphrase of 12–256 UTF-8 bytes unlocks the vault; it cannot be reset or recovered. One device identity is bound to the local identity. Disposable accounts and paired devices are future work.

Username claims are signed locally, ASCII-normalized, 3–32 characters, and expire 30 days after an explicit claim/renewal. Local UI never claims network availability or ownership uniqueness. Signed contact cards can be copied manually and imported; self-signatures demonstrate possession, not the human owner's identity. Contacts begin unverified; verify the full stable ID through an independent channel. Contact blocking is local; network friend requests are unavailable. Expired contact names render as Guest_User while their identity and drafts remain intact. Own name history is local, deletable, and never embedded in shared cards.

Conversation composer saves encrypted LOCAL drafts only, with a visible “not sent” state. No fake delivery, online dots or network presence. Global chat, groups, file transfer, routing, search across peers and volunteering are explicitly unavailable. Setup records an Accept/Decline volunteering preference but starts no services. Privacy is the immutable default routing preference until a real router exists. No destructive wipe exists in Phase 1.

Retention choices: 1 hour, 1 day, 7 days, 30 days. Draft content and associated timestamps are removed at the cutoff, checked before every read/mutation/unlock and every 30 seconds while unlocked. Shortening retention takes effect immediately; increasing cannot recover deleted records. Closing/locking pauses the worker; next unlock purges before exposing content. Encrypted stale records may remain on disk while locked, and copies/backups/SSD remnants cannot be guaranteed erased. Contact records persist until explicitly removed; removal deletes their drafts.

## Platform matrix

| Capability                         | Windows Phase 1             | macOS/Linux                        | Android/iOS                | Browser/PWA                          |
| ---------------------------------- | --------------------------- | ---------------------------------- | -------------------------- | ------------------------------------ |
| Rust vault + React UI              | Implement and test here     | Source intended portable; untested | Deferred                   | UI capability notice only            |
| Native secure-keystore integration | Deferred; passphrase vault  | Deferred                           | Deferred                   | Different web key lifecycle required |
| Background services                | None                        | Future subject to OS               | Restricted, especially iOS | Unreliable/evictable                 |
| QUIC/libp2p native sockets         | Future                      | Future                             | Future where permitted     | Unavailable                          |
| WebRTC/signaling                   | Future                      | Future                             | Future                     | Future; explicit signaling needed    |
| 200 GB disk-backed file transfers  | Phase 5 validation required | Same                               | Device/storage dependent   | Not guaranteed; recommend native     |
| Persistent volunteer resources     | Future explicit opt-in      | Future                             | Battery/OS restrictions    | Not promised                         |

## Requirement map and milestones

| Specification sections   | Owner/module            | Gate                                                       |
| ------------------------ | ----------------------- | ---------------------------------------------------------- |
| 1–2 principles/platforms | core, apps              | Architecture now; deployment Phase 8                       |
| 3 interface              | apps/web + desktop      | Local Phase 1; live states tied to later implementations   |
| 4 identities/names       | identity                | Local Phase 1; registry/pairing Phase 2+                   |
| 5 global chat            | messaging               | Phase 4                                                    |
| 6 direct messages        | messaging, crypto       | Phase 2                                                    |
| 7 offline mail           | mailbox, storage        | Phase 3                                                    |
| 8 groups                 | groups                  | Phase 4                                                    |
| 9 files                  | files                   | Phase 5                                                    |
| 10 channels              | scheduler               | Phase 6                                                    |
| 11 routing               | routing                 | Phase 2 basic, further validation thereafter               |
| 12 discovery             | discovery, transport    | Phase 2                                                    |
| 13 volunteers            | core, mailbox, routing  | Consent preference Phase 1; services Phase 3               |
| 14 security              | security, all modules   | Local boundaries now; response Phase 7; validation Phase 9 |
| 15 deception             | deception               | Phase 7                                                    |
| 16 monitor               | telemetry, apps/monitor | Phase 7                                                    |
| 17 retention             | core, storage           | Phase 1                                                    |
| 18 structure             | workspace               | Now; deferred modules explicitly documented                |
| 19–21 delivery/tests     | tests, docs             | Phase gates, never fabricated results                      |

Phase 1 release gate: reproducible format/type/static checks, Rust adversarial unit/integration tests, UI tests, native compile and local smoke test. Phase 2 requires two real devices on different Internet connections and authenticated E2EE review; test mocks cannot satisfy it. Subsequent gates follow the original specification and tests in test-strategy.md. No advance to Phase 2 in this task.

## Primary references

Reviewed November 11, 2026. Lockfiles record the actual dependency versions used.

- https://docs.rs/chacha20poly1305/latest/chacha20poly1305/ — primitive, audit history and hardware caveats; not an audit of this application.
- https://docs.rs/argon2/latest/argon2/ — use raw key derivation, not password-hash encoding as an encryption key.
- https://docs.rs/ed25519-dalek/latest/ed25519_dalek/ — maintained signing implementation.
- https://v2.tauri.app/security/capabilities/ — IPC boundary; permissions are not an endpoint-compromise defense.
- https://signal.org/docs/specifications/pqxdh/ and https://signal.org/docs/specifications/doubleratchet/ — asynchronous messaging design candidates.
