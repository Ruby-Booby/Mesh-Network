# Repository map

Implemented source lives only in modules with real behavior:

- apps/web — React/TypeScript renderer and UI tests; browser entry explains native-only vault.
- apps/desktop — Tauri host and least-privilege IPC.
- crates/core — local account, contacts, drafts, retention, state transitions.
- crates/identity — Ed25519 keys, signed expiring contact/peer claims and bounded missing-vault repair invitations.
- crates/crypto — RustCrypto vault key derivation/encryption.
- crates/storage — transactional SQLite encrypted vault.
- crates/messaging — experimental two-member MLS adapter, root-bound credentials, encrypted delivery records/history, fresh-session recovery and adversarial tests; live ratchets are not persisted. Not connected to the desktop app.
- crates/scheduler — CSPRNG selection of A/B/C logical tracks, fixed-size frames and bounded replay/reordering window; no cover traffic or adaptive congestion policy yet.
- crates/transport — explicit Direct-mode QUIC with pinned mutual TLS, resource bounds, expiry/local-authorization guards, real socket tests and an ephemeral loopback example.
- crates/discovery — bounded memory directory and optional encrypted persistent cache for manually exchanged signed locations, sequence watermarks, local blocking, exact destination approval and revocable local permissions. No DHT/bootstrap service, DNS, NAT traversal or public query listener.
- crates/network — confirmed MLS lifecycle, bounded handshake/application framing, queued sends/ACKs, explicitly approved missing-vault repair, owned blocking jobs, async discovery cache and approved dialing with revocation plus shared local admission/rate budgets. Reuses discovery/messaging/transport/storage; no background discovery, listener service or daemon is started by this library.
- tests/integration, tests/adversarial — acceptance mapping and actual test locations.
- docs/architecture, docs/protocols, docs/security — decisions, boundaries and results.

Reserved, not implemented: apps/mobile, apps/monitor; crates/routing, mailbox, groups, files, security, deception and telemetry. Create these crates when their phase introduces real behavior. Empty placeholder crates would obscure implementation status. Network handles, key stores, decoys and UI remain separately owned boundaries. Security checks in the current core do not depend on any future deception service.
