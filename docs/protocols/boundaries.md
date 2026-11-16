# Protocol contracts

Historical local protocol baseline. The unified specification supersedes older Global attachment/history and own-message-only monitoring constraints; see `../architecture/editions.md`. The subsequent experimental QUIC/MLS/track implementation is specified in `../architecture/network-slice.md` and is not connected to the desktop. No user-group/collector protocol is implemented. The local IPC now also includes `touch_session`, which renews an unexpired monotonic idle deadline after explicit local interaction. `status`, snapshots and housekeeping do not extend that deadline.

All future wire protocols require versioned framing, authenticated domains, bounded lengths before allocation, explicit TTL, unknown-field policy and conformance vectors. These design contracts are not a completed wire specification or implemented network protocol.

## Implemented local boundary (v1)

Tauri commands: status, create_account, unlock, lock, touch_session, snapshot, rename, delete_name_history, import_contact, set_contact_blocked, remove_contact, save_draft, delete_draft, set_retention, set_volunteer. No command accepts filesystem paths or executable content. Clock values are obtained in Rust, never accepted from the renderer. Secrets remain in the backend. Failure yields a bounded human-readable error; no secret stack traces.

Vault v1: SQLite row key 1 contains random 16-byte salt, monotonically updated revision and encrypted blob. Blob = random 24-byte nonce || XChaCha20-Poly1305 ciphertext/tag. AEAD associated data binds literal domain `tripath:vault:v1`, salt and revision. KDF parameters are fixed by format version; attacker-controlled KDF costs are never executed. Entire plaintext is serialized JSON with schema version 1 and validated size before persistence. A transaction checks the prior revision before updating, rejecting stale writers. Revision is not trusted rollback protection against replacement of the whole DB.

Public contact card JSON (bounded 8 KiB, unknown fields rejected) contains version, stable ID, device public key and a signed username claim. Signature transcript is a fixed domain plus newline-separated versioned ID, device key, normalized username and decimal issued/expires Unix seconds; variable text fields exclude newline. Strict Ed25519 verification; claim lifetime exactly 2,592,000 seconds; expiration and future-time bounds checked. Identity signs the device association. Card contains no private key, history, network address or presence. Manual import is local contact addition, not authenticated pairing or a transmitted friend request. Renewed claims can update the same ID only; another key claiming the same name becomes a distinct contact with a conflict warning in the UI.

## Future username registry

Signed claims discovered over independently bootstrapped DHT. Thirty-day renewal lease; partitions return all valid competing claims. No global first-writer ordering/unique-name guarantee without consensus. UI shows conflicts and fingerprint; never auto-rebind contacts by name. Expiration displays Guest_User for existing IDs. Reclaiming a name grants no access to prior sessions/history. Registry must not publish history. Delete profile history locally; copied claims cannot be recalled.

## Future sessions, discovery and routing

Separate keys/domains for identity signatures, device authorization, messaging sessions, local storage and routing. Identity-signed device records include revocation epoch; pairing requires QR transcript binding + authenticated local approval by an enrolled device, freshness and one-use challenge. Devices cannot self-authorize by claiming a username. Multi-device consistency and revocation delivery need a protocol review.

Discovery uses multiple independent bootstraps, signed expiring peers and cached known-good records. First installation still requires a discovery source. Browser signaling must be specified with privacy-preserving rendezvous; default ICE must not expose host/server-reflexive candidates to the other party. Direct mode requires explicit warning and consent; failures in privacy mode remain failures, never automatic direct fallback. Two/three-hop circuits exclude loops and apparent shared operators; operator independence cannot be proven in a Sybil network. Scheduler channels A/B/C run above a route and below the authenticated messaging envelope; three logical channels do not imply three independent physical paths.

## Future mailbox

Opaque mailbox capability authorizes deposits; encrypted inner envelope holds unique random message ID, sender/device identity and per-conversation sequence. Outer storage knows ciphertext size/TTL and capability, not plaintext identities/count metadata. Target three apparent independent operators; fewer replicas reported as degraded. Signed receipts bind ciphertext digest, expiry, quota and replica identity. Repair uses bounded delegated capabilities; sender-offline repair requires an authorized online replica or recipient agent. If all replicas disappear, recovery is impossible.

Ciphertext lifetime 24 hours from authenticated creation, bounded clock skew. Encrypted missed-message metadata survives until creation + 8 days. Exactly one notice contribution per authenticated unique message ID after ciphertext expiry, only when no authenticated delivery receipt exists. Recipient deduplicates IDs across replicas and devices; seven-day notice window starts at original expiry, not fetch time. A deleted message-ID tombstone, scoped by capabilities, makes deletion idempotent and reconciles returning replicas. Malicious/offline peers may retain ciphertext beyond TTL; enforceable deletion applies only to cooperating nodes. Privacy of notification counts requires padding/batching; traffic analysis still leaks activity.

## Future groups, files, channels and security

MLS commits authorize membership transitions; role policy is authenticated application data. Removal must complete an epoch change before subsequent messages. Removed peers may retain past content. Group moderators have no network-wide authority.

Files: maximum 200,000,000,000 bytes (decimal GB); approve metadata before allocation; bounded chunk encryption via reviewed streaming construction, authenticated manifest with size/order/final-length binding. Persist verified chunk map for resume. Check disk reserve; never allocate whole file in RAM. Each group recipient consents independently; sender or explicitly delegated online encrypted-copy server must be online. No mailbox file hosting. Random internal quarantine paths; ignore sender paths, reject traversal/device names/symlinks. Atomic export only after full verification and explicit user action. No execution, archive extraction or preview outside a separately sandboxed worker.

Channels: CSPRNG scheduling, padded size classes, authenticated sequence numbers, bounded reorder/replay windows and retransmission; cover bytes count against bandwidth/battery limits. Failure can reduce active channels; encryption never depends on channel secrecy. No channel implementation exists yet.

Security events carry local provenance and confidence; untrusted remote reports cannot authorize credential destruction. Future wipe needs prior opt-in and protected local authorization; unrelated OS files always out of scope. Decoys have no keys, plaintext or production storage mounts; no redirect of authenticated private traffic. Monitor has no remote API and sees only enrolled owner's own data with local authentication and explicit activation.
