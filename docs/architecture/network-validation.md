# Experimental network increment validation

Date: 2026-11-11. Windows x86_64 MSVC. First-party testing, not an independent security assessment. The desktop remains local-only; unified stage 4 is incomplete.

## Recorded results

- `cargo test --workspace`: **28 passed, zero failed, zero ignored**. Core 11, vault crypto 1, identity 3, messaging 5, scheduler 2, storage 1, transport unit tests 2, real-socket integration tests 3. Doc-test targets contain zero tests; they are not counted as additional evidence.
- `cargo clippy --workspace --all-targets -- -D warnings`: passed, including the loopback example.
- `cargo run -p tripath-transport --example loopback -- --allow-direct`: passed. Synthetic encrypted text and replies verified over real QUIC for A, B and C. Peers are in one process using distinct loopback UDP endpoints; no external network was exercised.
- Final audits: `.local/network-final-rustsec.json` reports zero known vulnerabilities and five inherited advisory warnings; `.local/network-final-npm-audit.json` reports zero vulnerabilities. Both audit commands exited successfully; the warnings remain unresolved release concerns.
- Rust formatting, Prettier check, TypeScript/Vite production build and five renderer tests passed. Native build with embedded UI passed; actual WebView2 smoke passed all 15 checks in `.local/native-test-1NbA7J/result.json`, including account/contact/draft/retention/lock workflows, 390px layout, plaintext absence from SQLite and no renderer errors.
- Tested unsigned debug desktop executable SHA-256: `8663b8de197569678eb5181ab70ac5116d827058282289d559c795679eae7f3b`. Cargo.lock SHA-256: `916477e27b86d59d7c0cd02303d9907bead786dba3bbde2666657277f50071be`. These identify local artifacts, not signed or approved releases.
- Updated Windows manifest inventory: 451 third-party records, all have declared licenses; 18 lack root notice files in installed packages and require versioned upstream/nested notice investigation. This includes development/build dependencies and is not a final binary SBOM.
- `cargo tree -p tripath-desktop` contains none of tripath-messaging, tripath-transport or tripath-scheduler. The native app does not start or link this experimental network stack.

## Assertions actually exercised

| Area                         | Evidence                                                                                                                                      |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| Identity authentication      | Expected stable ID, signed TLS/MLS binding, tampered fields, unknown JSON fields, expiry, future timestamp and size bounds                    |
| Conversation authentication  | MLS identity matches root-signed advertisement; Welcome author/signing keys and exact two-member roster; extra member rejected                |
| E2EE                         | Two-way decrypt, wrong conversation rejected, tampered ciphertext rejected, legitimate retransmission remains decryptable, duplicate rejected |
| Input handling               | Text/control-character bounds, malformed MLS, trailing bytes and oversized messages rejected                                                  |
| Membership boundary          | Encrypted commit cannot change the fixed DM roster; subsequent text in the original epoch still decrypts                                      |
| Transport                    | Actual mutual TLS handshake; wrong client and wrong server certificate rejected; no insecure verifier                                         |
| Tracks                       | All A/B/C labels carry MLS messages; disabled tracks excluded; all disabled fails; restoring a track works                                    |
| Framing                      | Fixed 32 KiB frames, malformed lengths/padding/version rejected, 128-sequence reordering window, duplicate/stale rejection and exhaustion     |
| Malicious authenticated peer | Oversized/short stream and repeated frame close the QUIC connection                                                                           |
| Privacy mode                 | Default mode rejects before attempting socket creation; Direct requires an explicit local consent token                                       |

## Findings corrected during development

1. The initial OpenMLS dependency candidate introduced three audit advisories: crypto-bigint timing variability and two libcrux-kem panic advisories. Its backend/dependencies were removed, not suppressed. The final adapter uses mls-rs with AWS-LC. Historical audit evidence remains `.local/network-rustsec.json`.
2. A failing test demonstrated that mls-rs receive processing could consume a ratchet key on malformed ciphertext. The adapter now stages an in-memory group clone and publishes state only after successful authentication, author and text checks. The previously failing retransmission test passes.
3. mls-rs can apply incoming commits during processing. The adapter rejects all non-application messages before that call and tests that an encrypted commit cannot mutate the roster.

## Security assumptions and unfinished acceptance

The OS, cryptographic RNG, process and local clock are trusted. Contact stable IDs must be verified independently; self-signed advertisements do not establish a human identity. TLS pins only the approved peer and MLS binds the two conversation members. Public identity advertisements disclose stable public IDs and public session keys. Direct mode exposes peer IPs. The three labels share a connection, physical path and congestion controller.

No Internet-device test, NAT traversal, onion routing, relay independence, session persistence, key-update recovery, delivery acknowledgment, offline store-and-forward, group privacy transition, consent engine, developer archive, file transfer, public API or scale benchmark is covered. The fixed-roster adapter does not implement post-compromise recovery. MLS and QUIC parser fuzzing, sustained resource-exhaustion testing, full key-lifecycle review and independent assessment remain required. A passing audit reports known advisory matches, not absence of vulnerabilities.

The five inherited warnings concern Linux-side glib unsoundness and unmaintained proc-macro-error, zbus_names, zvariant and zvariant_derive. Linux release stays blocked pending resolution/verification. No consumer release, source upload or registry publication was made.

## Reproduce

From the repository root in PowerShell:

```powershell
. .\scripts\Use-Toolchain.ps1
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p tripath-transport --example loopback -- --allow-direct
```

Run `scripts/Test-TriPath.ps1` for the full local app checks and audits. Developer/Normal consumer builds and authorized collection still require later stages; a debug binary is not Developer Edition.
