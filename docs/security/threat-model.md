# Threat model and limitations

The table below describes the desktop local milestone. Experimental libraries now add explicit Direct-mode mutual TLS, root-signed advertisements, MLS text and logical tracks, without exposing them through desktop IPC. Their additional threat boundaries, actual tests and unresolved assumptions are in `../architecture/network-slice.md` and `../architecture/network-validation.md`. No privacy routing or production-readiness claim follows from those tests.

## Assets and adversaries

Protect identity/device private keys, plaintext, contact graph, sender/recipient metadata, file contents and availability. Adversaries include malicious peers/relays/storage nodes, Sybils, colluding operators, passive global observers, hostile files, injected renderer content, local file tampering, stolen disks and compromised endpoints. Automated or AI-assisted attacks receive the same validation as any other input; no attacker skill profiling.

| Boundary/attack               | Defense                                                                          | Residual risk / release gate                                                 |
| ----------------------------- | -------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| Stolen vault                  | Argon2id + authenticated encryption, passphrase never persisted                  | Weak passphrases, unlocked process, swap, backups                            |
| Ciphertext/header tampering   | AEAD + fixed validated format; fail closed                                       | Old valid vault rollback is not detectable without trusted monotonic state   |
| Malicious contact card        | Bounded JSON, strict signature, expiry, public-key checks                        | Self-signature does not prove human identity; verify fingerprints            |
| Renderer injection            | React escaped text, CSP, no HTML rendering or navigation plugins                 | Trusted installed code and OS required                                       |
| Resource exhaustion           | 16 KiB draft, 8 KiB card, 500 contacts, 2,000 drafts, 8 MiB vault; strict inputs | Local administrator can replace DB or exhaust disk                           |
| Concurrent writes             | Single native process, serialized commands, SQLite transactional revision check  | External actors may cause denial of service                                  |
| Crash during commit           | SQLite transactional update; memory state changes only after commit              | Power-loss semantics depend on filesystem/hardware                           |
| Username recycling/partitions | Stable identity ID, expiring signed claims, explicit conflicts                   | Global unique names impossible without consensus; Sybil squatting unresolved |
| Network injection/replay      | Future reviewed E2EE protocol, bounded replay windows, signed records            | Not implemented in Phase 1                                                   |
| Routing correlation           | Future relay circuits, padding/quotas                                            | No immunity to global analysis, collusion or endpoint compromise             |
| File/decoy abuse              | Future inert quarantine + isolated OS principals                                 | Explicit open can still exploit parsers; sandbox validation required         |
| Wipe coercion                 | No wipe path now; future local protected authorization only                      | Never trust remote reports as deletion authority                             |

No network listener, incoming message parser, file opener, external URL opener, shell command, decoy or monitor is enabled by Phase 1. The product does not yet provide anonymity, network E2EE, forward secrecy, post-compromise recovery, malware detection, secure updates or secure hardware erasure.

The vault key, explicit plaintext serialization buffers and owned Rust vault/contact/draft records use zeroization. Prior allocator copies and renderer/JS strings may remain; locking cannot promise complete RAM erasure. A monotonic five-minute inactivity deadline is enforced in Rust on access and by the native housekeeping loop; periodic reads do not renew it. Explicit local interaction may renew a valid session, never revive an expired one. Persistence failures lock the session without deleting data. Private keys never appear in response DTOs or logs. There is no master key or administrative identity. Forgotten passphrases are unrecoverable. OS-keychain protection, automatic OS-session lock handling and signed update distribution remain future hardening.

Retained encrypted snapshots in SQLite journals, backups, filesystem snapshots and SSD blocks may outlive logical deletion. Use a protected local user account and full disk encryption. Retention is a logical application policy, not forensic erasure. On suspicious ciphertext the application rejects unlock and preserves the vault; it never wipes data.

Security assumptions: working OS randomness, trusted cryptographic dependencies/toolchain/OS, no hostile code in the same user session, a strong unique passphrase and independently verified contact fingerprints. An independent review is required before real sensitive use.
