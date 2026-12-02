# Incoming admission and dependency review

Date: 2026-12-02. First-party scoped review, not an independent assessment or the required final integrated audit. Public release remains blocked.

## Repository audit and scope

Started from clean private-source commit `0c33616`, preserving the November local application and experimental QUIC/MLS libraries. Reviewed transport binding/accept/authentication, upstream Quinn incoming handling and buffer semantics, outbound resource/authorization watchers, coordinator handoff, dependency locks and current edition/legal constraints. Existing three tracks are still logical labels on one QUIC connection. Desktop networking, privacy relays, volunteer delivery, user groups, collection and agent-facing services remain absent.

## Findings and fixes

| Finding                                                                                                                                                           | Severity / boundary                                                           | Disposition                                                                                                                                                                             |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| An eight-entry incoming queue alone did not bound accepted handshakes or established incoming links across endpoints.                                             | Medium, native-library availability; no desktop listener enabled.             | Shared local `InboundController` bounds requests, handshakes and live reservations, with shutdown and aggregate diagnostics. Default bind helpers use the same process pool.            |
| Server TLS could begin before source-address validation; queued extra packets used generous upstream defaults.                                                    | Medium, resource exposure. Address validation is not identity authentication. | Standard QUIC Retry before accepting TLS; extra-packet buffering limited to 64 KiB per incoming request / 512 KiB per endpoint. Mutual TLS, exact pins and peer expiry remain enforced. |
| The initial overload implementation silently ignored even validated connections, allowing compliant-client retransmissions to interfere with subsequent recovery. | Medium, availability; discovered by the new capacity-recovery test.           | Unvalidated over-budget sources remain ignored; validated rejected sources receive standard QUIC refusal. The failing test is retained and passes after the fix.                        |

Reviewed cancellation, malformed authentication, capacity rollback after partial permit acquisition, bounded rate storage, monotonic window expiry, watcher abort/drop and controller shutdown. The incoming watcher is separate from local authorization so hosts can still bind revocation. A common private close guard closes on cancellation/panic; existing authorization regression tests remain required. No deletion, file opening, collection credential, remote settings API or new content logging was added.

## Dependency findings and remediation

The initial December 2 full npm scan found one high-severity `ws` finding, [GHSA-37g9-w4hg-h9qr](https://github.com/advisories/GHSA-37g9-w4hg-h9qr). Updated the development dependency from 8.22.2 to 8.23.1 within its existing range. No override, suppression, forced major dependency sweep or application WebSocket service was introduced.

The initial Rust scan found three vulnerability-category entries plus six inherited advisory warnings and one yanked-package warning:

- [RUSTSEC-2026-0594](https://rustsec.org/advisories/RUSTSEC-2026-0594.html): `cookie` 0.18.2 to 0.18.3. The advisory's private-cookie/fork conditions do not apply to Windows; the compatible patch is included for the shared dependency graph rather than assuming other platforms are safe.
- [RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html): `url` 2.5.8 to 2.5.9, with its compatible `form_urlencoded` update, removes the reported recursive origin calculation. No assertion that Tri-Path exposes that specific exploit is made.
- [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html): `curve25519-dalek` 4.1.3 to 5.1.0 through maintained `ed25519-dalek` 3.0.0. The advisory concerns AVX-512; its 4.1.3 activation conditions require nightly, whereas this Windows checkpoint uses stable Rust 1.99.1. The upgrade removes the affected dependency rather than relying on that build condition. This is a real major-library migration, not a semver-compatible patch or a new encryption algorithm.
- Replaced yanked `pin-project-lite` 0.2.17 with compatible 0.2.19.

The identity migration preserves Ed25519, strict signature verification, public IDs, 32-byte seed serialization and OS-backed randomness. The existing `rand` OS generator fills the two seeds directly; dalek performs all key derivation/signing/verification. No new random-generator dependency or cryptographic construction was added. A public RFC 8032 test vector and a fixed synthetic contact card captured under dalek 2.2.0 test exact public-key/signature compatibility and acceptance after migration. This does not replace upstream cryptographic review or independent review of the integrated product. Follow the committed lockfile with `--locked` when reproducing this checkpoint.

See [validation](../architecture/inbound-validation.md) for final executed checks, audit status, lock hashes and refreshed license inventory. Historical failed scan/test logs remain distinct from final results. No advisory is ignored in configuration.

## Residual risks and release gates

These limits do not stop raw packet floods, eliminate pre-admission QUIC processing, bound kernel buffers/draining states, or prevent a hostile sender consuming the shared request window. Custom pools and processes are independent; trusted hosts must bound listener/task creation and retry loops. Retry is address reachability only and does not confer contact trust. Runtime shutdown is cooperative and cannot recall packets already delivered.

The inherited glib unsoundness remains a Linux release blocker; maintenance warnings require follow-up. There is no independently reviewed privacy routing, Internet-device acceptance, signed consumer release, approved jurisdiction policy, collector isolation artifact or agent-facing security assessment. Unknown legal policy still cannot authorize collection. Functional tests and advisory scans do not establish production security, anonymity or scalability.
