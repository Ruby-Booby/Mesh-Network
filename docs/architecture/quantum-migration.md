# Quantum-threat migration

Date: 2026-12-03. Owner clarification: protection against future quantum computers, not a supplied exploit or failed-test report. This is an incremental engineering decision; it does not establish that today's implementation has been decrypted or that Tri-Path is quantum-proof.

## Audit and threat boundaries

Starting private-source commit: `f6b9be3`. Reviewed application crypto, identity, MLS setup, QUIC/TLS configuration, pinned provider source, incoming resource controls and upstream standards status. No application message-encryption path uses RSA directly. Classical elliptic-curve key establishment and signatures still require migration for the quantum threat.

| Layer                                                   | Starting implementation                                                                     | Decision / remaining work                                                                                                                      |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| Local vault                                             | Argon2id (64 MiB, 3 passes, 1 lane) and 256-bit XChaCha20-Poly1305                          | Preserve format and maintained primitives. Passphrase guessing, compromised unlocked devices and copied backups remain risks.                  |
| Native QUIC transport                                   | TLS 1.3 with explicit ring provider and classical key exchange                              | Require rustls/AWS-LC X25519MLKEM768 hybrid key exchange and TLS_AES_256_GCM_SHA384 for newly established native links. No classical fallback. |
| Message E2EE                                            | MLS suite 0x0001: X25519 / AES-128-GCM / SHA-256 / Ed25519                                  | Still classical. Do not present stronger TLS as quantum-resistant mailbox or relay-independent E2EE.                                           |
| Identity and authentication                             | Ed25519 root/device and MLS signatures; generated TLS certificates use classical signatures | Still classical. A post-quantum authentication/key-transition design and independent review are required.                                      |
| Releases, browser/mobile, future groups/files/mailboxes | Not completed or independently validated                                                    | Separate protocol, platform and artifact validation required; inherit no blanket quantum claim.                                                |

Threat one is passive recording now and quantum decryption later. The hybrid transport step targets recorded traffic on a newly established direct link, assuming the implemented algorithms remain secure, authentication was sound at connection time and endpoint/session secrets were not compromised. Threat two is an active attacker with a sufficiently capable quantum computer able to forge classical authentication. This step does not address that threat. Old captured traffic is not retroactively protected.

## Implementable native transport step

Use the existing rustls 0.23.46/AWS-LC provider and its built-in X25519MLKEM768. Require this single key-exchange group instead of merely preferring it; require AES-256-GCM/SHA-384 for negotiated TLS traffic. This uses library implementations and their defined hybrid construction, not application code combining secrets. The classical component remains as part of the hybrid's defense against failures in either component; it is not a replacement for ML-KEM.

All cryptographic computation runs on the participating devices. AWS-LC does not invoke an AWS service, and no quantum hardware is needed. Local vaults remain local. Real communication necessarily sends encrypted packets to peers; development dependency downloads, advisory checks and authorized private source uploads are separate Internet operations and exclude user vaults and private keys.

Keep TLS 1.3, pinned mutual authentication, signed peer expiry, Direct consent, Privacy refusal, A/B/C framing, replay checks and admission/stream limits. Disable TLS resumption/tickets and 0-RTT so each new native connection performs fresh key establishment. QUIC's mandatory AES-128 Initial protection remains separately configured through Quinn's supported `with_initial` API; Initial keys are public derivations and are not the application's confidentiality boundary. No application messages are sent in Initial packets.

Old classical-only native peers must fail the handshake; there is no compatibility retry with a weaker provider. Existing local identities, contact cards, encrypted vault formats and retained records stay readable. This is an intentional network compatibility change in an unreleased prototype, not a silent downgrade. Both endpoints must run the upgraded library. GUI/API/agent callers must ultimately share the same core; this adds no GUI network service or agent API.

Validate the actual negotiated TLS group, cipher and full-handshake status using the real configured rustls engine; exercise real QUIC/MLS exchange across A/B/C; reject classical-only and AES-128-only peers in both directions; retain bad-certificate, replay, interrupted-handshake, recovery and resource-limit tests. Larger key shares must fit existing buffers without relaxing parsing limits. Record actual checks in a separate validation report, not as assumed guarantees here.

## E2EE and authentication gate

The pinned mls-rs 0.57.0 / mls-rs-crypto-awslc 0.27.0 sources expose a `post-quantum` feature. It enables AWS-LC unstable APIs and private-use suite IDs 65001–65003 / 65100. The hybrid suite uses X-Wing with AES-128 and classical Ed25519 signatures. These are not automatically the current IETF draft suites, nor does enabling the flag demonstrate reviewed quantum-resistant authentication. This implementation is deliberately not enabled in the normal messaging path by the transport change.

As checked on this date, the IETF MLS PQ cipher-suite document is still an active Internet-Draft, in Last Call; the inspected IANA MLS registry lists the original registered suites and private-use space. Do not invent an assignment, claim draft interoperability, or introduce a custom cryptographic combiner to fill the gap. A maintained, reviewed protocol/provider combination and cross-implementation vectors are needed before selecting the E2EE migration. Research can proceed separately without offering the result as completed protection.

Remaining migration requirements:

1. Select reviewed ML-KEM/hybrid MLS key establishment, a suitable symmetric suite, and post-quantum or reviewed hybrid signatures. Confirm exact versions, suite assignments, size bounds, licensing and implementation review scope.
2. Define authenticated suite/capability binding, explicit refusal of downgrades, fresh epochs, old-message handling and retained-outbox re-encryption. Never recreate expired content or silently recover old ratchets.
3. Bind new authentication keys to existing stable identities while classical authentication remains trustworthy; include explicit contact re-verification and revocation. A classical signature alone cannot bootstrap trust against an attacker who can already forge it.
4. Test malformed/oversized PQ material, replay, identity substitution, downgrade, group removal, collector exclusion, mailbox ciphertext exposure and device recovery. Keep normal messaging independent of developer keys and policy updates.
5. Validate browser/WebRTC and mobile feasibility, actual Internet-device behavior and resource overhead. Obtain independent cryptographic integration review before consumer release.

The transport step does not protect an independently exposed classical MLS ciphertext/Welcome, a future relay that terminates transport, or future mailbox contents merely by encrypting each hop. Never label the application or an ordinary group fully quantum-resistant based on this step.

## Primary references

- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final), finalized standard for key establishment, not certification of this application. The publication page also lists potential errata; track maintained implementation updates.
- [RFC 10024: hybrid TLS 1.3 key agreement](https://www.rfc-editor.org/rfc/rfc10024.html), published August 2026. The library's older draft references do not establish independent conformance review.
- [rustls built-in X25519MLKEM768](https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/kx_group/static.X25519MLKEM768.html); implementation checked against the locally pinned 0.23.46 source rather than assuming latest documentation matches all versions.
- [IETF MLS post-quantum cipher suites draft](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/), work in progress, checked 2026-12-03.
- [IANA MLS registry](https://www.iana.org/assignments/mls/), checked 2026-12-03.
- [Quinn QUIC client configuration](https://docs.rs/quinn/0.11.12/quinn/crypto/rustls/struct.QuicClientConfig.html); local pinned source documents separate Initial configuration.
