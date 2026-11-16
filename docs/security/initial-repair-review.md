# Scoped missing-vault repair review

Date: 2026-11-13. First-party review of signed repair proposals, local approval types, MLS purpose binding and record migration. This is not an independent assessment or the final full-system audit.

Subsequent execution-boundary changes and the SC02 disposition are covered by [blocking-work review](blocking-work-review.md). The findings below describe the repair checkpoint; resource benchmarks and host authorization remain unresolved.

## SC01 disposition

The previously identified one-sided initial creation failure now has an explicit repair path in the Rust libraries. The surviving owner signs a proposal referring to its authenticated local conversation record. The missing side independently verifies the expected identities, then a locally authorized caller creates an EmptyHistoryApproval. Both sides confirm the same repair purpose and invitation ID inside fresh MLS messages. The repaired side atomically creates a new file and records a persistent history gap. It cannot overwrite an existing file or restore lost content/keys. The surviving queue/history are preserved.

The specific library recovery blocker is addressed and tested in both endpoint roles. Automatic discovery/retry and a user-facing protected approval flow remain unimplemented. A verified signature is not treated as user consent or proof of legal compliance. The native Rust constructor expresses a trusted-host contract; it does not authenticate a human or agent operator by itself.

## Reviewed controls

- The existing Ed25519 implementation signs a domain-separated, length-prefixed transcript covering issuer, recipient, logical conversation, random invitation ID, version and timestamps. Expected canonical identity IDs and weak-key rejection precede signature acceptance.
- JSON size is bounded, unknown fields are rejected, and invitation lifetime is fixed at 24 hours. Previously verified objects are rechecked for freshness at operation entry and after the handshake, before local storage work starts. An already-authorized synchronous operation can finish after expiry; no strict wall-clock completion guarantee is claimed.
- Both endpoint identities must match the invitation and the pinned connection. The surviving side additionally checks its authenticated stored conversation ID and owner/peer. The invitation cannot add a third member or change an existing DM's intended recipient.
- Repair has a distinct confirmation-purpose discriminator and includes the random invitation ID. Ordinary creation/recovery and different invitations cannot silently substitute for it. MLS keys are fresh; no earlier ratchet or epoch key is imported from the invitation.
- The proposal contains public association metadata only. It contains no executable payload, file destination, passphrase, account seed, message content or collector key. Untrusted messages do not dispatch repair functions.
- Local approval is a non-deserializable consumed object. Paths and retention come from the local caller. Existing-path refusal is backed by the storage layer's atomic no-clobber publication, including races after the initial check.
- The v3 record adds only an optional gap timestamp. V2 migrates without inventing a gap; v1 retains strict legacy-snapshot validation/removal. Current history retention and future recovery preserve the marker. Invalid migration fails instead of clearing incompatible data.

## Remaining constraints

| ID   | Severity / scope            | Disposition                                                                                                                                                                                                                                                                                                                                              |
| ---- | --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| IR01 | Medium / host authorization | A GUI/agent host must implement protected local approval, contact-policy checks and one managed destination per logical conversation. The library is not an externally exposed authorization service. A caller with local credentials can deliberately create multiple approved vaults at different paths; there is no global spent-invitation registry. |
| IR02 | Medium / lost records       | Empty-vault repair does not recover received-ID records, old content or deleted history. Missing receipts can allow a re-encrypted retry to appear again. The gap marker makes incompleteness explicit but cannot prove whole-database freshness or forensic deletion.                                                                                   |
| IR03 | Medium / availability       | Both peers, the surviving record and the recipient's original identity credentials must remain available. Signature proposals are not account/device-key recovery. Storage failure can still interrupt repair; once both vaults exist, another ordinary fresh-session recovery repairs key-state divergence.                                             |
| IR04 | Existing deployment gates   | Synchronous storage on async callers, missing discovery/privacy routing, limited fault/fuzz/Internet evidence, Linux dependency warnings, separate editions, policy/consent implementation and independent legal/security reviews remain open.                                                                                                           |

Test evidence: [initial repair validation](../architecture/initial-repair-validation.md). No destructive local deletion, remote administration, developer collection, external publication or unimplemented security guarantee was introduced.
