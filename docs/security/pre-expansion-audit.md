# Security Checkpoint One — local baseline

Date: 2026-11-11. Status: first-party source review, not independent assessment. Mandatory repository audit and actual legal operating-model record precede this review. No network/agent exposure may be described as audited when absent.

This is the pre-feature local baseline. Subsequent experimental native transport/MLS changes, failed tests and corrections are documented in `../architecture/network-validation.md`. Those checks are not the required final integrated audit or independent assessment. No agent-facing API was added.

## Scope and findings

Inspected local authentication, IPC/domain authorization, cryptographic library use, key lifecycle, SQLite persistence, renderer escaping/CSP, record quotas, consent gaps, dependencies, edition isolation and update mechanisms. Discovery/routing/three tracks/E2EE/queues/groups/files/API network authentication are absent and NOT TESTED.

| ID  | Severity                                          | Finding                                                                                                                                                                        | Disposition                                                                                                                                   |
| --- | ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------- |
| S01 | Medium                                            | Five-minute inactivity locking is enforced only by a renderer timer. A suspended/failed renderer can leave the backend unlocked.                                               | Move expiry enforcement into the Rust core using monotonic time; activity must not be refreshed by periodic reads. Regression tests required. |
| S02 | Medium                                            | A rejected stale/tampered database write preserves the previous unlocked in-memory session. Rejection protects disk but leaves credentials active after an integrity conflict. | Lock on persistence failure and require authenticated reopen; clear visible UI state on backend lock. No deletion.                            |
| S03 | Medium                                            | Decrypted serialized buffers and keys are zeroized, but Rust plaintext strings copied for vault mutations are dropped without explicit clearing.                               | Zeroize owned vault strings on drop; acknowledge unavoidable allocator/renderer/OS copies. This is mitigation, not secure-erasure proof.      |
| S04 | High for Linux release; unverified exploitability | glib iterator unsoundness in Linux dependency path; four unmaintained Linux-path dependencies.                                                                                 | Block Linux release; no unsupported major-version override of Tauri ABI. Windows dependency graph does not include these packages.            |
| S05 | High release prerequisite                         | Unsigned consumer artifacts, no verified updater or distribution approval.                                                                                                     | No publication. Implement authenticated release verification before consumer distribution; development executable is not an approved release. |
| S06 | High release prerequisite                         | No EULA acceptance, policy authority, participant consent, group keys or collector isolation implementation.                                                                   | Keep network collection absent/OFF; no claim of compliant group access. A future GUI-only consent checkbox would be insufficient.             |
| S07 | Low / known limitation                            | Complete old valid vault replacement is not detected by AEAD/revision fields alone.                                                                                            | Document rollback risk; trusted monotonic state/backup policy needs design.                                                                   |
| S08 | Low / availability                                | Backward wall-clock change beyond claim skew may prevent unlock until clock is corrected.                                                                                      | Document; separate signature validity from network freshness in a future migration rather than weaken card checks silently.                   |

No Critical or High exploitable application defect was established within the implemented Windows-local scope. This is a scoped finding, not a guarantee that none exist. High release prerequisites remain unresolved, so agent-facing/network attack-surface expansion and public release are not validated by this review.

## Threat boundaries to retain

No remote peer can trigger wipe because no wipe operation exists. No executable content/opening command exists. No private key is returned in DTOs. Ed25519 strict verification and AEAD use maintained libraries; signatures establish key possession, not a person's real identity. The endpoint/renderer/OS are trusted while unlocked. Production code contains no mocks, collector master key or network administration endpoint.

## Verification plan

Re-run current Rust/UI/native suites as baseline, then add tests for expired backend sessions, reads not refreshing inactivity, legitimate activity renewal, stale/tampered-write lockout, zeroized owned strings and UI clearing on lock. Preserve existing identities and encrypted-vault serialization compatibility. Run formatting, Clippy, TypeScript/build, dependency audits and native UI regression afterward. Record actual outcomes in `unified-progress.md`; do not count proposed tests as passes.

Final integrated security review remains a separate future stage. This report cannot satisfy it before networking, group privacy, collection and agents exist.

## Fix verification

S01–S03 changes are implemented. After the changes, Clippy passed with warnings denied, 15 Rust tests passed with no failures/ignored tests, and five UI tests passed. Backend-expiry tests explicitly age the private monotonic deadline without sleeping; production code has no test clock override. A stale write now leaves the app locked and reopening retrieves the valid committed state. An oversized candidate is rejected as a local input/quota error without unnecessarily locking the vault. The renderer regression verifies sensitive visible state is cleared after a backend storage lock. Zeroization tests check owned record clearing; they do not prove total RAM erasure. See current progress for native regression and remaining release blockers.
