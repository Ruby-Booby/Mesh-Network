# Local connection authorization revocation

Updated: 2026-11-19. Implemented hardening of existing native libraries; no public or agent-facing service is added. The earlier build-tool advisory was withdrawn upstream; see [current validation](../architecture/dial-budget-validation.md). Other release gates remain open.

## Audit and design

The incremental audit found that the directory and encrypted cache issued immutable dial plans. Blocking, forgetting, replacing a signed record or locking the cache could not recall a plan already returned, and active connections depended on the caller to close them. This was the D03/DC04/L03 host-integration gap recorded in earlier reviews.

Each directory entry now owns a process-local revocation signal. Plans receive read-only observation handles, never a grant-creation or renewal capability. Blocking, expiry cleanup, record replacement, forgetting, owner drop and cache lock revoke the relevant handles. Unblocking or reopening cannot revive an old handle. An independently cloned directory is a separate policy owner, not a global block-list subscription.

Transactional cache staging uses independent signals and does not revoke live handles before a successful commit. After storage succeeds, existing signals transfer only for unchanged identity/sequence/block/current-record authorization. Dropping replaced state then revokes changed handles. Health ordering, time bookkeeping, unrelated imports and quota-rejected updates preserve unchanged grants. Integrity/stale-writer/commit failures lock the cache and revoke all of that instance's handles. The cache format remains unchanged; grants are never serialized.

The dialer checks revocation before creating a socket and races ongoing handshakes/backoff against the signal. A successful connection receives an owned watcher that closes it on revocation, including after transfer into the shared messaging coordinator. Watcher completion, cancellation and panic close the link. Existing signed-binding expiry guards, Direct-mode consent, certificate pins and MLS framing remain unchanged.

The cache also owns a root cancellation signal. `DiscoveryVault::revocation_handle()` returns an irreversible local `RevocationHandle`, which can revoke but cannot grant access, reopen a vault or delete data. Every cache-issued plan observes both entry and root signals. `DiscoveryCache` retains this cancellation capability outside its blocking worker; cancelling a polled cache operation, locking or dropping the adapter invalidates its permissions without waiting for that worker. Work admitted before cancellation may already have committed; its result is discarded. Worker-held keys are released when the worker exits, not necessarily at cancellation time. Reopening requires normal local authentication and creates a new independent owner.

Keep the issuing directory/cache alive while using its plans or connections. This intentionally changes the unreleased Rust API's lifetime behavior: a temporary directory dropped immediately after producing a plan no longer authorizes a connection. There is no remote revocation command or persisted grant token.

## Native API and boundaries

`DialPlan::authorization()` returns a cloneable read-only `DialAuthorization`; `is_revoked()` checks it synchronously and `revoked().await` waits for irreversible invalidation or owner disappearance. `connect_plan` and `connect_plan_with_policy` attach it automatically. Low-level `PeerConnection::bind_local_authorization(future)` accepts one trusted local cancellation future; attempting to bind another refuses and closes the consumed connection. This transport hook itself does not grant permissions or authenticate a peer. Keep the connection's issuing directory/cache alive even after `DialedPeer::into_parts()` transfers the connection into a coordinator.

Revocation is local and cooperative. It cannot retract packets already sent or guarantee instantaneous kernel/runtime shutdown. External database changes are detected by existing access checks, not by continuous filesystem surveillance; another process or independently cloned directory does not receive this instance's block events. Direct low-level endpoint users must still supply their own local authorization lifecycle. GUI contact integration remains unfinished.

Tests exercise entry-specific invalidation; preservation through harmless cache commits; failure/lock/drop invalidation; no resurrection after reopen; refusal before socket creation; interruption of handshakes and backoff; cancellation while a worker remains blocked; and closure of an established MLS/coordinator link while preserving encrypted local queued text. See [executed validation](../architecture/revocation-validation.md) and [scoped review](../security/local-revocation-review.md). No claim of complete network revocation or a clean dependency audit follows from these tests.
