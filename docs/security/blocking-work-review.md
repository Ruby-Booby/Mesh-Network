# Scoped blocking-work review

Date 2026-11-13. First-party review of coordinator worker ownership, cancellation, admission and async API changes. Not an independent audit or final full-system assessment.

SC02's synchronous coordinator storage/crypto execution has been moved to bounded owned jobs. Admission is checked before ownership transfer; only two jobs may be submitted concurrently and sixteen admitted in this process. No worker owns a network connection. A cancelled operation cannot recover its in-flight vault or send its completed result. Database durability semantics remain unchanged: an already-started commit may complete after cancellation, so callers must reopen rather than assume rollback. A panic drops owned state and maps to a fixed error.

Passphrase and text copies are size-bounded before job creation and use zeroizing containers. Received bodies retain their existing framing and message limits. Repair expiry is evaluated inside the worker before its storage operation, so waiting for a worker slot cannot bypass the authorization-time check. Existing identity, membership, purpose binding and no-clobber checks remain in place.

Remaining deployment gates: resource budgets are prototype process constants; completed local state is not globally quota-managed; kernel/SQLite stalls cannot be forcibly cancelled; runtime shutdown can wait for blocking work. Low-level synchronous APIs and object destructors remain outside the offload guarantee. Full resource benchmarks, GUI/agent authorization, first-run agreements, idle locking integration, discovery, privacy relays, distinct-device Internet tests and independent review remain required. Moving work to a pool does not make the application production-ready or close the broader resource-management stage.

No new remote command, collector, file opener, destructive response, third-party package version or encryption algorithm was introduced. Tests and final verification are recorded in [worker validation](../architecture/blocking-work-validation.md).
