# Encrypted discovery cache and publisher counter

Updated 2026-11-16. Native library implementation, outside the desktop and any public API. This extends [manual peer locations](peer-locations.md); signed location records, TLS pins, MLS messages and logical A/B/C wire formats are unchanged.

## Audit and architecture

The preceding directory stored sequence watermarks, blocked peers and successful addresses only in RAM. Its signed-location publisher required a caller-supplied counter. A normal restart could therefore lose rejection history or repeat publisher sequences. The existing `tripath-storage::Store` already supplied authenticated encrypted snapshots, atomic no-clobber creation, revision checks and authenticated old-row checks before writes. This increment reuses that implementation and the existing Argon2id/XChaCha20-Poly1305 libraries. It introduces no cryptographic algorithm or third-party package version.

`tripath-discovery::persistent::DiscoveryVault` is a separate, owner-bound encrypted SQLite vault. It contains the owner ID, publisher sequence, last observed local time, configured entry/byte limits, and bounded peer entries. A peer entry contains the independently selected identity, highest accepted sequence, block flag, optional original signed record and its successful verification time, and optional last TLS-authenticated address. No identity seed, TLS private key, MLS private state, dial authorization or message text is stored in this cache. SQLite schema, salt, revision and ciphertext length remain visible.

Each snapshot is strict version-1 JSON inside the existing encrypted Store format. Duplicate peer entries, unknown fields, unsupported versions, invalid identity encodings/weak keys, zero watermarks, contradictory blocking/health fields and inconsistent signed sequences fail validation. On reopen, both signatures are verified at the saved successful verification time; current freshness is then checked before any usable plan is exposed. Expired raw records and health data are discarded, while watermarks and blocks survive. The saved verification time does not authorize dialing an expired record.

## Transactions and limits

Reads authenticate the current disk row before returning cached data. Operations reject a local clock earlier than the last committed observation. Time progress and expiry cleanup are committed before disclosure. Changes use a staged directory clone, serialize a bounded snapshot, save it transactionally, and only then publish the new state or result. Failed storage commits, authentication errors and stale writers lock that instance; reopening is required. Byte/entry quota refusals keep the prior data and do not silently evict trust records.

`CacheLimits` accepts 1–4096 entries and 1 KiB–8 MiB of serialized plaintext per snapshot. Both limits are local and persisted; the first limit reached wins. Expired and blocked peers still count. The byte limit is not a physical disk allocation guarantee: SQLite pages, journals, encryption overhead and copies require more space. Temporary clones/serialization are bounded by the snapshot and single-record limits, but peak process memory and filesystem behavior have not been benchmarked. The prototype does not yet expose quota changes through the UI.

`issue_location` validates the matching owner and proposed record, increments the counter without wrapping, and commits it before returning the signed location. A failed commit returns no record. Cancellation can consume a sequence without delivering a record to the caller; gaps are acceptable. The caller must separately authorize disclosing identity/IP associations. Use one publisher vault per identity. Independent vaults, devices or restored backups cannot coordinate sequences through this API.

## Native API

Async hosts use `tripath_network::DiscoveryCache`. All methods that touch records run on the shared bounded worker pool (16 admitted jobs, at most two submitted blocking jobs). Limits are shared with conversation work. The synchronous `DiscoveryVault` API has equivalent operations with an explicit trusted local `now` value; it must not run unbounded work on a networking reactor.

1. `DiscoveryCache::create(path, passphrase, owner_id, limits).await` creates without overwriting an existing file. `open(path, passphrase, expected_owner).await` authenticates, validates and cleans expired state. Paths, passphrases and expected identities must come from the trusted host.
2. `issue_location(&identity, &advertisement, &addresses).await` returns a signed record only after counter persistence. Fresh TLS credentials and pending MLS keys still follow the existing session lifecycle. Distribute records only through an authorized mechanism.
3. `import(json, expected_identity).await` verifies a manually exchanged location and persists the new watermark. Imports are bounded to 40,000 bytes before the async adapter copies the input. No socket or DNS request is created.
4. `plan(DialApproval::approve_exact(identity, &addresses)?).await` consumes a new local approval, intersects it with the current signed record and prioritizes a previously authenticated address only within that intersection. Cache persistence grants no destination permission.
5. Pass the plan to `connect_plan`. On TLS success call `record_authenticated_success(identity, sequence, address).await`; remote reports cannot supply trusted success. Continue with the existing shared session coordinator.
6. `block`, `unblock`, `forget`, `purge`, `len`, `is_empty` and `publisher_sequence` are async operations. Unblocking requires a newer signed record. Forgetting explicitly removes both the watermark and block. `lock()` releases owned local keys. `is_unlocked()` reports local ownership only; it does not itself authenticate disk state.

Cancellation after a worker takes ownership makes that adapter unusable until reopen. Already-running commits can finish, but their signed records/plans are dropped and cannot be sent by the worker. It owns no transport handle. Admission refusal before ownership transfer permits retry. Disk I/O has no hard cancellation deadline. Creation cancelled after a successful commit can leave a valid new file; inspect/reopen it instead of recreating it.

## Security and retention limits

This preserves normal restart state, not freshness against complete backup replacement. An entire valid older encrypted database can restore older watermarks, blocks, clock observations and publisher counters. A dedicated regression test demonstrates this limitation. There is no hardware monotonic anchor or distributed consensus; do not reset or copy a publisher cache as an automatic recovery strategy. Invalid snapshots fail closed rather than silently initializing empty trust state.

Records expire within one hour or earlier with their nested advertisement. Cleanup runs on accesses and reopen, not while locked/offline; the host may call `purge` periodically. Minimal identity/sequence/block records persist until explicit forgetting or cache removal, because they prevent older records becoming trusted again. The publisher counter and owner metadata persist for the cache lifetime. No deletion guarantee covers backups, snapshots, SSD remnants or copies shared with peers. Serialized plaintext and signed-record buffers use zeroization where supported; this does not establish complete memory erasure.

Outstanding dial plans remain immutable snapshots. Blocking, replacing or locking the cache does not revoke an already-issued plan or close a connection. The host must discard plans and close affected connections. Saved TLS/MLS public data do not restore private keys or live sessions. Desktop contacts and this experimental directory are not yet integrated.

No bootstrap network, DHT, discovery listener, private address exchange, privacy relay, WebRTC signaling, NAT traversal, multi-device publisher coordination, automatic reconnect service or Internet-device validation is supplied. Normal/Developer distribution separation and legal/consent prerequisites remain unfinished; no collection code was added. See [scoped review](../security/discovery-cache-review.md) and [validation](../architecture/discovery-cache-validation.md).
