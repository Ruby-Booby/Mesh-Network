use super::*;
use crate::Error as DirectoryError;
use serde_json::{json, Value};
use tripath_identity::LOCATION_TTL;

const PASS: &str = "synthetic discovery persistence test";
fn limits() -> CacheLimits {
    CacheLimits {
        max_entries: 8,
        max_bytes: 64 * 1024,
    }
}
fn addresses() -> [SocketAddr; 2] {
    [
        "127.0.0.1:4101".parse().unwrap(),
        "192.168.4.2:4102".parse().unwrap(),
    ]
}
fn record(id: &LocalIdentity, sequence: u64, now: u64) -> String {
    // Synthetic signed data for directory tests; these bytes are deliberately
    // not TLS certificates or MLS key packages and never reach a network path.
    id.locate(
        &id.advertise(&[1], &[2], now).unwrap(),
        &addresses(),
        sequence,
        now,
    )
    .unwrap()
    .to_json()
    .unwrap()
}
fn approval(id: &LocalIdentity) -> DialApproval {
    DialApproval::approve_exact(&id.id(), &addresses()).unwrap()
}
fn create(path: &Path, owner: &LocalIdentity) -> DiscoveryVault {
    DiscoveryVault::create(path, PASS, &owner.id(), limits(), 1000).unwrap()
}

#[test]
fn restart_preserves_signed_locations_blocks_health_and_encryption() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("discovery.db");
    let owner = LocalIdentity::generate();
    let a = LocalIdentity::generate();
    let b = LocalIdentity::generate();
    let mut vault = create(&path, &owner);
    vault.import(&record(&a, 7, 1000), &a.id(), 1000).unwrap();
    vault.import(&record(&b, 4, 1000), &b.id(), 1000).unwrap();
    vault
        .record_authenticated_success(&a.id(), 7, addresses()[1], 1000)
        .unwrap();
    vault.block(&b.id(), 1000).unwrap();
    drop(vault);
    let disk = std::fs::read(&path).unwrap();
    for marker in [owner.id(), a.id(), b.id(), addresses()[1].to_string()] {
        assert!(!disk.windows(marker.len()).any(|w| w == marker.as_bytes()));
    }
    assert!(DiscoveryVault::open(&path, "wrong synthetic passphrase", &owner.id(), 1000).is_err());
    assert!(DiscoveryVault::open(&path, PASS, &a.id(), 1000).is_err());
    let mut vault = DiscoveryVault::open(&path, PASS, &owner.id(), 1001).unwrap();
    assert_eq!(vault.len(1001).unwrap(), 2);
    let plan = vault.plan(approval(&a), 1001).unwrap();
    assert_eq!(plan.sequence(), 7);
    assert_eq!(plan.addresses(), &[addresses()[1], addresses()[0]]);
    // Persisted success cannot broaden a new, narrower local approval.
    assert_eq!(
        vault
            .plan(
                DialApproval::approve_exact(&a.id(), &addresses()[..1]).unwrap(),
                1001
            )
            .unwrap()
            .addresses(),
        &addresses()[..1]
    );
    assert!(matches!(
        vault.plan(approval(&b), 1001),
        Err(Error::Directory(DirectoryError::Blocked))
    ));
    assert!(matches!(
        vault.import(&record(&a, 6, 1001), &a.id(), 1001),
        Err(Error::Directory(DirectoryError::Stale))
    ));
    assert!(matches!(vault.len(1000), Err(Error::Clock)));
    assert!(vault.is_unlocked());
}

#[test]
fn expired_addresses_are_removed_but_watermarks_and_blocks_survive() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("expiry.db");
    let owner = LocalIdentity::generate();
    let a = LocalIdentity::generate();
    let mut vault = create(&path, &owner);
    vault.import(&record(&a, 4, 1000), &a.id(), 1000).unwrap();
    vault
        .record_authenticated_success(&a.id(), 4, addresses()[1], 1000)
        .unwrap();
    drop(vault);
    let now = 1000 + LOCATION_TTL;
    let mut vault = DiscoveryVault::open(&path, PASS, &owner.id(), now).unwrap();
    assert!(matches!(
        vault.plan(approval(&a), now),
        Err(Error::Directory(DirectoryError::Expired))
    ));
    let (_, plain) = Store::unlock(&path, PASS).unwrap();
    let stored: Value = serde_json::from_slice(&plain).unwrap();
    assert!(stored["entries"][0]["signed"].is_null());
    assert!(stored["entries"][0]["last_good"].is_null());
    assert_eq!(stored["entries"][0]["highest_sequence"], 4);
    for seq in [3, 4] {
        assert!(matches!(
            vault.import(&record(&a, seq, now), &a.id(), now),
            Err(Error::Directory(DirectoryError::Stale))
        ));
    }
    vault.block(&a.id(), now).unwrap();
    vault.unblock(&a.id(), now).unwrap();
    assert!(matches!(
        vault.plan(approval(&a), now),
        Err(Error::Directory(DirectoryError::Expired))
    ));
    vault.import(&record(&a, 5, now), &a.id(), now).unwrap();
    vault.forget(&a.id(), now).unwrap();
    assert!(vault.is_empty(now).unwrap());
    // Explicit forgetting intentionally loses this identity's replay watermark.
    vault.import(&record(&a, 1, now), &a.id(), now).unwrap();
}

#[test]
fn publication_commits_counter_and_failed_writes_release_no_record() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("publisher.db");
    let owner = LocalIdentity::generate();
    let other = LocalIdentity::generate();
    let ad = owner.advertise(&[1], &[2], 1000).unwrap();
    let mut vault = create(&path, &owner);
    assert_eq!(
        vault
            .issue_location(&owner, &ad, &addresses(), 1000)
            .unwrap()
            .verify(&owner.id(), 1000)
            .unwrap()
            .sequence(),
        1
    );
    assert!(vault
        .issue_location(&other, &ad, &addresses(), 1000)
        .is_err());
    assert!(vault.issue_location(&owner, &ad, &[], 1000).is_err());
    assert_eq!(vault.publisher_sequence(1000).unwrap(), 1);
    drop(vault);
    let mut vault = DiscoveryVault::open(&path, PASS, &owner.id(), 1000).unwrap();
    assert_eq!(
        vault
            .issue_location(&owner, &ad, &addresses(), 1000)
            .unwrap()
            .verify(&owner.id(), 1000)
            .unwrap()
            .sequence(),
        2
    );
    let sql = rusqlite::Connection::open(&path).unwrap();
    sql.execute_batch("CREATE TRIGGER fail_write BEFORE UPDATE ON vault BEGIN SELECT RAISE(FAIL,'synthetic storage failure'); END;").unwrap();
    assert!(matches!(
        vault.issue_location(&owner, &ad, &addresses(), 1000),
        Err(Error::Storage(_))
    ));
    assert!(!vault.is_unlocked());
    assert!(matches!(vault.publisher_sequence(1000), Err(Error::Locked)));
    sql.execute_batch("DROP TRIGGER fail_write;").unwrap();
    let mut vault = DiscoveryVault::open(&path, PASS, &owner.id(), 1000).unwrap();
    assert_eq!(vault.publisher_sequence(1000).unwrap(), 2);
    // Authenticated overflow fixture verifies no wrap to sequence zero.
    let mut state = vault.state().unwrap().clone();
    state.publisher_sequence = u64::MAX;
    vault.commit(state).unwrap();
    assert!(matches!(
        vault.issue_location(&owner, &ad, &addresses(), 1000),
        Err(Error::Sequence)
    ));
    assert_eq!(vault.publisher_sequence(1000).unwrap(), u64::MAX);
}

#[test]
fn competing_writers_and_tampering_lock_cached_reads_and_writes() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("conflict.db");
    let owner = LocalIdentity::generate();
    let peer = LocalIdentity::generate();
    let mut vault = create(&path, &owner);
    vault
        .import(&record(&peer, 1, 1000), &peer.id(), 1000)
        .unwrap();
    let mut stale = DiscoveryVault::open(&path, PASS, &owner.id(), 1000).unwrap();
    let stale_plan = stale.plan(approval(&peer), 1000).unwrap();
    vault.block(&peer.id(), 1000).unwrap();
    assert!(stale_plan.valid_at(1000)); // Independent owners have no filesystem watcher.
    assert!(matches!(
        stale.plan(approval(&peer), 1000),
        Err(Error::Storage(_))
    ));
    assert!(!stale.is_unlocked());
    assert!(stale_plan.authorization().is_revoked());
    let mut stale = DiscoveryVault::open(&path, PASS, &owner.id(), 1000).unwrap();
    vault.unblock(&peer.id(), 1000).unwrap();
    assert!(matches!(
        stale.import(&record(&peer, 2, 1000), &peer.id(), 1000),
        Err(Error::Storage(_))
    ));
    assert!(!stale.is_unlocked());
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("UPDATE vault SET blob=zeroblob(60)", [])
        .unwrap();
    assert!(matches!(vault.len(1000), Err(Error::Storage(_))));
    assert!(!vault.is_unlocked());
    assert!(DiscoveryVault::open(&path, PASS, &owner.id(), 1000).is_err());
}

#[test]
fn byte_quota_and_no_clobber_preserve_existing_state() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("quota.db");
    let owner = LocalIdentity::generate();
    let a = LocalIdentity::generate();
    let b = LocalIdentity::generate();
    let mut vault = DiscoveryVault::create(
        &path,
        PASS,
        &owner.id(),
        CacheLimits {
            max_entries: 8,
            max_bytes: 1500,
        },
        1000,
    )
    .unwrap();
    vault.import(&record(&a, 1, 1000), &a.id(), 1000).unwrap();
    let retained_plan = vault.plan(approval(&a), 1000).unwrap();
    assert!(matches!(
        vault.import(&record(&b, 1, 1000), &b.id(), 1000),
        Err(Error::Capacity)
    ));
    assert!(vault.is_unlocked());
    assert!(retained_plan.valid_at(1000));
    assert_eq!(vault.len(1000).unwrap(), 1);
    assert!(DiscoveryVault::create(&path, PASS, &owner.id(), limits(), 1000).is_err());
    drop(vault);
    let mut vault = DiscoveryVault::open(&path, PASS, &owner.id(), 1000).unwrap();
    assert_eq!(vault.plan(approval(&a), 1000).unwrap().sequence(), 1);
    assert!(matches!(
        vault.plan(approval(&b), 1000),
        Err(Error::Directory(DirectoryError::Unknown))
    ));
}

#[test]
fn strict_snapshot_validation_rejects_authenticated_but_invalid_state() {
    let owner = LocalIdentity::generate();
    let a = LocalIdentity::generate();
    let mut state = State {
        owner: owner.id(),
        limits: limits(),
        publisher_sequence: 0,
        last_seen: 1000,
        directory: PeerDirectory::new(8).unwrap(),
    };
    state
        .directory
        .import(&record(&a, 1, 1000), &a.id(), 1000)
        .unwrap();
    let valid: Value = serde_json::from_slice(&state.encode().unwrap()).unwrap();
    for change in 0..12 {
        let mut value = valid.clone();
        match change {
            0 => value["version"] = json!(2),
            1 => value["extra"] = json!(true),
            2 => value["entries"]
                .as_array_mut()
                .unwrap()
                .push(valid["entries"][0].clone()),
            3 => value["entries"][0]["highest_sequence"] = json!(2),
            4 => value["entries"][0]["blocked"] = json!(true),
            5 => value["entries"][0]["signed"]["verified_at"] = json!(1001),
            6 => value["entries"][0]["last_good"] = json!("127.0.0.1:9999"),
            7 => value["entries"][0]["identity"] = json!(format!("tp1:{}", "00".repeat(32))),
            8 => value["entries"][0]["signed"]["json"] = json!(record(&owner, 1, 1000)),
            9 => value["limits"]["max_bytes"] = json!(1023),
            10 => value["limits"]["max_entries"] = json!(0),
            _ => {
                value["entries"][0]["signed"] = Value::Null;
                value["entries"][0]["last_good"] = json!(addresses()[0].to_string());
            }
        }
        assert!(
            State::decode(&serde_json::to_vec(&value).unwrap(), &owner.id()).is_err(),
            "case {change}"
        );
    }
    assert!(validate_identity_id(&owner.id()).is_ok());
    for invalid in [
        "tp1:abc".into(),
        owner.id().to_uppercase(),
        format!("tp1:{}", "00".repeat(32)),
    ] {
        assert!(validate_identity_id(&invalid).is_err());
    }
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("invalid.db");
    let mut invalid = valid;
    invalid["entries"][0]["blocked"] = json!(true);
    drop(Store::create(&path, PASS, &serde_json::to_vec(&invalid).unwrap()).unwrap());
    assert!(DiscoveryVault::open(&path, PASS, &owner.id(), 1000).is_err());
    let (_, bytes) = Store::unlock(&path, PASS).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), invalid);
}

#[test]
fn complete_valid_backup_rollback_is_explicitly_not_detectable() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("rollback.db");
    let owner = LocalIdentity::generate();
    let ad = owner.advertise(&[1], &[2], 1000).unwrap();
    drop(create(&path, &owner));
    let original = std::fs::read(&path).unwrap();
    let mut vault = DiscoveryVault::open(&path, PASS, &owner.id(), 1000).unwrap();
    vault
        .issue_location(&owner, &ad, &addresses(), 1000)
        .unwrap();
    assert_eq!(vault.publisher_sequence(1000).unwrap(), 1);
    drop(vault);
    std::fs::write(&path, original).unwrap();
    let mut restored = DiscoveryVault::open(&path, PASS, &owner.id(), 1001).unwrap();
    assert_eq!(restored.publisher_sequence(1001).unwrap(), 0);
    // This regression test prevents documentation from claiming anti-rollback
    // protection against replacement of the entire authenticated database.
}

#[test]
fn committed_permissions_survive_harmless_updates_and_revoke_on_block_lock_and_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("grants.db");
    let owner = LocalIdentity::generate();
    let a = LocalIdentity::generate();
    let b = LocalIdentity::generate();
    let mut vault = create(&path, &owner);
    let raw = record(&a, 1, 1000);
    vault.import(&raw, &a.id(), 1000).unwrap();
    let first = vault.plan(approval(&a), 1000).unwrap();
    vault.import(&record(&b, 1, 1000), &b.id(), 1000).unwrap();
    vault.import(&raw, &a.id(), 1000).unwrap();
    vault
        .record_authenticated_success(&a.id(), 1, addresses()[1], 1000)
        .unwrap();
    vault.len(1001).unwrap();
    assert!(first.valid_at(1001));
    let other = vault.plan(approval(&b), 1001).unwrap();
    vault.block(&a.id(), 1001).unwrap();
    assert!(first.authorization().is_revoked());
    assert!(other.valid_at(1001));
    vault.unblock(&a.id(), 1001).unwrap();
    vault.import(&record(&a, 2, 1001), &a.id(), 1001).unwrap();
    let second = vault.plan(approval(&a), 1001).unwrap();
    assert!(second.valid_at(1001));
    vault.lock();
    assert!(second.authorization().is_revoked());
    assert!(other.authorization().is_revoked());
    let mut reopened = DiscoveryVault::open(&path, PASS, &owner.id(), 1001).unwrap();
    assert!(second.authorization().is_revoked());
    let fresh = reopened.plan(approval(&a), 1001).unwrap();
    assert!(fresh.valid_at(1001));
    drop(reopened);
    assert!(fresh.authorization().is_revoked());
}

#[test]
fn rejected_staging_preserves_grants_but_commit_failure_revokes_all() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("grant-failure.db");
    let owner = LocalIdentity::generate();
    let peer = LocalIdentity::generate();
    let mut vault = create(&path, &owner);
    vault
        .import(&record(&peer, 2, 1000), &peer.id(), 1000)
        .unwrap();
    let active = vault.plan(approval(&peer), 1000).unwrap();
    assert!(vault
        .import(&record(&peer, 1, 1000), &peer.id(), 1000)
        .is_err());
    assert!(active.valid_at(1000));
    rusqlite::Connection::open(&path).unwrap().execute_batch("CREATE TRIGGER fail_write BEFORE UPDATE ON vault BEGIN SELECT RAISE(FAIL,'synthetic storage failure'); END;").unwrap();
    assert!(matches!(
        vault.block(&peer.id(), 1000),
        Err(Error::Storage(_))
    ));
    assert!(!vault.is_unlocked());
    assert!(active.authorization().is_revoked());
}

#[test]
fn separate_local_revocation_handle_locks_access_without_deleting_committed_data() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("local-revocation.db");
    let owner = LocalIdentity::generate();
    let peer = LocalIdentity::generate();
    let mut vault = create(&path, &owner);
    vault
        .import(&record(&peer, 1, 1000), &peer.id(), 1000)
        .unwrap();
    let plan = vault.plan(approval(&peer), 1000).unwrap();
    let cancellation = vault.revocation_handle();
    let copy = cancellation.clone();
    cancellation.revoke();
    cancellation.revoke(); // Idempotent, irreversible for this owner instance.
    assert!(copy.is_revoked());
    assert!(plan.authorization().is_revoked());
    assert!(!vault.is_unlocked());
    assert!(matches!(vault.len(1000), Err(Error::Locked)));
    drop(vault);
    let mut reopened = DiscoveryVault::open(&path, PASS, &owner.id(), 1000).unwrap();
    let fresh = reopened.plan(approval(&peer), 1000).unwrap();
    copy.revoke(); // Cannot reach a separately reopened owner.
    assert!(fresh.valid_at(1000));
    assert!(plan.authorization().is_revoked());
    drop(reopened);
    assert!(fresh.authorization().is_revoked());
}

#[test]
fn disk_tampering_revokes_grants_when_access_check_detects_it() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("grant-tamper.db");
    let owner = LocalIdentity::generate();
    let peer = LocalIdentity::generate();
    let mut vault = create(&path, &owner);
    vault
        .import(&record(&peer, 1, 1000), &peer.id(), 1000)
        .unwrap();
    let active = vault.plan(approval(&peer), 1000).unwrap();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("UPDATE vault SET blob=zeroblob(60)", [])
        .unwrap();
    assert!(!active.authorization().is_revoked()); // No filesystem watcher is claimed.
    assert!(vault.len(1000).is_err());
    assert!(active.authorization().is_revoked());
}
