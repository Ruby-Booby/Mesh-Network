use super::*;
use tripath_identity::LocalIdentity;
use tripath_messaging::durable::MessageStatus;
use tripath_transport::{Credentials, DirectConsent, DirectEndpoint, RoutingMode};

// Real Argon2id work is intentionally serialized within this test binary, so
// CPU contention from test fixtures is not mistaken for network timeouts.
pub(super) static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const PASS: &str = "synthetic network coordinator test passphrase";

struct Links {
    _a: DirectEndpoint,
    _b: DirectEndpoint,
    a: PeerConnection,
    b: PeerConnection,
    ap: PendingConversation,
    bp: PendingConversation,
}

async fn links(a: &LocalIdentity, b: &LocalIdentity) -> Links {
    let ap = PendingConversation::new(a).unwrap();
    let bp = PendingConversation::new(b).unwrap();
    let ac = Credentials::generate().unwrap();
    let bc = Credentials::generate().unwrap();
    let now = unix_now().unwrap();
    let av = a
        .advertise(ac.certificate(), ap.key_package(), now)
        .unwrap()
        .verify(&a.id(), now)
        .unwrap();
    let bv = b
        .advertise(bc.certificate(), bp.key_package(), now)
        .unwrap()
        .verify(&b.id(), now)
        .unwrap();
    let mode = || RoutingMode::Direct(DirectConsent::acknowledge_peer_ip_exposure());
    let ae = DirectEndpoint::bind("127.0.0.1:0".parse().unwrap(), mode(), &ac, bv).unwrap();
    let be = DirectEndpoint::bind("127.0.0.1:0".parse().unwrap(), mode(), &bc, av).unwrap();
    let (a, b) = tokio::join!(ae.connect(be.local_addr().unwrap()), be.accept());
    Links {
        _a: ae,
        _b: be,
        a: a.unwrap(),
        b: b.unwrap(),
        ap,
        bp,
    }
}

fn identities() -> (LocalIdentity, LocalIdentity) {
    let a = LocalIdentity::generate();
    let b = LocalIdentity::generate();
    if a.id() < b.id() {
        (a, b)
    } else {
        (b, a)
    }
}

async fn create_pair(
    link: Links,
    dir: &Path,
) -> (
    ConnectedConversation,
    ConnectedConversation,
    DirectEndpoint,
    DirectEndpoint,
) {
    let apath = dir.join("a.db");
    let bpath = dir.join("b.db");
    let (a, b) = tokio::join!(
        ConnectedConversation::create(link.a, link.ap, &apath, PASS, 86400),
        ConnectedConversation::create(link.b, link.bp, &bpath, PASS, 86400)
    );
    (a.unwrap(), b.unwrap(), link._a, link._b)
}

fn open(
    dir: &Path,
    name: &str,
    owner: &LocalIdentity,
    peer: &LocalIdentity,
) -> DurableConversation {
    DurableConversation::open(
        &dir.join(name),
        PASS,
        &owner.id(),
        &peer.id(),
        unix_now().unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn coordinated_create_recovery_and_delivery_use_real_quic() {
    let _serial = SERIAL.lock().await;
    let (a, b) = identities();
    let dir = tempfile::tempdir().unwrap();
    let (mut sender, mut recipient, ae, be) = create_pair(links(&a, &b).await, dir.path()).await;
    let logical = sender.conversation_id().await.unwrap();
    let old_session = sender.session_id().await.unwrap();
    let id = sender
        .queue_text("lost acknowledgement across restart")
        .await
        .unwrap();
    assert_eq!(sender.send_pending().await.unwrap(), 1);
    assert_eq!(
        recipient.receive().await.unwrap(),
        ReceiveEvent::TextStored(id)
    );
    // The recipient sent its ACK, but the sender exits without processing it.
    drop((sender, recipient, ae, be));
    let av = open(dir.path(), "a.db", &a, &b);
    let bv = open(dir.path(), "b.db", &b, &a);
    let link = links(&a, &b).await;
    let (sender, recipient) = tokio::join!(
        ConnectedConversation::recover(link.a, link.ap, av),
        ConnectedConversation::recover(link.b, link.bp, bv)
    );
    let mut sender = sender.unwrap();
    let mut recipient = recipient.unwrap();
    assert_eq!(sender.conversation_id().await.unwrap(), logical);
    assert_ne!(sender.session_id().await.unwrap(), old_session);
    assert_eq!(sender.recovery_report().unwrap().requeued, vec![id]);
    assert_eq!(sender.send_pending().await.unwrap(), 1);
    assert_eq!(
        recipient.receive().await.unwrap(),
        ReceiveEvent::Duplicate(id)
    );
    assert_eq!(
        sender.receive().await.unwrap(),
        ReceiveEvent::Acknowledged(id)
    );
    assert_eq!(
        sender.history().await.unwrap()[0].status,
        MessageStatus::Delivered
    );
    assert_eq!(recipient.history().await.unwrap().len(), 1);
    assert!(sender.queued().await.unwrap().is_empty());
    let reply = recipient
        .queue_text("reply through the same coordinator")
        .await
        .unwrap();
    recipient.send_pending().await.unwrap();
    assert_eq!(
        sender.receive().await.unwrap(),
        ReceiveEvent::TextStored(reply)
    );
    assert_eq!(
        recipient.receive().await.unwrap(),
        ReceiveEvent::Acknowledged(reply)
    );
    sender.set_retention(3600).await.unwrap();
    sender.delete_history(reply).await.unwrap();
    let cancelled = sender.queue_text("cancel without sending").await.unwrap();
    sender.cancel_pending(cancelled).await.unwrap();
    assert!(sender.queued().await.unwrap().is_empty());
    let mut vault = sender.into_vault().unwrap();
    assert!(vault.recovery_required(unix_now().unwrap()).unwrap());
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_storage_can_commit_but_cannot_send_or_restore_live_ownership() {
    let _serial = SERIAL.lock().await;
    let (a, b) = identities();
    let dir = tempfile::tempdir().unwrap();
    let (mut sender, mut recipient, _ae, _be) = create_pair(links(&a, &b).await, dir.path()).await;
    let (started, has_started) = tokio::sync::oneshot::channel();
    let (finished, has_finished) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    {
        // Test-only gate immediately before the real encrypted SQLite commit.
        // No mock networking, vault, encryption or receipt is substituted.
        let mut future = Box::pin(sender.vault_call(move |vault| {
            let _ = started.send(());
            wait.recv_timeout(Duration::from_secs(3)).unwrap();
            let id = vault.queue_text("committed after cancellation, never sent", unix_now()?)?;
            let _ = finished.send(id);
            Ok(id)
        }));
        tokio::select! {
            _ = &mut future => panic!("controlled commit was not held"),
            result = has_started => result.unwrap(),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        // Dropping this polled future disconnects the link immediately, while
        // the worker retains exclusive ownership until its commit returns.
    }
    assert!(sender.connection.0.is_closed());
    assert!(matches!(sender.into_vault(), Err(Error::Worker)));
    release.send(()).unwrap();
    let id = tokio::time::timeout(Duration::from_secs(3), has_finished)
        .await
        .unwrap()
        .unwrap();
    assert!(recipient.receive().await.is_err());
    assert!(recipient.history().await.unwrap().is_empty());
    let path = dir.path().join("a.db");
    assert!(
        open_vault(&path, "incorrect synthetic passphrase", &a.id(), &b.id())
            .await
            .is_err()
    );
    let mut reopened = open_vault(&path, PASS, &a.id(), &b.id()).await.unwrap();
    assert!(reopened.recovery_required(unix_now().unwrap()).unwrap());
    assert_eq!(reopened.queued(unix_now().unwrap()).unwrap()[0].id, id);
    assert_eq!(reopened.history(unix_now().unwrap()).unwrap().len(), 1);
}

#[tokio::test]
async fn new_versus_recovery_mismatch_preserves_existing_records() {
    let _serial = SERIAL.lock().await;
    let (a, b) = identities();
    let dir = tempfile::tempdir().unwrap();
    let (mut sender, recipient, ae, be) = create_pair(links(&a, &b).await, dir.path()).await;
    sender
        .queue_text("keep when negotiation fails")
        .await
        .unwrap();
    let vault = sender.into_vault().unwrap();
    drop((recipient, ae, be));
    let before = std::fs::read(dir.path().join("a.db")).unwrap();
    let link = links(&a, &b).await;
    let unexpected = dir.path().join("not-created.db");
    let (a_result, b_result) = tokio::join!(
        ConnectedConversation::recover(link.a, link.ap, vault),
        ConnectedConversation::create(link.b, link.bp, &unexpected, PASS, 86400)
    );
    assert!(a_result.is_err());
    assert!(b_result.is_err());
    assert!(!unexpected.exists());
    assert_eq!(std::fs::read(dir.path().join("a.db")).unwrap(), before);
    assert_eq!(
        open(dir.path(), "a.db", &a, &b)
            .queued(unix_now().unwrap())
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn cancelling_a_polled_handshake_closes_the_link_and_keeps_the_queue() {
    let _serial = SERIAL.lock().await;
    let (a, b) = identities();
    let dir = tempfile::tempdir().unwrap();
    let (mut sender, recipient, ae, be) = create_pair(links(&a, &b).await, dir.path()).await;
    sender.queue_text("survives cancellation").await.unwrap();
    let vault = sender.into_vault().unwrap();
    drop((recipient, ae, be));
    let link = links(&a, &b).await;
    let mut remote = link.b;
    {
        let future = ConnectedConversation::recover(link.a, link.ap, vault);
        tokio::pin!(future);
        tokio::select! {
            _ = &mut future => panic!("peer never supplied a confirmation"),
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    // An OFFER may already be queued, but the cancelled owner closes its link.
    if remote.receive().await.is_ok() {
        assert!(remote.receive().await.is_err());
    }
    assert!(remote.is_closed());
    let mut vault = open(dir.path(), "a.db", &a, &b);
    assert!(vault.recovery_required(unix_now().unwrap()).unwrap());
    assert_eq!(vault.queued(unix_now().unwrap()).unwrap().len(), 1);
}

#[tokio::test]
async fn invalid_control_frames_do_not_create_a_vault() {
    let _serial = SERIAL.lock().await;
    let (a, b) = identities();
    let dir = tempfile::tempdir().unwrap();
    for bad in [
        b"TNS1\xffbad".to_vec(),
        [b"TNS1\x01".as_slice(), &vec![0; MAX_CONTROL + 1]].concat(),
    ] {
        let link = links(&a, &b).await;
        let mut attacker = link.a;
        let path = dir.path().join("never-created.db");
        let (result, _) = tokio::join!(
            ConnectedConversation::create(link.b, link.bp, &path, PASS, 86400),
            attacker.send_ciphertext(&bad)
        );
        assert!(matches!(result, Err(Error::Protocol)));
        assert!(!path.exists());
    }
}

#[tokio::test]
async fn dropping_an_unpolled_handshake_does_not_leave_a_live_connection() {
    let _serial = SERIAL.lock().await;
    let (a, b) = identities();
    let dir = tempfile::tempdir().unwrap();
    let link = links(&a, &b).await;
    let path = dir.path().join("not-created.db");
    let future = ConnectedConversation::create(link.a, link.ap, &path, PASS, 86400);
    drop(future);
    let mut other = link.b;
    assert!(other.receive().await.is_err());
    assert!(other.is_closed());
    assert!(!path.exists());
}

#[tokio::test]
async fn wrong_local_identity_cannot_recover_or_mutate_an_existing_vault() {
    let _serial = SERIAL.lock().await;
    let (a, b) = identities();
    let dir = tempfile::tempdir().unwrap();
    let (sender, recipient, ae, be) = create_pair(links(&a, &b).await, dir.path()).await;
    let vault = sender.into_vault().unwrap();
    drop((recipient, ae, be));
    let before = std::fs::read(dir.path().join("a.db")).unwrap();
    let wrong = PendingConversation::new(&LocalIdentity::generate()).unwrap();
    let link = links(&a, &b).await;
    assert!(matches!(
        ConnectedConversation::recover(link.a, wrong, vault).await,
        Err(Error::Protocol)
    ));
    assert_eq!(std::fs::read(dir.path().join("a.db")).unwrap(), before);
}

#[tokio::test]
async fn waiting_for_a_message_is_not_an_incomplete_frame_timeout() {
    let _serial = SERIAL.lock().await;
    let (a, b) = identities();
    let dir = tempfile::tempdir().unwrap();
    let (mut sender, mut recipient, _ae, _be) = create_pair(links(&a, &b).await, dir.path()).await;
    let id = sender
        .queue_text("after six seconds of quiet")
        .await
        .unwrap();
    let delayed_send = async {
        tokio::time::sleep(Duration::from_secs(6)).await;
        sender.send_pending().await.unwrap();
    };
    let ((), received) = tokio::join!(delayed_send, recipient.receive());
    assert_eq!(received.unwrap(), ReceiveEvent::TextStored(id));
    assert_eq!(
        sender.receive().await.unwrap(),
        ReceiveEvent::Acknowledged(id)
    );
}

#[tokio::test]
async fn cancelling_live_operations_suspends_keys_without_discarding_pending_work() {
    let _serial = SERIAL.lock().await;
    let (a, b) = identities();
    let dir = tempfile::tempdir().unwrap();
    let (mut sender, mut recipient, _ae, _be) = create_pair(links(&a, &b).await, dir.path()).await;
    for _ in 0..tripath_messaging::durable::MAX_PENDING {
        sender.queue_text("bounded unsent queue").await.unwrap();
    }
    {
        let future = sender.send_pending();
        tokio::pin!(future);
        tokio::select! {
            result = &mut future => panic!("unread peer unexpectedly drained full flow window: {result:?}"),
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    }
    assert!(sender.queue_text("suspended").await.is_err());
    assert_eq!(
        sender.queued().await.unwrap().len(),
        tripath_messaging::durable::MAX_PENDING
    );
    assert!(sender
        .history()
        .await
        .unwrap()
        .iter()
        .all(|m| m.status == MessageStatus::Pending));
    recipient.disconnect();

    let av = sender.into_vault().unwrap();
    let bv = recipient.into_vault().unwrap();
    let link = links(&a, &b).await;
    let (sender, recipient) = tokio::join!(
        ConnectedConversation::recover(link.a, link.ap, av),
        ConnectedConversation::recover(link.b, link.bp, bv)
    );
    let _sender = sender.unwrap();
    let mut recipient = recipient.unwrap();
    {
        let future = recipient.receive();
        tokio::pin!(future);
        tokio::select! {
            _ = &mut future => panic!("no message was sent after recovery"),
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    assert!(recipient.queue_text("suspended receive").await.is_err());
    assert!(recipient.history().await.unwrap().is_empty());
}

#[tokio::test]
async fn reordered_early_data_is_bounded_and_delivered_only_after_confirmation() {
    let _serial = SERIAL.lock().await;
    let (a, b) = identities();
    let dir = tempfile::tempdir().unwrap();
    let link = links(&a, &b).await;
    let apath = dir.path().join("a.db");
    let bpath = dir.path().join("b.db");
    let remote = async {
        let mut connection = link.b;
        let peer = connection.verified_peer().clone();
        let mut early = VecDeque::new();
        let welcome = expected(&mut connection, OFFER, &mut early).await.unwrap();
        let (responder, ready) =
            Responder::join(link.bp, &peer, unix_now().unwrap(), Purpose::New, &welcome).unwrap();
        send(&mut connection, READY, &ready).await.unwrap();
        let confirm = expected(&mut connection, CONFIRM, &mut early)
            .await
            .unwrap();
        let (conversation, finished) = responder.confirm(&confirm).unwrap();
        let mut vault =
            DurableConversation::create(&bpath, PASS, conversation, 86400, unix_now().unwrap())
                .unwrap();
        let id = vault
            .queue_text("data overtook final confirmation", unix_now().unwrap())
            .unwrap();
        let packet = vault.pending(unix_now().unwrap()).unwrap()[0]
            .ciphertext
            .clone();
        send(&mut connection, DATA, &packet).await.unwrap();
        send(&mut connection, FINISHED, &finished).await.unwrap();
        (connection, vault, id)
    };
    let (local, remote) = tokio::join!(
        ConnectedConversation::create(link.a, link.ap, &apath, PASS, 86400),
        remote
    );
    let mut local = local.unwrap();
    let (mut connection, mut vault, id) = remote;
    assert_eq!(local.receive().await.unwrap(), ReceiveEvent::TextStored(id));
    let ack = expected(&mut connection, DATA, &mut VecDeque::new())
        .await
        .unwrap();
    assert_eq!(
        vault.receive(&ack, unix_now().unwrap()).unwrap().event,
        ReceiveEvent::Acknowledged(id)
    );

    // Flood the bounded early-data slot before providing FINISHED.
    let link = links(&a, &b).await;
    let path = dir.path().join("not-created.db");
    let remote = async {
        let mut connection = link.b;
        let peer = connection.verified_peer().clone();
        let mut early = VecDeque::new();
        let welcome = expected(&mut connection, OFFER, &mut early).await.unwrap();
        let (_, ready) =
            Responder::join(link.bp, &peer, unix_now().unwrap(), Purpose::New, &welcome).unwrap();
        send(&mut connection, READY, &ready).await.unwrap();
        expected(&mut connection, CONFIRM, &mut early)
            .await
            .unwrap();
        for _ in 0..=MAX_EARLY {
            let _ = send(&mut connection, DATA, b"unauthenticated body").await;
        }
        connection
    };
    let (result, _remote) = tokio::join!(
        ConnectedConversation::create(link.a, link.ap, &path, PASS, 86400),
        remote
    );
    assert!(matches!(result, Err(Error::Protocol)));
    assert!(!path.exists());
}

#[tokio::test]
async fn failed_recovery_commit_closes_link_and_allows_fresh_retry() {
    let _serial = SERIAL.lock().await;
    let (a, b) = identities();
    let dir = tempfile::tempdir().unwrap();
    let (mut sender, recipient, ae, be) = create_pair(links(&a, &b).await, dir.path()).await;
    let id = sender
        .queue_text("atomic coordinator recovery")
        .await
        .unwrap();
    let av = sender.into_vault().unwrap();
    let bv = recipient.into_vault().unwrap();
    drop((ae, be));
    let conn = rusqlite::Connection::open(dir.path().join("a.db")).unwrap();
    conn.execute_batch("CREATE TRIGGER reject_write BEFORE UPDATE ON vault BEGIN SELECT RAISE(ABORT, 'test write failure'); END;").unwrap();
    let link = links(&a, &b).await;
    let (failed, other) = tokio::join!(
        ConnectedConversation::recover(link.a, link.ap, av),
        ConnectedConversation::recover(link.b, link.bp, bv)
    );
    assert!(matches!(failed, Err(Error::Vault(_))));
    drop(other);
    conn.execute_batch("DROP TRIGGER reject_write;").unwrap();
    let av = open(dir.path(), "a.db", &a, &b);
    let bv = open(dir.path(), "b.db", &b, &a);
    let link = links(&a, &b).await;
    let (sender, recipient) = tokio::join!(
        ConnectedConversation::recover(link.a, link.ap, av),
        ConnectedConversation::recover(link.b, link.bp, bv)
    );
    let mut sender = sender.unwrap();
    let mut recipient = recipient.unwrap();
    sender.send_pending().await.unwrap();
    assert_eq!(
        recipient.receive().await.unwrap(),
        ReceiveEvent::TextStored(id)
    );
    assert_eq!(
        sender.receive().await.unwrap(),
        ReceiveEvent::Acknowledged(id)
    );
}

#[test]
fn frame_parser_rejects_unknown_versions_kinds_and_bounds() {
    for kind in 0..=255 {
        let bytes = [b"TNS1".as_slice(), &[kind], b"x"].concat();
        assert_eq!(decode(&bytes).is_ok(), (OFFER..=DATA).contains(&kind));
    }
    for bytes in [
        Vec::new(),
        b"TNS1".to_vec(),
        b"TNS1\x01".to_vec(),
        b"TNS2\x01x".to_vec(),
        vec![0; MAX_FRAME + 1],
    ] {
        assert!(decode(&bytes).is_err());
    }
}

// Exercise a real initial filesystem failure while controlling packet timing:
// the failing peer holds its authenticated link long enough for the other side
// to finish saving. No simulated encryption or networking is used.
async fn partial_initial_creation(
    link: Links,
    missing_a: bool,
    dir: &Path,
) -> (
    ConnectedConversation,
    PeerConnection,
    DirectEndpoint,
    DirectEndpoint,
) {
    let (good, good_pending, mut failing, failing_pending) = if missing_a {
        (link.b, link.bp, link.a, link.ap)
    } else {
        (link.a, link.ap, link.b, link.bp)
    };
    let saved_path = dir.join("survivor.db");
    let absent_parent_path = dir.join("absent-parent").join("missing.db");
    assert!(!absent_parent_path.parent().unwrap().exists());
    let failure = async {
        let (conversation, _) = establish(&mut failing, failing_pending, Purpose::New)
            .await
            .unwrap();
        assert!(DurableConversation::create(
            &absent_parent_path,
            PASS,
            conversation,
            86400,
            unix_now().unwrap()
        )
        .is_err());
        assert!(!absent_parent_path.exists());
        failing
    };
    let (survivor, failing) = tokio::join!(
        ConnectedConversation::create(good, good_pending, &saved_path, PASS, 86400),
        failure
    );
    (survivor.unwrap(), failing, link._a, link._b)
}

#[tokio::test]
async fn either_missing_endpoint_can_repair_after_initial_storage_failure_and_restart() {
    let _serial = SERIAL.lock().await;
    for missing_a in [true, false] {
        let (a, b) = identities();
        let (issuer, recipient) = if missing_a { (&b, &a) } else { (&a, &b) };
        let dir = tempfile::tempdir().unwrap();
        let (mut survivor, failing, ae, be) =
            partial_initial_creation(links(&a, &b).await, missing_a, dir.path()).await;
        let logical = survivor.conversation_id().await.unwrap();
        let old_session = survivor.session_id().await.unwrap();
        let pending = survivor
            .queue_text("kept through partial setup")
            .await
            .unwrap();
        let cancelled = survivor
            .queue_text("preserve cancelled history too")
            .await
            .unwrap();
        survivor.cancel_pending(cancelled).await.unwrap();
        let json = survivor
            .repair_invitation(issuer)
            .await
            .unwrap()
            .to_json()
            .unwrap();
        drop((survivor, failing, ae, be));
        let vault = open(dir.path(), "survivor.db", issuer, recipient);
        let invitation = RepairInvitation::parse(&json).unwrap();
        let verified = || {
            invitation
                .verify(&issuer.id(), &recipient.id(), unix_now().unwrap())
                .unwrap()
        };
        let approval = EmptyHistoryApproval::acknowledge_missing_history(verified());
        let link = links(&a, &b).await;
        let path = dir.path().join("repaired.db");
        let (survivor, repaired) = if missing_a {
            let (repaired, survivor) = tokio::join!(
                ConnectedConversation::repair_missing(link.a, link.ap, &path, PASS, 3600, approval),
                ConnectedConversation::resume_repair(link.b, link.bp, vault, verified())
            );
            (survivor, repaired)
        } else {
            tokio::join!(
                ConnectedConversation::resume_repair(link.a, link.ap, vault, verified()),
                ConnectedConversation::repair_missing(link.b, link.bp, &path, PASS, 3600, approval)
            )
        };
        let mut survivor = survivor.unwrap();
        let mut repaired = repaired.unwrap();
        assert_eq!(survivor.conversation_id().await.unwrap(), logical);
        assert_eq!(repaired.conversation_id().await.unwrap(), logical);
        assert_ne!(survivor.session_id().await.unwrap(), old_session);
        assert_eq!(
            survivor.session_id().await.unwrap(),
            repaired.session_id().await.unwrap()
        );
        assert_eq!(survivor.history_gap().await.unwrap(), None);
        let gap = repaired.history_gap().await.unwrap().unwrap();
        assert!(repaired.history().await.unwrap().is_empty());
        assert_eq!(survivor.recovery_report().unwrap().requeued, vec![pending]);
        assert!(survivor
            .history()
            .await
            .unwrap()
            .iter()
            .any(|m| m.id == cancelled && m.status == MessageStatus::Cancelled));
        survivor.send_pending().await.unwrap();
        assert_eq!(
            repaired.receive().await.unwrap(),
            ReceiveEvent::TextStored(pending)
        );
        assert_eq!(
            survivor.receive().await.unwrap(),
            ReceiveEvent::Acknowledged(pending)
        );
        let reply = repaired
            .queue_text("reply after local repair")
            .await
            .unwrap();
        repaired.send_pending().await.unwrap();
        assert_eq!(
            survivor.receive().await.unwrap(),
            ReceiveEvent::TextStored(reply)
        );
        repaired.receive().await.unwrap();
        drop((survivor, repaired));
        let mut reopened = open(dir.path(), "repaired.db", recipient, issuer);
        assert_eq!(
            reopened.history_gap(unix_now().unwrap()).unwrap(),
            Some(gap)
        );
        let later = unix_now().unwrap() + 3601;
        reopened.set_retention(3600, later).unwrap();
        assert!(reopened.history(later).unwrap().is_empty());
        assert_eq!(reopened.history_gap(later).unwrap(), Some(gap));
    }
}

#[tokio::test]
async fn repair_invitation_mismatch_and_existing_destination_preserve_data() {
    let _serial = SERIAL.lock().await;
    let (a, b) = identities();
    let dir = tempfile::tempdir().unwrap();
    let (mut sender, recipient, ae, be) = create_pair(links(&a, &b).await, dir.path()).await;
    sender
        .queue_text("must survive rejected repair")
        .await
        .unwrap();
    let first = sender.repair_invitation(&a).await.unwrap();
    let second = sender.repair_invitation(&a).await.unwrap();
    let vault = sender.into_vault().unwrap();
    drop((recipient, ae, be));
    let before = std::fs::read(dir.path().join("a.db")).unwrap();
    let link = links(&a, &b).await;
    let path = dir.path().join("not-created.db");
    let approval = EmptyHistoryApproval::acknowledge_missing_history(
        second
            .verify(&a.id(), &b.id(), unix_now().unwrap())
            .unwrap(),
    );
    let (survivor, repaired) = tokio::join!(
        ConnectedConversation::resume_repair(
            link.a,
            link.ap,
            vault,
            first.verify(&a.id(), &b.id(), unix_now().unwrap()).unwrap()
        ),
        ConnectedConversation::repair_missing(link.b, link.bp, &path, PASS, 3600, approval)
    );
    assert!(survivor.is_err() && repaired.is_err());
    assert!(!path.exists());
    assert_eq!(std::fs::read(dir.path().join("a.db")).unwrap(), before);

    let vault = open(dir.path(), "a.db", &a, &b);
    let link = links(&a, &b).await;
    let occupied = dir.path().join("existing-user-file");
    std::fs::write(&occupied, b"unrelated data must survive").unwrap();
    let approval = EmptyHistoryApproval::acknowledge_missing_history(
        first.verify(&a.id(), &b.id(), unix_now().unwrap()).unwrap(),
    );
    let (survivor, repaired) = tokio::join!(
        ConnectedConversation::resume_repair(
            link.a,
            link.ap,
            vault,
            first.verify(&a.id(), &b.id(), unix_now().unwrap()).unwrap()
        ),
        ConnectedConversation::repair_missing(link.b, link.bp, &occupied, PASS, 3600, approval)
    );
    assert!(survivor.is_err());
    assert!(matches!(repaired, Err(Error::ExistingVault)));
    assert_eq!(
        std::fs::read(&occupied).unwrap(),
        b"unrelated data must survive"
    );
    assert_eq!(std::fs::read(dir.path().join("a.db")).unwrap(), before);
}

#[tokio::test]
async fn partial_repair_commit_failure_can_retry_using_both_existing_vaults() {
    let _serial = SERIAL.lock().await;
    let (a, b) = identities();
    let dir = tempfile::tempdir().unwrap();
    let (mut survivor, failing, ae, be) =
        partial_initial_creation(links(&a, &b).await, false, dir.path()).await;
    let id = survivor
        .queue_text("retry after repair write failure")
        .await
        .unwrap();
    let invitation = survivor.repair_invitation(&a).await.unwrap();
    let vault = survivor.into_vault().unwrap();
    drop((failing, ae, be));
    let conn = rusqlite::Connection::open(dir.path().join("survivor.db")).unwrap();
    conn.execute_batch("CREATE TRIGGER reject_write BEFORE UPDATE ON vault BEGIN SELECT RAISE(ABORT, 'test write failure'); END;").unwrap();
    let link = links(&a, &b).await;
    let path = dir.path().join("repaired.db");
    let verified = || {
        invitation
            .verify(&a.id(), &b.id(), unix_now().unwrap())
            .unwrap()
    };
    let (survivor, repaired) = tokio::join!(
        ConnectedConversation::resume_repair(link.a, link.ap, vault, verified()),
        ConnectedConversation::repair_missing(
            link.b,
            link.bp,
            &path,
            PASS,
            3600,
            EmptyHistoryApproval::acknowledge_missing_history(verified())
        )
    );
    assert!(matches!(survivor, Err(Error::Vault(_))));
    let mut repaired = repaired.unwrap();
    let gap = repaired.history_gap().await.unwrap();
    drop(repaired);
    conn.execute_batch("DROP TRIGGER reject_write;").unwrap();
    let av = open(dir.path(), "survivor.db", &a, &b);
    let bv = open(dir.path(), "repaired.db", &b, &a);
    let link = links(&a, &b).await;
    let (a, b) = tokio::join!(
        ConnectedConversation::recover(link.a, link.ap, av),
        ConnectedConversation::recover(link.b, link.bp, bv)
    );
    let mut a = a.unwrap();
    let mut b = b.unwrap();
    assert_eq!(b.history_gap().await.unwrap(), gap);
    a.send_pending().await.unwrap();
    assert_eq!(b.receive().await.unwrap(), ReceiveEvent::TextStored(id));
    assert_eq!(a.receive().await.unwrap(), ReceiveEvent::Acknowledged(id));
}

#[tokio::test]
async fn verified_but_expired_or_wrong_conversation_invitations_cannot_start_repair() {
    let _serial = SERIAL.lock().await;
    let (a, b) = identities();
    let dir = tempfile::tempdir().unwrap();
    let (mut sender, recipient, ae, be) = create_pair(links(&a, &b).await, dir.path()).await;
    let logical = sender.conversation_id().await.unwrap();
    drop((sender, recipient, ae, be));
    let before = std::fs::read(dir.path().join("a.db")).unwrap();
    for expired in [true, false] {
        let now = unix_now().unwrap();
        let issued_at = if expired {
            now - tripath_identity::REPAIR_INVITATION_TTL
        } else {
            now
        };
        let id = if expired {
            logical.as_slice()
        } else {
            b"wrong logical conversation"
        };
        let invitation = a.repair_invitation(&b.id(), id, issued_at).unwrap();
        // Verification happened while valid; operation-time freshness must still
        // reject it later. This is not an unauthenticated test signature.
        let verified = || invitation.verify(&a.id(), &b.id(), issued_at).unwrap();
        let vault = open(dir.path(), "a.db", &a, &b);
        let link = links(&a, &b).await;
        let path = dir.path().join("not-created.db");
        let (survivor, missing) = tokio::join!(
            ConnectedConversation::resume_repair(link.a, link.ap, vault, verified()),
            ConnectedConversation::repair_missing(
                link.b,
                link.bp,
                &path,
                PASS,
                3600,
                EmptyHistoryApproval::acknowledge_missing_history(verified())
            )
        );
        assert!(matches!(survivor, Err(Error::Protocol)));
        assert!(missing.is_err());
        assert!(!path.exists());
        assert_eq!(std::fs::read(dir.path().join("a.db")).unwrap(), before);
    }
}
