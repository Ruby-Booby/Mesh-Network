use tripath_identity::{LocalIdentity, VerifiedPeer};
use tripath_messaging::PendingConversation;
use tripath_scheduler::Track;
use tripath_transport::{unix_now, Credentials, DirectConsent, DirectEndpoint, RoutingMode};

fn consent() -> RoutingMode {
    RoutingMode::Direct(DirectConsent::acknowledge_peer_ip_exposure())
}
fn verified(
    identity: &LocalIdentity,
    tls: &Credentials,
    pending: &PendingConversation,
) -> VerifiedPeer {
    let now = unix_now().unwrap();
    identity
        .advertise(tls.certificate(), pending.key_package(), now)
        .unwrap()
        .verify(&identity.id(), now)
        .unwrap()
}

#[tokio::test]
async fn actual_quic_mtls_and_mls_exchange_on_each_logical_track() {
    let alice = LocalIdentity::generate();
    let bob = LocalIdentity::generate();
    let ap = PendingConversation::new(&alice).unwrap();
    let bp = PendingConversation::new(&bob).unwrap();
    let atls = Credentials::generate().unwrap();
    let btls = Credentials::generate().unwrap();
    let av = verified(&alice, &atls, &ap);
    let bv = verified(&bob, &btls, &bp);
    let a =
        DirectEndpoint::bind("127.0.0.1:0".parse().unwrap(), consent(), &atls, bv.clone()).unwrap();
    let b =
        DirectEndpoint::bind("127.0.0.1:0".parse().unwrap(), consent(), &btls, av.clone()).unwrap();
    let (outbound, inbound) = tokio::join!(a.connect(b.local_addr().unwrap()), b.accept());
    let mut outbound = outbound.unwrap();
    let mut inbound = inbound.unwrap();
    let (mut alice_dm, welcome) = ap.start(&bv, unix_now().unwrap()).unwrap();
    outbound.send_ciphertext(&welcome).await.unwrap();
    let incoming = inbound.receive().await.unwrap();
    let mut bob_dm = bp
        .join(&av, unix_now().unwrap(), &incoming.ciphertext)
        .unwrap();
    assert_eq!(alice_dm.id(), bob_dm.id());
    for selected in [Track::A, Track::B, Track::C] {
        for track in [Track::A, Track::B, Track::C] {
            outbound.set_track_enabled(track, track == selected);
        }
        let ciphertext = alice_dm
            .encrypt_text("A message over real UDP with MLS encryption")
            .unwrap();
        outbound.send_ciphertext(&ciphertext).await.unwrap();
        let received = inbound.receive().await.unwrap();
        assert_eq!(received.track, selected);
        assert_eq!(
            &*bob_dm.decrypt_text(&received.ciphertext).unwrap(),
            "A message over real UDP with MLS encryption"
        );
        let ciphertext = bob_dm.encrypt_text("authenticated reply").unwrap();
        inbound.send_ciphertext(&ciphertext).await.unwrap();
        assert_eq!(
            &*alice_dm
                .decrypt_text(&outbound.receive().await.unwrap().ciphertext)
                .unwrap(),
            "authenticated reply"
        );
    }
    for track in [Track::A, Track::B, Track::C] {
        outbound.set_track_enabled(track, false);
    }
    assert!(outbound.send_ciphertext(b"all unavailable").await.is_err());
    outbound.set_track_enabled(Track::C, true);
    outbound
        .send_ciphertext(&alice_dm.encrypt_text("track restored").unwrap())
        .await
        .unwrap();
    assert_eq!(
        &*bob_dm
            .decrypt_text(&inbound.receive().await.unwrap().ciphertext)
            .unwrap(),
        "track restored"
    );
    a.close();
    b.close();
}

#[test]
fn default_privacy_mode_refuses_before_socket_creation() {
    let id = LocalIdentity::generate();
    let tls = Credentials::generate().unwrap();
    let pending = PendingConversation::new(&id).unwrap();
    let peer = verified(&id, &tls, &pending);
    // No Tokio runtime exists: trying to bind a QUIC socket here would fail/panic.
    let result = DirectEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        RoutingMode::default(),
        &tls,
        peer,
    );
    assert!(result
        .err()
        .unwrap()
        .to_string()
        .contains("privacy routing unavailable"));
}

#[tokio::test]
async fn mutual_tls_rejects_wrong_client_and_server_certificates() {
    let alice = LocalIdentity::generate();
    let bob = LocalIdentity::generate();
    let mallory = LocalIdentity::generate();
    let ap = PendingConversation::new(&alice).unwrap();
    let bp = PendingConversation::new(&bob).unwrap();
    let mp = PendingConversation::new(&mallory).unwrap();
    let atls = Credentials::generate().unwrap();
    let btls = Credentials::generate().unwrap();
    let mtls = Credentials::generate().unwrap();
    let av = verified(&alice, &atls, &ap);
    let bv = verified(&bob, &btls, &bp);
    let mv = verified(&mallory, &mtls, &mp);
    // Bob expects Mallory: Alice's otherwise valid client certificate must fail.
    let a = DirectEndpoint::bind("127.0.0.1:0".parse().unwrap(), consent(), &atls, bv).unwrap();
    let b =
        DirectEndpoint::bind("127.0.0.1:0".parse().unwrap(), consent(), &btls, mv.clone()).unwrap();
    let (outbound, inbound) = tokio::join!(a.connect(b.local_addr().unwrap()), b.accept());
    assert!(inbound.is_err());
    if let Ok(mut connection) = outbound {
        assert!(connection.receive().await.is_err());
    }
    a.close();
    b.close();
    // Alice expects Mallory: Bob's otherwise valid server certificate must fail.
    let a = DirectEndpoint::bind("127.0.0.1:0".parse().unwrap(), consent(), &atls, mv).unwrap();
    let b = DirectEndpoint::bind("127.0.0.1:0".parse().unwrap(), consent(), &btls, av).unwrap();
    let (outbound, _) = tokio::join!(a.connect(b.local_addr().unwrap()), b.accept());
    assert!(outbound.is_err());
    a.close();
    b.close();
}
