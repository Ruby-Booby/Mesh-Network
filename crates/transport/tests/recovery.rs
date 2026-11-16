//! Real socket integration: retain delivery records, reopen, establish fresh TLS
//! and MLS sessions, and retry the same application ID with new encryption.
use tripath_identity::{LocalIdentity, VerifiedPeer};
use tripath_messaging::{
    durable::{DurableConversation, Error, MessageStatus, ReceiveEvent},
    PendingConversation,
};
use tripath_transport::{unix_now, Credentials, DirectConsent, DirectEndpoint, RoutingMode};

fn ad(identity: &LocalIdentity, tls: &Credentials, package: &[u8]) -> VerifiedPeer {
    let now = unix_now().unwrap();
    identity
        .advertise(tls.certificate(), package, now)
        .unwrap()
        .verify(&identity.id(), now)
        .unwrap()
}

fn mode() -> RoutingMode {
    RoutingMode::Direct(DirectConsent::acknowledge_peer_ip_exposure())
}

#[tokio::test]
async fn fresh_mls_recovery_over_new_quic_connections_deduplicates_a_lost_ack() {
    let alice = LocalIdentity::generate();
    let bob = LocalIdentity::generate();
    let ap = PendingConversation::new(&alice).unwrap();
    let bp = PendingConversation::new(&bob).unwrap();
    let apub = ap.key_package().to_vec();
    let bpub = bp.key_package().to_vec();
    let atls = Credentials::generate().unwrap();
    let btls = Credentials::generate().unwrap();
    let av = ad(&alice, &atls, &apub);
    let bv = ad(&bob, &btls, &bpub);
    let a =
        DirectEndpoint::bind("127.0.0.1:0".parse().unwrap(), mode(), &atls, bv.clone()).unwrap();
    let b =
        DirectEndpoint::bind("127.0.0.1:0".parse().unwrap(), mode(), &btls, av.clone()).unwrap();
    let (outgoing, incoming) = tokio::join!(a.connect(b.local_addr().unwrap()), b.accept());
    let mut outgoing = outgoing.unwrap();
    let mut incoming = incoming.unwrap();
    let (alice_mls, welcome) = ap.start(&bv, unix_now().unwrap()).unwrap();
    outgoing.send_ciphertext(&welcome).await.unwrap();
    let bob_mls = bp
        .join(
            &av,
            unix_now().unwrap(),
            &incoming.receive().await.unwrap().ciphertext,
        )
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let alice_path = dir.path().join("alice.db");
    let bob_path = dir.path().join("bob.db");
    let pass = "synthetic recovery integration passphrase";
    let mut sender =
        DurableConversation::create(&alice_path, pass, alice_mls, 86400, unix_now().unwrap())
            .unwrap();
    let mut recipient =
        DurableConversation::create(&bob_path, pass, bob_mls, 86400, unix_now().unwrap()).unwrap();
    let group_id = sender.conversation_id(unix_now().unwrap()).unwrap();
    let id = sender
        .queue_text("survives a disconnected transport", unix_now().unwrap())
        .unwrap();
    let packet = sender.pending(unix_now().unwrap()).unwrap()[0]
        .ciphertext
        .clone();
    outgoing.send_ciphertext(&packet).await.unwrap();
    let received = recipient
        .receive(
            &incoming.receive().await.unwrap().ciphertext,
            unix_now().unwrap(),
        )
        .unwrap();
    assert_eq!(received.event, ReceiveEvent::TextStored(id));
    let original_ack = received.acknowledgement.unwrap();
    // Lose the ACK and all live session/transport keys. Root identities and the
    // public advertisements remain test inputs; no MLS group object survives.
    a.close();
    b.close();
    drop((outgoing, incoming, a, b, sender, recipient, atls, btls));

    let mut sender = DurableConversation::open(
        &alice_path,
        pass,
        &alice.id(),
        &bob.id(),
        unix_now().unwrap(),
    )
    .unwrap();
    let mut recipient =
        DurableConversation::open(&bob_path, pass, &bob.id(), &alice.id(), unix_now().unwrap())
            .unwrap();
    assert_eq!(
        sender.conversation_id(unix_now().unwrap()).unwrap(),
        group_id
    );
    assert!(matches!(
        sender.pending(unix_now().unwrap()),
        Err(Error::RecoveryRequired)
    ));
    assert!(matches!(
        recipient.receive(&packet, unix_now().unwrap()),
        Err(Error::RecoveryRequired)
    ));
    let ap = PendingConversation::new(&alice).unwrap();
    let bp = PendingConversation::new(&bob).unwrap();
    let atls = Credentials::generate().unwrap();
    let btls = Credentials::generate().unwrap();
    let av = ad(&alice, &atls, ap.key_package());
    let bv = ad(&bob, &btls, bp.key_package());
    let a =
        DirectEndpoint::bind("127.0.0.1:0".parse().unwrap(), mode(), &atls, bv.clone()).unwrap();
    let b =
        DirectEndpoint::bind("127.0.0.1:0".parse().unwrap(), mode(), &btls, av.clone()).unwrap();
    let (outgoing, incoming) = tokio::join!(a.connect(b.local_addr().unwrap()), b.accept());
    let mut outgoing = outgoing.unwrap();
    let mut incoming = incoming.unwrap();
    let (alice_mls, welcome) = ap.start(&bv, unix_now().unwrap()).unwrap();
    outgoing.send_ciphertext(&welcome).await.unwrap();
    let bob_mls = bp
        .join(
            &av,
            unix_now().unwrap(),
            &incoming.receive().await.unwrap().ciphertext,
        )
        .unwrap();
    sender.recover(alice_mls, unix_now().unwrap()).unwrap();
    recipient.recover(bob_mls, unix_now().unwrap()).unwrap();
    assert_ne!(sender.session_id(unix_now().unwrap()).unwrap(), group_id);
    assert_eq!(
        sender.conversation_id(unix_now().unwrap()).unwrap(),
        group_id
    );
    assert!(recipient.receive(&packet, unix_now().unwrap()).is_err());
    let fresh_packet = sender.pending(unix_now().unwrap()).unwrap()[0]
        .ciphertext
        .clone();
    assert_ne!(fresh_packet, packet);
    outgoing.send_ciphertext(&fresh_packet).await.unwrap();
    let duplicate = recipient
        .receive(
            &incoming.receive().await.unwrap().ciphertext,
            unix_now().unwrap(),
        )
        .unwrap();
    assert_eq!(duplicate.event, ReceiveEvent::Duplicate(id));
    assert_ne!(duplicate.acknowledgement.as_ref().unwrap(), &original_ack);
    assert!(sender.receive(&original_ack, unix_now().unwrap()).is_err());
    incoming
        .send_ciphertext(duplicate.acknowledgement.as_ref().unwrap())
        .await
        .unwrap();
    let ack = outgoing.receive().await.unwrap();
    assert_eq!(
        sender
            .receive(&ack.ciphertext, unix_now().unwrap())
            .unwrap()
            .event,
        ReceiveEvent::Acknowledged(id)
    );
    assert!(sender.pending(unix_now().unwrap()).unwrap().is_empty());
    assert_eq!(
        sender.history(unix_now().unwrap()).unwrap()[0].status,
        MessageStatus::Delivered
    );
    assert_eq!(recipient.history(unix_now().unwrap()).unwrap().len(), 1);
    let reply = recipient
        .queue_text("new message after recovery", unix_now().unwrap())
        .unwrap();
    incoming
        .send_ciphertext(&recipient.pending(unix_now().unwrap()).unwrap()[0].ciphertext)
        .await
        .unwrap();
    assert_eq!(
        sender
            .receive(
                &outgoing.receive().await.unwrap().ciphertext,
                unix_now().unwrap()
            )
            .unwrap()
            .event,
        ReceiveEvent::TextStored(reply)
    );
    a.close();
    b.close();
}
