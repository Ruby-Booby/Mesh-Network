use super::*;
use crate::ConnectedConversation;
use std::{
    collections::BTreeSet,
    future::Future,
    net::UdpSocket,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tripath_discovery::{DialApproval, PeerDirectory};
use tripath_identity::{LocalIdentity, PeerAdvertisement, PEER_ADVERTISEMENT_TTL};
use tripath_messaging::{durable::ReceiveEvent, PendingConversation};
use tripath_transport::{ConnectionPolicy, DirectConsent};

fn mode() -> RoutingMode {
    RoutingMode::Direct(DirectConsent::acknowledge_peer_ip_exposure())
}
fn policy(rounds: u8) -> DialPolicy {
    DialPolicy {
        max_rounds: rounds,
        initial_backoff: Duration::from_millis(100),
        max_backoff: Duration::from_millis(100),
        total_timeout: Duration::from_secs(3),
        connection: ConnectionPolicy {
            handshake_timeout: Duration::from_millis(150),
            ..ConnectionPolicy::default()
        },
    }
}
fn plan(
    id: &LocalIdentity,
    ad: &PeerAdvertisement,
    address: SocketAddr,
) -> (PeerDirectory, DialPlan) {
    let now = unix_now().unwrap();
    let mut directory = PeerDirectory::new(1).unwrap();
    directory
        .import(
            &id.locate(ad, &[address], 1, now)
                .unwrap()
                .to_json()
                .unwrap(),
            &id.id(),
            now,
        )
        .unwrap();
    let planned = directory
        .plan(
            DialApproval::approve_exact(&id.id(), &[address]).unwrap(),
            now,
        )
        .unwrap();
    (directory, planned)
}
fn silent() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    socket
}
fn fixture() -> (LocalIdentity, Credentials, PeerAdvertisement) {
    let identity = LocalIdentity::generate();
    let credentials = Credentials::generate().unwrap();
    let ad = identity
        .advertise(
            credentials.certificate(),
            b"opaque transport test only",
            unix_now().unwrap(),
        )
        .unwrap();
    (identity, credentials, ad)
}
// Observe real QUIC long-header destination connection IDs. A silent socket
// never returns a server CID; retransmitted Initial packets keep the same ID.
// This test-only inspection distinguishes new attempts from retransmissions.
fn drain_attempts(socket: &UdpSocket) -> BTreeSet<Vec<u8>> {
    let mut ids = BTreeSet::new();
    let mut bytes = [0u8; 2048];
    loop {
        match socket.recv_from(&mut bytes) {
            Ok((n, _)) => {
                assert!(n >= 6 && bytes[0] & 0x80 != 0);
                let len = bytes[5] as usize;
                assert!((1..=20).contains(&len) && n >= 6 + len);
                ids.insert(bytes[6..6 + len].to_vec());
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("UDP observation failed: {e}"),
        }
    }
    ids
}

#[tokio::test]
async fn returning_peer_is_retried_then_delivers_real_encrypted_text() {
    let _serial = crate::tests::SERIAL.lock().await;
    let a = LocalIdentity::generate();
    let b = LocalIdentity::generate();
    let ap = PendingConversation::new(&a).unwrap();
    let bp = PendingConversation::new(&b).unwrap();
    let ac = Credentials::generate().unwrap();
    let bc = Credentials::generate().unwrap();
    let now = unix_now().unwrap();
    let av = a
        .advertise(ac.certificate(), ap.key_package(), now)
        .unwrap()
        .verify(&a.id(), now)
        .unwrap();
    let ad = b
        .advertise(bc.certificate(), bp.key_package(), now)
        .unwrap();
    let unavailable = silent();
    let address = unavailable.local_addr().unwrap();
    let policy = DialPolicy {
        max_rounds: 4,
        initial_backoff: Duration::from_secs(1),
        max_backoff: Duration::from_secs(1),
        total_timeout: Duration::from_secs(10),
        connection: ConnectionPolicy {
            handshake_timeout: Duration::from_millis(400),
            keep_alive_interval: Some(Duration::from_secs(1)),
            ..ConnectionPolicy::default()
        },
    };
    let listener = async {
        // Wait until the first real connection attempt has reached the absent
        // service, then bring up its actual TLS endpoint after that attempt.
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if !drain_attempts(&unavailable).is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        drop(unavailable);
        let endpoint = DirectEndpoint::bind(address, mode(), &bc, av).unwrap();
        let connection = endpoint.accept().await.unwrap();
        (endpoint, connection)
    };
    let (_directory, planned) = plan(&b, &ad, address);
    let (dialed, (server, incoming)) = tokio::join!(
        connect_plan_with_policy(planned, "127.0.0.1:0".parse().unwrap(), mode(), &ac, policy),
        listener,
    );
    let dialed = dialed.unwrap();
    assert!((2..=4).contains(&dialed.rounds()));
    assert_eq!(dialed.attempts(), dialed.rounds() as usize);
    assert_eq!(dialed.address(), address);
    let (client, connection) = dialed.into_parts();
    let temp = tempfile::tempdir().unwrap();
    let a_path = temp.path().join("a.db");
    let b_path = temp.path().join("b.db");
    let (a, b) = tokio::join!(
        ConnectedConversation::create(connection, ap, &a_path, "synthetic retry test only", 3600),
        ConnectedConversation::create(incoming, bp, &b_path, "synthetic retry test only", 3600),
    );
    let (mut a, mut b) = (a.unwrap(), b.unwrap());
    let id = a
        .queue_text("approved peer returned during bounded retry")
        .await
        .unwrap();
    a.send_pending().await.unwrap();
    assert_eq!(b.receive().await.unwrap(), ReceiveEvent::TextStored(id));
    assert_eq!(a.receive().await.unwrap(), ReceiveEvent::Acknowledged(id));
    assert!(a.queued().await.unwrap().is_empty());
    assert_eq!(
        b.history().await.unwrap()[0].text,
        "approved peer returned during bounded retry"
    );
    client.close();
    server.close();
}

#[tokio::test]
async fn attempt_limit_and_total_deadline_stop_probing() {
    let _serial = crate::tests::SERIAL.lock().await;
    let (id, credentials, ad) = fixture();
    let target = silent();
    let (_directory, planned) = plan(&id, &ad, target.local_addr().unwrap());
    let result = connect_plan_with_policy(
        planned,
        "127.0.0.1:0".parse().unwrap(),
        mode(),
        &credentials,
        policy(3),
    )
    .await;
    assert!(matches!(result, Err(Error::Unreachable)));
    assert_eq!(drain_attempts(&target).len(), 3);
    let deadline = DialPolicy {
        total_timeout: Duration::from_millis(300),
        connection: ConnectionPolicy {
            handshake_timeout: Duration::from_secs(5),
            ..ConnectionPolicy::default()
        },
        ..policy(32)
    };
    let target = silent();
    let (_directory, planned) = plan(&id, &ad, target.local_addr().unwrap());
    let result = connect_plan_with_policy(
        planned,
        "127.0.0.1:0".parse().unwrap(),
        mode(),
        &credentials,
        deadline,
    )
    .await;
    assert!(matches!(result, Err(Error::DialDeadline)));
    assert_eq!(drain_attempts(&target).len(), 1);
}

#[tokio::test]
async fn cancellation_during_backoff_prevents_another_attempt() {
    let _serial = crate::tests::SERIAL.lock().await;
    let (id, credentials, ad) = fixture();
    let target = silent();
    let policy = DialPolicy {
        initial_backoff: Duration::from_secs(1),
        max_backoff: Duration::from_secs(1),
        ..policy(3)
    };
    let (_directory, planned) = plan(&id, &ad, target.local_addr().unwrap());
    let mut future = Box::pin(connect_plan_with_policy(
        planned,
        "127.0.0.1:0".parse().unwrap(),
        mode(),
        &credentials,
        policy,
    ));
    tokio::select! {
        _ = &mut future => panic!("silent peer returned before cancellation"),
        _ = tokio::time::sleep(Duration::from_millis(350)) => {},
    }
    let mut attempts = drain_attempts(&target);
    assert_eq!(attempts.len(), 1);
    drop(future);
    tokio::time::sleep(Duration::from_millis(1400)).await;
    attempts.extend(drain_attempts(&target));
    assert_eq!(attempts.len(), 1);
}

#[tokio::test]
async fn expired_location_during_backoff_cannot_authorize_a_retry() {
    let _serial = crate::tests::SERIAL.lock().await;
    let (id, credentials, _) = fixture();
    let now = unix_now().unwrap();
    let ad = id
        .advertise(
            credentials.certificate(),
            b"opaque test only",
            now - PEER_ADVERTISEMENT_TTL + 2,
        )
        .unwrap();
    let target = silent();
    let policy = DialPolicy {
        initial_backoff: Duration::from_secs(6),
        max_backoff: Duration::from_secs(6),
        total_timeout: Duration::from_secs(10),
        ..policy(3)
    };
    let (_directory, planned) = plan(&id, &ad, target.local_addr().unwrap());
    let result = connect_plan_with_policy(
        planned,
        "127.0.0.1:0".parse().unwrap(),
        mode(),
        &credentials,
        policy,
    )
    .await;
    assert!(matches!(
        result,
        Err(Error::Discovery(tripath_discovery::Error::Expired))
    ));
    assert_eq!(drain_attempts(&target).len(), 1);
}

#[test]
fn retry_and_keepalive_never_override_privacy_or_invalid_policy() {
    let (id, credentials, ad) = fixture();
    let address = "127.0.0.1:4010".parse().unwrap();
    let configured = DialPolicy {
        connection: ConnectionPolicy {
            keep_alive_interval: Some(Duration::from_secs(1)),
            ..ConnectionPolicy::default()
        },
        ..policy(3)
    };
    let mut context = Context::from_waker(Waker::noop());
    let (_directory, planned) = plan(&id, &ad, address);
    let mut privacy = Box::pin(connect_plan_with_policy(
        planned,
        "127.0.0.1:0".parse().unwrap(),
        RoutingMode::Privacy,
        &credentials,
        configured,
    ));
    assert!(matches!(
        privacy.as_mut().poll(&mut context),
        Poll::Ready(Err(Error::Transport(_)))
    ));
    let (_directory, planned) = plan(&id, &ad, address);
    let mut invalid = Box::pin(connect_plan_with_policy(
        planned,
        "127.0.0.1:0".parse().unwrap(),
        mode(),
        &credentials,
        DialPolicy {
            max_rounds: 0,
            ..configured
        },
    ));
    assert!(matches!(
        invalid.as_mut().poll(&mut context),
        Poll::Ready(Err(Error::DialPolicy))
    ));
}

#[test]
fn revoked_or_dropped_owner_refuses_before_socket_runtime() {
    let (id, credentials, ad) = fixture();
    let address = "127.0.0.1:4011".parse().unwrap();
    for drop_owner in [false, true] {
        let (mut directory, planned) = plan(&id, &ad, address);
        if !drop_owner {
            directory.block(&id.id()).unwrap();
        }
        drop(directory);
        let mut future = Box::pin(connect_plan(
            planned,
            "127.0.0.1:0".parse().unwrap(),
            mode(),
            &credentials,
        ));
        let mut context = Context::from_waker(Waker::noop());
        assert!(matches!(
            future.as_mut().poll(&mut context),
            Poll::Ready(Err(Error::Discovery(tripath_discovery::Error::Revoked)))
        ));
    }
}

#[tokio::test]
async fn permission_revocation_interrupts_handshake_and_backoff() {
    let _serial = crate::tests::SERIAL.lock().await;
    let (id, credentials, ad) = fixture();
    for in_backoff in [false, true] {
        let target = silent();
        let (mut directory, planned) = plan(&id, &ad, target.local_addr().unwrap());
        let policy = DialPolicy {
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(1),
            total_timeout: Duration::from_secs(10),
            connection: ConnectionPolicy {
                handshake_timeout: if in_backoff {
                    Duration::from_millis(150)
                } else {
                    Duration::from_secs(5)
                },
                ..ConnectionPolicy::default()
            },
            ..policy(3)
        };
        let mut future = Box::pin(connect_plan_with_policy(
            planned,
            "127.0.0.1:0".parse().unwrap(),
            mode(),
            &credentials,
            policy,
        ));
        tokio::select! {
            _ = &mut future => panic!("silent peer completed before revocation"),
            _ = tokio::time::sleep(Duration::from_millis(if in_backoff { 350 } else { 100 })) => {},
        }
        let mut attempts = drain_attempts(&target);
        assert_eq!(attempts.len(), 1);
        directory.block(&id.id()).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), future)
            .await
            .unwrap();
        assert!(matches!(
            result,
            Err(Error::Discovery(tripath_discovery::Error::Revoked))
        ));
        tokio::time::sleep(Duration::from_millis(1300)).await;
        attempts.extend(drain_attempts(&target));
        assert_eq!(attempts.len(), 1);
    }
}
