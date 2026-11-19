use super::*;
use std::{
    future::Future,
    net::UdpSocket,
    task::{Context, Poll, Waker},
};
use tripath_discovery::{DialApproval, PeerDirectory};
use tripath_identity::{LocalIdentity, PeerAdvertisement};
use tripath_transport::{unix_now, ConnectionPolicy, DirectConsent, DirectEndpoint};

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
fn make_directory(
    id: &LocalIdentity,
    ad: &PeerAdvertisement,
    address: SocketAddr,
) -> PeerDirectory {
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
    directory
}
fn plan(directory: &mut PeerDirectory, id: &LocalIdentity, address: SocketAddr) -> DialPlan {
    directory
        .plan(
            DialApproval::approve_exact(&id.id(), &[address]).unwrap(),
            unix_now().unwrap(),
        )
        .unwrap()
}
fn fixture() -> (LocalIdentity, Credentials, PeerAdvertisement) {
    let id = LocalIdentity::generate();
    let credentials = Credentials::generate().unwrap();
    // Transport-only fixture; MLS/coordinator integration uses real packages elsewhere.
    let ad = id
        .advertise(
            credentials.certificate(),
            b"opaque transport fixture only",
            unix_now().unwrap(),
        )
        .unwrap();
    (id, credentials, ad)
}
fn silent() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    socket
}
fn assert_no_packet(socket: &UdpSocket) {
    let mut bytes = [0u8; 2048];
    assert_eq!(
        socket.recv_from(&mut bytes).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn limits_and_reservations_are_bounded_and_independent() {
    let defaults = DialLimits::default();
    for limits in [
        DialLimits {
            concurrent_dials: 0,
            ..defaults
        },
        DialLimits {
            concurrent_dials: 257,
            connections: 300,
            ..defaults
        },
        DialLimits {
            connections: 0,
            ..defaults
        },
        DialLimits {
            connections: 4097,
            ..defaults
        },
        DialLimits {
            concurrent_dials: 2,
            connections: 1,
            ..defaults
        },
        DialLimits {
            attempts_per_window: 0,
            ..defaults
        },
        DialLimits {
            attempts_per_window: 65537,
            ..defaults
        },
        DialLimits {
            attempt_window: Duration::ZERO,
            ..defaults
        },
        DialLimits {
            attempt_window: Duration::from_secs(3601),
            ..defaults
        },
    ] {
        assert!(matches!(
            DialController::new(limits),
            Err(Error::DialLimits)
        ));
    }
    let controller = DialController::new(DialLimits {
        concurrent_dials: 1,
        connections: 2,
        ..defaults
    })
    .unwrap();
    let (dial, connection) = controller.reserve().unwrap();
    assert!(matches!(controller.reserve(), Err(Error::DialCapacity)));
    assert_eq!(controller.usage().unwrap().reserved_connections, 1); // No leak on second acquisition failure.
    let independent = DialController::default();
    let _other = independent.reserve().unwrap();
    drop(dial);
    let (dial, second) = controller.reserve().unwrap();
    drop(dial);
    assert!(matches!(controller.reserve(), Err(Error::DialCapacity)));
    drop((connection, second));
    assert_eq!(controller.usage().unwrap().reserved_connections, 0);
    controller.shutdown();
    controller.shutdown();
    assert!(matches!(controller.reserve(), Err(Error::DialStopped)));
    assert!(!independent.is_stopped());
}

#[test]
fn sliding_window_is_bounded_and_expires_at_exact_boundary() {
    let controller = DialController::new(DialLimits {
        attempts_per_window: 2,
        attempt_window: Duration::from_secs(10),
        ..DialLimits::default()
    })
    .unwrap();
    let start = Instant::now();
    controller.consume_at(start).unwrap();
    controller
        .consume_at(start + Duration::from_secs(1))
        .unwrap();
    assert!(matches!(
        controller.consume_at(start + Duration::from_secs(9)),
        Err(Error::DialRateLimited)
    ));
    controller
        .consume_at(start + Duration::from_secs(10))
        .unwrap();
    assert_eq!(controller.attempts.lock().unwrap().len(), 2);
    assert!(matches!(
        controller.consume_at(start + Duration::from_millis(10999)),
        Err(Error::DialRateLimited)
    ));
    controller
        .consume_at(start + Duration::from_secs(11))
        .unwrap();
    assert_eq!(controller.attempts.lock().unwrap().len(), 2);
    controller.shutdown();
    assert!(matches!(
        controller.consume_at(start + Duration::from_secs(100)),
        Err(Error::DialStopped)
    ));
}

#[test]
fn parallel_attempts_share_one_budget() {
    let controller = DialController::new(DialLimits {
        attempts_per_window: 7,
        ..DialLimits::default()
    })
    .unwrap();
    let accepted = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..24 {
            scope.spawn(|| {
                if controller.consume_attempt().is_ok() {
                    accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 7);
    assert_eq!(controller.usage().unwrap().attempts_in_window, 7);
}

#[test]
fn capacity_and_privacy_refuse_before_socket_runtime() {
    let controller = DialController::new(DialLimits {
        concurrent_dials: 1,
        connections: 1,
        ..DialLimits::default()
    })
    .unwrap();
    let (id, credentials, ad) = fixture();
    let address = "127.0.0.1:4010".parse().unwrap();
    let mut directory = make_directory(&id, &ad, address);
    let held = controller.reserve().unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let mut capacity = Box::pin(controller.connect_plan(
        plan(&mut directory, &id, address),
        "127.0.0.1:0".parse().unwrap(),
        mode(),
        &credentials,
        policy(1),
    ));
    assert!(matches!(
        capacity.as_mut().poll(&mut cx),
        Poll::Ready(Err(Error::DialCapacity))
    ));
    drop(capacity);
    let mut privacy = Box::pin(controller.connect_plan(
        plan(&mut directory, &id, address),
        "127.0.0.1:0".parse().unwrap(),
        RoutingMode::Privacy,
        &credentials,
        policy(1),
    ));
    assert!(matches!(
        privacy.as_mut().poll(&mut cx),
        Poll::Ready(Err(Error::Transport(_)))
    ));
    assert_eq!(controller.usage().unwrap().attempts_in_window, 0);
    drop(held);
}

#[tokio::test]
async fn failed_attempts_and_retries_consume_shared_budget_without_extra_probe() {
    let _serial = crate::tests::SERIAL.lock().await;
    let controller = DialController::new(DialLimits {
        attempts_per_window: 1,
        ..DialLimits::default()
    })
    .unwrap();
    let (id, credentials, ad) = fixture();
    let target = silent();
    let address = target.local_addr().unwrap();
    let mut directory = make_directory(&id, &ad, address);
    assert!(matches!(
        controller
            .connect_plan(
                plan(&mut directory, &id, address),
                "127.0.0.1:0".parse().unwrap(),
                mode(),
                &credentials,
                policy(2)
            )
            .await,
        Err(Error::DialRateLimited)
    ));
    let mut bytes = [0u8; 2048];
    assert!(target.recv_from(&mut bytes).is_ok()); // A real attempt occurred.
    assert_eq!(controller.usage().unwrap().attempts_in_window, 1);
    assert_eq!(controller.usage().unwrap().reserved_connections, 0);
    let untouched = silent();
    let address = untouched.local_addr().unwrap();
    let mut directory = make_directory(&id, &ad, address);
    assert!(matches!(
        controller
            .connect_plan(
                plan(&mut directory, &id, address),
                "127.0.0.1:0".parse().unwrap(),
                mode(),
                &credentials,
                policy(1)
            )
            .await,
        Err(Error::DialRateLimited)
    ));
    assert_no_packet(&untouched);
    assert_eq!(controller.usage().unwrap().attempts_in_window, 1);
}

#[tokio::test]
async fn pending_capacity_cancellation_and_shutdown_stop_real_dials() {
    let _serial = crate::tests::SERIAL.lock().await;
    let controller = DialController::new(DialLimits {
        concurrent_dials: 1,
        connections: 1,
        ..DialLimits::default()
    })
    .unwrap();
    let (id, credentials, ad) = fixture();
    let target = silent();
    let address = target.local_addr().unwrap();
    let mut directory = make_directory(&id, &ad, address);
    let mut first = Box::pin(controller.connect_plan(
        plan(&mut directory, &id, address),
        "127.0.0.1:0".parse().unwrap(),
        mode(),
        &credentials,
        DialPolicy::default(),
    ));
    tokio::select! {
        _ = &mut first => panic!("silent dial finished early"),
        _ = tokio::time::sleep(Duration::from_millis(50)) => {},
    }
    assert_eq!(controller.usage().unwrap().dial_calls, 1);
    let untouched = silent();
    let other_address = untouched.local_addr().unwrap();
    let mut other = make_directory(&id, &ad, other_address);
    assert!(matches!(
        controller
            .connect_plan(
                plan(&mut other, &id, other_address),
                "127.0.0.1:0".parse().unwrap(),
                mode(),
                &credentials,
                policy(1)
            )
            .await,
        Err(Error::DialCapacity)
    ));
    assert_no_packet(&untouched);
    drop(first);
    assert_eq!(controller.usage().unwrap().reserved_connections, 0);
    assert_eq!(controller.usage().unwrap().dial_calls, 0);
    assert_eq!(controller.usage().unwrap().attempts_in_window, 1); // Cancellation never refunds a probe.
    let mut next = Box::pin(controller.connect_plan(
        plan(&mut directory, &id, address),
        "127.0.0.1:0".parse().unwrap(),
        mode(),
        &credentials,
        DialPolicy::default(),
    ));
    tokio::select! {
        _ = &mut next => panic!("silent dial finished early"),
        _ = tokio::time::sleep(Duration::from_millis(50)) => {},
    }
    controller.shutdown();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), next)
            .await
            .unwrap(),
        Err(Error::DialStopped)
    ));
    assert_eq!(controller.usage().unwrap().reserved_connections, 0);
    assert_eq!(controller.usage().unwrap().dial_calls, 0);
}

#[tokio::test]
async fn established_reservation_survives_handoff_and_owner_shutdown_closes_link() {
    let _serial = crate::tests::SERIAL.lock().await;
    for event in 0..3 {
        let controller = DialController::new(DialLimits {
            concurrent_dials: 1,
            connections: 1,
            ..DialLimits::default()
        })
        .unwrap();
        let (a, ac, aa) = fixture();
        let (b, bc, ba) = fixture();
        let server = DirectEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            mode(),
            &bc,
            aa.verify(&a.id(), unix_now().unwrap()).unwrap(),
        )
        .unwrap();
        let address = server.local_addr().unwrap();
        let mut directory = make_directory(&b, &ba, address);
        let (dialed, accepted) = tokio::join!(
            controller.connect_plan(
                plan(&mut directory, &b, address),
                "127.0.0.1:0".parse().unwrap(),
                mode(),
                &ac,
                DialPolicy::default()
            ),
            server.accept()
        );
        let (_endpoint, connection) = dialed.unwrap().into_parts();
        let mut incoming = accepted.unwrap();
        assert_eq!(controller.usage().unwrap().dial_calls, 0);
        assert_eq!(controller.usage().unwrap().reserved_connections, 1);
        assert!(matches!(
            controller
                .connect_plan(
                    plan(&mut directory, &b, address),
                    "127.0.0.1:0".parse().unwrap(),
                    mode(),
                    &ac,
                    DialPolicy::default()
                )
                .await,
            Err(Error::DialCapacity)
        ));
        let released = controller.connections.clone(); // Test-only ownership observer.
        if event == 0 {
            controller.shutdown();
        }
        let remaining = if event == 2 {
            drop(connection);
            None
        } else {
            Some(connection)
        };
        if event == 1 {
            drop(controller);
        }
        assert!(
            tokio::time::timeout(Duration::from_secs(2), incoming.receive())
                .await
                .unwrap()
                .is_err()
        );
        if let Some(connection) = remaining {
            assert!(connection.is_closed());
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while released.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}

#[test]
fn poisoned_attempt_accounting_stops_instead_of_bypassing_limits() {
    let controller = DialController::default();
    let _ = std::panic::catch_unwind(|| {
        let _locked = controller.attempts.lock().unwrap();
        panic!("synthetic local accounting panic");
    });
    assert!(matches!(
        controller.consume_attempt(),
        Err(Error::DialStopped)
    ));
    assert!(controller.is_stopped());
    assert!(matches!(controller.reserve(), Err(Error::DialStopped)));
}
