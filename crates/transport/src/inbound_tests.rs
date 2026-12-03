use super::*;
use crate::{
    unix_now, ConnectionPolicy, Credentials, DirectConsent, DirectEndpoint, PeerConnection,
    RoutingMode,
};
use tripath_identity::{LocalIdentity, VerifiedPeer};

fn mode() -> RoutingMode {
    RoutingMode::Direct(DirectConsent::acknowledge_peer_ip_exposure())
}
fn fixture() -> (Credentials, VerifiedPeer) {
    let identity = LocalIdentity::generate();
    let credentials = Credentials::generate().unwrap();
    let now = unix_now().unwrap();
    // Transport-only fixtures. Actual MLS is exercised in tests/peer.rs and network tests.
    let peer = identity
        .advertise(credentials.certificate(), b"opaque transport fixture", now)
        .unwrap()
        .verify(&identity.id(), now)
        .unwrap();
    (credentials, peer)
}
fn endpoints(
    controller: Arc<InboundController>,
    policy: ConnectionPolicy,
    wrong_client: bool,
) -> (Arc<DirectEndpoint>, Arc<DirectEndpoint>) {
    let (atls, av) = fixture();
    let (btls, bv) = fixture();
    let a = DirectEndpoint::bind_with_inbound(
        "127.0.0.1:0".parse().unwrap(),
        mode(),
        &atls,
        bv,
        policy,
        Arc::new(InboundController::default()),
    )
    .unwrap();
    let b = DirectEndpoint::bind_with_inbound(
        "127.0.0.1:0".parse().unwrap(),
        mode(),
        &btls,
        if wrong_client { fixture().1 } else { av },
        policy,
        controller,
    )
    .unwrap();
    (Arc::new(a), Arc::new(b))
}
async fn connected(a: &DirectEndpoint, b: &DirectEndpoint) -> (PeerConnection, PeerConnection) {
    let (outbound, inbound) = tokio::join!(a.connect(b.local_addr().unwrap()), b.accept());
    (outbound.unwrap(), inbound.unwrap())
}
async fn until(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}
fn limits() -> InboundLimits {
    InboundLimits {
        concurrent_handshakes: 1,
        connections: 1,
        ..InboundLimits::default()
    }
}

#[test]
fn local_limits_reservations_and_default_pool_are_bounded() {
    let defaults = InboundLimits::default();
    for invalid in [
        InboundLimits {
            concurrent_handshakes: 0,
            ..defaults
        },
        InboundLimits {
            concurrent_handshakes: 257,
            connections: 300,
            ..defaults
        },
        InboundLimits {
            connections: 0,
            ..defaults
        },
        InboundLimits {
            connections: 4097,
            ..defaults
        },
        InboundLimits {
            connections: 1,
            ..defaults
        },
        InboundLimits {
            requests_per_window: 0,
            ..defaults
        },
        InboundLimits {
            requests_per_window: 65537,
            ..defaults
        },
        InboundLimits {
            request_window: Duration::ZERO,
            ..defaults
        },
        InboundLimits {
            request_window: Duration::from_secs(3601),
            ..defaults
        },
    ] {
        assert!(InboundController::new(invalid).is_err());
    }
    let controller = InboundController::new(InboundLimits {
        connections: 2,
        ..limits()
    })
    .unwrap();
    let (handshake, connection) = controller.reserve().unwrap();
    assert!(controller.reserve().is_err());
    assert_eq!(controller.usage().unwrap().reserved_connections, 1);
    drop(handshake);
    let (handshake, second) = controller.reserve().unwrap();
    drop(handshake);
    assert!(controller.reserve().is_err());
    drop((connection, second));
    assert_eq!(controller.usage().unwrap().reserved_connections, 0);
    controller.shutdown();
    controller.shutdown();
    assert!(controller.reserve().is_err());
    assert!(controller.consume_request().is_err());
    assert!(Arc::ptr_eq(&default_controller(), &default_controller()));
    assert!(!InboundController::default().is_stopped());
}

#[test]
fn request_window_boundary_and_thread_contention_do_not_over_admit() {
    let controller = InboundController::new(InboundLimits {
        requests_per_window: 2,
        request_window: Duration::from_secs(10),
        ..limits()
    })
    .unwrap();
    let start = Instant::now();
    let mut requests = controller.requests().unwrap();
    controller.consume_locked(&mut requests, start).unwrap();
    controller
        .consume_locked(&mut requests, start + Duration::from_secs(1))
        .unwrap();
    assert!(controller
        .consume_locked(&mut requests, start + Duration::from_millis(9999))
        .is_err());
    controller
        .consume_locked(&mut requests, start + Duration::from_secs(10))
        .unwrap();
    assert!(controller
        .consume_locked(&mut requests, start + Duration::from_millis(10999))
        .is_err());
    controller
        .consume_locked(&mut requests, start + Duration::from_secs(11))
        .unwrap();
    assert_eq!(requests.len(), 2);
    drop(requests);

    let controller = InboundController::new(InboundLimits {
        requests_per_window: 7,
        ..limits()
    })
    .unwrap();
    let admitted = std::sync::atomic::AtomicUsize::new(0);
    let barrier = std::sync::Barrier::new(24);
    std::thread::scope(|scope| {
        for _ in 0..24 {
            scope.spawn(|| {
                barrier.wait();
                if controller.consume_request().is_ok() {
                    admitted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(admitted.load(std::sync::atomic::Ordering::SeqCst), 7);
    assert_eq!(controller.usage().unwrap().requests_in_window, 7);
}

#[test]
fn stopped_controller_and_privacy_refuse_before_socket_creation() {
    let (tls, peer) = fixture();
    let controller = Arc::new(InboundController::default());
    controller.shutdown();
    for route in [RoutingMode::Privacy, mode()] {
        // No async runtime: any attempted socket creation would fail/panic.
        assert!(DirectEndpoint::bind_with_inbound(
            "127.0.0.1:0".parse().unwrap(),
            route,
            &tls,
            peer.clone(),
            ConnectionPolicy::default(),
            controller.clone(),
        )
        .is_err());
    }
}

#[tokio::test]
async fn retry_precedes_tls_and_rate_exhaustion_prevents_handshake() {
    let controller = Arc::new(
        InboundController::new(InboundLimits {
            requests_per_window: 1,
            ..limits()
        })
        .unwrap(),
    );
    let policy = ConnectionPolicy {
        handshake_timeout: Duration::from_millis(400),
        ..ConnectionPolicy::default()
    };
    let (a, b) = endpoints(controller.clone(), policy, false);
    let (outbound, inbound) = tokio::join!(a.connect(b.local_addr().unwrap()), b.accept());
    assert!(outbound.is_err());
    assert!(inbound
        .err()
        .unwrap()
        .to_string()
        .contains("request rate limit"));
    assert_eq!(
        controller.usage().unwrap(),
        InboundUsage {
            handshakes: 0,
            reserved_connections: 0,
            requests_in_window: 1,
            stopped: false,
        }
    );
    // A fresh independent pool permits the initial + validated requests. A
    // fragmented ClientHello can produce another unvalidated arrival after
    // Quinn cleans up the original incoming state to send Retry.
    let controller = Arc::new(InboundController::new(limits()).unwrap());
    let (a, b) = endpoints(controller.clone(), ConnectionPolicy::default(), false);
    let (_outbound, inbound) = connected(&a, &b).await;
    let requests = controller.usage().unwrap().requests_in_window;
    assert!((2..=limits().requests_per_window).contains(&requests));
    assert_eq!(controller.usage().unwrap().handshakes, 0);
    assert_eq!(controller.usage().unwrap().reserved_connections, 1);
    drop(inbound);
    until(|| controller.usage().unwrap().reserved_connections == 0).await;
    assert_eq!(controller.usage().unwrap().requests_in_window, requests); // No rate refund.
}

#[tokio::test]
async fn capacity_is_shared_across_endpoints_and_recovers_after_close() {
    let controller = Arc::new(InboundController::new(limits()).unwrap());
    let policy = ConnectionPolicy {
        handshake_timeout: Duration::from_millis(400),
        ..ConnectionPolicy::default()
    };
    let (a, b) = endpoints(controller.clone(), policy, false);
    let (c, d) = endpoints(controller.clone(), policy, false);
    let (_outbound, inbound) = connected(&a, &b).await;
    let (outbound, rejected) = tokio::join!(c.connect(d.local_addr().unwrap()), d.accept());
    assert!(outbound.is_err());
    assert!(rejected.err().unwrap().to_string().contains("capacity"));
    assert_eq!(controller.usage().unwrap().reserved_connections, 1);
    // Explicit close releases capacity even while the PeerConnection object remains held.
    inbound.close();
    until(|| controller.usage().unwrap().reserved_connections == 0).await;
    let (_outbound, _inbound) = connected(&c, &d).await;
    assert_eq!(controller.usage().unwrap().reserved_connections, 1);
}

#[tokio::test]
async fn failed_authentication_releases_capacity_without_refunding_requests() {
    let controller = Arc::new(InboundController::new(limits()).unwrap());
    let (a, b) = endpoints(controller.clone(), ConnectionPolicy::default(), true);
    let (outbound, inbound) = tokio::join!(a.connect(b.local_addr().unwrap()), b.accept());
    assert!(inbound.is_err());
    drop(outbound);
    assert_eq!(controller.usage().unwrap().reserved_connections, 0);
    assert_eq!(controller.usage().unwrap().handshakes, 0);
    assert!((2..=limits().requests_per_window)
        .contains(&controller.usage().unwrap().requests_in_window));
    let (a, b) = endpoints(controller.clone(), ConnectionPolicy::default(), false);
    let _connections = connected(&a, &b).await;
}

#[tokio::test]
async fn idle_accept_timeout_cancellation_and_shutdown_hold_no_capacity() {
    let controller = Arc::new(InboundController::new(limits()).unwrap());
    let (_a, b) = endpoints(
        controller.clone(),
        ConnectionPolicy {
            handshake_timeout: Duration::from_millis(100),
            ..ConnectionPolicy::default()
        },
        false,
    );
    assert!(tokio::time::timeout(Duration::from_millis(20), b.accept())
        .await
        .is_err());
    assert!(b
        .accept()
        .await
        .err()
        .unwrap()
        .to_string()
        .contains("timeout"));
    let accept = tokio::spawn(async move { b.accept().await });
    controller.shutdown();
    assert!(tokio::time::timeout(Duration::from_secs(1), accept)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    assert_eq!(
        controller.usage().unwrap(),
        InboundUsage {
            handshakes: 0,
            reserved_connections: 0,
            requests_in_window: 0,
            stopped: true,
        }
    );
}

// Explicit test-only packet-loss proxy. Forward the first server response (Retry),
// then drop server traffic so real, address-validated TLS cannot finish.
async fn stalled_proxy(
    server: std::net::SocketAddr,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut bytes = [0u8; 65536];
        let mut client = None;
        let mut forwarded_retry = false;
        loop {
            let (len, from) = socket.recv_from(&mut bytes).await.unwrap();
            if from == server {
                if !forwarded_retry {
                    socket
                        .send_to(&bytes[..len], client.unwrap())
                        .await
                        .unwrap();
                    forwarded_retry = true;
                }
            } else {
                client = Some(from);
                socket.send_to(&bytes[..len], server).await.unwrap();
            }
        }
    });
    (address, handle)
}

#[tokio::test]
async fn stalled_tls_cancel_timeout_and_shutdown_release_both_permits() {
    for event in 0..3 {
        let controller = Arc::new(InboundController::new(limits()).unwrap());
        let (a, b) = endpoints(
            controller.clone(),
            ConnectionPolicy {
                handshake_timeout: Duration::from_secs(2),
                ..ConnectionPolicy::default()
            },
            false,
        );
        let (address, proxy) = stalled_proxy(b.local_addr().unwrap()).await;
        let outbound = tokio::spawn(async move { a.connect(address).await });
        let accept = tokio::spawn(async move { b.accept().await });
        until(|| controller.usage().unwrap().handshakes == 1).await;
        assert_eq!(controller.usage().unwrap().reserved_connections, 1);
        let requests = controller.usage().unwrap().requests_in_window;
        assert!((2..=limits().requests_per_window).contains(&requests));
        match event {
            0 => {
                accept.abort();
                assert!(accept.await.err().unwrap().is_cancelled());
            }
            1 => {
                controller.shutdown();
                assert!(accept.await.unwrap().is_err());
            }
            _ => {
                assert!(accept
                    .await
                    .unwrap()
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("timeout"));
            }
        }
        until(|| controller.usage().unwrap().reserved_connections == 0).await;
        assert_eq!(controller.usage().unwrap().handshakes, 0);
        assert_eq!(controller.usage().unwrap().requests_in_window, requests);
        outbound.abort();
        let _ = outbound.await;
        proxy.abort();
        let _ = proxy.await;
    }
}

#[tokio::test]
async fn incoming_budget_coexists_with_authorization_and_shutdown_guards() {
    for event in 0..3 {
        let controller = Arc::new(InboundController::new(limits()).unwrap());
        let (a, b) = endpoints(controller.clone(), ConnectionPolicy::default(), false);
        let (outbound, inbound) = connected(&a, &b).await;
        let (revoke, revoked) = tokio::sync::oneshot::channel::<()>();
        let inbound = inbound
            .bind_local_authorization(async move {
                let _ = revoked.await;
            })
            .unwrap();
        match event {
            0 => {
                revoke.send(()).unwrap();
            }
            1 => controller.shutdown(),
            _ => inbound.inbound_guard.as_ref().unwrap().abort(),
        }
        until(|| inbound.is_closed() && outbound.is_closed()).await;
        until(|| controller.usage().unwrap().reserved_connections == 0).await;
    }
}

#[tokio::test]
async fn endpoints_retain_controller_and_last_owner_drop_closes_live_link() {
    let controller = Arc::new(InboundController::new(limits()).unwrap());
    let weak = Arc::downgrade(&controller);
    let (a, b) = endpoints(controller.clone(), ConnectionPolicy::default(), false);
    let (outbound, inbound) = connected(&a, &b).await;
    drop(controller);
    assert!(weak.upgrade().is_some());
    assert!(!inbound.is_closed());
    drop(b);
    assert!(weak.upgrade().is_none());
    until(|| inbound.is_closed() && outbound.is_closed()).await;
}
