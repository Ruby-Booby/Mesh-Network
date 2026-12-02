//! Address candidates never bypass TLS, explicit Direct mode or A/B/C framing.
use crate::{dial_controller, DialController, DialPolicy, Error, Result};
use std::net::SocketAddr;
use tripath_discovery::DialPlan;
use tripath_transport::{unix_now, Credentials, DirectEndpoint, PeerConnection, RoutingMode};

struct EndpointGuard(Option<DirectEndpoint>);
impl Drop for EndpointGuard {
    fn drop(&mut self) {
        if let Some(endpoint) = &self.0 {
            endpoint.close();
        }
    }
}

pub struct DialedPeer {
    endpoint: DirectEndpoint,
    connection: PeerConnection,
    address: SocketAddr,
    sequence: u64,
    attempts: usize,
    rounds: u8,
}
impl DialedPeer {
    pub fn address(&self) -> SocketAddr {
        self.address
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn attempts(&self) -> usize {
        self.attempts
    }
    pub fn rounds(&self) -> u8 {
        self.rounds
    }
    /// Keep the endpoint alive while using its connection. Pass the connection
    /// to the shared coordinator; it has no alternative application transport.
    pub fn into_parts(self) -> (DirectEndpoint, PeerConnection) {
        (self.endpoint, self.connection)
    }
}

/// Dial only the approved intersection of a locally verified location record.
/// This does not perform peer discovery broadcasts, DNS, or automatic consent.
pub async fn connect_plan(
    plan: DialPlan,
    local_address: SocketAddr,
    mode: RoutingMode,
    credentials: &Credentials,
) -> Result<DialedPeer> {
    connect_plan_with_policy(
        plan,
        local_address,
        mode,
        credentials,
        DialPolicy::default(),
    )
    .await
}

/// Retry only the consumed plan's exact approved candidates within a locally
/// authorized budget. No discovery, rekeying, permission renewal or MLS retry.
pub async fn connect_plan_with_policy(
    plan: DialPlan,
    local_address: SocketAddr,
    mode: RoutingMode,
    credentials: &Credentials,
    policy: DialPolicy,
) -> Result<DialedPeer> {
    dial_controller::default_controller()
        .connect_plan(plan, local_address, mode, credentials, policy)
        .await
}

pub(crate) async fn connect_controlled(
    controller: &DialController,
    plan: DialPlan,
    local_address: SocketAddr,
    mode: RoutingMode,
    credentials: &Credentials,
    policy: DialPolicy,
) -> Result<DialedPeer> {
    policy.validate()?;
    check_plan(&plan)?;
    mode.ensure_available()?;
    let authorization = plan.authorization();
    let (_dial_reservation, connection_reservation) = controller.reserve()?;
    tokio::select! {
        biased;
        _ = dial_controller::stopped(controller.subscribe()) => Err(Error::DialStopped),
        _ = authorization.revoked() => Err(tripath_discovery::Error::Revoked.into()),
        result = dial_authorized(controller, &plan, local_address, mode, credentials, policy, connection_reservation) => result,
    }
}

async fn dial_authorized(
    controller: &DialController,
    plan: &DialPlan,
    local_address: SocketAddr,
    mode: RoutingMode,
    credentials: &Credentials,
    policy: DialPolicy,
    connection_reservation: tokio::sync::OwnedSemaphorePermit,
) -> Result<DialedPeer> {
    check_plan(plan)?;
    // DirectEndpoint refuses Privacy mode before any socket is created.
    let deadline = tokio::time::Instant::now() + policy.total_timeout;
    let mut guard = EndpointGuard(Some(DirectEndpoint::bind_with_policy(
        local_address,
        mode,
        credentials,
        plan.peer().clone(),
        policy.connection,
    )?));
    let mut attempts = 0;
    for round in 1..=policy.max_rounds {
        if round > 1 {
            tokio::time::timeout_at(deadline, tokio::time::sleep(policy.backoff(round - 1)))
                .await
                .map_err(|_| Error::DialDeadline)?;
        }
        for address in plan.addresses() {
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::DialDeadline);
            }
            check_plan(plan)?;
            let endpoint = guard.0.as_ref().ok_or(Error::Disconnected)?;
            controller.consume_attempt()?;
            attempts += 1;
            if let Ok(connection) = tokio::time::timeout_at(deadline, endpoint.connect(*address))
                .await
                .map_err(|_| Error::DialDeadline)?
            {
                if tokio::time::Instant::now() >= deadline {
                    connection.close();
                    return Err(Error::DialDeadline);
                }
                if let Err(error) = check_plan(plan) {
                    connection.close();
                    return Err(error);
                }
                let authorization = plan.authorization();
                let stopped = controller.subscribe();
                let connection = connection.bind_local_authorization(async move {
                    let _reservation = connection_reservation;
                    tokio::select! {
                        _ = authorization.revoked() => {},
                        _ = dial_controller::stopped(stopped) => {},
                    }
                })?;
                return Ok(DialedPeer {
                    endpoint: guard.0.take().ok_or(Error::Disconnected)?,
                    connection,
                    address: *address,
                    sequence: plan.sequence(),
                    attempts,
                    rounds: round,
                });
            }
        }
    }
    check_plan(plan)?;
    if tokio::time::Instant::now() >= deadline {
        return Err(Error::DialDeadline);
    }
    Err(Error::Unreachable)
}

fn check_plan(plan: &DialPlan) -> Result<()> {
    if plan.authorization().is_revoked() {
        return Err(tripath_discovery::Error::Revoked.into());
    }
    if !plan.valid_at(unix_now()?) {
        return Err(tripath_discovery::Error::Expired.into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "dial_retry_tests.rs"]
mod retry_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConnectedConversation;
    use std::{
        future::Future,
        net::UdpSocket,
        task::{Context, Poll, Waker},
        time::Duration,
    };
    use tripath_discovery::{DialApproval, PeerDirectory};
    use tripath_identity::{LocalIdentity, PeerAdvertisement, LOCATION_TTL};
    use tripath_messaging::{durable::ReceiveEvent, PendingConversation};
    use tripath_transport::DirectConsent;

    fn mode() -> RoutingMode {
        RoutingMode::Direct(DirectConsent::acknowledge_peer_ip_exposure())
    }
    fn directory(
        id: &LocalIdentity,
        ad: &PeerAdvertisement,
        addresses: &[SocketAddr],
        now: u64,
    ) -> PeerDirectory {
        let mut directory = PeerDirectory::new(4).unwrap();
        directory
            .import(
                &id.locate(ad, addresses, 1, now).unwrap().to_json().unwrap(),
                &id.id(),
                now,
            )
            .unwrap();
        directory
    }
    fn plan(
        directory: &mut PeerDirectory,
        identity: &LocalIdentity,
        addresses: &[SocketAddr],
        now: u64,
    ) -> DialPlan {
        directory
            .plan(
                DialApproval::approve_exact(&identity.id(), addresses).unwrap(),
                now,
            )
            .unwrap()
    }

    #[tokio::test]
    async fn persisted_discovery_rejects_wrong_tls_and_delivers_through_existing_coordinator() {
        let _serial = crate::tests::SERIAL.lock().await;
        let a = LocalIdentity::generate();
        let b = LocalIdentity::generate();
        let blocked_identity = b.id();
        let ap = PendingConversation::new(&a).unwrap();
        let bp = PendingConversation::new(&b).unwrap();
        let ac = Credentials::generate().unwrap();
        let bc = Credentials::generate().unwrap();
        let impostor = Credentials::generate().unwrap();
        let now = unix_now().unwrap();
        let av = a
            .advertise(ac.certificate(), ap.key_package(), now)
            .unwrap()
            .verify(&a.id(), now)
            .unwrap();
        let bad = DirectEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            mode(),
            &impostor,
            av.clone(),
        )
        .unwrap();
        let inbound_controller = std::sync::Arc::new(
            tripath_transport::InboundController::new(tripath_transport::InboundLimits {
                concurrent_handshakes: 1,
                connections: 1,
                ..tripath_transport::InboundLimits::default()
            })
            .unwrap(),
        );
        let good = DirectEndpoint::bind_with_inbound(
            "127.0.0.1:0".parse().unwrap(),
            mode(),
            &bc,
            av,
            tripath_transport::ConnectionPolicy::default(),
            inbound_controller.clone(),
        )
        .unwrap();
        let ad = b
            .advertise(bc.certificate(), bp.key_package(), now)
            .unwrap();
        let addresses = [bad.local_addr().unwrap(), good.local_addr().unwrap()];
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("discovery.db");
        let mut cache = crate::DiscoveryCache::create(
            &cache_path,
            "synthetic discovery test only",
            &a.id(),
            tripath_discovery::persistent::CacheLimits {
                max_entries: 4,
                max_bytes: 65536,
            },
        )
        .await
        .unwrap();
        cache
            .import(
                &b.locate(&ad, &addresses, 1, now)
                    .unwrap()
                    .to_json()
                    .unwrap(),
                &b.id(),
            )
            .await
            .unwrap();
        drop(cache);
        let mut cache =
            crate::DiscoveryCache::open(&cache_path, "synthetic discovery test only", &a.id())
                .await
                .unwrap();
        let approved = cache
            .plan(DialApproval::approve_exact(&b.id(), &addresses).unwrap())
            .await
            .unwrap();
        let controller = DialController::new(crate::DialLimits {
            concurrent_dials: 1,
            connections: 1,
            ..crate::DialLimits::default()
        })
        .unwrap();
        let (dialed, rejected, accepted) = tokio::join!(
            controller.connect_plan(
                approved,
                "127.0.0.1:0".parse().unwrap(),
                mode(),
                &ac,
                DialPolicy::default()
            ),
            bad.accept(),
            good.accept(),
        );
        assert!(rejected.is_err());
        let dialed = dialed.unwrap();
        assert_eq!(dialed.attempts(), 2);
        assert_eq!(dialed.address(), addresses[1]);
        cache
            .record_authenticated_success(&b.id(), dialed.sequence(), dialed.address())
            .await
            .unwrap();
        assert_eq!(
            cache
                .plan(DialApproval::approve_exact(&b.id(), &addresses).unwrap())
                .await
                .unwrap()
                .addresses()[0],
            addresses[1]
        );
        let (_endpoint, connection) = dialed.into_parts();
        let a_path = dir.path().join("a.db");
        let b_path = dir.path().join("b.db");
        let (a, b) = tokio::join!(
            ConnectedConversation::create(
                connection,
                ap,
                &a_path,
                "synthetic discovery test only",
                3600
            ),
            ConnectedConversation::create(
                accepted.unwrap(),
                bp,
                &b_path,
                "synthetic discovery test only",
                3600
            ),
        );
        let (mut a, mut b) = (a.unwrap(), b.unwrap());
        assert_eq!(controller.usage().unwrap().dial_calls, 0);
        assert_eq!(controller.usage().unwrap().reserved_connections, 1);
        assert_eq!(controller.usage().unwrap().attempts_in_window, 2); // Includes rejected TLS pin.
        assert_eq!(inbound_controller.usage().unwrap().handshakes, 0);
        assert_eq!(inbound_controller.usage().unwrap().reserved_connections, 1);
        assert_eq!(inbound_controller.usage().unwrap().requests_in_window, 2);
        let id = a
            .queue_text("discovered, pinned and encrypted")
            .await
            .unwrap();
        a.send_pending().await.unwrap();
        assert_eq!(b.receive().await.unwrap(), ReceiveEvent::TextStored(id));
        assert_eq!(a.receive().await.unwrap(), ReceiveEvent::Acknowledged(id));
        assert_eq!(
            b.history().await.unwrap()[0].text,
            "discovered, pinned and encrypted"
        );
        assert!(a.queued().await.unwrap().is_empty());
        a.queue_text("retain locally after authorization revocation")
            .await
            .unwrap();
        let extra = cache
            .plan(DialApproval::approve_exact(&blocked_identity, &addresses).unwrap())
            .await
            .unwrap();
        assert!(matches!(
            controller
                .connect_plan(
                    extra,
                    "127.0.0.1:0".parse().unwrap(),
                    mode(),
                    &ac,
                    DialPolicy::default()
                )
                .await,
            Err(Error::DialCapacity)
        ));
        cache.block(&blocked_identity).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(3), a.receive())
            .await
            .unwrap()
            .is_err());
        assert!(tokio::time::timeout(Duration::from_secs(3), b.receive())
            .await
            .unwrap()
            .is_err());
        assert_eq!(a.queued().await.unwrap().len(), 1);
        assert_eq!(b.history().await.unwrap().len(), 1);
        tokio::time::timeout(Duration::from_secs(2), async {
            while controller.usage().unwrap().reserved_connections != 0
                || inbound_controller.usage().unwrap().reserved_connections != 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn privacy_and_expired_plans_refuse_before_needing_a_socket_runtime() {
        let b = LocalIdentity::generate();
        let bc = Credentials::generate().unwrap();
        let bp = PendingConversation::new(&b).unwrap();
        let now = unix_now().unwrap();
        let ad = b
            .advertise(bc.certificate(), bp.key_package(), now - LOCATION_TTL - 1)
            .unwrap();
        let addresses = ["127.0.0.1:4000".parse().unwrap()];
        let mut current = directory(&b, &ad, &addresses, now);
        let mut old = directory(&b, &ad, &addresses, now - LOCATION_TTL - 1);
        let privacy_plan = plan(&mut current, &b, &addresses, now);
        let expired_plan = plan(&mut old, &b, &addresses, now - LOCATION_TTL - 1);
        // Deliberately no Tokio runtime: a socket creation would panic.
        let mut context = Context::from_waker(Waker::noop());
        let mut privacy = Box::pin(connect_plan(
            privacy_plan,
            "127.0.0.1:0".parse().unwrap(),
            RoutingMode::default(),
            &bc,
        ));
        match privacy.as_mut().poll(&mut context) {
            Poll::Ready(Err(Error::Transport(error))) => {
                assert!(error.to_string().contains("privacy routing unavailable"))
            }
            _ => panic!("privacy must refuse before networking"),
        }
        let mut expired = Box::pin(connect_plan(
            expired_plan,
            "127.0.0.1:0".parse().unwrap(),
            mode(),
            &bc,
        ));
        assert!(matches!(
            expired.as_mut().poll(&mut context),
            Poll::Ready(Err(Error::Discovery(tripath_discovery::Error::Expired)))
        ));
    }

    #[tokio::test]
    async fn cancelling_a_discovered_dial_releases_socket_after_quic_drain() {
        let _serial = crate::tests::SERIAL.lock().await;
        let b = LocalIdentity::generate();
        let bc = Credentials::generate().unwrap();
        let bp = PendingConversation::new(&b).unwrap();
        let now = unix_now().unwrap();
        let ad = b
            .advertise(bc.certificate(), bp.key_package(), now)
            .unwrap();
        // Real nonresponsive UDP peer, not a mocked transport.
        let target = UdpSocket::bind("127.0.0.1:0").unwrap();
        target.set_nonblocking(true).unwrap();
        let next = UdpSocket::bind("127.0.0.1:0").unwrap();
        next.set_nonblocking(true).unwrap();
        let addresses = [target.local_addr().unwrap(), next.local_addr().unwrap()];
        let mut directory = directory(&b, &ad, &addresses, now);
        let reserved = UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = reserved.local_addr().unwrap();
        drop(reserved);
        {
            let mut future = Box::pin(connect_plan(
                plan(&mut directory, &b, &addresses, now),
                local,
                mode(),
                &bc,
            ));
            tokio::select! {
                _ = &mut future => panic!("silent UDP peer unexpectedly authenticated"),
                _ = tokio::time::sleep(Duration::from_millis(100)) => {},
            }
            assert!(target.recv_from(&mut [0u8; 2048]).is_ok());
        }
        // Closing terminates application use immediately, but Quinn retains
        // the UDP socket during QUIC drain. This is an observation deadline,
        // not a claimed two-second OS socket-release guarantee.
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Ok(socket) = UdpSocket::bind(local) {
                    drop(socket);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            next.recv_from(&mut [0u8; 2048]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn a_signed_but_unapproved_destination_receives_no_probe() {
        let _serial = crate::tests::SERIAL.lock().await;
        let a = LocalIdentity::generate();
        let b = LocalIdentity::generate();
        let ac = Credentials::generate().unwrap();
        let bc = Credentials::generate().unwrap();
        let ap = PendingConversation::new(&a).unwrap();
        let bp = PendingConversation::new(&b).unwrap();
        let now = unix_now().unwrap();
        let av = a
            .advertise(ac.certificate(), ap.key_package(), now)
            .unwrap()
            .verify(&a.id(), now)
            .unwrap();
        let endpoint =
            DirectEndpoint::bind("127.0.0.1:0".parse().unwrap(), mode(), &bc, av).unwrap();
        let unapproved = UdpSocket::bind("127.0.0.1:0").unwrap();
        unapproved.set_nonblocking(true).unwrap();
        let addresses = [
            unapproved.local_addr().unwrap(),
            endpoint.local_addr().unwrap(),
        ];
        let ad = b
            .advertise(bc.certificate(), bp.key_package(), now)
            .unwrap();
        let mut directory = directory(&b, &ad, &addresses, now);
        let approved = plan(&mut directory, &b, &addresses[1..], now);
        let (connected, accepted) = tokio::join!(
            connect_plan(approved, "127.0.0.1:0".parse().unwrap(), mode(), &ac),
            endpoint.accept()
        );
        assert!(accepted.is_ok());
        let connected = connected.unwrap();
        assert_eq!(connected.attempts(), 1);
        assert_eq!(connected.address(), addresses[1]);
        assert_eq!(
            unapproved.recv_from(&mut [0u8; 2048]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
