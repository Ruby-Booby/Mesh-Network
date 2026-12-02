//! Experimental native direct transport. No listener is started by the desktop app.
mod inbound;
mod policy;
pub use inbound::{InboundController, InboundLimits, InboundUsage};
pub use policy::ConnectionPolicy;
use quinn::{
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
    Endpoint,
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::{
    future::Future,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::timeout;
use tripath_identity::VerifiedPeer;
use tripath_scheduler::{Receiver, Scheduler, Track, FRAME_BYTES};

const ALPN: &[u8] = b"tripath-lab/1";
const OPERATION_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
#[error("transport rejected operation: {0}")]
pub struct Error(&'static str);

/// Callers must obtain actual local/operator consent before constructing this.
/// A remote message must never grant this permission.
pub struct DirectConsent(());
impl DirectConsent {
    pub fn acknowledge_peer_ip_exposure() -> Self {
        Self(())
    }
}

#[derive(Default)]
pub enum RoutingMode {
    #[default]
    Privacy,
    Direct(DirectConsent),
}
impl RoutingMode {
    /// Fail before allocating networking resources if no implementation exists
    /// for the requested mode. Never fall back from Privacy to Direct.
    pub fn ensure_available(&self) -> Result<(), Error> {
        if !matches!(self, Self::Direct(_)) {
            return Err(Error(
                "privacy routing unavailable; direct mode requires explicit consent",
            ));
        }
        Ok(())
    }
}

/// Ephemeral certificate key. Never written to disk or exposed through the API.
pub struct Credentials {
    certificate: CertificateDer<'static>,
    private_key: PrivatePkcs8KeyDer<'static>,
}
impl Credentials {
    pub fn generate() -> Result<Self, Error> {
        let generated = rcgen::generate_simple_self_signed(vec!["tripath.invalid".into()])
            .map_err(|_| Error("certificate generation"))?;
        Ok(Self {
            certificate: generated.cert.der().clone(),
            private_key: PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()),
        })
    }
    pub fn certificate(&self) -> &[u8] {
        self.certificate.as_ref()
    }
}

/// One trusted peer per experimental endpoint. Not a public relay or discovery node.
pub struct DirectEndpoint {
    endpoint: Endpoint,
    peer: VerifiedPeer,
    handshake_timeout: Duration,
    inbound: Arc<InboundController>,
}

pub struct PeerConnection {
    connection: quinn::Connection,
    peer: VerifiedPeer,
    scheduler: Scheduler,
    receiver: Receiver,
    expiry_guard: tokio::task::JoinHandle<()>,
    authorization_guard: Option<tokio::task::JoinHandle<()>>,
    inbound_guard: Option<tokio::task::JoinHandle<()>>,
}

pub struct Received {
    pub track: Track,
    pub sequence: u64,
    pub ciphertext: Vec<u8>,
}

impl Drop for PeerConnection {
    fn drop(&mut self) {
        if let Some(guard) = &self.inbound_guard {
            guard.abort();
        }
        if let Some(guard) = &self.authorization_guard {
            guard.abort();
        }
        self.expiry_guard.abort();
        self.connection.close(0u8.into(), b"local shutdown");
    }
}

pub fn unix_now() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error("local clock"))
}

fn fresh(peer: &VerifiedPeer) -> Result<(), Error> {
    if !peer.valid_at(unix_now()?) {
        return Err(Error("peer advertisement expired"));
    }
    Ok(())
}

impl DirectEndpoint {
    pub fn bind(
        address: SocketAddr,
        mode: RoutingMode,
        credentials: &Credentials,
        peer: VerifiedPeer,
    ) -> Result<Self, Error> {
        Self::bind_with_policy(
            address,
            mode,
            credentials,
            peer,
            ConnectionPolicy::default(),
        )
    }

    pub fn bind_with_policy(
        address: SocketAddr,
        mode: RoutingMode,
        credentials: &Credentials,
        peer: VerifiedPeer,
        policy: ConnectionPolicy,
    ) -> Result<Self, Error> {
        Self::bind_with_inbound(
            address,
            mode,
            credentials,
            peer,
            policy,
            inbound::default_controller(),
        )
    }

    /// Share this controller across listeners owned by the same trusted host.
    /// The endpoint retains it; use shutdown to stop all of its incoming links.
    pub fn bind_with_inbound(
        address: SocketAddr,
        mode: RoutingMode,
        credentials: &Credentials,
        peer: VerifiedPeer,
        policy: ConnectionPolicy,
        inbound: Arc<InboundController>,
    ) -> Result<Self, Error> {
        mode.ensure_available()?;
        policy.validate()?;
        inbound.ensure_running()?;
        fresh(&peer)?;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(peer.certificate().to_vec()))
            .map_err(|_| Error("peer certificate"))?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            provider.clone(),
        )
        .build()
        .map_err(|_| Error("client certificate verifier"))?;
        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| Error("TLS version"))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![credentials.certificate.clone()],
                credentials.private_key.clone_key().into(),
            )
            .map_err(|_| Error("server certificate"))?;
        server_tls.alpn_protocols = vec![ALPN.to_vec()];
        server_tls.max_early_data_size = 0;
        let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| Error("TLS version"))?
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![credentials.certificate.clone()],
                credentials.private_key.clone_key().into(),
            )
            .map_err(|_| Error("client certificate"))?;
        client_tls.alpn_protocols = vec![ALPN.to_vec()];
        client_tls.enable_early_data = false;
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_concurrent_bidi_streams(0u8.into())
            .max_concurrent_uni_streams(3u8.into())
            .stream_receive_window(((FRAME_BYTES + 1) as u32).into())
            .receive_window(((4 * FRAME_BYTES) as u32).into())
            .send_window((4 * FRAME_BYTES) as u64)
            .datagram_receive_buffer_size(None)
            .keep_alive_interval(policy.keep_alive_interval)
            .max_idle_timeout(Some(
                policy
                    .idle_timeout
                    .try_into()
                    .map_err(|_| Error("idle timeout"))?,
            ));
        let transport = Arc::new(transport);
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(server_tls).map_err(|_| Error("QUIC server TLS"))?,
        ));
        server.transport_config(transport.clone());
        server
            .max_incoming(8)
            .incoming_buffer_size(64 * 1024)
            .incoming_buffer_size_total(512 * 1024);
        let mut client = quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(client_tls).map_err(|_| Error("QUIC client TLS"))?,
        ));
        client.transport_config(transport);
        let mut endpoint = Endpoint::server(server, address).map_err(|_| Error("socket bind"))?;
        endpoint.set_default_client_config(client);
        Ok(Self {
            endpoint,
            peer,
            handshake_timeout: policy.handshake_timeout,
            inbound,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        self.endpoint
            .local_addr()
            .map_err(|_| Error("socket address"))
    }

    pub async fn connect(&self, address: SocketAddr) -> Result<PeerConnection, Error> {
        fresh(&self.peer)?;
        let connecting = self
            .endpoint
            .connect(address, "tripath.invalid")
            .map_err(|_| Error("connection start"))?;
        let connection = timeout(self.handshake_timeout, connecting)
            .await
            .map_err(|_| Error("handshake timeout"))?
            .map_err(|_| Error("authenticated handshake"))?;
        self.authenticate(connection)
    }

    pub async fn accept(&self) -> Result<PeerConnection, Error> {
        fresh(&self.peer)?;
        self.inbound.ensure_running()?;
        // One deadline includes waiting, Retry, and TLS; arrivals cannot renew it.
        tokio::select! {
            biased;
            _ = inbound::stopped(self.inbound.subscribe()) => Err(Error("inbound controller stopped")),
            result = timeout(self.handshake_timeout, async {
                loop {
                    let incoming = self.endpoint.accept().await.ok_or(Error("endpoint closed"))?;
                    if let Err(error) = self.inbound.consume_request() {
                        reject_incoming(incoming);
                        return Err(error);
                    }
                    if !incoming.remote_address_validated() {
                        if let Err(error) = incoming.retry() {
                            error.into_incoming().ignore();
                            return Err(Error("address validation retry"));
                        }
                        continue;
                    }
                    let (handshake, reservation) = match self.inbound.reserve() {
                        Ok(permits) => permits,
                        Err(error) => {
                            reject_incoming(incoming);
                            return Err(error);
                        }
                    };
                    let connection = incoming.await.map_err(|_| Error("authenticated handshake"))?;
                    let mut connection = self.authenticate(connection)?;
                    self.inbound.ensure_running()?;
                    let stopped = self.inbound.subscribe();
                    connection.inbound_guard = Some(lifetime_guard(
                        connection.connection.clone(),
                        async move {
                            let _reservation = reservation;
                            inbound::stopped(stopped).await;
                        },
                        b"inbound controller stopped",
                    ));
                    drop(handshake);
                    return Ok(connection);
                }
            }) => result.map_err(|_| Error("handshake timeout"))?,
        }
    }

    fn authenticate(&self, connection: quinn::Connection) -> Result<PeerConnection, Error> {
        let identity = connection
            .peer_identity()
            .ok_or(Error("missing peer certificate"))?;
        let certificates = identity
            .downcast::<Vec<CertificateDer<'static>>>()
            .map_err(|_| Error("peer certificate type"))?;
        if certificates.len() != 1
            || certificates[0].as_ref() != self.peer.certificate()
            || fresh(&self.peer).is_err()
        {
            connection.close(1u8.into(), b"peer authentication failed");
            return Err(Error("certificate pin mismatch or expiry"));
        }
        // Incoming keepalive can also keep a connection alive, so this guard
        // applies even if our local keepalive setting is disabled.
        let remaining = self.peer.expires_at().saturating_sub(unix_now()?);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(remaining);
        let guarded = connection.clone();
        let peer = self.peer.clone();
        let expiry_guard = tokio::spawn(async move {
            loop {
                if fresh(&peer).is_err() || tokio::time::Instant::now() >= deadline {
                    guarded.close(1u8.into(), b"peer authorization expired");
                    return;
                }
                let next = (tokio::time::Instant::now() + Duration::from_secs(1)).min(deadline);
                tokio::select! {
                    _ = guarded.closed() => return,
                    _ = tokio::time::sleep_until(next) => {},
                }
            }
        });
        Ok(PeerConnection {
            connection,
            peer: self.peer.clone(),
            scheduler: Scheduler::default(),
            receiver: Receiver::default(),
            expiry_guard,
            authorization_guard: None,
            inbound_guard: None,
        })
    }

    pub fn close(&self) {
        self.endpoint.close(0u8.into(), b"local shutdown");
    }
}

impl PeerConnection {
    /// Bind one trusted host authorization lifetime. Completion, cancellation
    /// or panic of its owned watcher closes the link. This is not a peer command
    /// or a replacement for TLS/MLS identity checks; it cannot be rebound.
    pub fn bind_local_authorization(
        mut self,
        revoked: impl Future<Output = ()> + Send + 'static,
    ) -> Result<Self, Error> {
        if self.authorization_guard.is_some() {
            return Err(Error("local authorization already bound"));
        }
        self.authorization_guard = Some(lifetime_guard(
            self.connection.clone(),
            revoked,
            b"local authorization revoked",
        ));
        Ok(self)
    }

    /// Identity and key package authenticated by this connection's pinned TLS
    /// certificate. The caller must still have verified the identity out of band.
    pub fn verified_peer(&self) -> &VerifiedPeer {
        &self.peer
    }

    pub fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    pub fn set_track_enabled(&mut self, track: Track, enabled: bool) {
        self.scheduler.set_enabled(track, enabled);
    }

    pub async fn send_ciphertext(&mut self, ciphertext: &[u8]) -> Result<(), Error> {
        fresh(&self.peer)?;
        let frame = self
            .scheduler
            .frame(ciphertext)
            .map_err(|_| Error("frame or tracks unavailable"))?;
        let result = timeout(OPERATION_TIMEOUT, async {
            let mut stream = self
                .connection
                .open_uni()
                .await
                .map_err(|_| Error("stream open"))?;
            stream
                .write_all(&frame)
                .await
                .map_err(|_| Error("stream write"))?;
            stream.finish().map_err(|_| Error("stream finish"))?;
            Ok(())
        })
        .await
        .map_err(|_| Error("send timeout"))
        .and_then(|v| v);
        if result.is_err() {
            self.connection.close(1u8.into(), b"send failed");
        }
        result
    }

    pub async fn receive(&mut self) -> Result<Received, Error> {
        fresh(&self.peer)?;
        // Waiting for a message is normal. QUIC enforces its separate idle
        // deadline; once a stream exists, an incomplete frame has only 5 seconds.
        let mut stream = self
            .connection
            .accept_uni()
            .await
            .map_err(|_| Error("stream accept"))?;
        let result = timeout(OPERATION_TIMEOUT, async {
            let bytes = stream
                .read_to_end(FRAME_BYTES)
                .await
                .map_err(|_| Error("frame length or stream read"))?;
            fresh(&self.peer)?;
            let frame = self
                .receiver
                .decode(&bytes)
                .map_err(|_| Error("frame format or replay"))?;
            Ok(Received {
                track: frame.track,
                sequence: frame.sequence,
                ciphertext: frame.payload.to_vec(),
            })
        })
        .await
        .map_err(|_| Error("receive timeout"))
        .and_then(|v| v);
        if result.is_err() {
            self.connection.close(1u8.into(), b"receive failed");
        }
        result
    }

    pub fn close(&self) {
        self.connection.close(0u8.into(), b"local shutdown");
    }
}

// The close guard also runs when the watcher is aborted or panics. Resource
// permits captured by `revoked` are released even if the task was never polled.
fn lifetime_guard(
    connection: quinn::Connection,
    revoked: impl Future<Output = ()> + Send + 'static,
    reason: &'static [u8],
) -> tokio::task::JoinHandle<()> {
    struct CloseOnDrop(quinn::Connection, &'static [u8]);
    impl Drop for CloseOnDrop {
        fn drop(&mut self) {
            self.0.close(1u8.into(), self.1);
        }
    }
    let guard = CloseOnDrop(connection, reason);
    tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = revoked => {},
            _ = guard.0.closed() => {},
        }
        drop(guard);
    })
}

// Avoid replying to unvalidated sources under overload. Validated clients get
// a standard refusal so compliant clients stop retransmitting abandoned Initials.
fn reject_incoming(incoming: quinn::Incoming) {
    if incoming.remote_address_validated() {
        incoming.refuse();
    } else {
        incoming.ignore();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tripath_identity::LocalIdentity;

    async fn pair() -> (
        DirectEndpoint,
        DirectEndpoint,
        PeerConnection,
        PeerConnection,
    ) {
        pair_with_policy(
            ConnectionPolicy::default(),
            ConnectionPolicy::default(),
            None,
        )
        .await
    }

    async fn pair_with_policy(
        local: ConnectionPolicy,
        remote: ConnectionPolicy,
        peer_lifetime: Option<u64>,
    ) -> (
        DirectEndpoint,
        DirectEndpoint,
        PeerConnection,
        PeerConnection,
    ) {
        let alice = LocalIdentity::generate();
        let bob = LocalIdentity::generate();
        let atls = Credentials::generate().unwrap();
        let btls = Credentials::generate().unwrap();
        let now = unix_now().unwrap();
        // The transport intentionally treats MLS bytes as opaque. Real MLS is
        // exercised in tests/peer.rs; this test attacks transport framing only.
        let av = alice
            .advertise(atls.certificate(), b"opaque", now)
            .unwrap()
            .verify(&alice.id(), now)
            .unwrap();
        let bv = bob
            .advertise(
                btls.certificate(),
                b"opaque",
                peer_lifetime.map_or(now, |seconds| {
                    now - tripath_identity::PEER_ADVERTISEMENT_TTL + seconds
                }),
            )
            .unwrap()
            .verify(&bob.id(), now)
            .unwrap();
        let mode = || RoutingMode::Direct(DirectConsent::acknowledge_peer_ip_exposure());
        let a = DirectEndpoint::bind_with_policy(
            "127.0.0.1:0".parse().unwrap(),
            mode(),
            &atls,
            bv,
            local,
        )
        .unwrap();
        let b = DirectEndpoint::bind_with_policy(
            "127.0.0.1:0".parse().unwrap(),
            mode(),
            &btls,
            av,
            remote,
        )
        .unwrap();
        let (outbound, inbound) = tokio::join!(a.connect(b.local_addr().unwrap()), b.accept());
        (a, b, outbound.unwrap(), inbound.unwrap())
    }

    async fn raw(connection: &PeerConnection, bytes: &[u8]) {
        let mut stream = connection.connection.open_uni().await.unwrap();
        let _ = stream.write_all(bytes).await;
        let _ = stream.finish();
    }

    #[tokio::test]
    async fn malicious_peer_cannot_send_oversized_or_short_frames() {
        for size in [FRAME_BYTES + 1, 16] {
            let (a, b, outbound, mut inbound) = pair().await;
            raw(&outbound, &vec![0; size]).await;
            assert!(inbound.receive().await.is_err());
            assert!(inbound.connection.close_reason().is_some());
            a.close();
            b.close();
        }
    }

    #[tokio::test]
    async fn replayed_transport_frame_closes_connection() {
        let (a, b, outbound, mut inbound) = pair().await;
        let frame = Scheduler::default().frame(b"opaque ciphertext").unwrap();
        raw(&outbound, &frame).await;
        assert!(inbound.receive().await.is_ok());
        raw(&outbound, &frame).await;
        assert!(inbound.receive().await.is_err());
        a.close();
        b.close();
    }

    #[tokio::test]
    async fn stalled_frame_is_bounded_after_stream_start() {
        let (a, b, outbound, mut inbound) = pair().await;
        let mut stream = outbound.connection.open_uni().await.unwrap();
        stream.write_all(b"incomplete").await.unwrap();
        assert!(inbound.receive().await.is_err());
        assert!(inbound.connection.close_reason().is_some());
        drop(stream);
        a.close();
        b.close();
    }

    #[test]
    fn invalid_connection_policies_refuse_before_socket_runtime() {
        let default = ConnectionPolicy::default();
        assert!(default.keep_alive_interval.is_none());
        let identity = LocalIdentity::generate();
        let credentials = Credentials::generate().unwrap();
        let now = unix_now().unwrap();
        let peer = identity
            .advertise(credentials.certificate(), b"opaque", now)
            .unwrap()
            .verify(&identity.id(), now)
            .unwrap();
        for invalid in [
            ConnectionPolicy {
                handshake_timeout: Duration::ZERO,
                ..default
            },
            ConnectionPolicy {
                handshake_timeout: Duration::from_secs(61),
                ..default
            },
            ConnectionPolicy {
                idle_timeout: Duration::ZERO,
                ..default
            },
            ConnectionPolicy {
                idle_timeout: Duration::MAX,
                ..default
            },
            ConnectionPolicy {
                keep_alive_interval: Some(Duration::ZERO),
                ..default
            },
            ConnectionPolicy {
                keep_alive_interval: Some(default.idle_timeout),
                ..default
            },
        ] {
            assert!(DirectEndpoint::bind_with_policy(
                "127.0.0.1:0".parse().unwrap(),
                RoutingMode::Direct(DirectConsent::acknowledge_peer_ip_exposure()),
                &credentials,
                peer.clone(),
                invalid
            )
            .is_err());
        }
    }

    #[tokio::test]
    async fn optional_keepalive_preserves_idle_link_without_application_messages() {
        let policy = ConnectionPolicy {
            idle_timeout: Duration::from_secs(2),
            keep_alive_interval: Some(Duration::from_millis(250)),
            ..ConnectionPolicy::default()
        };
        let remote = ConnectionPolicy {
            keep_alive_interval: None,
            ..policy
        };
        let (_a, _b, mut outbound, mut inbound) = pair_with_policy(policy, remote, None).await;
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert!(!outbound.is_closed());
        assert!(!inbound.is_closed());
        assert!(timeout(Duration::from_millis(100), inbound.receive())
            .await
            .is_err());
        outbound
            .send_ciphertext(b"opaque ciphertext after idle")
            .await
            .unwrap();
        assert_eq!(
            inbound.receive().await.unwrap().ciphertext,
            b"opaque ciphertext after idle"
        );
        let guard = outbound.expiry_guard.abort_handle();
        drop(outbound);
        timeout(Duration::from_secs(2), async {
            while !guard.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        timeout(Duration::from_secs(2), inbound.connection.closed())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn finite_idle_timeout_closes_silent_peers_without_keepalive() {
        let policy = ConnectionPolicy {
            idle_timeout: Duration::from_secs(1),
            ..ConnectionPolicy::default()
        };
        let (_a, _b, outbound, inbound) = pair_with_policy(policy, policy, None).await;
        timeout(Duration::from_secs(5), outbound.connection.closed())
            .await
            .unwrap();
        timeout(Duration::from_secs(5), inbound.connection.closed())
            .await
            .unwrap();
        assert!(outbound.is_closed());
        assert!(inbound.is_closed());
    }

    #[tokio::test]
    async fn keepalive_cannot_extend_signed_peer_authorization() {
        let policy = ConnectionPolicy {
            idle_timeout: Duration::from_secs(20),
            keep_alive_interval: Some(Duration::from_millis(250)),
            ..ConnectionPolicy::default()
        };
        let (_a, _b, outbound, mut inbound) = pair_with_policy(policy, policy, Some(3)).await;
        let reason = timeout(Duration::from_secs(6), outbound.connection.closed())
            .await
            .unwrap();
        assert!(matches!(reason, quinn::ConnectionError::LocallyClosed));
        assert!(timeout(Duration::from_secs(2), inbound.receive())
            .await
            .unwrap()
            .is_err());
        assert!(outbound.peer.expires_at() <= unix_now().unwrap());
    }

    #[tokio::test]
    async fn authorization_watcher_revocation_abort_and_panic_fail_closed() {
        for event in 0..3 {
            let (_a, _b, outbound, mut inbound) = pair().await;
            let (revoke, revoked) = tokio::sync::oneshot::channel();
            let outbound = outbound
                .bind_local_authorization(async move {
                    let _ = revoked.await;
                    assert!(event != 2, "synthetic authorization watcher panic");
                })
                .unwrap();
            match event {
                0 | 2 => {
                    revoke.send(()).unwrap();
                }
                _ => outbound.authorization_guard.as_ref().unwrap().abort(),
            }
            assert!(timeout(Duration::from_secs(2), inbound.receive())
                .await
                .unwrap()
                .is_err());
            assert!(outbound.is_closed());
        }
    }

    #[tokio::test]
    async fn local_authorization_cannot_be_replaced() {
        let (_a, _b, outbound, mut inbound) = pair().await;
        let outbound = outbound
            .bind_local_authorization(std::future::pending())
            .unwrap();
        assert!(outbound
            .bind_local_authorization(std::future::pending())
            .is_err());
        assert!(timeout(Duration::from_secs(2), inbound.receive())
            .await
            .unwrap()
            .is_err());
    }
}
