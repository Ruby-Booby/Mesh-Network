//! Experimental native direct transport. No listener is started by the desktop app.
use quinn::{
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
    Endpoint,
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::{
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
}

pub struct PeerConnection {
    connection: quinn::Connection,
    peer: VerifiedPeer,
    scheduler: Scheduler,
    receiver: Receiver,
}

pub struct Received {
    pub track: Track,
    pub sequence: u64,
    pub ciphertext: Vec<u8>,
}

impl Drop for PeerConnection {
    fn drop(&mut self) {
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
        if !matches!(mode, RoutingMode::Direct(_)) {
            return Err(Error(
                "privacy routing unavailable; direct mode requires explicit consent",
            ));
        }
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
            .max_idle_timeout(Some(
                Duration::from_secs(30)
                    .try_into()
                    .map_err(|_| Error("idle timeout"))?,
            ));
        let transport = Arc::new(transport);
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(server_tls).map_err(|_| Error("QUIC server TLS"))?,
        ));
        server.transport_config(transport.clone());
        server.max_incoming(8);
        let mut client = quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(client_tls).map_err(|_| Error("QUIC client TLS"))?,
        ));
        client.transport_config(transport);
        let mut endpoint = Endpoint::server(server, address).map_err(|_| Error("socket bind"))?;
        endpoint.set_default_client_config(client);
        Ok(Self { endpoint, peer })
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
        let connection = timeout(OPERATION_TIMEOUT, connecting)
            .await
            .map_err(|_| Error("handshake timeout"))?
            .map_err(|_| Error("authenticated handshake"))?;
        self.authenticate(connection)
    }

    pub async fn accept(&self) -> Result<PeerConnection, Error> {
        fresh(&self.peer)?;
        let connection = timeout(OPERATION_TIMEOUT, async {
            let incoming = self
                .endpoint
                .accept()
                .await
                .ok_or(Error("endpoint closed"))?;
            incoming.await.map_err(|_| Error("authenticated handshake"))
        })
        .await
        .map_err(|_| Error("handshake timeout"))??;
        self.authenticate(connection)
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
        Ok(PeerConnection {
            connection,
            peer: self.peer.clone(),
            scheduler: Scheduler::default(),
            receiver: Receiver::default(),
        })
    }

    pub fn close(&self) {
        self.endpoint.close(0u8.into(), b"local shutdown");
    }
}

impl PeerConnection {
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
            .advertise(btls.certificate(), b"opaque", now)
            .unwrap()
            .verify(&bob.id(), now)
            .unwrap();
        let mode = || RoutingMode::Direct(DirectConsent::acknowledge_peer_ip_exposure());
        let a = DirectEndpoint::bind("127.0.0.1:0".parse().unwrap(), mode(), &atls, bv).unwrap();
        let b = DirectEndpoint::bind("127.0.0.1:0".parse().unwrap(), mode(), &btls, av).unwrap();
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
}
