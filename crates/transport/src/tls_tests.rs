use super::*;
use crate::{ConnectionPolicy, DirectConsent, DirectEndpoint, InboundController, RoutingMode};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use std::{io::Cursor, time::Duration};
use tripath_identity::LocalIdentity;

fn fixture() -> (Credentials, VerifiedPeer) {
    let identity = LocalIdentity::generate();
    let credentials = Credentials::generate().unwrap();
    let now = crate::unix_now().unwrap();
    // Only the transport is under test here; peer.rs uses real MLS packages.
    let peer = identity
        .advertise(credentials.certificate(), b"opaque TLS test fixture", now)
        .unwrap()
        .verify(&identity.id(), now)
        .unwrap();
    (credentials, peer)
}

fn transfer(from: &mut rustls::Connection, to: &mut rustls::Connection) {
    let mut bytes = Vec::new();
    from.write_tls(&mut bytes).unwrap();
    if !bytes.is_empty() {
        to.read_tls(&mut Cursor::new(bytes)).unwrap();
        to.process_new_packets().unwrap();
    }
}

#[test]
fn actual_tls_negotiates_hybrid_aes256_and_never_resumes() {
    let (atls, av) = fixture();
    let (btls, bv) = fixture();
    let (_, client) = configs(&atls, &bv).unwrap();
    let (server, _) = configs(&btls, &av).unwrap();
    assert!(!client.enable_early_data);
    assert_eq!(server.max_early_data_size, 0);
    assert_eq!(server.send_tls13_tickets, 0);
    let (client, server) = (Arc::new(client), Arc::new(server));
    // Reuse configurations to exercise the usual ticket/session-cache boundary.
    for _ in 0..3 {
        let mut c = rustls::Connection::Client(
            rustls::ClientConnection::new(client.clone(), "tripath.invalid".try_into().unwrap())
                .unwrap(),
        );
        let mut s =
            rustls::Connection::Server(rustls::ServerConnection::new(server.clone()).unwrap());
        for _ in 0..16 {
            transfer(&mut c, &mut s);
            transfer(&mut s, &mut c);
            if !c.is_handshaking() && !s.is_handshaking() && !c.wants_write() && !s.wants_write() {
                break;
            }
        }
        for connection in [&c, &s] {
            assert!(!connection.is_handshaking());
            assert_eq!(
                connection.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(
                connection.handshake_kind(),
                Some(rustls::HandshakeKind::Full)
            );
            assert_eq!(
                connection.negotiated_key_exchange_group().unwrap().name(),
                rustls::NamedGroup::X25519MLKEM768
            );
            assert_eq!(
                connection.negotiated_cipher_suite().unwrap().suite(),
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
            );
            assert_eq!(connection.alpn_protocol(), Some(ALPN));
            assert_eq!(connection.peer_certificates().unwrap().len(), 1);
        }
        assert_eq!(
            c.peer_certificates().unwrap()[0].as_ref(),
            btls.certificate()
        );
        assert_eq!(
            s.peer_certificates().unwrap()[0].as_ref(),
            atls.certificate()
        );
    }
    assert_eq!(
        initial_suite().unwrap().suite.common.suite,
        rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
    );
}

// Deliberately incompatible peer configurations exist only in tests. Use valid
// identities/certificates and identical ALPN so failures test crypto policy.
fn incompatible_endpoint(
    credentials: &Credentials,
    peer: &VerifiedPeer,
    classical: bool,
) -> quinn::Endpoint {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = if classical {
        vec![aws_lc_rs::kx_group::X25519]
    } else {
        vec![aws_lc_rs::kx_group::X25519MLKEM768]
    };
    provider.cipher_suites = if classical {
        vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384]
    } else {
        vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256]
    };
    let provider = Arc::new(provider);
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(peer.certificate().to_vec()))
        .unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots.clone()),
        provider.clone(),
    )
    .build()
    .unwrap();
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![credentials.certificate.clone()],
            credentials.private_key.clone_key().into(),
        )
        .unwrap();
    server.alpn_protocols = vec![ALPN.to_vec()];
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![credentials.certificate.clone()],
            credentials.private_key.clone_key().into(),
        )
        .unwrap();
    client.alpn_protocols = vec![ALPN.to_vec()];
    let server = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::with_initial(Arc::new(server), initial_suite().unwrap()).unwrap(),
    ));
    let client = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::with_initial(Arc::new(client), initial_suite().unwrap()).unwrap(),
    ));
    let mut endpoint = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client);
    endpoint
}

async fn refuses_incompatible_peer(classical: bool) {
    // Positive control: the test-only profile and its certificates really can
    // complete QUIC together. A broken fixture must not masquerade as a policy
    // rejection when paired with the production profile below.
    let (atls, av) = fixture();
    let (btls, bv) = fixture();
    let a = incompatible_endpoint(&atls, &bv, classical);
    let b = incompatible_endpoint(&btls, &av, classical);
    let (outbound, inbound) = tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(
            a.connect(b.local_addr().unwrap(), "tripath.invalid")
                .unwrap(),
            async { b.accept().await.unwrap().await },
        )
    })
    .await
    .unwrap();
    let (outbound, inbound) = (outbound.unwrap(), inbound.unwrap());
    assert!(outbound.close_reason().is_none());
    assert!(inbound.close_reason().is_none());
    a.close(0u8.into(), b"test complete");
    b.close(0u8.into(), b"test complete");

    for secure_is_client in [true, false] {
        let (atls, av) = fixture();
        let (btls, bv) = fixture();
        let controller = Arc::new(InboundController::default());
        let secure = DirectEndpoint::bind_with_inbound(
            "127.0.0.1:0".parse().unwrap(),
            RoutingMode::Direct(DirectConsent::acknowledge_peer_ip_exposure()),
            &atls,
            bv,
            ConnectionPolicy::default(),
            controller.clone(),
        )
        .unwrap();
        let incompatible = incompatible_endpoint(&btls, &av, classical);
        tokio::time::timeout(Duration::from_secs(6), async {
            if secure_is_client {
                let (secured, legacy) =
                    tokio::join!(secure.connect(incompatible.local_addr().unwrap()), async {
                        incompatible.accept().await.unwrap().await
                    },);
                assert!(secured.is_err());
                assert!(legacy.is_err());
            } else {
                let (secured, legacy) = tokio::join!(
                    secure.accept(),
                    incompatible
                        .connect(secure.local_addr().unwrap(), "tripath.invalid")
                        .unwrap(),
                );
                assert!(secured.is_err());
                assert!(legacy.is_err());
            }
        })
        .await
        .unwrap();
        assert_eq!(controller.usage().unwrap().reserved_connections, 0);
        assert_eq!(controller.usage().unwrap().handshakes, 0);
        secure.close();
        incompatible.close(0u8.into(), b"test complete");
    }
}

#[tokio::test]
async fn classical_only_key_exchange_is_rejected_in_both_quic_directions() {
    refuses_incompatible_peer(true).await;
}

#[tokio::test]
async fn hybrid_peer_with_only_aes128_is_rejected_in_both_quic_directions() {
    refuses_incompatible_peer(false).await;
}
