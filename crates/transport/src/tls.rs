//! Mandatory native transport profile, not a claim of post-quantum MLS or identity.
use crate::{Credentials, Error, VerifiedPeer, ALPN};
use rustls::{crypto::aws_lc_rs, pki_types::CertificateDer, ClientConfig, ServerConfig};
use std::sync::Arc;

pub(super) fn configs(
    credentials: &Credentials,
    peer: &VerifiedPeer,
) -> Result<(ServerConfig, ClientConfig), Error> {
    // Configure the provider explicitly. Feature unification or a process-global
    // provider must not introduce classical fallback or a weaker negotiated AEAD.
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    provider.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
    let provider = Arc::new(provider);
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(peer.certificate().to_vec()))
        .map_err(|_| Error("peer certificate"))?;
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots.clone()),
        provider.clone(),
    )
    .build()
    .map_err(|_| Error("client certificate verifier"))?;
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error("TLS version"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![credentials.certificate.clone()],
            credentials.private_key.clone_key().into(),
        )
        .map_err(|_| Error("server certificate"))?;
    server.alpn_protocols = vec![ALPN.to_vec()];
    server.max_early_data_size = 0;
    server.send_tls13_tickets = 0;
    server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});

    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error("TLS version"))?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![credentials.certificate.clone()],
            credentials.private_key.clone_key().into(),
        )
        .map_err(|_| Error("client certificate"))?;
    client.alpn_protocols = vec![ALPN.to_vec()];
    client.enable_early_data = false;
    client.resumption = rustls::client::Resumption::disabled();
    Ok((server, client))
}

/// QUIC v1 Initial packets require this suite independently of negotiated TLS
/// traffic. Initial keys are public derivations, not message confidentiality.
pub(super) fn initial_suite() -> Result<rustls::quic::Suite, Error> {
    aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(|suite| suite.quic_suite())
        .ok_or(Error("QUIC Initial suite"))
}

#[cfg(test)]
#[path = "tls_tests.rs"]
mod tests;
