//! Kyber SDK (`kynet`) transport initialization over a single shared `MuxUdpSocket`
//! (QUIC Datagrams for audio + QUIC Uni-Streams for video + QUIC Bi-Stream for PeerHello +
//! STUN/Hole-Punch/Relay multiplexing on the exact same UDP port).

pub mod invite;
pub mod mesh;
pub mod mux_socket;
pub mod signaling;

use std::net::SocketAddr;
use std::sync::{Arc, Once};
use std::time::Duration;

use kynet::cert::{Certificate, PrivateKey};
use kynet::{Connection, ConnectionError};
use thiserror::Error;
use tokio::sync::broadcast;
use tracing::info;

use crate::network::mux_socket::MuxUdpSocket;

/// ALPN protocol identifier used by Kyber (`kynet-quinn`).
const KYMUX_ALPN: &[u8] = b"kymux";

static INIT_CRYPTO: Once = Once::new();

/// Ensures Kyber / rustls ring crypto provider is initialized exactly once per process.
pub fn init_kyber_crypto() {
    INIT_CRYPTO.call_once(|| {
        kynet::init_crypto();
    });
}

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("Kyber QUIC connection error: {0}")]
    Connection(#[from] ConnectionError),

    #[error("TLS certificate generation error: {0}")]
    CertGen(String),

    #[error("TLS configuration error: {0}")]
    TlsConfig(String),

    #[error("UDP socket error: {0}")]
    Io(#[from] std::io::Error),
}

/// Generated ephemeral self-signed identity for a local Kyber QUIC listener.
pub struct LocalNodeIdentity {
    pub cert_chain: Vec<Certificate>,
    pub private_key: PrivateKey,
}

/// Generates a fresh self-signed X.509 certificate for P2P QUIC sessions.
pub fn generate_self_signed_identity() -> Result<LocalNodeIdentity, NetworkError> {
    let subject_alt_names = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "jam-kyber".to_string(),
    ];
    let certified = rcgen::generate_simple_self_signed(subject_alt_names)
        .map_err(|e| NetworkError::CertGen(e.to_string()))?;

    let cert_der = certified.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()),
    );

    Ok(LocalNodeIdentity {
        cert_chain: vec![cert_der],
        private_key: key_der,
    })
}

/// Custom rustls verifier for direct P2P & Room Code sessions using ephemeral self-signed certs.
/// All traffic remains end-to-end encrypted with TLS 1.3 over QUIC.
#[derive(Debug)]
struct P2pDirectCertVerifier;

#[allow(deprecated)]
impl rustls::client::danger::ServerCertVerifier for P2pDirectCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds low-latency QUIC transport configuration shared by server and client endpoints.
fn build_transport_config() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(15)) {
        transport.max_idle_timeout(Some(idle));
    }
    transport.keep_alive_interval(Some(Duration::from_secs(2)));
    Arc::new(transport)
}

#[allow(deprecated)]
fn build_client_config() -> Result<quinn::ClientConfig, NetworkError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| NetworkError::TlsConfig(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(P2pDirectCertVerifier))
        .with_no_client_auth();

    tls_config.alpn_protocols = vec![KYMUX_ALPN.to_vec()];
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .map_err(|e| NetworkError::TlsConfig(e.to_string()))?;

    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_tls));
    cfg.transport_config(build_transport_config());
    Ok(cfg)
}

#[allow(deprecated)]
fn build_server_config(identity: LocalNodeIdentity) -> Result<quinn::ServerConfig, NetworkError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| NetworkError::TlsConfig(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(identity.cert_chain, identity.private_key)
        .map_err(|e| NetworkError::TlsConfig(e.to_string()))?;
    tls_config.alpn_protocols = vec![KYMUX_ALPN.to_vec()];

    let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
        .map_err(|e| NetworkError::TlsConfig(e.to_string()))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    cfg.transport_config(build_transport_config());
    Ok(cfg)
}

/// Unified single-socket Kyber QUIC P2P node capable of simultaneously accepting incoming peers,
/// dialing outgoing peers, sending NAT hole-punch probes, talking to a Room Code Rendezvous
/// server, and transparently failing over to UDP Relay.
pub struct KyberP2pEndpoint {
    pub endpoint: quinn::Endpoint,
    pub mux_socket: Arc<MuxUdpSocket>,
    pub local_addr: SocketAddr,
    sig_bcast: broadcast::Sender<(SocketAddr, Vec<u8>)>,
}

impl KyberP2pEndpoint {
    /// Binds a single UDP socket and starts a unified Kyber QUIC endpoint on it.
    pub fn bind(addr: SocketAddr) -> Result<Self, NetworkError> {
        init_kyber_crypto();
        let identity = generate_self_signed_identity()?;
        let server_cfg = build_server_config(identity)?;
        let default_client_cfg = build_client_config()?;

        let (mux_socket, mut sig_rx) = MuxUdpSocket::bind(addr)?;
        let local_addr = mux_socket.local_addr()?;

        let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_cfg),
            mux_socket.clone(),
            Arc::new(quinn::TokioRuntime),
        )?;
        endpoint.set_default_client_config(default_client_cfg);

        let (sig_bcast, _) = broadcast::channel(128);
        let sig_bcast_fwd = sig_bcast.clone();
        tokio::spawn(async move {
            while let Some(item) = sig_rx.recv().await {
                let _ = sig_bcast_fwd.send(item);
            }
        });

        info!(%local_addr, "Kyber P2P multiplexed QUIC endpoint listening");
        Ok(Self {
            endpoint,
            mux_socket,
            local_addr,
            sig_bcast,
        })
    }

    /// Subscribes to incoming Room Code signaling packets arriving on this endpoint's UDP socket.
    pub fn subscribe_signaling(&self) -> broadcast::Receiver<(SocketAddr, Vec<u8>)> {
        self.sig_bcast.subscribe()
    }

    /// Connects to a remote peer over this exact UDP socket (or via `kynet::Connection::quinn_connect`
    /// when SHA-256 certificate hash pinning is explicitly requested) and returns a Kyber `kynet::Connection`.
    pub async fn connect_peer(
        &self,
        addr: SocketAddr,
        certificate_hash: Option<&str>,
    ) -> Result<Connection, NetworkError> {
        if let Some(hash) = certificate_hash {
            let options = kynet::quinn::QuinnClientOptions {
                max_idle_timeout: Some(Duration::from_secs(15)),
                keep_alive_interval: Some(Duration::from_secs(2)),
                certificate_hash: Some(hash.to_string()),
            };
            let conn = Connection::quinn_connect(addr, "localhost", None, &options).await?;
            info!(%addr, "Connected to peer over pinned Kyber QUIC");
            return Ok(conn);
        }

        let connecting = self
            .endpoint
            .connect(addr, "localhost")
            .map_err(|e| ConnectionError(e.to_string()))?;

        let quinn_conn = connecting
            .await
            .map_err(|e| ConnectionError(e.to_string()))?;
        info!(%addr, "Connected to peer over Kyber QUIC");
        Ok(Connection::from(quinn_conn))
    }

    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"endpoint closed");
    }
}
