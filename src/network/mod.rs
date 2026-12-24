//! Kyber SDK (`kynet`) transport initialization over a single shared dual-stack `MuxUdpSocket`.
//!
//! Improvements over default QUIC settings:
//! - **Tight Audio Datagram Send Buffer**: `datagram_send_buffer_size = 6 * 140 = 840 B` so stale
//!   audio datagrams are dropped immediately under congestion rather than queuing ~1 MB behind CWND.
//! - **Separate Dedicated Video QUIC Connection**: Audio+Control uses ALPN `kymux` while H.264
//!   video streams use a separate QUIC connection with ALPN `kymux-video` over the exact same UDP
//!   socket, isolating video congestion control completely from real-time audio.
//! - **Mutual TLS Identity + Pinning + Channel-Bound HMAC**: Both client and server present X.509
//!   certificates in TLS 1.3; SHA-256 pinning is enforced during TLS handshake whenever a peer's
//!   fingerprint is known, and `compute_peer_auth_tag` / `verify_peer_auth_tag` bind both certs
//!   to the out-of-band `room_secret` (preventing MITM even by a compromised signaling/relay server).

pub mod invite;
pub mod mesh;
pub mod mux_socket;
pub mod signaling;

use std::net::SocketAddr;
use std::sync::{Arc, Once};
use std::time::Duration;

use kynet::cert::{Certificate, PrivateKey};
use kynet::{Connection, ConnectionError};
use ring::{digest, hmac};
use thiserror::Error;
use tokio::sync::broadcast;
use tracing::info;

use crate::network::mux_socket::MuxUdpSocket;
use crate::protocol::AUDIO_PACKET_SIZE;

/// Primary ALPN for Audio Datagrams + PeerHello control bi-stream (Kyber `kynet` compatible).
pub const KYMUX_AUDIO_ALPN: &[u8] = b"kymux";

/// Dedicated ALPN for the isolated Video QUIC connection (separate congestion controller).
pub const KYMUX_VIDEO_ALPN: &[u8] = b"kymux-video";

/// Tight QUIC datagram send buffer (~6 audio frames = ~8 ms max) so audio never queues behind CWND.
pub const AUDIO_DATAGRAM_SEND_BUFFER_BYTES: usize = 6 * AUDIO_PACKET_SIZE;

/// Bounded QUIC datagram receive buffer matching the 64-slot RT audio ring (~85.3 ms burst cushion).
pub const AUDIO_DATAGRAM_RECV_BUFFER_BYTES: usize = 64 * AUDIO_PACKET_SIZE;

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

/// Generated ephemeral self-signed identity for a local Kyber QUIC node.
pub struct LocalNodeIdentity {
    pub cert_chain: Vec<Certificate>,
    pub private_key: PrivateKey,
    pub key_der: Vec<u8>,
    pub cert_sha256: [u8; 32],
    pub cert_sha256_hex: String,
}

impl LocalNodeIdentity {
    pub fn clone_private_key(&self) -> PrivateKey {
        rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            self.key_der.clone(),
        ))
    }
}

/// Computes SHA-256 fingerprint of raw DER certificate bytes.
pub fn cert_sha256_bytes(cert_der: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, cert_der);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Formats a 32-byte digest as lowercase hex.
pub fn encode_hex_32(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Parses a 64-character hex SHA-256 string (ignoring colons, dashes, and whitespace).
pub fn parse_hex_32(input: &str) -> Option<[u8; 32]> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b':' | b'-' | b' ' | b'\t' | b'\n' | b'\r'))
        .collect();
    if clean.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(clean[i * 2])?;
        let lo = hex_nibble(clean[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Computes a channel-bound HMAC-SHA256 proof binding both peers' TLS 1.3 certificates to the
/// out-of-band `room_secret` (which is never transmitted to any signaling or relay server).
pub fn compute_peer_auth_tag(
    room_secret: &[u8; 8],
    sender_cert_sha256: &[u8; 32],
    receiver_cert_sha256: &[u8; 32],
) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, room_secret);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"jam-kyber-auth-v1");
    ctx.update(sender_cert_sha256);
    ctx.update(receiver_cert_sha256);
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Verifies a channel-bound HMAC-SHA256 proof in constant time.
pub fn verify_peer_auth_tag(
    room_secret: &[u8; 8],
    sender_cert_sha256: &[u8; 32],
    receiver_cert_sha256: &[u8; 32],
    provided_tag: &[u8; 32],
) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, room_secret);
    let mut msg = Vec::with_capacity(17 + 64);
    msg.extend_from_slice(b"jam-kyber-auth-v1");
    msg.extend_from_slice(sender_cert_sha256);
    msg.extend_from_slice(receiver_cert_sha256);
    hmac::verify(&key, &msg, provided_tag).is_ok()
}

/// Extracts the negotiated peer certificate's SHA-256 fingerprint from an established Quinn connection.
pub fn extract_peer_cert_sha256(conn: &quinn::Connection) -> Option<[u8; 32]> {
    let identity = conn.peer_identity()?;
    let certs = identity
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .ok()?;
    let leaf = certs.first()?;
    Some(cert_sha256_bytes(leaf.as_ref()))
}

/// Extracts the negotiated ALPN protocol bytes from an established Quinn connection.
pub fn negotiated_alpn(conn: &quinn::Connection) -> Option<Vec<u8>> {
    let hs = conn.handshake_data()?;
    let data = hs.downcast::<quinn::crypto::rustls::HandshakeData>().ok()?;
    data.protocol
}

/// Generates a fresh self-signed X.509 certificate for P2P QUIC sessions (dual-stack SANs).
pub fn generate_self_signed_identity() -> Result<LocalNodeIdentity, NetworkError> {
    let subject_alt_names = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
        "jam-kyber".to_string(),
    ];
    let certified = rcgen::generate_simple_self_signed(subject_alt_names)
        .map_err(|e| NetworkError::CertGen(e.to_string()))?;

    let cert_der = certified.cert.der().clone();
    let cert_sha256 = cert_sha256_bytes(cert_der.as_ref());
    let cert_sha256_hex = encode_hex_32(&cert_sha256);
    let key_der = certified.signing_key.serialize_der();
    let private_key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(key_der.clone()),
    );

    Ok(LocalNodeIdentity {
        cert_chain: vec![cert_der],
        private_key,
        key_der,
        cert_sha256,
        cert_sha256_hex,
    })
}

/// Custom rustls server certificate verifier supporting exact SHA-256 pinning when a peer
/// fingerprint is known (Room Signaling or Direct `--cert-hash`), while preserving TLS 1.3
/// cryptographic signature verification via `ring`.
#[derive(Debug)]
struct P2pServerCertVerifier {
    expected_sha256: Option<[u8; 32]>,
}

#[allow(deprecated)]
impl rustls::client::danger::ServerCertVerifier for P2pServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if let Some(expected) = self.expected_sha256 {
            let actual = cert_sha256_bytes(end_entity.as_ref());
            if actual != expected {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::Other(rustls::OtherError(Arc::new(
                        std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "peer TLS certificate SHA-256 fingerprint mismatch",
                        ),
                    ))),
                ));
            }
        }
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

/// Custom rustls client certificate verifier enabling mTLS certificate exchange so the server
/// side also receives the dialing peer's verified X.509 certificate in `peer_identity()`.
/// Mutual room authorization is then enforced via channel-bound HMAC-SHA256 in `PeerHello`/`VideoBind`.
#[derive(Debug)]
struct P2pClientCertVerifier;

#[allow(deprecated)]
impl rustls::server::danger::ClientCertVerifier for P2pClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        // Optional so external kynet clients without a client cert can still interoperate on direct IP;
        // room sessions verify `peer_identity()` + channel-bound HMAC strictly in PeerHello.
        false
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        Ok(rustls::server::danger::ClientCertVerified::assertion())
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

/// Ultra-low-latency QUIC transport config for Audio Datagrams + Control:
/// tightly caps `datagram_send_buffer_size` to ~6 audio frames (~840 B) so congestion drops
/// stale audio instead of queuing ~1 MB!
fn build_audio_transport_config() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(15)) {
        transport.max_idle_timeout(Some(idle));
    }
    transport.keep_alive_interval(Some(Duration::from_secs(2)));
    transport.datagram_send_buffer_size(AUDIO_DATAGRAM_SEND_BUFFER_BYTES);
    transport.datagram_receive_buffer_size(Some(AUDIO_DATAGRAM_RECV_BUFFER_BYTES));
    Arc::new(transport)
}

/// Independent QUIC transport config for the dedicated Video connection (`kymux-video`).
/// Keeps video loss recovery & congestion window completely isolated from audio.
fn build_video_transport_config() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(15)) {
        transport.max_idle_timeout(Some(idle));
    }
    transport.keep_alive_interval(Some(Duration::from_secs(2)));
    transport.datagram_receive_buffer_size(None);
    transport.max_concurrent_uni_streams(8u32.into());
    Arc::new(transport)
}

#[allow(deprecated)]
fn build_client_config(
    identity: &LocalNodeIdentity,
    alpn: &[u8],
    expected_sha256: Option<[u8; 32]>,
    transport: Arc<quinn::TransportConfig>,
) -> Result<quinn::ClientConfig, NetworkError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| NetworkError::TlsConfig(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(P2pServerCertVerifier { expected_sha256 }))
        .with_client_auth_cert(identity.cert_chain.clone(), identity.clone_private_key())
        .map_err(|e| NetworkError::TlsConfig(e.to_string()))?;

    tls_config.alpn_protocols = vec![alpn.to_vec()];
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .map_err(|e| NetworkError::TlsConfig(e.to_string()))?;

    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_tls));
    cfg.transport_config(transport);
    Ok(cfg)
}

#[allow(deprecated)]
fn build_server_config(identity: &LocalNodeIdentity) -> Result<quinn::ServerConfig, NetworkError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| NetworkError::TlsConfig(e.to_string()))?
        .with_client_cert_verifier(Arc::new(P2pClientCertVerifier))
        .with_single_cert(identity.cert_chain.clone(), identity.clone_private_key())
        .map_err(|e| NetworkError::TlsConfig(e.to_string()))?;
    // Accept both primary Audio+Control (`kymux`) and dedicated Video (`kymux-video`) connections.
    tls_config.alpn_protocols = vec![KYMUX_AUDIO_ALPN.to_vec(), KYMUX_VIDEO_ALPN.to_vec()];

    let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
        .map_err(|e| NetworkError::TlsConfig(e.to_string()))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    cfg.transport_config(build_audio_transport_config());
    Ok(cfg)
}

/// Unified single-socket dual-stack Kyber QUIC P2P node capable of simultaneously accepting
/// incoming audio & video connections, dialing outgoing peers with optional TLS cert pinning,
/// sending NAT hole-punch probes, talking to a Room Code Rendezvous server, and failing over
/// to UDP Relay.
pub struct KyberP2pEndpoint {
    pub endpoint: quinn::Endpoint,
    pub mux_socket: Arc<MuxUdpSocket>,
    pub local_addr: SocketAddr,
    identity: LocalNodeIdentity,
    sig_bcast: broadcast::Sender<(SocketAddr, Vec<u8>)>,
}

impl KyberP2pEndpoint {
    /// Binds a single UDP socket (dual-stack if `[::]:port`) and starts a unified Kyber QUIC endpoint.
    pub fn bind(addr: SocketAddr) -> Result<Self, NetworkError> {
        init_kyber_crypto();
        let identity = generate_self_signed_identity()?;
        let server_cfg = build_server_config(&identity)?;
        let default_client_cfg = build_client_config(
            &identity,
            KYMUX_AUDIO_ALPN,
            None,
            build_audio_transport_config(),
        )?;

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

        info!(
            %local_addr,
            dual_stack_v6 = mux_socket.is_dual_stack_v6(),
            cert_fp = &identity.cert_sha256_hex[..12],
            "Kyber P2P multiplexed QUIC endpoint listening"
        );
        Ok(Self {
            endpoint,
            mux_socket,
            local_addr,
            identity,
            sig_bcast,
        })
    }

    pub fn cert_sha256(&self) -> [u8; 32] {
        self.identity.cert_sha256
    }

    pub fn cert_sha256_hex(&self) -> &str {
        &self.identity.cert_sha256_hex
    }

    /// Subscribes to incoming Room Code signaling packets arriving on this endpoint's UDP socket.
    pub fn subscribe_signaling(&self) -> broadcast::Receiver<(SocketAddr, Vec<u8>)> {
        self.sig_bcast.subscribe()
    }

    /// Connects the primary Audio+Control (`kymux`) QUIC connection over this exact UDP socket,
    /// enforcing SHA-256 certificate pinning if `expected_cert_sha256` is provided.
    /// Returns `(kynet::Connection, remote_cert_sha256)`.
    pub async fn connect_audio_peer(
        &self,
        addr: SocketAddr,
        expected_cert_sha256: Option<[u8; 32]>,
    ) -> Result<(Connection, Option<[u8; 32]>), NetworkError> {
        let client_cfg = build_client_config(
            &self.identity,
            KYMUX_AUDIO_ALPN,
            expected_cert_sha256,
            build_audio_transport_config(),
        )?;
        let connecting = self
            .endpoint
            .connect_with(client_cfg, addr, "localhost")
            .map_err(|e| ConnectionError(e.to_string()))?;

        let quinn_conn = connecting
            .await
            .map_err(|e| ConnectionError(e.to_string()))?;
        let remote_fp = extract_peer_cert_sha256(&quinn_conn);
        info!(%addr, pinned = expected_cert_sha256.is_some(), "Connected audio+control peer over Kyber QUIC");
        Ok((Connection::from(quinn_conn), remote_fp))
    }

    /// Connects a dedicated, congestion-isolated Video (`kymux-video`) QUIC connection over the
    /// exact same UDP socket (and relay virtual address if relayed).
    pub async fn connect_video_peer(
        &self,
        addr: SocketAddr,
        expected_cert_sha256: Option<[u8; 32]>,
    ) -> Result<(Connection, Option<[u8; 32]>), NetworkError> {
        let client_cfg = build_client_config(
            &self.identity,
            KYMUX_VIDEO_ALPN,
            expected_cert_sha256,
            build_video_transport_config(),
        )?;
        let connecting = self
            .endpoint
            .connect_with(client_cfg, addr, "localhost")
            .map_err(|e| ConnectionError(e.to_string()))?;

        let quinn_conn = connecting
            .await
            .map_err(|e| ConnectionError(e.to_string()))?;
        let remote_fp = extract_peer_cert_sha256(&quinn_conn);
        info!(%addr, "Connected dedicated video QUIC channel");
        Ok((Connection::from(quinn_conn), remote_fp))
    }

    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"endpoint closed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_hex_roundtrip_and_channel_bound_hmac_authentication() {
        let id_a = generate_self_signed_identity().expect("id a");
        let id_b = generate_self_signed_identity().expect("id b");
        let id_mitm = generate_self_signed_identity().expect("id mitm");

        assert_eq!(parse_hex_32(&id_a.cert_sha256_hex), Some(id_a.cert_sha256));

        let secret = [0xDE, 0xAD, 0xBE, 0xEF, 0x12, 0x34, 0x56, 0x78];
        let wrong_secret = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];

        let tag_a_to_b = compute_peer_auth_tag(&secret, &id_a.cert_sha256, &id_b.cert_sha256);

        // Valid mutual verification succeeds.
        assert!(verify_peer_auth_tag(
            &secret,
            &id_a.cert_sha256,
            &id_b.cert_sha256,
            &tag_a_to_b
        ));

        // Wrong room secret fails.
        assert!(!verify_peer_auth_tag(
            &wrong_secret,
            &id_a.cert_sha256,
            &id_b.cert_sha256,
            &tag_a_to_b
        ));

        // MITM substituting its own TLS certificate fails (channel binding!).
        assert!(!verify_peer_auth_tag(
            &secret,
            &id_mitm.cert_sha256,
            &id_b.cert_sha256,
            &tag_a_to_b
        ));
        assert!(!verify_peer_auth_tag(
            &secret,
            &id_a.cert_sha256,
            &id_mitm.cert_sha256,
            &tag_a_to_b
        ));
    }
}
