//! Iroh 1.7 P2P QUIC transport layer with automatic NAT traversal (IPv4 + IPv6 UDP hole-punching,
//! n0 public relays for zero-router-config onboarding, and seamless Relay -> Direct P2P upgrades).
//!
//! Low-latency & security architecture:
//! - **Tight Audio Datagram Send Buffer**: `datagram_send_buffer_size = 6 * 140 = 840 B` (~8 ms)
//!   so stale audio datagrams are dropped under congestion instead of queuing behind CWND.
//! - **64-Packet Receive Burst Cushion**: `datagram_receive_buffer_size = 64 * 140 = 8960 B`
//!   matching the 64-slot RT audio ring.
//! - **Separate Dedicated Video QUIC Connection**: Audio+Control uses `JAM_AUDIO_ALPN`, Room
//!   coordination uses `JAM_ROOM_ALPN`, and H.264 video runs on a separate congestion-isolated
//!   QUIC connection (`JAM_VIDEO_ALPN`) so lost video frames never shrink audio's congestion window.
//! - **True Mutual End-to-End Authentication**: Every connection is cryptographically authenticated
//!   by Ed25519 `EndpointId` during TLS 1.3 handshake, plus channel-bound HMAC-SHA256 using the
//!   out-of-band 64-bit `room_secret` inside the `JAM3-...` invite code.

pub mod invite;
pub mod mesh;
pub mod signaling;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use iroh::endpoint::{ConnectOptions, Connection, IdleTimeout, QuicTransportConfig, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode};
use ring::hmac;
use thiserror::Error;
use tracing::info;

use crate::protocol::AUDIO_PACKET_SIZE;

/// ALPN for Audio Datagrams + PeerHello control bi-stream.
pub const JAM_AUDIO_ALPN: &[u8] = b"jam-kyber/audio/1";

/// ALPN for the separate, congestion-isolated Video QUIC connection.
pub const JAM_VIDEO_ALPN: &[u8] = b"jam-kyber/video/1";

/// ALPN for the Host's embedded Room Roster signaling coordinator.
pub const JAM_ROOM_ALPN: &[u8] = b"jam-kyber/room/1";

/// Tight QUIC datagram send buffer (~6 audio frames = ~8 ms max) so audio never queues behind CWND.
pub const AUDIO_DATAGRAM_SEND_BUFFER_BYTES: usize = 6 * AUDIO_PACKET_SIZE;

/// Bounded QUIC datagram receive buffer matching the 64-slot RT audio ring (~85.3 ms burst cushion).
pub const AUDIO_DATAGRAM_RECV_BUFFER_BYTES: usize = 64 * AUDIO_PACKET_SIZE;

/// Compatibility initialization hook (iroh installs its ring TLS provider automatically via presets).
pub fn init_kyber_crypto() {}

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("Iroh bind error: {0}")]
    Bind(String),

    #[error("Iroh connect error: {0}")]
    Connect(String),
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

/// Parses a 64-character hex string (ignoring colons, dashes, and whitespace).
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

/// Computes a channel-bound HMAC-SHA256 proof binding both peers' authenticated Ed25519
/// `EndpointId`s to the out-of-band 64-bit `room_secret` inside the invite ticket.
pub fn compute_peer_auth_tag(
    room_secret: &[u8; 8],
    sender_id: &EndpointId,
    receiver_id: &EndpointId,
) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, room_secret);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"jam-kyber-iroh-auth-v1");
    ctx.update(sender_id.as_bytes());
    ctx.update(receiver_id.as_bytes());
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Verifies a channel-bound HMAC-SHA256 proof in constant time.
pub fn verify_peer_auth_tag(
    room_secret: &[u8; 8],
    sender_id: &EndpointId,
    receiver_id: &EndpointId,
    provided_tag: &[u8; 32],
) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, room_secret);
    let mut msg = Vec::with_capacity(22 + 64);
    msg.extend_from_slice(b"jam-kyber-iroh-auth-v1");
    msg.extend_from_slice(sender_id.as_bytes());
    msg.extend_from_slice(receiver_id.as_bytes());
    hmac::verify(&key, &msg, provided_tag).is_ok()
}

/// Ultra-low-latency QUIC transport config for Audio Datagrams + Control:
/// tightly caps `datagram_send_buffer_size` to ~6 audio frames (840 B) and matches the 64-slot
/// receive ring (8960 B) while preserving iroh's multipath hole-punching defaults.
pub fn build_audio_transport_config() -> QuicTransportConfig {
    let mut builder = QuicTransportConfig::builder()
        .datagram_send_buffer_size(AUDIO_DATAGRAM_SEND_BUFFER_BYTES)
        .datagram_receive_buffer_size(Some(AUDIO_DATAGRAM_RECV_BUFFER_BYTES))
        .keep_alive_interval(Duration::from_secs(2));
    if let Ok(idle) = IdleTimeout::try_from(Duration::from_secs(15)) {
        builder = builder.max_idle_timeout(Some(idle));
    }
    builder.build()
}

/// Independent QUIC transport config for the dedicated Video connection (`JAM_VIDEO_ALPN`).
/// Keeps video loss recovery & congestion window completely isolated from audio.
pub fn build_video_transport_config() -> QuicTransportConfig {
    let mut builder = QuicTransportConfig::builder()
        .datagram_receive_buffer_size(None)
        .max_concurrent_uni_streams(8u32.into())
        .keep_alive_interval(Duration::from_secs(2));
    if let Ok(idle) = IdleTimeout::try_from(Duration::from_secs(15)) {
        builder = builder.max_idle_timeout(Some(idle));
    }
    builder.build()
}

/// Live path snapshot extracted from an active `iroh::endpoint::Connection`.
#[derive(Clone, Debug)]
pub struct SelectedPathSnapshot {
    pub is_relayed: bool,
    pub rtt: Duration,
    pub packets_lost: u64,
    pub remote_label: String,
}

/// Inspects the currently selected QUIC path on an iroh connection (live Direct IP vs Relay).
pub fn inspect_selected_path(conn: &Connection) -> Option<SelectedPathSnapshot> {
    let paths = conn.paths();
    let selected = paths
        .iter()
        .find(|p| p.is_selected())
        .or_else(|| paths.iter().next())?;
    let stats = selected.stats();
    Some(SelectedPathSnapshot {
        is_relayed: selected.is_relay(),
        rtt: stats.rtt,
        packets_lost: stats.lost_packets,
        remote_label: format!("{:?}", selected.remote_addr()),
    })
}

/// Unified Iroh P2P QUIC node handling all Audio, Video, and Room signaling connections over
/// automatic NAT traversal (UDP IPv4/IPv6 hole-punching + n0 relays).
pub struct IrohP2pEndpoint {
    pub endpoint: Endpoint,
    pub offline_local: bool,
}

impl IrohP2pEndpoint {
    /// Binds a full Internet-capable Iroh endpoint (n0 public relays + DNS/Pkarr discovery +
    /// automatic IPv4/IPv6 UDP hole-punching + portmapper).
    pub async fn bind_online(preferred_port: u16) -> Result<Self, NetworkError> {
        let alpns = vec![
            JAM_AUDIO_ALPN.to_vec(),
            JAM_VIDEO_ALPN.to_vec(),
            JAM_ROOM_ALPN.to_vec(),
        ];

        // Try preferred port first; fall back cleanly to OS-assigned ephemeral port if busy.
        let endpoint = if preferred_port != 0 {
            let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), preferred_port);
            let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), preferred_port);
            let try_preferred = Endpoint::builder(presets::N0)
                .alpns(alpns.clone())
                .transport_config(build_audio_transport_config())
                .bind_addr(v4)
                .and_then(|b| b.bind_addr(v6));
            let preferred_ep = match try_preferred {
                Ok(b) => b.bind().await.ok(),
                Err(_) => None,
            };
            match preferred_ep {
                Some(ep) => ep,
                None => Endpoint::builder(presets::N0)
                    .alpns(alpns)
                    .transport_config(build_audio_transport_config())
                    .bind()
                    .await
                    .map_err(|e| NetworkError::Bind(e.to_string()))?,
            }
        } else {
            Endpoint::builder(presets::N0)
                .alpns(alpns)
                .transport_config(build_audio_transport_config())
                .bind()
                .await
                .map_err(|e| NetworkError::Bind(e.to_string()))?
        };

        info!(
            id = %endpoint.id(),
            sockets = ?endpoint.bound_sockets(),
            "Iroh P2P endpoint bound (Internet + LAN hole-punching enabled)"
        );
        Ok(Self {
            endpoint,
            offline_local: false,
        })
    }

    /// Binds an offline localhost-only Iroh endpoint (no relays, no DNS) for fast deterministic
    /// loopback integration tests.
    pub async fn bind_local_test(ipv6_only: bool) -> Result<Self, NetworkError> {
        let alpns = vec![
            JAM_AUDIO_ALPN.to_vec(),
            JAM_VIDEO_ALPN.to_vec(),
            JAM_ROOM_ALPN.to_vec(),
        ];
        let bind_addr = if ipv6_only {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        };
        let endpoint = Endpoint::builder(presets::Minimal)
            .clear_ip_transports()
            .relay_mode(RelayMode::Disabled)
            .clear_address_lookup()
            .alpns(alpns)
            .transport_config(build_audio_transport_config())
            .bind_addr(bind_addr)
            .map_err(|e| NetworkError::Bind(e.to_string()))?
            .bind()
            .await
            .map_err(|e| NetworkError::Bind(e.to_string()))?;

        Ok(Self {
            endpoint,
            offline_local: true,
        })
    }

    pub fn id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// Returns the endpoint's current address (Ed25519 ID + active Relay URL + direct sockets).
    pub fn addr(&self) -> EndpointAddr {
        let mut addr = self.endpoint.addr();
        // Ensure bound loopback sockets are present in offline localhost tests.
        if self.offline_local && addr.ip_addrs().next().is_none() {
            for sock in self.endpoint.bound_sockets() {
                addr = addr.with_ip_addr(sock);
            }
        }
        addr
    }

    /// Primary bound UDP port (for UI display / diagnostics).
    pub fn primary_port(&self) -> u16 {
        self.endpoint
            .bound_sockets()
            .first()
            .map(|s| s.port())
            .unwrap_or(0)
    }

    /// Connects the primary Audio+Control (`JAM_AUDIO_ALPN`) QUIC connection with tight datagram buffers.
    pub async fn connect_audio_peer(&self, addr: EndpointAddr) -> Result<Connection, NetworkError> {
        let opts = ConnectOptions::new().with_transport_config(build_audio_transport_config());
        let connecting = self
            .endpoint
            .connect_with_opts(addr, JAM_AUDIO_ALPN, opts)
            .await
            .map_err(|e| NetworkError::Connect(e.to_string()))?;
        connecting
            .await
            .map_err(|e| NetworkError::Connect(e.to_string()))
    }

    /// Connects a separate, congestion-isolated Video (`JAM_VIDEO_ALPN`) QUIC connection.
    pub async fn connect_video_peer(&self, addr: EndpointAddr) -> Result<Connection, NetworkError> {
        let opts = ConnectOptions::new().with_transport_config(build_video_transport_config());
        let connecting = self
            .endpoint
            .connect_with_opts(addr, JAM_VIDEO_ALPN, opts)
            .await
            .map_err(|e| NetworkError::Connect(e.to_string()))?;
        connecting
            .await
            .map_err(|e| NetworkError::Connect(e.to_string()))
    }

    /// Connects to the Host's embedded Room Roster coordinator (`JAM_ROOM_ALPN`).
    pub async fn connect_room_host(&self, addr: EndpointAddr) -> Result<Connection, NetworkError> {
        self.endpoint
            .connect(addr, JAM_ROOM_ALPN)
            .await
            .map_err(|e| NetworkError::Connect(e.to_string()))
    }

    pub async fn close(&self) {
        self.endpoint.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    #[test]
    fn hex_roundtrip_and_channel_bound_hmac_authentication() {
        let id_a = SecretKey::from_bytes(&[1u8; 32]).public();
        let id_b = SecretKey::from_bytes(&[2u8; 32]).public();
        let id_mitm = SecretKey::from_bytes(&[3u8; 32]).public();

        let secret = [0xDE, 0xAD, 0xBE, 0xEF, 0x12, 0x34, 0x56, 0x78];
        let wrong_secret = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];

        let tag_a_to_b = compute_peer_auth_tag(&secret, &id_a, &id_b);
        let hex = encode_hex_32(&tag_a_to_b);
        assert_eq!(parse_hex_32(&hex), Some(tag_a_to_b));

        assert!(verify_peer_auth_tag(&secret, &id_a, &id_b, &tag_a_to_b));
        assert!(!verify_peer_auth_tag(
            &wrong_secret,
            &id_a,
            &id_b,
            &tag_a_to_b
        ));
        assert!(!verify_peer_auth_tag(&secret, &id_mitm, &id_b, &tag_a_to_b));
        assert!(!verify_peer_auth_tag(&secret, &id_a, &id_mitm, &tag_a_to_b));
    }
}
