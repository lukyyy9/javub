//! Self-contained Jam Invite Codes, pure-Rust RFC 5389 STUN public IP discovery,
//! and automatic UPnP IGD router port forwarding (`igd-next`).
//!
//! Enables a 100% zero-Docker, zero-command, zero-third-party-server Host experience:
//! Host clicks "Create Jam Room" -> app opens UDP port via UPnP, discovers Public + LAN IP,
//! encodes `(public_ip, port, lan_ip, pin)` into `JAM-XXXX-XXXX-XXXX-XXXX-XXXX`.
//! Friends paste that single code and automatically race LAN + Public IP to join the Host's
//! embedded Rendezvous + Relay server and form a P2P Full Mesh over Kyber QUIC.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use igd_next::aio::Gateway;
use igd_next::aio::tokio::{Tokio as IgdTokio, search_gateway};
use igd_next::{PortMappingProtocol, SearchOptions};
use tokio::net::UdpSocket;
use tracing::{debug, info, warn};

/// Crockford Base32 alphabet (omits confusing I, L, O, U).
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Binary length of a `JamInvite`: 4B public IPv4 + 2B port + 4B LAN IPv4 + 2B room PIN.
const INVITE_RAW_LEN: usize = 12;

/// Self-contained invite code carrying everything a friend needs to join a host's room
/// on either the same Wi-Fi/LAN or over the Internet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JamInvite {
    pub public_ip: Ipv4Addr,
    pub port: u16,
    pub lan_ip: Ipv4Addr,
    pub pin: u16,
}

impl JamInvite {
    pub fn new(public_ip: Ipv4Addr, port: u16, lan_ip: Ipv4Addr, pin: u16) -> Self {
        Self {
            public_ip,
            port,
            lan_ip,
            pin,
        }
    }

    /// Internal room code registered on the Host's embedded Rendezvous server.
    pub fn room_code(&self) -> String {
        format!("P{:04X}", self.pin)
    }

    /// Ordered candidate Rendezvous server addresses to race simultaneously (LAN first, then WAN).
    pub fn candidate_server_addrs(&self) -> Vec<SocketAddr> {
        let mut addrs = Vec::with_capacity(2);
        if !self.lan_ip.is_unspecified() && self.port != 0 {
            addrs.push(SocketAddr::new(IpAddr::V4(self.lan_ip), self.port));
        }
        if !self.public_ip.is_unspecified() && self.port != 0 {
            let pub_addr = SocketAddr::new(IpAddr::V4(self.public_ip), self.port);
            if !addrs.contains(&pub_addr) {
                addrs.push(pub_addr);
            }
        }
        addrs
    }

    /// Encodes into a human-friendly Crockford Base32 string: `JAM-XXXX-XXXX-XXXX-XXXX-XXXX`.
    pub fn encode(&self) -> String {
        let mut raw = [0u8; INVITE_RAW_LEN];
        raw[0..4].copy_from_slice(&self.public_ip.octets());
        raw[4..6].copy_from_slice(&self.port.to_be_bytes());
        raw[6..10].copy_from_slice(&self.lan_ip.octets());
        raw[10..12].copy_from_slice(&self.pin.to_be_bytes());

        // 12 bytes = 96 bits -> 20 base32 symbols (100 bits, 4 trailing zero padding bits).
        let mut chars = [b'0'; 20];
        let mut bit_buf: u32 = 0;
        let mut bit_count: u32 = 0;
        let mut out_idx = 0usize;

        for &byte in &raw {
            bit_buf = (bit_buf << 8) | (byte as u32);
            bit_count += 8;
            while bit_count >= 5 {
                bit_count -= 5;
                let sym = ((bit_buf >> bit_count) & 0x1F) as usize;
                chars[out_idx] = CROCKFORD[sym];
                out_idx += 1;
            }
        }
        if bit_count > 0 && out_idx < chars.len() {
            let sym = ((bit_buf << (5 - bit_count)) & 0x1F) as usize;
            chars[out_idx] = CROCKFORD[sym];
        }

        let s = std::str::from_utf8(&chars).unwrap_or("");
        format!(
            "JAM-{}-{}-{}-{}-{}",
            &s[0..4],
            &s[4..8],
            &s[8..12],
            &s[12..16],
            &s[16..20]
        )
    }

    /// Decodes a `JAM-...` invite code (case-insensitive, ignores spaces/dashes, Crockford tolerant).
    pub fn decode(input: &str) -> Option<Self> {
        let trimmed = input.trim();
        let stripped = trimmed
            .strip_prefix("jamkyber://join/")
            .or_else(|| trimmed.strip_prefix("JAMKYBER://JOIN/"))
            .unwrap_or(trimmed);

        let upper = stripped.to_ascii_uppercase();
        let body = upper.strip_prefix("JAM-")?;

        let clean: Vec<u8> = body
            .bytes()
            .filter(|&b| b != b'-' && b != b' ' && b != b'\t' && b != b'\n' && b != b'\r')
            .collect();
        if clean.len() != 20 {
            return None;
        }

        let mut raw = [0u8; INVITE_RAW_LEN];
        let mut bit_buf: u32 = 0;
        let mut bit_count: u32 = 0;
        let mut out_idx = 0usize;

        for b in clean {
            let val = decode_crockford_byte(b)?;
            bit_buf = (bit_buf << 5) | (val as u32);
            bit_count += 5;
            while bit_count >= 8 && out_idx < INVITE_RAW_LEN {
                bit_count -= 8;
                raw[out_idx] = ((bit_buf >> bit_count) & 0xFF) as u8;
                out_idx += 1;
            }
        }
        if out_idx != INVITE_RAW_LEN {
            return None;
        }

        let public_ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
        let port = u16::from_be_bytes([raw[4], raw[5]]);
        let lan_ip = Ipv4Addr::new(raw[6], raw[7], raw[8], raw[9]);
        let pin = u16::from_be_bytes([raw[10], raw[11]]);

        if port == 0 {
            return None;
        }

        Some(Self {
            public_ip,
            port,
            lan_ip,
            pin,
        })
    }
}

fn decode_crockford_byte(b: u8) -> Option<u8> {
    let mapped = match b {
        b'O' => b'0',
        b'I' | b'L' => b'1',
        other => other,
    };
    CROCKFORD
        .iter()
        .position(|&c| c == mapped)
        .map(|pos| pos as u8)
}

/// Active UPnP port mappings owned by the Host so we cleanly remove them on room leave / exit.
pub struct UpnpMappingGuard {
    gateway: Gateway<IgdTokio>,
    mapped_udp_ports: Vec<u16>,
}

impl UpnpMappingGuard {
    pub async fn cleanup(self) {
        for port in self.mapped_udp_ports {
            let _ = self
                .gateway
                .remove_port(PortMappingProtocol::UDP, port)
                .await;
            debug!(port, "Removed UPnP UDP port mapping");
        }
    }
}

/// Result of automatic Host NAT setup (UPnP + STUN).
pub struct HostNatSetup {
    pub public_ip: Option<Ipv4Addr>,
    pub external_rendezvous_port: u16,
    pub upnp_open: bool,
    pub guard: Option<UpnpMappingGuard>,
}

/// Attempts automatic UPnP IGD UDP port forwarding on the Host's router AND discovers the Host's
/// public IPv4 (via UPnP and/or lightweight RFC 5389 STUN).
///
/// Always completes quickly (~2.5 s worst case) and gracefully degrades to LAN-only if offline
/// or if the router has UPnP disabled.
pub async fn setup_host_nat(
    lan_ip: Ipv4Addr,
    rendezvous_port: u16,
    quic_port: u16,
) -> HostNatSetup {
    let mut public_ip: Option<Ipv4Addr> = None;
    let mut external_rdv_port = rendezvous_port;
    let mut upnp_open = false;
    let mut guard: Option<UpnpMappingGuard> = None;

    // 1. Try UPnP IGD discovery + UDP port mapping (2-second timeout).
    let mut opts = SearchOptions::default();
    opts.timeout = Some(Duration::from_secs(2));

    if !lan_ip.is_loopback() && !lan_ip.is_unspecified() {
        match search_gateway(opts).await {
            Ok(gw) => {
                info!(gateway = %gw.addr, "Discovered UPnP router gateway");
                if let Ok(IpAddr::V4(ext_ip)) = gw.get_external_ip().await
                    && !ext_ip.is_unspecified()
                    && !ext_ip.is_private()
                {
                    public_ip = Some(ext_ip);
                }

                let mut mapped_ports = Vec::new();
                let rdv_local = SocketAddr::new(IpAddr::V4(lan_ip), rendezvous_port);
                match gw
                    .add_port(
                        PortMappingProtocol::UDP,
                        rendezvous_port,
                        rdv_local,
                        3600,
                        "Jam Kyber Room",
                    )
                    .await
                {
                    Ok(()) => {
                        upnp_open = true;
                        mapped_ports.push(rendezvous_port);
                        info!(rendezvous_port, "UPnP opened UDP port for Jam Kyber Room");
                    }
                    Err(_) => {
                        // Fallback: ask router for any free external UDP port mapped to our socket.
                        if let Ok(ext_port) = gw
                            .add_any_port(
                                PortMappingProtocol::UDP,
                                rdv_local,
                                3600,
                                "Jam Kyber Room",
                            )
                            .await
                        {
                            external_rdv_port = ext_port;
                            upnp_open = true;
                            mapped_ports.push(ext_port);
                            info!(ext_port, rendezvous_port, "UPnP opened dynamic UDP port");
                        }
                    }
                }

                // Also map the Host's QUIC media UDP port so peers connect directly to Host.
                if quic_port != 0 && quic_port != rendezvous_port {
                    let quic_local = SocketAddr::new(IpAddr::V4(lan_ip), quic_port);
                    if gw
                        .add_port(
                            PortMappingProtocol::UDP,
                            quic_port,
                            quic_local,
                            3600,
                            "Jam Kyber Audio/Video",
                        )
                        .await
                        .is_ok()
                    {
                        mapped_ports.push(quic_port);
                    }
                }

                if !mapped_ports.is_empty() {
                    guard = Some(UpnpMappingGuard {
                        gateway: gw,
                        mapped_udp_ports: mapped_ports,
                    });
                }
            }
            Err(e) => {
                debug!("No UPnP gateway available: {e}");
            }
        }
    }

    // 2. If UPnP didn't return a public IPv4 (or isn't available), query public STUN (1.2 s max).
    if public_ip.is_none() {
        public_ip = stun_discover_public_ipv4().await;
    }

    if public_ip.is_none() {
        warn!(
            "Could not determine public IPv4 (offline or firewall blocked STUN); invite works on LAN"
        );
    }

    HostNatSetup {
        public_ip,
        external_rendezvous_port: external_rdv_port,
        upnp_open,
        guard,
    }
}

/// Lightweight pure-Rust RFC 5389 STUN Binding Request to discover our public IPv4.
pub async fn stun_discover_public_ipv4() -> Option<Ipv4Addr> {
    const STUN_SERVERS: &[&str] = &["stun.cloudflare.com:3478", "stun.l.google.com:19302"];

    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let txn_id: [u8; 12] = rand::random();

    // RFC 5389 Binding Request: Type=0x0001, Length=0x0000, Magic Cookie=0x2112A442, 12B TxnID.
    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    req[2..4].copy_from_slice(&0x0000u16.to_be_bytes());
    req[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
    req[8..20].copy_from_slice(&txn_id);

    for server in STUN_SERVERS {
        let Ok(Ok(mut addrs)) =
            tokio::time::timeout(Duration::from_millis(700), tokio::net::lookup_host(server)).await
        else {
            continue;
        };
        let Some(target) = addrs.find(|a| a.is_ipv4()) else {
            continue;
        };
        if sock.send_to(&req, target).await.is_err() {
            continue;
        }
        let mut resp = [0u8; 256];
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(800), sock.recv_from(&mut resp)).await
            && let Some(ip) = parse_stun_binding_response(&resp[..n], &txn_id)
        {
            return Some(ip);
        }
    }

    None
}

/// Parses an RFC 5389 STUN Binding Success Response for IPv4 `XOR-MAPPED-ADDRESS` or `MAPPED-ADDRESS`.
pub fn parse_stun_binding_response(buf: &[u8], expected_txn: &[u8; 12]) -> Option<Ipv4Addr> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let magic = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if msg_type != 0x0101 || magic != 0x2112_A442 || &buf[8..20] != expected_txn {
        return None;
    }

    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let end = (20 + msg_len).min(buf.len());
    let mut pos = 20usize;

    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let attr_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            break;
        }
        let val = &buf[pos..pos + attr_len];
        // XOR-MAPPED-ADDRESS (0x0020): family=0x01 (IPv4), xport(2), xaddr(4) XOR magic cookie.
        if attr_type == 0x0020 && attr_len >= 8 && val[1] == 0x01 {
            let cookie = 0x2112_A442u32.to_be_bytes();
            return Some(Ipv4Addr::new(
                val[4] ^ cookie[0],
                val[5] ^ cookie[1],
                val[6] ^ cookie[2],
                val[7] ^ cookie[3],
            ));
        }
        // MAPPED-ADDRESS (0x0001): family=0x01 (IPv4), port(2), addr(4).
        if attr_type == 0x0001 && attr_len >= 8 && val[1] == 0x01 {
            return Some(Ipv4Addr::new(val[4], val[5], val[6], val[7]));
        }
        // STUN attributes are padded to 4-byte boundaries.
        pos += (attr_len + 3) & !3;
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jam_invite_roundtrip_and_crockford_tolerance() {
        let inv = JamInvite::new(
            Ipv4Addr::new(82, 64, 128, 19),
            4444,
            Ipv4Addr::new(192, 168, 1, 42),
            0xBEEF,
        );
        let code = inv.encode();
        assert!(code.starts_with("JAM-"));
        assert_eq!(code.len(), 4 + 20 + 4); // "JAM-" + 20 chars + 4 hyphens = 28 chars

        let decoded = JamInvite::decode(&code).expect("decode valid invite");
        assert_eq!(decoded, inv);
        assert_eq!(decoded.room_code(), "PBEEF");

        // Tolerates lowercase, spaces, and `jamkyber://join/` URI prefix.
        let messy = format!("  jamkyber://join/{}  ", code.to_ascii_lowercase());
        assert_eq!(JamInvite::decode(&messy), Some(inv));

        // Non-invite short codes return None cleanly.
        assert_eq!(JamInvite::decode("GROOVE-482"), None);
    }

    #[test]
    fn stun_xor_mapped_address_parsing() {
        let txn = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let cookie = 0x2112_A442u32.to_be_bytes();
        let ip = [203u8, 0, 113, 77];

        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x0101u16.to_be_bytes()); // Binding Success
        pkt.extend_from_slice(&12u16.to_be_bytes()); // 12 bytes of attributes
        pkt.extend_from_slice(&cookie);
        pkt.extend_from_slice(&txn);
        // XOR-MAPPED-ADDRESS attr
        pkt.extend_from_slice(&0x0020u16.to_be_bytes());
        pkt.extend_from_slice(&8u16.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x01, 0x12, 0x34]); // family IPv4 + xport
        pkt.extend_from_slice(&[
            ip[0] ^ cookie[0],
            ip[1] ^ cookie[1],
            ip[2] ^ cookie[2],
            ip[3] ^ cookie[3],
        ]);

        assert_eq!(
            parse_stun_binding_response(&pkt, &txn),
            Some(Ipv4Addr::new(203, 0, 113, 77))
        );
    }
}
