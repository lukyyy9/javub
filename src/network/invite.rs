//! Self-contained Jam Invite Codes (Dual-Stack IPv4 + IPv6 + Room Auth Secret),
//! pure-Rust RFC 5389 IPv4 & IPv6 STUN public IP discovery, and automatic UPnP IGD port forwarding.
//!
//! Enables a 100% zero-Docker, zero-command, zero-third-party-server Host experience:
//! - Discovers Public IPv4 (UPnP + STUN), LAN IPv4, AND Global IPv6 (local interface + IPv6 STUN)
//!   so ISPs with shared/restricted IPv4 port ranges (such as Free) connect directly over IPv6!
//! - Embeds a 64-bit cryptographic `room_secret` into the `JAM2-...` invite code (never sent to
//!   any signaling/relay server) for true end-to-end mutual peer authentication.
//! - Backward-compatible with legacy `JAM-...` v1 invite codes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::time::Duration;

use igd_next::aio::Gateway;
use igd_next::aio::tokio::{Tokio as IgdTokio, search_gateway};
use igd_next::{PortMappingProtocol, SearchOptions};
use tokio::net::UdpSocket;
use tracing::{debug, info, warn};

/// Crockford Base32 alphabet (omits confusing I, L, O, U).
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Binary length of a legacy v1 `JamInvite`: 4B public IPv4 + 2B port + 4B LAN IPv4 + 2B room PIN.
const INVITE_V1_RAW_LEN: usize = 12;

const FLAG_HAS_PUB_V4: u8 = 0x01;
const FLAG_HAS_LAN_V4: u8 = 0x02;
const FLAG_HAS_PUB_V6: u8 = 0x04;
const FLAG_HAS_SECRET: u8 = 0x08;

/// Returns `true` if `ip` is a globally routable unicast IPv6 address (excludes loopback,
/// unspecified, link-local `fe80::/10`, unique-local `fc00::/7`, multicast, and IPv4-mapped).
#[inline]
pub fn is_global_unicast_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.to_ipv4_mapped().is_some()
    {
        return false;
    }
    let seg0 = ip.segments()[0];
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
    !is_link_local && !is_unique_local
}

/// Self-contained invite code carrying everything a friend needs to join a host's room
/// on LAN, direct IPv6 Internet, or UPnP IPv4 Internet, plus an out-of-band room auth secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JamInvite {
    pub public_ip: Option<Ipv4Addr>,
    /// External IPv4 UDP port (may differ from `local_port` when UPnP assigns a dynamic port).
    pub ext_ipv4_port: u16,
    pub lan_ip: Option<Ipv4Addr>,
    /// Local Rendezvous UDP port (used for LAN IPv4 and direct global IPv6).
    pub local_port: u16,
    pub public_ipv6: Option<Ipv6Addr>,
    pub pin: u16,
    /// Out-of-band 64-bit shared secret for mutual peer authentication (never sent to signaling!).
    pub room_secret: [u8; 8],
}

impl JamInvite {
    /// Convenience constructor for IPv4-only invites (e.g. local tests).
    pub fn new(public_ip: Ipv4Addr, port: u16, lan_ip: Ipv4Addr, pin: u16) -> Self {
        Self {
            public_ip: (!public_ip.is_unspecified()).then_some(public_ip),
            ext_ipv4_port: port,
            lan_ip: (!lan_ip.is_unspecified()).then_some(lan_ip),
            local_port: port,
            public_ipv6: None,
            pin,
            room_secret: rand::random(),
        }
    }

    /// Full dual-stack constructor supporting Public IPv4 (with optional dynamic UPnP port),
    /// LAN IPv4, Global IPv6, PIN, and explicit 64-bit cryptographic `room_secret`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_dual_stack(
        public_ip: Option<Ipv4Addr>,
        ext_ipv4_port: u16,
        lan_ip: Option<Ipv4Addr>,
        local_port: u16,
        public_ipv6: Option<Ipv6Addr>,
        pin: u16,
        room_secret: [u8; 8],
    ) -> Self {
        Self {
            public_ip: public_ip.filter(|ip| !ip.is_unspecified()),
            ext_ipv4_port,
            lan_ip: lan_ip.filter(|ip| !ip.is_unspecified()),
            local_port,
            public_ipv6: public_ipv6.filter(|ip| !ip.is_unspecified()),
            pin,
            room_secret,
        }
    }

    /// Internal room code registered on the Host's embedded Rendezvous server.
    pub fn room_code(&self) -> String {
        format!("P{:04X}", self.pin)
    }

    /// Ordered candidate Rendezvous server addresses to race simultaneously:
    /// 1. LAN IPv4 (lowest latency on same Wi-Fi/Ethernet)
    /// 2. Global IPv6 (direct Internet P2P — bypasses CGNAT & ISP shared-IPv4 port limits!)
    /// 3. Public IPv4 (UPnP Internet)
    pub fn candidate_server_addrs(&self) -> Vec<SocketAddr> {
        let mut addrs = Vec::with_capacity(3);
        if let Some(lan) = self.lan_ip
            && self.local_port != 0
        {
            addrs.push(SocketAddr::new(IpAddr::V4(lan), self.local_port));
        }
        if let Some(v6) = self.public_ipv6
            && self.local_port != 0
        {
            let a = SocketAddr::new(IpAddr::V6(v6), self.local_port);
            if !addrs.contains(&a) {
                addrs.push(a);
            }
        }
        if let Some(pub_v4) = self.public_ip {
            let p = if self.ext_ipv4_port != 0 {
                self.ext_ipv4_port
            } else {
                self.local_port
            };
            if p != 0 {
                let a = SocketAddr::new(IpAddr::V4(pub_v4), p);
                if !addrs.contains(&a) {
                    addrs.push(a);
                }
            }
        }
        addrs
    }

    /// Encodes into a human-friendly Crockford Base32 v2 invite code (`JAM2-XXXX-XXXX-...`)
    /// with CRC-8 integrity check.
    pub fn encode(&self) -> String {
        let mut flags = FLAG_HAS_SECRET;
        if self.public_ip.is_some() {
            flags |= FLAG_HAS_PUB_V4;
        }
        if self.lan_ip.is_some() {
            flags |= FLAG_HAS_LAN_V4;
        }
        if self.public_ipv6.is_some() {
            flags |= FLAG_HAS_PUB_V6;
        }

        let mut raw = Vec::with_capacity(42);
        raw.push(flags);
        raw.extend_from_slice(&self.pin.to_be_bytes());
        raw.extend_from_slice(&self.local_port.to_be_bytes());
        raw.extend_from_slice(&self.room_secret);
        if let Some(v4) = self.public_ip {
            raw.extend_from_slice(&v4.octets());
            let ext_p = if self.ext_ipv4_port != 0 {
                self.ext_ipv4_port
            } else {
                self.local_port
            };
            raw.extend_from_slice(&ext_p.to_be_bytes());
        }
        if let Some(lan) = self.lan_ip {
            raw.extend_from_slice(&lan.octets());
        }
        if let Some(v6) = self.public_ipv6 {
            raw.extend_from_slice(&v6.octets());
        }
        let crc = crc8(&raw);
        raw.push(crc);

        let b32 = encode_crockford(&raw);
        let mut out = String::with_capacity(5 + b32.len() + b32.len() / 4);
        out.push_str("JAM2");
        for chunk in b32.as_bytes().chunks(4) {
            out.push('-');
            if let Ok(s) = std::str::from_utf8(chunk) {
                out.push_str(s);
            }
        }
        out
    }

    /// Decodes either a v2 (`JAM2-...`) or legacy v1 (`JAM-...`) invite code
    /// (case-insensitive, ignores spaces/dashes, Crockford tolerant).
    pub fn decode(input: &str) -> Option<Self> {
        let trimmed = input.trim();
        let stripped = trimmed
            .strip_prefix("jamkyber://join/")
            .or_else(|| trimmed.strip_prefix("JAMKYBER://JOIN/"))
            .unwrap_or(trimmed);

        let upper = stripped.to_ascii_uppercase();
        if let Some(body) = upper.strip_prefix("JAM2-") {
            return Self::decode_v2(body);
        }
        if let Some(body) = upper.strip_prefix("JAM-") {
            return Self::decode_v1(body);
        }
        None
    }

    fn decode_v2(body: &str) -> Option<Self> {
        let raw = decode_crockford(body)?;
        // Minimum: flags(1) + pin(2) + local_port(2) + crc8(1) = 6 bytes.
        if raw.len() < 6 {
            return None;
        }
        let expected_crc = *raw.last()?;
        let payload = &raw[..raw.len() - 1];
        if crc8(payload) != expected_crc {
            return None;
        }

        let flags = payload[0];
        let pin = u16::from_be_bytes([payload[1], payload[2]]);
        let local_port = u16::from_be_bytes([payload[3], payload[4]]);
        let mut pos = 5usize;

        let room_secret = if (flags & FLAG_HAS_SECRET) != 0 {
            if pos + 8 > payload.len() {
                return None;
            }
            let mut sec = [0u8; 8];
            sec.copy_from_slice(&payload[pos..pos + 8]);
            pos += 8;
            sec
        } else {
            derive_fallback_secret(&format!("P{pin:04X}"))
        };

        let (public_ip, ext_ipv4_port) = if (flags & FLAG_HAS_PUB_V4) != 0 {
            if pos + 6 > payload.len() {
                return None;
            }
            let ip = Ipv4Addr::new(
                payload[pos],
                payload[pos + 1],
                payload[pos + 2],
                payload[pos + 3],
            );
            let p = u16::from_be_bytes([payload[pos + 4], payload[pos + 5]]);
            pos += 6;
            (Some(ip), p)
        } else {
            (None, local_port)
        };

        let lan_ip = if (flags & FLAG_HAS_LAN_V4) != 0 {
            if pos + 4 > payload.len() {
                return None;
            }
            let ip = Ipv4Addr::new(
                payload[pos],
                payload[pos + 1],
                payload[pos + 2],
                payload[pos + 3],
            );
            pos += 4;
            Some(ip)
        } else {
            None
        };

        let public_ipv6 = if (flags & FLAG_HAS_PUB_V6) != 0 {
            if pos + 16 > payload.len() {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&payload[pos..pos + 16]);
            pos += 16;
            Some(Ipv6Addr::from(octets))
        } else {
            None
        };

        if pos != payload.len() {
            return None;
        }
        if local_port == 0 && ext_ipv4_port == 0 {
            return None;
        }

        Some(Self {
            public_ip,
            ext_ipv4_port,
            lan_ip,
            local_port,
            public_ipv6,
            pin,
            room_secret,
        })
    }

    fn decode_v1(body: &str) -> Option<Self> {
        let clean: Vec<u8> = body
            .bytes()
            .filter(|&b| b != b'-' && b != b' ' && b != b'\t' && b != b'\n' && b != b'\r')
            .collect();
        if clean.len() != 20 {
            return None;
        }
        let raw = decode_crockford_exact(&clean, INVITE_V1_RAW_LEN)?;
        let public_ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
        let port = u16::from_be_bytes([raw[4], raw[5]]);
        let lan_ip = Ipv4Addr::new(raw[6], raw[7], raw[8], raw[9]);
        let pin = u16::from_be_bytes([raw[10], raw[11]]);
        if port == 0 {
            return None;
        }

        Some(Self {
            public_ip: (!public_ip.is_unspecified()).then_some(public_ip),
            ext_ipv4_port: port,
            lan_ip: (!lan_ip.is_unspecified()).then_some(lan_ip),
            local_port: port,
            public_ipv6: None,
            pin,
            room_secret: derive_fallback_secret(&format!("P{pin:04X}")),
        })
    }
}

/// Derives a deterministic 8-byte room secret from a normalized short Room Code (for legacy v1
/// invites or external short-code servers where no random secret is embedded).
pub fn derive_fallback_secret(room_code: &str) -> [u8; 8] {
    let digest = ring::digest::digest(
        &ring::digest::SHA256,
        format!("jam-kyber-room-secret:{room_code}").as_bytes(),
    );
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest.as_ref()[..8]);
    out
}

fn crc8(data: &[u8]) -> u8 {
    let mut crc: u8 = 0x00;
    for &byte in data {
        crc ^= byte;
        for _ in 0..8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ 0x07;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn encode_crockford(raw: &[u8]) -> String {
    let mut out = Vec::with_capacity((raw.len() * 8).div_ceil(5));
    let mut bit_buf: u32 = 0;
    let mut bit_count: u32 = 0;
    for &byte in raw {
        bit_buf = (bit_buf << 8) | (byte as u32);
        bit_count += 8;
        while bit_count >= 5 {
            bit_count -= 5;
            let sym = ((bit_buf >> bit_count) & 0x1F) as usize;
            out.push(CROCKFORD[sym]);
        }
    }
    if bit_count > 0 {
        let sym = ((bit_buf << (5 - bit_count)) & 0x1F) as usize;
        out.push(CROCKFORD[sym]);
    }
    String::from_utf8(out).unwrap_or_default()
}

fn decode_crockford(body: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = body
        .bytes()
        .filter(|&b| b != b'-' && b != b' ' && b != b'\t' && b != b'\n' && b != b'\r')
        .collect();
    if clean.is_empty() {
        return None;
    }
    let expected_bytes = (clean.len() * 5) / 8;
    decode_crockford_exact(&clean, expected_bytes)
}

fn decode_crockford_exact(clean: &[u8], expected_bytes: usize) -> Option<Vec<u8>> {
    let mut raw = Vec::with_capacity(expected_bytes);
    let mut bit_buf: u32 = 0;
    let mut bit_count: u32 = 0;
    for &b in clean {
        let val = decode_crockford_byte(b)?;
        bit_buf = (bit_buf << 5) | (val as u32);
        bit_count += 5;
        while bit_count >= 8 && raw.len() < expected_bytes {
            bit_count -= 8;
            raw.push(((bit_buf >> bit_count) & 0xFF) as u8);
        }
    }
    if raw.len() != expected_bytes {
        return None;
    }
    Some(raw)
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

/// Result of automatic Host NAT & dual-stack IPv4/IPv6 setup (UPnP + IPv4/IPv6 STUN).
pub struct HostNatSetup {
    pub public_ip: Option<Ipv4Addr>,
    pub public_ipv6: Option<Ipv6Addr>,
    pub external_rendezvous_port: u16,
    pub upnp_open: bool,
    pub guard: Option<UpnpMappingGuard>,
}

/// Best-effort local interface global unicast IPv6 lookup (no packets sent).
pub fn discover_local_global_ipv6() -> Option<Ipv6Addr> {
    let sock = StdUdpSocket::bind("[::]:0").ok()?;
    sock.connect("[2606:4700:4700::1111]:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V6(v6) if is_global_unicast_ipv6(v6) => Some(v6),
        _ => None,
    }
}

/// Attempts automatic UPnP IGD UDP port forwarding on the Host's router AND discovers the Host's
/// public IPv4 + global IPv6 (via UPnP, local interface, and RFC 5389 IPv4/IPv6 STUN).
///
/// Even when an ISP uses shared IPv4 with restricted port ranges (like Free) and IPv4 UPnP fails,
/// global IPv6 discovery still gives direct Internet P2P reachability!
pub async fn setup_host_nat(
    lan_ip: Ipv4Addr,
    rendezvous_port: u16,
    quic_port: u16,
) -> HostNatSetup {
    let mut public_ip: Option<Ipv4Addr> = None;
    let mut external_rdv_port = rendezvous_port;
    let mut upnp_open = false;
    let mut guard: Option<UpnpMappingGuard> = None;

    // Kick off IPv6 discovery concurrently with UPnP.
    let local_v6 = discover_local_global_ipv6();
    let v6_stun_task = tokio::spawn(async move {
        if local_v6.is_some() {
            local_v6
        } else {
            stun_discover_public_ipv6().await
        }
    });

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
                        // Fallback: ask router for any free external UDP port (handles restricted ISP ranges).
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
                    } else if let Ok(ext_q) = gw
                        .add_any_port(
                            PortMappingProtocol::UDP,
                            quic_local,
                            3600,
                            "Jam Kyber Audio/Video",
                        )
                        .await
                    {
                        mapped_ports.push(ext_q);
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

    let public_ipv6 = v6_stun_task.await.ok().flatten();
    if let Some(v6) = public_ipv6 {
        info!(%v6, "Discovered global IPv6 address for direct Internet P2P");
    }

    if public_ip.is_none() && public_ipv6.is_none() {
        warn!(
            "Could not determine public IPv4 or IPv6 (offline or firewall blocked STUN); invite works on LAN"
        );
    }

    HostNatSetup {
        public_ip,
        public_ipv6,
        external_rendezvous_port: external_rdv_port,
        upnp_open,
        guard,
    }
}

/// Lightweight pure-Rust RFC 5389 STUN Binding Request to discover our public IPv4.
pub async fn stun_discover_public_ipv4() -> Option<Ipv4Addr> {
    match stun_discover_public_ip(false).await {
        Some(IpAddr::V4(v4)) => Some(v4),
        _ => None,
    }
}

/// Lightweight pure-Rust RFC 5389 STUN Binding Request to discover our global IPv6.
pub async fn stun_discover_public_ipv6() -> Option<Ipv6Addr> {
    match stun_discover_public_ip(true).await {
        Some(IpAddr::V6(v6)) if is_global_unicast_ipv6(v6) => Some(v6),
        _ => None,
    }
}

async fn stun_discover_public_ip(want_ipv6: bool) -> Option<IpAddr> {
    const STUN_SERVERS: &[&str] = &["stun.cloudflare.com:3478", "stun.l.google.com:19302"];

    let bind = if want_ipv6 { "[::]:0" } else { "0.0.0.0:0" };
    let sock = UdpSocket::bind(bind).await.ok()?;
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
        let Some(target) = addrs.find(|a| a.is_ipv6() == want_ipv6) else {
            continue;
        };
        if sock.send_to(&req, target).await.is_err() {
            continue;
        }
        let mut resp = [0u8; 256];
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(800), sock.recv_from(&mut resp)).await
            && let Some(ip) = parse_stun_binding_response_ip(&resp[..n], &txn_id)
        {
            return Some(ip);
        }
    }

    None
}

/// Parses an RFC 5389 STUN Binding Success Response for IPv4 `XOR-MAPPED-ADDRESS` / `MAPPED-ADDRESS`.
pub fn parse_stun_binding_response(buf: &[u8], expected_txn: &[u8; 12]) -> Option<Ipv4Addr> {
    match parse_stun_binding_response_ip(buf, expected_txn) {
        Some(IpAddr::V4(v4)) => Some(v4),
        _ => None,
    }
}

/// Parses an RFC 5389 STUN Binding Success Response for either IPv4 (family `0x01`) or
/// IPv6 (family `0x02`) `XOR-MAPPED-ADDRESS` or `MAPPED-ADDRESS`.
pub fn parse_stun_binding_response_ip(buf: &[u8], expected_txn: &[u8; 12]) -> Option<IpAddr> {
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
        // XOR-MAPPED-ADDRESS (0x0020)
        if attr_type == 0x0020 {
            let cookie = 0x2112_A442u32.to_be_bytes();
            if attr_len >= 8 && val[1] == 0x01 {
                return Some(IpAddr::V4(Ipv4Addr::new(
                    val[4] ^ cookie[0],
                    val[5] ^ cookie[1],
                    val[6] ^ cookie[2],
                    val[7] ^ cookie[3],
                )));
            }
            if attr_len >= 20 && val[1] == 0x02 {
                let mut mask = [0u8; 16];
                mask[0..4].copy_from_slice(&cookie);
                mask[4..16].copy_from_slice(expected_txn);
                let mut octets = [0u8; 16];
                for i in 0..16 {
                    octets[i] = val[4 + i] ^ mask[i];
                }
                return Some(IpAddr::V6(Ipv6Addr::from(octets)));
            }
        }
        // MAPPED-ADDRESS (0x0001)
        if attr_type == 0x0001 {
            if attr_len >= 8 && val[1] == 0x01 {
                return Some(IpAddr::V4(Ipv4Addr::new(val[4], val[5], val[6], val[7])));
            }
            if attr_len >= 20 && val[1] == 0x02 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&val[4..20]);
                return Some(IpAddr::V6(Ipv6Addr::from(octets)));
            }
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
    fn jam_invite_v2_dual_stack_and_secret_roundtrip_plus_v1_compat() {
        let v6: Ipv6Addr = "2a01:e0a:123:4560::42".parse().unwrap();
        let secret = [0x11, 0x22, 0x33, 0x44, 0xAA, 0xBB, 0xCC, 0xDD];
        let inv = JamInvite::new_dual_stack(
            Some(Ipv4Addr::new(82, 64, 128, 19)),
            19444,
            Some(Ipv4Addr::new(192, 168, 1, 42)),
            4444,
            Some(v6),
            0xBEEF,
            secret,
        );
        let code = inv.encode();
        assert!(code.starts_with("JAM2-"));

        let decoded = JamInvite::decode(&code).expect("decode v2 invite");
        assert_eq!(decoded, inv);
        assert_eq!(decoded.room_code(), "PBEEF");

        // Candidate ordering: LAN IPv4 -> Global IPv6 (local_port) -> Public IPv4 (ext_ipv4_port).
        let cands = decoded.candidate_server_addrs();
        assert_eq!(
            cands,
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), 4444),
                SocketAddr::new(IpAddr::V6(v6), 4444),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(82, 64, 128, 19)), 19444),
            ]
        );

        // Tolerates lowercase, spaces, and `jamkyber://join/` URI prefix.
        let messy = format!("  jamkyber://join/{}  ", code.to_ascii_lowercase());
        assert_eq!(JamInvite::decode(&messy), Some(inv));

        // Corrupting one char fails CRC-8 cleanly.
        let mut corrupted = code.clone();
        corrupted.pop();
        corrupted.push('Z');
        if corrupted != code {
            assert_eq!(JamInvite::decode(&corrupted), None);
        }

        // Legacy v1 invite code still decodes cleanly!
        let v1_raw = [82u8, 64, 128, 19, 0x11, 0x5C, 192, 168, 1, 42, 0xBE, 0xEF];
        let v1_b32 = encode_crockford(&v1_raw);
        let v1_code = format!(
            "JAM-{}-{}-{}-{}-{}",
            &v1_b32[0..4],
            &v1_b32[4..8],
            &v1_b32[8..12],
            &v1_b32[12..16],
            &v1_b32[16..20]
        );
        let v1_dec = JamInvite::decode(&v1_code).expect("decode legacy v1 invite");
        assert_eq!(v1_dec.public_ip, Some(Ipv4Addr::new(82, 64, 128, 19)));
        assert_eq!(v1_dec.lan_ip, Some(Ipv4Addr::new(192, 168, 1, 42)));
        assert_eq!(v1_dec.local_port, 4444);
        assert_eq!(v1_dec.pin, 0xBEEF);

        // Non-invite short codes return None cleanly.
        assert_eq!(JamInvite::decode("GROOVE-482"), None);
    }

    #[test]
    fn stun_xor_mapped_address_parsing_ipv4_and_ipv6() {
        let txn = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let cookie = 0x2112_A442u32.to_be_bytes();
        let ip = [203u8, 0, 113, 77];

        // IPv4
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x0101u16.to_be_bytes());
        pkt.extend_from_slice(&12u16.to_be_bytes());
        pkt.extend_from_slice(&cookie);
        pkt.extend_from_slice(&txn);
        pkt.extend_from_slice(&0x0020u16.to_be_bytes());
        pkt.extend_from_slice(&8u16.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x01, 0x12, 0x34]);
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

        // IPv6 (family 0x02, XOR with cookie || txn)
        let v6: Ipv6Addr = "2a01:e0a:abcd:1234::77".parse().unwrap();
        let mut mask = [0u8; 16];
        mask[0..4].copy_from_slice(&cookie);
        mask[4..16].copy_from_slice(&txn);
        let mut xored = [0u8; 16];
        for (i, b) in v6.octets().iter().enumerate() {
            xored[i] = b ^ mask[i];
        }
        let mut pkt6 = Vec::new();
        pkt6.extend_from_slice(&0x0101u16.to_be_bytes());
        pkt6.extend_from_slice(&24u16.to_be_bytes());
        pkt6.extend_from_slice(&cookie);
        pkt6.extend_from_slice(&txn);
        pkt6.extend_from_slice(&0x0020u16.to_be_bytes());
        pkt6.extend_from_slice(&20u16.to_be_bytes());
        pkt6.extend_from_slice(&[0x00, 0x02, 0x12, 0x34]);
        pkt6.extend_from_slice(&xored);
        assert_eq!(
            parse_stun_binding_response_ip(&pkt6, &txn),
            Some(IpAddr::V6(v6))
        );
    }
}
