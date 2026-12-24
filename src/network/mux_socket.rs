//! Dual-Stack (IPv4 + IPv6) Single-Socket UDP Multiplexer for `quinn::AsyncUdpSocket`.
//!
//! Shares ONE UDP socket simultaneously across:
//! 1. Direct QUIC traffic (both Audio `kymux` and dedicated Video `kymux-video` connections)
//! 2. Room Code Signaling / NAT Discovery (`[0x00, b'J', b'K', b'S']`)
//! 3. Bidirectional UDP Hole-Punching probes (`[0x00, b'J', b'K', b'P']`)
//! 4. Automatic End-to-End Encrypted UDP Relay fallback (`[0x00, b'J', b'K', b'R']`)
//!
//! When bound to `[::]:port` with `IPV6_V6ONLY = false`, a single socket serves BOTH native
//! IPv6 peers (sidestepping ISP shared-IPv4 / CGNAT restrictions such as Free's port ranges)
//! AND standard IPv4 peers via transparent IPv4-mapped IPv6 normalization.

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll, ready};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// 4-byte prefix for Room Code JSON signaling packets (`\0JKS`).
pub const SIG_MAGIC: [u8; 4] = [0x00, b'J', b'K', b'S'];

/// 4-byte prefix for UDP hole-punching probes (`\0JKP`).
pub const PUNCH_MAGIC: [u8; 4] = [0x00, b'J', b'K', b'P'];

/// 4-byte prefix for UDP relay encapsulation (`\0JKR` + `room_hash: u16` + `peer_id: u16`).
pub const RELAY_MAGIC: [u8; 4] = [0x00, b'J', b'K', b'R'];
pub const RELAY_HEADER_LEN: usize = 8;

/// Maps a 16-bit remote `peer_id` into a deterministic virtual IPv4 address in RFC 2544
/// `198.18.0.0/16` so Quinn treats relayed connections identically to direct UDP peers.
#[inline]
pub fn relay_virtual_addr(peer_id: u16) -> SocketAddr {
    let hi = (peer_id >> 8) as u8;
    let lo = (peer_id & 0xFF) as u8;
    SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(198, 18, hi, lo),
        40_000 + (peer_id % 10_000),
    ))
}

/// Returns `Some(peer_id)` if `addr` is a virtual relay address (`198.18.x.y` or `::ffff:198.18.x.y`).
#[inline]
pub fn relay_peer_id_from_addr(addr: SocketAddr) -> Option<u16> {
    let v4 = match addr.ip() {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(ip) => ip.to_ipv4_mapped()?,
    };
    let o = v4.octets();
    if o[0] == 198 && o[1] == 18 {
        Some(((o[2] as u16) << 8) | (o[3] as u16))
    } else {
        None
    }
}

#[inline]
pub fn is_relay_addr(addr: SocketAddr) -> bool {
    relay_peer_id_from_addr(addr).is_some()
}

/// Converts IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) back into canonical IPv4 `SocketAddr`.
#[inline]
pub fn canonicalize_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::V4(SocketAddrV4::new(v4, v6.port()))
            } else {
                addr
            }
        }
        SocketAddr::V4(_) => addr,
    }
}

/// Adapts a destination `SocketAddr` for sending on a socket whose local family is `is_v6_socket`.
/// On a dual-stack IPv6 socket (`IPV6_V6ONLY = false`), IPv4 destinations are sent via IPv4-mapped
/// IPv6 (`::ffff:a.b.c.d`), which works uniformly across macOS, Linux, and Windows.
#[inline]
pub fn adapt_addr_for_socket(addr: SocketAddr, is_v6_socket: bool) -> SocketAddr {
    if is_v6_socket {
        match addr {
            SocketAddr::V4(v4) => {
                SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
            }
            SocketAddr::V6(_) => addr,
        }
    } else {
        canonicalize_addr(addr)
    }
}

/// Binds a non-blocking `std::net::UdpSocket` with dual-stack (`IPV6_V6ONLY = false`) whenever
/// `addr` is `[::]:port`.
pub fn bind_std_udp_socket(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    match addr {
        SocketAddr::V6(v6) => {
            let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
            if v6.ip().is_unspecified() {
                let _ = sock.set_only_v6(false);
            }
            sock.set_nonblocking(true)?;
            sock.bind(&addr.into())?;
            Ok(sock.into())
        }
        SocketAddr::V4(_) => {
            let sock = std::net::UdpSocket::bind(addr)?;
            sock.set_nonblocking(true)?;
            Ok(sock)
        }
    }
}

/// Binds a dual-stack `[::]:port` Tokio UDP socket (accepting both IPv6 and IPv4), automatically
/// falling back to `0.0.0.0:port` if IPv6 is unavailable on the host OS.
pub fn bind_dual_stack_tokio(port: u16) -> io::Result<UdpSocket> {
    let v6_any = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    match bind_std_udp_socket(v6_any) {
        Ok(std_sock) => UdpSocket::from_std(std_sock),
        Err(_) => {
            let v4_any = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
            let std_sock = bind_std_udp_socket(v4_any)?;
            UdpSocket::from_std(std_sock)
        }
    }
}

/// Deterministic 16-bit hash of a normalized room code for compact 8-byte relay headers.
pub fn room_code_hash(room_code: &str) -> u16 {
    let mut h: u32 = 2166136261;
    for &b in room_code.as_bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    ((h >> 16) ^ (h & 0xFFFF)) as u16
}

/// Raw signaling datagram `(sender_addr, json_payload)` delivered by `MuxUdpSocket`.
pub type SignalDatagram = (SocketAddr, Vec<u8>);

/// Multiplexed Tokio UDP socket shared by `quinn::Endpoint` and the Room Signaling / Puncher.
#[derive(Debug)]
pub struct MuxUdpSocket {
    io: UdpSocket,
    is_v6: bool,
    sig_tx: mpsc::Sender<SignalDatagram>,
    relay_server: RwLock<Option<SocketAddr>>,
    active_room_hash: AtomicU16,
    /// Test-only hook to simulate a strict NAT blocking direct peer UDP traffic (forces relay).
    block_direct_quic: AtomicBool,
}

impl MuxUdpSocket {
    /// Binds a multiplexed UDP socket (dual-stack if `[::]:port`) and returns `(socket, signaling_rx)`.
    pub fn bind(addr: SocketAddr) -> io::Result<(Arc<Self>, mpsc::Receiver<SignalDatagram>)> {
        let std_sock = match bind_std_udp_socket(addr) {
            Ok(s) => s,
            Err(e) if addr.is_ipv6() && addr.ip().is_unspecified() => {
                // Graceful fallback to IPv4 if OS has IPv6 disabled.
                let fallback = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), addr.port());
                bind_std_udp_socket(fallback).map_err(|_| e)?
            }
            Err(e) => return Err(e),
        };
        let local = std_sock.local_addr()?;
        let io = UdpSocket::from_std(std_sock)?;
        let (sig_tx, sig_rx) = mpsc::channel(128);
        Ok((
            Arc::new(Self {
                io,
                is_v6: local.is_ipv6(),
                sig_tx,
                relay_server: RwLock::new(None),
                active_room_hash: AtomicU16::new(0),
                block_direct_quic: AtomicBool::new(false),
            }),
            sig_rx,
        ))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    pub fn is_dual_stack_v6(&self) -> bool {
        self.is_v6
    }

    /// Configures the active Rendezvous/Relay server address and current room hash.
    pub fn set_relay_context(&self, server: Option<SocketAddr>, room_code: Option<&str>) {
        if let Ok(mut g) = self.relay_server.write() {
            *g = server.map(canonicalize_addr);
        }
        let hash = room_code.map(room_code_hash).unwrap_or(0);
        self.active_room_hash.store(hash, Ordering::Relaxed);
    }

    /// Test helper: when enabled, drops direct non-relayed QUIC packets to simulate a strict NAT
    /// and exercise automatic UDP relay fallback end-to-end.
    pub fn set_block_direct_quic(&self, blocked: bool) {
        self.block_direct_quic.store(blocked, Ordering::Relaxed);
    }

    /// Sends a raw signaling JSON payload prefixed with `SIG_MAGIC` from this exact UDP socket.
    pub async fn send_signal(&self, server: SocketAddr, json_payload: &[u8]) -> io::Result<()> {
        let mut buf = Vec::with_capacity(4 + json_payload.len());
        buf.extend_from_slice(&SIG_MAGIC);
        buf.extend_from_slice(json_payload);
        let target = adapt_addr_for_socket(server, self.is_v6);
        self.io.send_to(&buf, target).await?;
        Ok(())
    }

    /// Fires a lightweight 6-byte UDP hole-punch probe from this exact UDP socket.
    pub async fn send_hole_punch(&self, target: SocketAddr, local_peer_id: u16) -> io::Result<()> {
        let mut buf = [0u8; 6];
        buf[0..4].copy_from_slice(&PUNCH_MAGIC);
        buf[4..6].copy_from_slice(&local_peer_id.to_le_bytes());
        let adapted = adapt_addr_for_socket(target, self.is_v6);
        self.io.send_to(&buf, adapted).await?;
        Ok(())
    }
}

#[derive(Debug)]
struct MuxUdpPoller(Arc<MuxUdpSocket>);

impl UdpPoller for MuxUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.io.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for MuxUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(MuxUdpPoller(self))
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if let Some(dest_peer_id) = relay_peer_id_from_addr(transmit.destination) {
            let server = self
                .relay_server
                .read()
                .ok()
                .and_then(|g| *g)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "no relay server"))?;

            let payload = transmit.contents;
            if RELAY_HEADER_LEN + payload.len() > 2048 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "relayed datagram exceeds 2048 bytes",
                ));
            }
            let mut stack_buf = [0u8; 2048];
            let room_hash = self.active_room_hash.load(Ordering::Relaxed);
            stack_buf[0..4].copy_from_slice(&RELAY_MAGIC);
            stack_buf[4..6].copy_from_slice(&room_hash.to_le_bytes());
            stack_buf[6..8].copy_from_slice(&dest_peer_id.to_le_bytes());
            stack_buf[RELAY_HEADER_LEN..RELAY_HEADER_LEN + payload.len()].copy_from_slice(payload);

            let adapted_srv = adapt_addr_for_socket(server, self.is_v6);
            self.io
                .try_send_to(&stack_buf[..RELAY_HEADER_LEN + payload.len()], adapted_srv)?;
            return Ok(());
        }

        if self.block_direct_quic.load(Ordering::Relaxed) {
            // Silently drop direct packets to simulate strict symmetric NAT firewall.
            return Ok(());
        }

        let target = adapt_addr_for_socket(transmit.destination, self.is_v6);
        self.io.try_send_to(transmit.contents, target)?;
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }

        loop {
            let buf: &mut [u8] = &mut bufs[0];
            let mut read_buf = ReadBuf::new(buf);
            let raw_from = ready!(self.io.poll_recv_from(cx, &mut read_buf))?;
            let from = canonicalize_addr(raw_from);
            let n = read_buf.filled().len();
            if n == 0 {
                continue;
            }

            if n >= 4 && buf[0..4] == SIG_MAGIC {
                let _ = self.sig_tx.try_send((from, buf[4..n].to_vec()));
                continue;
            }

            if n >= 4 && buf[0..4] == PUNCH_MAGIC {
                // NAT hole-punch probe received — pinhole is open; consume silently.
                continue;
            }

            if n > RELAY_HEADER_LEN && buf[0..4] == RELAY_MAGIC {
                let src_peer_id = u16::from_le_bytes([buf[6], buf[7]]);
                let payload_len = n - RELAY_HEADER_LEN;
                buf.copy_within(RELAY_HEADER_LEN..n, 0);
                meta[0] = RecvMeta {
                    addr: relay_virtual_addr(src_peer_id),
                    len: payload_len,
                    stride: payload_len,
                    ecn: None,
                    dst_ip: None,
                };
                return Poll::Ready(Ok(1));
            }

            if self.block_direct_quic.load(Ordering::Relaxed) {
                continue;
            }

            meta[0] = RecvMeta {
                addr: from,
                len: n,
                stride: n,
                ecn: None,
                dst_ip: None,
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
}
