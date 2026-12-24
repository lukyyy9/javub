//! Single-socket UDP Multiplexer for `quinn::AsyncUdpSocket`.
//!
//! Shares ONE UDP socket simultaneously across:
//! 1. Direct QUIC traffic (standard RFC 9000 packets, bit `0x40` set)
//! 2. Room Code Signaling / NAT Discovery (`[0x00, b'J', b'K', b'S']`)
//! 3. Bidirectional UDP Hole-Punching probes (`[0x00, b'J', b'K', b'P']`)
//! 4. Automatic End-to-End Encrypted UDP Relay fallback (`[0x00, b'J', b'K', b'R']`)
//!
//! Because byte 0 of all Jam Kyber control/relay packets is `0x00` (QUIC Fixed Bit `0x40` == 0),
//! they can never collide with valid QUIC packets.

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll, ready};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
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

/// Returns `Some(peer_id)` if `addr` is a virtual relay address (`198.18.x.y`).
#[inline]
pub fn relay_peer_id_from_addr(addr: SocketAddr) -> Option<u16> {
    match addr.ip() {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            if o[0] == 198 && o[1] == 18 {
                Some(((o[2] as u16) << 8) | (o[3] as u16))
            } else {
                None
            }
        }
        IpAddr::V6(_) => None,
    }
}

#[inline]
pub fn is_relay_addr(addr: SocketAddr) -> bool {
    relay_peer_id_from_addr(addr).is_some()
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
    sig_tx: mpsc::Sender<SignalDatagram>,
    relay_server: RwLock<Option<SocketAddr>>,
    active_room_hash: AtomicU16,
    /// Test-only hook to simulate a strict NAT blocking direct peer UDP traffic (forces relay).
    block_direct_quic: AtomicBool,
}

impl MuxUdpSocket {
    /// Binds a multiplexed IPv4 UDP socket and returns `(socket, signaling_rx)`.
    pub fn bind(addr: SocketAddr) -> io::Result<(Arc<Self>, mpsc::Receiver<SignalDatagram>)> {
        let std_sock = std::net::UdpSocket::bind(addr)?;
        std_sock.set_nonblocking(true)?;
        let io = UdpSocket::from_std(std_sock)?;
        let (sig_tx, sig_rx) = mpsc::channel(128);
        Ok((
            Arc::new(Self {
                io,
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

    /// Configures the active Rendezvous/Relay server address and current room hash.
    pub fn set_relay_context(&self, server: Option<SocketAddr>, room_code: Option<&str>) {
        if let Ok(mut g) = self.relay_server.write() {
            *g = server;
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
        self.io.send_to(&buf, server).await?;
        Ok(())
    }

    /// Fires a lightweight 6-byte UDP hole-punch probe from this exact UDP socket.
    pub async fn send_hole_punch(&self, target: SocketAddr, local_peer_id: u16) -> io::Result<()> {
        let mut buf = [0u8; 6];
        buf[0..4].copy_from_slice(&PUNCH_MAGIC);
        buf[4..6].copy_from_slice(&local_peer_id.to_le_bytes());
        self.io.send_to(&buf, target).await?;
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

            self.io
                .try_send_to(&stack_buf[..RELAY_HEADER_LEN + payload.len()], server)?;
            return Ok(());
        }

        if self.block_direct_quic.load(Ordering::Relaxed) {
            // Silently drop direct packets to simulate strict symmetric NAT firewall.
            return Ok(());
        }

        self.io
            .try_send_to(transmit.contents, transmit.destination)?;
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
            let from = ready!(self.io.poll_recv_from(cx, &mut read_buf))?;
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
