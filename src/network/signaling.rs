//! Room Code Rendezvous Signaling & Zero-Copy UDP Relay Protocol (Dual-Stack IPv4 + IPv6).
//!
//! Allows non-technical musicians to join a 2–8 person Full Mesh simply by entering an invite
//! or room code:
//! 1. Discovers each musician's NAT-mapped public `IP:Port` (IPv4 or IPv6) on the exact same
//!    UDP socket used by Kyber QUIC (`MuxUdpSocket`).
//! 2. Broadcasts room membership (`RoomRoster`) with musician names, instruments, TLS cert
//!    SHA-256 fingerprints, and public + LAN + global IPv6 addresses so peers perform direct
//!    IPv6 / hole-punched IPv4 connecting (`local_peer_id < remote_peer_id` dials).
//! 3. Provides automatic zero-copy UDP relay forwarding (`RELAY_MAGIC`) whenever a peer is behind
//!    a strict symmetric/corporate NAT that blocks direct connections.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::{debug, info};

use crate::config::normalize_room_code;
use crate::network::invite::discover_local_global_ipv6;
use crate::network::mux_socket::{
    RELAY_HEADER_LEN, RELAY_MAGIC, SIG_MAGIC, adapt_addr_for_socket, canonicalize_addr,
    room_code_hash,
};

/// Maximum musicians allowed in a single jam room (raised from 4 to 8 with hardware video).
pub const MAX_ROOM_SIZE: usize = 8;

/// Maximum peers packed into a single UDP Roster datagram so every signaling packet stays well
/// under the 1280-byte IPv6 minimum MTU and Quinn's UDP receive slice size even with 8 musicians.
const ROSTER_CHUNK_SIZE: usize = 2;

/// Stale peer eviction timeout on the Rendezvous Server.
const PEER_TTL: Duration = Duration::from_secs(15);

/// Information about a musician currently inside a Room.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomPeerInfo {
    pub peer_id: u16,
    pub name: String,
    pub instrument: String,
    pub public_addr: SocketAddr,
    pub lan_addrs: Vec<SocketAddr>,
    /// Hex-encoded SHA-256 fingerprint of this peer's ephemeral X.509 certificate for TLS pinning.
    #[serde(default)]
    pub cert_sha256: String,
}

/// JSON signaling messages sent over `SIG_MAGIC` UDP frames.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum SignalMessage {
    /// Client -> Server: Join or refresh presence in a room.
    Join {
        room_code: String,
        peer_id: u16,
        name: String,
        instrument: String,
        lan_addrs: Vec<SocketAddr>,
        #[serde(default)]
        cert_sha256: String,
    },
    /// Client -> Server: Gracefully leave a room.
    Leave { room_code: String, peer_id: u16 },
    /// Server -> Client: Current list (or MTU-safe chunk) of musicians in the room + caller's observed public addr.
    Roster {
        room_code: String,
        your_public_addr: SocketAddr,
        #[serde(default)]
        total_peers: usize,
        peers: Vec<RoomPeerInfo>,
    },
    /// Server -> Client: Error (e.g. room full).
    Error { message: String },
}

/// Best-effort discovery of the machine's primary LAN IPv4 + global IPv6 addresses
/// (no external packets sent).
pub fn discover_lan_addrs(local_port: u16) -> Vec<SocketAddr> {
    let mut addrs = Vec::new();
    if let Ok(sock) = StdUdpSocket::bind("0.0.0.0:0")
        && sock.connect("8.8.8.8:80").is_ok()
        && let Ok(local) = sock.local_addr()
        && let IpAddr::V4(ip) = local.ip()
        && !ip.is_unspecified()
    {
        addrs.push(SocketAddr::new(IpAddr::V4(ip), local_port));
    }
    if let Some(v6) = discover_local_global_ipv6() {
        let a = SocketAddr::new(IpAddr::V6(v6), local_port);
        if !addrs.contains(&a) {
            addrs.push(a);
        }
    }
    let loopback_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local_port);
    if !addrs.contains(&loopback_v4) {
        addrs.push(loopback_v4);
    }
    let loopback_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), local_port);
    if !addrs.contains(&loopback_v6) {
        addrs.push(loopback_v6);
    }
    addrs
}

struct ServerPeerEntry {
    info: RoomPeerInfo,
    last_seen: Instant,
}

struct ServerRoom {
    code: String,
    hash: u16,
    peers: HashMap<u16, ServerPeerEntry>,
}

/// Runs the lightweight headless Room Code Rendezvous + UDP Relay server on the given UDP socket
/// (supports dual-stack IPv4 + IPv6 sockets transparently).
pub async fn run_rendezvous_server(
    socket: UdpSocket,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let local_addr = socket.local_addr()?;
    let is_v6_socket = local_addr.is_ipv6();
    info!(%local_addr, is_v6_socket, "Jam Kyber Rendezvous & Relay server listening");

    let mut rooms: HashMap<String, ServerRoom> = HashMap::new();
    let mut hash_to_room: HashMap<u16, String> = HashMap::new();
    let mut addr_to_peer: HashMap<SocketAddr, (String, u16)> = HashMap::new();

    let mut buf = [0u8; 4096];
    let mut cleanup_tick = tokio::time::interval(Duration::from_secs(3));

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = cleanup_tick.tick() => {
                let now = Instant::now();
                let mut changed_rooms: Vec<String> = Vec::new();
                for (code, room) in &mut rooms {
                    let before = room.peers.len();
                    room.peers.retain(|_, entry| now.duration_since(entry.last_seen) < PEER_TTL);
                    if room.peers.len() != before {
                        changed_rooms.push(code.clone());
                    }
                }
                for code in changed_rooms {
                    if let Some(room) = rooms.get(&code) {
                        broadcast_roster(&socket, is_v6_socket, room).await;
                    }
                }
                rooms.retain(|_, room| !room.peers.is_empty());
                hash_to_room.retain(|_, code| rooms.contains_key(code));
                addr_to_peer.retain(|_, (code, pid)| {
                    rooms.get(code).is_some_and(|r| r.peers.contains_key(pid))
                });
            }
            res = socket.recv_from(&mut buf) => {
                let (n, raw_from) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        debug!("Rendezvous UDP recv error: {e}");
                        continue;
                    }
                };
                let from = canonicalize_addr(raw_from);

                // Fast path: Zero-copy UDP Relay packet (`[0x00, 'J', 'K', 'R', room_hash(2), dest_peer_id(2), quic...]`).
                if n > RELAY_HEADER_LEN && buf[0..4] == RELAY_MAGIC {
                    let room_hash = u16::from_le_bytes([buf[4], buf[5]]);
                    let dest_peer_id = u16::from_le_bytes([buf[6], buf[7]]);

                    if let Some((src_room_code, src_peer_id)) = addr_to_peer.get(&from)
                        && let Some(room) = rooms.get(src_room_code)
                        && room.hash == room_hash
                        && let Some(dest) = room.peers.get(&dest_peer_id)
                    {
                        let dest_addr = adapt_addr_for_socket(dest.info.public_addr, is_v6_socket);
                        // Rewrite bytes 6..8 to `src_peer_id` so receiver identifies the sender.
                        buf[6..8].copy_from_slice(&src_peer_id.to_le_bytes());
                        let _ = socket.send_to(&buf[..n], dest_addr).await;
                    } else if let Some(room_code) = hash_to_room.get(&room_hash)
                        && let Some(room) = rooms.get(room_code)
                        && let Some((&src_peer_id, _)) = room.peers.iter().find(|(_, e)| e.info.public_addr == from)
                        && let Some(dest) = room.peers.get(&dest_peer_id)
                    {
                        let dest_addr = adapt_addr_for_socket(dest.info.public_addr, is_v6_socket);
                        buf[6..8].copy_from_slice(&src_peer_id.to_le_bytes());
                        let _ = socket.send_to(&buf[..n], dest_addr).await;
                    }
                    continue;
                }

                // Signaling path: JSON `SignalMessage` (`[0x00, 'J', 'K', 'S', json...]`).
                if n > 4 && buf[0..4] == SIG_MAGIC {
                    let Ok(msg) = serde_json::from_slice::<SignalMessage>(&buf[4..n]) else {
                        continue;
                    };
                    match msg {
                        SignalMessage::Join {
                            room_code,
                            peer_id,
                            name,
                            instrument,
                            lan_addrs,
                            cert_sha256,
                        } => {
                            let code = normalize_room_code(&room_code);
                            if code.is_empty() || peer_id == 0 {
                                continue;
                            }
                            let hash = room_code_hash(&code);
                            let room = rooms.entry(code.clone()).or_insert_with(|| ServerRoom {
                                code: code.clone(),
                                hash,
                                peers: HashMap::new(),
                            });
                            hash_to_room.insert(hash, code.clone());

                            if !room.peers.contains_key(&peer_id) && room.peers.len() >= MAX_ROOM_SIZE {
                                send_signal_msg(
                                    &socket,
                                    is_v6_socket,
                                    from,
                                    &SignalMessage::Error {
                                        message: format!(
                                            "Room {code} is full (max {MAX_ROOM_SIZE} musicians)"
                                        ),
                                    },
                                )
                                .await;
                                continue;
                            }

                            let is_new = !room.peers.contains_key(&peer_id);
                            room.peers.insert(
                                peer_id,
                                ServerPeerEntry {
                                    info: RoomPeerInfo {
                                        peer_id,
                                        name,
                                        instrument,
                                        public_addr: from,
                                        lan_addrs,
                                        cert_sha256,
                                    },
                                    last_seen: Instant::now(),
                                },
                            );
                            addr_to_peer.insert(from, (code.clone(), peer_id));

                            if is_new {
                                info!(room = %code, peer_id = format_args!("{peer_id:04X}"), %from, "Musician joined room");
                                broadcast_roster(&socket, is_v6_socket, room).await;
                            } else {
                                // Heartbeat: reply directly with current roster to this peer.
                                send_roster_to(&socket, is_v6_socket, room, from).await;
                            }
                        }
                        SignalMessage::Leave { room_code, peer_id } => {
                            let code = normalize_room_code(&room_code);
                            if let Some(room) = rooms.get_mut(&code)
                                && room.peers.remove(&peer_id).is_some()
                            {
                                info!(room = %code, peer_id = format_args!("{peer_id:04X}"), "Musician left room");
                                broadcast_roster(&socket, is_v6_socket, room).await;
                            }
                            addr_to_peer.remove(&from);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    Ok(())
}

async fn send_signal_msg(
    socket: &UdpSocket,
    is_v6_socket: bool,
    target: SocketAddr,
    msg: &SignalMessage,
) {
    if let Ok(json) = serde_json::to_vec(msg) {
        let mut pkt = Vec::with_capacity(4 + json.len());
        pkt.extend_from_slice(&SIG_MAGIC);
        pkt.extend_from_slice(&json);
        let adapted = adapt_addr_for_socket(target, is_v6_socket);
        let _ = socket.send_to(&pkt, adapted).await;
    }
}

async fn send_roster_to(
    socket: &UdpSocket,
    is_v6_socket: bool,
    room: &ServerRoom,
    target: SocketAddr,
) {
    let mut peers: Vec<RoomPeerInfo> = room.peers.values().map(|e| e.info.clone()).collect();
    peers.sort_by_key(|p| (p.public_addr != target, p.peer_id));
    let total_peers = peers.len();

    if peers.is_empty() {
        send_signal_msg(
            socket,
            is_v6_socket,
            target,
            &SignalMessage::Roster {
                room_code: room.code.clone(),
                your_public_addr: target,
                total_peers: 0,
                peers,
            },
        )
        .await;
        return;
    }

    for chunk in peers.chunks(ROSTER_CHUNK_SIZE) {
        send_signal_msg(
            socket,
            is_v6_socket,
            target,
            &SignalMessage::Roster {
                room_code: room.code.clone(),
                your_public_addr: target,
                total_peers,
                peers: chunk.to_vec(),
            },
        )
        .await;
    }
}

async fn broadcast_roster(socket: &UdpSocket, is_v6_socket: bool, room: &ServerRoom) {
    for entry in room.peers.values() {
        send_roster_to(socket, is_v6_socket, room, entry.info.public_addr).await;
    }
}
