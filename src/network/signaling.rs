//! Room Code Rendezvous Signaling & Zero-Copy UDP Relay Protocol.
//!
//! Allows non-technical musicians to join a 2–4 person Full Mesh simply by entering a short
//! room code (e.g. `GROOVE-42`):
//! 1. Discovers each musician's NAT-mapped public `IP:Port` (STUN-style) on the exact same
//!    UDP socket used by Kyber QUIC (`MuxUdpSocket`).
//! 2. Broadcasts room membership (`RoomRoster`) with musician names, instruments, public + LAN
//!    addresses so peers perform simultaneous UDP hole-punching and deterministic connecting
//!    (`local_peer_id < remote_peer_id` connects, avoiding double connections).
//! 3. Provides automatic zero-copy UDP relay forwarding (`RELAY_MAGIC`) whenever a peer is behind
//!    a strict symmetric/corporate NAT that blocks direct hole-punching.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::{debug, info};

use crate::config::normalize_room_code;
use crate::network::mux_socket::{RELAY_HEADER_LEN, RELAY_MAGIC, SIG_MAGIC, room_code_hash};

/// Maximum musicians allowed in a single jam room.
pub const MAX_ROOM_SIZE: usize = 4;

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
    },
    /// Client -> Server: Gracefully leave a room.
    Leave { room_code: String, peer_id: u16 },
    /// Server -> Client: Current list of musicians in the room + caller's observed public addr.
    Roster {
        room_code: String,
        your_public_addr: SocketAddr,
        peers: Vec<RoomPeerInfo>,
    },
    /// Server -> Client: Error (e.g. room full).
    Error { message: String },
}

/// Best-effort discovery of the machine's primary LAN IPv4 address (no external packets sent).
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
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local_port);
    if !addrs.contains(&loopback) {
        addrs.push(loopback);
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

/// Runs the lightweight headless Room Code Rendezvous + UDP Relay server on the given UDP socket.
/// Used by both the standalone `jam-kyber-server` binary and automated integration tests.
pub async fn run_rendezvous_server(
    socket: UdpSocket,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let local_addr = socket.local_addr()?;
    info!(%local_addr, "Jam Kyber Rendezvous & Relay server listening");

    let mut rooms: HashMap<String, ServerRoom> = HashMap::new();
    let mut hash_to_room: HashMap<u16, String> = HashMap::new();
    let mut addr_to_peer: HashMap<SocketAddr, (String, u16)> = HashMap::new();

    let mut buf = [0u8; 2048];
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
                        broadcast_roster(&socket, room).await;
                    }
                }
                rooms.retain(|_, room| !room.peers.is_empty());
                hash_to_room.retain(|_, code| rooms.contains_key(code));
                addr_to_peer.retain(|_, (code, pid)| {
                    rooms.get(code).is_some_and(|r| r.peers.contains_key(pid))
                });
            }
            res = socket.recv_from(&mut buf) => {
                let (n, from) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        debug!("Rendezvous UDP recv error: {e}");
                        continue;
                    }
                };

                // Fast path: Zero-copy UDP Relay packet (`[0x00, 'J', 'K', 'R', room_hash(2), dest_peer_id(2), quic...]`).
                if n > RELAY_HEADER_LEN && buf[0..4] == RELAY_MAGIC {
                    let room_hash = u16::from_le_bytes([buf[4], buf[5]]);
                    let dest_peer_id = u16::from_le_bytes([buf[6], buf[7]]);

                    if let Some((src_room_code, src_peer_id)) = addr_to_peer.get(&from)
                        && let Some(room) = rooms.get(src_room_code)
                        && room.hash == room_hash
                        && let Some(dest) = room.peers.get(&dest_peer_id)
                    {
                        let dest_addr = dest.info.public_addr;
                        // Rewrite bytes 6..8 to `src_peer_id` so receiver identifies the sender.
                        buf[6..8].copy_from_slice(&src_peer_id.to_le_bytes());
                        let _ = socket.send_to(&buf[..n], dest_addr).await;
                    } else if let Some(room_code) = hash_to_room.get(&room_hash)
                        && let Some(room) = rooms.get(room_code)
                        && let Some((&src_peer_id, _)) = room.peers.iter().find(|(_, e)| e.info.public_addr == from)
                        && let Some(dest) = room.peers.get(&dest_peer_id)
                    {
                        let dest_addr = dest.info.public_addr;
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
                                    },
                                    last_seen: Instant::now(),
                                },
                            );
                            addr_to_peer.insert(from, (code.clone(), peer_id));

                            if is_new {
                                info!(room = %code, peer_id = format_args!("{peer_id:04X}"), %from, "Musician joined room");
                                broadcast_roster(&socket, room).await;
                            } else {
                                // Heartbeat: reply directly with current roster to this peer.
                                send_roster_to(&socket, room, from).await;
                            }
                        }
                        SignalMessage::Leave { room_code, peer_id } => {
                            let code = normalize_room_code(&room_code);
                            if let Some(room) = rooms.get_mut(&code)
                                && room.peers.remove(&peer_id).is_some()
                            {
                                info!(room = %code, peer_id = format_args!("{peer_id:04X}"), "Musician left room");
                                broadcast_roster(&socket, room).await;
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

async fn send_signal_msg(socket: &UdpSocket, target: SocketAddr, msg: &SignalMessage) {
    if let Ok(json) = serde_json::to_vec(msg) {
        let mut pkt = Vec::with_capacity(4 + json.len());
        pkt.extend_from_slice(&SIG_MAGIC);
        pkt.extend_from_slice(&json);
        let _ = socket.send_to(&pkt, target).await;
    }
}

async fn send_roster_to(socket: &UdpSocket, room: &ServerRoom, target: SocketAddr) {
    let peers: Vec<RoomPeerInfo> = room.peers.values().map(|e| e.info.clone()).collect();
    send_signal_msg(
        socket,
        target,
        &SignalMessage::Roster {
            room_code: room.code.clone(),
            your_public_addr: target,
            peers,
        },
    )
    .await;
}

async fn broadcast_roster(socket: &UdpSocket, room: &ServerRoom) {
    let peers: Vec<RoomPeerInfo> = room.peers.values().map(|e| e.info.clone()).collect();
    for entry in room.peers.values() {
        send_signal_msg(
            socket,
            entry.info.public_addr,
            &SignalMessage::Roster {
                room_code: room.code.clone(),
                your_public_addr: entry.info.public_addr,
                peers: peers.clone(),
            },
        )
        .await;
    }
}
