//! P2P Full Mesh connection manager over Kyber QUIC (`kynet`) + Room Code Rendezvous,
//! UDP Hole-Punching, Automatic Relay Fallback, and PeerHello Identity Exchange.
//!
//! - **Audio TX**: Reads `AudioFrame` from RT `rtrb::Consumer`, packs 140-byte Little-Endian
//!   `AudioPacket`, broadcasts via unreliable **QUIC Datagrams** to all connected peers.
//! - **Audio RX**: Receives QUIC Datagrams, parses `AudioPacket`, pushes into each peer's
//!   RT-safe `rtrb::Producer<AudioPacket>` consumed by `audio_out`'s Jitter Buffer.
//! - **Video TX/RX**: Best-effort H.264 frames transmitted on dedicated **QUIC Unidirectional
//!   Streams** (strictly isolated from audio datagrams; bounded drop-on-congestion queues).
//! - **Control / PeerHello**: Musician name & instrument exchanged once over a **QUIC
//!   Bidirectional Stream** so friends see `"Alex · Bass"` instead of raw IP addresses.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use kynet::Connection;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch};
use tracing::{debug, error, info, warn};

use crate::audio::output::{AudioOutCommand, AudioOutRouter};
use crate::config::normalize_room_code;
use crate::network::KyberP2pEndpoint;
use crate::network::invite::{JamInvite, UpnpMappingGuard, setup_host_nat};
use crate::network::mux_socket::{
    MuxUdpSocket, is_relay_addr, relay_peer_id_from_addr, relay_virtual_addr,
};
use crate::network::signaling::{
    RoomPeerInfo, SignalMessage, discover_lan_addrs, run_rendezvous_server,
};
use crate::protocol::{AUDIO_PACKET_SIZE, AudioFrame, AudioPacket, VIDEO_HEADER_SIZE, VideoHeader};
use crate::state::{AppSharedState, HostReachability, PeerHandle};
use crate::video::EncodedVideoFrame;
use crate::video::decode::VideoDecoderHandle;

/// Bounded capacity of the per-peer RT audio packet ring buffer (`rtrb`).
const PEER_AUDIO_RING_CAPACITY: usize = 64;

/// Bounded capacity for encoded video frames arriving from capture thread (spec: size 2).
pub const VIDEO_TX_CHANNEL_CAPACITY: usize = 2;

/// Direct P2P QUIC handshake timeout before automatically falling back to UDP Relay.
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_millis(2200);

/// Lightweight musician metadata exchanged over a QUIC bidirectional stream upon connect.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PeerHello {
    peer_id: u16,
    name: String,
    instrument: String,
}

/// Commands sent from UI/controller to the P2P mesh actor.
#[derive(Debug)]
pub enum MeshCommand {
    StartServer {
        addr: SocketAddr,
    },
    ConnectPeer {
        addr: SocketAddr,
        cert_hash: Option<String>,
    },
    DisconnectPeer {
        peer_id: u16,
    },
    /// 1-click self-hosted Jam Room: starts embedded Rendezvous + UDP Relay inside the app,
    /// opens router UDP ports via UPnP, discovers public IP via STUN, and generates a single
    /// self-contained `JAM-...` invite code.
    CreateHostedRoom {
        /// Preferred UDP port for the embedded Rendezvous server (0 = ephemeral, 4444 = default).
        preferred_port: u16,
        /// Skips external UPnP/STUN network probes (used in fast offline localhost tests).
        local_only: bool,
    },
    /// Joins either a self-contained `JAM-...` invite code (racing LAN + Public IP) or falls back
    /// to a short room code on an optional external server.
    JoinInviteCode {
        invite_or_room: String,
        fallback_server: Option<String>,
    },
    JoinRoom {
        server_addr: String,
        room_code: String,
    },
    LeaveRoom,
    /// Test helper: blocks direct non-relayed QUIC packets to exercise automatic relay fallback.
    SetBlockDirectForTest(bool),
    Shutdown,
}

struct ActivePeerEntry {
    conn: Connection,
    handle: Arc<PeerHandle>,
    video_tx: mpsc::Sender<EncodedVideoFrame>,
    cancel_tx: watch::Sender<bool>,
    _decoder: VideoDecoderHandle,
}

/// Handle used by UI and integration tests to drive the P2P Full Mesh & Room Code signaling.
#[derive(Clone)]
pub struct MeshController {
    cmd_tx: mpsc::UnboundedSender<MeshCommand>,
}

impl MeshController {
    pub fn start_server(&self, port: u16) {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
        let _ = self.cmd_tx.send(MeshCommand::StartServer { addr });
    }

    pub fn start_server_on_addr(&self, addr: SocketAddr) {
        let _ = self.cmd_tx.send(MeshCommand::StartServer { addr });
    }

    pub fn connect_peer(&self, addr: SocketAddr, cert_hash: Option<String>) {
        let _ = self
            .cmd_tx
            .send(MeshCommand::ConnectPeer { addr, cert_hash });
    }

    pub fn disconnect_peer(&self, peer_id: u16) {
        let _ = self.cmd_tx.send(MeshCommand::DisconnectPeer { peer_id });
    }

    pub fn create_hosted_room(&self) {
        let _ = self.cmd_tx.send(MeshCommand::CreateHostedRoom {
            preferred_port: 4444,
            local_only: false,
        });
    }

    pub fn create_hosted_room_local_test(&self) {
        let _ = self.cmd_tx.send(MeshCommand::CreateHostedRoom {
            preferred_port: 0,
            local_only: true,
        });
    }

    pub fn join_invite_code(
        &self,
        invite_or_room: impl Into<String>,
        fallback_server: Option<String>,
    ) {
        let _ = self.cmd_tx.send(MeshCommand::JoinInviteCode {
            invite_or_room: invite_or_room.into(),
            fallback_server,
        });
    }

    pub fn join_room(&self, server_addr: impl Into<String>, room_code: impl Into<String>) {
        let _ = self.cmd_tx.send(MeshCommand::JoinRoom {
            server_addr: server_addr.into(),
            room_code: room_code.into(),
        });
    }

    pub fn leave_room(&self) {
        let _ = self.cmd_tx.send(MeshCommand::LeaveRoom);
    }

    pub fn set_block_direct_for_test(&self, blocked: bool) {
        let _ = self
            .cmd_tx
            .send(MeshCommand::SetBlockDirectForTest(blocked));
    }

    pub fn shutdown(&self) {
        let _ = self.cmd_tx.send(MeshCommand::Shutdown);
    }
}

/// Manages the dedicated OS thread bridging RT `rtrb::Consumer<AudioFrame>` -> Tokio QUIC Datagram TX.
/// Supports hot-swapping the audio input device without disconnecting peers.
pub struct AudioTxBridgeHandle {
    state: Arc<AppSharedState>,
    audio_bcast_tx: mpsc::Sender<Bytes>,
    stop_flag: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl AudioTxBridgeHandle {
    fn start(
        state: Arc<AppSharedState>,
        audio_in_rx: rtrb::Consumer<AudioFrame>,
        audio_bcast_tx: mpsc::Sender<Bytes>,
    ) -> Self {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let join = spawn_audio_tx_bridge(
            state.clone(),
            audio_in_rx,
            audio_bcast_tx.clone(),
            stop_flag.clone(),
        );
        Self {
            state,
            audio_bcast_tx,
            stop_flag,
            join,
        }
    }

    /// Hot-swaps the lock-free audio capture ring consumer when the user switches audio input devices.
    pub fn replace_consumer(&mut self, new_consumer: rtrb::Consumer<AudioFrame>) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        self.stop_flag = Arc::new(AtomicBool::new(false));
        self.join = spawn_audio_tx_bridge(
            self.state.clone(),
            new_consumer,
            self.audio_bcast_tx.clone(),
            self.stop_flag.clone(),
        );
    }
}

impl Drop for AudioTxBridgeHandle {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

/// Spawns the P2P Full Mesh engine on the given Tokio runtime.
///
/// Returns `(MeshController, video_tx_sender, audio_tx_bridge)` where `video_tx_sender` is a
/// bounded `mpsc::Sender<EncodedVideoFrame>` of capacity 2 (drop-on-full, never queues).
pub fn spawn_mesh(
    rt: &Handle,
    state: Arc<AppSharedState>,
    audio_out_router: AudioOutRouter,
    audio_in_rx: rtrb::Consumer<AudioFrame>,
) -> (
    MeshController,
    mpsc::Sender<EncodedVideoFrame>,
    AudioTxBridgeHandle,
) {
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (video_tx, video_rx) = mpsc::channel::<EncodedVideoFrame>(VIDEO_TX_CHANNEL_CAPACITY);
    let (audio_bcast_tx, audio_bcast_rx) = mpsc::channel::<Bytes>(8);

    let active_peers: Arc<RwLock<HashMap<u16, ActivePeerEntry>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let next_slot_id = Arc::new(AtomicU16::new(1));

    // 1. Dedicated lightweight OS thread bridging lock-free `rtrb::Consumer<AudioFrame>`
    //    into the async QUIC datagram broadcaster (zero locks on the cpal audio capture thread).
    let audio_bridge = AudioTxBridgeHandle::start(state.clone(), audio_in_rx, audio_bcast_tx);

    // 2. Priority Audio TX fanout task: sends 140-byte QUIC Datagrams to every active peer.
    rt.spawn(run_audio_tx_fanout(active_peers.clone(), audio_bcast_rx));

    // 3. Best-effort Video TX fanout task: distributes H.264 frames via non-blocking `try_send`.
    rt.spawn(run_video_tx_fanout(active_peers.clone(), video_rx));

    // 4. Main Mesh command, server-accept & room-signaling coordinator task.
    rt.spawn(run_mesh_coordinator(
        rt.clone(),
        state,
        audio_out_router,
        active_peers,
        next_slot_id,
        cmd_rx,
    ));

    (MeshController { cmd_tx }, video_tx, audio_bridge)
}

/// Dedicated OS bridge thread: drains `rtrb::Consumer<AudioFrame>`, serializes 140-byte
/// Little-Endian audio datagrams, and forwards them immediately to Tokio.
fn spawn_audio_tx_bridge(
    state: Arc<AppSharedState>,
    mut audio_in_rx: rtrb::Consumer<AudioFrame>,
    audio_bcast_tx: mpsc::Sender<Bytes>,
    stop_flag: Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("audio_tx_bridge".to_string())
        .spawn(move || {
            let mut seq_num: u32 = 0;
            let mut wire_buf = [0u8; AUDIO_PACKET_SIZE];

            while !stop_flag.load(Ordering::Relaxed) {
                let mut popped_any = false;
                while let Ok(frame) = audio_in_rx.pop() {
                    popped_any = true;
                    let muted = state.local_mic_muted.load(Ordering::Relaxed);
                    let pkt = AudioPacket::new(
                        state.local_peer_id,
                        seq_num,
                        muted,
                        if muted { AudioFrame::SILENCE } else { frame },
                    );
                    seq_num = seq_num.wrapping_add(1);
                    pkt.encode(&mut wire_buf);

                    state.local_audio_tx_frames.fetch_add(1, Ordering::Relaxed);
                    // Non-blocking send: if the network stalls, drop instead of backing up audio.
                    let _ = audio_bcast_tx.try_send(Bytes::copy_from_slice(&wire_buf));
                }

                if !popped_any {
                    // 250 µs poll keeps wake latency < 0.25 ms with negligible CPU usage.
                    std::thread::sleep(Duration::from_micros(250));
                }
            }
        })
        .ok()
}

async fn run_audio_tx_fanout(
    active_peers: Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
    mut audio_bcast_rx: mpsc::Receiver<Bytes>,
) {
    while let Some(datagram) = audio_bcast_rx.recv().await {
        let targets: Vec<(Connection, Arc<crate::state::PeerNetworkStats>)> = {
            let guard = active_peers.read().unwrap_or_else(|e| e.into_inner());
            guard
                .values()
                .map(|p| (p.conn.clone(), p.handle.net_stats.clone()))
                .collect()
        };

        for (conn, stats) in targets {
            if conn.send_datagram(datagram.clone()).await.is_ok() {
                stats.tx_audio_packets.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

async fn run_video_tx_fanout(
    active_peers: Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
    mut video_rx: mpsc::Receiver<EncodedVideoFrame>,
) {
    while let Some(frame) = video_rx.recv().await {
        let senders: Vec<mpsc::Sender<EncodedVideoFrame>> = {
            let guard = active_peers.read().unwrap_or_else(|e| e.into_inner());
            guard.values().map(|p| p.video_tx.clone()).collect()
        };

        for tx in senders {
            // Strictly best-effort: drop frame if this peer's video stream is busy.
            let _ = tx.try_send(frame.clone());
        }
    }
}

struct ActiveRoomSession {
    code: String,
    locked_server: Arc<RwLock<Option<SocketAddr>>>,
    cancel_tx: watch::Sender<bool>,
}

struct ActiveHostedServer {
    stop_tx: watch::Sender<bool>,
    upnp_guard: Arc<tokio::sync::Mutex<Option<UpnpMappingGuard>>>,
}

async fn stop_hosted_server(hosted: ActiveHostedServer, state: &AppSharedState) {
    let _ = hosted.stop_tx.send(true);
    let maybe_guard = hosted.upnp_guard.lock().await.take();
    if let Some(guard) = maybe_guard {
        guard.cleanup().await;
    }
    state.set_host_reachability(HostReachability::NotHosting);
}

async fn run_mesh_coordinator(
    rt: Handle,
    state: Arc<AppSharedState>,
    audio_out_router: AudioOutRouter,
    active_peers: Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
    next_slot_id: Arc<AtomicU16>,
    mut cmd_rx: mpsc::UnboundedReceiver<MeshCommand>,
) {
    let mut node: Option<Arc<KyberP2pEndpoint>> = None;
    let mut server_cancel: Option<watch::Sender<bool>> = None;
    let mut room_session: Option<ActiveRoomSession> = None;
    let mut hosted_server: Option<ActiveHostedServer> = None;

    // Shared map of known RoomPeerInfo by remote `peer_id` for immediate naming on incoming accept.
    let room_directory: Arc<RwLock<HashMap<u16, RoomPeerInfo>>> =
        Arc::new(RwLock::new(HashMap::new()));
    // In-flight dialing set to avoid spawning duplicate connection attempts to the same remote peer.
    let dialing_peers: Arc<RwLock<HashSet<u16>>> = Arc::new(RwLock::new(HashSet::new()));

    while let Some(cmd) = cmd_rx.recv().await {
        match cmd {
            MeshCommand::StartServer { addr } => {
                if let Some(cancel) = server_cancel.take() {
                    let _ = cancel.send(true);
                }
                if let Some(prev) = node.take() {
                    prev.close();
                }

                match KyberP2pEndpoint::bind(addr) {
                    Ok(p2p_node) => {
                        let bound_port = p2p_node.local_addr.port();
                        let p2p_node = Arc::new(p2p_node);
                        node = Some(p2p_node.clone());

                        state.listen_port.store(bound_port, Ordering::Relaxed);
                        state.server_running.store(true, Ordering::Relaxed);
                        state.set_status(format!("Ready on QUIC :{}", bound_port));

                        let (tx_cancel, mut rx_cancel) = watch::channel(false);
                        server_cancel = Some(tx_cancel);

                        // Spawn incoming QUIC accept loop on the unified single-socket endpoint.
                        let rt_accept = rt.clone();
                        let state_accept = state.clone();
                        let router_accept = audio_out_router.clone();
                        let peers_accept = active_peers.clone();
                        let next_id_accept = next_slot_id.clone();
                        let dir_accept = room_directory.clone();
                        let ep_accept = p2p_node.endpoint.clone();

                        rt.spawn(async move {
                            loop {
                                tokio::select! {
                                    _ = rx_cancel.changed() => {
                                        if *rx_cancel.borrow() {
                                            ep_accept.close(0u32.into(), b"server restart");
                                            break;
                                        }
                                    }
                                    incoming = ep_accept.accept() => {
                                        let Some(inc) = incoming else {
                                            break;
                                        };
                                        let remote_addr = inc.remote_address();
                                        let rt_c = rt_accept.clone();
                                        let st_c = state_accept.clone();
                                        let ro_c = router_accept.clone();
                                        let pe_c = peers_accept.clone();
                                        let ni_c = next_id_accept.clone();
                                        let dir_c = dir_accept.clone();

                                        rt_accept.spawn(async move {
                                            match inc.await {
                                                Ok(quinn_conn) => {
                                                    let relayed = is_relay_addr(remote_addr);
                                                    let relay_pid = relay_peer_id_from_addr(remote_addr);
                                                    let known_info = relay_pid.and_then(|pid| {
                                                        dir_c.read().ok().and_then(|d| d.get(&pid).cloned())
                                                    });
                                                    let conn = Connection::from(quinn_conn);
                                                    register_peer_connection(
                                                        rt_c,
                                                        st_c,
                                                        ro_c,
                                                        pe_c,
                                                        ni_c,
                                                        conn,
                                                        remote_addr,
                                                        "Incoming Peer".to_string(),
                                                        known_info,
                                                        relayed,
                                                    );
                                                }
                                                Err(e) => {
                                                    warn!("Failed to accept incoming Kyber peer: {e}");
                                                }
                                            }
                                        });
                                    }
                                }
                            }
                            state_accept.server_running.store(false, Ordering::Relaxed);
                        });
                    }
                    Err(e) => {
                        error!("Failed to start Kyber P2P endpoint on {addr}: {e}");
                        state.server_running.store(false, Ordering::Relaxed);
                        state.set_status(format!("Server error on {addr}: {e}"));
                    }
                }
            }

            MeshCommand::ConnectPeer { addr, cert_hash } => {
                let Some(p2p) = node.clone() else {
                    state.set_status("Start local QUIC endpoint before connecting");
                    continue;
                };
                state.set_status(format!("Connecting to {addr}..."));
                let rt_c = rt.clone();
                let state_c = state.clone();
                let router_c = audio_out_router.clone();
                let peers_c = active_peers.clone();
                let next_id_c = next_slot_id.clone();

                rt.spawn(async move {
                    match p2p.connect_peer(addr, cert_hash.as_deref()).await {
                        Ok(conn) => {
                            let label = addr.to_string();
                            let relayed = is_relay_addr(addr);
                            register_peer_connection(
                                rt_c,
                                state_c.clone(),
                                router_c,
                                peers_c,
                                next_id_c,
                                conn,
                                addr,
                                label,
                                None,
                                relayed,
                            );
                            state_c.set_status(format!("Connected to {addr}"));
                        }
                        Err(e) => {
                            error!(%addr, "Failed to connect to peer: {e}");
                            state_c.set_status(format!("Connection failed ({addr}): {e}"));
                        }
                    }
                });
            }

            MeshCommand::CreateHostedRoom {
                preferred_port,
                local_only,
            } => {
                if let Some(prev) = room_session.take() {
                    leave_active_room(&prev, node.as_ref(), &state).await;
                }
                if let Some(prev_host) = hosted_server.take() {
                    stop_hosted_server(prev_host, &state).await;
                }
                disconnect_all_peers(&state, &audio_out_router, &active_peers);

                let Some(p2p) = node.clone() else {
                    state.set_status("Local QUIC endpoint not started yet");
                    continue;
                };

                // Bind embedded Rendezvous & Relay UDP socket inside this app (zero external server!).
                let bind_ip = if local_only {
                    Ipv4Addr::LOCALHOST
                } else {
                    Ipv4Addr::UNSPECIFIED
                };
                let preferred = SocketAddr::new(IpAddr::V4(bind_ip), preferred_port);
                let sock = match tokio::net::UdpSocket::bind(preferred).await {
                    Ok(s) => s,
                    Err(_) => {
                        match tokio::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(bind_ip), 0))
                            .await
                        {
                            Ok(s) => s,
                            Err(e) => {
                                state.set_status(format!("Failed to start room host: {e}"));
                                continue;
                            }
                        }
                    }
                };

                let rdv_port = sock.local_addr().map(|a| a.port()).unwrap_or(4444);
                let (stop_tx, stop_rx) = watch::channel(false);
                rt.spawn(async move {
                    let _ = run_rendezvous_server(sock, stop_rx).await;
                });

                let upnp_guard = Arc::new(tokio::sync::Mutex::new(None));
                hosted_server = Some(ActiveHostedServer {
                    stop_tx,
                    upnp_guard: upnp_guard.clone(),
                });

                let pin = rand::random::<u16>().max(1);
                let lan_ip = discover_lan_addrs(rdv_port)
                    .into_iter()
                    .find_map(|a| match a.ip() {
                        IpAddr::V4(v4) if !v4.is_loopback() => Some(v4),
                        _ => None,
                    })
                    .unwrap_or(Ipv4Addr::LOCALHOST);

                let local_rdv = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), rdv_port);
                let initial_invite = JamInvite::new(
                    if local_only {
                        Ipv4Addr::LOCALHOST
                    } else {
                        Ipv4Addr::UNSPECIFIED
                    },
                    rdv_port,
                    if local_only {
                        Ipv4Addr::LOCALHOST
                    } else {
                        lan_ip
                    },
                    pin,
                );
                let room_code = initial_invite.room_code();

                if local_only {
                    state.set_shareable_invite(Some(initial_invite.encode()));
                    state.set_host_reachability(HostReachability::LanOnly);
                } else {
                    state.set_shareable_invite(Some(initial_invite.encode()));
                    state.set_host_reachability(HostReachability::SettingUp);
                    state.set_status("Opening router port (UPnP) & discovering public IP...");

                    // Non-blocking UPnP port forwarding + STUN public IP discovery!
                    let state_nat = state.clone();
                    let quic_port = p2p.local_addr.port();
                    let guard_slot = upnp_guard;
                    rt.spawn(async move {
                        let res = setup_host_nat(lan_ip, rdv_port, quic_port).await;
                        let final_invite = JamInvite::new(
                            res.public_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
                            res.external_rendezvous_port,
                            lan_ip,
                            pin,
                        );
                        state_nat.set_shareable_invite(Some(final_invite.encode()));
                        if res.upnp_open && res.public_ip.is_some() {
                            state_nat.set_host_reachability(HostReachability::InternetAndLan);
                            state_nat.set_status("Room ready for Internet & LAN (UPnP open)");
                        } else {
                            state_nat.set_host_reachability(HostReachability::LanOnly);
                            state_nat.set_status(
                                "Room ready on LAN (router UPnP off — works on same Wi-Fi)",
                            );
                        }
                        if let Some(g) = res.guard {
                            let mut slot = guard_slot.lock().await;
                            *slot = Some(g);
                        }
                    });
                }

                // Join our own embedded Rendezvous server over localhost.
                room_session = Some(start_room_signaling_session(
                    rt.clone(),
                    p2p,
                    state.clone(),
                    audio_out_router.clone(),
                    active_peers.clone(),
                    next_slot_id.clone(),
                    room_directory.clone(),
                    dialing_peers.clone(),
                    vec![local_rdv],
                    room_code,
                ));
            }

            MeshCommand::JoinInviteCode {
                invite_or_room,
                fallback_server,
            } => {
                if let Some(prev) = room_session.take() {
                    leave_active_room(&prev, node.as_ref(), &state).await;
                }
                if let Some(prev_host) = hosted_server.take() {
                    stop_hosted_server(prev_host, &state).await;
                }

                let Some(p2p) = node.clone() else {
                    state.set_status("Local QUIC endpoint not started yet");
                    continue;
                };

                if let Some(invite) = JamInvite::decode(&invite_or_room) {
                    let candidates = invite.candidate_server_addrs();
                    if candidates.is_empty() {
                        state.set_status("Invite code contains no reachable address");
                        continue;
                    }
                    state.set_shareable_invite(Some(invite.encode()));
                    state.set_host_reachability(HostReachability::NotHosting);
                    state.set_status("Connecting to Jam Room...");
                    room_session = Some(start_room_signaling_session(
                        rt.clone(),
                        p2p,
                        state.clone(),
                        audio_out_router.clone(),
                        active_peers.clone(),
                        next_slot_id.clone(),
                        room_directory.clone(),
                        dialing_peers.clone(),
                        candidates,
                        invite.room_code(),
                    ));
                } else {
                    // Fallback: short Room Code on an explicit external server.
                    let code = normalize_room_code(&invite_or_room);
                    let Some(srv) = fallback_server.filter(|s| !s.trim().is_empty()) else {
                        state.set_status(
                            "Invalid invite code (expected JAM-XXXX-... or configure a Room Server)",
                        );
                        continue;
                    };
                    if code.is_empty() {
                        state.set_status("Enter a valid Invite or Room Code");
                        continue;
                    }
                    let resolved = match tokio::net::lookup_host(&srv).await {
                        Ok(mut addrs) => addrs.find(|a| a.is_ipv4()),
                        Err(_) => None,
                    };
                    let Some(srv_addr) = resolved else {
                        state.set_status(format!("Cannot resolve room server: {srv}"));
                        continue;
                    };
                    state.set_shareable_invite(Some(code.clone()));
                    state.set_host_reachability(HostReachability::NotHosting);
                    state.set_status(format!("Joining room {code}..."));
                    room_session = Some(start_room_signaling_session(
                        rt.clone(),
                        p2p,
                        state.clone(),
                        audio_out_router.clone(),
                        active_peers.clone(),
                        next_slot_id.clone(),
                        room_directory.clone(),
                        dialing_peers.clone(),
                        vec![srv_addr],
                        code,
                    ));
                }
            }

            MeshCommand::JoinRoom {
                server_addr,
                room_code,
            } => {
                if let Some(prev) = room_session.take() {
                    leave_active_room(&prev, node.as_ref(), &state).await;
                }
                if let Some(prev_host) = hosted_server.take() {
                    stop_hosted_server(prev_host, &state).await;
                }

                let code = normalize_room_code(&room_code);
                if code.is_empty() {
                    state.set_status("Enter a valid Room Code");
                    continue;
                }

                let Some(p2p) = node.clone() else {
                    state.set_status("Local QUIC endpoint not started yet");
                    continue;
                };

                let resolved_server = match tokio::net::lookup_host(&server_addr).await {
                    Ok(mut addrs) => addrs.find(|a| a.is_ipv4()),
                    Err(_) => None,
                };
                let Some(srv_addr) = resolved_server else {
                    state.set_status(format!("Cannot resolve room server: {server_addr}"));
                    continue;
                };

                state.set_shareable_invite(Some(code.clone()));
                state.set_host_reachability(HostReachability::NotHosting);
                state.set_status(format!("Joining room {code}..."));

                room_session = Some(start_room_signaling_session(
                    rt.clone(),
                    p2p,
                    state.clone(),
                    audio_out_router.clone(),
                    active_peers.clone(),
                    next_slot_id.clone(),
                    room_directory.clone(),
                    dialing_peers.clone(),
                    vec![srv_addr],
                    code,
                ));
            }

            MeshCommand::LeaveRoom => {
                if let Some(prev) = room_session.take() {
                    leave_active_room(&prev, node.as_ref(), &state).await;
                }
                if let Some(prev_host) = hosted_server.take() {
                    stop_hosted_server(prev_host, &state).await;
                }
                disconnect_all_peers(&state, &audio_out_router, &active_peers);
                if let Ok(mut d) = room_directory.write() {
                    d.clear();
                }
                if let Ok(mut d) = dialing_peers.write() {
                    d.clear();
                }
                state.set_status("Left jam room");
            }

            MeshCommand::DisconnectPeer { peer_id } => {
                remove_peer_connection(&state, &audio_out_router, &active_peers, peer_id);
                state.set_status(format!("Disconnected peer #{peer_id}"));
            }

            MeshCommand::SetBlockDirectForTest(blocked) => {
                if let Some(p2p) = &node {
                    p2p.mux_socket.set_block_direct_quic(blocked);
                }
            }

            MeshCommand::Shutdown => {
                if let Some(prev) = room_session.take() {
                    leave_active_room(&prev, node.as_ref(), &state).await;
                }
                if let Some(prev_host) = hosted_server.take() {
                    stop_hosted_server(prev_host, &state).await;
                }
                if let Some(cancel) = server_cancel.take() {
                    let _ = cancel.send(true);
                }
                disconnect_all_peers(&state, &audio_out_router, &active_peers);
                if let Some(p2p) = node.take() {
                    p2p.close();
                }
                break;
            }
        }
    }
}

/// Spawns the room heartbeat + roster loop supporting dual-path LAN + Internet server racing.
#[allow(clippy::too_many_arguments)]
fn start_room_signaling_session(
    rt: Handle,
    p2p: Arc<KyberP2pEndpoint>,
    state: Arc<AppSharedState>,
    audio_out_router: AudioOutRouter,
    active_peers: Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
    next_slot_id: Arc<AtomicU16>,
    room_directory: Arc<RwLock<HashMap<u16, RoomPeerInfo>>>,
    dialing_peers: Arc<RwLock<HashSet<u16>>>,
    candidate_servers: Vec<SocketAddr>,
    code: String,
) -> ActiveRoomSession {
    if let Some(&first) = candidate_servers.first() {
        p2p.mux_socket.set_relay_context(Some(first), Some(&code));
    }
    state.set_active_room(Some(code.clone()));
    state.room_server_connected.store(false, Ordering::Relaxed);

    let locked_server: Arc<RwLock<Option<SocketAddr>>> =
        Arc::new(RwLock::new(if candidate_servers.len() == 1 {
            Some(candidate_servers[0])
        } else {
            None
        }));
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let session = ActiveRoomSession {
        code: code.clone(),
        locked_server: locked_server.clone(),
        cancel_tx,
    };

    let mut sig_rx = p2p.subscribe_signaling();
    let rt_r = rt.clone();

    rt.spawn(async move {
        let lan_addrs = discover_lan_addrs(p2p.local_addr.port());
        let mut heartbeat = tokio::time::interval(Duration::from_secs(2));
        let mut punched_peers: HashSet<u16> = HashSet::new();

        loop {
            tokio::select! {
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        break;
                    }
                }
                _ = heartbeat.tick() => {
                    let (name, instrument) = state.local_identity();
                    let join_msg = SignalMessage::Join {
                        room_code: code.clone(),
                        peer_id: state.local_peer_id,
                        name,
                        instrument,
                        lan_addrs: lan_addrs.clone(),
                    };
                    if let Ok(json) = serde_json::to_vec(&join_msg) {
                        let locked = locked_server.read().ok().and_then(|g| *g);
                        if let Some(srv) = locked {
                            let _ = p2p.mux_socket.send_signal(srv, &json).await;
                        } else {
                            // Race all candidate addresses (LAN + Public IP) until first replies!
                            for &cand in &candidate_servers {
                                let _ = p2p.mux_socket.send_signal(cand, &json).await;
                            }
                        }
                    }
                }
                sig_item = sig_rx.recv() => {
                    let Ok((from, payload)) = sig_item else {
                        continue;
                    };
                    let Ok(msg) = serde_json::from_slice::<SignalMessage>(&payload) else {
                        continue;
                    };
                    match msg {
                        SignalMessage::Roster {
                            room_code: rcode,
                            your_public_addr,
                            peers,
                        } if rcode == code => {
                            // Lock onto the winning responder (LAN if same Wi-Fi, WAN if internet!).
                            let need_lock = locked_server.read().ok().is_none_or(|g| g.is_none());
                            if need_lock {
                                if let Ok(mut g) = locked_server.write() {
                                    *g = Some(from);
                                }
                                p2p.mux_socket.set_relay_context(Some(from), Some(&code));
                            }

                            state.room_server_connected.store(true, Ordering::Relaxed);
                            if state.host_reachability() != HostReachability::SettingUp {
                                state.set_status(format!(
                                    "Connected · {} musician{}",
                                    peers.len(),
                                    if peers.len() == 1 { "" } else { "s" }
                                ));
                            }

                            for remote in peers {
                                if remote.peer_id == state.local_peer_id {
                                    continue;
                                }
                                if let Ok(mut d) = room_directory.write() {
                                    d.insert(remote.peer_id, remote.clone());
                                }

                                let already_connected = {
                                    let guard = active_peers.read().unwrap_or_else(|e| e.into_inner());
                                    let found = guard.values().find(|e| {
                                        e.handle.remote_peer_id.load(Ordering::Relaxed)
                                            == remote.peer_id
                                    });
                                    if let Some(entry) = found {
                                        entry.handle.set_identity(&remote.name, &remote.instrument);
                                        true
                                    } else {
                                        false
                                    }
                                };

                                if already_connected {
                                    continue;
                                }

                                if state.local_peer_id < remote.peer_id {
                                    let should_dial = {
                                        let mut d = dialing_peers.write().unwrap_or_else(|e| e.into_inner());
                                        d.insert(remote.peer_id)
                                    };
                                    if should_dial {
                                        rt_r.spawn(dial_room_peer_with_fallback(
                                            rt_r.clone(),
                                            p2p.clone(),
                                            state.clone(),
                                            audio_out_router.clone(),
                                            active_peers.clone(),
                                            next_slot_id.clone(),
                                            dialing_peers.clone(),
                                            remote,
                                            your_public_addr,
                                        ));
                                    }
                                } else if punched_peers.insert(remote.peer_id) {
                                    rt_r.spawn(punch_for_incoming_peer(
                                        p2p.mux_socket.clone(),
                                        state.local_peer_id,
                                        p2p.local_addr,
                                        remote,
                                        your_public_addr,
                                    ));
                                }
                            }
                        }
                        SignalMessage::Error { message } => {
                            warn!("Room server error: {message}");
                            state.set_status(message);
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    session
}

async fn leave_active_room(
    session: &ActiveRoomSession,
    node: Option<&Arc<KyberP2pEndpoint>>,
    state: &AppSharedState,
) {
    let _ = session.cancel_tx.send(true);
    let maybe_srv = session.locked_server.read().ok().and_then(|g| *g);
    if let (Some(p2p), Some(srv_addr)) = (node, maybe_srv) {
        let msg = SignalMessage::Leave {
            room_code: session.code.clone(),
            peer_id: state.local_peer_id,
        };
        if let Ok(json) = serde_json::to_vec(&msg) {
            let _ = p2p.mux_socket.send_signal(srv_addr, &json).await;
        }
        p2p.mux_socket.set_relay_context(None, None);
    }
    state.set_active_room(None);
    state.set_shareable_invite(None);
    state.room_server_connected.store(false, Ordering::Relaxed);
}

fn disconnect_all_peers(
    state: &Arc<AppSharedState>,
    audio_out_router: &AudioOutRouter,
    active_peers: &Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
) {
    let ids: Vec<u16> = {
        let guard = active_peers.read().unwrap_or_else(|e| e.into_inner());
        guard.keys().copied().collect()
    };
    for id in ids {
        remove_peer_connection(state, audio_out_router, active_peers, id);
    }
}

#[allow(clippy::too_many_arguments)]
fn register_peer_connection(
    rt: Handle,
    state: Arc<AppSharedState>,
    audio_out_router: AudioOutRouter,
    active_peers: Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
    next_slot_id: Arc<AtomicU16>,
    conn: Connection,
    addr: SocketAddr,
    label: String,
    known_info: Option<RoomPeerInfo>,
    is_relayed: bool,
) {
    let slot_peer_id = next_slot_id.fetch_add(1, Ordering::Relaxed);
    let display_label = if label == "Incoming Peer" {
        format!("Peer #{slot_peer_id}")
    } else {
        label
    };

    let default_preset = state.default_jitter_preset();
    let peer_handle = Arc::new(PeerHandle::new(
        slot_peer_id,
        addr,
        display_label,
        default_preset,
        is_relayed,
    ));

    if let Some(info) = known_info {
        peer_handle
            .remote_peer_id
            .store(info.peer_id, Ordering::Relaxed);
        peer_handle.set_identity(&info.name, &info.instrument);
    }

    // Create lock-free `rtrb` ring buffer from Network Audio RX -> RT Audio Out.
    let (audio_prod, audio_cons) = rtrb::RingBuffer::<AudioPacket>::new(PEER_AUDIO_RING_CAPACITY);
    audio_out_router.send(AudioOutCommand::AddPeer {
        peer_id: slot_peer_id,
        consumer: audio_cons,
        control: peer_handle.audio_ctrl.clone(),
    });

    // Spawn dedicated CPU video decoder worker for this peer.
    let decoder_handle = VideoDecoderHandle::spawn(slot_peer_id, peer_handle.video_slot.clone());
    let decoder_tx = decoder_handle.sender();

    // Per-peer best-effort video TX channel (capacity 1 so slow peers drop frames immediately).
    let (peer_video_tx, peer_video_rx) = mpsc::channel::<EncodedVideoFrame>(1);
    let (cancel_tx, cancel_rx) = watch::channel(false);

    {
        let mut guard = active_peers.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            slot_peer_id,
            ActivePeerEntry {
                conn: conn.clone(),
                handle: peer_handle.clone(),
                video_tx: peer_video_tx,
                cancel_tx,
                _decoder: decoder_handle,
            },
        );
    }

    state.add_peer(peer_handle.clone());
    info!(slot_peer_id, %addr, is_relayed, "Registered peer in P2P mesh");

    // Task 0: PeerHello exchange over QUIC Bi-Stream (shares musician name & instrument).
    {
        let conn_hello_tx = conn.clone();
        let state_hello = state.clone();
        rt.spawn(async move {
            let (name, instrument) = state_hello.local_identity();
            let hello = PeerHello {
                peer_id: state_hello.local_peer_id,
                name,
                instrument,
            };
            if let Ok(json) = serde_json::to_vec(&hello)
                && let Ok((mut send, _recv)) = conn_hello_tx.open_bi().await
            {
                let len = (json.len() as u16).to_le_bytes();
                let _ = send.write_all(&len).await;
                let _ = send.write_all(&json).await;
                let _ = send.finish().await;
            }
        });

        let conn_hello_rx = conn.clone();
        let peer_hello_rx = peer_handle.clone();
        let mut cancel_h = cancel_rx.clone();
        rt.spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_h.changed() => {
                        if *cancel_h.borrow() {
                            break;
                        }
                    }
                    res = conn_hello_rx.accept_bi() => {
                        match res {
                            Ok((_send, mut recv)) => {
                                let mut len_buf = [0u8; 2];
                                if recv.read_exact(&mut len_buf).await.is_ok() {
                                    let len = u16::from_le_bytes(len_buf) as usize;
                                    if len > 0 && len <= 1024 {
                                        let mut payload = vec![0u8; len];
                                        if recv.read_exact(&mut payload).await.is_ok()
                                            && let Ok(hello) = serde_json::from_slice::<PeerHello>(&payload)
                                        {
                                            if hello.peer_id != 0 {
                                                peer_hello_rx.remote_peer_id.store(hello.peer_id, Ordering::Relaxed);
                                            }
                                            peer_hello_rx.set_identity(&hello.name, &hello.instrument);
                                        }
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });
    }

    // Task A: Audio RX (QUIC Datagrams -> rtrb -> RT Jitter Buffer).
    {
        let conn_rx = conn.clone();
        let peer_rx = peer_handle.clone();
        let mut cancel = cancel_rx.clone();
        let state_cleanup = state.clone();
        let router_cleanup = audio_out_router.clone();
        let peers_cleanup = active_peers.clone();

        rt.spawn(async move {
            let mut audio_prod = audio_prod;
            loop {
                tokio::select! {
                    _ = cancel.changed() => {
                        if *cancel.borrow() {
                            break;
                        }
                    }
                    res = conn_rx.read_datagram() => {
                        match res {
                            Ok(datagram) => {
                                match AudioPacket::decode(&datagram) {
                                    Ok(pkt) => {
                                        if pkt.peer_id != 0 {
                                            peer_rx.remote_peer_id.store(pkt.peer_id, Ordering::Relaxed);
                                        }
                                        peer_rx.net_stats.rx_audio_packets.fetch_add(1, Ordering::Relaxed);
                                        let _ = audio_prod.push(pkt);
                                    }
                                    Err(e) => {
                                        debug!(slot_peer_id, "Ignored invalid audio datagram: {e}");
                                    }
                                }
                            }
                            Err(e) => {
                                info!(slot_peer_id, "Peer audio datagram stream closed: {e}");
                                break;
                            }
                        }
                    }
                }
            }
            peer_rx.net_stats.connected.store(false, Ordering::Relaxed);
            remove_peer_connection(&state_cleanup, &router_cleanup, &peers_cleanup, slot_peer_id);
        });
    }

    // Task B: Video TX (Dedicated QUIC Unidirectional Streams — 1 stream per H.264 frame).
    {
        let conn_vtx = conn.clone();
        let peer_vtx = peer_handle.clone();
        let local_peer_id = state.local_peer_id;
        let mut cancel = cancel_rx.clone();
        let mut peer_video_rx = peer_video_rx;

        rt.spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.changed() => {
                        if *cancel.borrow() {
                            break;
                        }
                    }
                    maybe_frame = peer_video_rx.recv() => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        let header = VideoHeader {
                            peer_id: local_peer_id,
                            frame_id: frame.frame_id,
                            payload_len: frame.nal_data.len() as u32,
                        };
                        match conn_vtx.open_uni().await {
                            Ok(mut send_stream) => {
                                let hdr_bytes = header.encode();
                                let send_res = tokio::time::timeout(
                                    Duration::from_millis(500),
                                    async {
                                        send_stream.write_all(&hdr_bytes).await.is_ok()
                                            && send_stream.write_all(&frame.nal_data).await.is_ok()
                                            && send_stream.finish().await.is_ok()
                                    },
                                )
                                .await;
                                match send_res {
                                    Ok(true) => {
                                        peer_vtx.net_stats.tx_video_frames.fetch_add(1, Ordering::Relaxed);
                                    }
                                    _ => {
                                        send_stream.reset();
                                    }
                                }
                            }
                            Err(e) => {
                                debug!(slot_peer_id, "Failed to open video uni stream: {e}");
                                break;
                            }
                        }
                    }
                }
            }
        });
    }

    // Task C: Video RX (Accept QUIC Unidirectional Streams -> decode thread).
    {
        let conn_vrx = conn.clone();
        let peer_vrx = peer_handle.clone();
        let mut cancel = cancel_rx.clone();

        rt.spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.changed() => {
                        if *cancel.borrow() {
                            break;
                        }
                    }
                    res = conn_vrx.accept_uni() => {
                        match res {
                            Ok(mut recv_stream) => {
                                let decoder_tx_c = decoder_tx.clone();
                                let peer_vrx_c = peer_vrx.clone();
                                tokio::spawn(async move {
                                    let mut hdr_buf = [0u8; VIDEO_HEADER_SIZE];
                                    if recv_stream.read_exact(&mut hdr_buf).await.is_err() {
                                        return;
                                    }
                                    let Ok(header) = VideoHeader::decode(&hdr_buf) else {
                                        return;
                                    };
                                    if header.peer_id != 0 {
                                        peer_vrx_c.remote_peer_id.store(header.peer_id, Ordering::Relaxed);
                                    }
                                    let mut payload = vec![0u8; header.payload_len as usize];
                                    if recv_stream.read_exact(&mut payload).await.is_err() {
                                        return;
                                    }
                                    peer_vrx_c.net_stats.rx_video_frames.fetch_add(1, Ordering::Relaxed);
                                    let _ = decoder_tx_c.try_send((header.frame_id, payload));
                                });
                            }
                            Err(e) => {
                                debug!(slot_peer_id, "Peer video accept_uni ended: {e}");
                                break;
                            }
                        }
                    }
                }
            }
        });
    }

    // Task D: QUIC Connection Stats Poller (RTT & QUIC packet loss every 250 ms).
    {
        let conn_stats = conn;
        let peer_stats = peer_handle;
        let mut cancel = cancel_rx;

        rt.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(250));
            loop {
                tokio::select! {
                    _ = cancel.changed() => {
                        if *cancel.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let stats = conn_stats.stats().await;
                        if let Some(rtt) = stats.rtt {
                            peer_stats.net_stats.rtt_us.store(rtt.as_micros() as u64, Ordering::Relaxed);
                        }
                        if let Some(lost) = stats.packets_lost {
                            peer_stats.net_stats.quic_packets_lost.store(lost, Ordering::Relaxed);
                        }
                    }
                }
            }
        });
    }
}

fn remove_peer_connection(
    state: &Arc<AppSharedState>,
    audio_out_router: &AudioOutRouter,
    active_peers: &Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
    peer_id: u16,
) {
    let removed = {
        let mut guard = active_peers.write().unwrap_or_else(|e| e.into_inner());
        guard.remove(&peer_id)
    };

    if let Some(entry) = removed {
        let _ = entry.cancel_tx.send(true);
        entry.conn.close(0, "peer disconnected");
        entry
            .handle
            .net_stats
            .connected
            .store(false, Ordering::Relaxed);
        audio_out_router.send(AudioOutCommand::RemovePeer { peer_id });
        state.remove_peer(peer_id);
        info!(peer_id, "Removed peer from P2P mesh");
    }
}

/// Helper: fires UDP hole-punch probes and establishes a direct P2P QUIC connection,
/// automatically failing over to the Rendezvous UDP Relay if direct NAT traversal times out.
#[allow(clippy::too_many_arguments)]
async fn dial_room_peer_with_fallback(
    rt: Handle,
    p2p: Arc<KyberP2pEndpoint>,
    state: Arc<AppSharedState>,
    audio_out_router: AudioOutRouter,
    active_peers: Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
    next_slot_id: Arc<AtomicU16>,
    dialing_peers: Arc<RwLock<HashSet<u16>>>,
    peer: RoomPeerInfo,
    my_public_addr: SocketAddr,
) {
    // Build ordered candidate list: prefer LAN if behind the same NAT/localhost, then public addr.
    let mut candidates: Vec<SocketAddr> = Vec::new();
    if peer.public_addr.ip() == my_public_addr.ip() {
        for &lan in &peer.lan_addrs {
            if lan != p2p.local_addr && !candidates.contains(&lan) {
                candidates.push(lan);
            }
        }
    }
    if peer.public_addr != p2p.local_addr && !candidates.contains(&peer.public_addr) {
        candidates.push(peer.public_addr);
    }

    // 1. Fire short burst of UDP hole-punch probes to open bidirectional NAT pinholes.
    for _ in 0..4 {
        for &cand in &candidates {
            let _ = p2p
                .mux_socket
                .send_hole_punch(cand, state.local_peer_id)
                .await;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 2. Attempt Direct P2P QUIC connection across candidates first.
    let mut connected: Option<(Connection, SocketAddr, bool)> = None;
    for cand in candidates {
        match tokio::time::timeout(DIRECT_CONNECT_TIMEOUT, p2p.connect_peer(cand, None)).await {
            Ok(Ok(conn)) => {
                connected = Some((conn, cand, false));
                break;
            }
            Ok(Err(e)) => {
                debug!(peer_id = peer.peer_id, %cand, "Direct QUIC attempt failed: {e}");
            }
            Err(_) => {
                debug!(peer_id = peer.peer_id, %cand, "Direct QUIC attempt timed out");
            }
        }
    }

    // 3. Automatic UDP Relay fallback (still 100% end-to-end TLS 1.3 Kyber QUIC!).
    if connected.is_none() {
        let relay_addr = relay_virtual_addr(peer.peer_id);
        info!(
            peer_id = format_args!("{:04X}", peer.peer_id),
            name = %peer.name,
            "Direct UDP blocked by NAT — falling back to encrypted UDP Relay"
        );
        match tokio::time::timeout(Duration::from_secs(5), p2p.connect_peer(relay_addr, None)).await
        {
            Ok(Ok(conn)) => {
                connected = Some((conn, relay_addr, true));
            }
            Ok(Err(e)) => {
                warn!(peer_id = peer.peer_id, "Relayed QUIC connect failed: {e}");
            }
            Err(_) => {
                warn!(peer_id = peer.peer_id, "Relayed QUIC connect timed out");
            }
        }
    }

    if let Ok(mut d) = dialing_peers.write() {
        d.remove(&peer.peer_id);
    }

    if let Some((conn, target_addr, is_relayed)) = connected {
        // Avoid duplicate registration if the peer disconnected or was already registered.
        let already_connected = {
            let guard = active_peers.read().unwrap_or_else(|e| e.into_inner());
            guard
                .values()
                .any(|e| e.handle.remote_peer_id.load(Ordering::Relaxed) == peer.peer_id)
        };
        if already_connected {
            conn.close(0, "duplicate connection");
            return;
        }

        let label = target_addr.to_string();
        register_peer_connection(
            rt,
            state,
            audio_out_router,
            active_peers,
            next_slot_id,
            conn,
            target_addr,
            label,
            Some(peer),
            is_relayed,
        );
    }
}

/// Fires UDP hole-punch probes on the passive (accepting) side so its NAT lets the initiator in.
async fn punch_for_incoming_peer(
    mux_socket: Arc<MuxUdpSocket>,
    local_peer_id: u16,
    local_addr: SocketAddr,
    peer: RoomPeerInfo,
    my_public_addr: SocketAddr,
) {
    let mut targets = Vec::new();
    if peer.public_addr.ip() == my_public_addr.ip() {
        for &lan in &peer.lan_addrs {
            if lan != local_addr && !targets.contains(&lan) {
                targets.push(lan);
            }
        }
    }
    if peer.public_addr != local_addr && !targets.contains(&peer.public_addr) {
        targets.push(peer.public_addr);
    }

    for _ in 0..8 {
        for &t in &targets {
            let _ = mux_socket.send_hole_punch(t, local_peer_id).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
