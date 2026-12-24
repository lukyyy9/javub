//! P2P Full Mesh connection manager over Kyber QUIC (`kynet`) + Dual-Stack (IPv4 + IPv6)
//! Room Signaling, UDP Hole-Punching, Automatic Relay Fallback, Dedicated Video QUIC Connection,
//! Non-Blocking Per-Peer Audio Fanout, and Mutual Cryptographic Peer Authentication.
//!
//! - **Audio TX**: Dedicated non-blocking fanout (zero `.await` per peer in fanout loop; each peer
//!   owns a bounded capacity-2 channel & independent send task). Uses primary `kymux` QUIC
//!   connection with tight `datagram_send_buffer_size = 840 B` so audio never queues behind CWND.
//! - **Audio RX**: Receives QUIC Datagrams on `kymux`, verifies peer authentication gate, parses
//!   140-byte `AudioPacket`, pushes into each peer's lock-free `rtrb::Producer<AudioPacket>`.
//! - **Video TX/RX**: Runs on a **separate, dedicated QUIC connection** (`kymux-video`) over the
//!   exact same UDP socket so video congestion control / packet loss NEVER shrinks audio's window.
//! - **Mutual Auth**: Both sides present X.509 certificates (mTLS), pin SHA-256 fingerprints when
//!   known, and verify a channel-bound HMAC-SHA256 over `(sender_cert || receiver_cert)` keyed by
//!   the out-of-band `room_secret` inside `PeerHello` and `VideoBind`.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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
use crate::network::invite::{
    JamInvite, UpnpMappingGuard, derive_fallback_secret, is_global_unicast_ipv6, setup_host_nat,
};
use crate::network::mux_socket::{
    MuxUdpSocket, bind_dual_stack_tokio, is_relay_addr, relay_peer_id_from_addr, relay_virtual_addr,
};
use crate::network::signaling::{
    RoomPeerInfo, SignalMessage, discover_lan_addrs, run_rendezvous_server,
};
use crate::network::{
    KYMUX_VIDEO_ALPN, KyberP2pEndpoint, compute_peer_auth_tag, encode_hex_32,
    extract_peer_cert_sha256, negotiated_alpn, parse_hex_32, verify_peer_auth_tag,
};
use crate::protocol::{AUDIO_PACKET_SIZE, AudioFrame, AudioPacket, VIDEO_HEADER_SIZE, VideoHeader};
use crate::state::{AppSharedState, HostReachability, PeerHandle};
use crate::video::EncodedVideoFrame;
use crate::video::decode::VideoDecoderHandle;

/// Bounded capacity of the per-peer RT audio packet ring buffer (`rtrb`).
const PEER_AUDIO_RING_CAPACITY: usize = 64;

/// Bounded per-peer non-blocking audio TX queue (2 frames = 2.66 ms max; drops stale frames).
const PEER_AUDIO_TX_CAPACITY: usize = 2;

/// Bounded capacity for encoded video frames arriving from capture thread (spec: size 2).
pub const VIDEO_TX_CHANNEL_CAPACITY: usize = 2;

/// Direct P2P QUIC handshake timeout before automatically falling back to UDP Relay.
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_millis(2200);

/// Maximum time allowed for mutual `PeerHello` authentication before rejecting an unverified peer.
const PEER_AUTH_TIMEOUT: Duration = Duration::from_secs(5);

/// Musician identity + channel-bound HMAC authentication exchanged over the primary `kymux` bi-stream.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PeerHello {
    peer_id: u16,
    name: String,
    instrument: String,
    #[serde(default)]
    auth_tag: Option<String>,
}

/// Control header sent once on the dedicated `kymux-video` QUIC connection to bind it to its peer.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct VideoBind {
    peer_id: u16,
    #[serde(default)]
    auth_tag: Option<String>,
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
    /// 1-click self-hosted Jam Room: starts embedded dual-stack Rendezvous + UDP Relay inside the app,
    /// opens router UDP ports via UPnP, discovers public IPv4 + global IPv6, and generates a single
    /// self-contained `JAM2-...` invite code carrying a fresh 64-bit room auth secret.
    CreateHostedRoom {
        /// Preferred UDP port for the embedded Rendezvous server (0 = ephemeral, 4444 = default).
        preferred_port: u16,
        /// Skips external UPnP/STUN network probes (used in fast offline localhost tests).
        local_only: bool,
        /// In `local_only` mode, bind `[::1]` instead of `127.0.0.1` to test IPv6 invite flow.
        local_ipv6: bool,
    },
    /// Joins either a self-contained `JAM2-...` / `JAM-...` invite code (racing LAN + IPv6 + IPv4)
    /// or falls back to a short room code on an optional external server.
    JoinInviteCode {
        invite_or_room: String,
        fallback_server: Option<String>,
    },
    JoinRoom {
        server_addr: String,
        room_code: String,
        /// Optional explicit room secret override (used in auth rejection tests).
        room_secret_override: Option<[u8; 8]>,
    },
    LeaveRoom,
    /// Test helper: blocks direct non-relayed QUIC packets to exercise automatic relay fallback.
    SetBlockDirectForTest(bool),
    Shutdown,
}

struct ActivePeerEntry {
    conn: Connection,
    remote_cert_sha256: Option<[u8; 32]>,
    handle: Arc<PeerHandle>,
    audio_tx: mpsc::Sender<Bytes>,
    video_tx: mpsc::Sender<EncodedVideoFrame>,
    video_conn_tx: watch::Sender<Option<Connection>>,
    cancel_tx: watch::Sender<bool>,
    _decoder: VideoDecoderHandle,
}

/// Handle used by UI and integration tests to drive the P2P Full Mesh & Room Code signaling.
#[derive(Clone)]
pub struct MeshController {
    cmd_tx: mpsc::UnboundedSender<MeshCommand>,
}

impl MeshController {
    /// Starts the local QUIC endpoint on dual-stack `[::]:port` (falls back to `0.0.0.0:port`).
    pub fn start_server(&self, port: u16) {
        let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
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
            local_ipv6: false,
        });
    }

    pub fn create_hosted_room_local_test(&self) {
        let _ = self.cmd_tx.send(MeshCommand::CreateHostedRoom {
            preferred_port: 0,
            local_only: true,
            local_ipv6: false,
        });
    }

    pub fn create_hosted_room_ipv6_local_test(&self) {
        let _ = self.cmd_tx.send(MeshCommand::CreateHostedRoom {
            preferred_port: 0,
            local_only: true,
            local_ipv6: true,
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
            room_secret_override: None,
        });
    }

    pub fn join_room_with_secret(
        &self,
        server_addr: impl Into<String>,
        room_code: impl Into<String>,
        secret: [u8; 8],
    ) {
        let _ = self.cmd_tx.send(MeshCommand::JoinRoom {
            server_addr: server_addr.into(),
            room_code: room_code.into(),
            room_secret_override: Some(secret),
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

    // 2. Non-blocking Audio TX fanout task: pure synchronous `try_send` to every peer's
    //    independent Audio TX worker (one slow/stalled peer can NEVER stall any other peer).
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

/// Strictly non-blocking Audio TX fanout: ZERO `.await` per peer.
/// Each peer owns an independent bounded channel (capacity 2) and send task so a stalled or slow
/// peer simply drops stale frames instead of stalling the other musicians in the mesh.
async fn run_audio_tx_fanout(
    active_peers: Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
    mut audio_bcast_rx: mpsc::Receiver<Bytes>,
) {
    while let Some(datagram) = audio_bcast_rx.recv().await {
        let targets: Vec<(mpsc::Sender<Bytes>, Arc<crate::state::PeerNetworkStats>)> = {
            let guard = active_peers.read().unwrap_or_else(|e| e.into_inner());
            guard
                .values()
                .map(|p| (p.audio_tx.clone(), p.handle.net_stats.clone()))
                .collect()
        };

        for (tx, stats) in targets {
            if tx.try_send(datagram.clone()).is_err() {
                stats.tx_audio_dropped.fetch_add(1, Ordering::Relaxed);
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

    // Shared map of known RoomPeerInfo by remote `peer_id` for immediate naming/cert lookup.
    let room_directory: Arc<RwLock<HashMap<u16, RoomPeerInfo>>> =
        Arc::new(RwLock::new(HashMap::new()));
    // In-flight dialing set to avoid spawning duplicate connection attempts to the same remote peer.
    let dialing_peers: Arc<RwLock<HashSet<u16>>> = Arc::new(RwLock::new(HashSet::new()));
    // Out-of-band cryptographic secret for the active room (never sent to any signaling server).
    let active_room_secret: Arc<RwLock<Option<[u8; 8]>>> = Arc::new(RwLock::new(None));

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
                        state.set_status(format!(
                            "Ready on QUIC :{}{}",
                            bound_port,
                            if p2p_node.mux_socket.is_dual_stack_v6() {
                                " (IPv4+IPv6)"
                            } else {
                                ""
                            }
                        ));

                        let (tx_cancel, mut rx_cancel) = watch::channel(false);
                        server_cancel = Some(tx_cancel);

                        // Spawn incoming QUIC accept loop (dispatches `kymux` audio vs `kymux-video`).
                        let rt_accept = rt.clone();
                        let state_accept = state.clone();
                        let router_accept = audio_out_router.clone();
                        let peers_accept = active_peers.clone();
                        let next_id_accept = next_slot_id.clone();
                        let dir_accept = room_directory.clone();
                        let secret_accept = active_room_secret.clone();
                        let p2p_accept = p2p_node.clone();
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
                                        let sec_c = secret_accept.clone();
                                        let local_cert_fp = p2p_accept.cert_sha256();

                                        rt_accept.spawn(async move {
                                            match inc.await {
                                                Ok(quinn_conn) => {
                                                    let alpn = negotiated_alpn(&quinn_conn);
                                                    let remote_cert_fp = extract_peer_cert_sha256(&quinn_conn);
                                                    let conn = Connection::from(quinn_conn);

                                                    // Dedicated Video QUIC connection (`kymux-video`)!
                                                    if alpn.as_deref() == Some(KYMUX_VIDEO_ALPN) {
                                                        handle_incoming_video_connection(
                                                            conn,
                                                            remote_cert_fp,
                                                            local_cert_fp,
                                                            sec_c,
                                                            pe_c,
                                                        )
                                                        .await;
                                                        return;
                                                    }

                                                    // Primary Audio+Control QUIC connection (`kymux`).
                                                    let relayed = is_relay_addr(remote_addr);
                                                    let relay_pid = relay_peer_id_from_addr(remote_addr);
                                                    let known_info = relay_pid.and_then(|pid| {
                                                        dir_c.read().ok().and_then(|d| d.get(&pid).cloned())
                                                    });
                                                    let room_secret = sec_c.read().ok().and_then(|g| *g);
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
                                                        local_cert_fp,
                                                        remote_cert_fp,
                                                        room_secret,
                                                        false,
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
                let expected_fp = match cert_hash
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(h) => match parse_hex_32(h) {
                        Some(fp) => Some(fp),
                        None => {
                            state.set_status(
                                "Invalid SHA-256 certificate hash (expected 64 hex chars)",
                            );
                            continue;
                        }
                    },
                    None => None,
                };

                state.set_status(format!("Connecting to {addr}..."));
                let rt_c = rt.clone();
                let state_c = state.clone();
                let router_c = audio_out_router.clone();
                let peers_c = active_peers.clone();
                let next_id_c = next_slot_id.clone();
                let room_secret = active_room_secret.read().ok().and_then(|g| *g);

                rt.spawn(async move {
                    match p2p.connect_audio_peer(addr, expected_fp).await {
                        Ok((conn, remote_cert_fp)) => {
                            let label = addr.to_string();
                            let relayed = is_relay_addr(addr);
                            let local_cert_fp = p2p.cert_sha256();
                            let slot_id = register_peer_connection(
                                rt_c.clone(),
                                state_c.clone(),
                                router_c,
                                peers_c.clone(),
                                next_id_c,
                                conn,
                                addr,
                                label,
                                None,
                                relayed,
                                local_cert_fp,
                                remote_cert_fp,
                                room_secret,
                                expected_fp.is_some(),
                            );
                            // Open the separate dedicated Video QUIC connection (`kymux-video`).
                            rt_c.spawn(dial_and_attach_video_connection(
                                p2p,
                                peers_c,
                                slot_id,
                                state_c.local_peer_id,
                                addr,
                                expected_fp.or(remote_cert_fp),
                                room_secret,
                            ));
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
                local_ipv6,
            } => {
                if let Some(prev) = room_session.take() {
                    leave_active_room(&prev, node.as_ref(), &state, &active_room_secret).await;
                }
                if let Some(prev_host) = hosted_server.take() {
                    stop_hosted_server(prev_host, &state).await;
                }
                disconnect_all_peers(&state, &audio_out_router, &active_peers);

                let Some(p2p) = node.clone() else {
                    state.set_status("Local QUIC endpoint not started yet");
                    continue;
                };

                // Bind embedded Rendezvous & Relay UDP socket inside this app (dual-stack IPv4+IPv6!).
                let sock = if local_only {
                    let bind_ip = if local_ipv6 {
                        IpAddr::V6(Ipv6Addr::LOCALHOST)
                    } else {
                        IpAddr::V4(Ipv4Addr::LOCALHOST)
                    };
                    match tokio::net::UdpSocket::bind(SocketAddr::new(bind_ip, preferred_port))
                        .await
                    {
                        Ok(s) => s,
                        Err(e) => {
                            state.set_status(format!("Failed to start room host: {e}"));
                            continue;
                        }
                    }
                } else {
                    match bind_dual_stack_tokio(preferred_port) {
                        Ok(s) => s,
                        Err(_) => match bind_dual_stack_tokio(0) {
                            Ok(s) => s,
                            Err(e) => {
                                state.set_status(format!("Failed to start room host: {e}"));
                                continue;
                            }
                        },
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
                let room_secret: [u8; 8] = rand::random();
                if let Ok(mut g) = active_room_secret.write() {
                    *g = Some(room_secret);
                }

                let lan_ip = discover_lan_addrs(rdv_port)
                    .into_iter()
                    .find_map(|a| match a.ip() {
                        IpAddr::V4(v4) if !v4.is_loopback() => Some(v4),
                        _ => None,
                    })
                    .unwrap_or(Ipv4Addr::LOCALHOST);

                let local_rdv = if local_only && local_ipv6 {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), rdv_port)
                } else {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), rdv_port)
                };

                let initial_invite = if local_only && local_ipv6 {
                    JamInvite::new_dual_stack(
                        None,
                        rdv_port,
                        None,
                        rdv_port,
                        Some(Ipv6Addr::LOCALHOST),
                        pin,
                        room_secret,
                    )
                } else if local_only {
                    JamInvite::new_dual_stack(
                        Some(Ipv4Addr::LOCALHOST),
                        rdv_port,
                        Some(Ipv4Addr::LOCALHOST),
                        rdv_port,
                        None,
                        pin,
                        room_secret,
                    )
                } else {
                    JamInvite::new_dual_stack(
                        None,
                        rdv_port,
                        Some(lan_ip),
                        rdv_port,
                        None,
                        pin,
                        room_secret,
                    )
                };
                let room_code = initial_invite.room_code();

                if local_only {
                    state.set_shareable_invite(Some(initial_invite.encode()));
                    state.set_host_reachability(if local_ipv6 {
                        HostReachability::InternetIpv6AndLan
                    } else {
                        HostReachability::LanOnly
                    });
                } else {
                    state.set_shareable_invite(Some(initial_invite.encode()));
                    state.set_host_reachability(HostReachability::SettingUp);
                    state.set_status("Opening router port (UPnP) & discovering IPv4 / IPv6...");

                    // Non-blocking UPnP + IPv4 STUN + Global IPv6 discovery!
                    let state_nat = state.clone();
                    let quic_port = p2p.local_addr.port();
                    let guard_slot = upnp_guard;
                    rt.spawn(async move {
                        let res = setup_host_nat(lan_ip, rdv_port, quic_port).await;
                        let final_invite = JamInvite::new_dual_stack(
                            res.public_ip,
                            res.external_rendezvous_port,
                            Some(lan_ip),
                            rdv_port,
                            res.public_ipv6,
                            pin,
                            room_secret,
                        );
                        state_nat.set_shareable_invite(Some(final_invite.encode()));
                        if res.upnp_open && res.public_ip.is_some() {
                            state_nat.set_host_reachability(HostReachability::InternetAndLan);
                            if res.public_ipv6.is_some() {
                                state_nat.set_status(
                                    "Room ready for Internet (IPv4+IPv6) & LAN (UPnP open)",
                                );
                            } else {
                                state_nat.set_status("Room ready for Internet & LAN (UPnP open)");
                            }
                        } else if res.public_ipv6.is_some() {
                            state_nat.set_host_reachability(HostReachability::InternetIpv6AndLan);
                            state_nat.set_status("Room ready for Internet (Direct IPv6) & LAN");
                        } else {
                            state_nat.set_host_reachability(HostReachability::LanOnly);
                            state_nat
                                .set_status("Room ready on LAN (router UPnP off, no global IPv6)");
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
                    active_room_secret.clone(),
                    vec![local_rdv],
                    room_code,
                ));
            }

            MeshCommand::JoinInviteCode {
                invite_or_room,
                fallback_server,
            } => {
                if let Some(prev) = room_session.take() {
                    leave_active_room(&prev, node.as_ref(), &state, &active_room_secret).await;
                }
                if let Some(prev_host) = hosted_server.take() {
                    stop_hosted_server(prev_host, &state).await;
                }

                let Some(p2p) = node.clone() else {
                    state.set_status("Local QUIC endpoint not started yet");
                    continue;
                };

                if let Some(invite) = JamInvite::decode(&invite_or_room) {
                    let is_v6 = p2p.mux_socket.is_dual_stack_v6();
                    let candidates: Vec<SocketAddr> = invite
                        .candidate_server_addrs()
                        .into_iter()
                        .filter(|a| is_v6 || a.is_ipv4())
                        .collect();
                    if candidates.is_empty() {
                        state.set_status("Invite code contains no reachable address");
                        continue;
                    }
                    if let Ok(mut g) = active_room_secret.write() {
                        *g = Some(invite.room_secret);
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
                        active_room_secret.clone(),
                        candidates,
                        invite.room_code(),
                    ));
                } else {
                    // Fallback: short Room Code on an explicit external server.
                    let code = normalize_room_code(&invite_or_room);
                    let Some(srv) = fallback_server.filter(|s| !s.trim().is_empty()) else {
                        state.set_status(
                            "Invalid invite code (expected JAM2-... or configure a Room Server)",
                        );
                        continue;
                    };
                    if code.is_empty() {
                        state.set_status("Enter a valid Invite or Room Code");
                        continue;
                    }
                    let candidates =
                        resolve_server_candidates(&srv, p2p.mux_socket.is_dual_stack_v6()).await;
                    if candidates.is_empty() {
                        state.set_status(format!("Cannot resolve room server: {srv}"));
                        continue;
                    }
                    if let Ok(mut g) = active_room_secret.write() {
                        *g = Some(derive_fallback_secret(&code));
                    }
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
                        active_room_secret.clone(),
                        candidates,
                        code,
                    ));
                }
            }

            MeshCommand::JoinRoom {
                server_addr,
                room_code,
                room_secret_override,
            } => {
                if let Some(prev) = room_session.take() {
                    leave_active_room(&prev, node.as_ref(), &state, &active_room_secret).await;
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

                let candidates =
                    resolve_server_candidates(&server_addr, p2p.mux_socket.is_dual_stack_v6())
                        .await;
                if candidates.is_empty() {
                    state.set_status(format!("Cannot resolve room server: {server_addr}"));
                    continue;
                }

                let secret = room_secret_override.unwrap_or_else(|| derive_fallback_secret(&code));
                if let Ok(mut g) = active_room_secret.write() {
                    *g = Some(secret);
                }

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
                    active_room_secret.clone(),
                    candidates,
                    code,
                ));
            }

            MeshCommand::LeaveRoom => {
                if let Some(prev) = room_session.take() {
                    leave_active_room(&prev, node.as_ref(), &state, &active_room_secret).await;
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
                    leave_active_room(&prev, node.as_ref(), &state, &active_room_secret).await;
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

/// Resolves a server `host:port` into candidate IPv6 + IPv4 `SocketAddr`s (IPv6 first if dual-stack).
async fn resolve_server_candidates(server_addr: &str, supports_v6: bool) -> Vec<SocketAddr> {
    if let Ok(direct) = server_addr.trim().parse::<SocketAddr>() {
        if supports_v6 || direct.is_ipv4() {
            return vec![direct];
        }
        return Vec::new();
    }
    let Ok(addrs) = tokio::net::lookup_host(server_addr).await else {
        return Vec::new();
    };
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for a in addrs {
        if a.is_ipv6() {
            if supports_v6 && !v6.contains(&a) {
                v6.push(a);
            }
        } else if !v4.contains(&a) {
            v4.push(a);
        }
    }
    v6.extend(v4);
    v6
}

/// Spawns the room heartbeat + roster loop supporting multi-path LAN + IPv6 + IPv4 racing.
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
    active_room_secret: Arc<RwLock<Option<[u8; 8]>>>,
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
        let cert_sha256 = p2p.cert_sha256_hex().to_string();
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
                        cert_sha256: cert_sha256.clone(),
                    };
                    if let Ok(json) = serde_json::to_vec(&join_msg) {
                        let locked = locked_server.read().ok().and_then(|g| *g);
                        if let Some(srv) = locked {
                            let _ = p2p.mux_socket.send_signal(srv, &json).await;
                        } else {
                            // Race all candidate addresses (LAN + Global IPv6 + Public IPv4)!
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
                            total_peers,
                            peers,
                        } if rcode == code => {
                            // Lock onto the winning responder (LAN -> IPv6 -> IPv4).
                            let need_lock = locked_server.read().ok().is_none_or(|g| g.is_none());
                            if need_lock {
                                if let Ok(mut g) = locked_server.write() {
                                    *g = Some(from);
                                }
                                p2p.mux_socket.set_relay_context(Some(from), Some(&code));
                            }

                            state.room_server_connected.store(true, Ordering::Relaxed);
                            let count = if total_peers > 0 {
                                total_peers
                            } else {
                                peers.len()
                            };
                            if state.host_reachability() != HostReachability::SettingUp {
                                state.set_status(format!(
                                    "Connected · {} musician{}",
                                    count,
                                    if count == 1 { "" } else { "s" }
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
                                        let room_secret = active_room_secret.read().ok().and_then(|g| *g);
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
                                            room_secret,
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
    active_room_secret: &Arc<RwLock<Option<[u8; 8]>>>,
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
    if let Ok(mut g) = active_room_secret.write() {
        *g = None;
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

/// Dials a separate, congestion-isolated `kymux-video` QUIC connection and binds it to `slot_peer_id`.
async fn dial_and_attach_video_connection(
    p2p: Arc<KyberP2pEndpoint>,
    active_peers: Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
    slot_peer_id: u16,
    local_peer_id: u16,
    addr: SocketAddr,
    expected_cert_sha256: Option<[u8; 32]>,
    room_secret: Option<[u8; 8]>,
) {
    let Ok(Ok((video_conn, remote_cert_fp))) = tokio::time::timeout(
        Duration::from_secs(5),
        p2p.connect_video_peer(addr, expected_cert_sha256),
    )
    .await
    else {
        debug!(slot_peer_id, %addr, "Dedicated video QUIC connect failed or timed out");
        return;
    };

    let auth_tag = room_secret.and_then(|sec| {
        remote_cert_fp.map(|rc| {
            let tag = compute_peer_auth_tag(&sec, &p2p.cert_sha256(), &rc);
            encode_hex_32(&tag)
        })
    });

    let bind = VideoBind {
        peer_id: local_peer_id,
        auth_tag,
    };
    if let Ok(json) = serde_json::to_vec(&bind)
        && let Ok((mut send, _recv)) = video_conn.open_bi().await
    {
        let len = (json.len() as u16).to_le_bytes();
        let _ = send.write_all(&len).await;
        let _ = send.write_all(&json).await;
        let _ = send.finish().await;
    }

    let attached = {
        let guard = active_peers.read().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(&slot_peer_id) {
            entry
                .handle
                .net_stats
                .dedicated_video_conn
                .store(true, Ordering::Relaxed);
            let _ = entry.video_conn_tx.send(Some(video_conn.clone()));
            true
        } else {
            false
        }
    };
    if !attached {
        video_conn.close(0, "peer no longer active");
    }
}

/// Handles an accepted incoming `kymux-video` QUIC connection: verifies channel-bound HMAC auth
/// (if a room secret is active) and attaches it to the matching peer's Video TX/RX workers.
async fn handle_incoming_video_connection(
    video_conn: Connection,
    remote_cert_fp: Option<[u8; 32]>,
    local_cert_fp: [u8; 32],
    active_room_secret: Arc<RwLock<Option<[u8; 8]>>>,
    active_peers: Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
) {
    let bind: VideoBind = match tokio::time::timeout(PEER_AUTH_TIMEOUT, async {
        let (_send, mut recv) = video_conn.accept_bi().await.ok()?;
        let mut len_buf = [0u8; 2];
        recv.read_exact(&mut len_buf).await.ok()?;
        let len = u16::from_le_bytes(len_buf) as usize;
        if len == 0 || len > 1024 {
            return None;
        }
        let mut payload = vec![0u8; len];
        recv.read_exact(&mut payload).await.ok()?;
        serde_json::from_slice::<VideoBind>(&payload).ok()
    })
    .await
    {
        Ok(Some(b)) => b,
        _ => {
            video_conn.close(401, "missing video bind");
            return;
        }
    };

    // Enforce channel-bound room authentication on the dedicated video connection too!
    let room_secret = active_room_secret.read().ok().and_then(|g| *g);
    if let Some(secret) = room_secret {
        let ok = remote_cert_fp.is_some_and(|rc| {
            bind.auth_tag
                .as_deref()
                .and_then(parse_hex_32)
                .is_some_and(|tag| verify_peer_auth_tag(&secret, &rc, &local_cert_fp, &tag))
        });
        if !ok {
            warn!(
                peer_id = bind.peer_id,
                "Rejected unauthenticated incoming video QUIC connection"
            );
            video_conn.close(401, "video authentication failed");
            return;
        }
    }

    // Attach to the matching peer entry (brief retry handles accept race with primary audio conn).
    for _ in 0..100 {
        let attached = {
            let guard = active_peers.read().unwrap_or_else(|e| e.into_inner());
            let matched = guard.values().find(|entry| {
                (remote_cert_fp.is_some() && entry.remote_cert_sha256 == remote_cert_fp)
                    || (bind.peer_id != 0
                        && entry.handle.remote_peer_id.load(Ordering::Relaxed) == bind.peer_id)
            });
            if let Some(entry) = matched {
                entry
                    .handle
                    .net_stats
                    .dedicated_video_conn
                    .store(true, Ordering::Relaxed);
                let _ = entry.video_conn_tx.send(Some(video_conn.clone()));
                true
            } else {
                false
            }
        };
        if attached {
            debug!(
                peer_id = bind.peer_id,
                "Attached incoming dedicated video QUIC connection"
            );
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    video_conn.close(404, "no matching peer for video connection");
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
    local_cert_fp: [u8; 32],
    remote_cert_fp: Option<[u8; 32]>,
    room_secret: Option<[u8; 8]>,
    cert_pinned_direct: bool,
) -> u16 {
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

    if cert_pinned_direct {
        peer_handle
            .net_stats
            .authenticated
            .store(true, Ordering::Relaxed);
    }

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

    // Spawn dedicated video decoder worker for this peer.
    let decoder_handle = VideoDecoderHandle::spawn(slot_peer_id, peer_handle.video_slot.clone());
    let decoder_tx = decoder_handle.sender();

    // Per-peer non-blocking Audio TX channel (capacity 2) & Video TX channel (capacity 1).
    let (peer_audio_tx, peer_audio_rx) = mpsc::channel::<Bytes>(PEER_AUDIO_TX_CAPACITY);
    let (peer_video_tx, peer_video_rx) = mpsc::channel::<EncodedVideoFrame>(1);
    let (video_conn_tx, video_conn_rx) = watch::channel::<Option<Connection>>(None);
    let (cancel_tx, cancel_rx) = watch::channel(false);

    // Gate audio admission until mutual channel-bound HMAC passes when in a room.
    let auth_gate = Arc::new(AtomicBool::new(room_secret.is_none()));

    {
        let mut guard = active_peers.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            slot_peer_id,
            ActivePeerEntry {
                conn: conn.clone(),
                remote_cert_sha256: remote_cert_fp,
                handle: peer_handle.clone(),
                audio_tx: peer_audio_tx,
                video_tx: peer_video_tx,
                video_conn_tx,
                cancel_tx,
                _decoder: decoder_handle,
            },
        );
    }

    state.add_peer(peer_handle.clone());
    info!(
        slot_peer_id,
        %addr,
        is_relayed,
        require_room_auth = room_secret.is_some(),
        "Registered peer in P2P mesh"
    );

    // Task 0: Mutual PeerHello + Channel-Bound HMAC-SHA256 Authentication over QUIC Bi-Stream.
    {
        let conn_hello_tx = conn.clone();
        let state_hello = state.clone();
        rt.spawn(async move {
            let (name, instrument) = state_hello.local_identity();
            let auth_tag = room_secret.and_then(|sec| {
                remote_cert_fp.map(|rc| {
                    let tag = compute_peer_auth_tag(&sec, &local_cert_fp, &rc);
                    encode_hex_32(&tag)
                })
            });
            let hello = PeerHello {
                peer_id: state_hello.local_peer_id,
                name,
                instrument,
                auth_tag,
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
        let auth_gate_rx = auth_gate.clone();
        let mut cancel_h = cancel_rx.clone();
        let state_auth_cleanup = state.clone();
        let router_auth_cleanup = audio_out_router.clone();
        let peers_auth_cleanup = active_peers.clone();

        rt.spawn(async move {
            let mut verified_once = room_secret.is_none();
            loop {
                let accept_fut = conn_hello_rx.accept_bi();
                let res = if !verified_once {
                    tokio::select! {
                        _ = cancel_h.changed() => {
                            if *cancel_h.borrow() {
                                break;
                            }
                            continue;
                        }
                        timed = tokio::time::timeout(PEER_AUTH_TIMEOUT, accept_fut) => {
                            match timed {
                                Ok(r) => r,
                                Err(_) => {
                                    warn!(slot_peer_id, "Peer authentication timed out — disconnecting");
                                    conn_hello_rx.close(401, "authentication timeout");
                                    remove_peer_connection(
                                        &state_auth_cleanup,
                                        &router_auth_cleanup,
                                        &peers_auth_cleanup,
                                        slot_peer_id,
                                    );
                                    break;
                                }
                            }
                        }
                    }
                } else {
                    tokio::select! {
                        _ = cancel_h.changed() => {
                            if *cancel_h.borrow() {
                                break;
                            }
                            continue;
                        }
                        r = accept_fut => r,
                    }
                };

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
                                    if let Some(secret) = room_secret {
                                        let valid = remote_cert_fp.is_some_and(|rc| {
                                            hello
                                                .auth_tag
                                                .as_deref()
                                                .and_then(parse_hex_32)
                                                .is_some_and(|tag| {
                                                    verify_peer_auth_tag(
                                                        &secret,
                                                        &rc,
                                                        &local_cert_fp,
                                                        &tag,
                                                    )
                                                })
                                        });
                                        if !valid {
                                            warn!(
                                                slot_peer_id,
                                                name = %hello.name,
                                                "Rejected peer with invalid room authentication proof"
                                            );
                                            conn_hello_rx.close(401, "authentication failed");
                                            remove_peer_connection(
                                                &state_auth_cleanup,
                                                &router_auth_cleanup,
                                                &peers_auth_cleanup,
                                                slot_peer_id,
                                            );
                                            break;
                                        }
                                        verified_once = true;
                                        auth_gate_rx.store(true, Ordering::Relaxed);
                                        peer_hello_rx
                                            .net_stats
                                            .authenticated
                                            .store(true, Ordering::Relaxed);
                                    }

                                    if hello.peer_id != 0 {
                                        peer_hello_rx
                                            .remote_peer_id
                                            .store(hello.peer_id, Ordering::Relaxed);
                                    }
                                    peer_hello_rx.set_identity(&hello.name, &hello.instrument);
                                }
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        });
    }

    // Task A0: Independent per-peer Audio TX worker (isolated from all other peers!).
    {
        let conn_atx = conn.clone();
        let peer_atx = peer_handle.clone();
        let mut cancel = cancel_rx.clone();
        let mut peer_audio_rx = peer_audio_rx;

        rt.spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.changed() => {
                        if *cancel.borrow() {
                            break;
                        }
                    }
                    maybe_dgram = peer_audio_rx.recv() => {
                        let Some(dgram) = maybe_dgram else {
                            break;
                        };
                        if conn_atx.send_datagram(dgram).await.is_ok() {
                            peer_atx.net_stats.tx_audio_packets.fetch_add(1, Ordering::Relaxed);
                        } else {
                            peer_atx.net_stats.tx_audio_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        });
    }

    // Task A: Audio RX (QUIC Datagrams on `kymux` -> auth gate -> rtrb -> RT Drift-Compensated Jitter).
    {
        let conn_rx = conn.clone();
        let peer_rx = peer_handle.clone();
        let auth_gate_audio = auth_gate;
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
                                if !auth_gate_audio.load(Ordering::Relaxed) {
                                    // Drop packets until mutual room HMAC verification completes.
                                    continue;
                                }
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

    // Task B: Video TX on Dedicated `kymux-video` QUIC Connection (isolated congestion window!).
    {
        let peer_vtx = peer_handle.clone();
        let local_peer_id = state.local_peer_id;
        let mut cancel = cancel_rx.clone();
        let mut peer_video_rx = peer_video_rx;
        let mut vconn_rx = video_conn_rx.clone();

        rt.spawn(async move {
            let mut active_video_conn: Option<Connection> = vconn_rx.borrow().clone();

            loop {
                tokio::select! {
                    _ = cancel.changed() => {
                        if *cancel.borrow() {
                            break;
                        }
                    }
                    changed = vconn_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        active_video_conn = vconn_rx.borrow().clone();
                    }
                    maybe_frame = peer_video_rx.recv() => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        let Some(vconn) = active_video_conn.as_ref() else {
                            // Dedicated video QUIC connection still handshaking — drop frame cleanly.
                            continue;
                        };
                        let header = VideoHeader {
                            peer_id: local_peer_id,
                            frame_id: frame.frame_id,
                            payload_len: frame.nal_data.len() as u32,
                        };
                        match vconn.open_uni().await {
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
                                debug!(slot_peer_id, "Dedicated video stream open failed: {e}");
                                active_video_conn = None;
                            }
                        }
                    }
                }
            }
        });
    }

    // Task C: Video RX on Dedicated `kymux-video` QUIC Connection -> dedicated decoder thread.
    {
        let peer_vrx = peer_handle.clone();
        let mut cancel = cancel_rx.clone();
        let mut vconn_rx = video_conn_rx;

        rt.spawn(async move {
            // Wait until the dedicated video QUIC connection attaches.
            let vconn = loop {
                if let Some(vc) = vconn_rx.borrow().clone() {
                    break vc;
                }
                tokio::select! {
                    _ = cancel.changed() => {
                        if *cancel.borrow() {
                            return;
                        }
                    }
                    res = vconn_rx.changed() => {
                        if res.is_err() {
                            return;
                        }
                    }
                }
            };

            loop {
                tokio::select! {
                    _ = cancel.changed() => {
                        if *cancel.borrow() {
                            break;
                        }
                    }
                    res = vconn.accept_uni() => {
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
                                debug!(slot_peer_id, "Dedicated video accept_uni ended: {e}");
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

    slot_peer_id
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
        if let Some(vconn) = entry.video_conn_tx.borrow().as_ref() {
            vconn.close(0, "peer disconnected");
        }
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

/// Builds ordered P2P candidate addresses (Happy Eyeballs):
/// 1. Same-NAT LAN IPv4 addresses (lowest latency on same Wi-Fi/Ethernet)
/// 2. Global unicast IPv6 addresses (direct Internet P2P — zero NAT / zero ISP port limits!)
/// 3. Public IPv4/IPv6 observed by Rendezvous server
fn build_peer_dial_candidates(
    local_addr: SocketAddr,
    supports_v6: bool,
    peer: &RoomPeerInfo,
    my_public_addr: SocketAddr,
) -> Vec<SocketAddr> {
    let mut candidates = Vec::new();
    let on_loopback = my_public_addr.ip().is_loopback();
    let same_public_ip = peer.public_addr.ip() == my_public_addr.ip();

    // 1. Same-NAT LAN IPv4 (or loopback in local tests).
    if same_public_ip {
        for &lan in &peer.lan_addrs {
            if lan == local_addr || (!supports_v6 && lan.is_ipv6()) {
                continue;
            }
            if lan.ip().is_loopback() && !on_loopback {
                continue;
            }
            if lan.is_ipv4() && !candidates.contains(&lan) {
                candidates.push(lan);
            }
        }
    }

    // 2. Global unicast IPv6 addresses advertised by the remote peer (direct Internet P2P!).
    if supports_v6 {
        for &lan in &peer.lan_addrs {
            if lan == local_addr {
                continue;
            }
            if let IpAddr::V6(v6) = lan.ip()
                && (is_global_unicast_ipv6(v6) || (on_loopback && v6.is_loopback()))
                && !candidates.contains(&lan)
            {
                candidates.push(lan);
            }
        }
    }

    // 3. Public observed address from Rendezvous server.
    if peer.public_addr != local_addr
        && (supports_v6 || peer.public_addr.is_ipv4())
        && !candidates.contains(&peer.public_addr)
    {
        candidates.push(peer.public_addr);
    }

    candidates
}

/// Fires UDP hole-punch probes and establishes a pinned & authenticated direct P2P QUIC connection
/// (plus separate dedicated Video QUIC connection), automatically failing over to the Rendezvous
/// UDP Relay if direct NAT traversal times out.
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
    room_secret: Option<[u8; 8]>,
) {
    let candidates = build_peer_dial_candidates(
        p2p.local_addr,
        p2p.mux_socket.is_dual_stack_v6(),
        &peer,
        my_public_addr,
    );
    let expected_cert_fp = parse_hex_32(&peer.cert_sha256);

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

    // 2. Attempt Direct P2P QUIC connection across candidates first (with TLS cert pinning!).
    let mut connected: Option<(Connection, Option<[u8; 32]>, SocketAddr, bool)> = None;
    for cand in candidates {
        match tokio::time::timeout(
            DIRECT_CONNECT_TIMEOUT,
            p2p.connect_audio_peer(cand, expected_cert_fp),
        )
        .await
        {
            Ok(Ok((conn, remote_fp))) => {
                connected = Some((conn, remote_fp, cand, false));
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

    // 3. Automatic UDP Relay fallback (still 100% mutually authenticated TLS 1.3 Kyber QUIC!).
    if connected.is_none() {
        let relay_addr = relay_virtual_addr(peer.peer_id);
        info!(
            peer_id = format_args!("{:04X}", peer.peer_id),
            name = %peer.name,
            "Direct UDP blocked by NAT — falling back to encrypted UDP Relay"
        );
        match tokio::time::timeout(
            Duration::from_secs(5),
            p2p.connect_audio_peer(relay_addr, expected_cert_fp),
        )
        .await
        {
            Ok(Ok((conn, remote_fp))) => {
                connected = Some((conn, remote_fp, relay_addr, true));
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

    if let Some((conn, remote_cert_fp, target_addr, is_relayed)) = connected {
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
        let local_cert_fp = p2p.cert_sha256();
        let local_peer_id = state.local_peer_id;
        let slot_id = register_peer_connection(
            rt.clone(),
            state,
            audio_out_router,
            active_peers.clone(),
            next_slot_id,
            conn,
            target_addr,
            label,
            Some(peer),
            is_relayed,
            local_cert_fp,
            remote_cert_fp,
            room_secret,
            false,
        );

        // Immediately spawn the separate, congestion-isolated Video QUIC connection (`kymux-video`)!
        rt.spawn(dial_and_attach_video_connection(
            p2p,
            active_peers,
            slot_id,
            local_peer_id,
            target_addr,
            expected_cert_fp.or(remote_cert_fp),
            room_secret,
        ));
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
    let targets = build_peer_dial_candidates(
        local_addr,
        mux_socket.is_dual_stack_v6(),
        &peer,
        my_public_addr,
    );

    for _ in 0..8 {
        for &t in &targets {
            let _ = mux_socket.send_hole_punch(t, local_peer_id).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
