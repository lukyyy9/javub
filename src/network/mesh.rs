//! P2P Full Mesh connection manager over Iroh 1.7 QUIC with automatic NAT traversal
//! (IPv4 + IPv6 UDP hole-punching, n0 relays, and seamless Relay -> Direct P2P upgrades).
//!
//! - **Audio TX**: Strictly non-blocking fanout (zero `.await` per peer in fanout loop; each peer
//!   owns a bounded capacity-2 channel & independent send task). Uses `JAM_AUDIO_ALPN` with tight
//!   `datagram_send_buffer_size = 840 B` and `datagram_receive_buffer_size = 8960 B`.
//! - **Audio RX**: Receives QUIC Datagrams on `JAM_AUDIO_ALPN`, gates on mutual room HMAC auth,
//!   parses 140-byte `AudioPacket`, pushes into each peer's lock-free `rtrb::Producer<AudioPacket>`.
//! - **Video TX/RX**: Runs on a **separate, dedicated QUIC connection** (`JAM_VIDEO_ALPN`) so
//!   video congestion control / packet loss NEVER shrinks audio's congestion window.
//! - **Room Coordination**: Host runs an embedded `JAM_ROOM_ALPN` coordinator over authenticated
//!   QUIC bi-streams (works through Livebox / Bbox / Freebox / 4G with zero router config!).
//! - **Mutual Auth**: Ed25519 `EndpointId` verified by TLS 1.3 + channel-bound HMAC-SHA256 keyed
//!   by the out-of-band 64-bit `room_secret` inside `JAM3-...`.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use iroh::endpoint::Connection;
use iroh::{EndpointAddr, EndpointId, Watcher};
use serde::{Deserialize, Serialize};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch};
use tracing::{debug, error, info, warn};

use crate::audio::output::{AudioOutCommand, AudioOutRouter};
use crate::network::invite::JamInvite;
use crate::network::signaling::{
    HostedRoomCoordinator, RoomClientMsg, RoomPeerInfo, RoomServerMsg, handle_host_room_connection,
    read_json_frame, write_json_frame,
};
use crate::network::{
    IrohP2pEndpoint, JAM_ROOM_ALPN, JAM_VIDEO_ALPN, compute_peer_auth_tag, encode_hex_32,
    inspect_selected_path, parse_hex_32, verify_peer_auth_tag,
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

/// Maximum time allowed for mutual `PeerHello` authentication before rejecting an unverified peer.
const PEER_AUTH_TIMEOUT: Duration = Duration::from_secs(5);

/// Musician identity + channel-bound HMAC authentication exchanged over `JAM_AUDIO_ALPN` bi-stream.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PeerHello {
    peer_id: u16,
    name: String,
    instrument: String,
    #[serde(default)]
    auth_tag: Option<String>,
}

/// Control header sent once on `JAM_VIDEO_ALPN` to cryptographically bind it to its peer.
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
        preferred_port: u16,
        local_test: bool,
        ipv6_only: bool,
    },
    /// Direct P2P connect by Iroh `EndpointAddr` (no room coordinator).
    ConnectEndpoint {
        addr: EndpointAddr,
    },
    DisconnectPeer {
        peer_id: u16,
    },
    /// 1-click self-hosted Jam Room: starts embedded `JAM_ROOM_ALPN` coordinator on this Iroh
    /// endpoint and generates a self-contained authenticated `JAM3-...` invite code.
    CreateHostedRoom,
    /// Joins a self-contained authenticated `JAM3-...` invite code via Iroh NAT traversal.
    JoinInviteCode {
        invite: String,
    },
    LeaveRoom,
    Shutdown,
}

struct ActivePeerEntry {
    conn: Connection,
    remote_id: EndpointId,
    handle: Arc<PeerHandle>,
    audio_tx: mpsc::Sender<Bytes>,
    video_tx: mpsc::Sender<EncodedVideoFrame>,
    video_conn_tx: watch::Sender<Option<Connection>>,
    cancel_tx: watch::Sender<bool>,
    _decoder: VideoDecoderHandle,
}

/// Handle used by UI and integration tests to drive the Iroh P2P Full Mesh.
#[derive(Clone)]
pub struct MeshController {
    cmd_tx: mpsc::UnboundedSender<MeshCommand>,
}

impl MeshController {
    /// Starts the Internet-capable Iroh endpoint (n0 relays + IPv4/IPv6 hole-punching).
    pub fn start_server(&self, preferred_port: u16) {
        let _ = self.cmd_tx.send(MeshCommand::StartServer {
            preferred_port,
            local_test: false,
            ipv6_only: false,
        });
    }

    /// Starts an offline localhost-only Iroh endpoint for fast deterministic E2E tests.
    pub fn start_local_test_endpoint(&self, ipv6_only: bool) {
        let _ = self.cmd_tx.send(MeshCommand::StartServer {
            preferred_port: 0,
            local_test: true,
            ipv6_only,
        });
    }

    /// Connects directly to another Iroh endpoint by `EndpointAddr` (Ed25519 ID + hints).
    pub fn connect_endpoint(&self, addr: EndpointAddr) {
        let _ = self.cmd_tx.send(MeshCommand::ConnectEndpoint { addr });
    }

    pub fn disconnect_peer(&self, peer_id: u16) {
        let _ = self.cmd_tx.send(MeshCommand::DisconnectPeer { peer_id });
    }

    pub fn create_hosted_room(&self) {
        let _ = self.cmd_tx.send(MeshCommand::CreateHostedRoom);
    }

    pub fn join_invite_code(&self, invite: impl Into<String>) {
        let _ = self.cmd_tx.send(MeshCommand::JoinInviteCode {
            invite: invite.into(),
        });
    }

    pub fn leave_room(&self) {
        let _ = self.cmd_tx.send(MeshCommand::LeaveRoom);
    }

    pub fn shutdown(&self) {
        let _ = self.cmd_tx.send(MeshCommand::Shutdown);
    }
}

/// Manages the dedicated OS thread bridging RT `rtrb::Consumer<AudioFrame>` -> Tokio QUIC Datagram TX.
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

/// Spawns the Iroh P2P Full Mesh engine on the given Tokio runtime.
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

    let audio_bridge = AudioTxBridgeHandle::start(state.clone(), audio_in_rx, audio_bcast_tx);
    rt.spawn(run_audio_tx_fanout(active_peers.clone(), audio_bcast_rx));
    rt.spawn(run_video_tx_fanout(active_peers.clone(), video_rx));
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
                    let _ = audio_bcast_tx.try_send(Bytes::copy_from_slice(&wire_buf));
                }

                if !popped_any {
                    std::thread::sleep(Duration::from_micros(250));
                }
            }
        })
        .ok()
}

/// Strictly non-blocking Audio TX fanout: ZERO `.await` per peer.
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
            let _ = tx.try_send(frame.clone());
        }
    }
}

struct ActiveRoomHandle {
    cancel_tx: watch::Sender<bool>,
}

async fn run_mesh_coordinator(
    rt: Handle,
    state: Arc<AppSharedState>,
    audio_out_router: AudioOutRouter,
    active_peers: Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
    next_slot_id: Arc<AtomicU16>,
    mut cmd_rx: mpsc::UnboundedReceiver<MeshCommand>,
) {
    let mut node: Option<Arc<IrohP2pEndpoint>> = None;
    let mut server_cancel: Option<watch::Sender<bool>> = None;
    let mut active_room: Option<ActiveRoomHandle> = None;

    let hosted_coordinator: Arc<RwLock<Option<Arc<HostedRoomCoordinator>>>> =
        Arc::new(RwLock::new(None));
    let room_directory: Arc<RwLock<HashMap<EndpointId, RoomPeerInfo>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let dialing_peers: Arc<RwLock<HashSet<EndpointId>>> = Arc::new(RwLock::new(HashSet::new()));
    let active_room_secret: Arc<RwLock<Option<[u8; 8]>>> = Arc::new(RwLock::new(None));

    while let Some(cmd) = cmd_rx.recv().await {
        match cmd {
            MeshCommand::StartServer {
                preferred_port,
                local_test,
                ipv6_only,
            } => {
                if let Some(cancel) = server_cancel.take() {
                    let _ = cancel.send(true);
                }
                if let Some(prev) = node.take() {
                    prev.close().await;
                }

                let bind_res = if local_test {
                    IrohP2pEndpoint::bind_local_test(ipv6_only).await
                } else {
                    IrohP2pEndpoint::bind_online(preferred_port).await
                };

                match bind_res {
                    Ok(p2p_node) => {
                        let bound_port = p2p_node.primary_port();
                        let ep_addr = p2p_node.addr();
                        let ep_id = p2p_node.id();
                        let p2p_node = Arc::new(p2p_node);
                        node = Some(p2p_node.clone());

                        state.listen_port.store(bound_port, Ordering::Relaxed);
                        state.set_local_endpoint_addr(Some(ep_addr.clone()));
                        state.server_running.store(true, Ordering::Relaxed);
                        state.set_status("Ready (Iroh P2P)");
                        state.log_event(
                            "NET",
                            format!(
                                "Iroh endpoint ready: id={ep_id:.16}... sockets={:?}",
                                p2p_node.endpoint.bound_sockets()
                            ),
                        );

                        let (tx_cancel, mut rx_cancel) = watch::channel(false);
                        server_cancel = Some(tx_cancel);

                        // Background relay-online watcher for instant diagnostic visibility.
                        if !p2p_node.offline_local {
                            let p2p_rel = p2p_node.clone();
                            let st_rel = state.clone();
                            let mut cancel_rel = rx_cancel.clone();
                            rt.spawn(async move {
                                tokio::select! {
                                    _ = cancel_rel.changed() => {}
                                    _ = p2p_rel.endpoint.online() => {
                                        let addr = p2p_rel.addr();
                                        let relays: Vec<_> = addr.relay_urls().cloned().collect();
                                        st_rel.set_local_endpoint_addr(Some(addr));
                                        st_rel.log_event(
                                            "RELAY",
                                            format!("Connected to Iroh home relay: {relays:?}"),
                                        );
                                    }
                                }
                            });
                        }

                        // Unified incoming Iroh connection dispatcher (Room / Audio / Video ALPNs).
                        let rt_accept = rt.clone();
                        let state_accept = state.clone();
                        let router_accept = audio_out_router.clone();
                        let peers_accept = active_peers.clone();
                        let next_id_accept = next_slot_id.clone();
                        let dir_accept = room_directory.clone();
                        let secret_accept = active_room_secret.clone();
                        let host_coord_accept = hosted_coordinator.clone();
                        let p2p_accept = p2p_node.clone();
                        let ep_accept = p2p_node.endpoint.clone();

                        rt.spawn(async move {
                            loop {
                                tokio::select! {
                                    _ = rx_cancel.changed() => {
                                        if *rx_cancel.borrow() {
                                            break;
                                        }
                                    }
                                    incoming = ep_accept.accept() => {
                                        let Some(inc) = incoming else {
                                            break;
                                        };
                                        let rt_c = rt_accept.clone();
                                        let st_c = state_accept.clone();
                                        let ro_c = router_accept.clone();
                                        let pe_c = peers_accept.clone();
                                        let ni_c = next_id_accept.clone();
                                        let dir_c = dir_accept.clone();
                                        let sec_c = secret_accept.clone();
                                        let hc_c = host_coord_accept.clone();
                                        let local_id = p2p_accept.id();
                                        let shutdown_c = rx_cancel.clone();

                                        rt_accept.spawn(async move {
                                            match inc.await {
                                                Ok(conn) => {
                                                    let alpn = conn.alpn().to_vec();
                                                    let remote_id = conn.remote_id();

                                                    if alpn == JAM_ROOM_ALPN {
                                                        let maybe_coord = hc_c.read().ok().and_then(|g| g.clone());
                                                        if let Some(coord) = maybe_coord {
                                                            handle_host_room_connection(
                                                                coord,
                                                                st_c,
                                                                conn,
                                                                shutdown_c,
                                                            )
                                                            .await;
                                                        } else {
                                                            conn.close(404u32.into(), b"not hosting a room");
                                                        }
                                                        return;
                                                    }

                                                    if alpn == JAM_VIDEO_ALPN {
                                                        handle_incoming_video_connection(
                                                            conn,
                                                            local_id,
                                                            sec_c,
                                                            pe_c,
                                                            st_c,
                                                        )
                                                        .await;
                                                        return;
                                                    }

                                                    // Primary Audio+Control QUIC connection (`JAM_AUDIO_ALPN`).
                                                    let path_snap = inspect_selected_path(&conn);
                                                    let is_relayed = path_snap.as_ref().is_some_and(|p| p.is_relayed);
                                                    st_c.log_event(
                                                        "ACCEPT",
                                                        format!(
                                                            "Accepted audio QUIC from {remote_id:.12} (relayed={is_relayed})"
                                                        ),
                                                    );
                                                    let known_info = dir_c
                                                        .read()
                                                        .ok()
                                                        .and_then(|d| d.get(&remote_id).cloned());
                                                    let room_secret = sec_c.read().ok().and_then(|g| *g);
                                                    register_peer_connection(
                                                        rt_c,
                                                        st_c,
                                                        ro_c,
                                                        pe_c,
                                                        ni_c,
                                                        conn,
                                                        known_info,
                                                        is_relayed,
                                                        local_id,
                                                        room_secret,
                                                    );
                                                }
                                                Err(e) => {
                                                    warn!("Failed to accept incoming Iroh peer: {e}");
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
                        error!("Failed to start Iroh P2P endpoint: {e}");
                        state.server_running.store(false, Ordering::Relaxed);
                        state.set_status(format!("Network error: {e}"));
                        state.log_event("NET", format!("Iroh bind failed: {e}"));
                    }
                }
            }

            MeshCommand::ConnectEndpoint { addr } => {
                let Some(p2p) = node.clone() else {
                    state.set_status("Local P2P endpoint not started yet");
                    continue;
                };
                state.set_status("Connecting to peer...");
                state.log_event("DIAL", format!("Direct Iroh connect to {:.12}", addr.id));
                let rt_c = rt.clone();
                let state_c = state.clone();
                let router_c = audio_out_router.clone();
                let peers_c = active_peers.clone();
                let next_id_c = next_slot_id.clone();
                let room_secret = active_room_secret.read().ok().and_then(|g| *g);

                rt.spawn(async move {
                    match p2p.connect_audio_peer(addr.clone()).await {
                        Ok(conn) => {
                            let is_relayed =
                                inspect_selected_path(&conn).is_some_and(|p| p.is_relayed);
                            let local_id = p2p.id();
                            let slot_id = register_peer_connection(
                                rt_c.clone(),
                                state_c.clone(),
                                router_c,
                                peers_c.clone(),
                                next_id_c,
                                conn,
                                None,
                                is_relayed,
                                local_id,
                                room_secret,
                            );
                            rt_c.spawn(dial_and_attach_video_connection(
                                p2p,
                                peers_c,
                                slot_id,
                                state_c.local_peer_id,
                                addr,
                                room_secret,
                                state_c.clone(),
                            ));
                            state_c.set_status("Connected to peer");
                        }
                        Err(e) => {
                            error!("Direct Iroh connect failed: {e}");
                            state_c.set_status(format!("Connection failed: {e}"));
                            state_c.log_event("DIAL", format!("Direct Iroh connect failed: {e}"));
                        }
                    }
                });
            }

            MeshCommand::CreateHostedRoom => {
                if let Some(prev) = active_room.take() {
                    let _ = prev.cancel_tx.send(true);
                }
                if let Ok(mut g) = hosted_coordinator.write() {
                    *g = None;
                }
                disconnect_all_peers(&state, &audio_out_router, &active_peers);
                if let Ok(mut d) = room_directory.write() {
                    d.clear();
                }
                if let Ok(mut d) = dialing_peers.write() {
                    d.clear();
                }

                let Some(p2p) = node.clone() else {
                    state.set_status("Local P2P endpoint not started yet");
                    continue;
                };

                let room_secret: [u8; 8] = rand::random();
                if let Ok(mut g) = active_room_secret.write() {
                    *g = Some(room_secret);
                }

                let (name, instrument) = state.local_identity();
                let initial_addr = p2p.addr();
                let host_info = RoomPeerInfo {
                    peer_id: state.local_peer_id,
                    endpoint_id: p2p.id(),
                    endpoint_addr: initial_addr.clone(),
                    name,
                    instrument,
                };
                let coordinator = HostedRoomCoordinator::new(host_info, room_secret);
                if let Ok(mut g) = hosted_coordinator.write() {
                    *g = Some(coordinator.clone());
                }

                let initial_invite = JamInvite::from_endpoint_addr(&initial_addr, room_secret);
                let room_tag = initial_invite.short_room_tag();
                state.set_active_room(Some(room_tag.clone()));
                state.room_server_connected.store(true, Ordering::Relaxed);

                if p2p.offline_local {
                    state.set_shareable_invite(Some(initial_invite.encode()));
                    state.set_host_reachability(HostReachability::InternetAndLan);
                    state.log_event(
                        "HOST",
                        format!("Hosted local test room {room_tag} (id={:.12})", p2p.id()),
                    );
                } else {
                    state.set_shareable_invite(Some(initial_invite.encode()));
                    state.set_host_reachability(HostReachability::SettingUp);
                    state.set_status("Connecting to Iroh relay for Internet access...");

                    // Wait briefly for Iroh's home relay (~150-300 ms) so the invite code includes
                    // the RelayUrl for instant cross-NAT joining through Livebox/Bbox/Freebox!
                    let p2p_r = p2p.clone();
                    let st_r = state.clone();
                    let coord_r = coordinator.clone();
                    rt.spawn(async move {
                        let _ =
                            tokio::time::timeout(Duration::from_secs(4), p2p_r.endpoint.online())
                                .await;
                        let live_addr = p2p_r.addr();
                        st_r.set_local_endpoint_addr(Some(live_addr.clone()));
                        coord_r.update_host_addr(live_addr.clone());

                        let final_invite = JamInvite::from_endpoint_addr(&live_addr, room_secret);
                        let has_relay = final_invite.relay_url.is_some();
                        st_r.set_shareable_invite(Some(final_invite.encode()));
                        if has_relay {
                            st_r.set_host_reachability(HostReachability::InternetAndLan);
                            st_r.set_status("Room ready for Internet & LAN (Iroh P2P)");
                            st_r.log_event(
                                "HOST",
                                format!(
                                    "Room {room_tag} ready! relay={:?}, direct={:?}",
                                    final_invite.relay_url, final_invite.direct_addrs
                                ),
                            );
                        } else {
                            st_r.set_host_reachability(HostReachability::LanOnly);
                            st_r.set_status("Room ready on LAN (Iroh relay offline)");
                            st_r.log_event(
                                "HOST",
                                format!(
                                    "Room {room_tag} LAN-only (no relay reachable), direct={:?}",
                                    final_invite.direct_addrs
                                ),
                            );
                        }
                    });
                }

                // Watch Host's own coordinator roster and dial newly admitted peers when local_id < remote_id.
                let (cancel_tx, mut cancel_rx) = watch::channel(false);
                active_room = Some(ActiveRoomHandle { cancel_tx });

                let mut roster_rx = coordinator.subscribe_roster();
                let mut addr_watcher = p2p.endpoint.watch_addr();
                let rt_h = rt.clone();
                let p2p_h = p2p.clone();
                let st_h = state.clone();
                let router_h = audio_out_router.clone();
                let peers_h = active_peers.clone();
                let next_id_h = next_slot_id.clone();
                let dir_h = room_directory.clone();
                let dial_h = dialing_peers.clone();
                let coord_h = coordinator;

                rt.spawn(async move {
                    loop {
                        tokio::select! {
                            _ = cancel_rx.changed() => {
                                if *cancel_rx.borrow() {
                                    break;
                                }
                            }
                            Ok(new_addr) = addr_watcher.updated() => {
                                st_h.set_local_endpoint_addr(Some(new_addr.clone()));
                                coord_h.update_host_addr(new_addr);
                            }
                            changed = roster_rx.changed() => {
                                if changed.is_err() {
                                    break;
                                }
                                let roster = roster_rx.borrow_and_update().clone();
                                process_room_roster(
                                    &rt_h,
                                    &p2p_h,
                                    &st_h,
                                    &router_h,
                                    &peers_h,
                                    &next_id_h,
                                    &dir_h,
                                    &dial_h,
                                    Some(room_secret),
                                    roster,
                                );
                            }
                        }
                    }
                });
            }

            MeshCommand::JoinInviteCode { invite } => {
                if let Some(prev) = active_room.take() {
                    let _ = prev.cancel_tx.send(true);
                }
                if let Ok(mut g) = hosted_coordinator.write() {
                    *g = None;
                }
                disconnect_all_peers(&state, &audio_out_router, &active_peers);
                if let Ok(mut d) = room_directory.write() {
                    d.clear();
                }
                if let Ok(mut d) = dialing_peers.write() {
                    d.clear();
                }

                let Some(p2p) = node.clone() else {
                    state.set_status("Local P2P endpoint not started yet");
                    continue;
                };

                let Some(parsed) = JamInvite::decode(&invite) else {
                    state.set_status("Invalid invite code (expected JAM3-...)");
                    state.log_event("JOIN", "Rejected malformed invite code (expected JAM3-...)");
                    continue;
                };

                if let Ok(mut g) = active_room_secret.write() {
                    *g = Some(parsed.room_secret);
                }
                let room_tag = parsed.short_room_tag();
                state.set_active_room(Some(room_tag.clone()));
                state.set_shareable_invite(Some(parsed.encode()));
                state.set_host_reachability(HostReachability::NotHosting);
                state.room_server_connected.store(false, Ordering::Relaxed);
                state.set_status("Joining Jam Room...");

                let host_addr = parsed.host_endpoint_addr();
                state.log_event(
                    "JOIN",
                    format!(
                        "Connecting to room {room_tag} (host={:.12}, relay={:?}, direct={:?})",
                        parsed.host_id, parsed.relay_url, parsed.direct_addrs
                    ),
                );

                let (cancel_tx, mut cancel_rx) = watch::channel(false);
                active_room = Some(ActiveRoomHandle { cancel_tx });

                let rt_j = rt.clone();
                let p2p_j = p2p.clone();
                let st_j = state.clone();
                let router_j = audio_out_router.clone();
                let peers_j = active_peers.clone();
                let next_id_j = next_slot_id.clone();
                let dir_j = room_directory.clone();
                let dial_j = dialing_peers.clone();
                let room_secret = parsed.room_secret;

                rt.spawn(async move {
                    let conn = match tokio::select! {
                        _ = cancel_rx.changed() => return,
                        res = tokio::time::timeout(
                            Duration::from_secs(15),
                            p2p_j.connect_room_host(host_addr),
                        ) => res,
                    } {
                        Ok(Ok(c)) => c,
                        Ok(Err(e)) => {
                            st_j.set_status(format!("Could not reach host: {e}"));
                            st_j.log_event("JOIN", format!("Room connect failed: {e}"));
                            return;
                        }
                        Err(_) => {
                            st_j.set_status("Timed out connecting to host");
                            st_j.log_event("JOIN", "Timed out (15s) connecting to host via Iroh");
                            return;
                        }
                    };

                    if let Some(path) = inspect_selected_path(&conn) {
                        st_j.log_event(
                            "JOIN",
                            format!(
                                "Room channel open (relayed={}, rtt={:.1}ms, path={})",
                                path.is_relayed,
                                path.rtt.as_secs_f32() * 1000.0,
                                path.remote_label
                            ),
                        );
                    }

                    let Ok((mut send, mut recv)) = conn.open_bi().await else {
                        st_j.set_status("Room channel closed");
                        return;
                    };

                    let (name, instrument) = st_j.local_identity();
                    let auth_tag = encode_hex_32(&compute_peer_auth_tag(
                        &room_secret,
                        &p2p_j.id(),
                        &parsed.host_id,
                    ));
                    let join_msg = RoomClientMsg::Join {
                        peer_id: st_j.local_peer_id,
                        name,
                        instrument,
                        endpoint_addr: p2p_j.addr(),
                        auth_tag,
                    };
                    if let Err(e) = write_json_frame(&mut send, &join_msg).await {
                        st_j.log_event("JOIN", format!("Failed to send room Join: {e}"));
                        return;
                    }

                    loop {
                        tokio::select! {
                            _ = cancel_rx.changed() => {
                                if *cancel_rx.borrow() {
                                    let _ = write_json_frame(&mut send, &RoomClientMsg::Leave).await;
                                    let _ = send.finish();
                                    conn.close(0u32.into(), b"left room");
                                    break;
                                }
                            }
                            msg_res = read_json_frame::<RoomServerMsg>(&mut recv) => {
                                match msg_res {
                                    Ok(RoomServerMsg::Roster { peers }) => {
                                        st_j.room_server_connected.store(true, Ordering::Relaxed);
                                        process_room_roster(
                                            &rt_j,
                                            &p2p_j,
                                            &st_j,
                                            &router_j,
                                            &peers_j,
                                            &next_id_j,
                                            &dir_j,
                                            &dial_j,
                                            Some(room_secret),
                                            peers,
                                        );
                                    }
                                    Ok(RoomServerMsg::Error { message }) => {
                                        warn!("Room host rejected join: {message}");
                                        st_j.set_status(message.clone());
                                        st_j.log_event("ROOM", format!("Host error: {message}"));
                                        conn.close(1u32.into(), b"error");
                                        break;
                                    }
                                    Err(e) => {
                                        st_j.log_event("ROOM", format!("Room stream closed: {e}"));
                                        st_j.room_server_connected.store(false, Ordering::Relaxed);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });
            }

            MeshCommand::LeaveRoom => {
                if let Some(prev) = active_room.take() {
                    let _ = prev.cancel_tx.send(true);
                }
                if let Ok(mut g) = hosted_coordinator.write() {
                    *g = None;
                }
                if let Ok(mut g) = active_room_secret.write() {
                    *g = None;
                }
                disconnect_all_peers(&state, &audio_out_router, &active_peers);
                if let Ok(mut d) = room_directory.write() {
                    d.clear();
                }
                if let Ok(mut d) = dialing_peers.write() {
                    d.clear();
                }
                state.set_active_room(None);
                state.set_shareable_invite(None);
                state.set_host_reachability(HostReachability::NotHosting);
                state.room_server_connected.store(false, Ordering::Relaxed);
                state.set_status("Left jam room");
            }

            MeshCommand::DisconnectPeer { peer_id } => {
                remove_peer_connection(&state, &audio_out_router, &active_peers, peer_id);
                state.set_status(format!("Disconnected peer #{peer_id}"));
            }

            MeshCommand::Shutdown => {
                if let Some(prev) = active_room.take() {
                    let _ = prev.cancel_tx.send(true);
                }
                if let Ok(mut g) = hosted_coordinator.write() {
                    *g = None;
                }
                if let Some(cancel) = server_cancel.take() {
                    let _ = cancel.send(true);
                }
                disconnect_all_peers(&state, &audio_out_router, &active_peers);
                if let Some(p2p) = node.take() {
                    p2p.close().await;
                }
                break;
            }
        }
    }
}

/// Processes a live `RoomRoster` snapshot and ensures full-mesh P2P connections to all musicians.
#[allow(clippy::too_many_arguments)]
fn process_room_roster(
    rt: &Handle,
    p2p: &Arc<IrohP2pEndpoint>,
    state: &Arc<AppSharedState>,
    audio_out_router: &AudioOutRouter,
    active_peers: &Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
    next_slot_id: &Arc<AtomicU16>,
    room_directory: &Arc<RwLock<HashMap<EndpointId, RoomPeerInfo>>>,
    dialing_peers: &Arc<RwLock<HashSet<EndpointId>>>,
    room_secret: Option<[u8; 8]>,
    peers: Vec<RoomPeerInfo>,
) {
    let count = peers.len();
    if state.host_reachability() != HostReachability::SettingUp {
        state.set_status(format!(
            "Connected · {} musician{}",
            count,
            if count == 1 { "" } else { "s" }
        ));
    }

    let local_ep_id = p2p.id();
    for remote in peers {
        if remote.endpoint_id == local_ep_id {
            continue;
        }
        if let Ok(mut d) = room_directory.write() {
            d.insert(remote.endpoint_id, remote.clone());
        }

        let already_connected = {
            let guard = active_peers.read().unwrap_or_else(|e| e.into_inner());
            let found = guard.values().find(|e| e.remote_id == remote.endpoint_id);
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

        // Deterministic initiator tie-breaker using unique Ed25519 EndpointId bytes (avoids double-connect!).
        if local_ep_id.as_bytes() < remote.endpoint_id.as_bytes() {
            let should_dial = {
                let mut d = dialing_peers.write().unwrap_or_else(|e| e.into_inner());
                d.insert(remote.endpoint_id)
            };
            if should_dial {
                rt.spawn(dial_room_peer(
                    rt.clone(),
                    p2p.clone(),
                    state.clone(),
                    audio_out_router.clone(),
                    active_peers.clone(),
                    next_slot_id.clone(),
                    dialing_peers.clone(),
                    remote,
                    room_secret,
                ));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn dial_room_peer(
    rt: Handle,
    p2p: Arc<IrohP2pEndpoint>,
    state: Arc<AppSharedState>,
    audio_out_router: AudioOutRouter,
    active_peers: Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
    next_slot_id: Arc<AtomicU16>,
    dialing_peers: Arc<RwLock<HashSet<EndpointId>>>,
    peer: RoomPeerInfo,
    room_secret: Option<[u8; 8]>,
) {
    state.log_event(
        "DIAL",
        format!(
            "Dialing {} · {} (id={:.12}) via Iroh",
            peer.name, peer.instrument, peer.endpoint_id
        ),
    );

    let conn_res = tokio::time::timeout(
        Duration::from_secs(12),
        p2p.connect_audio_peer(peer.endpoint_addr.clone()),
    )
    .await;

    if let Ok(mut d) = dialing_peers.write() {
        d.remove(&peer.endpoint_id);
    }

    let conn = match conn_res {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            state.log_event("DIAL", format!("Failed dialing {}: {e}", peer.name));
            return;
        }
        Err(_) => {
            state.log_event("DIAL", format!("Timed out dialing {}", peer.name));
            return;
        }
    };

    let already_connected = {
        let guard = active_peers.read().unwrap_or_else(|e| e.into_inner());
        guard.values().any(|e| e.remote_id == peer.endpoint_id)
    };
    if already_connected {
        conn.close(0u32.into(), b"duplicate connection");
        return;
    }

    let path_snap = inspect_selected_path(&conn);
    let is_relayed = path_snap.as_ref().is_some_and(|p| p.is_relayed);
    if let Some(p) = &path_snap {
        state.log_event(
            "DIAL",
            format!(
                "Audio QUIC connected to {} ({}, rtt={:.1}ms, path={})",
                peer.name,
                if p.is_relayed { "Relay" } else { "Direct P2P" },
                p.rtt.as_secs_f32() * 1000.0,
                p.remote_label
            ),
        );
    }

    let local_id = p2p.id();
    let local_peer_id = state.local_peer_id;
    let target_addr = peer.endpoint_addr.clone();
    let slot_id = register_peer_connection(
        rt.clone(),
        state.clone(),
        audio_out_router,
        active_peers.clone(),
        next_slot_id,
        conn,
        Some(peer),
        is_relayed,
        local_id,
        room_secret,
    );

    // Immediately open the separate, congestion-isolated Video QUIC connection (`JAM_VIDEO_ALPN`).
    rt.spawn(dial_and_attach_video_connection(
        p2p,
        active_peers,
        slot_id,
        local_peer_id,
        target_addr,
        room_secret,
        state,
    ));
}

async fn dial_and_attach_video_connection(
    p2p: Arc<IrohP2pEndpoint>,
    active_peers: Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
    slot_peer_id: u16,
    local_peer_id: u16,
    addr: EndpointAddr,
    room_secret: Option<[u8; 8]>,
    state: Arc<AppSharedState>,
) {
    let Ok(Ok(video_conn)) =
        tokio::time::timeout(Duration::from_secs(10), p2p.connect_video_peer(addr)).await
    else {
        debug!(
            slot_peer_id,
            "Dedicated video QUIC connect failed/timed out"
        );
        return;
    };

    let remote_id = video_conn.remote_id();
    let auth_tag =
        room_secret.map(|sec| encode_hex_32(&compute_peer_auth_tag(&sec, &p2p.id(), &remote_id)));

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
        let _ = send.finish();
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
    if attached {
        state.log_event(
            "VIDEO",
            format!("Dedicated video QUIC attached for peer #{slot_peer_id}"),
        );
    } else {
        video_conn.close(0u32.into(), b"peer no longer active");
    }
}

async fn handle_incoming_video_connection(
    video_conn: Connection,
    local_id: EndpointId,
    active_room_secret: Arc<RwLock<Option<[u8; 8]>>>,
    active_peers: Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
    state: Arc<AppSharedState>,
) {
    let remote_id = video_conn.remote_id();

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
            video_conn.close(401u32.into(), b"missing video bind");
            return;
        }
    };

    let room_secret = active_room_secret.read().ok().and_then(|g| *g);
    if let Some(secret) = room_secret {
        let ok = bind
            .auth_tag
            .as_deref()
            .and_then(parse_hex_32)
            .is_some_and(|tag| verify_peer_auth_tag(&secret, &remote_id, &local_id, &tag));
        if !ok {
            state.log_event(
                "AUTH",
                format!("REJECTED unauthenticated video connection from {remote_id:.12}"),
            );
            video_conn.close(401u32.into(), b"video authentication failed");
            return;
        }
    }

    for _ in 0..100 {
        let attached = {
            let guard = active_peers.read().unwrap_or_else(|e| e.into_inner());
            let matched = guard.values().find(|entry| entry.remote_id == remote_id);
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
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    video_conn.close(404u32.into(), b"no matching peer for video connection");
}

#[allow(clippy::too_many_arguments)]
fn register_peer_connection(
    rt: Handle,
    state: Arc<AppSharedState>,
    audio_out_router: AudioOutRouter,
    active_peers: Arc<RwLock<HashMap<u16, ActivePeerEntry>>>,
    next_slot_id: Arc<AtomicU16>,
    conn: Connection,
    known_info: Option<RoomPeerInfo>,
    is_relayed: bool,
    local_id: EndpointId,
    room_secret: Option<[u8; 8]>,
) -> u16 {
    let remote_id = conn.remote_id();
    let slot_peer_id = next_slot_id.fetch_add(1, Ordering::Relaxed);
    let short_id = format!("{remote_id:.10}");

    let default_preset = state.default_jitter_preset();
    let peer_handle = Arc::new(PeerHandle::new(
        slot_peer_id,
        remote_id,
        short_id,
        default_preset,
        is_relayed,
    ));

    // In direct Iroh connections (outside a room), the Ed25519 EndpointId itself is already
    // cryptographically verified by the TLS 1.3 handshake!
    if room_secret.is_none() {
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

    let (audio_prod, audio_cons) = rtrb::RingBuffer::<AudioPacket>::new(PEER_AUDIO_RING_CAPACITY);
    audio_out_router.send(AudioOutCommand::AddPeer {
        peer_id: slot_peer_id,
        consumer: audio_cons,
        control: peer_handle.audio_ctrl.clone(),
    });

    let decoder_handle = VideoDecoderHandle::spawn(slot_peer_id, peer_handle.video_slot.clone());
    let decoder_tx = decoder_handle.sender();

    let (peer_audio_tx, peer_audio_rx) = mpsc::channel::<Bytes>(PEER_AUDIO_TX_CAPACITY);
    let (peer_video_tx, peer_video_rx) = mpsc::channel::<EncodedVideoFrame>(1);
    let (video_conn_tx, video_conn_rx) = watch::channel::<Option<Connection>>(None);
    let (cancel_tx, cancel_rx) = watch::channel(false);

    let auth_gate = Arc::new(AtomicBool::new(room_secret.is_none()));

    {
        let mut guard = active_peers.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            slot_peer_id,
            ActivePeerEntry {
                conn: conn.clone(),
                remote_id,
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
    info!(slot_peer_id, %remote_id, is_relayed, "Registered Iroh peer in P2P mesh");

    // Task 0: Mutual PeerHello + Channel-Bound HMAC-SHA256 Authentication over QUIC Bi-Stream.
    {
        let conn_hello_tx = conn.clone();
        let state_hello = state.clone();
        rt.spawn(async move {
            let (name, instrument) = state_hello.local_identity();
            let auth_tag = room_secret
                .map(|sec| encode_hex_32(&compute_peer_auth_tag(&sec, &local_id, &remote_id)));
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
                let _ = send.finish();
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
                                    state_auth_cleanup.log_event(
                                        "AUTH",
                                        format!("Peer #{slot_peer_id} auth timed out — disconnecting"),
                                    );
                                    conn_hello_rx.close(401u32.into(), b"authentication timeout");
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
                                        let valid = hello
                                            .auth_tag
                                            .as_deref()
                                            .and_then(parse_hex_32)
                                            .is_some_and(|tag| {
                                                verify_peer_auth_tag(
                                                    &secret, &remote_id, &local_id, &tag,
                                                )
                                            });
                                        if !valid {
                                            state_auth_cleanup.log_event(
                                                "AUTH",
                                                format!(
                                                    "REJECTED peer #{slot_peer_id} ({}) — invalid room HMAC",
                                                    hello.name
                                                ),
                                            );
                                            conn_hello_rx
                                                .close(401u32.into(), b"authentication failed");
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
                                        state_auth_cleanup.log_event(
                                            "AUTH",
                                            format!(
                                                "Verified peer #{slot_peer_id} ({} · {}) via Ed25519 + HMAC",
                                                hello.name, hello.instrument
                                            ),
                                        );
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

    // Task A0: Independent per-peer non-blocking Audio TX worker (synchronous `send_datagram`).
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
                        if conn_atx.send_datagram(dgram).is_ok() {
                            peer_atx.net_stats.tx_audio_packets.fetch_add(1, Ordering::Relaxed);
                        } else {
                            peer_atx.net_stats.tx_audio_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        });
    }

    // Task A: Audio RX (QUIC Datagrams -> auth gate -> lock-free rtrb -> RT Drift-Compensated Jitter).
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

    // Task B: Video TX on Dedicated `JAM_VIDEO_ALPN` QUIC Connection (isolated CWND!).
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
                                            && send_stream.finish().is_ok()
                                    },
                                )
                                .await;
                                match send_res {
                                    Ok(true) => {
                                        peer_vtx.net_stats.tx_video_frames.fetch_add(1, Ordering::Relaxed);
                                    }
                                    _ => {
                                        let _ = send_stream.reset(0u32.into());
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

    // Task C: Video RX on Dedicated `JAM_VIDEO_ALPN` QUIC Connection -> dedicated decoder thread.
    {
        let peer_vrx = peer_handle.clone();
        let mut cancel = cancel_rx.clone();
        let mut vconn_rx = video_conn_rx;

        rt.spawn(async move {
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

    // Task D: Live Iroh Path, RTT, Loss & Direct/Relay Upgrade Monitor (every 250 ms).
    {
        let conn_stats = conn;
        let peer_stats = peer_handle;
        let st_path = state;
        let mut cancel = cancel_rx;

        rt.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(250));
            let mut last_relayed: Option<bool> = None;
            loop {
                tokio::select! {
                    _ = cancel.changed() => {
                        if *cancel.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        if let Some(snap) = inspect_selected_path(&conn_stats) {
                            peer_stats
                                .net_stats
                                .rtt_us
                                .store(snap.rtt.as_micros() as u64, Ordering::Relaxed);
                            peer_stats
                                .net_stats
                                .quic_packets_lost
                                .store(snap.packets_lost, Ordering::Relaxed);
                            peer_stats
                                .net_stats
                                .is_relayed
                                .store(snap.is_relayed, Ordering::Relaxed);
                            peer_stats.set_active_path(snap.remote_label.clone());

                            if last_relayed != Some(snap.is_relayed) {
                                last_relayed = Some(snap.is_relayed);
                                st_path.log_event(
                                    "PATH",
                                    format!(
                                        "Peer {} now using {} ({}, RTT {:.1}ms)",
                                        peer_stats.display_name(),
                                        if snap.is_relayed { "RELAY" } else { "DIRECT P2P" },
                                        snap.remote_label,
                                        snap.rtt.as_secs_f32() * 1000.0
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        });
    }

    slot_peer_id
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
        entry.conn.close(0u32.into(), b"peer disconnected");
        if let Some(vconn) = entry.video_conn_tx.borrow().as_ref() {
            vconn.close(0u32.into(), b"peer disconnected");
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
