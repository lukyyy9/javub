//! Embedded Iroh Room Coordinator Protocol (`JAM_ROOM_ALPN`).
//!
//! Runs directly inside the Host's `iroh::Endpoint` over authenticated QUIC bi-streams:
//! - Works through ANY router firewall (Livebox, Bbox, Freebox, SFR, 4G/5G) because every
//!   musician connects outbound via Iroh's relay + hole-punching infrastructure.
//! - Verifies every joining musician's channel-bound HMAC-SHA256 (`room_secret` + Ed25519 IDs)
//!   BEFORE admitting them into the 2–8 musician Room Roster.
//! - Pushes live `RoomRoster` updates immediately over the persistent bi-stream whenever someone
//!   joins or disconnects (no polling lag, no UDP MTU fragmentation, instant leave detection).

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{EndpointAddr, EndpointId};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::network::{parse_hex_32, verify_peer_auth_tag};
use crate::state::AppSharedState;

/// Maximum musicians allowed in a single jam room.
pub const MAX_ROOM_SIZE: usize = 8;

/// Maximum serialized control frame size (64 KiB — plenty for 8 peers' full EndpointAddrs).
const MAX_FRAME_LEN: usize = 64 * 1024;

/// Information about a musician currently inside an Iroh Jam Room.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomPeerInfo {
    pub peer_id: u16,
    pub endpoint_id: EndpointId,
    pub endpoint_addr: EndpointAddr,
    pub name: String,
    pub instrument: String,
}

/// Client -> Host room coordination messages over `JAM_ROOM_ALPN`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum RoomClientMsg {
    Join {
        peer_id: u16,
        name: String,
        instrument: String,
        endpoint_addr: EndpointAddr,
        auth_tag: String,
    },
    Leave,
}

/// Host -> Client room coordination messages over `JAM_ROOM_ALPN`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum RoomServerMsg {
    Roster { peers: Vec<RoomPeerInfo> },
    Error { message: String },
}

/// Length-prefixed (`u32` LE + JSON) write helper over a QUIC `SendStream`.
pub async fn write_json_frame<T: Serialize>(send: &mut SendStream, msg: &T) -> Result<(), String> {
    let json = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
    let len = (json.len() as u32).to_le_bytes();
    send.write_all(&len).await.map_err(|e| e.to_string())?;
    send.write_all(&json).await.map_err(|e| e.to_string())?;
    Ok(())
}

/// Length-prefixed (`u32` LE + JSON) read helper over a QUIC `RecvStream`.
pub async fn read_json_frame<T: for<'de> Deserialize<'de>>(
    recv: &mut RecvStream,
) -> Result<T, String> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .map_err(|e| e.to_string())?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_LEN {
        return Err(format!("invalid control frame length: {len}"));
    }
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&payload).map_err(|e| e.to_string())
}

/// Shared state of the Host's embedded Room Roster coordinator.
pub struct HostedRoomCoordinator {
    pub host_endpoint_id: EndpointId,
    pub room_secret: [u8; 8],
    peers: RwLock<HashMap<EndpointId, RoomPeerInfo>>,
    roster_tx: watch::Sender<Vec<RoomPeerInfo>>,
}

impl HostedRoomCoordinator {
    pub fn new(host_info: RoomPeerInfo, room_secret: [u8; 8]) -> Arc<Self> {
        let host_endpoint_id = host_info.endpoint_id;
        let mut map = HashMap::new();
        map.insert(host_endpoint_id, host_info.clone());
        let (roster_tx, _) = watch::channel(vec![host_info]);
        Arc::new(Self {
            host_endpoint_id,
            room_secret,
            peers: RwLock::new(map),
            roster_tx,
        })
    }

    pub fn subscribe_roster(&self) -> watch::Receiver<Vec<RoomPeerInfo>> {
        self.roster_tx.subscribe()
    }

    pub fn update_host_addr(&self, new_addr: EndpointAddr) {
        let snapshot = {
            let mut guard = self.peers.write().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get_mut(&self.host_endpoint_id) {
                entry.endpoint_addr = new_addr;
            }
            guard.values().cloned().collect::<Vec<_>>()
        };
        let _ = self.roster_tx.send(snapshot);
    }

    fn admit_peer(&self, info: RoomPeerInfo) -> Result<(), String> {
        let snapshot = {
            let mut guard = self.peers.write().unwrap_or_else(|e| e.into_inner());
            if !guard.contains_key(&info.endpoint_id) && guard.len() >= MAX_ROOM_SIZE {
                return Err(format!("Room is full (max {MAX_ROOM_SIZE} musicians)"));
            }
            guard.insert(info.endpoint_id, info);
            guard.values().cloned().collect::<Vec<_>>()
        };
        let _ = self.roster_tx.send(snapshot);
        Ok(())
    }

    fn remove_peer(&self, endpoint_id: &EndpointId) {
        let snapshot = {
            let mut guard = self.peers.write().unwrap_or_else(|e| e.into_inner());
            if guard.remove(endpoint_id).is_none() {
                return;
            }
            guard.values().cloned().collect::<Vec<_>>()
        };
        let _ = self.roster_tx.send(snapshot);
    }
}

/// Handles one incoming `JAM_ROOM_ALPN` connection on the Host: authenticates the joining friend
/// via Ed25519 `remote_id()` + channel-bound HMAC-SHA256, admits them up to `MAX_ROOM_SIZE`,
/// and streams live `RoomServerMsg::Roster` updates until they leave or disconnect.
pub async fn handle_host_room_connection(
    coordinator: Arc<HostedRoomCoordinator>,
    state: Arc<AppSharedState>,
    conn: Connection,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let remote_id = conn.remote_id();

    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
        return;
    };

    let Ok(Ok(RoomClientMsg::Join {
        peer_id,
        name,
        instrument,
        mut endpoint_addr,
        auth_tag,
    })) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        read_json_frame::<RoomClientMsg>(&mut recv),
    )
    .await
    else {
        conn.close(400u32.into(), b"missing join message");
        return;
    };

    // Enforce channel-bound mutual authentication using the authenticated Ed25519 EndpointId!
    let auth_ok = parse_hex_32(&auth_tag).is_some_and(|tag| {
        verify_peer_auth_tag(
            &coordinator.room_secret,
            &remote_id,
            &coordinator.host_endpoint_id,
            &tag,
        )
    });
    if !auth_ok {
        state.log_event(
            "AUTH",
            format!("REJECTED room join from {name} ({remote_id:.12}) — invalid room secret HMAC"),
        );
        let _ = write_json_frame(
            &mut send,
            &RoomServerMsg::Error {
                message: "Authentication failed: invalid room invite secret".to_string(),
            },
        )
        .await;
        let _ = send.finish();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        conn.close(401u32.into(), b"authentication failed");
        return;
    }

    // Bind the EndpointAddr strictly to the TLS-verified Ed25519 remote_id so peers cannot spoof IDs.
    endpoint_addr.id = remote_id;

    let peer_info = RoomPeerInfo {
        peer_id,
        endpoint_id: remote_id,
        endpoint_addr,
        name: name.clone(),
        instrument: instrument.clone(),
    };

    if let Err(msg) = coordinator.admit_peer(peer_info) {
        state.log_event("ROOM", format!("Rejected {name}: {msg}"));
        let _ = write_json_frame(&mut send, &RoomServerMsg::Error { message: msg }).await;
        let _ = send.finish();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        conn.close(403u32.into(), b"room full");
        return;
    }

    state.log_event(
        "ROOM",
        format!("Admitted {name} · {instrument} ({peer_id:04X}, id={remote_id:.12})"),
    );

    let mut roster_rx = coordinator.subscribe_roster();
    // Send initial roster immediately.
    let initial = roster_rx.borrow_and_update().clone();
    if write_json_frame(&mut send, &RoomServerMsg::Roster { peers: initial })
        .await
        .is_err()
    {
        coordinator.remove_peer(&remote_id);
        return;
    }

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            changed = roster_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let peers = roster_rx.borrow_and_update().clone();
                if write_json_frame(&mut send, &RoomServerMsg::Roster { peers }).await.is_err() {
                    break;
                }
            }
            client_msg = read_json_frame::<RoomClientMsg>(&mut recv) => {
                match client_msg {
                    Ok(RoomClientMsg::Leave) | Err(_) => break,
                    Ok(RoomClientMsg::Join { peer_id: pid, name: n, instrument: inst, mut endpoint_addr, .. }) => {
                        endpoint_addr.id = remote_id;
                        let _ = coordinator.admit_peer(RoomPeerInfo {
                            peer_id: pid,
                            endpoint_id: remote_id,
                            endpoint_addr,
                            name: n,
                            instrument: inst,
                        });
                    }
                }
            }
        }
    }

    coordinator.remove_peer(&remote_id);
    state.log_event("ROOM", format!("{name} left the room"));
    conn.close(0u32.into(), b"room closed");
}
