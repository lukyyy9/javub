//! Lock-free shared application state bridging the 4 isolated concurrency worlds:
//! 1. Real-Time Audio threads (`cpal`) — ONLY touch `Arc<PeerAudioControl>` and local atomics.
//! 2. Async Network runtime (`tokio` + `kynet`) — reads/writes network stats & peer list.
//! 3. Video CPU threads (`nokhwa` / `openh264`) — swaps latest RGBA frame into `VideoFrameSlot`.
//! 4. UI thread (`eframe` / `egui`) — non-blocking `try_lock()` on video slots + atomic controls.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use iroh::{EndpointAddr, EndpointId};

use crate::audio::jitter::DEFAULT_TARGET_JITTER_FRAMES;
use crate::config::JitterPreset;
use crate::protocol::AUDIO_SAMPLE_RATE;
use crate::video::VideoFrame;
use crate::video::codec::CodecBackend;

/// Maximum simultaneous remote peers supported in the RT mixer (supports up to 8 musicians total).
pub const MAX_REMOTE_PEERS: usize = 8;

/// Non-blocking single-frame handoff slot from video decoder/capture -> UI (`try_lock()`).
pub type VideoFrameSlot = Arc<Mutex<Option<VideoFrame>>>;

/// Jitter control mode stored lock-free inside `PeerAudioControl`.
/// `0 = Auto`, `1 = Tight (2f)`, `2 = Safe (6f)`, `3 = Manual`.
pub const JITTER_MODE_AUTO: u8 = 0;
pub const JITTER_MODE_TIGHT: u8 = 1;
pub const JITTER_MODE_SAFE: u8 = 2;
pub const JITTER_MODE_MANUAL: u8 = 3;

/// Lock-free atomic audio controls and telemetry for a single remote peer.
/// Safe to read/write on real-time audio callbacks (zero allocations, zero locks).
pub struct PeerAudioControl {
    volume_bits: AtomicU32,
    muted: AtomicBool,
    jitter_mode: AtomicU8,
    target_jitter_frames: AtomicUsize,
    effective_jitter_frames: AtomicUsize,
    underruns: AtomicU64,
    overruns: AtomicU64,
    rx_packets: AtomicU64,
    lost_packets: AtomicU64,
    buffered_frames: AtomicUsize,
    peak_level_bits: AtomicU32,
    drift_ppm_x10: AtomicI32,
}

impl Default for PeerAudioControl {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerAudioControl {
    pub fn new() -> Self {
        Self::with_preset(JitterPreset::Auto)
    }

    pub fn with_preset(preset: JitterPreset) -> Self {
        let (mode, target) = match preset {
            JitterPreset::Auto => (JITTER_MODE_AUTO, DEFAULT_TARGET_JITTER_FRAMES),
            JitterPreset::Tight => (JITTER_MODE_TIGHT, 2),
            JitterPreset::Safe => (JITTER_MODE_SAFE, 6),
        };
        Self {
            volume_bits: AtomicU32::new(1.0_f32.to_bits()),
            muted: AtomicBool::new(false),
            jitter_mode: AtomicU8::new(mode),
            target_jitter_frames: AtomicUsize::new(target),
            effective_jitter_frames: AtomicUsize::new(target),
            underruns: AtomicU64::new(0),
            overruns: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            lost_packets: AtomicU64::new(0),
            buffered_frames: AtomicUsize::new(0),
            peak_level_bits: AtomicU32::new(0.0_f32.to_bits()),
            drift_ppm_x10: AtomicI32::new(0),
        }
    }

    #[inline]
    pub fn volume(&self) -> f32 {
        f32::from_bits(self.volume_bits.load(Ordering::Relaxed))
    }

    #[inline]
    pub fn set_volume(&self, vol: f32) {
        self.volume_bits
            .store(vol.clamp(0.0, 2.0).to_bits(), Ordering::Relaxed);
    }

    #[inline]
    pub fn is_muted(&self) -> bool {
        self.muted.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn set_muted(&self, muted: bool) {
        self.muted.store(muted, Ordering::Relaxed);
    }

    #[inline]
    pub fn jitter_mode(&self) -> u8 {
        self.jitter_mode.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn set_jitter_preset(&self, preset: JitterPreset) {
        match preset {
            JitterPreset::Auto => {
                self.jitter_mode.store(JITTER_MODE_AUTO, Ordering::Relaxed);
                self.target_jitter_frames
                    .store(DEFAULT_TARGET_JITTER_FRAMES, Ordering::Relaxed);
            }
            JitterPreset::Tight => {
                self.jitter_mode.store(JITTER_MODE_TIGHT, Ordering::Relaxed);
                self.target_jitter_frames.store(2, Ordering::Relaxed);
            }
            JitterPreset::Safe => {
                self.jitter_mode.store(JITTER_MODE_SAFE, Ordering::Relaxed);
                self.target_jitter_frames.store(6, Ordering::Relaxed);
            }
        }
    }

    #[inline]
    pub fn target_jitter_frames(&self) -> usize {
        self.target_jitter_frames.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn set_target_jitter_frames(&self, frames: usize) {
        self.jitter_mode
            .store(JITTER_MODE_MANUAL, Ordering::Relaxed);
        self.target_jitter_frames.store(frames, Ordering::Relaxed);
    }

    #[inline]
    pub fn effective_jitter_frames(&self) -> usize {
        self.effective_jitter_frames.load(Ordering::Relaxed)
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub fn update_rt_metrics(
        &self,
        effective_target: usize,
        underruns: u64,
        overruns: u64,
        rx_packets: u64,
        lost_packets: u64,
        buffered_frames: usize,
        peak_level: f32,
        drift_ppm: f64,
    ) {
        self.effective_jitter_frames
            .store(effective_target, Ordering::Relaxed);
        self.underruns.store(underruns, Ordering::Relaxed);
        self.overruns.store(overruns, Ordering::Relaxed);
        self.rx_packets.store(rx_packets, Ordering::Relaxed);
        self.lost_packets.store(lost_packets, Ordering::Relaxed);
        self.buffered_frames
            .store(buffered_frames, Ordering::Relaxed);
        self.peak_level_bits
            .store(peak_level.to_bits(), Ordering::Relaxed);
        self.drift_ppm_x10
            .store((drift_ppm * 10.0).round() as i32, Ordering::Relaxed);
    }

    /// Adaptive clock-drift compensation currently applied to this peer (in ppm).
    #[inline]
    pub fn drift_ppm(&self) -> f32 {
        self.drift_ppm_x10.load(Ordering::Relaxed) as f32 / 10.0
    }

    #[inline]
    pub fn underruns(&self) -> u64 {
        self.underruns.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn overruns(&self) -> u64 {
        self.overruns.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn rx_packets(&self) -> u64 {
        self.rx_packets.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn lost_packets(&self) -> u64 {
        self.lost_packets.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn buffered_frames(&self) -> usize {
        self.buffered_frames.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn peak_level(&self) -> f32 {
        f32::from_bits(self.peak_level_bits.load(Ordering::Relaxed))
    }

    /// Packet loss percentage based on received vs missing sequence numbers.
    pub fn loss_percent(&self) -> f32 {
        let rx = self.rx_packets();
        let lost = self.lost_packets();
        let total = rx + lost;
        if total == 0 {
            0.0
        } else {
            (lost as f32 / total as f32) * 100.0
        }
    }
}

/// Atomic network telemetry for a remote peer (updated by `tokio` + `kynet`, read by UI).
#[derive(Default)]
pub struct PeerNetworkStats {
    pub rtt_us: AtomicU64,
    pub quic_packets_lost: AtomicU64,
    pub tx_audio_packets: AtomicU64,
    pub tx_audio_dropped: AtomicU64,
    pub rx_audio_packets: AtomicU64,
    pub tx_video_frames: AtomicU64,
    pub rx_video_frames: AtomicU64,
    pub connected: AtomicBool,
    pub is_relayed: AtomicBool,
    /// True once mutual cryptographic authentication (TLS cert pin / channel-bound room HMAC) succeeded.
    pub authenticated: AtomicBool,
    /// True once the separate dedicated video QUIC connection (`kymux-video`) is attached.
    pub dedicated_video_conn: AtomicBool,
}

impl PeerNetworkStats {
    pub fn new(is_relayed: bool) -> Self {
        Self {
            connected: AtomicBool::new(true),
            is_relayed: AtomicBool::new(is_relayed),
            ..Default::default()
        }
    }

    #[inline]
    pub fn rtt_ms(&self) -> f32 {
        self.rtt_us.load(Ordering::Relaxed) as f32 / 1000.0
    }
}

/// Complete handle representing one connected remote musician in the P2P mesh.
pub struct PeerHandle {
    /// Local slot/mesh identifier for this peer connection.
    pub peer_id: u16,
    /// Remote peer ID advertised in wire headers / Hello exchange.
    pub remote_peer_id: AtomicU16,
    /// Cryptographically verified Iroh Ed25519 EndpointId of the remote peer.
    pub endpoint_id: EndpointId,
    /// Fallback label (e.g. shortened EndpointId or `Peer #1`).
    pub label: String,
    /// Live selected transport path description (e.g. `Direct [::1]:5001` or `Relay euw1...`).
    pub active_path: RwLock<String>,
    /// Musician name received over PeerHello / Room signaling.
    pub musician_name: RwLock<String>,
    /// Instrument label received over PeerHello / Room signaling.
    pub instrument: RwLock<String>,
    /// Lock-free audio mixer controls & jitter metrics.
    pub audio_ctrl: Arc<PeerAudioControl>,
    /// Atomic QUIC / transport telemetry.
    pub net_stats: Arc<PeerNetworkStats>,
    /// Latest decoded RGBA video frame (non-blocking `try_lock()` in UI).
    pub video_slot: VideoFrameSlot,
}

impl PeerHandle {
    pub fn new(
        peer_id: u16,
        endpoint_id: EndpointId,
        label: String,
        default_preset: JitterPreset,
        is_relayed: bool,
    ) -> Self {
        Self {
            peer_id,
            remote_peer_id: AtomicU16::new(0),
            endpoint_id,
            label,
            active_path: RwLock::new(String::new()),
            musician_name: RwLock::new(String::new()),
            instrument: RwLock::new(String::new()),
            audio_ctrl: Arc::new(PeerAudioControl::with_preset(default_preset)),
            net_stats: Arc::new(PeerNetworkStats::new(is_relayed)),
            video_slot: Arc::new(Mutex::new(None)),
        }
    }

    pub fn set_active_path(&self, path: String) {
        if let Ok(mut g) = self.active_path.write() {
            *g = path;
        }
    }

    pub fn active_path(&self) -> String {
        self.active_path
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn set_identity(&self, name: &str, instrument: &str) {
        if let Ok(mut g) = self.musician_name.write() {
            *g = name.trim().to_string();
        }
        if let Ok(mut g) = self.instrument.write() {
            *g = instrument.trim().to_string();
        }
    }

    /// Musician-friendly display label (e.g. `"Alex · Bass"` or fallback address/ID).
    pub fn display_name(&self) -> String {
        let name = self
            .musician_name
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let inst = self
            .instrument
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        if !name.is_empty() && !inst.is_empty() {
            format!("{name} · {inst}")
        } else if !name.is_empty() {
            name
        } else {
            let rid = self.remote_peer_id.load(Ordering::Relaxed);
            if rid != 0 {
                format!("{} (#{rid:04X})", self.label)
            } else {
                self.label.clone()
            }
        }
    }
}

/// Reachability status when this instance is hosting a self-contained Jam Room in the UI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HostReachability {
    #[default]
    NotHosting,
    /// Opening UPnP router port & discovering public IPv4/IPv6 in background.
    SettingUp,
    /// Public IPv4 (UPnP) and/or direct global IPv6 discovered — friends can join from Internet or LAN.
    InternetAndLan,
    /// Global IPv6 available (direct P2P over IPv6 even without IPv4 UPnP, e.g. Free shared IPv4).
    InternetIpv6AndLan,
    /// Neither UPnP IPv4 nor global IPv6 available — works on same Wi-Fi/LAN.
    LanOnly,
}

impl HostReachability {
    pub fn as_u8(self) -> u8 {
        match self {
            HostReachability::NotHosting => 0,
            HostReachability::SettingUp => 1,
            HostReachability::InternetAndLan => 2,
            HostReachability::LanOnly => 3,
            HostReachability::InternetIpv6AndLan => 4,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => HostReachability::SettingUp,
            2 => HostReachability::InternetAndLan,
            3 => HostReachability::LanOnly,
            4 => HostReachability::InternetIpv6AndLan,
            _ => HostReachability::NotHosting,
        }
    }
}

/// Global shared application state across UI, Network, Video, and Audio worlds.
pub struct AppSharedState {
    pub local_peer_id: u16,
    pub listen_port: AtomicU16,
    pub server_running: AtomicBool,
    pub default_jitter_preset: AtomicU8,
    pub local_mic_muted: AtomicBool,
    pub local_mic_peak_bits: AtomicU32,
    pub local_audio_tx_frames: AtomicU64,
    /// Remaining samples for the RT-safe Soundcheck "Test Headphones" chord (0 = off).
    pub test_tone_samples_left: AtomicU32,
    /// Diagnostic-only Step 1 loopback (strictly OFF by default; normal jam uses hardware monitoring).
    pub local_loopback_enabled: AtomicBool,
    /// Diagnostic-only Step 4 local H.264 encode->decode loopback preview.
    pub local_video_codec_loopback: AtomicBool,
    pub local_video_slot: VideoFrameSlot,
    pub local_video_fps_x10: AtomicU32,
    pub local_video_bitrate_kbps: AtomicU32,
    pub local_video_codec: AtomicU8,
    pub musician_name: RwLock<String>,
    pub instrument: RwLock<String>,
    pub active_room_code: RwLock<Option<String>>,
    /// Shareable invite code (`JAM-XXXX-...`) when hosting or joined via self-contained invite.
    pub shareable_invite_code: RwLock<Option<String>>,
    /// Local Iroh EndpointAddr (Ed25519 ID + Relay URL + direct sockets) once bound.
    pub local_endpoint_addr: RwLock<Option<EndpointAddr>>,
    pub host_reachability: AtomicU8,
    pub room_server_connected: AtomicBool,
    pub last_status_message: Mutex<String>,
    /// Start instant for relative timestamps in diagnostic logs.
    started_at: Instant,
    /// Bounded in-memory diagnostic log ring buffer (displayed in UI Logs panel & Copy Logs).
    /// NEVER accessed by RT audio threads.
    event_logs: Mutex<VecDeque<String>>,
    /// Optional persistent log file (`jam-kyber.log`) mirroring all diagnostic events.
    log_file: Mutex<Option<File>>,
    /// Active remote peers (NEVER accessed by RT audio threads).
    pub peers: RwLock<Vec<Arc<PeerHandle>>>,
}

const MAX_EVENT_LOG_LINES: usize = 250;

impl AppSharedState {
    pub fn new(local_peer_id: u16, listen_port: u16) -> Arc<Self> {
        Arc::new(Self {
            local_peer_id,
            listen_port: AtomicU16::new(listen_port),
            server_running: AtomicBool::new(false),
            default_jitter_preset: AtomicU8::new(JitterPreset::Auto.as_u8()),
            local_mic_muted: AtomicBool::new(false),
            local_mic_peak_bits: AtomicU32::new(0.0_f32.to_bits()),
            local_audio_tx_frames: AtomicU64::new(0),
            test_tone_samples_left: AtomicU32::new(0),
            local_loopback_enabled: AtomicBool::new(false),
            local_video_codec_loopback: AtomicBool::new(false),
            local_video_slot: Arc::new(Mutex::new(None)),
            local_video_fps_x10: AtomicU32::new(0),
            local_video_bitrate_kbps: AtomicU32::new(0),
            local_video_codec: AtomicU8::new(CodecBackend::OpenH264Sw.as_u8()),
            musician_name: RwLock::new("Musician".to_string()),
            instrument: RwLock::new("Guitar".to_string()),
            active_room_code: RwLock::new(None),
            shareable_invite_code: RwLock::new(None),
            local_endpoint_addr: RwLock::new(None),
            host_reachability: AtomicU8::new(HostReachability::NotHosting.as_u8()),
            room_server_connected: AtomicBool::new(false),
            last_status_message: Mutex::new("Ready — hardware monitoring active".to_string()),
            started_at: Instant::now(),
            event_logs: Mutex::new(VecDeque::with_capacity(MAX_EVENT_LOG_LINES)),
            log_file: Mutex::new(None),
            peers: RwLock::new(Vec::new()),
        })
    }

    /// Attaches a persistent log file (rotates any existing log to `.prev.log` once on startup).
    pub fn attach_log_file(&self, path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if path.exists() {
            let prev = path.with_extension("prev.log");
            let _ = std::fs::rename(path, prev);
        }
        if let Ok(file) = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            && let Ok(mut guard) = self.log_file.lock()
        {
            *guard = Some(file);
        }
        self.log_event("SYS", format!("Log file: {}", path.display()));
    }

    /// Records a timestamped diagnostic event to the in-app Logs panel, `tracing`, and log file.
    /// NEVER call from real-time audio callbacks.
    pub fn log_event(&self, category: &str, msg: impl AsRef<str>) {
        let elapsed = self.started_at.elapsed();
        let secs = elapsed.as_secs();
        let mins = secs / 60;
        let rem_secs = secs % 60;
        let ms = elapsed.subsec_millis();
        let line = format!(
            "[+{mins:02}:{rem_secs:02}.{ms:03}] [{category}] {}",
            msg.as_ref()
        );

        tracing::info!(target: "jam_kyber::diag", "{line}");

        if let Ok(mut logs) = self.event_logs.lock() {
            if logs.len() >= MAX_EVENT_LOG_LINES {
                logs.pop_front();
            }
            logs.push_back(line.clone());
        }

        if let Ok(mut fguard) = self.log_file.lock()
            && let Some(file) = fguard.as_mut()
        {
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }
    }

    pub fn logs_snapshot(&self) -> Vec<String> {
        self.event_logs
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn logs_as_text(&self) -> String {
        self.logs_snapshot().join("\n")
    }

    pub fn clear_logs(&self) {
        if let Ok(mut logs) = self.event_logs.lock() {
            logs.clear();
        }
    }

    pub fn set_local_identity(&self, name: &str, instrument: &str) {
        if let Ok(mut g) = self.musician_name.write() {
            *g = name.trim().to_string();
        }
        if let Ok(mut g) = self.instrument.write() {
            *g = instrument.trim().to_string();
        }
    }

    pub fn local_identity(&self) -> (String, String) {
        let name = self
            .musician_name
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let inst = self
            .instrument
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        (name, inst)
    }

    pub fn local_display_name(&self) -> String {
        let (name, inst) = self.local_identity();
        if !name.is_empty() && !inst.is_empty() {
            format!("{name} · {inst}")
        } else if !name.is_empty() {
            name
        } else {
            format!("You (#{:04X})", self.local_peer_id)
        }
    }

    pub fn set_active_room(&self, code: Option<String>) {
        if let Ok(mut g) = self.active_room_code.write() {
            *g = code;
        }
    }

    pub fn active_room(&self) -> Option<String> {
        self.active_room_code.read().ok().and_then(|g| g.clone())
    }

    pub fn set_shareable_invite(&self, code: Option<String>) {
        if let Ok(mut g) = self.shareable_invite_code.write() {
            *g = code;
        }
    }

    pub fn shareable_invite(&self) -> Option<String> {
        self.shareable_invite_code
            .read()
            .ok()
            .and_then(|g| g.clone())
    }

    pub fn set_local_endpoint_addr(&self, addr: Option<EndpointAddr>) {
        if let Ok(mut g) = self.local_endpoint_addr.write() {
            *g = addr;
        }
    }

    pub fn local_endpoint_addr(&self) -> Option<EndpointAddr> {
        self.local_endpoint_addr.read().ok().and_then(|g| g.clone())
    }

    pub fn set_host_reachability(&self, status: HostReachability) {
        self.host_reachability
            .store(status.as_u8(), Ordering::Relaxed);
    }

    pub fn host_reachability(&self) -> HostReachability {
        HostReachability::from_u8(self.host_reachability.load(Ordering::Relaxed))
    }

    pub fn default_jitter_preset(&self) -> JitterPreset {
        JitterPreset::from_u8(self.default_jitter_preset.load(Ordering::Relaxed))
    }

    pub fn set_default_jitter_preset(&self, preset: JitterPreset) {
        self.default_jitter_preset
            .store(preset.as_u8(), Ordering::Relaxed);
    }

    pub fn set_local_video_codec(&self, codec: CodecBackend) {
        self.local_video_codec
            .store(codec.as_u8(), Ordering::Relaxed);
    }

    pub fn local_video_codec(&self) -> CodecBackend {
        CodecBackend::from_u8(self.local_video_codec.load(Ordering::Relaxed))
    }

    /// Plays a gentle 1-second RT-safe test chord in the output stream for Soundcheck.
    pub fn trigger_headphone_test_tone(&self) {
        self.test_tone_samples_left
            .store(AUDIO_SAMPLE_RATE, Ordering::Relaxed);
    }

    #[inline]
    pub fn local_mic_peak(&self) -> f32 {
        f32::from_bits(self.local_mic_peak_bits.load(Ordering::Relaxed))
    }

    #[inline]
    pub fn set_local_mic_peak(&self, peak: f32) {
        self.local_mic_peak_bits
            .store(peak.to_bits(), Ordering::Relaxed);
    }

    pub fn set_status(&self, msg: impl Into<String>) {
        if let Ok(mut guard) = self.last_status_message.lock() {
            *guard = msg.into();
        }
    }

    pub fn status(&self) -> String {
        self.last_status_message
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn add_peer(&self, peer: Arc<PeerHandle>) {
        if let Ok(mut guard) = self.peers.write()
            && !guard.iter().any(|p| p.peer_id == peer.peer_id)
        {
            guard.push(peer);
        }
    }

    pub fn remove_peer(&self, peer_id: u16) {
        if let Ok(mut guard) = self.peers.write() {
            guard.retain(|p| p.peer_id != peer_id);
        }
    }

    pub fn peers_snapshot(&self) -> Vec<Arc<PeerHandle>> {
        self.peers.read().map(|g| g.clone()).unwrap_or_default()
    }
}
