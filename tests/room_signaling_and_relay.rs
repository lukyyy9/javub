//! End-to-end integration tests for Phase 2:
//! 1. 3-Musician Room Code Auto-Mesh (`GROOVE-42`) — zero manual IPs, zero double-connections,
//!    automatic PeerHello musician names, real Kyber QUIC audio datagrams & OpenH264 video streams.
//! 2. Automatic UDP Relay Fallback — simulates strict NAT firewalls blocking all direct UDP traffic
//!    and verifies automatic failover to encrypted Kyber QUIC over the Rendezvous UDP Relay.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use openh264::formats::{RgbaSliceU8, YUVBuffer};
use tokio::net::UdpSocket;
use tokio::sync::watch;

use jam_kyber::audio::output::{AudioOutRouter, RtAudioMixer};
use jam_kyber::network::init_kyber_crypto;
use jam_kyber::network::mesh::spawn_mesh;
use jam_kyber::network::signaling::run_rendezvous_server;
use jam_kyber::protocol::{AUDIO_FRAME_SAMPLES, AudioFrame};
use jam_kyber::state::AppSharedState;
use jam_kyber::video::capture::create_h264_encoder;
use jam_kyber::video::{EncodedVideoFrame, VIDEO_HEIGHT, VIDEO_WIDTH, generate_test_pattern_rgba};

fn spawn_test_rendezvous(rt: &tokio::runtime::Handle) -> (SocketAddr, watch::Sender<bool>) {
    let (tx, rx) = watch::channel(false);
    let addr = rt.block_on(async {
        let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind test rendezvous");
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = run_rendezvous_server(sock, rx).await;
        });
        addr
    });
    (addr, tx)
}

#[test]
fn room_code_three_musicians_auto_mesh_with_names_audio_and_video() {
    init_kyber_crypto();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let (srv_addr, srv_stop) = spawn_test_rendezvous(rt.handle());
    let srv_str = srv_addr.to_string();

    // Musician A: Lucas · Guitar
    let state_a = AppSharedState::new(0x1001, 0);
    state_a.set_local_identity("Lucas", "Guitar");
    let (mut in_a, cons_a) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_a, rt_a) = AudioOutRouter::new();
    let mut mixer_a = RtAudioMixer::new(rt_a, state_a.clone(), 2);
    let (mesh_a, video_tx_a, _ba) = spawn_mesh(rt.handle(), state_a.clone(), router_a, cons_a);

    // Musician B: Alex · Bass
    let state_b = AppSharedState::new(0x2002, 0);
    state_b.set_local_identity("Alex", "Bass");
    let (mut in_b, cons_b) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_b, _rt_b) = AudioOutRouter::new();
    let (mesh_b, _vtx_b, _bb) = spawn_mesh(rt.handle(), state_b.clone(), router_b, cons_b);

    // Musician C: Sam · Drums
    let state_c = AppSharedState::new(0x3003, 0);
    state_c.set_local_identity("Sam", "Drums");
    let (mut in_c, cons_c) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_c, _rt_c) = AudioOutRouter::new();
    let (mesh_c, _vtx_c, _bc) = spawn_mesh(rt.handle(), state_c.clone(), router_c, cons_c);

    // Bind ephemeral local QUIC endpoints on localhost.
    let ep_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    mesh_a.start_server_on_addr(ep_bind);
    mesh_b.start_server_on_addr(ep_bind);
    mesh_c.start_server_on_addr(ep_bind);

    let t0 = Instant::now();
    while !(state_a.server_running.load(Ordering::Relaxed)
        && state_b.server_running.load(Ordering::Relaxed)
        && state_c.server_running.load(Ordering::Relaxed))
    {
        assert!(t0.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(15));
    }

    // All three join ONLY using the Room Code "GROOVE-42" (zero manual IPs!).
    mesh_a.join_room(&srv_str, "groove-42");
    mesh_b.join_room(&srv_str, "GROOVE-42");
    mesh_c.join_room(&srv_str, "  GROOVE-42 ");

    // Wait for automatic 3-way Full Mesh formation (exact count == 2 per musician, no duplicates).
    let t_mesh = Instant::now();
    while state_a.peers_snapshot().len() < 2
        || state_b.peers_snapshot().len() < 2
        || state_c.peers_snapshot().len() < 2
    {
        assert!(
            t_mesh.elapsed() < Duration::from_secs(8),
            "Room Code 3-musician auto-mesh timed out (counts: A={}, B={}, C={})",
            state_a.peers_snapshot().len(),
            state_b.peers_snapshot().len(),
            state_c.peers_snapshot().len()
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    // Give PeerHello bi-streams a tiny moment to complete and verify exact no-duplicate mesh.
    std::thread::sleep(Duration::from_millis(150));
    let peers_a = state_a.peers_snapshot();
    assert_eq!(
        peers_a.len(),
        2,
        "Must have exactly 2 peers, no double-connects"
    );

    let names_on_a: Vec<String> = peers_a.iter().map(|p| p.display_name()).collect();
    assert!(
        names_on_a.iter().any(|n| n == "Alex · Bass"),
        "Expected 'Alex · Bass' in {names_on_a:?}"
    );
    assert!(
        names_on_a.iter().any(|n| n == "Sam · Drums"),
        "Expected 'Sam · Drums' in {names_on_a:?}"
    );

    // Stream audio from B & C -> verify mixed audio on A.
    let tone = AudioFrame::new([12_000i16; AUDIO_FRAME_SAMPLES]);
    for _ in 0..14 {
        let _ = in_a.push(AudioFrame::SILENCE);
        let _ = in_b.push(tone);
        let _ = in_c.push(tone);
        std::thread::sleep(Duration::from_millis(2));
    }

    let t_audio = Instant::now();
    while peers_a
        .iter()
        .any(|p| p.net_stats.rx_audio_packets.load(Ordering::Relaxed) < 5)
    {
        assert!(t_audio.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut stereo = [0.0f32; AUDIO_FRAME_SAMPLES * 2];
    let mut peak = 0.0f32;
    for _ in 0..6 {
        mixer_a.process_f32(&mut stereo);
        for &s in &stereo {
            peak = peak.max(s.abs());
        }
    }
    assert!(peak > 0.4, "Expected mixed audio from B+C on A, got {peak}");

    // Stream H.264 video from A -> verify decoded frame arrives on B.
    let mut encoder = create_h264_encoder().expect("create encoder");
    let w = VIDEO_WIDTH as usize;
    let h = VIDEO_HEIGHT as usize;
    let mut rgba = vec![255u8; w * h * 4];
    let mut yuv = YUVBuffer::new(w, h);
    for fid in 0..4u32 {
        generate_test_pattern_rgba(fid, &mut rgba);
        yuv.read_rgba8(RgbaSliceU8::new(&rgba, (w, h)));
        if fid == 0 {
            encoder.force_intra_frame();
        }
        let bs = encoder.encode(&yuv).expect("encode");
        let _ = video_tx_a.try_send(EncodedVideoFrame {
            frame_id: fid,
            nal_data: bs.to_vec(),
            is_keyframe: fid == 0,
        });
        std::thread::sleep(Duration::from_millis(35));
    }

    let t_vid = Instant::now();
    let mut got_video = false;
    while t_vid.elapsed() < Duration::from_secs(5) {
        for p in state_b.peers_snapshot() {
            if let Ok(g) = p.video_slot.try_lock()
                && g.is_some()
            {
                got_video = true;
                break;
            }
        }
        if got_video {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        got_video,
        "Expected decoded H.264 video frame on Peer B via Room Code mesh"
    );

    // Verify clean LeaveRoom.
    mesh_a.leave_room();
    std::thread::sleep(Duration::from_millis(80));
    assert!(state_a.active_room().is_none());
    assert!(state_a.peers_snapshot().is_empty());

    mesh_a.shutdown();
    mesh_b.shutdown();
    mesh_c.shutdown();
    let _ = srv_stop.send(true);
    std::thread::sleep(Duration::from_millis(50));
}

#[test]
fn strict_nat_automatically_falls_back_to_encrypted_udp_relay() {
    init_kyber_crypto();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let (srv_addr, srv_stop) = spawn_test_rendezvous(rt.handle());
    let srv_str = srv_addr.to_string();

    let state_a = AppSharedState::new(0x4001, 0);
    state_a.set_local_identity("Nina", "Keys");
    let (mut in_a, cons_a) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_a, _rt_a) = AudioOutRouter::new();
    let (mesh_a, _vtx_a, _ba) = spawn_mesh(rt.handle(), state_a.clone(), router_a, cons_a);

    let state_b = AppSharedState::new(0x5002, 0);
    state_b.set_local_identity("Max", "Drums");
    let (_in_b, cons_b) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_b, rt_b) = AudioOutRouter::new();
    let mut mixer_b = RtAudioMixer::new(rt_b, state_b.clone(), 2);
    let (mesh_b, _vtx_b, _bb) = spawn_mesh(rt.handle(), state_b.clone(), router_b, cons_b);

    let ep_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    mesh_a.start_server_on_addr(ep_bind);
    mesh_b.start_server_on_addr(ep_bind);

    let t0 = Instant::now();
    while !(state_a.server_running.load(Ordering::Relaxed)
        && state_b.server_running.load(Ordering::Relaxed))
    {
        assert!(t0.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(15));
    }

    // Simulate strict NAT firewalls blocking 100% of direct peer-to-peer UDP packets!
    mesh_a.set_block_direct_for_test(true);
    mesh_b.set_block_direct_for_test(true);

    mesh_a.join_room(&srv_str, "RELAY-99");
    mesh_b.join_room(&srv_str, "RELAY-99");

    // Wait for automatic fallback to encrypted UDP Relay (direct timeout is 2.2s per candidate).
    let t_relay = Instant::now();
    while state_a.peers_snapshot().is_empty() || state_b.peers_snapshot().is_empty() {
        assert!(
            t_relay.elapsed() < Duration::from_secs(12),
            "Automatic UDP relay fallback did not connect in time"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let peer_on_a = state_a.peers_snapshot()[0].clone();
    let peer_on_b = state_b.peers_snapshot()[0].clone();
    assert!(
        peer_on_a.net_stats.is_relayed.load(Ordering::Relaxed),
        "Peer A should report Relayed status"
    );
    assert!(
        peer_on_b.net_stats.is_relayed.load(Ordering::Relaxed),
        "Peer B should report Relayed status"
    );

    // Verify encrypted Kyber QUIC audio datagrams flow cleanly through the UDP Relay!
    let tone = AudioFrame::new([14_000i16; AUDIO_FRAME_SAMPLES]);
    for _ in 0..14 {
        let _ = in_a.push(tone);
        std::thread::sleep(Duration::from_millis(2));
    }

    let t_audio = Instant::now();
    while peer_on_b.net_stats.rx_audio_packets.load(Ordering::Relaxed) < 5 {
        assert!(
            t_audio.elapsed() < Duration::from_secs(5),
            "Relayed audio datagrams did not arrive"
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    let mut stereo = [0.0f32; AUDIO_FRAME_SAMPLES * 2];
    let mut peak = 0.0f32;
    for _ in 0..6 {
        mixer_b.process_f32(&mut stereo);
        for &s in &stereo {
            peak = peak.max(s.abs());
        }
    }
    assert!(
        peak > 0.25,
        "Expected audible relayed PCM signal on Peer B, got {peak}"
    );

    mesh_a.shutdown();
    mesh_b.shutdown();
    let _ = srv_stop.send(true);
    std::thread::sleep(Duration::from_millis(50));
}

#[test]
fn self_hosted_invite_code_zero_external_server_three_musicians() {
    init_kyber_crypto();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    // Host (Musician A): clicks "Create Jam Room" -> embedded server + self-contained `JAM-...` code!
    let state_host = AppSharedState::new(0x1111, 0);
    state_host.set_local_identity("Lucas", "Guitar");
    let (_in_h, cons_h) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_h, rt_h) = AudioOutRouter::new();
    let mut mixer_host = RtAudioMixer::new(rt_h, state_host.clone(), 2);
    let (mesh_host, _vtx_h, _bh) = spawn_mesh(rt.handle(), state_host.clone(), router_h, cons_h);

    // Friend B & Friend C: zero server URLs configured!
    let state_b = AppSharedState::new(0x2222, 0);
    state_b.set_local_identity("Maya", "Bass");
    let (mut in_b, cons_b) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_b, _rt_b) = AudioOutRouter::new();
    let (mesh_b, _vtx_b, _bb) = spawn_mesh(rt.handle(), state_b.clone(), router_b, cons_b);

    let state_c = AppSharedState::new(0x3333, 0);
    state_c.set_local_identity("Leo", "Drums");
    let (mut in_c, cons_c) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_c, _rt_c) = AudioOutRouter::new();
    let (mesh_c, _vtx_c, _bc) = spawn_mesh(rt.handle(), state_c.clone(), router_c, cons_c);

    let ep_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    mesh_host.start_server_on_addr(ep_bind);
    mesh_b.start_server_on_addr(ep_bind);
    mesh_c.start_server_on_addr(ep_bind);

    let t0 = Instant::now();
    while !(state_host.server_running.load(Ordering::Relaxed)
        && state_b.server_running.load(Ordering::Relaxed)
        && state_c.server_running.load(Ordering::Relaxed))
    {
        assert!(t0.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(15));
    }

    // 1. Host creates a self-hosted room (ZERO external server process!).
    mesh_host.create_hosted_room_local_test();

    let t_inv = Instant::now();
    let invite_code = loop {
        if let Some(code) = state_host.shareable_invite() {
            break code;
        }
        assert!(
            t_inv.elapsed() < Duration::from_secs(5),
            "Host did not generate a shareable JAM-... invite code in time"
        );
        std::thread::sleep(Duration::from_millis(15));
    };
    assert!(
        invite_code.starts_with("JAM-"),
        "Expected self-contained JAM-... code, got {invite_code}"
    );

    // 2. Friends B & C join using ONLY that single invite code (fallback_server = None!).
    mesh_b.join_invite_code(invite_code.clone(), None);
    mesh_c.join_invite_code(invite_code, None);

    // 3. Verify all 3 automatically form a full P2P mesh with musician names & live audio!
    let t_mesh = Instant::now();
    while state_host.peers_snapshot().len() < 2
        || state_b.peers_snapshot().len() < 2
        || state_c.peers_snapshot().len() < 2
    {
        assert!(
            t_mesh.elapsed() < Duration::from_secs(8),
            "Self-hosted invite auto-mesh timed out (host={}, b={}, c={})",
            state_host.peers_snapshot().len(),
            state_b.peers_snapshot().len(),
            state_c.peers_snapshot().len()
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    std::thread::sleep(Duration::from_millis(150));
    let host_peers = state_host.peers_snapshot();
    assert_eq!(host_peers.len(), 2);
    let names: Vec<String> = host_peers.iter().map(|p| p.display_name()).collect();
    assert!(names.iter().any(|n| n == "Maya · Bass"), "got {names:?}");
    assert!(names.iter().any(|n| n == "Leo · Drums"), "got {names:?}");

    let tone = AudioFrame::new([11_000i16; AUDIO_FRAME_SAMPLES]);
    for _ in 0..14 {
        let _ = in_b.push(tone);
        let _ = in_c.push(tone);
        std::thread::sleep(Duration::from_millis(2));
    }

    let t_audio = Instant::now();
    while host_peers
        .iter()
        .any(|p| p.net_stats.rx_audio_packets.load(Ordering::Relaxed) < 5)
    {
        assert!(t_audio.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut stereo = [0.0f32; AUDIO_FRAME_SAMPLES * 2];
    let mut peak = 0.0f32;
    for _ in 0..6 {
        mixer_host.process_f32(&mut stereo);
        for &s in &stereo {
            peak = peak.max(s.abs());
        }
    }
    assert!(
        peak > 0.35,
        "Expected mixed audio from B+C on Host, got {peak}"
    );

    mesh_host.shutdown();
    mesh_b.shutdown();
    mesh_c.shutdown();
    std::thread::sleep(Duration::from_millis(50));
}
