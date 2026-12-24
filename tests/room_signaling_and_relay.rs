//! End-to-end integration tests for Phase 2:
//! 1. 3-Musician Room Code Auto-Mesh (`GROOVE-42`) — zero manual IPs, zero double-connections,
//!    automatic PeerHello musician names, real Kyber QUIC audio datagrams & OpenH264 video streams.
//! 2. Automatic UDP Relay Fallback — simulates strict NAT firewalls blocking all direct UDP traffic
//!    and verifies automatic failover to encrypted Kyber QUIC over the Rendezvous UDP Relay.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use openh264::formats::{RgbaSliceU8, YUVBuffer};
use tokio::net::UdpSocket;
use tokio::sync::watch;

use jam_kyber::audio::output::{AudioOutRouter, RtAudioMixer};
use jam_kyber::network::init_kyber_crypto;
use jam_kyber::network::invite::JamInvite;
use jam_kyber::network::mesh::spawn_mesh;
use jam_kyber::network::mux_socket::SIG_MAGIC;
use jam_kyber::network::signaling::{MAX_ROOM_SIZE, SignalMessage, run_rendezvous_server};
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
    let invite_code = JamInvite::new_dual_stack(
        Some(Ipv4Addr::LOCALHOST),
        srv_addr.port(),
        Some(Ipv4Addr::LOCALHOST),
        srv_addr.port(),
        None,
        0x4242,
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
    )
    .encode();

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

    // All three join using the authenticated `JAM2-...` invite code (case/whitespace tolerant).
    mesh_a.join_invite_code(invite_code.to_ascii_lowercase());
    mesh_b.join_invite_code(invite_code.clone());
    mesh_c.join_invite_code(format!("  {invite_code} "));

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
    assert!(
        peers_a
            .iter()
            .all(|p| p.net_stats.authenticated.load(Ordering::Relaxed)),
        "All room peers must complete mutual cryptographic authentication"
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

    // Wait for dedicated video QUIC connections to attach on A's peers before streaming H.264.
    let t_vconn = Instant::now();
    while !state_a
        .peers_snapshot()
        .iter()
        .all(|p| p.net_stats.dedicated_video_conn.load(Ordering::Relaxed))
    {
        assert!(
            t_vconn.elapsed() < Duration::from_secs(5),
            "Dedicated video QUIC connections did not attach in room mesh"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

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
    let relay_invite = JamInvite::new_dual_stack(
        Some(Ipv4Addr::LOCALHOST),
        srv_addr.port(),
        Some(Ipv4Addr::LOCALHOST),
        srv_addr.port(),
        None,
        0x9999,
        [0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98],
    )
    .encode();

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

    mesh_a.join_invite_code(relay_invite.clone());
    mesh_b.join_invite_code(relay_invite);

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
        invite_code.starts_with("JAM2-"),
        "Expected self-contained JAM2-... code, got {invite_code}"
    );

    // 2. Friends B & C join using ONLY that single invite code!
    mesh_b.join_invite_code(invite_code.clone());
    mesh_c.join_invite_code(invite_code);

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

#[test]
fn ipv6_dual_stack_self_hosted_invite_and_media_end_to_end() {
    init_kyber_crypto();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let state_host = AppSharedState::new(0x1201, 0);
    state_host.set_local_identity("Chloe", "Synth");
    let (_in_h, cons_h) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_h, rt_h) = AudioOutRouter::new();
    let mut mixer_host = RtAudioMixer::new(rt_h, state_host.clone(), 2);
    let (mesh_host, video_tx_h, _bh) =
        spawn_mesh(rt.handle(), state_host.clone(), router_h, cons_h);

    let state_friend = AppSharedState::new(0x1202, 0);
    state_friend.set_local_identity("Niko", "Guitar");
    let (mut in_f, cons_f) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_f, _rt_f) = AudioOutRouter::new();
    let (mesh_friend, _vtx_f, _bf) =
        spawn_mesh(rt.handle(), state_friend.clone(), router_f, cons_f);

    // Bind dual-stack `[::]:0` sockets (handles IPv6 AND IPv4 on a single socket!).
    let dual_bind = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
    mesh_host.start_server_on_addr(dual_bind);
    mesh_friend.start_server_on_addr(dual_bind);

    let t0 = Instant::now();
    while !(state_host.server_running.load(Ordering::Relaxed)
        && state_friend.server_running.load(Ordering::Relaxed))
    {
        assert!(t0.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(15));
    }

    mesh_host.create_hosted_room_ipv6_local_test();
    let t_inv = Instant::now();
    let invite_code = loop {
        if let Some(code) = state_host.shareable_invite() {
            break code;
        }
        assert!(t_inv.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(15));
    };
    assert!(invite_code.starts_with("JAM2-"));

    mesh_friend.join_invite_code(invite_code);

    let t_conn = Instant::now();
    while state_host.peers_snapshot().is_empty() || state_friend.peers_snapshot().is_empty() {
        assert!(
            t_conn.elapsed() < Duration::from_secs(8),
            "IPv6 dual-stack invite connection timed out"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    let peer_on_host = state_host.peers_snapshot()[0].clone();
    let peer_on_friend = state_friend.peers_snapshot()[0].clone();
    assert!(
        peer_on_host.addr.is_ipv6() && peer_on_friend.addr.is_ipv6(),
        "Expected native IPv6 peer addresses, got host={} friend={}",
        peer_on_host.addr,
        peer_on_friend.addr
    );

    let t_auth = Instant::now();
    while !(peer_on_host.net_stats.authenticated.load(Ordering::Relaxed)
        && peer_on_friend
            .net_stats
            .authenticated
            .load(Ordering::Relaxed)
        && peer_on_host
            .net_stats
            .dedicated_video_conn
            .load(Ordering::Relaxed))
    {
        assert!(t_auth.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(20));
    }

    // Audio over IPv6 QUIC Datagrams
    let tone = AudioFrame::new([13_000i16; AUDIO_FRAME_SAMPLES]);
    for _ in 0..14 {
        let _ = in_f.push(tone);
        std::thread::sleep(Duration::from_millis(2));
    }
    let t_aud = Instant::now();
    while peer_on_host
        .net_stats
        .rx_audio_packets
        .load(Ordering::Relaxed)
        < 5
    {
        assert!(t_aud.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(15));
    }
    let mut stereo = [0.0f32; AUDIO_FRAME_SAMPLES * 2];
    let mut peak = 0.0f32;
    for _ in 0..6 {
        mixer_host.process_f32(&mut stereo);
        for &s in &stereo {
            peak = peak.max(s.abs());
        }
    }
    assert!(peak > 0.25, "Expected audible IPv6 audio, got {peak}");

    // Video over dedicated IPv6 `kymux-video` QUIC connection
    let mut encoder = create_h264_encoder().expect("encoder");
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
        let _ = video_tx_h.try_send(EncodedVideoFrame {
            frame_id: fid,
            nal_data: bs.to_vec(),
            is_keyframe: fid == 0,
        });
        std::thread::sleep(Duration::from_millis(35));
    }
    let t_vid = Instant::now();
    let mut got_video = false;
    while t_vid.elapsed() < Duration::from_secs(5) {
        if let Ok(g) = peer_on_friend.video_slot.try_lock()
            && g.is_some()
        {
            got_video = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(got_video, "Expected decoded IPv6 video frame on friend");

    mesh_host.shutdown();
    mesh_friend.shutdown();
    std::thread::sleep(Duration::from_millis(50));
}

#[test]
fn wrong_room_secret_is_cryptographically_rejected() {
    init_kyber_crypto();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let state_a = AppSharedState::new(0x7001, 0);
    state_a.set_local_identity("Host", "Guitar");
    let (_in_a, cons_a) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_a, _rt_a) = AudioOutRouter::new();
    let (mesh_a, _vtx_a, _ba) = spawn_mesh(rt.handle(), state_a.clone(), router_a, cons_a);

    let state_rogue = AppSharedState::new(0x7002, 0);
    state_rogue.set_local_identity("Rogue", "Kazoo");
    let (mut in_r, cons_r) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_r, _rt_r) = AudioOutRouter::new();
    let (mesh_rogue, _vtx_r, _br) = spawn_mesh(rt.handle(), state_rogue.clone(), router_r, cons_r);

    let ep_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    mesh_a.start_server_on_addr(ep_bind);
    mesh_rogue.start_server_on_addr(ep_bind);

    let t0 = Instant::now();
    while !(state_a.server_running.load(Ordering::Relaxed)
        && state_rogue.server_running.load(Ordering::Relaxed))
    {
        assert!(t0.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(15));
    }

    // Host creates a genuine self-hosted room with random 64-bit room_secret S1.
    mesh_a.create_hosted_room_local_test();
    let t_inv = Instant::now();
    let real_code = loop {
        if let Some(code) = state_a.shareable_invite() {
            break code;
        }
        assert!(t_inv.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(15));
    };

    // Rogue knows Host's IP:port + PIN, but tampers/guesses a wrong 64-bit room_secret S2 != S1!
    let mut forged = JamInvite::decode(&real_code).expect("decode real invite");
    forged.room_secret[0] ^= 0xFF;
    let forged_code = forged.encode();
    mesh_rogue.join_invite_code(forged_code);

    // Rogue tries to blast audio immediately while connecting.
    let tone = AudioFrame::new([15_000i16; AUDIO_FRAME_SAMPLES]);
    for _ in 0..20 {
        let _ = in_r.push(tone);
        std::thread::sleep(Duration::from_millis(25));
    }

    // Allow handshake + rejection to settle: rogue must never be authenticated or remain connected!
    std::thread::sleep(Duration::from_millis(600));
    let peers_a = state_a.peers_snapshot();
    assert!(
        peers_a.is_empty()
            || peers_a
                .iter()
                .all(|p| !p.net_stats.authenticated.load(Ordering::Relaxed)),
        "Rogue peer with wrong secret must never be authenticated on A"
    );
    assert!(
        peers_a.is_empty(),
        "Rogue peer with wrong secret must be disconnected from A's mesh"
    );

    mesh_a.shutdown();
    mesh_rogue.shutdown();
    std::thread::sleep(Duration::from_millis(50));
}

#[test]
fn six_musician_full_mesh_and_eight_musician_room_capacity() {
    init_kyber_crypto();
    assert_eq!(MAX_ROOM_SIZE, 8);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let (srv_addr, srv_stop) = spawn_test_rendezvous(rt.handle());
    let big_band_invite = JamInvite::new_dual_stack(
        Some(Ipv4Addr::LOCALHOST),
        srv_addr.port(),
        Some(Ipv4Addr::LOCALHOST),
        srv_addr.port(),
        None,
        0x8888,
        [0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88],
    );
    let big_band_code = big_band_invite.encode();
    let big_band_room = big_band_invite.room_code();

    // 1. Verify 6 live musicians form a complete 6-node Full Mesh (5 remote peers each — beyond old 4 cap!).
    let mut states = Vec::new();
    let mut meshes = Vec::new();
    let mut _bridges = Vec::new();
    let mut _rt_chans = Vec::new();

    let ep_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    for idx in 0..6u16 {
        let st = AppSharedState::new(0x8001 + idx, 0);
        st.set_local_identity(&format!("Bandmate{}", idx + 1), "Inst");
        let (_prod, cons) = rtrb::RingBuffer::<AudioFrame>::new(64);
        let (router, rt_chan) = AudioOutRouter::new();
        let (mesh, _vtx, bridge) = spawn_mesh(rt.handle(), st.clone(), router, cons);
        mesh.start_server_on_addr(ep_bind);
        states.push(st);
        meshes.push(mesh);
        _bridges.push(bridge);
        _rt_chans.push(rt_chan);
    }

    let t0 = Instant::now();
    while !states
        .iter()
        .all(|s| s.server_running.load(Ordering::Relaxed))
    {
        assert!(t0.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(15));
    }

    for mesh in &meshes {
        mesh.join_invite_code(big_band_code.clone());
    }

    let t_mesh = Instant::now();
    while !states.iter().all(|s| s.peers_snapshot().len() == 5) {
        assert!(
            t_mesh.elapsed() < Duration::from_secs(12),
            "6-musician full mesh timed out (counts: {:?})",
            states
                .iter()
                .map(|s| s.peers_snapshot().len())
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(30));
    }

    // 2. Verify musicians #7 and #8 are accepted into the same room, while #9 receives room-full error!
    rt.block_on(async {
        let mut extra_socks = Vec::new();
        for pid in [0x8007u16, 0x8008u16, 0x8009u16] {
            let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind extra");
            let msg = SignalMessage::Join {
                room_code: big_band_room.clone(),
                peer_id: pid,
                name: format!("Extra{pid:X}"),
                instrument: "Horn".to_string(),
                lan_addrs: vec![],
                cert_sha256: String::new(),
            };
            let mut pkt = Vec::new();
            pkt.extend_from_slice(&SIG_MAGIC);
            pkt.extend_from_slice(&serde_json::to_vec(&msg).unwrap());
            sock.send_to(&pkt, srv_addr).await.unwrap();

            let mut buf = [0u8; 2048];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            let reply: SignalMessage = loop {
                let (n, _) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf))
                    .await
                    .expect("signaling reply")
                    .expect("recv");
                if n > 4 && buf[0..4] == SIG_MAGIC {
                    break serde_json::from_slice(&buf[4..n]).unwrap();
                }
            };
            if pid == 0x8009 {
                match reply {
                    SignalMessage::Error { message } => {
                        assert!(
                            message.contains("max 8 musicians"),
                            "Expected max 8 musicians error, got: {message}"
                        );
                    }
                    other => panic!("Expected room full error for 9th musician, got {other:?}"),
                }
            } else {
                match reply {
                    SignalMessage::Roster { peers, .. } => {
                        assert!(peers.iter().any(|p| p.peer_id == pid));
                    }
                    other => panic!("Expected Roster for musician {pid:X}, got {other:?}"),
                }
            }
            extra_socks.push(sock);
        }
    });

    for mesh in &meshes {
        mesh.shutdown();
    }
    let _ = srv_stop.send(true);
    std::thread::sleep(Duration::from_millis(60));
}
