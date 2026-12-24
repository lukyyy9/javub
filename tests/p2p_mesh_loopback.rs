//! End-to-end P2P Full Mesh loopback integration test over real Kyber QUIC (`kynet`):
//! - Audio TX -> 140-byte Little-Endian QUIC Datagrams -> Audio RX -> rtrb -> RT JitterBuffer & Mixer
//! - Video TX -> OpenH264 640x360 -> QUIC Unidirectional Streams -> Video RX -> OpenH264 Decoder -> RGBA UI Slot
//! - Hot lock-free volume & mute controls + live QUIC RTT telemetry.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use openh264::formats::{RgbaSliceU8, YUVBuffer};

use jam_kyber::audio::output::{AudioOutRouter, RtAudioMixer};
use jam_kyber::network::init_kyber_crypto;
use jam_kyber::network::mesh::spawn_mesh;
use jam_kyber::protocol::{AUDIO_FRAME_SAMPLES, AudioFrame};
use jam_kyber::state::AppSharedState;
use jam_kyber::video::capture::create_h264_encoder;
use jam_kyber::video::{EncodedVideoFrame, VIDEO_HEIGHT, VIDEO_WIDTH, generate_test_pattern_rgba};

fn pick_free_udp_port() -> u16 {
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("bind ephemeral UDP port");
    sock.local_addr().unwrap().port()
}

fn make_tone_frame(amplitude: i16) -> AudioFrame {
    let mut samples = [0i16; AUDIO_FRAME_SAMPLES];
    for (i, s) in samples.iter_mut().enumerate() {
        let phase = (i as f32 / AUDIO_FRAME_SAMPLES as f32) * std::f32::consts::TAU;
        *s = (phase.sin() * amplitude as f32).round() as i16;
    }
    AudioFrame::new(samples)
}

#[test]
fn kyber_p2p_audio_datagrams_and_video_streams_end_to_end() {
    init_kyber_crypto();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    let port_a = pick_free_udp_port();
    let port_b = pick_free_udp_port();
    let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_a);
    let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_b);

    // Peer A setup
    let state_a = AppSharedState::new(0xAAAA, port_a);
    let (mut audio_in_prod_a, audio_in_cons_a) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_a, rt_chan_a) = AudioOutRouter::new();
    let mut mixer_a = RtAudioMixer::new(rt_chan_a, state_a.clone(), 2);
    let (mesh_a, video_tx_a, _bridge_a) =
        spawn_mesh(rt.handle(), state_a.clone(), router_a, audio_in_cons_a);

    // Peer B setup
    let state_b = AppSharedState::new(0xBBBB, port_b);
    let (mut audio_in_prod_b, audio_in_cons_b) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_b, rt_chan_b) = AudioOutRouter::new();
    let mut mixer_b = RtAudioMixer::new(rt_chan_b, state_b.clone(), 2);
    let (mesh_b, _video_tx_b, _bridge_b) =
        spawn_mesh(rt.handle(), state_b.clone(), router_b, audio_in_cons_b);

    // Start both Kyber QUIC servers on 127.0.0.1 and connect Peer A -> Peer B.
    mesh_a.start_server_on_addr(addr_a);
    mesh_b.start_server_on_addr(addr_b);

    let wait_srv = Instant::now();
    while !(state_a.server_running.load(Ordering::Relaxed)
        && state_b.server_running.load(Ordering::Relaxed))
    {
        assert!(
            wait_srv.elapsed() < Duration::from_secs(5),
            "Kyber servers did not start in time"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    mesh_a.connect_peer(addr_b, None);

    // Wait for both peers to register each other in the P2P mesh.
    let wait_conn = Instant::now();
    while state_a.peers_snapshot().is_empty() || state_b.peers_snapshot().is_empty() {
        assert!(
            wait_conn.elapsed() < Duration::from_secs(5),
            "Kyber QUIC P2P handshake did not complete in time"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let peer_on_b = state_b.peers_snapshot()[0].clone();
    let peer_on_a = state_a.peers_snapshot()[0].clone();

    // --- 1. Bidirectional Audio over Kyber QUIC Datagrams ---
    let tone_a = make_tone_frame(16_000);
    let tone_b = make_tone_frame(12_000);

    for _ in 0..16 {
        let _ = audio_in_prod_a.push(tone_a);
        let _ = audio_in_prod_b.push(tone_b);
        std::thread::sleep(Duration::from_millis(2));
    }

    // Wait for audio datagrams to arrive on both sides.
    let wait_audio = Instant::now();
    while peer_on_b.net_stats.rx_audio_packets.load(Ordering::Relaxed) < 6
        || peer_on_a.net_stats.rx_audio_packets.load(Ordering::Relaxed) < 6
    {
        assert!(
            wait_audio.elapsed() < Duration::from_secs(5),
            "Timed out waiting for Kyber QUIC audio datagrams"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    assert_eq!(peer_on_b.remote_peer_id.load(Ordering::Relaxed), 0xAAAA);
    assert_eq!(peer_on_a.remote_peer_id.load(Ordering::Relaxed), 0xBBBB);

    // Pull audio through Peer B's RT mixer (JitterBuffer -> Volume -> tanh soft-clip).
    let mut out_buf = [0.0f32; AUDIO_FRAME_SAMPLES * 2];
    let mut max_abs = 0.0f32;
    for _ in 0..6 {
        mixer_b.process_f32(&mut out_buf);
        for &s in &out_buf {
            max_abs = max_abs.max(s.abs());
        }
    }
    assert!(
        max_abs > 0.25,
        "Expected audible mixed PCM signal on Peer B, got peak {max_abs}"
    );

    // Verify lock-free mute cuts output to silence immediately.
    peer_on_b.audio_ctrl.set_muted(true);
    let _ = audio_in_prod_a.push(tone_a);
    let _ = audio_in_prod_a.push(tone_a);
    std::thread::sleep(Duration::from_millis(15));
    mixer_b.process_f32(&mut out_buf);
    let muted_peak = out_buf.iter().fold(0.0f32, |acc, &s| acc.max(s.abs()));
    assert_eq!(muted_peak, 0.0, "Muted peer must output exact silence");

    // Verify Peer A also renders Peer B's audio.
    let mut max_abs_a = 0.0f32;
    for _ in 0..6 {
        mixer_a.process_f32(&mut out_buf);
        for &s in &out_buf {
            max_abs_a = max_abs_a.max(s.abs());
        }
    }
    assert!(
        max_abs_a > 0.2,
        "Expected audible mixed PCM signal on Peer A, got peak {max_abs_a}"
    );

    // --- 2. Video over Dedicated Isolated QUIC Connection (`kymux-video`, OpenH264 640x360) ---
    let wait_vconn = Instant::now();
    while !(peer_on_a
        .net_stats
        .dedicated_video_conn
        .load(Ordering::Relaxed)
        && peer_on_b
            .net_stats
            .dedicated_video_conn
            .load(Ordering::Relaxed))
    {
        assert!(
            wait_vconn.elapsed() < Duration::from_secs(5),
            "Dedicated video QUIC connection did not attach on both peers"
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    let mut encoder = create_h264_encoder().expect("create OpenH264 encoder");
    let w = VIDEO_WIDTH as usize;
    let h = VIDEO_HEIGHT as usize;
    let mut rgba = vec![255u8; w * h * 4];
    let mut yuv = YUVBuffer::new(w, h);

    for frame_id in 0..6u32 {
        generate_test_pattern_rgba(frame_id, &mut rgba);
        yuv.read_rgba8(RgbaSliceU8::new(&rgba, (w, h)));
        if frame_id == 0 {
            encoder.force_intra_frame();
        }
        let bs = encoder.encode(&yuv).expect("encode H.264 frame");
        let _ = video_tx_a.try_send(EncodedVideoFrame {
            frame_id,
            nal_data: bs.to_vec(),
            is_keyframe: frame_id == 0,
        });
        std::thread::sleep(Duration::from_millis(35));
    }

    // Wait for Peer B's dedicated video_rx OpenH264 decoder thread to populate UI VideoFrameSlot.
    let wait_video = Instant::now();
    let mut decoded_ok = false;
    while wait_video.elapsed() < Duration::from_secs(5) {
        if let Ok(guard) = peer_on_b.video_slot.try_lock()
            && let Some(frame) = guard.as_ref()
        {
            assert_eq!(frame.width, w);
            assert_eq!(frame.height, h);
            assert_eq!(frame.rgba.len(), w * h * 4);
            decoded_ok = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        decoded_ok,
        "Expected decoded 640x360 RGBA frame in Peer B's UI video slot"
    );
    assert!(
        peer_on_b.net_stats.rx_video_frames.load(Ordering::Relaxed) >= 1,
        "Expected rx_video_frames telemetry >= 1"
    );

    // --- 3. Verify QUIC RTT Telemetry ---
    std::thread::sleep(Duration::from_millis(300));
    let rtt_us = peer_on_b.net_stats.rtt_us.load(Ordering::Relaxed);
    assert!(
        rtt_us > 0,
        "Expected live Kyber QUIC RTT > 0 µs, got {rtt_us}"
    );

    mesh_a.shutdown();
    mesh_b.shutdown();
    std::thread::sleep(Duration::from_millis(50));
}

#[test]
fn three_musician_full_mesh_mixes_two_remote_peers_simultaneously() {
    init_kyber_crypto();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    let port_a = pick_free_udp_port();
    let port_b = pick_free_udp_port();
    let port_c = pick_free_udp_port();
    let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_a);
    let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_b);
    let addr_c = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_c);

    // Musician A
    let state_a = AppSharedState::new(0x000A, port_a);
    let (mut in_a, cons_a) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_a, rt_a) = AudioOutRouter::new();
    let mut mixer_a = RtAudioMixer::new(rt_a, state_a.clone(), 2);
    let (mesh_a, _, _ba) = spawn_mesh(rt.handle(), state_a.clone(), router_a, cons_a);

    // Musician B
    let state_b = AppSharedState::new(0x000B, port_b);
    let (mut in_b, cons_b) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_b, _rt_b) = AudioOutRouter::new();
    let (mesh_b, _, _bb) = spawn_mesh(rt.handle(), state_b.clone(), router_b, cons_b);

    // Musician C
    let state_c = AppSharedState::new(0x000C, port_c);
    let (mut in_c, cons_c) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_c, _rt_c) = AudioOutRouter::new();
    let (mesh_c, _, _bc) = spawn_mesh(rt.handle(), state_c.clone(), router_c, cons_c);

    mesh_a.start_server_on_addr(addr_a);
    mesh_b.start_server_on_addr(addr_b);
    mesh_c.start_server_on_addr(addr_c);

    let start = Instant::now();
    while !(state_a.server_running.load(Ordering::Relaxed)
        && state_b.server_running.load(Ordering::Relaxed)
        && state_c.server_running.load(Ordering::Relaxed))
    {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(15));
    }

    // Full mesh triangle: A -> B, A -> C, B -> C
    mesh_a.connect_peer(addr_b, None);
    mesh_a.connect_peer(addr_c, None);
    mesh_b.connect_peer(addr_c, None);

    let wait_mesh = Instant::now();
    while state_a.peers_snapshot().len() < 2
        || state_b.peers_snapshot().len() < 2
        || state_c.peers_snapshot().len() < 2
    {
        assert!(
            wait_mesh.elapsed() < Duration::from_secs(5),
            "3-musician full mesh failed to form"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // B and C both send constant +0.40 PCM frames to A -> sum = +0.80 -> tanh(0.80) ~= 0.664
    let frame_const = AudioFrame::new([13_107i16; AUDIO_FRAME_SAMPLES]);
    for _ in 0..12 {
        let _ = in_a.push(AudioFrame::SILENCE);
        let _ = in_b.push(frame_const);
        let _ = in_c.push(frame_const);
        std::thread::sleep(Duration::from_millis(2));
    }

    let wait_rx = Instant::now();
    while state_a
        .peers_snapshot()
        .iter()
        .any(|p| p.net_stats.rx_audio_packets.load(Ordering::Relaxed) < 5)
    {
        assert!(wait_rx.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut stereo = [0.0f32; AUDIO_FRAME_SAMPLES * 2];
    let mut peak = 0.0f32;
    for _ in 0..6 {
        mixer_a.process_f32(&mut stereo);
        for &s in &stereo {
            peak = peak.max(s);
        }
    }

    let expected_sum = (0.4f32 + 0.4f32).tanh();
    assert!(
        (peak - expected_sum).abs() < 0.05,
        "Expected mixed sum ~{expected_sum:.3} from 2 simultaneous musicians, got {peak:.3}"
    );

    mesh_a.shutdown();
    mesh_b.shutdown();
    mesh_c.shutdown();
    std::thread::sleep(Duration::from_millis(50));
}
