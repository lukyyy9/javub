//! End-to-end integration tests for Jam Kyber over Iroh 1.7:
//! 1. 3-Musician self-hosted `JAM3-...` room auto-mesh (zero external server, zero duplicates,
//!    mutual Ed25519 + room HMAC auth, real QUIC audio datagrams, dedicated `JAM_VIDEO_ALPN` H.264).
//! 2. Native IPv6 (`[::1]`) self-hosted `JAM3-...` room + audio + video end-to-end.
//! 3. Forged/wrong `room_secret` cryptographic rejection at the Host room coordinator.
//! 4. 6-Musician live Full Mesh + 8-musician room capacity (9th musician rejected).

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use openh264::formats::{RgbaSliceU8, YUVBuffer};

use jam_kyber::audio::output::{AudioOutRouter, RtAudioMixer};
use jam_kyber::network::invite::JamInvite;
use jam_kyber::network::mesh::spawn_mesh;
use jam_kyber::network::signaling::{
    MAX_ROOM_SIZE, RoomClientMsg, RoomServerMsg, read_json_frame, write_json_frame,
};
use jam_kyber::network::{
    IrohP2pEndpoint, JAM_ROOM_ALPN, compute_peer_auth_tag, encode_hex_32, init_kyber_crypto,
};
use jam_kyber::protocol::{AUDIO_FRAME_SAMPLES, AudioFrame};
use jam_kyber::state::AppSharedState;
use jam_kyber::video::capture::create_h264_encoder;
use jam_kyber::video::{EncodedVideoFrame, VIDEO_HEIGHT, VIDEO_WIDTH, generate_test_pattern_rgba};

fn wait_ready(state: &AppSharedState) {
    let t0 = Instant::now();
    while !(state.server_running.load(Ordering::Relaxed) && state.local_endpoint_addr().is_some()) {
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "Iroh local test endpoint did not become ready in time"
        );
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn wait_invite(state: &AppSharedState) -> String {
    let t0 = Instant::now();
    loop {
        if let Some(code) = state.shareable_invite() {
            return code;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "Host did not generate a shareable JAM3-... invite code in time"
        );
        std::thread::sleep(Duration::from_millis(15));
    }
}

#[test]
fn self_hosted_invite_code_three_musicians_auto_mesh_with_names_audio_and_video() {
    init_kyber_crypto();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    // Host (Musician A): Lucas · Guitar
    let state_host = AppSharedState::new(0x1001, 0);
    state_host.set_local_identity("Lucas", "Guitar");
    let (mut in_h, cons_h) = rtrb::RingBuffer::<AudioFrame>::new(64);
    let (router_h, rt_h) = AudioOutRouter::new();
    let mut mixer_host = RtAudioMixer::new(rt_h, state_host.clone(), 2);
    let (mesh_host, video_tx_h, _bh) =
        spawn_mesh(rt.handle(), state_host.clone(), router_h, cons_h);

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

    mesh_host.start_local_test_endpoint(false);
    mesh_b.start_local_test_endpoint(false);
    mesh_c.start_local_test_endpoint(false);
    wait_ready(&state_host);
    wait_ready(&state_b);
    wait_ready(&state_c);

    // 1. Host creates a self-hosted room -> JAM3-... invite code.
    mesh_host.create_hosted_room();
    let invite_code = wait_invite(&state_host);
    assert!(
        invite_code.starts_with("JAM3-"),
        "Expected self-contained JAM3-... code, got {invite_code}"
    );

    // 2. Friends B & C join using ONLY that invite code (whitespace tolerant).
    mesh_b.join_invite_code(invite_code.clone());
    mesh_c.join_invite_code(format!("  {invite_code}  "));

    // 3. Wait for automatic 3-way Full Mesh formation (exact count == 2 per musician).
    let t_mesh = Instant::now();
    while state_host.peers_snapshot().len() < 2
        || state_b.peers_snapshot().len() < 2
        || state_c.peers_snapshot().len() < 2
    {
        assert!(
            t_mesh.elapsed() < Duration::from_secs(10),
            "Iroh 3-musician auto-mesh timed out (host={}, b={}, c={})",
            state_host.peers_snapshot().len(),
            state_b.peers_snapshot().len(),
            state_c.peers_snapshot().len()
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    std::thread::sleep(Duration::from_millis(150));
    let peers_host = state_host.peers_snapshot();
    assert_eq!(
        peers_host.len(),
        2,
        "Must have exactly 2 peers, no double-connects"
    );

    let names: Vec<String> = peers_host.iter().map(|p| p.display_name()).collect();
    assert!(
        names.iter().any(|n| n == "Alex · Bass"),
        "Expected 'Alex · Bass' in {names:?}"
    );
    assert!(
        names.iter().any(|n| n == "Sam · Drums"),
        "Expected 'Sam · Drums' in {names:?}"
    );
    assert!(
        peers_host
            .iter()
            .all(|p| p.net_stats.authenticated.load(Ordering::Relaxed)),
        "All room peers must complete mutual cryptographic authentication"
    );

    // 4. Stream audio from B & C -> verify mixed audio on Host.
    let tone = AudioFrame::new([12_000i16; AUDIO_FRAME_SAMPLES]);
    for _ in 0..14 {
        let _ = in_h.push(AudioFrame::SILENCE);
        let _ = in_b.push(tone);
        let _ = in_c.push(tone);
        std::thread::sleep(Duration::from_millis(2));
    }

    let t_audio = Instant::now();
    while peers_host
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
        peak > 0.4,
        "Expected mixed audio from B+C on Host, got {peak}"
    );

    // 5. Wait for dedicated video QUIC connections and verify H.264 decode on B.
    let t_vconn = Instant::now();
    while !state_host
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
        "Expected decoded H.264 video frame on Peer B via Iroh room mesh"
    );

    // 6. Verify clean LeaveRoom.
    mesh_host.leave_room();
    std::thread::sleep(Duration::from_millis(80));
    assert!(state_host.active_room().is_none());
    assert!(state_host.peers_snapshot().is_empty());

    mesh_host.shutdown();
    mesh_b.shutdown();
    mesh_c.shutdown();
    std::thread::sleep(Duration::from_millis(50));
}

#[test]
fn ipv6_loopback_self_hosted_invite_and_media_end_to_end() {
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

    // Bind IPv6-only loopback (`[::1]:0`) Iroh endpoints.
    mesh_host.start_local_test_endpoint(true);
    mesh_friend.start_local_test_endpoint(true);
    wait_ready(&state_host);
    wait_ready(&state_friend);

    mesh_host.create_hosted_room();
    let invite_code = wait_invite(&state_host);
    assert!(invite_code.starts_with("JAM3-"));

    mesh_friend.join_invite_code(invite_code);

    let t_conn = Instant::now();
    while state_host.peers_snapshot().is_empty() || state_friend.peers_snapshot().is_empty() {
        assert!(
            t_conn.elapsed() < Duration::from_secs(8),
            "IPv6 Iroh invite connection timed out"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    let peer_on_host = state_host.peers_snapshot()[0].clone();
    let peer_on_friend = state_friend.peers_snapshot()[0].clone();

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

    // Verify native IPv6 path is reported by Iroh path telemetry.
    std::thread::sleep(Duration::from_millis(300));
    let host_path = peer_on_host.active_path();
    assert!(
        host_path.contains("::1"),
        "Expected native IPv6 [::1] path, got '{host_path}'"
    );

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

    // Video over dedicated IPv6 `JAM_VIDEO_ALPN` QUIC connection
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

    mesh_a.start_local_test_endpoint(false);
    mesh_rogue.start_local_test_endpoint(false);
    wait_ready(&state_a);
    wait_ready(&state_rogue);

    // Host creates a genuine self-hosted room with random 64-bit room_secret S1.
    mesh_a.create_hosted_room();
    let real_code = wait_invite(&state_a);

    // Rogue knows Host's EndpointId + direct address, but tampers with room_secret S2 != S1!
    let mut forged = JamInvite::decode(&real_code).expect("decode real invite");
    forged.room_secret[0] ^= 0xFF;
    let forged_code = forged.encode();
    mesh_rogue.join_invite_code(forged_code);

    let tone = AudioFrame::new([15_000i16; AUDIO_FRAME_SAMPLES]);
    for _ in 0..20 {
        let _ = in_r.push(tone);
        std::thread::sleep(Duration::from_millis(25));
    }

    std::thread::sleep(Duration::from_millis(500));
    let peers_a = state_a.peers_snapshot();
    assert!(
        peers_a.is_empty(),
        "Rogue peer with wrong room_secret must never enter Host's mesh"
    );
    assert!(
        !state_rogue.room_server_connected.load(Ordering::Relaxed),
        "Rogue peer must be rejected by Host room coordinator"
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

    // 1. Spawn 6 live musicians (Host #1 + 5 bandmates) -> complete 6-node Full Mesh (5 peers each).
    let mut states = Vec::new();
    let mut meshes = Vec::new();
    let mut _bridges = Vec::new();
    let mut _rt_chans = Vec::new();

    for idx in 0..6u16 {
        let st = AppSharedState::new(0x8001 + idx, 0);
        st.set_local_identity(&format!("Bandmate{}", idx + 1), "Inst");
        let (_prod, cons) = rtrb::RingBuffer::<AudioFrame>::new(64);
        let (router, rt_chan) = AudioOutRouter::new();
        let (mesh, _vtx, bridge) = spawn_mesh(rt.handle(), st.clone(), router, cons);
        mesh.start_local_test_endpoint(false);
        states.push(st);
        meshes.push(mesh);
        _bridges.push(bridge);
        _rt_chans.push(rt_chan);
    }

    for st in &states {
        wait_ready(st);
    }

    meshes[0].create_hosted_room();
    let invite_code = wait_invite(&states[0]);
    let invite = JamInvite::decode(&invite_code).expect("decode invite");

    for mesh in &meshes[1..] {
        mesh.join_invite_code(invite_code.clone());
    }

    let t_mesh = Instant::now();
    while !states.iter().all(|s| s.peers_snapshot().len() == 5) {
        assert!(
            t_mesh.elapsed() < Duration::from_secs(15),
            "6-musician full mesh timed out (counts: {:?})",
            states
                .iter()
                .map(|s| s.peers_snapshot().len())
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(30));
    }

    // 2. Verify musicians #7 and #8 are accepted into the Host's room, while #9 gets room-full error!
    rt.block_on(async {
        let mut held_conns = Vec::new();
        for pid in [0x8007u16, 0x8008u16, 0x8009u16] {
            let ep = IrohP2pEndpoint::bind_local_test(false)
                .await
                .expect("bind extra endpoint");
            let conn = ep
                .endpoint
                .connect(invite.host_endpoint_addr(), JAM_ROOM_ALPN)
                .await
                .expect("connect to host room coordinator");
            let (mut send, mut recv) = conn.open_bi().await.expect("open room bi-stream");
            let my_id = ep.endpoint.id();
            let auth_tag = encode_hex_32(&compute_peer_auth_tag(
                &invite.room_secret,
                &my_id,
                &invite.host_id,
            ));
            let join_msg = RoomClientMsg::Join {
                peer_id: pid,
                name: format!("Extra{pid:X}"),
                instrument: "Horn".to_string(),
                endpoint_addr: ep.endpoint.addr(),
                auth_tag,
            };
            write_json_frame(&mut send, &join_msg)
                .await
                .expect("send room join");
            let reply: RoomServerMsg = read_json_frame(&mut recv).await.expect("read room reply");

            if pid == 0x8009 {
                match reply {
                    RoomServerMsg::Error { message } => {
                        assert!(
                            message.contains("full") && message.contains("8"),
                            "Expected 8-musician room full message, got '{message}'"
                        );
                    }
                    other => {
                        panic!("Expected RoomServerMsg::Error for 9th musician, got {other:?}")
                    }
                }
                ep.endpoint.close().await;
            } else {
                match reply {
                    RoomServerMsg::Roster { peers } => {
                        assert!(
                            peers.len() <= MAX_ROOM_SIZE,
                            "Room roster must never exceed {MAX_ROOM_SIZE}, got {}",
                            peers.len()
                        );
                    }
                    other => panic!("Expected Roster for musician {pid:X}, got {other:?}"),
                }
                held_conns.push((ep, conn, send, recv));
            }
        }

        for (ep, _conn, _send, _recv) in held_conns {
            ep.endpoint.close().await;
        }
    });

    for mesh in &meshes {
        mesh.shutdown();
    }
    std::thread::sleep(Duration::from_millis(50));
}
