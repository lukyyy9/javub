//! Entry point for Jam Kyber — launches the multi-threaded Tokio runtime (Network + Video)
//! and the `eframe` / `egui` native desktop window (`wgpu` backend).
//!
//! Optional CLI flags:
//! `jam-kyber --port 5000 --name "Lucas" --instrument "Guitar" --server 127.0.0.1:4444 --room GROOVE-42`
//! `jam-kyber --port 5001 --peer 127.0.0.1:5000`

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::net::SocketAddr;

use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use jam_kyber::audio::AudioEngine;
use jam_kyber::config::AppConfig;
use jam_kyber::network::init_kyber_crypto;
use jam_kyber::network::mesh::spawn_mesh;
use jam_kyber::state::AppSharedState;
use jam_kyber::ui::JamApp;

struct CliArgs {
    port: Option<u16>,
    name: Option<String>,
    instrument: Option<String>,
    server: Option<String>,
    room: Option<String>,
    host: bool,
    initial_peers: Vec<SocketAddr>,
}

fn parse_cli_args() -> CliArgs {
    let mut cli = CliArgs {
        port: None,
        name: None,
        instrument: None,
        server: None,
        room: None,
        host: false,
        initial_peers: Vec::new(),
    };
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" | "-p" => {
                if let Some(val) = args.next()
                    && let Ok(parsed) = val.parse::<u16>()
                {
                    cli.port = Some(parsed);
                }
            }
            "--name" => {
                cli.name = args.next();
            }
            "--instrument" => {
                cli.instrument = args.next();
            }
            "--server" | "-s" => {
                cli.server = args.next();
            }
            "--room" | "--join" | "-r" => {
                cli.room = args.next();
            }
            "--host" => {
                cli.host = true;
            }
            "--peer" => {
                if let Some(val) = args.next()
                    && let Ok(addr) = val.parse::<SocketAddr>()
                {
                    cli.initial_peers.push(addr);
                }
            }
            _ => {}
        }
    }

    cli
}

fn main() -> eframe::Result<()> {
    // Structured logging outside real-time audio threads.
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,wgpu=warn")),
        )
        .init();

    // Initialize Kyber QUIC / rustls crypto provider once.
    init_kyber_crypto();

    // Initialize native camera permissions on macOS / desktop platforms.
    nokhwa::nokhwa_initialize(|granted| {
        info!(granted, "Nokhwa camera backend initialized");
    });

    let cli = parse_cli_args();
    let mut config = AppConfig::load();
    if let Some(name) = cli.name {
        config.musician_name = name;
    }
    if let Some(inst) = cli.instrument {
        config.instrument = inst;
    }
    if let Some(srv) = cli.server {
        config.signaling_server = srv;
    }
    let listen_port = cli.port.unwrap_or(config.listen_port);

    // Generate a random non-zero 16-bit local peer ID for wire packets & deterministic mesh.
    let local_peer_id: u16 = rand::random::<u16>().max(1);
    let state = AppSharedState::new(local_peer_id, listen_port);
    state.set_local_identity(&config.musician_name, &config.instrument);
    state.set_default_jitter_preset(config.jitter_preset);

    // World 2: Dedicated multi-threaded Tokio runtime for Kyber QUIC network & video fanout.
    let tokio_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("jam-kyber-net")
        .build()
        .expect("failed to build Tokio multi-threaded runtime");

    // World 1: Real-time `cpal` Audio I/O + lock-free `rtrb` ring buffers.
    let (mut audio_engine, mut audio_in_cons) = AudioEngine::new(state.clone());

    // Restore saved audio interface devices (best-effort; falls back to OS defaults cleanly).
    if let Some(saved_in) = config.input_device.clone() {
        match audio_engine.switch_input_device(Some(&saved_in)) {
            Ok(new_cons) => audio_in_cons = new_cons,
            Err(e) => warn!("Saved audio input '{}' unavailable: {e}", saved_in),
        }
    }
    if let Some(saved_out) = config.output_device.clone()
        && let Err(e) = audio_engine.switch_output_device(Some(&saved_out))
    {
        warn!("Saved audio output '{}' unavailable: {e}", saved_out);
    }

    // Spawn P2P Full Mesh over Kyber QUIC.
    let (mesh, video_tx, audio_tx_bridge) = spawn_mesh(
        tokio_rt.handle(),
        state.clone(),
        audio_engine.router.clone(),
        audio_in_cons,
    );

    // Start local single-socket Kyber QUIC endpoint.
    mesh.start_server(listen_port);

    let mut start_in_jam = false;
    if cli.host {
        mesh.create_hosted_room();
        start_in_jam = true;
    } else if let Some(room) = cli.room {
        config.last_room_code = room.clone();
        let fallback = if config.signaling_server.trim().is_empty() {
            None
        } else {
            Some(config.signaling_server.clone())
        };
        mesh.join_invite_code(room, fallback);
        start_in_jam = true;
    }
    for peer_addr in cli.initial_peers {
        mesh.connect_peer(peer_addr, None);
        start_in_jam = true;
    }

    info!(
        peer_id = format_args!("{local_peer_id:04X}"),
        port = listen_port,
        musician = %config.musician_name,
        "Launching Jam Kyber desktop UI (wgpu)"
    );

    // World 4: Main UI thread (`eframe` + `egui` with `wgpu` backend).
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Jam Kyber")
            .with_inner_size([1160.0, 740.0])
            .with_min_inner_size([840.0, 560.0]),
        ..Default::default()
    };

    let result = eframe::run_native(
        "Jam Kyber",
        native_options,
        Box::new(move |cc| {
            Ok(Box::new(JamApp::new(
                cc,
                state,
                config,
                audio_engine,
                audio_tx_bridge,
                mesh,
                video_tx,
                start_in_jam,
            )))
        }),
    );

    drop(tokio_rt);
    result
}
