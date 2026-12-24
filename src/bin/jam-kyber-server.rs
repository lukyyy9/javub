//! Standalone lightweight Rendezvous & UDP Relay server for Jam Kyber Room Codes.
//!
//! Usage:
//! `jam-kyber-server --port 4444` (or `PORT=4444 jam-kyber-server`)
//!
//! Handles:
//! - Room Code matchmaking (`GROOVE-42`) for 2–4 musicians
//! - NAT reflexive public IP:Port discovery (STUN-style)
//! - Zero-copy UDP relay fallback when direct hole-punching is blocked by strict NATs
//!   (all media remains end-to-end TLS 1.3 encrypted over Kyber QUIC).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

use jam_kyber::network::signaling::run_rendezvous_server;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let mut port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4444);

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if (arg == "--port" || arg == "-p")
            && let Some(v) = args.next()
            && let Ok(p) = v.parse::<u16>()
        {
            port = p;
        }
    }

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    let socket = UdpSocket::bind(bind_addr).await?;
    let (_tx, rx) = watch::channel(false);

    run_rendezvous_server(socket, rx).await
}
