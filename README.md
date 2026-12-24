# Jam Kyber

Native cross-platform (**macOS, Windows, Linux**) desktop application in Rust allowing **2 to 8 musicians** to jam together in a P2P Full Mesh with ultra-low-latency uncompressed PCM audio (< 15 ms excluding network) and best-effort 640×360 @ 30 fps video.

## Musician Experience (Zero Docker, Zero Terminal)

- **1-Click In-App Hosting (`Create Jam Room`)**: The host simply clicks **Create Jam Room** — no external server, no Docker, no command line. The app starts its embedded dual-stack (IPv4 + IPv6) Rendezvous/Relay server, opens UDP ports via **UPnP (`igd-next`)**, discovers both public IPv4 (**STUN** + UPnP) and global **IPv6** (sidestepping shared-IPv4 / restricted port-range ISPs like Free), and copies an authenticated self-contained invite code (`JAM2-...`).
- **1-Click Joining for Friends (`Join`)**: Friends paste the `JAM2-...` code into the UI. The app races LAN, direct global IPv6, and public IPv4 simultaneously, punches through NATs into a direct **P2P Full Mesh** over **Kyber QUIC (`kynet`)**, and automatically falls back to the host's end-to-end encrypted UDP relay (TLS 1.3) if a friend is behind a strict NAT.
- **True Mutual End-to-End Authentication**: Every node presents an X.509 certificate in TLS 1.3 (mTLS), pins peer SHA-256 certificate fingerprints, and verifies a channel-bound **HMAC-SHA256** over both peers' certificates keyed by the out-of-band 64-bit `room_secret` inside the invite code (never sent to any signaling/relay server).
- **Quick Soundcheck & Hardware Warnings**: Live microphone level check, **Test Headphones** button (100% RT-safe soft chord), automatic detection of Bluetooth headphones (`AirPods`, `BlueZ`, `Hands-Free`, etc.) and built-in speakers (macOS/Windows/Linux), and automatic config persistence (`config.json`).
- **Auto-Jitter & Clock-Drift Compensation**: `Tight` / `Auto` / `Safe` presets + an RT-safe adaptive 4-point **Catmull-Rom** cubic resampler that smoothly tracks sound-card crystal drift (±10–500 ppm) with zero clicks, plus an optional **Tech Stats** toggle (`RTT`, `Loss %`, `UR`, `OR`, `Drift ppm`, `2xQUIC`, and active codec backend).

## Downloads

Pre-built installers for all three platforms are published automatically in **GitHub Releases**:
- **macOS (Apple Silicon):** `Jam-Kyber-macOS.dmg` — open the DMG and drag **Jam Kyber.app** into Applications.
- **Windows (x64):** `Jam-Kyber-Windows-x64.zip` — unzip and double-click **Jam Kyber.exe**.
- **Linux (x86_64):** `Jam-Kyber-Linux-x86_64.tar.gz` — extract and run `./jam-kyber`.

## Architecture (4 Isolated Worlds)

1. **Real-Time Audio World (`src/audio/`)** — `cpal` (48 kHz / 64 samples / `i16` mono: CoreAudio / WASAPI / ASIO / ALSA / JACK) + lock-free `rtrb` ring buffers + `DriftCompensatedJitter` (PI-controlled 4-point Catmull-Rom resampler + 16-sample overrun crossfade + 8-sample underrun fade-out). Zero heap allocations, zero `Mutex`/`RwLock`, zero I/O, and zero logging inside RT callbacks. `tanh()` soft-clipper for up to 8 musicians. Hardware direct monitoring by default.
2. **Network World (`src/network/`)** — `tokio` (`rt-multi-thread`) + Kyber SDK (`kynet` / `quinn`) on a single dual-stack (IPv4 + IPv6) multiplexed UDP socket (`MuxUdpSocket`):
   - **Audio+Control QUIC Connection (`ALPN: kymux`)**: 140-byte Little-Endian PCM audio over QUIC Datagrams with tight `datagram_send_buffer_size = 840 B` (~6 packets, drops stale audio instead of queuing behind congestion control) + non-blocking per-peer fanout (zero `.await` per peer; one slow peer never stalls others) + `PeerHello` identity & channel-bound HMAC auth over bi-stream
   - **Dedicated Video QUIC Connection (`ALPN: kymux-video`)**: Completely isolated QUIC connection & congestion controller over the exact same UDP socket so video packet loss never shrinks audio's congestion window
   - **Dual-Stack Invites + Auto-UPnP + IPv4/IPv6 STUN (`invite.rs`, `signaling.rs`)**: MTU-safe chunked roster for up to 8 musicians, embedded zero-server hosting, and zero-copy UDP relay fallback
3. **Video World (`src/video/`)** — `nokhwa` (`AVFoundation` / `MSMF` / `V4L2`, 640×360 @ 30 fps or synthetic test pattern) + Annex-B H.264 codec abstraction (`codec.rs`):
   - **macOS**: Native hardware-accelerated **Apple VideoToolbox** (`hw_macos.rs` — RealTime, 0 B-frames, Constrained Baseline, 500 kbps, IDR every 60 frames) with automatic `openh264` fallback
   - **Windows & Linux**: `openh264` (0 B-frames, Constrained Baseline, 100% interoperable with macOS) with native hardware hooks ready in `hw_windows.rs` / `hw_linux.rs`
   - Bounded channels of capacity 2 (drop-newest on congestion, never queues stale frames)
4. **UI World (`src/ui/`)** — `eframe` + `egui` on GPU **`wgpu`** backend (Metal / DirectX 12 / Vulkan) at 60 Hz: **Lobby + Soundcheck** screen and **Jam Studio** screen (responsive 1–8 musician GPU video grid with non-blocking `try_lock()`, mixer console with `E2E` badge and drift telemetry, `M` mute shortcut).

## Project Layout

```text
javub/
├── Cargo.toml
├── .github/workflows/release.yml      # Build & auto-release CI (macOS / Windows / Linux)
├── scripts/
│   ├── bundle-macos.sh                # Packages dist/Jam Kyber.app + dist/Jam-Kyber-macOS.dmg
│   ├── bundle-windows.ps1             # Packages dist/Jam-Kyber-Windows-x64.zip
│   └── bundle-linux.sh                # Packages dist/Jam-Kyber-Linux-x86_64.tar.gz + .desktop
├── server-deploy/                     # Optional: Docker / Fly.io deployment for standalone server
└── src/
    ├── main.rs / lib.rs / config.rs / state.rs / protocol.rs
    ├── bin/jam-kyber-server.rs        # Optional: standalone dual-stack Rendezvous/Relay server
    ├── audio/                         # mod.rs, input.rs, output.rs, jitter.rs (adaptive resampler)
    ├── network/                       # mod.rs, mesh.rs, mux_socket.rs, signaling.rs, invite.rs
    ├── video/                         # mod.rs, codec.rs, capture.rs, decode.rs, hw_{macos,windows,linux}.rs
    └── ui/                            # mod.rs, mixer.rs, video_grid.rs
```

## Building & Testing

```bash
cargo test
cargo build --release
```

Optional pro-audio backends:
```bash
# Windows with ASIO support (Focusrite, Audient, Behringer, etc.)
cargo build --release --features asio

# Linux with JACK support
cargo build --release --features jack
```

Linux system dependencies (Debian/Ubuntu):
```bash
sudo apt-get install -y build-essential pkg-config libasound2-dev libv4l-dev libclang-dev libxkbcommon-dev libwayland-dev libgtk-3-dev libx11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev
```

## Quick Usage

### 1-Click UI Mode (Recommended)
1. **Host**: Open Jam Kyber → **Create Jam Room** → send the automatically copied `JAM2-...` code.
2. **Friends**: Open Jam Kyber → paste the `JAM2-...` code → **Join**.

### CLI Options (Local Testing or Automation)
```bash
# Start directly as host
./target/release/jam-kyber --host --name "Lucas" --instrument "Guitar"

# Join directly using a JAM2-... invite code
./target/release/jam-kyber --join JAM2-XXXX-... --name "Alex" --instrument "Bass"

# Direct P2P connection by IPv4 or IPv6 IP:Port (no room)
./target/release/jam-kyber --port 5001 --peer 127.0.0.1:5000
./target/release/jam-kyber --port 5001 --peer [::1]:5000
```

## Cross-Platform Packaging

- **macOS (`.app` + `.dmg`)**:
  ```bash
  ./scripts/bundle-macos.sh
  ```
- **Windows (portable `.zip` with `Jam Kyber.exe`)**:
  ```powershell
  .\scripts\bundle-windows.ps1
  ```
- **Linux (`.tar.gz` + `.desktop` launcher)**:
  ```bash
  ./scripts/bundle-linux.sh
  ```
- **GitHub Actions Auto-Release**: `.github/workflows/release.yml` builds and publishes all 3 installers (`Jam-Kyber-macOS.dmg`, `Jam-Kyber-Windows-x64.zip`, `Jam-Kyber-Linux-x86_64.tar.gz` + `SHA256SUMS.txt`) to **GitHub Releases** automatically (a rolling `latest` build on every push to `main`, and a versioned release on every `v*` tag).

## Optional External Server (For Short Codes / Strict NAT Without UPnP or IPv6)

If no musician has IPv6 or UPnP enabled on their router, you can optionally deploy the standalone dual-stack Rendezvous/Relay server (`server-deploy/Dockerfile` / `server-deploy/fly.toml`, UDP port `4444`) and enter its address under *Advanced (Direct IP / Custom Server)*:
```bash
docker build -f server-deploy/Dockerfile -t jam-kyber-server .
docker run -p 4444:4444/udp jam-kyber-server
```
