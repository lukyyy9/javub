# Jam Kyber

A cross-platform desktop app (**macOS, Windows, Linux**) for **2 to 8 musicians** to jam together in real time with ultra-low-latency uncompressed PCM audio (< 15 ms excluding network) and 640×360 @ 30 fps video.

## Download

Grab the latest installer from **GitHub Releases**:

- **macOS (Apple Silicon):** `Jam-Kyber-macOS.dmg` — open and drag **Jam Kyber.app** to Applications.
- **Windows (x64):** `Jam-Kyber-Windows-x64.zip` — extract and run **Jam Kyber.exe** (includes native ASIO support with automatic WASAPI fallback).
- **Linux (x86_64):** `Jam-Kyber-Linux-x86_64.tar.gz` — extract and run `./jam-kyber`.

## Quick Start

1. **Soundcheck:** Pick your audio interface / mic and wired headphones, test your input level, and click **Test Headphones**. (Turn on *Direct Monitor* on your audio interface to hear yourself with zero latency.)
2. **Host a room:** Click **Create Jam Room**. Your invite code (`JAM2-...`) is copied to your clipboard automatically — send it to your bandmates.
3. **Join a room:** Paste the `JAM2-...` code and click **Join**.

## Highlights

- **Direct P2P Full Mesh:** Built on Kyber QUIC (`kynet` / `quinn`) with dual-stack IPv4 + IPv6, automatic router UPnP port forwarding, and automatic encrypted UDP relay fallback through the host when a peer is behind a strict NAT.
- **Mutually Authenticated End-to-End Encryption:** Every peer presents a TLS 1.3 certificate, pins peer fingerprints, and verifies a channel-bound HMAC-SHA256 using the 64-bit room secret inside the invite code.
- **Isolated Audio & Video Transport:** 140-byte uncompressed PCM audio datagrams (48 kHz / 64 samples) run on a dedicated QUIC connection with a tight send buffer, separated from the `kymux-video` QUIC connection so video packet loss never stalls audio.
- **Adaptive Jitter & Clock-Drift Compensation:** `Tight` / `Auto` / `Safe` presets with an RT-safe 4-point Catmull-Rom resampler that tracks sound-card crystal drift smoothly without clicks.
- **Hardware-Accelerated Video:** Apple VideoToolbox H.264 on macOS with cross-platform `openh264` interop on Windows and Linux.

## Architecture

Jam Kyber separates work into four isolated layers:

1. **Real-Time Audio (`src/audio/`)** — `cpal` (CoreAudio / ASIO / WASAPI / ALSA / JACK) + lock-free `rtrb` ring buffers, `DriftCompensatedJitter` adaptive resampler, and `tanh()` soft-clipping. Zero allocations, locks, I/O, or logging in audio callbacks.
2. **Network (`src/network/`)** — Multi-threaded `tokio` + Kyber QUIC (`kynet` / `quinn`) on a single dual-stack multiplexed UDP socket (`MuxUdpSocket`), non-blocking per-peer audio fanout, separate `kymux` (audio/control) and `kymux-video` (video) QUIC connections, and embedded Rendezvous/Relay hosting.
3. **Video (`src/video/`)** — `nokhwa` capture (`AVFoundation` / `MSMF` / `V4L2`) + Annex-B H.264 codec abstraction (`VideoToolbox` on macOS, `openh264` on Windows/Linux) over capacity-2 drop-newest channels.
4. **UI (`src/ui/`)** — `eframe` / `egui` on `wgpu` (Metal / DirectX 12 / Vulkan) with a Lobby + Soundcheck view, responsive 1–8 musician GPU video grid (`try_lock()`), per-musician mixer console, `M` mute shortcut, and optional **Tech Stats**.

## Building from Source

```bash
cargo test
cargo build --release
```

Platform-specific options:
```bash
# Windows with ASIO support (Focusrite, Audient, Behringer, etc.)
cargo build --release --features asio

# Linux with JACK support
cargo build --release --features jack
```

Linux build dependencies (Debian/Ubuntu):
```bash
sudo apt-get install -y build-essential pkg-config libasound2-dev libv4l-dev libclang-dev libxkbcommon-dev libwayland-dev libgtk-3-dev libx11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev
```

### Packaging

- **macOS (`.app` + `.dmg`):** `./scripts/bundle-macos.sh`
- **Windows (`.zip` with ASIO):** `.\scripts\bundle-windows.ps1`
- **Linux (`.tar.gz` + `.desktop`):** `./scripts/bundle-linux.sh`

GitHub Actions ([.github/workflows/release.yml](.github/workflows/release.yml)) automatically builds and publishes all three installers to **GitHub Releases** on every push to `main` (`latest`) and on `v*` tags.

### CLI Flags (Optional)

```bash
# Start directly as host
./target/release/jam-kyber --host --name "Lucas" --instrument "Guitar"

# Join directly using an invite code
./target/release/jam-kyber --join JAM2-XXXX-... --name "Alex" --instrument "Bass"

# Direct P2P connection by IPv4 or IPv6 address
./target/release/jam-kyber --port 5001 --peer 127.0.0.1:5000
./target/release/jam-kyber --port 5001 --peer [::1]:5000
```
