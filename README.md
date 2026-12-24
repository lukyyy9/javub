# Jam Kyber

Application desktop native cross-platform (**macOS, Windows, Linux**) en Rust permettant à **2 à 4 musiciens** de jouer ensemble en P2P Full Mesh avec audio PCM ultra-basse latence (< 15 ms hors réseau) et vidéo *best-effort* 640×360 @ 30 fps.

## Expérience Musicien (Zéro Docker, Zéro Terminal)

- **Hébergement 1-clic dans l'UI (`Create Jam Room`)** : l'hôte clique simplement sur **Create Jam Room** — aucun serveur externe, aucun Docker, aucune commande. L'application démarre son serveur Rendezvous/Relay embarqué, ouvre automatiquement les ports UDP sur le routeur via **UPnP (`igd-next`)**, découvre son IP publique (**STUN** + UPnP) et copie un code d'invitation autonome **`JAM-XXXX-XXXX-XXXX-XXXX-XXXX`**.
- **Connexion 1-clic pour les amis (`Join`)** : les amis collent le code `JAM-...` dans l'UI. L'application teste simultanément le LAN (Wi-Fi/Ethernet local) et l'IP publique Internet, perce les NAT en **P2P Full Mesh** direct sur **Kyber QUIC (`kynet`)**, et bascule automatiquement sur le relais UDP chiffré (TLS 1.3 de bout en bout) de l'hôte si un ami est derrière un NAT strict.
- **Soundcheck rapide & alertes matérielles** : vérification micro temps réel, bouton **Test Headphones** (accord doux 100 % RT-safe), détection automatique des casques Bluetooth (`AirPods`, `BlueZ`, `Hands-Free`, etc.) et haut-parleurs intégrés (macOS/Windows/Linux), et sauvegarde automatique des préférences (`config.json`).
- **Auto-Jitter par défaut** : préréglages `Tight` / `Auto` / `Safe` (adaptation automatique aux underruns sans clic) + bouton **Tech Stats** optionnel pour afficher `RTT`, `Loss %`, `UR`, `OR`, le réglage manuel en frames et le backend codec actif.

## Architecture (4 Mondes Isolés)

1. **Monde Audio Temps Réel (`src/audio/`)** — `cpal` (48 kHz / 64 samples / `i16` mono : CoreAudio / WASAPI / ASIO / ALSA / JACK) + ring buffers lock-free `rtrb`. Zéro allocation mémoire, zéro `Mutex`/`RwLock`, zéro I/O, zéro log dans les callbacks RT. Soft-clipper `tanh()`. Monitoring local matériel par défaut.
2. **Monde Réseau (`src/network/`)** — `tokio` (`rt-multi-thread`) + Kyber SDK (`kynet` / `quinn`) sur un socket UDP multiplexé (`MuxUdpSocket`) :
   - **QUIC Datagrams** : paquets audio PCM 140 octets Little-Endian
   - **QUIC Unidirectional Streams** : trames vidéo H.264 isolées
   - **QUIC Bidirectional Stream** : échange `PeerHello` (nom du musicien + instrument)
   - **Invite Codes + Auto-UPnP + STUN (`invite.rs`, `signaling.rs`)** : hébergement embarqué sans serveur tiers + relais UDP zero-copy chiffré de bout en bout
3. **Monde Vidéo (`src/video/`)** — `nokhwa` (`AVFoundation` / `MSMF` / `V4L2`, 640×360 @ 30 fps ou mire de test) + abstraction codec H.264 Annex-B (`codec.rs`) :
   - **macOS** : accélération matérielle native **Apple VideoToolbox** (`hw_macos.rs` — RealTime, 0 B-frames, Constrained Baseline, 500 kbps, IDR toutes les 60 frames) avec repli automatique sur `openh264`
   - **Windows & Linux** : `openh264` (0 B-frames, Constrained Baseline, 100 % interopérable avec macOS) + hooks natifs prêts dans `hw_windows.rs` / `hw_linux.rs`
   - Canaux bornés de taille 2 (abandon immédiat en cas de congestion, jamais de file d'attente)
4. **Monde UI (`src/ui/`)** — `eframe` + `egui` backend GPU **`wgpu`** (Metal / DirectX 12 / Vulkan) à 60 Hz : écran **Lobby + Soundcheck** et écran **Jam Studio** (grille vidéo GPU non bloquante `try_lock()`, console de mixage, raccourci `M` pour mute).

## Arborescence

```text
javub/
├── Cargo.toml
├── .github/workflows/release.yml      # Build & auto-release CI (macOS / Windows / Linux)
├── scripts/
│   ├── bundle-macos.sh                # Package dist/Jam Kyber.app + dist/Jam-Kyber-macOS.dmg
│   ├── bundle-windows.ps1             # Package dist/Jam-Kyber-Windows-x64.zip
│   └── bundle-linux.sh                # Package dist/Jam-Kyber-Linux-x86_64.tar.gz + .desktop
├── server-deploy/                     # Optionnel : déploiement Docker / Fly.io du serveur autonome
└── src/
    ├── main.rs / lib.rs / config.rs / state.rs / protocol.rs
    ├── bin/jam-kyber-server.rs        # Optionnel : serveur Rendezvous/Relay autonome
    ├── audio/                         # mod.rs, input.rs, output.rs, jitter.rs
    ├── network/                       # mod.rs, mesh.rs, mux_socket.rs, signaling.rs, invite.rs
    ├── video/                         # mod.rs, codec.rs, capture.rs, decode.rs, hw_{macos,windows,linux}.rs
    └── ui/                            # mod.rs, mixer.rs, video_grid.rs
```

## Compilation & Tests

```bash
cargo test
cargo build --release
```

Options audio avancées :
```bash
# Windows avec support ASIO (Focusrite, Audient, Behringer, etc.)
cargo build --release --features asio

# Linux avec support JACK
cargo build --release --features jack
```

Prérequis système Linux (Debian/Ubuntu) :
```bash
sudo apt-get install -y build-essential pkg-config libasound2-dev libv4l-dev libclang-dev libxkbcommon-dev libwayland-dev libgtk-3-dev
```

## Utilisation Rapide

### Mode 1-clic dans l'UI (Recommandé)
1. **Hôte** : ouvrir Jam Kyber → **Create Jam Room** → envoyer le code `JAM-...` copié automatiquement.
2. **Amis** : ouvrir Jam Kyber → coller le code `JAM-...` → **Join**.

### Options CLI (tests locaux ou automatisation)
```bash
# Démarrer directement en hôte
./target/release/jam-kyber --host --name "Lucas" --instrument "Guitar"

# Rejoindre directement via un code d'invitation JAM-...
./target/release/jam-kyber --join JAM-XXXX-XXXX-XXXX-XXXX-XXXX --name "Alex" --instrument "Bass"

# Connexion directe P2P par IP:Port (sans salle)
./target/release/jam-kyber --port 5001 --peer 127.0.0.1:5000
```

## Packaging Multi-Plateforme

- **macOS (`.app` + `.dmg`)** :
  ```bash
  ./scripts/bundle-macos.sh
  ```
- **Windows (`.zip` portable avec `Jam Kyber.exe`)** :
  ```powershell
  .\scripts\bundle-windows.ps1
  ```
- **Linux (`.tar.gz` + lanceur `.desktop`)** :
  ```bash
  ./scripts/bundle-linux.sh
  ```
- **CI GitHub Actions (Auto-Release)** : `.github/workflows/release.yml` compile et publie automatiquement les 3 installeurs (`Jam-Kyber-macOS.dmg`, `Jam-Kyber-Windows-x64.zip`, `Jam-Kyber-Linux-x86_64.tar.gz` + `SHA256SUMS.txt`) dans l'onglet **Releases** de GitHub (build `latest` sur chaque push sur `main`, et release versionnée sur chaque tag `v*`).

## Serveur Externe Optionnel (Pour Codes Courts / NAT Strict Sans UPnP)

Si aucun musicien n'a UPnP activé sur son routeur, vous pouvez optionnellement déployer le serveur autonome (`server-deploy/Dockerfile` / `server-deploy/fly.toml`, port UDP `4444`) et renseigner son adresse dans *Advanced (Direct IP / Custom Server)* :
```bash
docker build -f server-deploy/Dockerfile -t jam-kyber-server .
docker run -p 4444:4444/udp jam-kyber-server
```
