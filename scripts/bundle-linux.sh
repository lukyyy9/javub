#!/usr/bin/env bash
set -euo pipefail

# Packages Jam Kyber into a Linux tarball with a `.desktop` launcher (`dist/Jam-Kyber-Linux-x86_64.tar.gz`).
# System prerequisites on Debian/Ubuntu:
#   sudo apt-get install -y build-essential pkg-config libasound2-dev libv4l-dev libclang-dev libxkbcommon-dev libwayland-dev

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${PROJECT_DIR}/dist"
ARCH="$(uname -m)"
STAGE_NAME="Jam-Kyber-Linux-${ARCH}"
STAGE_DIR="${DIST_DIR}/${STAGE_NAME}"
TARBALL="${DIST_DIR}/${STAGE_NAME}.tar.gz"

cd "${PROJECT_DIR}"

if [ "${SKIP_BUILD:-0}" != "1" ]; then
    echo "==> Building optimized Linux release binary..."
    cargo build --release --bin jam-kyber
fi

echo "==> Staging ${STAGE_DIR}..."
rm -rf "${STAGE_DIR}" "${TARBALL}"
mkdir -p "${STAGE_DIR}"

cp "${PROJECT_DIR}/target/release/jam-kyber" "${STAGE_DIR}/jam-kyber"
chmod +x "${STAGE_DIR}/jam-kyber"
cp "${PROJECT_DIR}/README.md" "${STAGE_DIR}/README.md"

cat > "${STAGE_DIR}/jam-kyber.desktop" << 'EOF'
[Desktop Entry]
Type=Application
Name=Jam Kyber
Comment=Ultra-low-latency P2P Audio/Video Jam Studio
Exec=jam-kyber
Categories=AudioVideo;Audio;Music;
Terminal=false
EOF

echo "==> Creating ${TARBALL}..."
tar -C "${DIST_DIR}" -czf "${TARBALL}" "${STAGE_NAME}"

echo "==> Done!"
echo "    Tarball: ${TARBALL}"
