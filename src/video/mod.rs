//! Video World — 640×360 @ 30 fps best-effort H.264 pipeline (`nokhwa` + `openh264`).
//!
//! Strictly isolated from real-time audio: video frames are dropped immediately on saturation
//! and audio NEVER waits for video.

pub mod capture;
pub mod codec;
pub mod decode;
#[cfg(target_os = "linux")]
pub mod hw_linux;
#[cfg(target_os = "macos")]
pub mod hw_macos;
#[cfg(target_os = "windows")]
pub mod hw_windows;

/// Fixed video encode width (640 px).
pub const VIDEO_WIDTH: u32 = 640;

/// Fixed video encode height (360 px).
pub const VIDEO_HEIGHT: u32 = 360;

/// Fixed capture & encode frame rate (30 fps).
pub const VIDEO_FPS: u32 = 30;

/// Keyframe (IDR) interval in frames (every 2 seconds = 60 frames @ 30 fps).
pub const VIDEO_KEYFRAME_INTERVAL: u32 = 60;

/// Target H.264 bitrate in bits per second (500 kbps).
pub const VIDEO_TARGET_BITRATE_BPS: u32 = 500_000;

/// Decoded or captured RGBA8 video frame ready for GPU texture upload in `egui`.
#[derive(Clone, Debug)]
pub struct VideoFrame {
    pub width: usize,
    pub height: usize,
    pub rgba: Vec<u8>,
    pub frame_id: u32,
}

impl VideoFrame {
    pub fn new(width: usize, height: usize, rgba: Vec<u8>, frame_id: u32) -> Self {
        Self {
            width,
            height,
            rgba,
            frame_id,
        }
    }
}

/// Encoded H.264 Annex-B frame produced by `capture.rs` and dispatched to `network/mesh.rs`.
#[derive(Clone, Debug)]
pub struct EncodedVideoFrame {
    pub frame_id: u32,
    pub nal_data: Vec<u8>,
    pub is_keyframe: bool,
}

/// Video input source selectable in the UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VideoSourceKind {
    Off,
    TestPattern,
    Camera { index: u32, name: String },
}

impl VideoSourceKind {
    pub fn label(&self) -> String {
        match self {
            VideoSourceKind::Off => "Off".to_string(),
            VideoSourceKind::TestPattern => "Synthetic Test Pattern (640x360 @ 30fps)".to_string(),
            VideoSourceKind::Camera { index, name } => format!("[{index}] {name}"),
        }
    }
}

/// Resizes an RGBA8 image to `dst_w × dst_h` using fast center-cropped aspect-preserving
/// nearest/bilinear sampling so arbitrary webcam aspect ratios fit 640×360 without distortion.
pub fn resize_rgba_cover(
    src: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    dst: &mut [u8],
) {
    debug_assert_eq!(src.len(), src_w * src_h * 4);
    debug_assert_eq!(dst.len(), dst_w * dst_h * 4);

    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 {
        return;
    }

    if src_w == dst_w && src_h == dst_h {
        dst.copy_from_slice(src);
        return;
    }

    // Center-crop source rectangle to match destination 16:9 aspect ratio.
    let src_aspect = src_w as f32 / src_h as f32;
    let dst_aspect = dst_w as f32 / dst_h as f32;

    let (crop_w, crop_h, offset_x, offset_y) = if src_aspect > dst_aspect {
        let cw = (src_h as f32 * dst_aspect).round().max(1.0) as usize;
        let ox = src_w.saturating_sub(cw) / 2;
        (cw.min(src_w), src_h, ox, 0)
    } else {
        let ch = (src_w as f32 / dst_aspect).round().max(1.0) as usize;
        let oy = src_h.saturating_sub(ch) / 2;
        (src_w, ch.min(src_h), 0, oy)
    };

    for dy in 0..dst_h {
        let sy = (offset_y + (dy * crop_h) / dst_h).min(src_h - 1);
        let src_row = sy * src_w * 4;
        let dst_row = dy * dst_w * 4;
        for dx in 0..dst_w {
            let sx = (offset_x + (dx * crop_w) / dst_w).min(src_w - 1);
            let si = src_row + sx * 4;
            let di = dst_row + dx * 4;
            dst[di] = src[si];
            dst[di + 1] = src[si + 1];
            dst[di + 2] = src[si + 2];
            dst[di + 3] = 255;
        }
    }
}

/// Generates a 640×360 animated studio test pattern (SMPTE-inspired bars + moving tempo bar)
/// for verifying the H.264 encode/decode/network pipeline without requiring physical camera access.
pub fn generate_test_pattern_rgba(frame_id: u32, out: &mut [u8]) {
    let w = VIDEO_WIDTH as usize;
    let h = VIDEO_HEIGHT as usize;
    debug_assert_eq!(out.len(), w * h * 4);

    const BARS: [[u8; 3]; 8] = [
        [230, 230, 230], // White
        [235, 200, 35],  // Amber
        [30, 195, 210],  // Cyan
        [45, 195, 95],   // Emerald
        [195, 55, 185],  // Magenta
        [220, 55, 65],   // Crimson
        [45, 95, 220],   // Cobalt
        [28, 32, 42],    // Studio charcoal
    ];

    let bar_w = w / BARS.len();
    let sweep_x = ((frame_id as usize * 8) % w) as isize;
    let beat_on = (frame_id / 15).is_multiple_of(2);

    for y in 0..h {
        let row = y * w * 4;
        let in_lower_band = y >= (h * 3) / 4;
        for x in 0..w {
            let di = row + x * 4;
            let (mut r, mut g, mut b) = if in_lower_band {
                if beat_on && (20..80).contains(&x) && (h - 70..h - 20).contains(&y) {
                    (50, 230, 120)
                } else {
                    (22, 26, 34)
                }
            } else {
                let c = BARS[(x / bar_w).min(BARS.len() - 1)];
                (c[0], c[1], c[2])
            };

            // Moving vertical sweep marker for visual motion/latency verification.
            if (x as isize - sweep_x).abs() <= 4 {
                r = 255;
                g = 255;
                b = 255;
            }

            out[di] = r;
            out[di + 1] = g;
            out[di + 2] = b;
            out[di + 3] = 255;
        }
    }
}
