//! Dedicated CPU/HW Video Capture & H.264 Encoding thread (`video_tx`).
//!
//! Pipeline:
//! `nokhwa` webcam capture (640×360 @ 30 fps) OR synthetic test pattern
//!   -> RGBA8 preview to `local_video_slot` (or decoded loopback when testing codec locally)
//!   -> `H264VideoEncoder` (Apple VideoToolbox HW on macOS, automatic OpenH264 fallback on
//!      Windows/Linux — Constrained Baseline, 0 B-frames, 500 kbps, IDR every 60 frames)
//!   -> `tokio::sync::mpsc::Sender<EncodedVideoFrame>::try_send(...)` (bounded capacity 2: drops
//!      frame immediately if network saturates, never queues).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nokhwa::Camera;
use nokhwa::pixel_format::RgbAFormat;
use nokhwa::utils::{
    ApiBackend, CameraFormat, CameraIndex, FrameFormat, RequestedFormat, RequestedFormatType,
    Resolution,
};
use openh264::OpenH264API;
use openh264::encoder::{
    BitRate, Complexity, Encoder, EncoderConfig, FrameRate, IntraFramePeriod, Profile,
    RateControlMode, UsageType,
};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::state::AppSharedState;
use crate::video::codec::{create_best_decoder, create_best_encoder};
use crate::video::{
    EncodedVideoFrame, VIDEO_FPS, VIDEO_HEIGHT, VIDEO_KEYFRAME_INTERVAL, VIDEO_TARGET_BITRATE_BPS,
    VIDEO_WIDTH, VideoFrame, VideoSourceKind, generate_test_pattern_rgba, resize_rgba_cover,
};

/// Enumerates available webcams using `nokhwa` native backend (`AVFoundation` / `MSMF` / `V4L2`).
pub fn list_cameras() -> Vec<VideoSourceKind> {
    let mut sources = vec![VideoSourceKind::Off, VideoSourceKind::TestPattern];
    if let Ok(cameras) = nokhwa::query(ApiBackend::Auto) {
        for cam in cameras {
            let idx = match cam.index() {
                CameraIndex::Index(i) => *i,
                CameraIndex::String(_) => 0,
            };
            sources.push(VideoSourceKind::Camera {
                index: idx,
                name: cam.human_name(),
            });
        }
    }
    sources
}

/// Creates a pre-configured zero-B-frame Constrained Baseline OpenH264 encoder (kept public for
/// software codec tests & direct integration tests).
pub fn create_h264_encoder() -> Result<Encoder, openh264::Error> {
    let api = OpenH264API::from_source();
    let config = EncoderConfig::new()
        .bitrate(BitRate::from_bps(VIDEO_TARGET_BITRATE_BPS))
        .max_frame_rate(FrameRate::from_hz(VIDEO_FPS as f32))
        .usage_type(UsageType::CameraVideoRealTime)
        .rate_control_mode(RateControlMode::Bitrate)
        .profile(Profile::Baseline)
        .complexity(Complexity::Low)
        .intra_frame_period(IntraFramePeriod::from_num_frames(VIDEO_KEYFRAME_INTERVAL))
        .skip_frames(true)
        .debug(false);

    Encoder::with_api_config(api, config)
}

/// Manages the dedicated OS thread for webcam capture + H.264 encoding (HW or OpenH264).
pub struct VideoCaptureHandle {
    stop_flag: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
    pub active_source: VideoSourceKind,
}

impl VideoCaptureHandle {
    pub fn start(
        source: VideoSourceKind,
        state: Arc<AppSharedState>,
        video_tx: mpsc::Sender<EncodedVideoFrame>,
    ) -> Self {
        let stop_flag = Arc::new(AtomicBool::new(false));
        if source == VideoSourceKind::Off {
            if let Ok(mut guard) = state.local_video_slot.lock() {
                *guard = None;
            }
            state.local_video_fps_x10.store(0, Ordering::Relaxed);
            state.local_video_bitrate_kbps.store(0, Ordering::Relaxed);
            return Self {
                stop_flag,
                join: None,
                active_source: source,
            };
        }

        let stop_clone = stop_flag.clone();
        let source_clone = source.clone();

        let join = std::thread::Builder::new()
            .name("video_tx".to_string())
            .spawn(move || {
                run_capture_loop(source_clone, state, video_tx, stop_clone);
            })
            .ok();

        Self {
            stop_flag,
            join,
            active_source: source,
        }
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        self.active_source = VideoSourceKind::Off;
    }
}

impl Drop for VideoCaptureHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn open_nokhwa_camera(index: u32) -> Result<Camera, nokhwa::NokhwaError> {
    let target_fmt = CameraFormat::new(
        Resolution::new(VIDEO_WIDTH, VIDEO_HEIGHT),
        FrameFormat::MJPEG,
        VIDEO_FPS,
    );
    let requested = RequestedFormat::new::<RgbAFormat>(RequestedFormatType::Closest(target_fmt));
    match Camera::new(CameraIndex::Index(index), requested) {
        Ok(mut cam) => {
            cam.open_stream()?;
            Ok(cam)
        }
        Err(_) => {
            let fallback =
                RequestedFormat::new::<RgbAFormat>(RequestedFormatType::AbsoluteHighestFrameRate);
            let mut cam = Camera::new(CameraIndex::Index(index), fallback)?;
            cam.open_stream()?;
            Ok(cam)
        }
    }
}

fn run_capture_loop(
    source: VideoSourceKind,
    state: Arc<AppSharedState>,
    video_tx: mpsc::Sender<EncodedVideoFrame>,
    stop_flag: Arc<AtomicBool>,
) {
    let mut encoder = match create_best_encoder(VIDEO_WIDTH, VIDEO_HEIGHT) {
        Ok(enc) => enc,
        Err(e) => {
            warn!("Failed to initialize H.264 encoder: {e}");
            state.set_status(format!("Video encoder error: {e}"));
            return;
        }
    };

    state.set_local_video_codec(encoder.backend());

    // Optional local H.264 decoder for local encode->decode codec loopback verification.
    let mut loopback_decoder = create_best_decoder().ok();

    let mut camera: Option<Camera> = match &source {
        VideoSourceKind::Camera { index, name } => match open_nokhwa_camera(*index) {
            Ok(cam) => {
                info!(
                    index,
                    name,
                    actual_res = ?cam.resolution(),
                    actual_fps = cam.frame_rate(),
                    codec = encoder.backend().label(),
                    "Webcam stream opened"
                );
                Some(cam)
            }
            Err(e) => {
                warn!(index, name, "Failed to open webcam: {e}");
                state.set_status(format!("Webcam error ({name}): {e}"));
                return;
            }
        },
        VideoSourceKind::TestPattern => {
            info!(
                codec = encoder.backend().label(),
                "Started synthetic 640x360 @ 30fps test pattern video source"
            );
            None
        }
        VideoSourceKind::Off => return,
    };

    let dst_w = VIDEO_WIDTH as usize;
    let dst_h = VIDEO_HEIGHT as usize;
    let mut rgba_640x360 = vec![255u8; dst_w * dst_h * 4];

    let frame_period = Duration::from_secs_f64(1.0 / VIDEO_FPS as f64);
    let mut frame_id: u32 = 0;

    let mut stat_window_start = Instant::now();
    let mut stat_frames: u32 = 0;
    let mut stat_bytes: usize = 0;

    while !stop_flag.load(Ordering::Relaxed) {
        let tick_start = Instant::now();

        // 1. Capture frame into `rgba_640x360`.
        if let Some(cam) = camera.as_mut() {
            match cam.frame() {
                Ok(buf) => {
                    let res = buf.resolution();
                    let src_w = res.width() as usize;
                    let src_h = res.height() as usize;
                    match buf.decode_image::<RgbAFormat>() {
                        Ok(img) => {
                            let raw = img.as_raw();
                            if raw.len() == src_w * src_h * 4 {
                                resize_rgba_cover(
                                    raw,
                                    src_w,
                                    src_h,
                                    dst_w,
                                    dst_h,
                                    &mut rgba_640x360,
                                );
                            }
                        }
                        Err(e) => {
                            debug!("Failed to decode camera frame: {e}");
                            continue;
                        }
                    }
                }
                Err(e) => {
                    debug!("Webcam capture error: {e}");
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
            }
        } else {
            generate_test_pattern_rgba(frame_id, &mut rgba_640x360);
        }

        // 2. Enforce periodic IDR keyframe every 60 frames (2 seconds).
        let is_keyframe = frame_id.is_multiple_of(VIDEO_KEYFRAME_INTERVAL);

        // 3. Encode H.264 Annex-B bitstream (Hardware VideoToolbox on macOS, OpenH264 fallback).
        let mut preview_rgba: Option<Vec<u8>> = None;
        match encoder.encode_rgba(&rgba_640x360, dst_w, dst_h, is_keyframe) {
            Ok(nal_data) => {
                if !nal_data.is_empty() {
                    stat_bytes += nal_data.len();

                    if state.local_video_codec_loopback.load(Ordering::Relaxed)
                        && let Some(dec) = loopback_decoder.as_mut()
                        && let Ok(Some((dw, dh, decoded))) = dec.decode_annex_b(&nal_data)
                        && dw == dst_w
                        && dh == dst_h
                    {
                        preview_rgba = Some(decoded);
                    }

                    // Non-blocking send to network (`capacity = 2`: drops immediately on saturation).
                    let _ = video_tx.try_send(EncodedVideoFrame {
                        frame_id,
                        nal_data,
                        is_keyframe,
                    });
                }
            }
            Err(e) => {
                debug!(frame_id, "H.264 encode error: {e}");
            }
        }

        // 4. Publish local preview frame to UI slot.
        let local_frame = VideoFrame::new(
            dst_w,
            dst_h,
            preview_rgba.unwrap_or_else(|| rgba_640x360.clone()),
            frame_id,
        );
        if let Ok(mut guard) = state.local_video_slot.lock() {
            *guard = Some(local_frame);
        }

        frame_id = frame_id.wrapping_add(1);
        stat_frames += 1;

        let elapsed_stat = stat_window_start.elapsed();
        if elapsed_stat >= Duration::from_secs(1) {
            let secs = elapsed_stat.as_secs_f32().max(0.001);
            let fps_x10 = ((stat_frames as f32 / secs) * 10.0).round() as u32;
            let kbps = ((stat_bytes as f32 * 8.0 / 1000.0) / secs).round() as u32;
            state.local_video_fps_x10.store(fps_x10, Ordering::Relaxed);
            state
                .local_video_bitrate_kbps
                .store(kbps, Ordering::Relaxed);
            stat_window_start = Instant::now();
            stat_frames = 0;
            stat_bytes = 0;
        }

        let work_time = tick_start.elapsed();
        if work_time < frame_period {
            std::thread::sleep(frame_period - work_time);
        }
    }

    if let Some(mut cam) = camera {
        let _ = cam.stop_stream();
    }
    state.local_video_fps_x10.store(0, Ordering::Relaxed);
    state.local_video_bitrate_kbps.store(0, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use openh264::decoder::{Decoder, DecoderConfig};
    use openh264::formats::{RgbaSliceU8, YUVBuffer, YUVSource};

    #[test]
    fn openh264_encode_decode_roundtrip_640x360() {
        let mut encoder = create_h264_encoder().expect("create encoder");
        let mut decoder = Decoder::with_api_config(
            OpenH264API::from_source(),
            DecoderConfig::new().debug(false),
        )
        .expect("create decoder");

        let w = VIDEO_WIDTH as usize;
        let h = VIDEO_HEIGHT as usize;
        let mut rgba = vec![255u8; w * h * 4];
        let mut yuv = YUVBuffer::new(w, h);
        let mut decoded_rgba = vec![0u8; w * h * 4];

        let mut decoded_count = 0usize;
        for frame_id in 0..5u32 {
            generate_test_pattern_rgba(frame_id, &mut rgba);
            yuv.read_rgba8(RgbaSliceU8::new(&rgba, (w, h)));
            if frame_id == 0 {
                encoder.force_intra_frame();
            }
            let bs = encoder.encode(&yuv).expect("encode frame");
            let nal = bs.to_vec();
            assert!(!nal.is_empty(), "encoded Annex-B NAL should be non-empty");

            if let Some(decoded) = decoder.decode(&nal).expect("decode frame") {
                assert_eq!(decoded.dimensions(), (w, h));
                decoded.write_rgba8(&mut decoded_rgba);
                decoded_count += 1;
            }
        }
        assert!(
            decoded_count >= 4,
            "expected at least 4 decoded 640x360 frames, got {decoded_count}"
        );
    }
}
