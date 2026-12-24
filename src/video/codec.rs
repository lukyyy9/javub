//! Cross-platform H.264 video codec abstraction with automatic GPU/Hardware acceleration
//! and seamless `openh264` software fallback.
//!
//! - **macOS**: Apple VideoToolbox hardware media engine (`VTCompressionSession` /
//!   `VTDecompressionSession`, RealTime mode, 0 B-frames, Constrained Baseline, Annex-B wire format)
//!   with automatic fallback to `openh264`.
//! - **Windows / Linux**: Cross-platform `openh264` (zero B-frames, Constrained Baseline) with
//!   clean platform hooks for hardware MFT / VA-API acceleration.
//!
//! All backends emit and consume standard **H.264 Annex-B** (`00 00 00 01`) bitstreams so
//! macOS, Windows, and Linux musicians interoperate seamlessly in the same Jam Room.

use openh264::OpenH264API;
use openh264::decoder::{Decoder as SwDecoder, DecoderConfig};
use openh264::encoder::{
    BitRate, Complexity, Encoder as SwEncoder, EncoderConfig, FrameRate, IntraFramePeriod, Profile,
    RateControlMode, UsageType,
};
use openh264::formats::{RgbaSliceU8, YUVBuffer, YUVSource};
use tracing::info;

use crate::video::{VIDEO_FPS, VIDEO_KEYFRAME_INTERVAL, VIDEO_TARGET_BITRATE_BPS};

/// Active video codec backend reported in telemetry and UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecBackend {
    VideoToolboxHw,
    MediaFoundationHw,
    VaApiHw,
    OpenH264Sw,
}

impl CodecBackend {
    pub fn label(self) -> &'static str {
        match self {
            CodecBackend::VideoToolboxHw => "VideoToolbox (HW)",
            CodecBackend::MediaFoundationHw => "MediaFoundation (HW)",
            CodecBackend::VaApiHw => "VA-API (HW)",
            CodecBackend::OpenH264Sw => "OpenH264 (CPU)",
        }
    }

    pub fn is_hardware(self) -> bool {
        !matches!(self, CodecBackend::OpenH264Sw)
    }

    pub fn as_u8(self) -> u8 {
        match self {
            CodecBackend::OpenH264Sw => 0,
            CodecBackend::VideoToolboxHw => 1,
            CodecBackend::MediaFoundationHw => 2,
            CodecBackend::VaApiHw => 3,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => CodecBackend::VideoToolboxHw,
            2 => CodecBackend::MediaFoundationHw,
            3 => CodecBackend::VaApiHw,
            _ => CodecBackend::OpenH264Sw,
        }
    }
}

/// Unified H.264 encoder trait outputting standard Annex-B NAL unit byte streams.
pub trait H264VideoEncoder: Send {
    fn backend(&self) -> CodecBackend;

    /// Encodes one tightly packed `width * height * 4` RGBA8 frame into Annex-B H.264 bytes.
    fn encode_rgba(
        &mut self,
        rgba: &[u8],
        width: usize,
        height: usize,
        force_keyframe: bool,
    ) -> Result<Vec<u8>, String>;
}

/// Unified H.264 decoder trait consuming standard Annex-B NAL unit byte streams.
pub trait H264VideoDecoder: Send {
    fn backend(&self) -> CodecBackend;

    /// Decodes one Annex-B H.264 access unit into `(width, height, rgba8)` if a picture is ready.
    fn decode_annex_b(&mut self, annex_b: &[u8])
    -> Result<Option<(usize, usize, Vec<u8>)>, String>;
}

/// Creates the fastest available H.264 encoder for the current OS (GPU HW first, OpenH264 fallback).
pub fn create_best_encoder(width: u32, height: u32) -> Result<Box<dyn H264VideoEncoder>, String> {
    #[cfg(target_os = "macos")]
    {
        match crate::video::hw_macos::VideoToolboxEncoder::new(
            width,
            height,
            VIDEO_FPS,
            VIDEO_TARGET_BITRATE_BPS,
            VIDEO_KEYFRAME_INTERVAL,
        ) {
            Ok(enc) => {
                info!(
                    backend = enc.backend().label(),
                    width, height, "Initialized hardware H.264 encoder"
                );
                return Ok(Box::new(enc));
            }
            Err(e) => {
                tracing::warn!(
                    "VideoToolbox HW encoder unavailable ({e}), falling back to OpenH264 CPU"
                );
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(enc) = crate::video::hw_windows::try_create_hw_encoder(width, height) {
            info!(
                backend = enc.backend().label(),
                width, height, "Initialized hardware H.264 encoder"
            );
            return Ok(enc);
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(enc) = crate::video::hw_linux::try_create_hw_encoder(width, height) {
            info!(
                backend = enc.backend().label(),
                width, height, "Initialized hardware H.264 encoder"
            );
            return Ok(enc);
        }
    }

    let sw = OpenH264Encoder::new(width as usize, height as usize)?;
    info!(
        backend = sw.backend().label(),
        width, height, "Initialized H.264 encoder"
    );
    Ok(Box::new(sw))
}

/// Creates the fastest available H.264 decoder for the current OS (GPU HW first, OpenH264 fallback).
pub fn create_best_decoder() -> Result<Box<dyn H264VideoDecoder>, String> {
    #[cfg(target_os = "macos")]
    {
        let dec = crate::video::hw_macos::VideoToolboxDecoder::new();
        info!(
            backend = dec.backend().label(),
            "Initialized hardware H.264 decoder"
        );
        return Ok(Box::new(dec));
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(dec) = crate::video::hw_windows::try_create_hw_decoder() {
            info!(
                backend = dec.backend().label(),
                "Initialized hardware H.264 decoder"
            );
            return Ok(dec);
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(dec) = crate::video::hw_linux::try_create_hw_decoder() {
            info!(
                backend = dec.backend().label(),
                "Initialized hardware H.264 decoder"
            );
            return Ok(dec);
        }
    }

    #[allow(unreachable_code)]
    {
        let sw = OpenH264Decoder::new()?;
        info!(backend = sw.backend().label(), "Initialized H.264 decoder");
        Ok(Box::new(sw))
    }
}

/// Software OpenH264 Constrained Baseline encoder (0 B-frames, universal fallback).
pub struct OpenH264Encoder {
    encoder: SwEncoder,
    yuv: YUVBuffer,
}

impl OpenH264Encoder {
    pub fn new(width: usize, height: usize) -> Result<Self, String> {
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

        let encoder =
            SwEncoder::with_api_config(api, config).map_err(|e| format!("OpenH264 init: {e}"))?;
        Ok(Self {
            encoder,
            yuv: YUVBuffer::new(width, height),
        })
    }
}

impl H264VideoEncoder for OpenH264Encoder {
    fn backend(&self) -> CodecBackend {
        CodecBackend::OpenH264Sw
    }

    fn encode_rgba(
        &mut self,
        rgba: &[u8],
        width: usize,
        height: usize,
        force_keyframe: bool,
    ) -> Result<Vec<u8>, String> {
        if self.yuv.dimensions() != (width, height) {
            self.yuv = YUVBuffer::new(width, height);
        }
        self.yuv.read_rgba8(RgbaSliceU8::new(rgba, (width, height)));
        if force_keyframe {
            self.encoder.force_intra_frame();
        }
        let bs = self
            .encoder
            .encode(&self.yuv)
            .map_err(|e| format!("OpenH264 encode: {e}"))?;
        Ok(bs.to_vec())
    }
}

/// Software OpenH264 decoder (universal fallback).
pub struct OpenH264Decoder {
    decoder: SwDecoder,
    rgba_scratch: Vec<u8>,
}

impl OpenH264Decoder {
    pub fn new() -> Result<Self, String> {
        let api = OpenH264API::from_source();
        let cfg = DecoderConfig::new().debug(false);
        let decoder =
            SwDecoder::with_api_config(api, cfg).map_err(|e| format!("OpenH264 dec init: {e}"))?;
        Ok(Self {
            decoder,
            rgba_scratch: Vec::new(),
        })
    }
}

impl H264VideoDecoder for OpenH264Decoder {
    fn backend(&self) -> CodecBackend {
        CodecBackend::OpenH264Sw
    }

    fn decode_annex_b(
        &mut self,
        annex_b: &[u8],
    ) -> Result<Option<(usize, usize, Vec<u8>)>, String> {
        if annex_b.is_empty() {
            return Ok(None);
        }
        match self.decoder.decode(annex_b) {
            Ok(Some(yuv)) => {
                let (w, h) = yuv.dimensions();
                let needed = w * h * 4;
                if self.rgba_scratch.len() != needed {
                    self.rgba_scratch.resize(needed, 255);
                }
                yuv.write_rgba8(&mut self.rgba_scratch);
                Ok(Some((w, h, self.rgba_scratch.clone())))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(format!("OpenH264 decode: {e}")),
        }
    }
}

/// Splits an Annex-B H.264 byte stream (`00 00 01` or `00 00 00 01` start codes) into raw NAL unit slices
/// without the start codes.
pub fn split_annex_b_nals(data: &[u8]) -> Vec<&[u8]> {
    let mut nals = Vec::new();
    let len = data.len();
    let mut i = 0usize;
    let mut nal_start: Option<usize> = None;

    while i < len {
        let sc_len = if i + 3 < len
            && data[i] == 0
            && data[i + 1] == 0
            && data[i + 2] == 0
            && data[i + 3] == 1
        {
            4
        } else if i + 2 < len && data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            3
        } else {
            0
        };

        if sc_len > 0 {
            if let Some(start) = nal_start
                && start < i
            {
                nals.push(&data[start..i]);
            }
            i += sc_len;
            nal_start = Some(i);
        } else {
            i += 1;
        }
    }

    if let Some(start) = nal_start
        && start < len
    {
        nals.push(&data[start..len]);
    }
    nals
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::video::{VIDEO_HEIGHT, VIDEO_WIDTH, generate_test_pattern_rgba};

    #[test]
    fn split_annex_b_handles_3_and_4_byte_start_codes() {
        let stream = [
            0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1E, // SPS (4-byte start code)
            0, 0, 1, 0x68, 0xCE, 0x3C, // PPS (3-byte start code)
            0, 0, 0, 1, 0x65, 0x88, 0x84, // IDR slice
        ];
        let nals = split_annex_b_nals(&stream);
        assert_eq!(nals.len(), 3);
        assert_eq!(nals[0], &[0x67, 0x42, 0x00, 0x1E]);
        assert_eq!(nals[1], &[0x68, 0xCE, 0x3C]);
        assert_eq!(nals[2], &[0x65, 0x88, 0x84]);
    }

    #[test]
    fn best_encoder_and_decoder_roundtrip_and_cross_interop_with_openh264() {
        let w = VIDEO_WIDTH as usize;
        let h = VIDEO_HEIGHT as usize;
        let mut rgba = vec![255u8; w * h * 4];

        // 1. Best (HW on macOS when available, OpenH264 fallback on VMs/sandboxes/Win/Linux)
        let mut best_enc = create_best_encoder(VIDEO_WIDTH, VIDEO_HEIGHT).expect("best encoder");
        let mut best_dec = create_best_decoder().expect("best decoder");
        #[cfg(target_os = "macos")]
        {
            assert!(matches!(
                best_enc.backend(),
                CodecBackend::VideoToolboxHw | CodecBackend::OpenH264Sw
            ));
            assert!(matches!(
                best_dec.backend(),
                CodecBackend::VideoToolboxHw | CodecBackend::OpenH264Sw
            ));
        }

        // 2. Cross-interop: Best Encoder -> OpenH264 SW Decoder (macOS -> Windows/Linux!)
        let mut sw_dec = OpenH264Decoder::new().expect("sw decoder");
        // 3. Cross-interop: OpenH264 SW Encoder -> Best Decoder (Windows/Linux -> macOS!)
        let mut sw_enc = OpenH264Encoder::new(w, h).expect("sw encoder");
        let mut best_dec_from_sw = create_best_decoder().expect("best decoder 2");

        let mut best_to_best = 0usize;
        let mut best_to_sw = 0usize;
        let mut sw_to_best = 0usize;

        for fid in 0..5u32 {
            generate_test_pattern_rgba(fid, &mut rgba);
            let force_idr = fid == 0;

            let best_nal = best_enc
                .encode_rgba(&rgba, w, h, force_idr)
                .expect("best encode");
            assert!(!best_nal.is_empty());

            if let Some((dw, dh, out)) = best_dec.decode_annex_b(&best_nal).expect("best decode") {
                assert_eq!((dw, dh), (w, h));
                assert_eq!(out.len(), w * h * 4);
                best_to_best += 1;
            }
            if let Some((dw, dh, out)) = sw_dec.decode_annex_b(&best_nal).expect("sw decode") {
                assert_eq!((dw, dh), (w, h));
                assert_eq!(out.len(), w * h * 4);
                best_to_sw += 1;
            }

            let sw_nal = sw_enc
                .encode_rgba(&rgba, w, h, force_idr)
                .expect("sw encode");
            if let Some((dw, dh, out)) = best_dec_from_sw
                .decode_annex_b(&sw_nal)
                .expect("best decode from sw")
            {
                assert_eq!((dw, dh), (w, h));
                assert_eq!(out.len(), w * h * 4);
                sw_to_best += 1;
            }
        }

        assert!(best_to_best >= 4, "best->best decoded {best_to_best}");
        assert!(best_to_sw >= 4, "best->sw decoded {best_to_sw}");
        assert!(sw_to_best >= 4, "sw->best decoded {sw_to_best}");
    }
}
