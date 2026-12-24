//! Linux hardware video codec hook (VA-API / NVDEC).
//!
//! Currently returns `None` so Linux cleanly uses the guaranteed-zero-B-frame `OpenH264`
//! Constrained Baseline codec out of the box without requiring system `libva-dev` packages at
//! build time, while keeping the unified `H264VideoEncoder` / `H264VideoDecoder` plugin
//! architecture ready for runtime `libva` hardware acceleration.

#![cfg(target_os = "linux")]

use crate::video::codec::{H264VideoDecoder, H264VideoEncoder};

pub fn try_create_hw_encoder(_width: u32, _height: u32) -> Option<Box<dyn H264VideoEncoder>> {
    None
}

pub fn try_create_hw_decoder() -> Option<Box<dyn H264VideoDecoder>> {
    None
}
