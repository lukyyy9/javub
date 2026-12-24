//! Windows hardware video codec hook (Media Foundation MFT / DXVA).
//!
//! Currently returns `None` so Windows cleanly uses the guaranteed-zero-B-frame `OpenH264`
//! Constrained Baseline codec out of the box without risking driver-specific MFT buffering
//! or COM crashes, while keeping the unified `H264VideoEncoder` / `H264VideoDecoder` plugin
//! architecture ready for native Media Foundation hardware transforms.

#![cfg(target_os = "windows")]

use crate::video::codec::{H264VideoDecoder, H264VideoEncoder};

pub fn try_create_hw_encoder(_width: u32, _height: u32) -> Option<Box<dyn H264VideoEncoder>> {
    None
}

pub fn try_create_hw_decoder() -> Option<Box<dyn H264VideoDecoder>> {
    None
}
