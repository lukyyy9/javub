//! Per-peer dedicated H.264 decoder thread (`video_rx`).
//!
//! Receives Annex-B H.264 NAL frames over a bounded channel (capacity 2), decodes via the best
//! available platform decoder (Apple VideoToolbox HW on macOS with automatic OpenH264 fallback;
//! OpenH264 on Windows/Linux), and writes RGBA8 into the peer's non-blocking `VideoFrameSlot`
//! read by the UI via `try_lock()`.

use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread::JoinHandle;

use tracing::{debug, warn};

use crate::state::VideoFrameSlot;
use crate::video::VideoFrame;
use crate::video::codec::create_best_decoder;

/// Bounded per-peer decoder queue size (drop on overflow — never build backlog).
const DECODER_QUEUE_CAPACITY: usize = 2;

/// Handle to a peer's dedicated video decoder thread.
/// Automatically signals the worker thread to exit when dropped without blocking async callers.
pub struct VideoDecoderHandle {
    tx: Option<SyncSender<(u32, Vec<u8>)>>,
    _join: Option<JoinHandle<()>>,
}

impl VideoDecoderHandle {
    pub fn spawn(peer_id: u16, video_slot: VideoFrameSlot) -> Self {
        let (tx, rx) = sync_channel::<(u32, Vec<u8>)>(DECODER_QUEUE_CAPACITY);
        let thread_name = format!("video_rx_{peer_id}");

        let join = std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                let mut decoder = match create_best_decoder() {
                    Ok(dec) => dec,
                    Err(e) => {
                        warn!(peer_id, "Failed to initialize H.264 decoder: {e}");
                        return;
                    }
                };

                while let Ok((frame_id, nal_data)) = rx.recv() {
                    if nal_data.is_empty() {
                        continue;
                    }
                    match decoder.decode_annex_b(&nal_data) {
                        Ok(Some((w, h, rgba))) => {
                            let frame = VideoFrame::new(w, h, rgba, frame_id);
                            if let Ok(mut guard) = video_slot.lock() {
                                *guard = Some(frame);
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            debug!(
                                peer_id,
                                frame_id,
                                backend = decoder.backend().label(),
                                "H.264 decode error (waiting for next IDR): {e}"
                            );
                        }
                    }
                }
            })
            .ok();

        Self {
            tx: Some(tx),
            _join: join,
        }
    }

    pub fn sender(&self) -> SyncSender<(u32, Vec<u8>)> {
        self.tx
            .as_ref()
            .expect("decoder handle still alive")
            .clone()
    }
}

impl Drop for VideoDecoderHandle {
    fn drop(&mut self) {
        // Drop our sender immediately without blocking `.join()` on the caller's thread (which
        // may be a Tokio worker thread that also needs to drop Task C's cloned `SyncSender`).
        // Once all `SyncSender` clones are dropped, `rx.recv()` returns `Err` and the OS thread exits.
        self.tx.take();
    }
}
