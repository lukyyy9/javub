//! Real-Time Audio Capture Callback (`audio_in`).
//!
//! STRICT RT RULES:
//! - ZERO heap allocations
//! - ZERO Mutex / RwLock
//! - ZERO I/O or logging inside the audio callback
//!
//! Downmixes incoming samples to 16-bit mono PCM, accumulates exact 64-sample `AudioFrame`s
//! in a fixed stack/closure array, and pushes them lock-free into `rtrb::Producer<AudioFrame>`.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use cpal::traits::DeviceTrait;
use cpal::{Device, SampleFormat, Stream, StreamConfig};

use crate::audio::AudioError;
use crate::protocol::{AUDIO_FRAME_SAMPLES, AudioFrame};
use crate::state::AppSharedState;

/// Fixed-size, zero-allocation 64-sample frame accumulator for RT audio capture.
struct InputFrameAccumulator {
    buffer: [i16; AUDIO_FRAME_SAMPLES],
    cursor: usize,
    channels: usize,
    net_prod: rtrb::Producer<AudioFrame>,
    loopback_prod: rtrb::Producer<AudioFrame>,
    state: Arc<AppSharedState>,
}

impl InputFrameAccumulator {
    #[inline]
    fn push_mono_sample(&mut self, sample: i16) {
        self.buffer[self.cursor] = sample;
        self.cursor += 1;

        if self.cursor == AUDIO_FRAME_SAMPLES {
            let frame = AudioFrame::new(self.buffer);
            self.cursor = 0;

            // Compute frame peak for UI meter (lock-free atomic store).
            let mut max_abs: i32 = 0;
            for &s in &frame.samples {
                let a = (s as i32).abs();
                if a > max_abs {
                    max_abs = a;
                }
            }
            let peak = (max_abs as f32 / 32768.0).min(1.0);
            self.state.set_local_mic_peak(peak);

            // Push lock-free to Network Audio TX.
            let _ = self.net_prod.push(frame);

            // Diagnostic-only Step 1 loopback (strictly OFF by default — hardware monitoring rule).
            if self.state.local_loopback_enabled.load(Ordering::Relaxed) {
                let _ = self.loopback_prod.push(frame);
            }
        }
    }

    #[inline]
    fn process_f32(&mut self, data: &[f32]) {
        let ch = self.channels.max(1);
        let inv_ch = 1.0 / (ch as f32);
        for chunk in data.chunks_exact(ch) {
            let mut sum = 0.0f32;
            for &s in chunk {
                sum += s;
            }
            let mono = (sum * inv_ch).clamp(-1.0, 1.0);
            let s16 = (mono * 32767.0) as i16;
            self.push_mono_sample(s16);
        }
    }

    #[inline]
    fn process_i16(&mut self, data: &[i16]) {
        let ch = self.channels.max(1);
        for chunk in data.chunks_exact(ch) {
            let mut sum: i32 = 0;
            for &s in chunk {
                sum += s as i32;
            }
            let mono = (sum / ch as i32).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            self.push_mono_sample(mono);
        }
    }

    #[inline]
    fn process_u16(&mut self, data: &[u16]) {
        let ch = self.channels.max(1);
        for chunk in data.chunks_exact(ch) {
            let mut sum: i32 = 0;
            for &s in chunk {
                sum += (s as i32) - 32768;
            }
            let mono = (sum / ch as i32).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            self.push_mono_sample(mono);
        }
    }
}

/// Builds a real-time `cpal` input stream with strict RT-safe callbacks.
pub fn build_input_stream(
    device: &Device,
    config: &StreamConfig,
    sample_format: SampleFormat,
    net_prod: rtrb::Producer<AudioFrame>,
    loopback_prod: rtrb::Producer<AudioFrame>,
    state: Arc<AppSharedState>,
) -> Result<Stream, AudioError> {
    let mut acc = InputFrameAccumulator {
        buffer: [0i16; AUDIO_FRAME_SAMPLES],
        cursor: 0,
        channels: config.channels as usize,
        net_prod,
        loopback_prod,
        state,
    };

    // Error callback must also stay RT-safe (no heap formatting or I/O).
    let err_fn = |_err: cpal::Error| {};

    let stream = match sample_format {
        SampleFormat::F32 => device.build_input_stream(
            *config,
            move |data: &[f32], _: &cpal::InputCallbackInfo| acc.process_f32(data),
            err_fn,
            None,
        ),
        SampleFormat::I16 => device.build_input_stream(
            *config,
            move |data: &[i16], _: &cpal::InputCallbackInfo| acc.process_i16(data),
            err_fn,
            None,
        ),
        SampleFormat::U16 => device.build_input_stream(
            *config,
            move |data: &[u16], _: &cpal::InputCallbackInfo| acc.process_u16(data),
            err_fn,
            None,
        ),
        other => {
            return Err(AudioError::ConfigError(format!(
                "unsupported input sample format: {other:?}"
            )));
        }
    };

    stream.map_err(|e| AudioError::BuildStream(e.to_string()))
}
