//! Per-peer RT-safe, zero-allocation Audio Jitter Buffer & Adaptive Clock-Drift Resampler.
//!
//! Specifications:
//! - Default target: `target_jitter_frames = 3` (4 ms @ 64 samples / 48 kHz), hot-tunable from UI.
//! - **Priming**: Outputs silence until at least `target_jitter_frames` frames are buffered.
//! - **Loss (Underrun)**: Outputs silence with an 8-sample fade-out from the last sample to prevent clicks.
//! - **Clock Drift Compensation**: `DriftCompensatedJitter` wraps `JitterBuffer` with an RT-safe
//!   PI-controlled 4-point Cubic Hermite (Catmull-Rom) fractional resampler that smoothly tracks
//!   sound-card crystal mismatch (typically ±10–200 ppm, up to ±5000 ppm) with zero allocations
//!   and zero audible clicks.
//! - **Burst Overrun**: If a sudden network burst exceeds `target_jitter_frames * 2 + 2`, drops
//!   oldest frames back down to `target_jitter_frames` and applies a 16-sample crossfade.

use crate::protocol::{AUDIO_FRAME_SAMPLES, AudioFrame};

/// Power-of-two ring capacity (64 frames = 85.3 ms max window).
pub const JITTER_CAPACITY: usize = 64;
const JITTER_MASK: usize = JITTER_CAPACITY - 1;

/// Default target depth in frames (3 frames = 4.0 ms @ 48 kHz / 64 samples).
pub const DEFAULT_TARGET_JITTER_FRAMES: usize = 3;

/// Minimum allowed target depth in frames.
pub const MIN_TARGET_JITTER_FRAMES: usize = 1;

/// Maximum allowed target depth in frames (`24 * 2 + 2 = 50 < JITTER_CAPACITY`).
pub const MAX_TARGET_JITTER_FRAMES: usize = 24;

/// Auto-Jitter bounds and adaptation constants (100% RT-safe integer math).
pub const AUTO_JITTER_MIN_FRAMES: usize = 3; // 4.0 ms
pub const AUTO_JITTER_MAX_FRAMES: usize = 12; // 16.0 ms
const AUTO_WINDOW_TICKS: u32 = 750; // ~1.0 s @ 64 samples / 48 kHz
const AUTO_STEP_UP_UNDERRUNS: u32 = 2;
const AUTO_RELAX_CLEAN_STREAK: u32 = 4_500; // ~6.0 s clean playback before stepping down

/// Number of samples over which an underrun fades smoothly to zero.
pub const FADE_OUT_SAMPLES: usize = 8;

/// Number of samples over which a hard overrun trim crossfades to prevent clicks.
pub const OVERRUN_CROSSFADE_SAMPLES: usize = 16;

/// Stack-allocated power-of-two sample ring capacity for the adaptive cubic resampler (8 frames).
const RESAMPLE_RING_CAP: usize = 512;
const RESAMPLE_RING_MASK: usize = RESAMPLE_RING_CAP - 1;

/// Maximum adaptive clock-drift compensation ratio (±0.5% = ±5000 ppm).
const MAX_DRIFT_RATIO: f64 = 0.005;

/// Critically damped PI controller gains at 750 blocks/sec (64 samples @ 48 kHz).
/// Natural time constant ~11 s (ζ ~ 1.0): tracks ±10–500 ppm sound-card crystal mismatch
/// smoothly with < 0.5 frame excursion and < 0.15 cents pitch ripple on 1-frame packet quantization.
const DRIFT_EMA_ALPHA: f64 = 0.005;
const DRIFT_KP: f64 = 2.5e-6;
const DRIFT_KI: f64 = 1.5e-10;

#[derive(Clone, Copy, Debug)]
struct SlotEntry {
    seq_num: u32,
    frame: AudioFrame,
    muted: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JitterStats {
    pub received_packets: u64,
    pub underruns: u64,
    pub overruns: u64,
    pub dropped_late: u64,
    pub missing_packets: u64,
    pub buffered_frames: usize,
}

/// Zero-allocation, RT-safe circular jitter buffer for a single peer.
pub struct JitterBuffer {
    slots: [Option<SlotEntry>; JITTER_CAPACITY],
    target_frames: usize,
    auto_adjust: bool,
    auto_window_ticks: u32,
    auto_window_underruns: u32,
    auto_clean_streak: u32,
    primed: bool,
    next_seq: Option<u32>,
    buffered_count: usize,
    last_sample: i16,
    stats: JitterStats,
}

impl Default for JitterBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_TARGET_JITTER_FRAMES)
    }
}

impl JitterBuffer {
    pub fn new(target_frames: usize) -> Self {
        Self {
            slots: [None; JITTER_CAPACITY],
            target_frames: clamp_target(target_frames),
            auto_adjust: false,
            auto_window_ticks: 0,
            auto_window_underruns: 0,
            auto_clean_streak: 0,
            primed: false,
            next_seq: None,
            buffered_count: 0,
            last_sample: 0,
            stats: JitterStats::default(),
        }
    }

    /// Enables or disables automatic jitter adaptation (RT-safe, zero alloc).
    #[inline]
    pub fn set_auto_adjust(&mut self, enabled: bool) {
        if self.auto_adjust != enabled {
            self.auto_adjust = enabled;
            self.auto_window_ticks = 0;
            self.auto_window_underruns = 0;
            self.auto_clean_streak = 0;
            if enabled && self.target_frames < AUTO_JITTER_MIN_FRAMES {
                self.target_frames = AUTO_JITTER_MIN_FRAMES;
            }
        }
    }

    #[inline]
    pub fn is_auto_adjust(&self) -> bool {
        self.auto_adjust
    }

    #[inline]
    pub fn target_frames(&self) -> usize {
        self.target_frames
    }

    /// Hot-update the target jitter depth from the UI without reallocating.
    /// Re-primes once immediately when increasing target depth so extra headroom takes effect
    /// in ~1.3 ms rather than waiting for the clock-drift resampler to slowly build it.
    #[inline]
    pub fn set_target_frames(&mut self, target: usize) {
        let clamped = clamp_target(target);
        let grew = clamped > self.target_frames;
        self.target_frames = clamped;
        if grew && self.buffered_count < self.target_frames {
            self.primed = false;
        }
        self.enforce_overrun_limit();
    }

    #[inline]
    pub fn is_primed(&self) -> bool {
        self.primed
    }

    #[inline]
    pub fn buffered_frames(&self) -> usize {
        self.buffered_count
    }

    #[inline]
    pub fn stats(&self) -> JitterStats {
        let mut s = self.stats;
        s.buffered_frames = self.buffered_count;
        s
    }

    /// Reset buffer state (e.g., on peer reconnect).
    pub fn reset(&mut self) {
        self.slots.fill(None);
        self.primed = false;
        self.next_seq = None;
        self.buffered_count = 0;
        self.last_sample = 0;
    }

    /// Push a received audio frame with its sequence number (RT-safe, O(1) amortized, zero alloc).
    pub fn push(&mut self, seq_num: u32, frame: AudioFrame, muted: bool) {
        self.stats.received_packets += 1;

        let next = match self.next_seq {
            Some(n) => n,
            None => {
                self.next_seq = Some(seq_num);
                seq_num
            }
        };

        let delta = seq_num.wrapping_sub(next) as i32;

        // Packet arrived too late (already played or skipped).
        if delta < 0 {
            // If we are not primed yet and an earlier out-of-order packet arrives right at startup
            // within a small window, pull `next_seq` backwards so we play it in order.
            if !self.primed && delta >= -(self.target_frames as i32 * 2) {
                self.next_seq = Some(seq_num);
            } else {
                self.stats.dropped_late += 1;
                return;
            }
        }

        let next = self.next_seq.unwrap();
        let offset = seq_num.wrapping_sub(next) as usize;

        // Large forward jump (e.g., sender restarted or severe network outage): resync cleanly.
        if offset >= JITTER_CAPACITY {
            let dropped = self.buffered_count as u64;
            if dropped > 0 {
                self.stats.overruns += dropped;
            }
            self.slots.fill(None);
            self.buffered_count = 0;
            self.primed = false;
            self.next_seq = Some(seq_num);
        }

        let idx = (seq_num as usize) & JITTER_MASK;
        match self.slots[idx] {
            Some(existing) if existing.seq_num == seq_num => {
                // Duplicate packet — ignore.
                return;
            }
            Some(_) => {
                // Overwriting an unconsumed slot (should only happen on wrap).
                self.stats.overruns += 1;
                self.slots[idx] = Some(SlotEntry {
                    seq_num,
                    frame,
                    muted,
                });
            }
            None => {
                self.slots[idx] = Some(SlotEntry {
                    seq_num,
                    frame,
                    muted,
                });
                self.buffered_count += 1;
            }
        }

        self.enforce_overrun_limit();
    }

    /// Pop the next 64-sample frame for the audio output clock (RT-safe, zero alloc).
    pub fn pop(&mut self) -> AudioFrame {
        // 1. Priming phase: output silence until we reach `target_frames`.
        if !self.primed {
            if self.buffered_count < self.target_frames {
                return self.fade_out_frame();
            }
            self.primed = true;
            self.advance_to_earliest_buffered();
        }

        let Some(next) = self.next_seq else {
            return self.fade_out_frame();
        };

        let idx = (next as usize) & JITTER_MASK;
        if let Some(entry) = self.slots[idx]
            && entry.seq_num == next
        {
            self.slots[idx] = None;
            self.buffered_count = self.buffered_count.saturating_sub(1);
            self.next_seq = Some(next.wrapping_add(1));

            if entry.muted {
                self.on_auto_clean_tick();
                return self.fade_out_frame();
            }

            self.last_sample = entry.frame.samples[AUDIO_FRAME_SAMPLES - 1];
            self.on_auto_clean_tick();
            return entry.frame;
        }

        // 2. Underrun / Packet loss!
        self.stats.underruns += 1;
        self.on_auto_underrun_tick();
        if self.buffered_count > 0 {
            // Newer packets are already waiting -> skip this single lost sequence number.
            self.stats.missing_packets += 1;
            self.next_seq = Some(next.wrapping_add(1));
        } else {
            // Buffer completely drained -> re-enter priming so we don't stutter on every frame.
            self.primed = false;
            self.next_seq = None;
        }

        self.fade_out_frame()
    }

    #[inline]
    fn on_auto_clean_tick(&mut self) {
        if !self.auto_adjust {
            return;
        }
        self.auto_clean_streak = self.auto_clean_streak.saturating_add(1);
        self.auto_window_ticks = self.auto_window_ticks.saturating_add(1);
        if self.auto_window_ticks >= AUTO_WINDOW_TICKS {
            self.auto_window_ticks = 0;
            self.auto_window_underruns = 0;
        }
        if self.auto_clean_streak >= AUTO_RELAX_CLEAN_STREAK
            && self.target_frames > AUTO_JITTER_MIN_FRAMES
        {
            self.target_frames -= 1;
            self.auto_clean_streak = 0;
            self.enforce_overrun_limit();
        }
    }

    #[inline]
    fn on_auto_underrun_tick(&mut self) {
        if !self.auto_adjust {
            return;
        }
        self.auto_clean_streak = 0;
        self.auto_window_underruns = self.auto_window_underruns.saturating_add(1);
        if self.auto_window_underruns >= AUTO_STEP_UP_UNDERRUNS
            && self.target_frames < AUTO_JITTER_MAX_FRAMES
        {
            self.target_frames += 1;
            self.auto_window_underruns = 0;
            self.auto_window_ticks = 0;
            // Re-prime once so the extra frame of headroom is built immediately (~1.3 ms)
            // instead of waiting many seconds for the slow clock-drift resampler to accumulate it.
            if self.buffered_count < self.target_frames {
                self.primed = false;
            }
        }
    }

    /// Generates an 8-sample click-free linear fade-out from `last_sample` to 0, then silence.
    #[inline]
    fn fade_out_frame(&mut self) -> AudioFrame {
        if self.last_sample == 0 {
            return AudioFrame::SILENCE;
        }

        let mut frame = AudioFrame::SILENCE;
        let start = self.last_sample as f32;
        for (i, sample) in frame.samples.iter_mut().enumerate().take(FADE_OUT_SAMPLES) {
            // Smooth ramp down to 0 by sample index 7.
            let gain = 1.0 - ((i + 1) as f32 / FADE_OUT_SAMPLES as f32);
            *sample = (start * gain).round() as i16;
        }
        self.last_sample = 0;
        frame
    }

    /// Overrun handling: if buffered frames exceed `target_frames * 2 + 2`,
    /// discard the oldest frames until `buffered_count <= target_frames`.
    fn enforce_overrun_limit(&mut self) {
        let max_allowed = self.target_frames * 2 + 2;
        if self.buffered_count <= max_allowed {
            return;
        }

        let Some(mut seq) = self.next_seq else {
            return;
        };

        let mut scanned = 0usize;
        while self.buffered_count > self.target_frames && scanned < JITTER_CAPACITY {
            let idx = (seq as usize) & JITTER_MASK;
            if let Some(entry) = self.slots[idx]
                && entry.seq_num == seq
            {
                self.slots[idx] = None;
                self.buffered_count = self.buffered_count.saturating_sub(1);
                self.stats.overruns += 1;
            }
            seq = seq.wrapping_add(1);
            scanned += 1;
        }

        self.next_seq = Some(seq);
        self.advance_to_earliest_buffered();
    }

    /// Advances `next_seq` forward to the earliest actually occupied slot (if any).
    fn advance_to_earliest_buffered(&mut self) {
        if self.buffered_count == 0 {
            return;
        }
        let Some(mut seq) = self.next_seq else {
            return;
        };
        for _ in 0..JITTER_CAPACITY {
            let idx = (seq as usize) & JITTER_MASK;
            if let Some(entry) = self.slots[idx]
                && entry.seq_num == seq
            {
                self.next_seq = Some(seq);
                return;
            }
            seq = seq.wrapping_add(1);
        }
    }
}

#[inline]
fn clamp_target(target: usize) -> usize {
    target.clamp(MIN_TARGET_JITTER_FRAMES, MAX_TARGET_JITTER_FRAMES)
}

/// 4-point Catmull-Rom cubic Hermite interpolation (`t` in `[0.0, 1.0)`).
/// Returns `y0` bit-exact when `t == 0.0`.
#[inline]
fn catmull_rom(ym1: f32, y0: f32, y1: f32, y2: f32, t: f32) -> f32 {
    if t == 0.0 {
        return y0;
    }
    let a0 = -0.5 * ym1 + 1.5 * y0 - 1.5 * y1 + 0.5 * y2;
    let a1 = ym1 - 2.5 * y0 + 2.0 * y1 - 0.5 * y2;
    let a2 = -0.5 * ym1 + 0.5 * y1;
    let a3 = y0;
    ((a0 * t + a1) * t + a2) * t + a3
}

/// RT-safe, zero-allocation Jitter Buffer + Adaptive Fractional Resampler for continuous
/// clock-drift compensation between independent sound-card crystals.
pub struct DriftCompensatedJitter {
    jitter: JitterBuffer,
    ring: [f32; RESAMPLE_RING_CAP],
    write_idx: u64,
    read_pos: f64,
    smooth_err: f64,
    integral: f64,
    ratio: f64,
    last_target_frames: usize,
    last_overruns: u64,
    last_out: f32,
    crossfade_from: f32,
    crossfade_rem: usize,
}

impl DriftCompensatedJitter {
    pub fn new(target_frames: usize) -> Self {
        let jitter = JitterBuffer::new(target_frames);
        let initial_target = jitter.target_frames();
        Self {
            jitter,
            ring: [0.0; RESAMPLE_RING_CAP],
            write_idx: 1, // Seed ring[0] = 0.0 as y[-1] history sample
            read_pos: 1.0,
            smooth_err: 0.0,
            integral: 0.0,
            ratio: 1.0,
            last_target_frames: initial_target,
            last_overruns: 0,
            last_out: 0.0,
            crossfade_from: 0.0,
            crossfade_rem: 0,
        }
    }

    #[inline]
    pub fn set_auto_adjust(&mut self, enabled: bool) {
        self.jitter.set_auto_adjust(enabled);
    }

    #[inline]
    pub fn target_frames(&self) -> usize {
        self.jitter.target_frames()
    }

    #[inline]
    pub fn set_target_frames(&mut self, target: usize) {
        self.jitter.set_target_frames(target);
    }

    #[inline]
    pub fn stats(&self) -> JitterStats {
        self.jitter.stats()
    }

    /// Current adaptive clock-drift compensation in parts-per-million (`+50.0` = sender is 50 ppm faster).
    #[inline]
    pub fn drift_ppm(&self) -> f64 {
        (self.ratio - 1.0) * 1_000_000.0
    }

    /// Long-term learned crystal clock-drift estimate (PI integrator term, in ppm).
    #[inline]
    pub fn learned_drift_ppm(&self) -> f64 {
        self.integral * 1_000_000.0
    }

    /// Push a received audio frame into the underlying jitter buffer (RT-safe, zero alloc).
    #[inline]
    pub fn push(&mut self, seq_num: u32, frame: AudioFrame, muted: bool) {
        self.jitter.push(seq_num, frame, muted);
        let overruns = self.jitter.stats().overruns;
        if overruns > self.last_overruns {
            self.last_overruns = overruns;
            // Arm click-free crossfade on hard overrun trim.
            self.crossfade_from = self.last_out;
            self.crossfade_rem = OVERRUN_CROSSFADE_SAMPLES;
        }
    }

    /// Appends one decoded 64-sample frame into the local sample ring.
    #[inline]
    fn append_frame(&mut self, frame: AudioFrame) {
        for &s in &frame.samples {
            self.ring[(self.write_idx as usize) & RESAMPLE_RING_MASK] = s as f32 / 32768.0;
            self.write_idx += 1;
        }
    }

    /// Renders exactly 64 normalized `f32` samples locked to the local DAC clock, smoothly
    /// compensating clock drift via 4-point Catmull-Rom resampling (100% RT-safe, zero alloc).
    pub fn pop_block_f32(&mut self) -> [f32; AUDIO_FRAME_SAMPLES] {
        let mut out = [0.0f32; AUDIO_FRAME_SAMPLES];

        // If still waiting to prime, emit smooth fade-out from last sample and reset ring cursor.
        if !self.jitter.is_primed() && self.jitter.buffered_frames() < self.jitter.target_frames() {
            self.reset_ring_preserve_integral();
            let frame = self.jitter.pop();
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = frame.samples[i] as f32 / 32768.0;
            }
            self.last_out = out[AUDIO_FRAME_SAMPLES - 1];
            return out;
        }

        // If user or Auto-Jitter changed target_frames, clear transient EMA error while keeping
        // the learned crystal drift integral intact.
        let cur_target = self.jitter.target_frames();
        if cur_target != self.last_target_frames {
            self.smooth_err = 0.0;
            self.last_target_frames = cur_target;
        }

        let underruns_before = self.jitter.stats().underruns;

        // Ensure initial sample availability when transitioning out of priming.
        if (self.read_pos.floor() as u64) >= self.write_idx {
            let frame = self.jitter.pop();
            self.append_frame(frame);
        }

        // Update PI drift controller once per 64-sample block when cleanly primed.
        let underruns_after_prime = self.jitter.stats().underruns;
        if self.jitter.is_primed() && underruns_after_prime == underruns_before {
            let queued_in_ring = (self.write_idx as f64) - self.read_pos;
            let queued_in_jitter =
                (self.jitter.buffered_frames() as f64) * (AUDIO_FRAME_SAMPLES as f64);
            let total_fill = queued_in_ring + queued_in_jitter;
            let target_fill = (cur_target as f64) * (AUDIO_FRAME_SAMPLES as f64);
            let raw_err = total_fill - target_fill;

            self.smooth_err += DRIFT_EMA_ALPHA * (raw_err - self.smooth_err);
            self.integral = (self.integral + DRIFT_KI * self.smooth_err)
                .clamp(-MAX_DRIFT_RATIO, MAX_DRIFT_RATIO);
            let drift = (DRIFT_KP * self.smooth_err + self.integral)
                .clamp(-MAX_DRIFT_RATIO, MAX_DRIFT_RATIO);
            self.ratio = 1.0 + drift;
        }

        let step = self.ratio;
        for sample_out in &mut out {
            let idx = self.read_pos.floor() as u64;
            let frac = (self.read_pos - idx as f64) as f32;

            // Keep 2 samples of lookahead whenever the jitter buffer has another frame ready.
            while idx + 2 >= self.write_idx && self.jitter.buffered_frames() > 0 {
                let frame = self.jitter.pop();
                self.append_frame(frame);
            }

            // If we truly ran out of samples, pop from jitter buffer (triggers RT underrun fade-out).
            if idx >= self.write_idx {
                let frame = self.jitter.pop();
                self.append_frame(frame);
            }

            let raw_sample = if frac < 1e-6 {
                // Exact integer sample: bit-exact passthrough, zero lookahead required.
                self.ring[(idx as usize) & RESAMPLE_RING_MASK]
            } else if idx + 2 < self.write_idx && idx >= 1 {
                // Full 4-point Catmull-Rom cubic Hermite interpolation.
                let ym1 = self.ring[((idx - 1) as usize) & RESAMPLE_RING_MASK];
                let y0 = self.ring[(idx as usize) & RESAMPLE_RING_MASK];
                let y1 = self.ring[((idx + 1) as usize) & RESAMPLE_RING_MASK];
                let y2 = self.ring[((idx + 2) as usize) & RESAMPLE_RING_MASK];
                catmull_rom(ym1, y0, y1, y2, frac)
            } else if idx + 1 < self.write_idx {
                // Boundary fallback (only on final sample of single-frame priming): linear.
                let y0 = self.ring[(idx as usize) & RESAMPLE_RING_MASK];
                let y1 = self.ring[((idx + 1) as usize) & RESAMPLE_RING_MASK];
                y0 + (y1 - y0) * frac
            } else {
                self.ring[(idx as usize) & RESAMPLE_RING_MASK]
            };

            let final_sample = if self.crossfade_rem > 0 {
                let done = OVERRUN_CROSSFADE_SAMPLES - self.crossfade_rem + 1;
                let alpha = done as f32 / OVERRUN_CROSSFADE_SAMPLES as f32;
                self.crossfade_rem -= 1;
                self.crossfade_from * (1.0 - alpha) + raw_sample * alpha
            } else {
                raw_sample
            };

            *sample_out = final_sample;
            self.last_out = final_sample;
            self.read_pos += step;
        }

        // If an underrun occurred during this block, dampen EMA error so loss doesn't skew ratio.
        if self.jitter.stats().underruns > underruns_before {
            self.smooth_err *= 0.5;
        }

        out
    }

    #[inline]
    fn reset_ring_preserve_integral(&mut self) {
        self.ring[0] = self.last_out;
        self.write_idx = 1;
        self.read_pos = 1.0;
        self.smooth_err = 0.0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn constant_frame(val: i16) -> AudioFrame {
        AudioFrame::new([val; AUDIO_FRAME_SAMPLES])
    }

    #[test]
    fn priming_outputs_silence_until_target_reached() {
        let mut jb = JitterBuffer::new(3);
        assert!(!jb.is_primed());

        jb.push(0, constant_frame(100), false);
        assert_eq!(jb.pop(), AudioFrame::SILENCE);
        assert!(!jb.is_primed());

        jb.push(1, constant_frame(200), false);
        assert_eq!(jb.pop(), AudioFrame::SILENCE);
        assert!(!jb.is_primed());

        jb.push(2, constant_frame(300), false);
        // Now 3 frames are buffered -> primed and pops seq 0!
        assert_eq!(jb.pop(), constant_frame(100));
        assert!(jb.is_primed());
        assert_eq!(jb.pop(), constant_frame(200));
        assert_eq!(jb.pop(), constant_frame(300));
    }

    #[test]
    fn reorders_out_of_order_packets() {
        let mut jb = JitterBuffer::new(3);
        // Arrive out of order: 0, 2, 1, 3
        jb.push(0, constant_frame(10), false);
        jb.push(2, constant_frame(30), false);
        jb.push(1, constant_frame(20), false);
        jb.push(3, constant_frame(40), false);

        assert_eq!(jb.pop(), constant_frame(10));
        assert_eq!(jb.pop(), constant_frame(20));
        assert_eq!(jb.pop(), constant_frame(30));
        assert_eq!(jb.pop(), constant_frame(40));
        assert_eq!(jb.stats().underruns, 0);
    }

    #[test]
    fn underrun_applies_8_sample_fade_out_and_recovers_on_lost_packet() {
        let mut jb = JitterBuffer::new(3);
        // Packet 1 is lost in transit; 0, 2, 3 arrive
        jb.push(0, constant_frame(8000), false);
        jb.push(2, constant_frame(4000), false);
        jb.push(3, constant_frame(5000), false);

        // Pop 0 -> plays cleanly
        assert_eq!(jb.pop(), constant_frame(8000));

        // Pop 1 -> missing! Should emit 8-sample fade-out from 8000 down to 0, then silence
        let underrun_frame = jb.pop();
        assert_eq!(jb.stats().underruns, 1);
        assert_eq!(jb.stats().missing_packets, 1);
        assert_eq!(underrun_frame.samples[0], 7000);
        assert_eq!(underrun_frame.samples[3], 4000);
        assert_eq!(underrun_frame.samples[7], 0);
        for &s in &underrun_frame.samples[8..] {
            assert_eq!(s, 0);
        }

        // Pop 2 and 3 -> seamless recovery!
        assert_eq!(jb.pop(), constant_frame(4000));
        assert_eq!(jb.pop(), constant_frame(5000));
    }

    #[test]
    fn overrun_drops_oldest_frames_back_to_target() {
        let mut jb = JitterBuffer::new(3);
        // Max allowed before overrun = 3 * 2 + 2 = 8.
        // Pushing 9 frames (seq 0..=8) triggers overrun and trims back down to 3 (seq 6, 7, 8).
        for seq in 0..9u32 {
            jb.push(seq, constant_frame((seq as i16 + 1) * 100), false);
        }

        assert_eq!(jb.buffered_frames(), 3);
        assert_eq!(jb.stats().overruns, 6);

        assert_eq!(jb.pop(), constant_frame(700)); // seq 6
        assert_eq!(jb.pop(), constant_frame(800)); // seq 7
        assert_eq!(jb.pop(), constant_frame(900)); // seq 8
    }

    #[test]
    fn hot_target_change_and_sequence_wraparound() {
        let mut jb = JitterBuffer::new(4);
        let base = u32::MAX - 1;
        jb.push(base, constant_frame(11), false);
        jb.push(base.wrapping_add(1), constant_frame(22), false);
        jb.push(base.wrapping_add(2), constant_frame(33), false);
        jb.push(base.wrapping_add(3), constant_frame(44), false);

        assert_eq!(jb.pop(), constant_frame(11));
        assert_eq!(jb.pop(), constant_frame(22));
        assert_eq!(jb.pop(), constant_frame(33));
        assert_eq!(jb.pop(), constant_frame(44));

        // Hot resize down from 4 to 2
        jb.set_target_frames(2);
        assert_eq!(jb.target_frames(), 2);
    }

    #[test]
    fn late_packets_are_discarded() {
        let mut jb = JitterBuffer::new(2);
        jb.push(10, constant_frame(100), false);
        jb.push(11, constant_frame(200), false);
        assert_eq!(jb.pop(), constant_frame(100));

        // Seq 9 is late
        jb.push(9, constant_frame(50), false);
        assert_eq!(jb.stats().dropped_late, 1);
        assert_eq!(jb.pop(), constant_frame(200));
    }

    #[test]
    fn auto_jitter_steps_up_on_underruns_and_relaxes_after_clean_streak() {
        let mut jb = JitterBuffer::new(AUTO_JITTER_MIN_FRAMES);
        jb.set_auto_adjust(true);
        assert_eq!(jb.target_frames(), 3);

        // Prime and create two lost-packet underruns within 1 second
        jb.push(0, constant_frame(100), false);
        jb.push(2, constant_frame(200), false);
        jb.push(4, constant_frame(300), false);
        let _ = jb.pop(); // 0
        let _ = jb.pop(); // 1 missing -> underrun #1
        let _ = jb.pop(); // 2
        let _ = jb.pop(); // 3 missing -> underrun #2 -> auto step up to 4 and immediate re-prime!
        assert_eq!(jb.target_frames(), 4);
        assert!(
            !jb.is_primed(),
            "Stepping up target must re-prime once immediately to build headroom"
        );

        // Feed 3 more frames (total buffered = 4 with seq 4 still queued) -> immediately primed at 4!
        let mut seq = 5u32;
        for _ in 0..3 {
            jb.push(seq, constant_frame(50), false);
            seq += 1;
        }
        assert_eq!(jb.buffered_frames(), 4);
        let _ = jb.pop();
        assert!(jb.is_primed());

        // Feed a long clean streak (~6s) and verify auto-jitter relaxes back down to 3
        for _ in 0..(AUTO_RELAX_CLEAN_STREAK + 10) {
            jb.push(seq, constant_frame(50), false);
            seq += 1;
            let _ = jb.pop();
        }
        assert_eq!(jb.target_frames(), 3);
    }

    #[test]
    fn adaptive_resampler_tracks_positive_and_negative_clock_drift_for_two_minutes_zero_clicks() {
        // Test BOTH +150 ppm (sender faster) and -150 ppm (sender slower) for 2 full minutes
        // (90,000 blocks = 5,760,000 samples @ 48 kHz). Without drift compensation, 150 ppm drifts
        // by 864 samples (~13.5 full frames) over 2 minutes and triggers multiple clicks!
        for drift_ppm in [150.0_f64, -150.0_f64] {
            let mut player = DriftCompensatedJitter::new(3);
            let sender_frames_per_dac_block = 1.0 + (drift_ppm / 1_000_000.0);

            // Prime with 3 frames of a smooth 440 Hz sine wave.
            let mut tx_seq: u32 = 0;
            let mut tx_sample_idx: u64 = 0;
            let make_sine_frame = |start_idx: &mut u64| -> AudioFrame {
                let mut samples = [0i16; AUDIO_FRAME_SAMPLES];
                for s in &mut samples {
                    let t = (*start_idx as f64) / 48_000.0;
                    *s = ((t * std::f64::consts::TAU * 440.0).sin() * 16_000.0).round() as i16;
                    *start_idx += 1;
                }
                AudioFrame::new(samples)
            };

            for _ in 0..3 {
                let f = make_sine_frame(&mut tx_sample_idx);
                player.push(tx_seq, f, false);
                tx_seq = tx_seq.wrapping_add(1);
            }

            let mut sender_accum: f64 = 0.0;
            let mut max_step_jump = 0.0f32;
            let mut prev_sample = 0.0f32;
            let mut started_audio = false;

            for _block in 0..90_000usize {
                sender_accum += sender_frames_per_dac_block;
                while sender_accum >= 1.0 {
                    sender_accum -= 1.0;
                    let f = make_sine_frame(&mut tx_sample_idx);
                    player.push(tx_seq, f, false);
                    tx_seq = tx_seq.wrapping_add(1);
                }

                let block = player.pop_block_f32();
                for &s in &block {
                    if started_audio {
                        let diff = (s - prev_sample).abs();
                        if diff > max_step_jump {
                            max_step_jump = diff;
                        }
                    } else if s.abs() > 0.01 {
                        started_audio = true;
                    }
                    prev_sample = s;
                }
            }

            let st = player.stats();
            assert_eq!(
                st.underruns, 0,
                "Expected 0 underruns over 2 min at {drift_ppm} ppm drift, got {}",
                st.underruns
            );
            assert_eq!(
                st.overruns, 0,
                "Expected 0 overruns over 2 min at {drift_ppm} ppm drift, got {}",
                st.overruns
            );
            let measured = player.learned_drift_ppm();
            assert!(
                (measured - drift_ppm).abs() < 10.0,
                "Expected learned drift near {drift_ppm} ppm, got {measured:.2} ppm"
            );
            // Smooth 440 Hz sine wave at 0.49 amplitude has max sample-to-sample step ~0.028.
            assert!(
                max_step_jump < 0.08,
                "Detected waveform click (max step {max_step_jump:.4}) at {drift_ppm} ppm"
            );
        }
    }
}
