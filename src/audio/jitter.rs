//! Per-peer RT-safe, zero-allocation Audio Jitter Buffer.
//!
//! Specifications:
//! - Default target: `target_jitter_frames = 3` (4 ms @ 64 samples / 48 kHz), hot-tunable from UI.
//! - **Priming**: Outputs silence until at least `target_jitter_frames` frames are buffered.
//! - **Loss (Underrun)**: Outputs silence with an 8-sample fade-out from the last sample to prevent clicks.
//! - **Drift (Overrun)**: If buffered frames exceed `target_jitter_frames * 2 + 2`, drops the oldest
//!   frames to snap back down to `target_jitter_frames`.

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
    #[inline]
    pub fn set_target_frames(&mut self, target: usize) {
        let clamped = clamp_target(target);
        self.target_frames = clamped;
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
        let _ = jb.pop(); // 3 missing -> underrun #2 -> auto step up to 4!
        assert_eq!(jb.target_frames(), 4);

        // Feed a long clean streak (~6s) and verify auto-jitter relaxes back down to 3
        let mut seq = 5u32;
        for _ in 0..4 {
            jb.push(seq, constant_frame(50), false);
            seq += 1;
        }
        for _ in 0..(AUTO_RELAX_CLEAN_STREAK + 10) {
            jb.push(seq, constant_frame(50), false);
            seq += 1;
            let _ = jb.pop();
        }
        assert_eq!(jb.target_frames(), 3);
    }
}
