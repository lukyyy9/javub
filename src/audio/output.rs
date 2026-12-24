//! Real-Time Audio Output & Multi-Peer Mixer Callback (`audio_out`).
//!
//! STRICT RT RULES:
//! - ZERO heap allocations (`Vec::push`, `Box`, `String`, `format!`)
//! - ZERO Mutex / RwLock
//! - ZERO I/O or logging
//! - Even memory deallocation (`Drop`) of removed peers is offloaded off the RT thread via a
//!   lock-free `rtrb` garbage return queue!
//!
//! For each 64-sample block:
//! 1. Drains newly arrived `AudioPacket`s from each peer's lock-free `rtrb::Consumer` into its
//!    fixed-capacity RT-safe `JitterBuffer`.
//! 2. Pops 64 samples per peer, applies lock-free atomic volume (`AtomicU32` storing `f32::to_bits`)
//!    and mute (`AtomicBool`).
//! 3. Sums all remote tracks into a stack-allocated `[f32; 64]` mix bus.
//! 4. Applies soft-clipping (`sample.tanh()`) and writes to the audio output channels.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use cpal::traits::DeviceTrait;
use cpal::{Device, SampleFormat, Stream, StreamConfig};

use crate::audio::AudioError;
use crate::audio::jitter::DriftCompensatedJitter;
use crate::protocol::{AUDIO_FRAME_SAMPLES, AUDIO_SAMPLE_RATE, AudioFrame, AudioPacket};
use crate::state::{
    AppSharedState, JITTER_MODE_AUTO, JITTER_MODE_SAFE, JITTER_MODE_TIGHT, MAX_REMOTE_PEERS,
    PeerAudioControl,
};

const CMD_RING_CAPACITY: usize = 32;

/// Lock-free commands sent from Network/UI thread to the RT `audio_out` callback.
pub enum AudioOutCommand {
    AddPeer {
        peer_id: u16,
        consumer: rtrb::Consumer<AudioPacket>,
        control: Arc<PeerAudioControl>,
    },
    RemovePeer {
        peer_id: u16,
    },
    SetLoopback {
        consumer: Option<rtrb::Consumer<AudioFrame>>,
    },
}

/// Internal pre-boxed command sent across `rtrb` so the RT thread performs ZERO allocations.
enum RtAudioCommand {
    InstallPeer(Box<PeerOutputSlot>),
    RemovePeer { peer_id: u16 },
    SetLoopback(Option<rtrb::Consumer<AudioFrame>>),
}

/// Dropped RT objects returned to non-RT thread so `Drop` never runs on the audio thread.
pub enum AudioOutGarbage {
    Peer(Box<PeerOutputSlot>),
    Loopback(rtrb::Consumer<AudioFrame>),
}

/// Pre-allocated per-peer playback slot owned exclusively by the RT `audio_out` thread.
pub struct PeerOutputSlot {
    pub peer_id: u16,
    consumer: rtrb::Consumer<AudioPacket>,
    jitter: DriftCompensatedJitter,
    control: Arc<PeerAudioControl>,
}

impl PeerOutputSlot {
    /// Allocated strictly off the RT thread before handing over via `rtrb`.
    pub fn new(
        peer_id: u16,
        consumer: rtrb::Consumer<AudioPacket>,
        control: Arc<PeerAudioControl>,
    ) -> Box<Self> {
        let target = control.target_jitter_frames();
        Box::new(Self {
            peer_id,
            consumer,
            jitter: DriftCompensatedJitter::new(target),
            control,
        })
    }
}

/// Non-RT handle used by Network/UI threads to attach/detach peers lock-free.
/// (The internal `Mutex` is ONLY touched by non-RT threads, never by the `cpal` callback.)
#[derive(Clone)]
pub struct AudioOutRouter {
    inner: Arc<Mutex<AudioOutRouterInner>>,
}

struct AudioOutRouterInner {
    cmd_tx: rtrb::Producer<RtAudioCommand>,
    garbage_rx: rtrb::Consumer<AudioOutGarbage>,
}

impl AudioOutRouter {
    pub fn new() -> (Self, RtCommandChannel) {
        let (cmd_tx, cmd_rx) = rtrb::RingBuffer::new(CMD_RING_CAPACITY);
        let (garbage_tx, garbage_rx) = rtrb::RingBuffer::new(CMD_RING_CAPACITY);
        (
            Self {
                inner: Arc::new(Mutex::new(AudioOutRouterInner { cmd_tx, garbage_rx })),
            },
            RtCommandChannel { cmd_rx, garbage_tx },
        )
    }

    /// Sends a command to the RT audio output callback and reaps any returned garbage off-thread.
    pub fn send(&self, cmd: AudioOutCommand) {
        // Pre-allocate `Box<PeerOutputSlot>` here on the non-RT caller thread!
        let rt_cmd = match cmd {
            AudioOutCommand::AddPeer {
                peer_id,
                consumer,
                control,
            } => RtAudioCommand::InstallPeer(PeerOutputSlot::new(peer_id, consumer, control)),
            AudioOutCommand::RemovePeer { peer_id } => RtAudioCommand::RemovePeer { peer_id },
            AudioOutCommand::SetLoopback { consumer } => RtAudioCommand::SetLoopback(consumer),
        };

        if let Ok(mut guard) = self.inner.lock() {
            while let Ok(garbage) = guard.garbage_rx.pop() {
                drop(garbage);
            }
            let _ = guard.cmd_tx.push(rt_cmd);
        }
    }

    /// Reaps any dropped RT slots on a non-RT thread (e.g., periodic UI tick).
    pub fn reap_garbage(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            while let Ok(garbage) = guard.garbage_rx.pop() {
                drop(garbage);
            }
        }
    }

    /// Replaces inner ring handles when switching output devices.
    pub fn replace_inner(&self, other: Self) {
        if let (Ok(mut dst), Ok(mut src)) = (self.inner.lock(), other.inner.lock()) {
            std::mem::swap(&mut *dst, &mut *src);
        }
    }
}

/// RT-side lock-free command & garbage channels handed to `build_output_stream`.
pub struct RtCommandChannel {
    cmd_rx: rtrb::Consumer<RtAudioCommand>,
    garbage_tx: rtrb::Producer<AudioOutGarbage>,
}

/// RT-safe multi-peer mixer engine running inside the `cpal` output callback.
pub struct RtAudioMixer {
    peers: [Option<Box<PeerOutputSlot>>; MAX_REMOTE_PEERS],
    loopback: Option<rtrb::Consumer<AudioFrame>>,
    cmd_rx: rtrb::Consumer<RtAudioCommand>,
    garbage_tx: rtrb::Producer<AudioOutGarbage>,
    state: Arc<AppSharedState>,
    channels: usize,
    /// Fixed 64-sample post-mixed mono buffer ready for arbitrary hardware callback chunk sizes.
    mixed_block: [f32; AUDIO_FRAME_SAMPLES],
    read_cursor: usize,
    /// Stack-only phase accumulators for the RT-safe Soundcheck "Test Headphones" chord.
    test_tone_phase: [f32; 3],
}

impl RtAudioMixer {
    pub fn new(channel: RtCommandChannel, state: Arc<AppSharedState>, channels: usize) -> Self {
        Self {
            peers: std::array::from_fn(|_| None),
            loopback: None,
            cmd_rx: channel.cmd_rx,
            garbage_tx: channel.garbage_tx,
            state,
            channels: channels.max(1),
            mixed_block: [0.0f32; AUDIO_FRAME_SAMPLES],
            read_cursor: AUDIO_FRAME_SAMPLES, // Force render on first sample
            test_tone_phase: [0.0; 3],
        }
    }

    #[inline]
    pub fn set_channels(&mut self, channels: usize) {
        self.channels = channels.max(1);
    }

    /// Strictly RT-safe command drain: only pointer moves, zero allocations, zero drops.
    #[inline]
    fn poll_commands(&mut self) {
        while let Ok(cmd) = self.cmd_rx.pop() {
            match cmd {
                RtAudioCommand::InstallPeer(new_slot) => {
                    let target_id = new_slot.peer_id;
                    let mut target_idx: Option<usize> = None;

                    for (idx, slot) in self.peers.iter().enumerate() {
                        if let Some(existing) = slot {
                            if existing.peer_id == target_id {
                                target_idx = Some(idx);
                                break;
                            }
                        } else if target_idx.is_none() {
                            target_idx = Some(idx);
                        }
                    }

                    if let Some(idx) = target_idx {
                        if let Some(old) = self.peers[idx].replace(new_slot) {
                            let _ = self.garbage_tx.push(AudioOutGarbage::Peer(old));
                        }
                    } else {
                        // All slots full — send back for non-RT drop.
                        let _ = self.garbage_tx.push(AudioOutGarbage::Peer(new_slot));
                    }
                }
                RtAudioCommand::RemovePeer { peer_id } => {
                    for slot in &mut self.peers {
                        if let Some(existing) = slot
                            && existing.peer_id == peer_id
                        {
                            if let Some(old) = slot.take() {
                                let _ = self.garbage_tx.push(AudioOutGarbage::Peer(old));
                            }
                            break;
                        }
                    }
                }
                RtAudioCommand::SetLoopback(consumer) => {
                    if let Some(old) = self.loopback.take() {
                        let _ = self.garbage_tx.push(AudioOutGarbage::Loopback(old));
                    }
                    self.loopback = consumer;
                }
            }
        }
    }

    /// Renders one 64-sample mono mixed block with soft-clipping (`tanh`).
    /// Strictly zero-allocation, zero-lock, zero-log.
    pub fn render_block(&mut self) {
        self.poll_commands();

        let mut mix = [0.0f32; AUDIO_FRAME_SAMPLES];

        // Mix all connected remote peers through their individual RT-safe jitter buffers.
        for slot in self.peers.iter_mut().flatten() {
            // Sync Auto / Tight / Safe / Manual jitter mode lock-free from UI.
            match slot.control.jitter_mode() {
                JITTER_MODE_AUTO => {
                    slot.jitter.set_auto_adjust(true);
                }
                JITTER_MODE_TIGHT => {
                    slot.jitter.set_auto_adjust(false);
                    if slot.jitter.target_frames() != 2 {
                        slot.jitter.set_target_frames(2);
                    }
                }
                JITTER_MODE_SAFE => {
                    slot.jitter.set_auto_adjust(false);
                    if slot.jitter.target_frames() != 6 {
                        slot.jitter.set_target_frames(6);
                    }
                }
                _ => {
                    slot.jitter.set_auto_adjust(false);
                    let target = slot.control.target_jitter_frames();
                    if slot.jitter.target_frames() != target {
                        slot.jitter.set_target_frames(target);
                    }
                }
            }

            // Drain all arriving audio packets from lock-free rtrb into this peer's jitter buffer.
            while let Ok(pkt) = slot.consumer.pop() {
                slot.jitter.push(pkt.seq_num, pkt.payload, pkt.is_muted());
            }

            // Pop exactly 64 drift-compensated samples locked to the DAC hardware clock.
            let samples = slot.jitter.pop_block_f32();
            let vol = slot.control.volume();
            let muted = slot.control.is_muted();

            let mut peak = 0.0f32;
            if !muted && vol > 0.0 {
                for i in 0..AUDIO_FRAME_SAMPLES {
                    let s = samples[i] * vol;
                    let a = s.abs();
                    if a > peak {
                        peak = a;
                    }
                    mix[i] += s;
                }
            }

            // Publish RT telemetry back to UI via relaxed atomics.
            let st = slot.jitter.stats();
            slot.control.update_rt_metrics(
                slot.jitter.target_frames(),
                st.underruns,
                st.overruns,
                st.received_packets,
                st.missing_packets,
                st.buffered_frames,
                peak.min(1.0),
                slot.jitter.learned_drift_ppm(),
            );
        }

        // RT-safe Soundcheck "Test Headphones" gentle A-major chord (zero alloc).
        let rem = self.state.test_tone_samples_left.load(Ordering::Relaxed);
        if rem > 0 {
            const FREQS: [f32; 3] = [220.0, 277.18, 329.63]; // A3, C#4, E4
            let total = AUDIO_SAMPLE_RATE as f32;
            let count = (rem as usize).min(AUDIO_FRAME_SAMPLES);
            for (i, out) in mix.iter_mut().enumerate().take(count) {
                let left = (rem as usize - i) as f32;
                let elapsed = total - left;
                let fade_in = (elapsed / 2400.0).min(1.0);
                let fade_out = (left / 6000.0).min(1.0);
                let env = fade_in * fade_out * 0.14;
                let mut chord = 0.0f32;
                for n in 0..3 {
                    chord += self.test_tone_phase[n].sin();
                    self.test_tone_phase[n] += std::f32::consts::TAU * FREQS[n] / total;
                    if self.test_tone_phase[n] > std::f32::consts::TAU {
                        self.test_tone_phase[n] -= std::f32::consts::TAU;
                    }
                }
                *out += (chord / 3.0) * env;
            }
            self.state
                .test_tone_samples_left
                .store(rem.saturating_sub(count as u32), Ordering::Relaxed);
        }

        // Diagnostic-only Step 1 local audio loopback (strictly OFF by default!).
        if let Some(lb) = &mut self.loopback {
            if self.state.local_loopback_enabled.load(Ordering::Relaxed) {
                if let Ok(frame) = lb.pop() {
                    for i in 0..AUDIO_FRAME_SAMPLES {
                        mix[i] += frame.samples[i] as f32 / 32768.0;
                    }
                }
            } else {
                // Drain silently if disabled so stale frames never accumulate.
                while lb.pop().is_ok() {}
            }
        }

        // Soft-clipping (`sample.tanh()`) protects musicians' ears when summing 2–8 tracks.
        for i in 0..AUDIO_FRAME_SAMPLES {
            self.mixed_block[i] = mix[i].tanh();
        }
        self.read_cursor = 0;
    }

    #[inline]
    fn next_sample(&mut self) -> f32 {
        if self.read_cursor >= AUDIO_FRAME_SAMPLES {
            self.render_block();
        }
        let s = self.mixed_block[self.read_cursor];
        self.read_cursor += 1;
        s
    }

    #[inline]
    pub fn process_f32(&mut self, data: &mut [f32]) {
        let ch = self.channels;
        for frame in data.chunks_mut(ch) {
            let s = self.next_sample();
            for out in frame {
                *out = s;
            }
        }
    }

    #[inline]
    pub fn process_i16(&mut self, data: &mut [i16]) {
        let ch = self.channels;
        for frame in data.chunks_mut(ch) {
            let s = (self.next_sample().clamp(-1.0, 1.0) * 32767.0) as i16;
            for out in frame {
                *out = s;
            }
        }
    }

    #[inline]
    pub fn process_u16(&mut self, data: &mut [u16]) {
        let ch = self.channels;
        for frame in data.chunks_mut(ch) {
            let s = ((self.next_sample().clamp(-1.0, 1.0) * 32767.0) as i32 + 32768) as u16;
            for out in frame {
                *out = s;
            }
        }
    }
}

/// Hands `RtAudioMixer` back to a shared return slot ONLY on `Drop` (when the `cpal::Stream` is
/// destroyed off the RT thread), enabling seamless output device switching without disconnecting
/// peers or touching any Mutex during audio callbacks.
struct MixerReturnGuard {
    mixer: Option<RtAudioMixer>,
    return_slot: Arc<Mutex<Option<RtAudioMixer>>>,
}

impl Drop for MixerReturnGuard {
    fn drop(&mut self) {
        if let Some(mixer) = self.mixer.take()
            && let Ok(mut guard) = self.return_slot.lock()
        {
            *guard = Some(mixer);
        }
    }
}

/// Builds a real-time `cpal` output stream with strict RT-safe mixing callbacks.
/// When the returned `Stream` is dropped, the `RtAudioMixer` (with all connected peers'
/// ring buffers and jitter buffers intact) is returned into `return_slot`.
pub fn build_output_stream(
    device: &Device,
    config: &StreamConfig,
    sample_format: SampleFormat,
    mut mixer: RtAudioMixer,
    return_slot: Arc<Mutex<Option<RtAudioMixer>>>,
) -> Result<Stream, AudioError> {
    mixer.set_channels(config.channels as usize);
    let mut guard = MixerReturnGuard {
        mixer: Some(mixer),
        return_slot,
    };
    let err_fn = |_err: cpal::Error| {};

    let stream = match sample_format {
        SampleFormat::F32 => device.build_output_stream(
            *config,
            move |data: &mut [f32], _: &cpal::OutputCallbackInfo| {
                if let Some(m) = guard.mixer.as_mut() {
                    m.process_f32(data);
                }
            },
            err_fn,
            None,
        ),
        SampleFormat::I16 => device.build_output_stream(
            *config,
            move |data: &mut [i16], _: &cpal::OutputCallbackInfo| {
                if let Some(m) = guard.mixer.as_mut() {
                    m.process_i16(data);
                }
            },
            err_fn,
            None,
        ),
        SampleFormat::U16 => device.build_output_stream(
            *config,
            move |data: &mut [u16], _: &cpal::OutputCallbackInfo| {
                if let Some(m) = guard.mixer.as_mut() {
                    m.process_u16(data);
                }
            },
            err_fn,
            None,
        ),
        other => {
            return Err(AudioError::ConfigError(format!(
                "unsupported output sample format: {other:?}"
            )));
        }
    };

    stream.map_err(|e| AudioError::BuildStream(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixer_sums_two_peers_applies_volume_mute_and_tanh_soft_clip() {
        let state = AppSharedState::new(1, 5000);
        let (router, rt_chan) = AudioOutRouter::new();
        let mut mixer = RtAudioMixer::new(rt_chan, state, 2);

        let (mut p1_prod, p1_cons) = rtrb::RingBuffer::<AudioPacket>::new(16);
        let (mut p2_prod, p2_cons) = rtrb::RingBuffer::<AudioPacket>::new(16);
        let c1 = Arc::new(PeerAudioControl::new());
        let c2 = Arc::new(PeerAudioControl::new());
        c1.set_target_jitter_frames(1);
        c2.set_target_jitter_frames(1);
        c1.set_volume(1.0);
        c2.set_volume(1.5);

        router.send(AudioOutCommand::AddPeer {
            peer_id: 10,
            consumer: p1_cons,
            control: c1.clone(),
        });
        router.send(AudioOutCommand::AddPeer {
            peer_id: 20,
            consumer: p2_cons,
            control: c2.clone(),
        });

        // Push 16384 (~0.5) on peer 1 and 16384 (~0.5 * 1.5 = 0.75) on peer 2 -> sum = 1.25 -> tanh(1.25)
        let f = AudioFrame::new([16384i16; AUDIO_FRAME_SAMPLES]);
        p1_prod.push(AudioPacket::new(10, 0, false, f)).unwrap();
        p2_prod.push(AudioPacket::new(20, 0, false, f)).unwrap();

        let mut stereo_out = [0.0f32; AUDIO_FRAME_SAMPLES * 2];
        mixer.process_f32(&mut stereo_out);

        let expected = (0.5_f32 + 0.75_f32).tanh();
        assert!((stereo_out[0] - expected).abs() < 1e-3);
        assert!((stereo_out[1] - expected).abs() < 1e-3);
        assert!(stereo_out[0] < 1.0, "tanh soft-clipper keeps output < 1.0");

        // Now mute peer 2 and verify only peer 1 contributes
        c2.set_muted(true);
        p1_prod.push(AudioPacket::new(10, 1, false, f)).unwrap();
        p2_prod.push(AudioPacket::new(20, 1, false, f)).unwrap();

        mixer.process_f32(&mut stereo_out);
        let expected_only_p1 = 0.5_f32.tanh();
        assert!((stereo_out[0] - expected_only_p1).abs() < 1e-3);

        // Remove peer 1 and verify garbage is cleanly reaped off-RT
        router.send(AudioOutCommand::RemovePeer { peer_id: 10 });
        mixer.process_f32(&mut stereo_out);
        router.reap_garbage();
    }
}
