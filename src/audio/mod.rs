//! Real-Time Audio World (`cpal` 48 kHz / 64 samples / `i16` mono + lock-free `rtrb`).
//!
//! Strict golden rules:
//! - Hardware direct monitoring: local input is NEVER routed to output by default.
//! - Zero heap allocations, zero Mutex/RwLock, zero I/O, and zero logging inside RT callbacks.

pub mod input;
pub mod jitter;
pub mod output;

use std::sync::{Arc, Mutex};

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{BufferSize, Device, SampleFormat, Stream, StreamConfig, SupportedStreamConfig};
use thiserror::Error;
use tracing::{info, warn};

use crate::audio::input::build_input_stream;
use crate::audio::output::{AudioOutCommand, AudioOutRouter, RtAudioMixer, build_output_stream};
use crate::protocol::{AUDIO_FRAME_SAMPLES, AUDIO_SAMPLE_RATE, AudioFrame};
use crate::state::AppSharedState;

/// Ring buffer capacity between RT `audio_in` and Network Audio TX (~42 ms max cushion).
pub const AUDIO_IN_RING_CAPACITY: usize = 32;

/// Ring buffer capacity for diagnostic local audio loopback (Step 1 verification).
pub const LOOPBACK_RING_CAPACITY: usize = 16;

#[derive(Debug, Error)]
pub enum AudioError {
    #[error("no audio input device available")]
    NoInputDevice,

    #[error("no audio output device available")]
    NoOutputDevice,

    #[error("requested audio device not found: {0}")]
    DeviceNotFound(String),

    #[error("failed to query audio device config: {0}")]
    ConfigError(String),

    #[error("failed to build audio stream: {0}")]
    BuildStream(String),

    #[error("failed to start audio stream: {0}")]
    PlayStream(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioDeviceInfo {
    pub name: String,
    pub is_default: bool,
}

/// Detects common Bluetooth headphones/headsets that introduce 100–250 ms audio delay.
pub fn is_likely_bluetooth_device(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "airpods",
        "bluetooth",
        "bluez",
        "wh-1000",
        "wf-1000",
        "bose qc",
        "quietcomfort",
        "beats",
        "galaxy buds",
        "hands-free",
        "a2dp",
        "jbl ",
        "momentum wireless",
        "px7",
        "px8",
    ];
    KEYWORDS.iter().any(|k| lower.contains(k))
}

/// Detects built-in laptop speakers that can cause acoustic feedback when jamming with a mic.
pub fn is_likely_builtin_speakers(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "macbook pro speakers",
        "macbook air speakers",
        "imac speakers",
        "mac mini speakers",
        "built-in output",
        "built-in audio analog stereo",
        "speakers (realtek",
        "speakers (high definition audio",
        "internal speakers",
    ];
    KEYWORDS.iter().any(|k| lower.contains(k))
}

/// Prefix used in UI & config to distinguish Windows ASIO drivers from WASAPI devices.
#[cfg(all(target_os = "windows", feature = "asio"))]
const ASIO_PREFIX: &str = "[ASIO] ";

#[cfg(all(target_os = "windows", feature = "asio"))]
fn asio_host() -> Option<cpal::Host> {
    cpal::host_from_id(cpal::HostId::Asio).ok()
}

/// Lists all available `cpal` audio input devices (ASIO + WASAPI on Windows with `asio` feature).
pub fn list_input_devices() -> Vec<AudioDeviceInfo> {
    let mut out = Vec::new();

    #[cfg(all(target_os = "windows", feature = "asio"))]
    if let Some(host) = asio_host()
        && let Ok(devices) = host.input_devices()
    {
        for d in devices {
            out.push(AudioDeviceInfo {
                name: format!("{ASIO_PREFIX}{d}"),
                is_default: false,
            });
        }
    }

    let host = cpal::default_host();
    let default_name = host.default_input_device().map(|d| d.to_string());
    if let Ok(devices) = host.input_devices() {
        for d in devices {
            let name = d.to_string();
            let is_default = default_name.as_deref() == Some(name.as_str());
            out.push(AudioDeviceInfo { name, is_default });
        }
    }
    out
}

/// Lists all available `cpal` audio output devices (ASIO + WASAPI on Windows with `asio` feature).
pub fn list_output_devices() -> Vec<AudioDeviceInfo> {
    let mut out = Vec::new();

    #[cfg(all(target_os = "windows", feature = "asio"))]
    if let Some(host) = asio_host()
        && let Ok(devices) = host.output_devices()
    {
        for d in devices {
            out.push(AudioDeviceInfo {
                name: format!("{ASIO_PREFIX}{d}"),
                is_default: false,
            });
        }
    }

    let host = cpal::default_host();
    let default_name = host.default_output_device().map(|d| d.to_string());
    if let Ok(devices) = host.output_devices() {
        for d in devices {
            let name = d.to_string();
            let is_default = default_name.as_deref() == Some(name.as_str());
            out.push(AudioDeviceInfo { name, is_default });
        }
    }
    out
}

/// Resolves an input device by exact name (supporting `[ASIO] ` prefix on Windows),
/// or falls back to the host default input device.
pub fn resolve_input_device(name: Option<&str>) -> Result<(Device, String), AudioError> {
    #[cfg(all(target_os = "windows", feature = "asio"))]
    if let Some(target) = name
        && let Some(raw_name) = target.strip_prefix(ASIO_PREFIX)
    {
        if let Some(host) = asio_host()
            && let Ok(mut devices) = host.input_devices()
            && let Some(found) = devices.find(|d| d.to_string() == raw_name)
        {
            return Ok((found, target.to_string()));
        }
        return Err(AudioError::DeviceNotFound(target.to_string()));
    }

    let host = cpal::default_host();
    if let Some(target) = name {
        if let Ok(mut devices) = host.input_devices()
            && let Some(found) = devices.find(|d| d.to_string() == target)
        {
            let resolved = found.to_string();
            return Ok((found, resolved));
        }
        return Err(AudioError::DeviceNotFound(target.to_string()));
    }
    let dev = host
        .default_input_device()
        .ok_or(AudioError::NoInputDevice)?;
    let resolved = dev.to_string();
    Ok((dev, resolved))
}

/// Resolves an output device by exact name (supporting `[ASIO] ` prefix on Windows),
/// or falls back to the host default output device.
pub fn resolve_output_device(name: Option<&str>) -> Result<(Device, String), AudioError> {
    #[cfg(all(target_os = "windows", feature = "asio"))]
    if let Some(target) = name
        && let Some(raw_name) = target.strip_prefix(ASIO_PREFIX)
    {
        if let Some(host) = asio_host()
            && let Ok(mut devices) = host.output_devices()
            && let Some(found) = devices.find(|d| d.to_string() == raw_name)
        {
            return Ok((found, target.to_string()));
        }
        return Err(AudioError::DeviceNotFound(target.to_string()));
    }

    let host = cpal::default_host();
    if let Some(target) = name {
        if let Ok(mut devices) = host.output_devices()
            && let Some(found) = devices.find(|d| d.to_string() == target)
        {
            let resolved = found.to_string();
            return Ok((found, resolved));
        }
        return Err(AudioError::DeviceNotFound(target.to_string()));
    }
    let dev = host
        .default_output_device()
        .ok_or(AudioError::NoOutputDevice)?;
    let resolved = dev.to_string();
    Ok((dev, resolved))
}

/// Selects the optimal stream configuration targeting 48 kHz and 64-sample fixed buffer.
/// Prefers `i16` or `f32` at 48 kHz; falls back cleanly to device default if 48 kHz is unsupported.
pub fn select_low_latency_config(
    device: &Device,
    is_input: bool,
) -> Result<(StreamConfig, SampleFormat), AudioError> {
    let default_cfg: SupportedStreamConfig = if is_input {
        device
            .default_input_config()
            .map_err(|e| AudioError::ConfigError(e.to_string()))?
    } else {
        device
            .default_output_config()
            .map_err(|e| AudioError::ConfigError(e.to_string()))?
    };

    let mut chosen_format = default_cfg.sample_format();
    let mut chosen_channels = default_cfg.channels();
    let mut chosen_rate = default_cfg.sample_rate();
    let mut supports_fixed_64 = matches!(
        default_cfg.buffer_size(),
        cpal::SupportedBufferSize::Range { min, max } if *min <= AUDIO_FRAME_SAMPLES as u32 && *max >= AUDIO_FRAME_SAMPLES as u32
    );

    let ranges: Vec<cpal::SupportedStreamConfigRange> = if is_input {
        device
            .supported_input_configs()
            .map(|it| it.collect())
            .unwrap_or_default()
    } else {
        device
            .supported_output_configs()
            .map(|it| it.collect())
            .unwrap_or_default()
    };

    // Prefer a config supporting 48 kHz with mono (for input) or stereo/mono (for output)
    // and I16/F32 sample format.
    let mut best_score: i32 = -1;
    for range in ranges {
        if range.min_sample_rate() <= AUDIO_SAMPLE_RATE
            && range.max_sample_rate() >= AUDIO_SAMPLE_RATE
        {
            let fmt_score = match range.sample_format() {
                SampleFormat::I16 => 30,
                SampleFormat::F32 => 25,
                SampleFormat::U16 => 10,
                _ => 0,
            };
            if fmt_score == 0 {
                continue;
            }
            let ch_score = if is_input {
                if range.channels() == 1 { 20 } else { 10 }
            } else if range.channels() == 2 {
                20
            } else if range.channels() == 1 {
                15
            } else {
                5
            };
            let buf_64 = matches!(
                range.buffer_size(),
                cpal::SupportedBufferSize::Range { min, max }
                    if *min <= AUDIO_FRAME_SAMPLES as u32 && *max >= AUDIO_FRAME_SAMPLES as u32
            );
            let buf_score = if buf_64 { 20 } else { 0 };
            let total = fmt_score + ch_score + buf_score;
            if total > best_score {
                best_score = total;
                chosen_format = range.sample_format();
                chosen_channels = range.channels();
                chosen_rate = AUDIO_SAMPLE_RATE;
                supports_fixed_64 = buf_64;
            }
        }
    }

    let buffer_size = if supports_fixed_64 {
        BufferSize::Fixed(AUDIO_FRAME_SAMPLES as u32)
    } else {
        BufferSize::Default
    };

    let config = StreamConfig {
        channels: chosen_channels,
        sample_rate: chosen_rate,
        buffer_size,
    };

    Ok((config, chosen_format))
}

/// Active audio engine owning the `cpal` input & output streams and lock-free routing handles.
pub struct AudioEngine {
    state: Arc<AppSharedState>,
    input_stream: Option<Stream>,
    output_stream: Option<Stream>,
    /// Holds `RtAudioMixer` whenever no output stream is running so switching output devices
    /// preserves all connected peers' lock-free ring buffers and jitter buffers seamlessly.
    parked_mixer: Arc<Mutex<Option<RtAudioMixer>>>,
    pub active_input_name: Option<String>,
    pub active_output_name: Option<String>,
    pub input_sample_rate: u32,
    pub output_sample_rate: u32,
    pub router: AudioOutRouter,
}

impl AudioEngine {
    /// Creates an `AudioEngine` and returns `(engine, audio_in_consumer)` where `audio_in_consumer`
    /// feeds the Network Audio TX bridge lock-free.
    ///
    /// Note: Starts the default output stream immediately and connects the default input stream
    /// into `audio_in_prod` (if audio devices are present on the machine).
    pub fn new(state: Arc<AppSharedState>) -> (Self, rtrb::Consumer<AudioFrame>) {
        let (audio_in_prod, audio_in_cons) =
            rtrb::RingBuffer::<AudioFrame>::new(AUDIO_IN_RING_CAPACITY);
        let (loopback_prod, loopback_cons) =
            rtrb::RingBuffer::<AudioFrame>::new(LOOPBACK_RING_CAPACITY);

        let (router, rt_channel) = AudioOutRouter::new();

        // Install the loopback consumer (only read when `state.local_loopback_enabled` is true).
        router.send(AudioOutCommand::SetLoopback {
            consumer: Some(loopback_cons),
        });

        let initial_mixer = RtAudioMixer::new(rt_channel, state.clone(), 2);
        let parked_mixer = Arc::new(Mutex::new(Some(initial_mixer)));

        let mut engine = Self {
            state: state.clone(),
            input_stream: None,
            output_stream: None,
            parked_mixer,
            active_input_name: None,
            active_output_name: None,
            input_sample_rate: AUDIO_SAMPLE_RATE,
            output_sample_rate: AUDIO_SAMPLE_RATE,
            router,
        };

        // On Windows with ASIO enabled, prefer the default ASIO interface when available and
        // seamlessly fall back to WASAPI if no ASIO driver is installed or active.
        #[cfg(all(target_os = "windows", feature = "asio"))]
        let preferred_asio: Option<String> = asio_host()
            .and_then(|h| h.default_output_device())
            .map(|d| format!("{ASIO_PREFIX}{d}"));
        #[cfg(not(all(target_os = "windows", feature = "asio")))]
        let preferred_asio: Option<String> = None;

        let mut using_asio = false;
        if let Some(ref asio_name) = preferred_asio {
            if engine.start_output_stream(Some(asio_name)).is_ok() {
                using_asio = true;
            } else {
                warn!("ASIO output '{asio_name}' unavailable, falling back to default host");
            }
        }
        if !using_asio && let Err(e) = engine.start_output_stream(None) {
            warn!("Could not start default audio output stream: {e}");
        }

        // Start default input stream (matching ASIO driver if ASIO output succeeded, else default host).
        let input_target = if using_asio {
            preferred_asio.as_deref()
        } else {
            None
        };
        if let Err(e) =
            engine.start_input_with_producers(input_target, audio_in_prod, loopback_prod)
        {
            if using_asio {
                warn!("ASIO input unavailable ({e}); falling back to default WASAPI input/output");
                engine.output_stream = None;
                let _ = engine.start_output_stream(None);
                let (fallback_in_prod, fallback_in_cons) =
                    rtrb::RingBuffer::<AudioFrame>::new(AUDIO_IN_RING_CAPACITY);
                let (fallback_lb_prod, fallback_lb_cons) =
                    rtrb::RingBuffer::<AudioFrame>::new(LOOPBACK_RING_CAPACITY);
                engine.router.send(AudioOutCommand::SetLoopback {
                    consumer: Some(fallback_lb_cons),
                });
                if let Err(e2) =
                    engine.start_input_with_producers(None, fallback_in_prod, fallback_lb_prod)
                {
                    warn!("Could not start fallback audio input stream: {e2}");
                }
                return (engine, fallback_in_cons);
            }
            warn!("Could not start default audio input stream: {e}");
        }

        (engine, audio_in_cons)
    }

    fn start_input_with_producers(
        &mut self,
        device_name: Option<&str>,
        net_prod: rtrb::Producer<AudioFrame>,
        loopback_prod: rtrb::Producer<AudioFrame>,
    ) -> Result<(), AudioError> {
        let (device, resolved_name) = resolve_input_device(device_name)?;
        let (config, sample_format) = select_low_latency_config(&device, true)?;

        info!(
            device = %resolved_name,
            sample_rate = config.sample_rate,
            channels = config.channels,
            ?config.buffer_size,
            ?sample_format,
            "Starting RT audio input stream"
        );

        let stream = build_input_stream(
            &device,
            &config,
            sample_format,
            net_prod,
            loopback_prod,
            self.state.clone(),
        )?;
        stream
            .play()
            .map_err(|e| AudioError::PlayStream(e.to_string()))?;

        self.input_sample_rate = config.sample_rate;
        self.active_input_name = Some(resolved_name);
        self.input_stream = Some(stream);
        Ok(())
    }

    fn start_output_stream(&mut self, device_name: Option<&str>) -> Result<(), AudioError> {
        let (device, resolved_name) = resolve_output_device(device_name)?;
        let (config, sample_format) = select_low_latency_config(&device, false)?;

        let mixer = self
            .parked_mixer
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .ok_or_else(|| AudioError::BuildStream("RT audio mixer unavailable".to_string()))?;

        info!(
            device = %resolved_name,
            sample_rate = config.sample_rate,
            channels = config.channels,
            ?config.buffer_size,
            ?sample_format,
            "Starting RT audio output stream"
        );

        let stream = build_output_stream(
            &device,
            &config,
            sample_format,
            mixer,
            self.parked_mixer.clone(),
        )?;
        stream
            .play()
            .map_err(|e| AudioError::PlayStream(e.to_string()))?;

        self.output_sample_rate = config.sample_rate;
        self.active_output_name = Some(resolved_name);
        self.output_stream = Some(stream);
        Ok(())
    }

    /// Rebuilds the input stream on a newly selected audio interface, returning a new
    /// `rtrb::Consumer<AudioFrame>` if the caller needs to swap the network TX bridge,
    /// OR using an existing loopback ring.
    pub fn switch_input_device(
        &mut self,
        device_name: Option<&str>,
    ) -> Result<rtrb::Consumer<AudioFrame>, AudioError> {
        // Drop old stream first to release CoreAudio/ASIO/JACK device cleanly.
        self.input_stream = None;

        let (audio_in_prod, audio_in_cons) =
            rtrb::RingBuffer::<AudioFrame>::new(AUDIO_IN_RING_CAPACITY);
        let (loopback_prod, loopback_cons) =
            rtrb::RingBuffer::<AudioFrame>::new(LOOPBACK_RING_CAPACITY);

        self.router.send(AudioOutCommand::SetLoopback {
            consumer: Some(loopback_cons),
        });

        self.start_input_with_producers(device_name, audio_in_prod, loopback_prod)?;
        Ok(audio_in_cons)
    }

    /// Switches the output audio device seamlessly while preserving all connected peers.
    pub fn switch_output_device(&mut self, device_name: Option<&str>) -> Result<(), AudioError> {
        // Dropping the old stream returns `RtAudioMixer` into `self.parked_mixer` cleanly.
        self.output_stream = None;
        self.start_output_stream(device_name)
    }
}
