//! Persistent musician preferences & friendly Room Code generation.
//!
//! Stored as JSON in the standard OS app-data directory so friends never have to re-select
//! their audio interface, webcam, or musician name between sessions.
//! (Never accessed on RT audio threads or the binary media wire path.)

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

/// Musician-friendly timing / jitter preset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum JitterPreset {
    /// Tight (2 frames / 2.7 ms) — best for LAN or ultra-clean fiber.
    Tight,
    /// Auto (starts at 3 frames / 4.0 ms, adapts automatically to network jitter).
    #[default]
    Auto,
    /// Safe (6 frames / 8.0 ms) — best for noisy Wi-Fi or long-distance internet.
    Safe,
}

impl JitterPreset {
    pub fn as_u8(self) -> u8 {
        match self {
            JitterPreset::Auto => 0,
            JitterPreset::Tight => 1,
            JitterPreset::Safe => 2,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => JitterPreset::Tight,
            2 => JitterPreset::Safe,
            _ => JitterPreset::Auto,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            JitterPreset::Tight => "Tight",
            JitterPreset::Auto => "Auto",
            JitterPreset::Safe => "Safe",
        }
    }
}

/// Persisted user configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub musician_name: String,
    pub instrument: String,
    pub input_device: Option<String>,
    pub output_device: Option<String>,
    pub video_source: String,
    pub listen_port: u16,
    pub signaling_server: String,
    pub last_room_code: String,
    pub jitter_preset: JitterPreset,
    pub show_advanced_stats: bool,
    pub completed_soundcheck: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        let default_name = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|s| capitalize_first(&s))
            .unwrap_or_else(|| "Musician".to_string());

        Self {
            musician_name: default_name,
            instrument: "Guitar".to_string(),
            input_device: None,
            output_device: None,
            video_source: "off".to_string(),
            listen_port: 5000,
            signaling_server: "127.0.0.1:4444".to_string(),
            last_room_code: String::new(),
            jitter_preset: JitterPreset::Auto,
            show_advanced_stats: false,
            completed_soundcheck: false,
        }
    }
}

impl AppConfig {
    /// Returns the OS-standard config file path for Jam Kyber.
    pub fn file_path() -> Option<PathBuf> {
        #[cfg(target_os = "macos")]
        {
            std::env::var_os("HOME").map(|h| {
                PathBuf::from(h)
                    .join("Library")
                    .join("Application Support")
                    .join("jam-kyber")
                    .join("config.json")
            })
        }
        #[cfg(target_os = "windows")]
        {
            std::env::var_os("APPDATA")
                .map(|a| PathBuf::from(a).join("jam-kyber").join("config.json"))
        }
        #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
        {
            std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
                .map(|base| base.join("jam-kyber").join("config.json"))
        }
    }

    /// Loads config from disk or returns sensible defaults if missing/unreadable.
    pub fn load() -> Self {
        let Some(path) = Self::file_path() else {
            return Self::default();
        };
        Self::load_from_path(&path)
    }

    pub fn load_from_path(path: &std::path::Path) -> Self {
        match std::fs::read_to_string(path) {
            Ok(raw) => match serde_json::from_str::<Self>(&raw) {
                Ok(cfg) => {
                    debug!(?path, "Loaded Jam Kyber user config");
                    cfg
                }
                Err(e) => {
                    warn!(?path, "Invalid config.json, using defaults: {e}");
                    Self::default()
                }
            },
            Err(_) => Self::default(),
        }
    }

    /// Saves config to disk atomically (best-effort).
    pub fn save(&self) {
        let Some(path) = Self::file_path() else {
            return;
        };
        let _ = self.save_to_path(&path);
    }

    pub fn save_to_path(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json =
            serde_json::to_string_pretty(self).map_err(|e| std::io::Error::other(e.to_string()))?;
        std::fs::write(path, json)
    }
}

/// Generates an easy-to-read musical room code (e.g. `GROOVE-482`, `JAZZ-719`).
pub fn generate_room_code() -> String {
    const WORDS: &[&str] = &[
        "GROOVE", "FUNK", "JAZZ", "BLUES", "TEMPO", "CHORD", "SWING", "RIFF", "PULSE", "BEAT",
        "VIBE", "SOUL", "ROCK", "SYNTH", "BASS", "JAM",
    ];
    let idx = (rand::random::<u32>() as usize) % WORDS.len();
    let num = 100 + (rand::random::<u16>() % 900);
    format!("{}-{num}", WORDS[idx])
}

/// Normalizes a user-typed room code (trims whitespace, uppercases, keeps A-Z / 0-9 / '-').
pub fn normalize_room_code(input: &str) -> String {
    input
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(24)
        .collect()
}

fn capitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_save_and_load() {
        let tmp =
            std::env::temp_dir().join(format!("jam_kyber_cfg_{}.json", rand::random::<u32>()));
        let cfg = AppConfig {
            musician_name: "Lucas".to_string(),
            instrument: "Bass".to_string(),
            jitter_preset: JitterPreset::Tight,
            completed_soundcheck: true,
            ..Default::default()
        };

        cfg.save_to_path(&tmp).expect("save config");
        let loaded = AppConfig::load_from_path(&tmp);
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(loaded, cfg);
    }

    #[test]
    fn room_code_generation_and_normalization() {
        let code = generate_room_code();
        assert!(code.contains('-'));
        assert_eq!(normalize_room_code("  groove-42! "), "GROOVE-42");
    }
}
