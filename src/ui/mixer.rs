//! Studio Console Mixer Strip per Remote Musician (`ui/mixer.rs`).
//!
//! Designed for musicians first:
//! - Musician Name · Instrument header
//! - Live post-fader VU peak meter + smooth Volume fader (`AtomicU32`)
//! - Prominent Mute button
//! - Simple Timing preset (`Tight` / `Auto` / `Safe`) with automatic jitter adaptation
//! - Clean latency signal dot (`12 ms` + optional `Relayed` pill)
//! - Expandable Tech Stats mode (`RTT`, `Loss %`, `UR`, `OR`, `B`, manual jitter `−`/`+`)

use std::sync::Arc;
use std::sync::atomic::Ordering;

use egui::{Color32, CornerRadius, ProgressBar, RichText, Stroke, Vec2};

use crate::audio::jitter::{MAX_TARGET_JITTER_FRAMES, MIN_TARGET_JITTER_FRAMES};
use crate::config::JitterPreset;
use crate::network::mesh::MeshController;
use crate::state::{JITTER_MODE_AUTO, JITTER_MODE_SAFE, JITTER_MODE_TIGHT, PeerHandle};

/// Renders the horizontal console dock with one mixer strip per connected musician.
pub fn show_mixer_dock(
    ui: &mut egui::Ui,
    peers: &[Arc<PeerHandle>],
    mesh: &MeshController,
    show_tech_stats: bool,
    active_room: Option<&str>,
) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("MIXER")
                .strong()
                .size(13.0)
                .color(Color32::from_rgb(165, 182, 208)),
        );
        ui.separator();
        ui.label(
            RichText::new(format!(
                "{} musician{} connected",
                peers.len(),
                if peers.len() == 1 { "" } else { "s" }
            ))
            .size(12.0)
            .color(Color32::from_rgb(140, 155, 178)),
        );
        if show_tech_stats {
            ui.label(
                RichText::new("· 48 kHz / 64 smp PCM · Soft-Clipper (tanh)")
                    .monospace()
                    .size(11.0)
                    .color(Color32::from_rgb(115, 128, 150)),
            );
        }
    });

    ui.add_space(6.0);

    if peers.is_empty() {
        ui.centered_and_justified(|ui| {
            let msg = if let Some(code) = active_room {
                format!("Waiting for your bandmates… Share Room Code  {code}  to jam together!")
            } else {
                "Waiting for bandmates to connect…".to_string()
            };
            ui.label(
                RichText::new(msg)
                    .size(13.5)
                    .color(Color32::from_rgb(145, 160, 185)),
            );
        });
        return;
    }

    egui::ScrollArea::horizontal().show(ui, |ui| {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            for peer in peers {
                render_peer_strip(ui, peer, mesh, show_tech_stats);
            }
        });
    });
}

fn render_peer_strip(
    ui: &mut egui::Ui,
    peer: &PeerHandle,
    mesh: &MeshController,
    show_tech_stats: bool,
) {
    let frame = egui::Frame::new()
        .fill(Color32::from_rgb(22, 26, 35))
        .stroke(Stroke::new(1.0, Color32::from_rgb(48, 56, 74)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(10));

    frame.show(ui, |ui| {
        ui.set_min_width(265.0);
        ui.set_max_width(305.0);

        let rtt_ms = peer.net_stats.rtt_ms();
        let relayed = peer.net_stats.is_relayed.load(Ordering::Relaxed);
        let verified = peer.net_stats.authenticated.load(Ordering::Relaxed);
        let sep_video = peer.net_stats.dedicated_video_conn.load(Ordering::Relaxed);
        let rtt_color = if rtt_ms < 20.0 {
            Color32::from_rgb(46, 204, 113)
        } else if rtt_ms < 50.0 {
            Color32::from_rgb(241, 196, 15)
        } else {
            Color32::from_rgb(231, 76, 60)
        };

        // Header: Musician Name + Latency badge + Auth/Relay + Disconnect button.
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(peer.display_name())
                    .strong()
                    .size(13.0)
                    .color(Color32::WHITE),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .small_button(
                        RichText::new("X")
                            .strong()
                            .color(Color32::from_rgb(200, 90, 85)),
                    )
                    .on_hover_text("Disconnect musician")
                    .clicked()
                {
                    mesh.disconnect_peer(peer.peer_id);
                }
                if relayed {
                    ui.label(
                        RichText::new("Relay")
                            .size(10.5)
                            .color(Color32::from_rgb(241, 196, 15)),
                    )
                    .on_hover_text(
                        "Currently via encrypted Iroh relay — upgrading to Direct P2P automatically",
                    );
                }
                if verified {
                    ui.label(
                        RichText::new("E2E")
                            .size(10.0)
                            .color(Color32::from_rgb(46, 204, 113)),
                    )
                    .on_hover_text("Mutually authenticated Ed25519 + channel-bound room HMAC");
                }
                if rtt_ms > 0.0 {
                    ui.label(
                        RichText::new(format!("{:.0}ms", rtt_ms))
                            .monospace()
                            .strong()
                            .size(11.0)
                            .color(rtt_color),
                    );
                }
            });
        });

        ui.add_space(4.0);

        // Live VU peak meter.
        let peak = peer.audio_ctrl.peak_level();
        let meter_color = if peak > 0.85 {
            Color32::from_rgb(231, 76, 60)
        } else if peak > 0.65 {
            Color32::from_rgb(241, 196, 15)
        } else {
            Color32::from_rgb(46, 204, 113)
        };
        ui.add(ProgressBar::new(peak).desired_height(6.0).fill(meter_color));

        ui.add_space(6.0);

        // Volume Fader (writes lock-free to `AtomicU32` as `f32::to_bits`).
        let mut vol = peer.audio_ctrl.volume();
        let db_text = if vol <= 0.001 {
            "-∞ dB".to_string()
        } else {
            format!("{:+.1} dB", 20.0 * vol.log10())
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new("Vol").size(11.5).color(Color32::LIGHT_GRAY));
            if ui
                .add(
                    egui::Slider::new(&mut vol, 0.0..=2.0)
                        .show_value(false)
                        .clamping(egui::SliderClamping::Always),
                )
                .changed()
            {
                peer.audio_ctrl.set_volume(vol);
            }
            ui.label(
                RichText::new(db_text)
                    .monospace()
                    .size(11.0)
                    .color(Color32::from_rgb(200, 210, 225)),
            );
        });

        ui.add_space(4.0);

        // Mute button + Musician-friendly Timing preset (Tight / Auto / Safe).
        let mut muted = peer.audio_ctrl.is_muted();
        let jmode = peer.audio_ctrl.jitter_mode();
        let eff_frames = peer.audio_ctrl.effective_jitter_frames();
        let eff_ms = eff_frames as f32 * (64.0 / 48.0);

        ui.horizontal(|ui| {
            let mute_btn = egui::Button::new(
                RichText::new(if muted { "MUTED" } else { "MUTE" })
                    .strong()
                    .size(11.0)
                    .color(Color32::WHITE),
            )
            .min_size(Vec2::new(56.0, 22.0))
            .fill(if muted {
                Color32::from_rgb(192, 57, 43)
            } else {
                Color32::from_rgb(45, 53, 68)
            });

            if ui.add(mute_btn).clicked() {
                muted = !muted;
                peer.audio_ctrl.set_muted(muted);
            }

            ui.separator();

            for (preset, mode_val) in [
                (JitterPreset::Tight, JITTER_MODE_TIGHT),
                (JitterPreset::Auto, JITTER_MODE_AUTO),
                (JitterPreset::Safe, JITTER_MODE_SAFE),
            ] {
                let selected = jmode == mode_val;
                let btn = egui::Button::new(RichText::new(preset.label()).size(10.5).color(
                    if selected {
                        Color32::WHITE
                    } else {
                        Color32::from_rgb(155, 168, 190)
                    },
                ))
                .fill(if selected {
                    Color32::from_rgb(46, 118, 186)
                } else {
                    Color32::from_rgb(32, 38, 50)
                });
                if ui
                    .add(btn)
                    .on_hover_text(format!("Buffer: {eff_frames} frames ({eff_ms:.1} ms)"))
                    .clicked()
                {
                    peer.audio_ctrl.set_jitter_preset(preset);
                }
            }
        });

        // Optional Tech Stats row (hidden by default for clean musician UX).
        if show_tech_stats {
            ui.add_space(5.0);
            ui.separator();

            let loss_pct = peer.audio_ctrl.loss_percent();
            let underruns = peer.audio_ctrl.underruns();
            let overruns = peer.audio_ctrl.overruns();
            let buffered = peer.audio_ctrl.buffered_frames();
            let drift_ppm = peer.audio_ctrl.drift_ppm();
            let tx_drop = peer.net_stats.tx_audio_dropped.load(Ordering::Relaxed);

            let loss_color = if loss_pct < 0.5 {
                Color32::from_rgb(46, 204, 113)
            } else if loss_pct < 3.0 {
                Color32::from_rgb(241, 196, 15)
            } else {
                Color32::from_rgb(231, 76, 60)
            };

            ui.horizontal(|ui| {
                if ui.small_button("-").clicked() && eff_frames > MIN_TARGET_JITTER_FRAMES {
                    peer.audio_ctrl.set_target_jitter_frames(eff_frames - 1);
                }
                ui.label(
                    RichText::new(format!("{eff_frames}f ({eff_ms:.1}ms)"))
                        .monospace()
                        .size(10.5)
                        .color(Color32::from_rgb(130, 210, 255)),
                );
                if ui.small_button("+").clicked() && eff_frames < MAX_TARGET_JITTER_FRAMES {
                    peer.audio_ctrl.set_target_jitter_frames(eff_frames + 1);
                }

                ui.label(
                    RichText::new(format!("Loss {loss_pct:.1}%"))
                        .monospace()
                        .size(10.5)
                        .color(loss_color),
                );
                ui.label(
                    RichText::new(format!("UR:{underruns} OR:{overruns} B:{buffered}"))
                        .monospace()
                        .size(10.0)
                        .color(Color32::from_rgb(135, 148, 170)),
                );
            });

            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("Drift:{drift_ppm:+.1}ppm · Drop:{tx_drop}"))
                        .monospace()
                        .size(10.0)
                        .color(Color32::from_rgb(135, 148, 170)),
                );
                if sep_video {
                    ui.label(
                        RichText::new("· 2xQUIC")
                            .monospace()
                            .size(10.0)
                            .color(Color32::from_rgb(110, 195, 240)),
                    )
                    .on_hover_text("Dedicated isolated QUIC connection active for video");
                }
                if !verified {
                    ui.label(
                        RichText::new("· Direct")
                            .monospace()
                            .size(10.0)
                            .color(Color32::from_rgb(241, 196, 15)),
                    )
                    .on_hover_text("Direct P2P connection without room secret");
                }
                let path_label = peer.active_path();
                if !path_label.is_empty() {
                    ui.label(
                        RichText::new(format!("· {path_label}"))
                            .monospace()
                            .size(9.5)
                            .color(Color32::from_rgb(125, 140, 165)),
                    );
                }
            });
        }
    });
}
