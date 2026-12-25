//! Main `eframe` / `egui` Desktop Application (`wgpu` backend, 60 Hz refresh).
//!
//! Two-screen Musician-First workflow — 1-click P2P over Iroh:
//! 1. **Lobby & Soundcheck Screen**: Musician Name + Instrument, Guided Soundcheck (live mic
//!    signal detection, "Test Headphones" chord, automatic Bluetooth & speaker warnings, Direct
//!    Monitor reminder), and 1-click **Create Jam Room** (auto-hosts embedded coordinator over
//!    Iroh with automatic NAT traversal -> self-contained `JAM3-...` invite code) or **Join Room**.
//! 2. **Jam Studio Screen**: Full-bleed GPU Video Grid, Invite Code pill + auto-copy button +
//!    Iroh reachability badge, `M` hotkey mute, clean bottom Mixer Console (`Tight`/`Auto`/`Safe`),
//!    toggleable Tech Stats, Connection Logs modal, and slide-out Audio/Camera drawer.

pub mod mixer;
pub mod video_grid;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use egui::{Color32, CornerRadius, ProgressBar, RichText, Stroke, Vec2};
use iroh::{EndpointAddr, EndpointId};
use tokio::sync::mpsc;

use crate::audio::{
    AudioDeviceInfo, AudioEngine, is_likely_bluetooth_device, is_likely_builtin_speakers,
    list_input_devices, list_output_devices,
};
use crate::config::{AppConfig, JitterPreset};
use crate::network::invite::JamInvite;
use crate::network::mesh::{AudioTxBridgeHandle, MeshController};
use crate::state::{AppSharedState, HostReachability};
use crate::ui::mixer::show_mixer_dock;
use crate::ui::video_grid::VideoGridRenderer;
use crate::video::capture::{VideoCaptureHandle, list_cameras};
use crate::video::{EncodedVideoFrame, VideoSourceKind};

#[derive(Clone, Copy, PartialEq, Eq)]
enum AppScreen {
    Lobby,
    Jam,
}

/// Primary `eframe::App` state for Jam Kyber.
pub struct JamApp {
    state: Arc<AppSharedState>,
    config: AppConfig,
    audio_engine: AudioEngine,
    audio_tx_bridge: AudioTxBridgeHandle,
    mesh: MeshController,
    video_tx: mpsc::Sender<EncodedVideoFrame>,
    video_capture: VideoCaptureHandle,
    video_grid: VideoGridRenderer,

    // Cached device lists.
    input_devices: Vec<AudioDeviceInfo>,
    output_devices: Vec<AudioDeviceInfo>,
    video_sources: Vec<VideoSourceKind>,

    // Screen & UI state.
    screen: AppScreen,
    show_settings_drawer: bool,
    show_logs_window: bool,
    invite_input: String,
    port_input: String,
    peer_id_input: String,
    input_error: Option<String>,
    copied_feedback_until: Option<Instant>,
    id_copied_until: Option<Instant>,
    logs_copied_until: Option<Instant>,
    auto_copy_pending: bool,
    mic_signal_verified: bool,
}

impl JamApp {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        state: Arc<AppSharedState>,
        config: AppConfig,
        audio_engine: AudioEngine,
        audio_tx_bridge: AudioTxBridgeHandle,
        mesh: MeshController,
        video_tx: mpsc::Sender<EncodedVideoFrame>,
        start_in_jam: bool,
    ) -> Self {
        apply_studio_dark_theme(&cc.egui_ctx);

        let input_devices = list_input_devices();
        let output_devices = list_output_devices();
        let video_sources = list_cameras();

        let restored_source = resolve_saved_video_source(&config.video_source, &video_sources);
        let video_capture =
            VideoCaptureHandle::start(restored_source, state.clone(), video_tx.clone());

        let port = state.listen_port.load(Ordering::Relaxed);
        let invite_input = config.last_invite_code.clone();

        Self {
            state,
            config,
            audio_engine,
            audio_tx_bridge,
            mesh,
            video_tx,
            video_capture,
            video_grid: VideoGridRenderer::default(),
            input_devices,
            output_devices,
            video_sources,
            screen: if start_in_jam {
                AppScreen::Jam
            } else {
                AppScreen::Lobby
            },
            show_settings_drawer: false,
            show_logs_window: false,
            invite_input,
            port_input: port.to_string(),
            peer_id_input: String::new(),
            input_error: None,
            copied_feedback_until: None,
            id_copied_until: None,
            logs_copied_until: None,
            auto_copy_pending: false,
            mic_signal_verified: false,
        }
    }

    fn refresh_devices(&mut self) {
        self.input_devices = list_input_devices();
        self.output_devices = list_output_devices();
        self.video_sources = list_cameras();
    }

    fn sync_and_save_config(&mut self) {
        self.state
            .set_local_identity(&self.config.musician_name, &self.config.instrument);
        self.state
            .set_default_jitter_preset(self.config.jitter_preset);
        self.config.save();
    }

    /// 1-click zero-setup Host: starts embedded room coordinator over Iroh right inside this app.
    fn create_hosted_room(&mut self) {
        self.input_error = None;
        self.config.completed_soundcheck = true;
        self.sync_and_save_config();
        self.auto_copy_pending = true;
        self.mesh.create_hosted_room();
        self.screen = AppScreen::Jam;
    }

    /// Joins a self-contained authenticated `JAM3-...` invite code.
    fn join_from_input(&mut self) {
        let trimmed = self.invite_input.trim().to_string();
        if trimmed.is_empty() {
            self.input_error = Some("Paste an Invite Code (example: JAM3-...)".to_string());
            return;
        }

        if JamInvite::decode(&trimmed).is_none() {
            self.input_error = Some(
                "Invalid Invite Code — paste the full JAM3-... code from your host".to_string(),
            );
            return;
        }

        self.input_error = None;
        self.config.last_invite_code = trimmed.clone();
        self.config.completed_soundcheck = true;
        self.sync_and_save_config();

        self.mesh.join_invite_code(trimmed);
        self.screen = AppScreen::Jam;
    }

    fn leave_current_room(&mut self) {
        self.auto_copy_pending = false;
        self.mesh.leave_room();
        self.screen = AppScreen::Lobby;
    }

    fn connect_peer_from_input(&mut self) {
        let trimmed = self.peer_id_input.trim();
        match trimmed.parse::<EndpointId>() {
            Ok(id) => {
                self.sync_and_save_config();
                self.mesh.connect_endpoint(EndpointAddr::new(id));
                self.input_error = None;
                self.screen = AppScreen::Jam;
            }
            Err(_) => {
                self.input_error = Some("Invalid Iroh Endpoint ID (64-char hex)".to_string());
            }
        }
    }

    fn render_hardware_warnings(&self, ui: &mut egui::Ui) {
        if let Some(out_name) = &self.audio_engine.active_output_name {
            if is_likely_bluetooth_device(out_name) {
                warning_banner(
                    ui,
                    "Bluetooth headphones detected — plug in wired headphones to avoid ~150 ms delay!",
                );
            } else if is_likely_builtin_speakers(out_name)
                && !self.state.local_mic_muted.load(Ordering::Relaxed)
            {
                warning_banner(
                    ui,
                    "Built-in speakers selected — use wired headphones to prevent echo & feedback.",
                );
            }
        }
    }

    fn render_audio_video_selectors(&mut self, ui: &mut egui::Ui) {
        let current_in = self
            .audio_engine
            .active_input_name
            .clone()
            .unwrap_or_else(|| "None".to_string());
        let current_out = self
            .audio_engine
            .active_output_name
            .clone()
            .unwrap_or_else(|| "None".to_string());
        let current_cam = self.video_capture.active_source.label();
        let mut selected_source: Option<VideoSourceKind> = None;

        egui::Grid::new("soundcheck_av_grid")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label(RichText::new("Audio Input").strong().size(12.0));
                egui::ComboBox::from_id_salt("audio_in_select")
                    .width(215.0)
                    .selected_text(&current_in)
                    .show_ui(ui, |ui| {
                        for dev in &self.input_devices {
                            let label = if dev.is_default {
                                format!("{} (Default)", dev.name)
                            } else {
                                dev.name.clone()
                            };
                            if ui.selectable_label(current_in == dev.name, label).clicked() {
                                match self.audio_engine.switch_input_device(Some(&dev.name)) {
                                    Ok(new_cons) => {
                                        self.audio_tx_bridge.replace_consumer(new_cons);
                                        self.config.input_device = Some(dev.name.clone());
                                        self.config.save();
                                        self.state.set_status(format!("Input: {}", dev.name));
                                    }
                                    Err(e) => {
                                        self.state.set_status(format!("Input error: {e}"));
                                    }
                                }
                            }
                        }
                    });
                ui.end_row();

                ui.label(
                    RichText::new("Input Level")
                        .size(11.5)
                        .color(Color32::from_rgb(145, 158, 180)),
                );
                let mic_peak = self.state.local_mic_peak();
                if mic_peak > 0.015 {
                    self.mic_signal_verified = true;
                }
                ui.vertical(|ui| {
                    ui.add(
                        ProgressBar::new(mic_peak)
                            .desired_width(215.0)
                            .desired_height(8.0)
                            .fill(if mic_peak > 0.85 {
                                Color32::from_rgb(231, 76, 60)
                            } else {
                                Color32::from_rgb(46, 204, 113)
                            }),
                    );
                    if self.mic_signal_verified {
                        ui.label(
                            RichText::new("Signal detected")
                                .strong()
                                .size(11.0)
                                .color(Color32::from_rgb(46, 204, 113)),
                        );
                    } else {
                        ui.label(
                            RichText::new("Play a note or speak...")
                                .size(11.0)
                                .color(Color32::from_rgb(140, 152, 175)),
                        );
                    }
                });
                ui.end_row();

                ui.label(RichText::new("Headphones").strong().size(12.0));
                egui::ComboBox::from_id_salt("audio_out_select")
                    .width(215.0)
                    .selected_text(&current_out)
                    .show_ui(ui, |ui| {
                        for dev in &self.output_devices {
                            let label = if dev.is_default {
                                format!("{} (Default)", dev.name)
                            } else {
                                dev.name.clone()
                            };
                            if ui
                                .selectable_label(current_out == dev.name, label)
                                .clicked()
                            {
                                match self.audio_engine.switch_output_device(Some(&dev.name)) {
                                    Ok(()) => {
                                        self.config.output_device = Some(dev.name.clone());
                                        self.config.save();
                                        self.state.set_status(format!("Output: {}", dev.name));
                                    }
                                    Err(e) => {
                                        self.state.set_status(format!("Output error: {e}"));
                                    }
                                }
                            }
                        }
                    });
                ui.end_row();

                ui.label("");
                ui.horizontal(|ui| {
                    if ui
                        .button("Test Headphones")
                        .on_hover_text(
                            "Plays a gentle 1-second chord to confirm your headphones work",
                        )
                        .clicked()
                    {
                        self.state.trigger_headphone_test_tone();
                    }
                    if ui.small_button("Refresh Devices").clicked() {
                        self.refresh_devices();
                    }
                });
                ui.end_row();

                ui.label(RichText::new("Camera").strong().size(12.0));
                egui::ComboBox::from_id_salt("camera_select")
                    .width(215.0)
                    .selected_text(&current_cam)
                    .show_ui(ui, |ui| {
                        for src in &self.video_sources {
                            if ui
                                .selectable_label(
                                    self.video_capture.active_source == *src,
                                    src.label(),
                                )
                                .clicked()
                            {
                                selected_source = Some(src.clone());
                            }
                        }
                    });
                ui.end_row();
            });

        if let Some(new_src) = selected_source {
            self.config.video_source = serialize_video_source(&new_src);
            self.config.save();
            self.video_capture.stop();
            self.video_capture =
                VideoCaptureHandle::start(new_src, self.state.clone(), self.video_tx.clone());
        }

        ui.add_space(4.0);
        self.render_hardware_warnings(ui);
    }

    fn show_lobby_screen(&mut self, ui: &mut egui::Ui) {
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add_space(18.0);
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new("JAM KYBER")
                            .strong()
                            .size(30.0)
                            .color(Color32::from_rgb(90, 210, 255)),
                    );
                    ui.label(
                        RichText::new("Ultra-low-latency P2P jam sessions for 2–8 musicians")
                            .size(14.0)
                            .color(Color32::from_rgb(155, 170, 195)),
                    );
                });

                ui.add_space(22.0);

                let total_w = ui.available_width().min(880.0);
                let side_pad = ((ui.available_width() - total_w) / 2.0).max(12.0);
                let card_w = ((total_w - 20.0) / 2.0).max(340.0);

                ui.horizontal_top(|ui| {
                    ui.add_space(side_pad);

                    // --- CARD 1: Quick Soundcheck ---
                    studio_card(ui, card_w, |ui| {
                        ui.label(
                            RichText::new("1. Quick Soundcheck")
                                .strong()
                                .size(16.0)
                                .color(Color32::WHITE),
                        );
                        ui.add_space(10.0);

                        let mut identity_changed = false;
                        egui::Grid::new("soundcheck_identity_grid")
                            .num_columns(2)
                            .spacing([12.0, 8.0])
                            .show(ui, |ui| {
                                ui.label(RichText::new("Your Name").strong().size(12.0));
                                if ui
                                    .add(
                                        egui::TextEdit::singleline(&mut self.config.musician_name)
                                            .desired_width(215.0)
                                            .hint_text("e.g. Lucas"),
                                    )
                                    .changed()
                                {
                                    identity_changed = true;
                                }
                                ui.end_row();

                                ui.label(RichText::new("Instrument").strong().size(12.0));
                                if ui
                                    .add(
                                        egui::TextEdit::singleline(&mut self.config.instrument)
                                            .desired_width(215.0)
                                            .hint_text("e.g. Guitar, Bass, Drums"),
                                    )
                                    .changed()
                                {
                                    identity_changed = true;
                                }
                                ui.end_row();
                            });
                        if identity_changed {
                            self.sync_and_save_config();
                        }

                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(8.0);

                        self.render_audio_video_selectors(ui);

                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(
                                "Tip: Turn ON Direct Monitor on your audio interface to hear yourself with 0 ms delay.",
                            )
                            .size(11.0)
                            .color(Color32::from_rgb(130, 150, 175)),
                        );
                    });

                    ui.add_space(20.0);

                    // --- CARD 2: 1-Click Host or Join ---
                    studio_card(ui, card_w, |ui| {
                        ui.label(
                            RichText::new("2. Start Jamming")
                                .strong()
                                .size(16.0)
                                .color(Color32::WHITE),
                        );
                        ui.add_space(12.0);

                        let create_btn = egui::Button::new(
                            RichText::new("Create Jam Room")
                                .strong()
                                .size(15.0)
                                .color(Color32::WHITE),
                        )
                        .min_size(Vec2::new((card_w - 40.0).max(200.0), 44.0))
                        .fill(Color32::from_rgb(38, 138, 92));

                        if ui.add(create_btn).clicked() {
                            self.create_hosted_room();
                        }

                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(
                                "Hosts the room right inside your app with automatic Internet NAT traversal (Iroh P2P hole-punching + encrypted relay fallback) and copies an authenticated Invite Code for your bandmates.",
                            )
                            .size(11.5)
                            .color(Color32::from_rgb(140, 152, 175)),
                        );

                        ui.add_space(16.0);
                        ui.separator();
                        ui.add_space(12.0);

                        ui.label(
                            RichText::new("Join a Friend's Room")
                                .strong()
                                .size(14.0)
                                .color(Color32::WHITE),
                        );
                        ui.add_space(6.0);

                        let mut do_join = false;
                        ui.horizontal(|ui| {
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut self.invite_input)
                                    .desired_width((card_w - 138.0).max(160.0))
                                    .font(egui::FontId::monospace(13.0))
                                    .hint_text("Paste JAM3-... invite code"),
                            );
                            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                do_join = true;
                            }
                            let join_btn = egui::Button::new(
                                RichText::new("Join")
                                    .strong()
                                    .size(14.0)
                                    .color(Color32::WHITE),
                            )
                            .min_size(Vec2::new(80.0, 32.0))
                            .fill(Color32::from_rgb(46, 118, 186));
                            if ui.add(join_btn).clicked() {
                                do_join = true;
                            }
                        });
                        if do_join {
                            self.join_from_input();
                        }

                        if let Some(err) = &self.input_error {
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(err)
                                    .size(11.5)
                                    .color(Color32::from_rgb(231, 76, 60)),
                            );
                        }

                        ui.add_space(16.0);
                        ui.separator();
                        ui.add_space(6.0);

                        egui::CollapsingHeader::new(
                            RichText::new("Advanced (Direct Peer ID)")
                                .size(11.5)
                                .color(Color32::from_rgb(150, 165, 190)),
                        )
                        .default_open(false)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("Direct Iroh Endpoint ID (no invite code):").size(11.5),
                            );
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.peer_id_input)
                                        .desired_width(175.0)
                                        .hint_text("Peer EndpointId..."),
                                );
                                if ui.button("Connect").clicked() {
                                    self.connect_peer_from_input();
                                }
                            });
                        });
                    });
                });

                ui.add_space(14.0);
                ui.vertical_centered(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(self.state.status())
                                .size(11.5)
                                .color(Color32::from_rgb(130, 145, 168)),
                        );
                        ui.separator();
                        if ui
                            .selectable_label(self.show_logs_window, "Connection Logs")
                            .clicked()
                        {
                            self.show_logs_window = !self.show_logs_window;
                        }
                    });
                });
            });
        });
    }

    fn show_jam_screen(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let peers = self.state.peers_snapshot();
        let shareable_invite = self.state.shareable_invite();
        let reachability = self.state.host_reachability();

        // Auto-copy the final Invite Code to clipboard once UPnP + STUN / IPv6 discovery completes!
        if self.auto_copy_pending
            && matches!(
                reachability,
                HostReachability::InternetAndLan
                    | HostReachability::InternetIpv6AndLan
                    | HostReachability::LanOnly
            )
            && let Some(code) = &shareable_invite
        {
            ctx.copy_text(code.clone());
            self.copied_feedback_until = Some(Instant::now() + Duration::from_secs(3));
            self.auto_copy_pending = false;
        }

        // Keyboard shortcut: press `M` (when no text field has focus) to toggle Mic Mute!
        if !ctx.egui_wants_keyboard_input() && ctx.input(|i| i.key_pressed(egui::Key::M)) {
            let cur = self.state.local_mic_muted.load(Ordering::Relaxed);
            self.state.local_mic_muted.store(!cur, Ordering::Relaxed);
        }

        // 1. Clean Top Studio Bar.
        egui::Panel::top("jam_top_bar")
            .exact_size(48.0)
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.label(
                        RichText::new("JAM KYBER")
                            .strong()
                            .size(15.5)
                            .color(Color32::from_rgb(90, 210, 255)),
                    );

                    ui.separator();

                    // Invite Code + Iroh Reachability Status + Copy Button.
                    if reachability == HostReachability::SettingUp {
                        paint_status_dot(ui, Color32::from_rgb(241, 196, 15));
                        ui.label(
                            RichText::new("Connecting to Iroh relay...")
                                .size(12.0)
                                .color(Color32::from_rgb(241, 196, 15)),
                        );
                    } else if let Some(code) = &shareable_invite {
                        match reachability {
                            HostReachability::InternetAndLan => {
                                paint_status_dot(ui, Color32::from_rgb(46, 204, 113));
                                ui.label(
                                    RichText::new("Internet + LAN (Iroh)")
                                        .size(11.5)
                                        .color(Color32::from_rgb(46, 204, 113)),
                                )
                                .on_hover_text(
                                    "Iroh P2P active with automatic IPv4/IPv6 hole-punching and encrypted relay fallback — bandmates can join from anywhere with zero router setup.",
                                );
                            }
                            HostReachability::InternetIpv6AndLan => {
                                paint_status_dot(ui, Color32::from_rgb(46, 204, 113));
                                ui.label(
                                    RichText::new("IPv6 + LAN")
                                        .size(11.5)
                                        .color(Color32::from_rgb(46, 204, 113)),
                                );
                            }
                            HostReachability::LanOnly => {
                                paint_status_dot(ui, Color32::from_rgb(241, 196, 15));
                                ui.label(
                                    RichText::new("LAN Ready (Relay offline)")
                                        .size(11.5)
                                        .color(Color32::from_rgb(241, 196, 15)),
                                )
                                .on_hover_text(
                                    "Iroh relay is offline right now — works on same Wi-Fi/LAN. Check your internet connection or open Logs for details.",
                                );
                            }
                            _ => {
                                let ok = self.state.room_server_connected.load(Ordering::Relaxed);
                                let col = if ok {
                                    Color32::from_rgb(46, 204, 113)
                                } else {
                                    Color32::from_rgb(241, 196, 15)
                                };
                                paint_status_dot(ui, col);
                                ui.label(
                                    RichText::new(if ok { "Connected" } else { "Joining..." })
                                        .size(11.5)
                                        .color(col),
                                );
                            }
                        }

                        let copied_recently = self
                            .copied_feedback_until
                            .is_some_and(|t| Instant::now() < t);
                        let copy_btn = egui::Button::new(
                            RichText::new(if copied_recently {
                                "Invite Copied!"
                            } else {
                                "Copy Invite Code"
                            })
                            .strong()
                            .size(11.5)
                            .color(Color32::WHITE),
                        )
                        .fill(if copied_recently {
                            Color32::from_rgb(38, 138, 92)
                        } else {
                            Color32::from_rgb(46, 118, 186)
                        });

                        if ui
                            .add(copy_btn)
                            .on_hover_text(format!("Code: {code}"))
                            .clicked()
                        {
                            ctx.copy_text(code.clone());
                            self.copied_feedback_until =
                                Some(Instant::now() + Duration::from_secs(2));
                        }
                    } else {
                        paint_status_dot(ui, Color32::from_rgb(46, 204, 113));
                        ui.label(
                            RichText::new("Iroh P2P Direct")
                                .monospace()
                                .size(12.0)
                                .color(Color32::from_rgb(46, 204, 113)),
                        );
                    }

                    ui.separator();

                    // Big Mic Mute Toggle (M hotkey) + live VU meter.
                    let mut mic_muted = self.state.local_mic_muted.load(Ordering::Relaxed);
                    let mic_btn = egui::Button::new(
                        RichText::new(if mic_muted {
                            "MIC MUTED (M)"
                        } else {
                            "MIC LIVE (M)"
                        })
                        .strong()
                        .size(11.5)
                        .color(Color32::WHITE),
                    )
                    .fill(if mic_muted {
                        Color32::from_rgb(192, 57, 43)
                    } else {
                        Color32::from_rgb(35, 130, 82)
                    });
                    if ui.add(mic_btn).clicked() {
                        mic_muted = !mic_muted;
                        self.state
                            .local_mic_muted
                            .store(mic_muted, Ordering::Relaxed);
                    }

                    let mic_peak = if mic_muted {
                        0.0
                    } else {
                        self.state.local_mic_peak()
                    };
                    ui.add(
                        ProgressBar::new(mic_peak)
                            .desired_width(78.0)
                            .desired_height(10.0)
                            .fill(if mic_peak > 0.85 {
                                Color32::from_rgb(231, 76, 60)
                            } else {
                                Color32::from_rgb(46, 204, 113)
                            }),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let leave_btn = egui::Button::new(
                            RichText::new("Leave Room")
                                .strong()
                                .size(11.5)
                                .color(Color32::WHITE),
                        )
                        .fill(Color32::from_rgb(155, 48, 48));
                        if ui.add(leave_btn).clicked() {
                            self.leave_current_room();
                        }

                        if ui
                            .selectable_label(self.show_logs_window, "Logs")
                            .on_hover_text("Open live network & NAT diagnostic logs")
                            .clicked()
                        {
                            self.show_logs_window = !self.show_logs_window;
                        }

                        if ui
                            .selectable_label(self.show_settings_drawer, "Audio / Cam")
                            .clicked()
                        {
                            self.show_settings_drawer = !self.show_settings_drawer;
                        }

                        if ui
                            .selectable_label(self.config.show_advanced_stats, "Tech Stats")
                            .clicked()
                        {
                            self.config.show_advanced_stats = !self.config.show_advanced_stats;
                            self.config.save();
                        }
                    });
                });
            });

        // 2. Optional Slide-out Audio / Camera / Direct IP Drawer.
        if self.show_settings_drawer {
            egui::Panel::left("jam_settings_drawer")
                .default_size(295.0)
                .min_size(260.0)
                .max_size(360.0)
                .show(ui, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.add_space(6.0);
                        ui.label(RichText::new("AUDIO & CAMERA").strong().size(13.0));
                        ui.separator();

                        self.render_audio_video_selectors(ui);

                        ui.add_space(10.0);
                        ui.separator();
                        ui.label(RichText::new("Default Timing Preset").strong().size(12.0));
                        ui.horizontal(|ui| {
                            for preset in
                                [JitterPreset::Tight, JitterPreset::Auto, JitterPreset::Safe]
                            {
                                if ui
                                    .selectable_label(
                                        self.config.jitter_preset == preset,
                                        preset.label(),
                                    )
                                    .clicked()
                                {
                                    self.config.jitter_preset = preset;
                                    self.sync_and_save_config();
                                }
                            }
                        });

                        ui.add_space(10.0);
                        ui.separator();
                        ui.label(
                            RichText::new("Direct Peer ID (Optional)")
                                .strong()
                                .size(12.0),
                        );
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.peer_id_input)
                                    .desired_width(160.0)
                                    .hint_text("Iroh EndpointId..."),
                            );
                            if ui.button("Connect").clicked() {
                                self.connect_peer_from_input();
                            }
                        });

                        if let Some(err) = &self.input_error {
                            ui.label(
                                RichText::new(err)
                                    .size(11.0)
                                    .color(Color32::from_rgb(231, 76, 60)),
                            );
                        }

                        ui.add_space(12.0);
                        egui::CollapsingHeader::new(
                            RichText::new("Developer / Diagnostics")
                                .size(11.5)
                                .color(Color32::from_rgb(145, 158, 180)),
                        )
                        .default_open(false)
                        .show(ui, |ui| {
                            if let Some(addr) = self.state.local_endpoint_addr() {
                                let id_str = addr.id.to_string();
                                let short_id = id_str[..id_str.len().min(16)].to_string();
                                let copied_id =
                                    self.id_copied_until.is_some_and(|t| Instant::now() < t);
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("ID: {short_id}…"))
                                            .monospace()
                                            .size(10.5)
                                            .color(Color32::from_rgb(160, 185, 220)),
                                    );
                                    if ui
                                        .small_button(if copied_id { "Copied!" } else { "Copy ID" })
                                        .clicked()
                                    {
                                        ctx.copy_text(id_str.clone());
                                        self.id_copied_until =
                                            Some(Instant::now() + Duration::from_secs(2));
                                    }
                                });
                            }

                            ui.horizontal(|ui| {
                                ui.label("Listen Port:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.port_input)
                                        .desired_width(68.0),
                                );
                                if ui.button("Bind").clicked()
                                    && let Ok(p) = self.port_input.trim().parse::<u16>()
                                {
                                    self.config.listen_port = p;
                                    self.config.save();
                                    self.mesh.start_server(p);
                                }
                            });

                            let mut lb = self.state.local_loopback_enabled.load(Ordering::Relaxed);
                            if ui
                                .checkbox(&mut lb, "Local Audio Loopback (test only)")
                                .changed()
                            {
                                self.state
                                    .local_loopback_enabled
                                    .store(lb, Ordering::Relaxed);
                            }

                            let mut codec_lb = self
                                .state
                                .local_video_codec_loopback
                                .load(Ordering::Relaxed);
                            if ui
                                .checkbox(&mut codec_lb, "Local H.264 encode->decode preview")
                                .changed()
                            {
                                self.state
                                    .local_video_codec_loopback
                                    .store(codec_lb, Ordering::Relaxed);
                            }

                            ui.label(
                                RichText::new(format!(
                                    "In: {} Hz · Out: {} Hz · TX: {} fr",
                                    self.audio_engine.input_sample_rate,
                                    self.audio_engine.output_sample_rate,
                                    self.state.local_audio_tx_frames.load(Ordering::Relaxed)
                                ))
                                .monospace()
                                .size(10.5)
                                .color(Color32::from_rgb(130, 142, 165)),
                            );
                        });
                    });
                });
        }

        // 3. Bottom Mixer Console Dock.
        let dock_h = if self.config.show_advanced_stats {
            196.0
        } else {
            148.0
        };
        egui::Panel::bottom("jam_mixer_dock")
            .exact_size(dock_h)
            .show(ui, |ui| {
                ui.add_space(4.0);
                show_mixer_dock(
                    ui,
                    &peers,
                    &self.mesh,
                    self.config.show_advanced_stats,
                    shareable_invite.as_deref(),
                );
            });

        // 4. Center Video Grid Viewport (GPU wgpu textures).
        egui::CentralPanel::default().show(ui, |ui| {
            self.video_grid
                .show(ui, &self.state, &peers, self.config.show_advanced_stats);
        });
    }
    fn show_logs_modal(&mut self, ctx: &egui::Context) {
        if !self.show_logs_window {
            return;
        }
        let mut open = self.show_logs_window;
        egui::Window::new("Connection & Network Logs")
            .open(&mut open)
            .default_size([720.0, 360.0])
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let copied = self.logs_copied_until.is_some_and(|t| Instant::now() < t);
                    let copy_btn = egui::Button::new(
                        RichText::new(if copied { "Logs Copied!" } else { "Copy Logs" })
                            .strong()
                            .size(12.0)
                            .color(Color32::WHITE),
                    )
                    .fill(if copied {
                        Color32::from_rgb(38, 138, 92)
                    } else {
                        Color32::from_rgb(46, 118, 186)
                    });
                    if ui.add(copy_btn).clicked() {
                        ctx.copy_text(self.state.logs_as_text());
                        self.logs_copied_until = Some(Instant::now() + Duration::from_secs(2));
                    }
                    if ui.button("Clear").clicked() {
                        self.state.clear_logs();
                    }
                    if let Some(p) = AppConfig::log_file_path() {
                        ui.label(
                            RichText::new(format!("File: {}", p.display()))
                                .monospace()
                                .size(10.5)
                                .color(Color32::from_rgb(135, 148, 170)),
                        );
                    }
                });
                ui.separator();
                let lines = self.state.logs_snapshot();
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for line in &lines {
                            let color = if line.contains("REJECTED")
                                || line.contains("failed")
                                || line.contains("timed out")
                                || line.contains("No reply")
                            {
                                Color32::from_rgb(241, 148, 138)
                            } else if line.contains("[AUTH]")
                                || line.contains("connected")
                                || line.contains("Direct P2P")
                                || line.contains("Relay -> Direct")
                                || line.contains("Iroh endpoint ready")
                            {
                                Color32::from_rgb(130, 224, 170)
                            } else {
                                Color32::from_rgb(200, 210, 226)
                            };
                            ui.label(RichText::new(line).monospace().size(11.0).color(color));
                        }
                    });
            });
        self.show_logs_window = open;
    }
}

impl eframe::App for JamApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        ui.ctx().request_repaint_after(Duration::from_millis(16));
        self.audio_engine.router.reap_garbage();

        match self.screen {
            AppScreen::Lobby => self.show_lobby_screen(ui),
            AppScreen::Jam => self.show_jam_screen(ui),
        }
        self.show_logs_modal(ui.ctx());
    }

    fn on_exit(&mut self) {
        self.config.save();
        self.video_capture.stop();
        self.mesh.shutdown();
    }
}

fn studio_card(ui: &mut egui::Ui, width: f32, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(Color32::from_rgb(20, 24, 33))
        .stroke(Stroke::new(1.0, Color32::from_rgb(44, 52, 68)))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::same(18))
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.set_width((width - 36.0).max(260.0));
                ui.set_min_height(370.0);
                add_contents(ui);
            });
        });
}

fn paint_status_dot(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}

fn warning_banner(ui: &mut egui::Ui, message: &str) {
    egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(241, 196, 15, 28))
        .stroke(Stroke::new(1.0, Color32::from_rgb(220, 170, 20)))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::same(8))
        .show(ui, |ui| {
            ui.label(
                RichText::new(format!("Warning: {message}"))
                    .size(11.5)
                    .color(Color32::from_rgb(248, 212, 84)),
            );
        });
}

fn serialize_video_source(src: &VideoSourceKind) -> String {
    match src {
        VideoSourceKind::Off => "off".to_string(),
        VideoSourceKind::TestPattern => "test".to_string(),
        VideoSourceKind::Camera { name, .. } => format!("cam:{name}"),
    }
}

fn resolve_saved_video_source(saved: &str, available: &[VideoSourceKind]) -> VideoSourceKind {
    if saved == "test" {
        return VideoSourceKind::TestPattern;
    }
    if let Some(cam_name) = saved.strip_prefix("cam:")
        && let Some(found) = available
            .iter()
            .find(|s| matches!(s, VideoSourceKind::Camera { name, .. } if name == cam_name))
    {
        return found.clone();
    }
    VideoSourceKind::Off
}

fn apply_studio_dark_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = Color32::from_rgb(14, 17, 23);
    visuals.window_fill = Color32::from_rgb(18, 22, 30);
    visuals.faint_bg_color = Color32::from_rgb(22, 26, 36);
    visuals.extreme_bg_color = Color32::from_rgb(10, 12, 17);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(30, 36, 48);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(42, 50, 66);
    visuals.widgets.active.bg_fill = Color32::from_rgb(56, 130, 195);
    ctx.set_visuals(visuals);

    let mut style = (*ctx.global_style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    ctx.set_global_style(style);
}
