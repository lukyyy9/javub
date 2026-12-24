//! GPU-accelerated Video Grid (`egui` / `wgpu` TextureHandle rendering).
//!
//! Reads the latest RGBA8 frames from local and remote `VideoFrameSlot`s using strictly
//! non-blocking `try_lock()` so the 60 Hz UI thread never stalls on video decoding.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use egui::{
    Color32, ColorImage, CornerRadius, Rect, RichText, Stroke, TextureHandle, TextureOptions, Vec2,
};

use crate::state::{AppSharedState, PeerHandle, VideoFrameSlot};

const LOCAL_TEXTURE_KEY: u16 = 0;

struct CachedTexture {
    handle: TextureHandle,
    last_frame_id: u32,
}

/// Manages GPU textures (`wgpu`) for all musicians in the jam session.
#[derive(Default)]
pub struct VideoGridRenderer {
    textures: HashMap<u16, CachedTexture>,
}

impl VideoGridRenderer {
    /// Non-blocking refresh of a single video texture slot (`try_lock()` only).
    fn poll_slot(
        &mut self,
        ctx: &egui::Context,
        key: u16,
        slot: &VideoFrameSlot,
    ) -> Option<&TextureHandle> {
        if let Ok(guard) = slot.try_lock() {
            if let Some(frame) = guard.as_ref() {
                let needs_upload = self
                    .textures
                    .get(&key)
                    .map(|t| t.last_frame_id != frame.frame_id)
                    .unwrap_or(true);

                if needs_upload && frame.rgba.len() == frame.width * frame.height * 4 {
                    let color_img = ColorImage::from_rgba_unmultiplied(
                        [frame.width, frame.height],
                        &frame.rgba,
                    );
                    match self.textures.get_mut(&key) {
                        Some(cached) => {
                            cached.handle.set(color_img, TextureOptions::LINEAR);
                            cached.last_frame_id = frame.frame_id;
                        }
                        None => {
                            let handle = ctx.load_texture(
                                format!("jam_video_peer_{key}"),
                                color_img,
                                TextureOptions::LINEAR,
                            );
                            self.textures.insert(
                                key,
                                CachedTexture {
                                    handle,
                                    last_frame_id: frame.frame_id,
                                },
                            );
                        }
                    }
                }
            } else {
                self.textures.remove(&key);
            }
        }

        self.textures.get(&key).map(|c| &c.handle)
    }

    /// Removes stale GPU textures for disconnected peers.
    fn prune_disconnected(&mut self, peers: &[Arc<PeerHandle>]) {
        self.textures
            .retain(|&key, _| key == LOCAL_TEXTURE_KEY || peers.iter().any(|p| p.peer_id == key));
    }

    /// Renders the responsive 1–8 musician video grid inside the central viewport.
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        state: &AppSharedState,
        peers: &[Arc<PeerHandle>],
        show_tech: bool,
    ) {
        self.prune_disconnected(peers);
        let ctx = ui.ctx().clone();

        let _ = self.poll_slot(&ctx, LOCAL_TEXTURE_KEY, &state.local_video_slot);
        for peer in peers {
            let _ = self.poll_slot(&ctx, peer.peer_id, &peer.video_slot);
        }

        let avail = ui.available_size();
        let total_tiles = 1 + peers.len();
        let cols = match total_tiles {
            0..=1 => 1,
            2..=4 => 2,
            5..=6 => 3,
            _ => {
                if avail.x >= 960.0 {
                    4
                } else {
                    3
                }
            }
        };
        let rows = total_tiles.div_ceil(cols);

        let spacing = 10.0;
        let tile_w =
            ((avail.x - spacing * (cols.saturating_sub(1) as f32)) / cols as f32).max(160.0);
        let tile_h =
            ((avail.y - spacing * (rows.saturating_sub(1) as f32)) / rows as f32).max(110.0);

        let mut tile_idx = 0usize;
        for _row in 0..rows {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = spacing;
                for _col in 0..cols {
                    if tile_idx >= total_tiles {
                        break;
                    }
                    if tile_idx == 0 {
                        let fps = state.local_video_fps_x10.load(Ordering::Relaxed) as f32 / 10.0;
                        let kbps = state.local_video_bitrate_kbps.load(Ordering::Relaxed);
                        let muted = state.local_mic_muted.load(Ordering::Relaxed);
                        let codec_lb = state.local_video_codec_loopback.load(Ordering::Relaxed);
                        let codec_label = state.local_video_codec().label();
                        let subtitle = if fps > 0.0 {
                            if codec_lb {
                                format!("{fps:.0} fps · {codec_label} Loopback")
                            } else if show_tech {
                                format!("{fps:.1} fps · {kbps} kbps · {codec_label}")
                            } else {
                                "You".to_string()
                            }
                        } else {
                            "Camera Off".to_string()
                        };
                        let title = format!("{} (You)", state.local_display_name());
                        let tex = self.textures.get(&LOCAL_TEXTURE_KEY).map(|c| &c.handle);
                        render_video_tile(
                            ui,
                            Vec2::new(tile_w, tile_h),
                            tex,
                            &title,
                            &subtitle,
                            muted,
                            false,
                            Color32::from_rgb(46, 204, 113),
                        );
                    } else {
                        let peer = &peers[tile_idx - 1];
                        let rtt = peer.net_stats.rtt_ms();
                        let relayed = peer.net_stats.is_relayed.load(Ordering::Relaxed);
                        let rx_v = peer.net_stats.rx_video_frames.load(Ordering::Relaxed);
                        let muted = peer.audio_ctrl.is_muted();
                        let title = peer.display_name();
                        let subtitle = if show_tech {
                            format!("{rtt:.1} ms · {rx_v} vf")
                        } else if rtt > 0.0 {
                            format!("{rtt:.0} ms")
                        } else {
                            "Connecting…".to_string()
                        };
                        let tex = self.textures.get(&peer.peer_id).map(|c| &c.handle);
                        let accent = if rtt < 20.0 {
                            Color32::from_rgb(46, 204, 113)
                        } else if rtt < 50.0 {
                            Color32::from_rgb(241, 196, 15)
                        } else {
                            Color32::from_rgb(231, 76, 60)
                        };
                        render_video_tile(
                            ui,
                            Vec2::new(tile_w, tile_h),
                            tex,
                            &title,
                            &subtitle,
                            muted,
                            relayed,
                            accent,
                        );
                    }
                    tile_idx += 1;
                }
            });
            ui.add_space(spacing);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_video_tile(
    ui: &mut egui::Ui,
    size: Vec2,
    texture: Option<&TextureHandle>,
    title: &str,
    subtitle: &str,
    muted: bool,
    relayed: bool,
    accent: Color32,
) {
    let (rect, _resp) = ui.allocate_exact_size(size, egui::Sense::hover());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, CornerRadius::same(10), Color32::from_rgb(18, 21, 28));
    painter.rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(1.5, Color32::from_rgb(42, 48, 62)),
        egui::StrokeKind::Inside,
    );

    if let Some(tex) = texture {
        let tex_size = tex.resolution_vec2();
        let aspect = if tex_size.y > 0.0 {
            tex_size.x / tex_size.y
        } else {
            16.0 / 9.0
        };
        let avail_w = (rect.width() - 4.0).max(1.0);
        let avail_h = (rect.height() - 4.0).max(1.0);
        let (draw_w, draw_h) = if avail_w / avail_h > aspect {
            (avail_h * aspect, avail_h)
        } else {
            (avail_w, avail_w / aspect)
        };
        let img_rect = Rect::from_center_size(rect.center(), Vec2::new(draw_w, draw_h));
        painter.image(
            tex.id(),
            img_rect,
            Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            Color32::WHITE,
        );
    } else {
        // Friendly musician avatar circle when camera is off (audio-only jam).
        let center = rect.center() - Vec2::new(0.0, 8.0);
        let radius = (rect.height() * 0.16).clamp(20.0, 34.0);
        painter.circle_filled(center, radius, Color32::from_rgb(30, 36, 48));
        let initial = title
            .chars()
            .next()
            .unwrap_or('M')
            .to_uppercase()
            .to_string();
        painter.text(
            center,
            egui::Align2::CENTER_CENTER,
            initial,
            egui::FontId::proportional((radius * 0.78).clamp(16.0, 26.0)),
            Color32::from_rgb(180, 198, 224),
        );
    }

    // Bottom overlay bar.
    let overlay_rect = Rect::from_min_max(
        egui::pos2(rect.left() + 8.0, rect.bottom() - 36.0),
        egui::pos2(rect.right() - 8.0, rect.bottom() - 8.0),
    );
    painter.rect_filled(
        overlay_rect,
        CornerRadius::same(6),
        Color32::from_rgba_unmultiplied(12, 15, 22, 215),
    );

    painter.circle_filled(
        egui::pos2(overlay_rect.left() + 12.0, overlay_rect.center().y),
        4.5,
        if muted {
            Color32::from_rgb(231, 76, 60)
        } else {
            accent
        },
    );

    painter.text(
        egui::pos2(overlay_rect.left() + 24.0, overlay_rect.center().y),
        egui::Align2::LEFT_CENTER,
        title,
        egui::FontId::proportional(13.5),
        Color32::WHITE,
    );

    let mut right_parts = Vec::new();
    if muted {
        right_parts.push("MUTED".to_string());
    }
    if relayed {
        right_parts.push("Relayed".to_string());
    }
    if !subtitle.is_empty() {
        right_parts.push(subtitle.to_string());
    }
    let right_label = right_parts.join(" · ");

    painter.text(
        egui::pos2(overlay_rect.right() - 10.0, overlay_rect.center().y),
        egui::Align2::RIGHT_CENTER,
        RichText::new(right_label).text(),
        egui::FontId::monospace(11.5),
        if relayed {
            Color32::from_rgb(241, 196, 15)
        } else {
            Color32::from_rgb(185, 195, 212)
        },
    );
}
