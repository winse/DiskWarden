use crate::foundation::guard::orphan_reaper::terminate_verified_orphan;
use crate::foundation::platform_fs::format_bytes;
use crate::foundation::types::{GovernanceAction, GovernanceNode, LockEvidence};
use crate::gui::theme_icons::*;
use crate::gui::AgentVaultApp;
use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Sense, Stroke,
    Vec2,
};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct PreflightModalState {
    pub items: Vec<PreflightModalItem>,
    pub has_hard_blocker: bool,
    pub total_reclaim_est: u64,
    pub has_irreversible: bool,
    pub has_vhdx_uac: bool,
    pub confirm_irreversible: bool,
    pub confirming_orphan: Option<(u32, String, String)>, // (pid, name, target_path)
}

#[derive(Debug, Clone)]
pub struct PreflightModalItem {
    pub node: GovernanceNode,
    pub action: GovernanceAction,
    pub destination: Option<String>,
    pub live_locks: Vec<LockEvidence>,
}

impl AgentVaultApp {
    pub fn render_preflight_modal(&mut self, ctx: &egui::Context) {
        let Some(mut modal) = self.preflight_modal.clone() else {
            return;
        };

        // 暗色背景遮罩
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("v3_preflight_scrim"))
            .order(egui::Order::Middle)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click());
                ui.painter().rect_filled(
                    rect,
                    CornerRadius::ZERO,
                    Color32::from_rgba_unmultiplied(4, 8, 18, 190),
                );
            });

        let mut close_clicked = false;
        let mut run_dry = false;
        let mut run_exec = false;
        let mut recheck_clicked = false;
        let mut orphan_reap_exec: Option<(u32, String)> = None;

        egui::Window::new("五维路径风控预检 · SafetyGuard Pre-flight")
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(true)
            .default_width(780.0)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .frame(
                Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0, BORDER_CONTROL))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(16)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if modal.has_hard_blocker {
                        draw_pill(ui, "存在硬性风控阻断", ACCENT_ROSE_BG, ACCENT_ROSE_TEXT);
                    } else {
                        draw_pill(ui, "风控预检通过", ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT);
                    }
                    ui.label(
                        RichText::new(format!(
                            "已选 {} 项 · 预计可释放 {}",
                            modal.items.len(),
                            format_bytes(modal.total_reclaim_est)
                        ))
                        .color(TEXT_PRIMARY)
                        .size(13.0)
                        .strong(),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(styled_btn("重新检测锁", BG_CONTROL, BORDER_CONTROL, TEXT_PRIMARY))
                            .clicked()
                        {
                            recheck_clicked = true;
                        }
                    });
                });

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(8.0);

                ScrollArea::vertical()
                    .id_salt("v3_preflight_scroll")
                    .max_height(400.0)
                    .show(ui, |ui| {
                        for item in &modal.items {
                            let (t_bg, t_fg, t_lbl) = tier_badge_style(item.node.effective_tier);
                            let (a_bg, a_fg) = action_badge_style(item.action);
                            Frame::new()
                                .fill(BG_ROW_SUB)
                                .stroke(Stroke::new(
                                    1.0,
                                    if item.live_locks.iter().any(|l| l.is_hard_blocker) {
                                        ACCENT_ROSE
                                    } else {
                                        BORDER_SUBTLE
                                    },
                                ))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(10))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal_wrapped(|ui| {
                                        draw_pill(ui, t_lbl, t_bg, t_fg);
                                        draw_pill(ui, item.action.label(), a_bg, a_fg);
                                        ui.label(
                                            RichText::new(&item.node.name)
                                                .color(TEXT_PRIMARY)
                                                .size(12.5)
                                                .strong(),
                                        );
                                        ui.label(
                                            RichText::new(format_bytes(
                                                item.node.reclaimable_bytes.max(item.node.disk_bytes),
                                            ))
                                            .color(ACCENT_CYAN_TEXT)
                                            .size(12.0),
                                        );
                                    });
                                    ui.label(
                                        RichText::new(&item.node.path)
                                            .color(TEXT_MUTED)
                                            .size(11.0),
                                    );
                                    if !item.node.keep_file_globs.is_empty() {
                                        ui.label(
                                            RichText::new(format!(
                                                "自动保留交付物: {:?}",
                                                item.node.keep_file_globs
                                            ))
                                            .color(ACCENT_EMERALD_TEXT)
                                            .size(11.0),
                                        );
                                    }

                                    for lk in &item.live_locks {
                                        ui.add_space(4.0);
                                        Frame::new()
                                            .fill(if lk.is_hard_blocker {
                                                ACCENT_ROSE_BG
                                            } else {
                                                ACCENT_AMBER_BG
                                            })
                                            .corner_radius(CornerRadius::same(6))
                                            .inner_margin(Margin::symmetric(8, 5))
                                            .show(ui, |ui| {
                                                ui.set_width(ui.available_width());
                                                ui.horizontal_wrapped(|ui| {
                                                    ui.label(
                                                        RichText::new(&lk.summary)
                                                            .color(if lk.is_hard_blocker {
                                                                ACCENT_ROSE_TEXT
                                                            } else {
                                                                ACCENT_AMBER_TEXT
                                                            })
                                                            .size(11.5)
                                                            .strong(),
                                                    );
                                                    // 僵尸孤儿进程：提供需人工二次确认的手动收割按钮（绝不自动杀！）
                                                    if lk.is_orphan_reapable {
                                                        if let Some(pid) = lk.pid {
                                                            let pname = lk
                                                                .process_name
                                                                .clone()
                                                                .unwrap_or_else(|| "orphan".into());
                                                            let is_confirming = modal
                                                                .confirming_orphan
                                                                .as_ref()
                                                                .map(|(p, _, _)| *p == pid)
                                                                .unwrap_or(false);
                                                            if is_confirming {
                                                                if ui
                                                                    .add(styled_btn(
                                                                        &format!("确认结束孤儿 PID {pid}?"),
                                                                        ACCENT_ROSE,
                                                                        ACCENT_ROSE_TEXT,
                                                                        Color32::WHITE,
                                                                    ))
                                                                    .clicked()
                                                                {
                                                                    orphan_reap_exec = Some((
                                                                        pid,
                                                                        item.node.path.clone(),
                                                                    ));
                                                                }
                                                                if ui
                                                                    .add(styled_btn(
                                                                        "取消",
                                                                        BG_CONTROL,
                                                                        BORDER_CONTROL,
                                                                        TEXT_SECONDARY,
                                                                    ))
                                                                    .clicked()
                                                                {
                                                                    modal.confirming_orphan = None;
                                                                }
                                                            } else if ui
                                                                .add(styled_btn(
                                                                    "结束僵尸孤儿进程并解锁",
                                                                    ACCENT_AMBER_BG,
                                                                    ACCENT_AMBER,
                                                                    ACCENT_AMBER_TEXT,
                                                                ))
                                                                .clicked()
                                                            {
                                                                modal.confirming_orphan = Some((
                                                                    pid,
                                                                    pname,
                                                                    item.node.path.clone(),
                                                                ));
                                                            }
                                                        }
                                                    }
                                                });
                                                ui.label(
                                                    RichText::new(&lk.detail)
                                                        .color(TEXT_SECONDARY)
                                                        .size(11.0),
                                                );
                                                if let (Some(rf), Some(rl), Some(sn)) =
                                                    (&lk.ref_file, lk.ref_line, &lk.ref_snippet)
                                                {
                                                    ui.label(
                                                        RichText::new(format!(
                                                            "引用代码行 {rf}:{rl}  ->  {sn}"
                                                        ))
                                                        .color(ACCENT_AMBER_TEXT)
                                                        .size(10.5),
                                                    );
                                                }
                                            });
                                    }
                                });
                            ui.add_space(6.0);
                        }
                    });

                ui.add_space(8.0);
                if modal.has_vhdx_uac {
                    Frame::new()
                        .fill(ACCENT_AMBER_BG)
                        .stroke(Stroke::new(1.0, ACCENT_AMBER))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("注意：执行 WSL2 / Docker .vhdx 紧缩将自动关闭 WSL (wsl --shutdown) 并按需弹出一次 Windows UAC 提权确认。")
                                    .color(ACCENT_AMBER_TEXT)
                                    .size(11.5),
                            );
                        });
                    ui.add_space(6.0);
                }

                if modal.has_irreversible {
                    sleek_checkbox(
                        ui,
                        &mut modal.confirm_irreversible,
                        "我已知晓包含不可逆直删或紧缩动作，且已核对上方风控与保留规则",
                    );
                    ui.add_space(6.0);
                }

                ui.separator();
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(styled_btn("关闭", BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY))
                        .clicked()
                    {
                        close_clicked = true;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let can_exec = !modal.has_hard_blocker
                            && (!modal.has_irreversible || modal.confirm_irreversible)
                            && self.busy_label.is_none();
                        let exec_btn = styled_btn(
                            if modal.has_hard_blocker {
                                "存在阻断锁，请先解锁"
                            } else {
                                "确认执行治理"
                            },
                            if can_exec { ACCENT_BLUE } else { BG_CONTROL },
                            if can_exec {
                                ACCENT_BLUE_TEXT
                            } else {
                                BORDER_SUBTLE
                            },
                            if can_exec { Color32::WHITE } else { TEXT_MUTED },
                        );
                        if ui.add_enabled(can_exec, exec_btn).clicked() {
                            run_exec = true;
                        }
                        if ui
                            .add_enabled(
                                self.busy_label.is_none(),
                                styled_btn("Dry-Run 演练", BG_CONTROL, BORDER_CONTROL, TEXT_PRIMARY),
                            )
                            .clicked()
                        {
                            run_dry = true;
                        }
                    });
                });
            });

        if close_clicked {
            self.preflight_modal = None;
        } else if let Some((pid, tpath)) = orphan_reap_exec {
            match terminate_verified_orphan(pid, Path::new(&tpath)) {
                Ok(msg) => {
                    self.status_toast = Some((msg, ACCENT_EMERALD_TEXT));
                }
                Err(e) => {
                    self.status_toast = Some((e, ACCENT_ROSE_TEXT));
                }
            }
            self.preflight_modal = Some(modal);
            self.start_preflight_selected(ctx);
        } else if recheck_clicked {
            self.preflight_modal = Some(modal);
            self.start_preflight_selected(ctx);
        } else if run_dry {
            self.preflight_modal = Some(modal);
            self.start_execute_preflight(ctx, true);
        } else if run_exec {
            self.preflight_modal = Some(modal);
            self.start_execute_preflight(ctx, false);
        } else {
            self.preflight_modal = Some(modal);
        }
    }
}
