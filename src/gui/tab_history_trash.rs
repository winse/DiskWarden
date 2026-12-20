use crate::foundation::platform_fs::{format_bytes, format_bytes_signed};
use crate::gui::theme_icons::*;
use crate::gui::AgentVaultApp;
use eframe::egui::{self, Align, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Stroke};

impl AgentVaultApp {
    pub fn render_history_trash_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut restore_trash_id: Option<String> = None;
        let mut purge_trash_id: Option<String> = None;
        let mut purge_expired_clicked = false;
        let mut pending_undo_op: Option<String> = None;
        let mut pending_purge_q_op: Option<String> = None;

        ScrollArea::vertical().id_salt("history_trash_scroll").show(ui, |ui| {
            // ================================================================
            // Section 1: 各盘同盘暂存回收站 (.agentvault-trash)
            // ================================================================
            Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "各盘同盘暂存回收站 (.agentvault-trash · {} 项待决)",
                                self.trash_entries.len()
                            ))
                            .size(14.0)
                            .color(TEXT_PRIMARY)
                            .strong(),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(styled_btn("刷新列表", BG_CONTROL, BORDER_CONTROL, TEXT_PRIMARY))
                                .clicked()
                            {
                                self.refresh_history_and_trash();
                            }
                            if ui
                                .add_enabled(
                                    self.busy_label.is_none(),
                                    styled_btn(
                                        "清理全部到期项",
                                        ACCENT_AMBER_BG,
                                        ACCENT_AMBER,
                                        ACCENT_AMBER_TEXT,
                                    ),
                                )
                                .clicked()
                            {
                                purge_expired_clicked = true;
                            }
                        });
                    });
                    ui.label(
                        RichText::new("L1 同盘瞬移项默认保留 48 小时后悔期，期间可 1 秒无损原路撤销还原，到期后由应用内守护后台静默回收。")
                            .color(TEXT_MUTED)
                            .size(11.5),
                    );
                    ui.add_space(8.0);

                    if self.trash_entries.is_empty() {
                        ui.label(
                            RichText::new("当前所有分区 .agentvault-trash 暂存区均为空。")
                                .color(TEXT_SECONDARY)
                                .size(12.0),
                        );
                    } else {
                        for tr in &self.trash_entries {
                            Frame::new()
                                .fill(BG_ROW_SUB)
                                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(10, 8))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        draw_pill(ui, &tr.volume_root, ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT);
                                        ui.label(
                                            RichText::new(&tr.name)
                                                .color(TEXT_PRIMARY)
                                                .size(12.5)
                                                .strong(),
                                        );
                                        ui.label(
                                            RichText::new(format_bytes(tr.disk_bytes))
                                                .color(ACCENT_CYAN_TEXT)
                                                .size(12.0)
                                                .strong(),
                                        );
                                        ui.label(
                                            RichText::new(format!(
                                                "到期: {}",
                                                &tr.expires_at[..tr.expires_at.len().min(19)]
                                            ))
                                            .color(TEXT_MUTED)
                                            .size(11.0),
                                        );
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if ui
                                                .add_enabled(
                                                    self.busy_label.is_none(),
                                                    styled_btn(
                                                        "永久销毁",
                                                        ACCENT_ROSE_BG,
                                                        ACCENT_ROSE,
                                                        ACCENT_ROSE_TEXT,
                                                    ),
                                                )
                                                .clicked()
                                            {
                                                purge_trash_id = Some(tr.id.clone());
                                            }
                                            if ui
                                                .add_enabled(
                                                    self.busy_label.is_none(),
                                                    styled_btn(
                                                        "1 秒撤销还原",
                                                        ACCENT_BLUE_BG,
                                                        ACCENT_BLUE,
                                                        ACCENT_BLUE_TEXT,
                                                    ),
                                                )
                                                .clicked()
                                            {
                                                restore_trash_id = Some(tr.id.clone());
                                            }
                                        });
                                    });
                                    ui.label(
                                        RichText::new(format!(
                                            "原路径: {}  ->  暂存位置: {}",
                                            tr.original_path, tr.trash_path
                                        ))
                                        .color(TEXT_MUTED)
                                        .size(11.0),
                                    );
                                });
                            ui.add_space(5.0);
                        }
                    }
                });

            ui.add_space(12.0);

            // ================================================================
            // Section 2: 操作审计历史与一键撤销 (operations.db)
            // ================================================================
            Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(format!(
                            "持久化操作审计历史 (operations.db · 最近 {} 条)",
                            self.history_items.len()
                        ))
                        .size(14.0)
                        .color(TEXT_PRIMARY)
                        .strong(),
                    );
                    ui.add_space(8.0);

                    if self.history_items.is_empty() {
                        ui.label(
                            RichText::new("暂无操作审计记录。")
                                .color(TEXT_SECONDARY)
                                .size(12.0),
                        );
                    } else {
                        for op in &self.history_items {
                            let can_undo = !op.dry_run
                                && op.items.iter().any(|i| {
                                    matches!(
                                        i.strategy.as_str(),
                                        "ntfs_compress" | "safe_quarantine" | "relocate_junction"
                                    ) && i.status == "success"
                                        && !i.undone
                                });
                            let has_active_q = !op.dry_run
                                && op.items.iter().any(|i| {
                                    i.strategy == "safe_quarantine"
                                        && i.status == "success"
                                        && !i.undone
                                        && i.quarantine_path
                                            .as_deref()
                                            .map(|p| std::path::Path::new(p).exists())
                                            .unwrap_or(false)
                                });

                            Frame::new()
                                .fill(BG_ROW_SUB)
                                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(11))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(&op.operation_id)
                                                .color(TEXT_PRIMARY)
                                                .size(12.5)
                                                .strong(),
                                        );
                                        ui.label(
                                            RichText::new(&op.created_at[..op.created_at.len().min(19)])
                                                .color(TEXT_MUTED)
                                                .size(11.0),
                                        );
                                        if op.dry_run {
                                            draw_pill(ui, "Dry-Run", BG_CONTROL, TEXT_SECONDARY);
                                        }
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if can_undo {
                                                if ui
                                                    .add_enabled(
                                                        self.busy_label.is_none(),
                                                        styled_btn(
                                                            "一键撤销",
                                                            ACCENT_BLUE_BG,
                                                            ACCENT_BLUE,
                                                            ACCENT_BLUE_TEXT,
                                                        ),
                                                    )
                                                    .clicked()
                                                {
                                                    pending_undo_op = Some(op.operation_id.clone());
                                                }
                                            }
                                            if has_active_q {
                                                if ui
                                                    .add_enabled(
                                                        self.busy_label.is_none(),
                                                        styled_btn(
                                                            "清空隔离副本",
                                                            ACCENT_ROSE_BG,
                                                            ACCENT_ROSE,
                                                            ACCENT_ROSE_TEXT,
                                                        ),
                                                    )
                                                    .clicked()
                                                {
                                                    pending_purge_q_op = Some(op.operation_id.clone());
                                                }
                                            }
                                            ui.label(
                                                RichText::new(format!(
                                                    "释放 {} · {:.2}s",
                                                    format_bytes_signed(op.total_saved_disk_bytes),
                                                    op.total_duration_seconds
                                                ))
                                                .color(ACCENT_EMERALD_TEXT)
                                                .size(12.0)
                                                .strong(),
                                            );
                                        });
                                    });
                                    ui.add_space(4.0);
                                    for it in &op.items {
                                        ui.horizontal_wrapped(|ui| {
                                            draw_pill(
                                                ui,
                                                strategy_label_str(&it.strategy),
                                                BG_CONTROL,
                                                ACCENT_BLUE_TEXT,
                                            );
                                            ui.label(
                                                RichText::new(&it.path)
                                                    .color(TEXT_PRIMARY)
                                                    .size(11.5),
                                            );
                                            ui.label(
                                                RichText::new(format!(
                                                    "{} -> {} ({})",
                                                    format_bytes(it.before_disk_bytes),
                                                    format_bytes(it.after_disk_bytes),
                                                    if it.undone { "已撤销" } else { &it.status }
                                                ))
                                                .color(TEXT_SECONDARY)
                                                .size(11.0),
                                            );
                                        });
                                        if !it.message.is_empty() {
                                            ui.label(
                                                RichText::new(format!("    {}", it.message))
                                                    .color(TEXT_MUTED)
                                                    .size(10.5),
                                            );
                                        }
                                    }
                                });
                            ui.add_space(6.0);
                        }
                    }
                });
        });

        if let Some(tid) = restore_trash_id {
            self.start_restore_trash(ctx, tid);
        } else if let Some(tid) = purge_trash_id {
            self.start_purge_trash(ctx, tid);
        } else if purge_expired_clicked {
            self.start_purge_expired_trash(ctx);
        } else if let Some(op_id) = pending_undo_op {
            self.start_undo_v2_op(ctx, op_id);
        } else if let Some(op_id) = pending_purge_q_op {
            self.start_purge_v2_quarantine(ctx, op_id);
        }
    }
}
