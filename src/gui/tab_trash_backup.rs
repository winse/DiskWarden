use crate::foundation::audit_store::TrashEntryRecord;
use crate::foundation::platform_fs::{format_bytes, format_rfc3339_local};
use crate::gui::theme_icons::*;
use crate::gui::tooltips::*;
use crate::gui::DiskWardenApp;
use chrono::{DateTime, Utc};
use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Stroke,
};
use std::collections::BTreeMap;

fn is_trash_expired(tr: &TrashEntryRecord, now: DateTime<Utc>) -> bool {
    tr.status == "staged"
        && DateTime::parse_from_rfc3339(&tr.expires_at)
            .map(|dt| dt.with_timezone(&Utc) <= now)
            .unwrap_or(false)
}

impl DiskWardenApp {
    pub fn render_trash_backup_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut restore_trash_id: Option<String> = None;
        let mut purge_trash_id: Option<String> = None;
        let mut open_explorer_path: Option<String> = None;
        let mut open_detail_op_id: Option<String> = None;
        let mut toggle_all_trash = false;

        let now = Utc::now();
        let mut vol_counts: BTreeMap<String, (usize, u64)> = BTreeMap::new();
        let mut expired_cnt = 0usize;
        for tr in &self.trash_entries {
            let entry = vol_counts.entry(tr.volume_root.clone()).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += tr.disk_bytes;
            if is_trash_expired(tr, now) {
                expired_cnt += 1;
            }
        }
        // 若当前选中的卷过滤器在当前列表中已不存在，则自动清空
        if let Some(vf) = &self.trash_volume_filter {
            if !vol_counts.contains_key(vf) {
                self.trash_volume_filter = None;
            }
        }

        // 固定顶部汇总与筛选栏
        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    draw_pill(
                        ui,
                        &format!(
                            "待决备份 {} 项 · {}",
                            self.staged_trash_count,
                            format_bytes(self.staged_trash_bytes)
                        ),
                        ACCENT_EMERALD_BG,
                        ACCENT_EMERALD_TEXT,
                    );
                    if expired_cnt > 0 {
                        draw_pill(
                            ui,
                            &format!("已到期可回收 {expired_cnt} 项"),
                            ACCENT_AMBER_BG,
                            ACCENT_AMBER_TEXT,
                        );
                    }
                    ui.label(
                        RichText::new("默认保留 48h 后悔期，期间 1 秒无损原路还原；确认无碍后可随时永久销毁腾出空间，每次操作均会写入「操作审计日志」。")
                            .color(TEXT_MUTED)
                            .size(11.2),
                    );
                });

                ui.add_space(7.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    // 分区筛选胶囊
                    if filter_capsule(
                        ui,
                        &format!("全部分区 ({})", self.trash_entries.len()),
                        11.2,
                        false,
                        self.trash_volume_filter.is_none(),
                        BG_CONTROL,
                        TEXT_PRIMARY,
                        SOLID_BLUE,
                        ACCENT_BLUE_TEXT,
                        Color32::WHITE,
                    )
                    .clicked()
                    {
                        self.trash_volume_filter = None;
                    }
                    for (vol, (cnt, bytes)) in &vol_counts {
                        let active = self.trash_volume_filter.as_deref() == Some(vol.as_str());
                        if filter_capsule(
                            ui,
                            &format!("{vol} ({cnt} · {})", format_bytes(*bytes)),
                            11.0,
                            false,
                            active,
                            ACCENT_EMERALD_BG,
                            ACCENT_EMERALD_TEXT,
                            SOLID_EMERALD,
                            ACCENT_EMERALD_TEXT,
                            Color32::WHITE,
                        )
                        .clicked()
                        {
                            self.trash_volume_filter = if active { None } else { Some(vol.clone()) };
                        }
                    }

                    input_tip(
                        ui.add(
                            egui::TextEdit::singleline(&mut self.trash_search)
                                .desired_width(220.0)
                                .hint_text("搜索名称、原路径或批次 ID..."),
                        ),
                        "搜索暂存备份条目",
                        "按目录/文件名、原始路径、暂存路径或来源操作 ID 快速定位。",
                        "输入关键词即时过滤下方列表。",
                    );

                    if !self.trash_search.is_empty() || self.trash_volume_filter.is_some() {
                        if ui
                            .add(compact_btn("重置", BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY))
                            .clicked()
                        {
                            self.trash_search.clear();
                            self.trash_volume_filter = None;
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if btn_tip(
                            ui.add(compact_btn(
                                if self.show_all_trash_entries {
                                    "当前：含已还原/已销毁"
                                } else {
                                    "显示已还原/已销毁"
                                },
                                if self.show_all_trash_entries {
                                    ACCENT_BLUE_BG
                                } else {
                                    BG_CONTROL
                                },
                                if self.show_all_trash_entries {
                                    ACCENT_BLUE
                                } else {
                                    BORDER_CONTROL
                                },
                                if self.show_all_trash_entries {
                                    ACCENT_BLUE_TEXT
                                } else {
                                    TEXT_PRIMARY
                                },
                            )),
                            "切换暂存备份站显示范围",
                            "在「仅显示当前待决（staged）暂存项」与「显示全部历史暂存项（含已还原/已销毁）」之间切换。",
                            "点击切换视图并刷新列表。",
                        )
                        .clicked()
                        {
                            toggle_all_trash = true;
                        }
                    });
                });
            });

        ui.add_space(10.0);

        let q_lower = self.trash_search.trim().to_ascii_lowercase();
        let filtered: Vec<&TrashEntryRecord> = self
            .trash_entries
            .iter()
            .filter(|tr| {
                if let Some(vf) = self.trash_volume_filter.as_deref() {
                    if tr.volume_root != vf {
                        return false;
                    }
                }
                if q_lower.is_empty() {
                    return true;
                }
                tr.name.to_ascii_lowercase().contains(&q_lower)
                    || tr.original_path.to_ascii_lowercase().contains(&q_lower)
                    || tr.trash_path.to_ascii_lowercase().contains(&q_lower)
                    || tr.operation_id.to_ascii_lowercase().contains(&q_lower)
                    || tr.id.to_ascii_lowercase().contains(&q_lower)
            })
            .collect();

        ScrollArea::vertical()
            .id_salt("trash_backup_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if filtered.is_empty() {
                    Frame::new()
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::same(18))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                RichText::new(if self.trash_entries.is_empty() {
                                    "当前所有分区 .diskwarden-trash 暂存备份区均为空。"
                                } else {
                                    "当前分区或关键词筛选下没有匹配的暂存备份项。"
                                })
                                .color(TEXT_SECONDARY)
                                .size(12.2),
                            );
                        });
                    return;
                }

                for tr in &filtered {
                    let is_staged = tr.status == "staged";
                    let expired = is_trash_expired(tr, now);
                    let border_col = if expired {
                        Color32::from_rgba_unmultiplied(
                            ACCENT_AMBER.r(),
                            ACCENT_AMBER.g(),
                            ACCENT_AMBER.b(),
                            130,
                        )
                    } else {
                        BORDER_SUBTLE
                    };

                    Frame::new()
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0, border_col))
                        .corner_radius(CornerRadius::same(9))
                        .inner_margin(Margin::symmetric(12, 9))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                draw_pill(
                                    ui,
                                    &tr.volume_root,
                                    ACCENT_EMERALD_BG,
                                    ACCENT_EMERALD_TEXT,
                                );
                                if !is_staged {
                                    let (s_bg, s_fg, s_lbl) = match tr.status.as_str() {
                                        "restored" => (ACCENT_BLUE_BG, ACCENT_BLUE_TEXT, "已还原"),
                                        "purged" => (BG_CONTROL, TEXT_MUTED, "已销毁"),
                                        _ => (BG_CONTROL, TEXT_SECONDARY, tr.status.as_str()),
                                    };
                                    draw_pill(ui, s_lbl, s_bg, s_fg);
                                } else if expired {
                                    draw_pill(ui, "已到期", ACCENT_AMBER_BG, ACCENT_AMBER_TEXT);
                                }
                                ui.label(
                                    RichText::new(&tr.name)
                                        .color(TEXT_PRIMARY)
                                        .size(12.6)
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
                                        format_rfc3339_local(&tr.expires_at)
                                    ))
                                    .color(if expired {
                                        ACCENT_AMBER_TEXT
                                    } else {
                                        TEXT_MUTED
                                    })
                                    .size(11.0),
                                );

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    if is_staged {
                                        if btn_tip_disabled(
                                            ui.add_enabled(
                                                self.busy_label.is_none(),
                                                styled_btn(
                                                    "永久销毁",
                                                    ACCENT_ROSE_BG,
                                                    ACCENT_ROSE,
                                                    ACCENT_ROSE_TEXT,
                                                ),
                                            ),
                                            "永久销毁该暂存备份",
                                            format!(
                                                "立即多线程彻底删除「{}」在暂存区的副本，真正释放 {} 磁盘空间（不可恢复，并写入操作审计日志）。",
                                                tr.name,
                                                format_bytes(tr.disk_bytes)
                                            ),
                                            "确认原程序运行正常、不再需要后悔备份后点击，无需等待 48 小时到期即可立即腾出空间。",
                                            "当前有后台任务正在执行，请等待完成后再销毁。",
                                        )
                                        .clicked()
                                        {
                                            purge_trash_id = Some(tr.id.clone());
                                        }
                                        if btn_tip_disabled(
                                            ui.add_enabled(
                                                self.busy_label.is_none(),
                                                styled_btn(
                                                    "1 秒撤销还原",
                                                    ACCENT_BLUE_BG,
                                                    ACCENT_BLUE,
                                                    ACCENT_BLUE_TEXT,
                                                ),
                                            ),
                                            "1 秒无损原路撤销还原",
                                            format!(
                                                "通过同盘原子重命名瞬间把「{}」（{}）无损移回原路径，零拷贝、不损文件，并写入操作审计日志。",
                                                tr.name,
                                                format_bytes(tr.disk_bytes)
                                            ),
                                            "如果发现暂存清理影响了正常开发或程序运行，点击即可 1 秒恢复原状。",
                                            "当前有后台任务正在执行，请等待完成后再还原。",
                                        )
                                        .clicked()
                                        {
                                            restore_trash_id = Some(tr.id.clone());
                                        }
                                    }
                                    if !tr.operation_id.is_empty() {
                                        if btn_tip(
                                            ui.add(compact_btn(
                                                "来源详情",
                                                BG_CONTROL,
                                                BORDER_CONTROL,
                                                TEXT_SECONDARY,
                                            )),
                                            "查看移入暂存的源操作详情",
                                            format!(
                                                "查看将此项移入暂存区的操作批次 {} 的完整详情。",
                                                tr.operation_id
                                            ),
                                            "点击打开源操作审计详情弹窗。",
                                        )
                                        .clicked()
                                        {
                                            open_detail_op_id = Some(tr.operation_id.clone());
                                        }
                                    }
                                });
                            });
                            ui.add_space(3.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0;
                                ui.label(RichText::new("原路径:").color(TEXT_MUTED).size(11.0));
                                if path_link_label(ui, &tr.original_path, 11.0, false, false) {
                                    open_explorer_path = Some(tr.original_path.clone());
                                }
                                ui.label(
                                    RichText::new("-> 暂存备份位置:").color(TEXT_MUTED).size(11.0),
                                );
                                if path_link_label(ui, &tr.trash_path, 11.0, false, false) {
                                    open_explorer_path = Some(tr.trash_path.clone());
                                }
                            });
                        });
                    ui.add_space(6.0);
                }
            });

        if toggle_all_trash {
            self.show_all_trash_entries = !self.show_all_trash_entries;
            self.refresh_history_and_trash();
        }
        if let Some(target_path) = open_explorer_path {
            self.open_path_in_explorer(&target_path);
        }
        if let Some(op_id) = open_detail_op_id {
            if !self.open_operation_detail_by_id(&op_id) {
                self.set_simple_toast(
                    format!("未在审计库中找到来源批次：{op_id}"),
                    ACCENT_AMBER_TEXT,
                );
            }
        }
        if let Some(tid) = restore_trash_id {
            self.start_restore_trash(ctx, tid);
        } else if let Some(tid) = purge_trash_id {
            self.start_purge_trash(ctx, tid);
        }
    }
}
