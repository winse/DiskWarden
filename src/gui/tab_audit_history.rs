use crate::foundation::platform_fs::{
    format_bytes, format_bytes_signed, format_rfc3339_local, system_path_exists_cached,
};
use crate::gui::theme_icons::*;
use crate::gui::tooltips::*;
use crate::gui::{DiskWardenApp, HistoryCategoryFilter};
use crate::models::DiffReport;
use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Stroke,
};

fn category_matches(filter: HistoryCategoryFilter, op: &DiffReport) -> bool {
    match filter {
        HistoryCategoryFilter::All => true,
        HistoryCategoryFilter::Governance => op.effective_category() == "governance",
        HistoryCategoryFilter::Guardian => op.effective_category() == "guardian",
        HistoryCategoryFilter::TrashUndo => op.effective_category() == "trash_undo",
        HistoryCategoryFilter::System => op.effective_category() == "system",
    }
}

fn history_matches_query(op: &DiffReport, q: &str) -> bool {
    if q.is_empty() {
        return true;
    }
    if op.operation_id.to_ascii_lowercase().contains(q)
        || op.effective_title().to_ascii_lowercase().contains(q)
        || op.effective_source_label().to_ascii_lowercase().contains(q)
        || op.effective_summary().to_ascii_lowercase().contains(q)
        || op.trigger_reason.to_ascii_lowercase().contains(q)
        || op
            .guardian_run_id
            .as_deref()
            .map(|g| g.to_ascii_lowercase().contains(q))
            .unwrap_or(false)
    {
        return true;
    }
    op.items.iter().any(|it| {
        it.path.to_ascii_lowercase().contains(q)
            || it.item_name.to_ascii_lowercase().contains(q)
            || it.tool_id.to_ascii_lowercase().contains(q)
            || it.strategy.to_ascii_lowercase().contains(q)
            || strategy_label_str(&it.strategy)
                .to_ascii_lowercase()
                .contains(q)
            || it.message.to_ascii_lowercase().contains(q)
            || it.affected_paths.iter().any(|ap| {
                ap.path.to_ascii_lowercase().contains(q)
                    || ap.note.to_ascii_lowercase().contains(q)
                    || ap
                        .target_path
                        .as_deref()
                        .map(|t| t.to_ascii_lowercase().contains(q))
                        .unwrap_or(false)
            })
    })
}

impl DiskWardenApp {
    pub fn render_audit_history_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut pending_undo_op: Option<String> = None;
        let mut pending_purge_q_op: Option<String> = None;
        let mut open_explorer_path: Option<String> = None;
        let mut open_detail_report: Option<DiffReport> = None;
        let mut load_more_clicked = false;

        // 统计各分类条数
        let mut cnt_all = 0usize;
        let mut cnt_gov = 0usize;
        let mut cnt_grd = 0usize;
        let mut cnt_tu = 0usize;
        let mut cnt_sys = 0usize;
        for op in &self.history_items {
            cnt_all += 1;
            match op.effective_category() {
                "governance" => cnt_gov += 1,
                "guardian" => cnt_grd += 1,
                "trash_undo" => cnt_tu += 1,
                _ => cnt_sys += 1,
            }
        }

        // 固定顶部筛选工具栏（不随列表滚动消失）
        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let cats = [
                        (
                            HistoryCategoryFilter::All,
                            format!("全部记录 ({cnt_all})"),
                            BG_CONTROL,
                            TEXT_PRIMARY,
                            SOLID_BLUE,
                            ACCENT_BLUE_TEXT,
                        ),
                        (
                            HistoryCategoryFilter::Governance,
                            format!("空间治理 ({cnt_gov})"),
                            ACCENT_BLUE_BG,
                            ACCENT_BLUE_TEXT,
                            SOLID_BLUE,
                            ACCENT_BLUE_TEXT,
                        ),
                        (
                            HistoryCategoryFilter::Guardian,
                            format!("自动守护 ({cnt_grd})"),
                            ACCENT_CYAN_BG,
                            ACCENT_CYAN_TEXT,
                            SOLID_CYAN,
                            ACCENT_CYAN_TEXT,
                        ),
                        (
                            HistoryCategoryFilter::TrashUndo,
                            format!("暂存与撤销 ({cnt_tu})"),
                            ACCENT_EMERALD_BG,
                            ACCENT_EMERALD_TEXT,
                            SOLID_EMERALD,
                            ACCENT_EMERALD_TEXT,
                        ),
                        (
                            HistoryCategoryFilter::System,
                            format!("系统与配置 ({cnt_sys})"),
                            ACCENT_VIOLET_BG,
                            ACCENT_VIOLET_TEXT,
                            SOLID_VIOLET,
                            ACCENT_VIOLET_TEXT,
                        ),
                    ];
                    for (cat, label, in_bg, in_fg, sol_bg, sol_bd) in cats {
                        let active = self.history_category == cat;
                        if filter_capsule(
                            ui,
                            &label,
                            11.2,
                            false,
                            active,
                            in_bg,
                            in_fg,
                            sol_bg,
                            sol_bd,
                            Color32::WHITE,
                        )
                        .clicked()
                        {
                            self.history_category = cat;
                        }
                    }

                    input_tip(
                        ui.add(
                            egui::TextEdit::singleline(&mut self.history_search)
                                .desired_width(250.0)
                                .hint_text("搜索 ID、路径、资产名或摘要..."),
                        ),
                        "搜索操作审计记录",
                        "支持按操作 ID、路径（含批量清理子路径）、资产名、策略名称或摘要实时过滤。",
                        "输入关键词即可快速定位某次清理或特定文件的操作记录。",
                    );
                    if !self.history_search.is_empty()
                        || self.history_category != HistoryCategoryFilter::All
                    {
                        if ui
                            .add(compact_btn("重置", BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY))
                            .clicked()
                        {
                            self.history_search.clear();
                            self.history_category = HistoryCategoryFilter::All;
                        }
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!(
                                "operations.db · 共 {} 条（已加载 {} 条）",
                                self.history_total_count.max(self.history_items.len()),
                                self.history_items.len()
                            ))
                            .color(TEXT_MUTED)
                            .size(11.0),
                        );
                    });
                });
            });

        ui.add_space(10.0);

        let q_lower = self.history_search.trim().to_ascii_lowercase();
        let filtered_ops: Vec<&DiffReport> = self
            .history_items
            .iter()
            .filter(|op| {
                category_matches(self.history_category, op) && history_matches_query(op, &q_lower)
            })
            .collect();

        ScrollArea::vertical()
            .id_salt("audit_history_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if filtered_ops.is_empty() {
                    Frame::new()
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::same(18))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                RichText::new(if self.history_items.is_empty() {
                                    "暂无操作审计记录。每次自动守护、空间治理、暂存还原/销毁或配置变更都会自动记录在此。"
                                } else {
                                    "当前筛选或搜索条件下没有匹配的操作记录。"
                                })
                                .color(TEXT_SECONDARY)
                                .size(12.2),
                            );
                        });
                    return;
                }

                for op in &filtered_ops {
                    let (ok_cnt, skip_cnt, fail_cnt, _dry_cnt) = op.counts();
                    let total_sub_paths: usize =
                        op.items.iter().map(|i| i.affected_paths.len()).sum();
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
                                    .map(system_path_exists_cached)
                                    .unwrap_or(false)
                        });

                    let card_border = if fail_cnt > 0 {
                        Color32::from_rgba_unmultiplied(
                            ACCENT_ROSE.r(),
                            ACCENT_ROSE.g(),
                            ACCENT_ROSE.b(),
                            135,
                        )
                    } else if skip_cnt > 0 {
                        Color32::from_rgba_unmultiplied(
                            ACCENT_AMBER.r(),
                            ACCENT_AMBER.g(),
                            ACCENT_AMBER.b(),
                            120,
                        )
                    } else {
                        BORDER_SUBTLE
                    };

                    Frame::new()
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0, card_border))
                        .corner_radius(CornerRadius::same(9))
                        .inner_margin(Margin::same(12))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                let (src_bg, src_fg) =
                                    source_badge_style(op.effective_source());
                                draw_pill(ui, op.effective_source_label(), src_bg, src_fg);
                                ui.label(
                                    RichText::new(op.effective_title())
                                        .color(TEXT_PRIMARY)
                                        .size(12.8)
                                        .strong(),
                                );
                                ui.label(
                                    RichText::new(format_rfc3339_local(&op.created_at))
                                        .color(TEXT_SECONDARY)
                                        .size(11.2),
                                );
                                if op.dry_run {
                                    draw_pill(
                                        ui,
                                        "Dry-Run",
                                        ACCENT_CYAN_BG,
                                        ACCENT_CYAN_TEXT,
                                    );
                                }
                                if fail_cnt > 0 {
                                    draw_pill(
                                        ui,
                                        &format!("失败 {fail_cnt}"),
                                        ACCENT_ROSE_BG,
                                        ACCENT_ROSE_TEXT,
                                    );
                                }
                                if skip_cnt > 0 {
                                    draw_pill(
                                        ui,
                                        &format!("跳过 {skip_cnt}"),
                                        ACCENT_AMBER_BG,
                                        ACCENT_AMBER_TEXT,
                                    );
                                }

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    if btn_tip(
                                        ui.add(styled_btn(
                                            "查看详情",
                                            ACCENT_BLUE_BG,
                                            ACCENT_BLUE,
                                            ACCENT_BLUE_TEXT,
                                        )),
                                        "查看本次操作完整详情",
                                        format!(
                                            "展开批次 {} 的全部审计信息，包括来源、具体涉及的 {} 条路径、每项大小变化、跳过/失败原因与一键复制 Markdown/JSON。",
                                            op.operation_id,
                                            total_sub_paths.max(op.items.len())
                                        ),
                                        "点击打开操作详情弹窗。",
                                    )
                                    .clicked()
                                    {
                                        open_detail_report = Some((*op).clone());
                                    }
                                    if can_undo {
                                        if btn_tip_disabled(
                                            ui.add_enabled(
                                                self.busy_label.is_none(),
                                                styled_btn(
                                                    "一键撤销",
                                                    BG_CONTROL,
                                                    ACCENT_BLUE,
                                                    ACCENT_BLUE_TEXT,
                                                ),
                                            ),
                                            "一键撤销本次可逆操作",
                                            format!(
                                                "按审计记录逆向回滚批次 {} 中所有可逆项（NTFS 透明压缩解压还原、跨盘隔离区还原、Junction 目录联接回迁原盘）。",
                                                op.operation_id
                                            ),
                                            "若治理后遇到程序路径兼容或需要恢复原始状态，点击即可自动回滚并写入新的撤销审计记录。",
                                            "当前有后台任务正在执行，请等待完成后再撤销。",
                                        )
                                        .clicked()
                                        {
                                            pending_undo_op = Some(op.operation_id.clone());
                                        }
                                    }
                                    if has_active_q {
                                        if btn_tip_disabled(
                                            ui.add_enabled(
                                                self.busy_label.is_none(),
                                                styled_btn(
                                                    "清空隔离副本",
                                                    ACCENT_ROSE_BG,
                                                    ACCENT_ROSE,
                                                    ACCENT_ROSE_TEXT,
                                                ),
                                            ),
                                            "永久清空跨盘隔离区副本",
                                            format!(
                                                "彻底删除批次 {} 保存在跨盘安全隔离区的备份副本，真正释放隔离盘空间；清空后该批次不可再从隔离区还原。",
                                                op.operation_id
                                            ),
                                            "确认被隔离项目不再需要且业务稳定运行后点击，立即腾出隔离区空间。",
                                            "当前有后台任务正在执行，请等待完成后再清空。",
                                        )
                                        .clicked()
                                        {
                                            pending_purge_q_op = Some(op.operation_id.clone());
                                        }
                                    }
                                    let saved_col = if op.total_saved_disk_bytes > 0 {
                                        ACCENT_EMERALD_TEXT
                                    } else if op.total_saved_disk_bytes < 0 {
                                        ACCENT_AMBER_TEXT
                                    } else {
                                        TEXT_SECONDARY
                                    };
                                    ui.label(
                                        RichText::new(format!(
                                            "{} · {:.2}s",
                                            if op.total_saved_disk_bytes != 0 {
                                                format!(
                                                    "空间 {}",
                                                    format_bytes_signed(op.total_saved_disk_bytes)
                                                )
                                            } else if ok_cnt > 0 {
                                                format!("{ok_cnt} 项完成")
                                            } else {
                                                format!("{} 项", op.items.len())
                                            },
                                            op.total_duration_seconds
                                        ))
                                        .color(saved_col)
                                        .size(11.8)
                                        .strong(),
                                    );
                                });
                            });

                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                ui.label(
                                    RichText::new(op.effective_summary())
                                        .color(TEXT_SECONDARY)
                                        .size(11.4),
                                );
                                ui.label(
                                    RichText::new(format!("ID: {}", op.operation_id))
                                        .monospace()
                                        .color(TEXT_MUTED)
                                        .size(10.3),
                                );
                                if total_sub_paths > 0 {
                                    ui.label(
                                        RichText::new(format!("· 具体路径 {total_sub_paths} 条"))
                                            .color(ACCENT_CYAN_TEXT)
                                            .size(10.6),
                                    );
                                }
                            });

                            if !op.items.is_empty() {
                                ui.add_space(5.0);
                                for it in op.items.iter().take(3) {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 5.0;
                                        draw_pill(
                                            ui,
                                            strategy_label_str(&it.strategy),
                                            BG_CONTROL,
                                            ACCENT_BLUE_TEXT,
                                        );
                                        let (st_bg, st_fg, st_lbl) =
                                            status_badge_style(&it.status, it.undone);
                                        draw_pill(ui, st_lbl, st_bg, st_fg);
                                        if !it.item_name.is_empty() {
                                            ui.label(
                                                RichText::new(&it.item_name)
                                                    .color(TEXT_PRIMARY)
                                                    .size(11.3)
                                                    .strong(),
                                            );
                                        }
                                        if path_link_label(ui, &it.path, 11.0, false, false) {
                                            open_explorer_path = Some(it.path.clone());
                                        }
                                        if it.before_disk_bytes > 0 || it.after_disk_bytes > 0 {
                                            ui.label(
                                                RichText::new(format!(
                                                    "{} -> {}",
                                                    format_bytes(it.before_disk_bytes),
                                                    format_bytes(it.after_disk_bytes),
                                                ))
                                                .color(TEXT_SECONDARY)
                                                .size(10.8),
                                            );
                                        }
                                        if it.affected_paths.len() > 1 {
                                            ui.label(
                                                RichText::new(format!(
                                                    "(含 {} 条具体路径)",
                                                    it.affected_paths.len()
                                                ))
                                                .color(ACCENT_CYAN_TEXT)
                                                .size(10.5),
                                            );
                                        }
                                    });
                                    if !it.message.is_empty() {
                                        ui.label(
                                            RichText::new(format!("    {}", it.message))
                                                .color(TEXT_MUTED)
                                                .size(10.5),
                                        );
                                    }
                                }
                                if op.items.len() > 3 {
                                    ui.label(
                                        RichText::new(format!(
                                            "    ... 另有 {} 项，请点击右上角「查看详情」浏览完整明细",
                                            op.items.len() - 3
                                        ))
                                        .color(ACCENT_BLUE_TEXT)
                                        .size(10.6),
                                    );
                                }
                            }
                        });
                    ui.add_space(7.0);
                }

                if self.history_items.len() < self.history_total_count {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if btn_tip(
                            ui.add(styled_btn(
                                &format!(
                                    "加载更多历史记录（已加载 {} / 共 {} 条）",
                                    self.history_items.len(),
                                    self.history_total_count
                                ),
                                BG_CONTROL,
                                BORDER_CONTROL,
                                ACCENT_BLUE_TEXT,
                            )),
                            "加载更多持久化审计历史",
                            "从 operations.db 追加读取更早的历史操作记录。",
                            "点击一次多加载 200 条记录。",
                        )
                        .clicked()
                        {
                            load_more_clicked = true;
                        }
                    });
                }
            });

        if load_more_clicked {
            self.history_limit = self.history_limit.saturating_add(200);
            self.refresh_history_and_trash();
        }
        if let Some(target_path) = open_explorer_path {
            self.open_path_in_explorer(&target_path);
        }
        if let Some(rep) = open_detail_report {
            self.open_operation_detail(rep);
        }
        if let Some(op_id) = pending_undo_op {
            self.start_undo_v2_op(ctx, op_id);
        } else if let Some(op_id) = pending_purge_q_op {
            self.start_purge_v2_quarantine(ctx, op_id);
        }
    }
}
