use crate::foundation::audit_store::{AuditStore, GuardianRunRecord};
use crate::foundation::platform_fs::{
    format_bytes, format_rfc3339_local, system_path_exists_cached,
};
use crate::foundation::types::RingKind;
use crate::gui::theme_icons::*;
use crate::gui::tooltips::*;
use crate::gui::DiskWardenApp;
use crate::models::DiffReport;
use eframe::egui::{
    self, Color32, CornerRadius, Frame, Margin, RichText, ScrollArea, Sense, Stroke, Vec2,
};
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct OperationDetailModalState {
    pub report: DiffReport,
    pub guardian_run: Option<GuardianRunRecord>,
    pub search_query: String,
    pub only_issues: bool,
    pub expanded_full_paths: HashSet<usize>,
}

impl OperationDetailModalState {
    pub fn from_report(report: DiffReport, guardian_run: Option<GuardianRunRecord>) -> Self {
        Self {
            report,
            guardian_run,
            search_query: String::new(),
            only_issues: false,
            expanded_full_paths: HashSet::new(),
        }
    }

    pub fn from_guardian_run_only(run: GuardianRunRecord) -> Self {
        let source = match run.trigger_reason.as_str() {
            "low_watermark" => "guardian_auto_low_watermark",
            "scheduled" => "guardian_auto_scheduled",
            _ => "guardian_manual",
        };
        let title_base = match run.trigger_reason.as_str() {
            "low_watermark" => "应用内守护 · 低水位自动巡检",
            "scheduled" => "应用内守护 · 定时巡检",
            _ => "手动应用内守护巡检",
        };
        let total_freed = run.l0_freed_bytes + run.expired_trash_purged_bytes;
        let report = DiffReport {
            operation_id: run
                .operation_id
                .clone()
                .unwrap_or_else(|| run.run_id.clone()),
            created_at: run.started_at.clone(),
            dry_run: run.dry_run,
            total_before_logical_bytes: total_freed,
            total_before_disk_bytes: total_freed,
            total_after_logical_bytes: 0,
            total_after_disk_bytes: 0,
            total_saved_disk_bytes: total_freed as i64,
            total_saved_percent: if total_freed > 0 { 100.0 } else { 0.0 },
            total_duration_seconds: 0.0,
            items: Vec::new(),
            source: source.into(),
            trigger_reason: run.trigger_reason.clone(),
            title: if run.dry_run {
                format!("{title_base} (Dry-Run 演练)")
            } else {
                title_base.into()
            },
            summary: run.summary.clone(),
            guardian_run_id: Some(run.run_id.clone()),
            related_operation_id: None,
            ..Default::default()
        };
        Self::from_report(report, Some(run))
    }
}

fn trigger_reason_label(reason: &str) -> &'static str {
    match reason {
        "low_watermark" => "低水位自动触发",
        "scheduled" => "定时巡检触发",
        "manual" => "手动触发",
        _ => "守护巡检",
    }
}

impl DiskWardenApp {
    /// 打开指定操作记录的完整详情弹窗（自动关联守护记录）
    pub fn open_operation_detail(&mut self, report: DiffReport) {
        let audit = AuditStore::new(self.config.history_db_path());
        let guardian_run = report
            .guardian_run_id
            .as_deref()
            .and_then(|gid| audit.get_guardian_run(gid));
        self.operation_detail_modal =
            Some(OperationDetailModalState::from_report(report, guardian_run));
    }

    /// 按 operation_id 从审计库加载并打开详情弹窗
    pub fn open_operation_detail_by_id(&mut self, operation_id: &str) -> bool {
        let audit = AuditStore::new(self.config.history_db_path());
        if let Some(rep) = audit.get_diff_report(operation_id) {
            self.open_operation_detail(rep);
            return true;
        }
        if let Some(rep) = self
            .history_items
            .iter()
            .find(|r| r.operation_id == operation_id)
            .cloned()
        {
            self.open_operation_detail(rep);
            return true;
        }
        false
    }

    /// 打开指定守护巡检记录的完整详情弹窗（优先关联完整 DiffReport，兼容历史旧记录时间戳回溯匹配）
    pub fn open_guardian_run_detail(&mut self, run: GuardianRunRecord) {
        let audit = AuditStore::new(self.config.history_db_path());
        if let Some(mut rep) = audit.find_operation_for_guardian_run(&run) {
            // 为旧版未写入来源字段的记录补全来源展示信息（仅内存视图）
            if rep.source.is_empty() {
                rep.source = match run.trigger_reason.as_str() {
                    "low_watermark" => "guardian_auto_low_watermark".into(),
                    "scheduled" => "guardian_auto_scheduled".into(),
                    _ => "guardian_manual".into(),
                };
            }
            if rep.trigger_reason.is_empty() {
                rep.trigger_reason = run.trigger_reason.clone();
            }
            if rep.guardian_run_id.is_none() {
                rep.guardian_run_id = Some(run.run_id.clone());
            }
            if rep.summary.is_empty() {
                rep.summary = run.summary.clone();
            }
            self.operation_detail_modal =
                Some(OperationDetailModalState::from_report(rep, Some(run)));
        } else {
            self.operation_detail_modal =
                Some(OperationDetailModalState::from_guardian_run_only(run));
        }
    }

    pub fn render_operation_detail_modal(&mut self, ctx: &egui::Context) {
        let Some(mut state) = self.operation_detail_modal.clone() else {
            return;
        };

        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.operation_detail_modal = None;
            return;
        }

        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("v3_op_detail_scrim"))
            .order(egui::Order::Middle)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click());
                ui.painter().rect_filled(
                    rect,
                    CornerRadius::ZERO,
                    Color32::from_rgba_unmultiplied(4, 8, 18, 195),
                );
            });

        let mut close_clicked = false;
        let mut copy_md_clicked = false;
        let mut copy_json_clicked = false;
        let mut open_explorer_path: Option<String> = None;
        let mut jump_related_op_id: Option<String> = None;
        let mut jump_history_tab = false;
        let mut pending_undo_op: Option<String> = None;
        let mut pending_purge_q_op: Option<String> = None;

        let op = state.report.clone();
        let (ok_cnt, skip_cnt, issue_cnt, dry_cnt) = op.counts();
        let partial_cnt = op.partial_count();
        let fail_cnt = issue_cnt.saturating_sub(partial_cnt);
        let total_affected_paths: usize = op.items.iter().map(|i| i.affected_paths.len()).sum();

        let can_undo = !op.dry_run
            && op.items.iter().any(|i| {
                matches!(
                    i.strategy.as_str(),
                    "ntfs_compress" | "ntfs_lzx_compress" | "safe_quarantine" | "relocate_junction"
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

        egui::Window::new("操作审计详情 · Operation Audit Detail")
            .title_bar(false)
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(true)
            .default_width(860.0)
            .min_width(640.0)
            .max_height((screen.height() - 56.0).max(460.0))
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .frame(
                Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0, BORDER_CONTROL))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(16)),
            )
            .show(ctx, |ui| {
                // 0. 顶栏
                if modal_header_bar(ui, "操作审计详情 · Operation Audit Detail", |ui| {
                    if btn_tip(
                        ui.add(styled_btn("复制 JSON", BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY)),
                        "复制原始审计记录 JSON",
                        "将本次操作的完整 JSON 审计数据（含全部涉及路径与字节统计）复制到剪贴板，便于排查或留档。",
                        "点击一键复制原始 JSON。",
                    )
                    .clicked()
                    {
                        copy_json_clicked = true;
                    }
                    if btn_tip(
                        ui.add(styled_btn(
                            "复制详情 (Markdown)",
                            BG_CONTROL,
                            BORDER_CONTROL,
                            TEXT_PRIMARY,
                        )),
                        "复制操作审计详情 (Markdown)",
                        "将本次操作的来源、时间、空间变化及每条受影响路径整理为结构化 Markdown 报告并复制到剪贴板。",
                        "点击一键复制，便于粘贴到工作记录或分享排查。",
                    )
                    .clicked()
                    {
                        copy_md_clicked = true;
                    }
                }) {
                    close_clicked = true;
                }

                // 1. 头部元数据胶囊与标题
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let (src_bg, src_fg) = source_badge_style(op.effective_source());
                    draw_pill(ui, op.effective_source_label(), src_bg, src_fg);
                    if op.dry_run {
                        draw_pill(ui, "Dry-Run 演练", ACCENT_CYAN_BG, ACCENT_CYAN_TEXT);
                    } else if partial_cnt > 0 {
                        draw_pill(ui, &format!("部分完成 {partial_cnt} 项"), ACCENT_AMBER_BG, ACCENT_AMBER_TEXT);
                    } else if fail_cnt > 0 {
                        draw_pill(ui, &format!("含 {fail_cnt} 项失败"), ACCENT_ROSE_BG, ACCENT_ROSE_TEXT);
                    } else if skip_cnt > 0 {
                        draw_pill(ui, &format!("含 {skip_cnt} 项跳过"), ACCENT_AMBER_BG, ACCENT_AMBER_TEXT);
                    } else if op.items.is_empty() {
                        draw_pill(ui, "无路径变更", BG_CONTROL, TEXT_SECONDARY);
                    } else {
                        draw_pill(ui, "执行完成", ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT);
                    }
                    ui.label(
                        RichText::new(format_rfc3339_local(&op.created_at))
                            .color(TEXT_SECONDARY)
                            .size(11.5),
                    );
                    ui.label(
                        RichText::new(format!("· 耗时 {:.2}s", op.total_duration_seconds))
                            .color(TEXT_MUTED)
                            .size(11.2),
                    );
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("ID: {}", op.operation_id))
                                .monospace()
                                .color(TEXT_MUTED)
                                .size(10.8),
                        )
                        .selectable(true),
                    );
                });

                ui.add_space(5.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(op.effective_title())
                            .color(Color32::WHITE)
                            .size(15.0)
                            .strong(),
                    );
                    if let Some(rel_id) = op.related_operation_id.as_deref().filter(|s| !s.is_empty())
                    {
                        if btn_tip(
                            ui.add(compact_btn(
                                &format!("关联原操作: {rel_id}"),
                                ACCENT_BLUE_BG,
                                ACCENT_BLUE,
                                ACCENT_BLUE_TEXT,
                            )),
                            "查看关联的原操作记录",
                            format!("本次操作关联了前置批次 {rel_id}（例如暂存还原/销毁或一键撤销的原批次）。"),
                            "点击直接切换查看原操作批次的完整审计详情。",
                        )
                        .clicked()
                        {
                            jump_related_op_id = Some(rel_id.to_string());
                        }
                    }
                });

                ui.add_space(6.0);

                // 2. KPI 指标条 + 摘要横幅
                Frame::new()
                    .fill(BG_ROW_SUB)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 14.0;
                            ui.label(
                                RichText::new(format!(
                                    "处理前 {}",
                                    format_bytes(op.total_before_disk_bytes)
                                ))
                                .color(TEXT_SECONDARY)
                                .size(12.0),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "处理后 {}",
                                    format_bytes(op.total_after_disk_bytes)
                                ))
                                .color(TEXT_SECONDARY)
                                .size(12.0),
                            );
                            let saved_col = if op.total_saved_disk_bytes > 0 {
                                ACCENT_EMERALD_TEXT
                            } else if op.total_saved_disk_bytes < 0 {
                                ACCENT_AMBER_TEXT
                            } else {
                                TEXT_SECONDARY
                            };
                            ui.label(
                                RichText::new(format!(
                                    "净空间变化 {}",
                                    op.space_label()
                                ))
                                .color(saved_col)
                                .size(12.5)
                                .strong(),
                            );
                            let dist = if op.dry_run {
                                format!("演练 {} 项 · 具体路径 {} 条", dry_cnt.max(op.items.len()), total_affected_paths)
                            } else {
                                let partial = if partial_cnt > 0 { format!(" · 部分完成 {partial_cnt}") } else { String::new() };
                                format!(
                                    "成功 {ok_cnt} · 跳过 {skip_cnt}{partial} · 失败 {fail_cnt} · 具体路径 {total_affected_paths} 条"
                                )
                            };
                            ui.label(RichText::new(dist).color(TEXT_MUTED).size(11.5));
                        });
                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(op.effective_summary())
                                    .color(TEXT_PRIMARY)
                                    .size(11.8),
                            )
                            .selectable(true)
                            .wrap(),
                        );

                        if let Some(gr) = &state.guardian_run {
                            ui.add_space(5.0);
                            Frame::new()
                                .fill(BG_INPUT)
                                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                .corner_radius(CornerRadius::same(6))
                                .inner_margin(Margin::symmetric(9, 6))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 8.0;
                                        draw_pill(
                                            ui,
                                            trigger_reason_label(&gr.trigger_reason),
                                            if gr.trigger_reason == "low_watermark" {
                                                ACCENT_ROSE_BG
                                            } else {
                                                ACCENT_CYAN_BG
                                            },
                                            if gr.trigger_reason == "low_watermark" {
                                                ACCENT_ROSE_TEXT
                                            } else {
                                                ACCENT_CYAN_TEXT
                                            },
                                        );
                                        ui.label(
                                            RichText::new(format!(
                                                "守护巡检 {} · L0 自动直清 {} 项 ({}) · 到期暂存清理 {} · 待手动处理提醒 {}",
                                                gr.run_id,
                                                gr.l0_purged_items,
                                                format_bytes(gr.l0_freed_bytes),
                                                format_bytes(gr.expired_trash_purged_bytes),
                                                format_bytes(gr.l2_alert_bytes)
                                            ))
                                            .color(TEXT_SECONDARY)
                                            .size(11.0),
                                        );
                                    });
                                });
                        }
                    });

                // 3. 路径/条目搜索过滤栏（条目较多时自动显示）
                if op.items.len() > 1 || total_affected_paths > 5 {
                    ui.add_space(7.0);
                    ui.horizontal(|ui| {
                        input_tip(
                            ui.add(
                                egui::TextEdit::singleline(&mut state.search_query)
                                    .desired_width(280.0)
                                    .hint_text("过滤资产名、路径、规则或说明..."),
                            ),
                            "按关键词筛选本次操作明细",
                            "支持按资产名称、具体文件路径、规则 ID 或结果说明实时过滤下方明细。",
                            "输入路径片段或文件名即可快速定位。",
                        );
                        if skip_cnt > 0 || issue_cnt > 0 {
                            btn_tip(
                                sleek_checkbox(ui, &mut state.only_issues, "仅看需要核对的项目"),
                                "显示部分完成、跳过及失败项",
                                "查看部分完成、待核对、受保护或执行失败的条目及相关原因。",
                                "勾选聚焦异常项，取消恢复显示全部。",
                            );
                        }
                        if !state.search_query.is_empty() || state.only_issues {
                            if ui
                                .add(compact_btn("重置过滤", BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY))
                                .clicked()
                            {
                                state.search_query.clear();
                                state.only_issues = false;
                            }
                        }
                    });
                }

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(8.0);

                // 4. 明细滚动区
                let body_max_h = (screen.height() - 335.0).clamp(210.0, 470.0);
                let q_lower = state.search_query.trim().to_ascii_lowercase();
                ScrollArea::vertical()
                    .id_salt(("v3_op_detail_scroll", &op.operation_id))
                    .max_height(body_max_h)
                    .show(ui, |ui| {
                        if op.items.is_empty() {
                            Frame::new()
                                .fill(BG_ROW_SUB)
                                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(12))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.label(
                                        RichText::new("本次操作未触发具体磁盘路径改动。")
                                            .color(TEXT_PRIMARY)
                                            .size(12.5)
                                            .strong(),
                                    );
                                    ui.add_space(3.0);
                                    ui.label(
                                        RichText::new(
                                            "例如：应用内守护巡检未发现符合冷却期的 L0 自动直清项与到期暂存项，或旧版历史记录尚未写入单项明细。完整结果请参考上方摘要。",
                                        )
                                        .color(TEXT_MUTED)
                                        .size(11.3),
                                    );
                                });
                            return;
                        }

                        let mut shown = 0usize;
                        for (idx, it) in op.items.iter().enumerate() {
                            if state.only_issues
                                && !matches!(it.status.as_str(), "failed" | "partial" | "skipped" | "blocked")
                                && !it
                                    .affected_paths
                                    .iter()
                                    .any(|p| p.needs_attention())
                            {
                                continue;
                            }
                            if !q_lower.is_empty() {
                                let top_match = it.item_name.to_ascii_lowercase().contains(&q_lower)
                                    || it.path.to_ascii_lowercase().contains(&q_lower)
                                    || it.tool_id.to_ascii_lowercase().contains(&q_lower)
                                    || it.strategy.to_ascii_lowercase().contains(&q_lower)
                                    || it.message.to_ascii_lowercase().contains(&q_lower);
                                let sub_match = it.affected_paths.iter().any(|ap| {
                                    ap.path.to_ascii_lowercase().contains(&q_lower)
                                        || ap.note.to_ascii_lowercase().contains(&q_lower)
                                        || ap
                                            .target_path
                                            .as_deref()
                                            .map(|t| t.to_ascii_lowercase().contains(&q_lower))
                                            .unwrap_or(false)
                                });
                                if !top_match && !sub_match {
                                    continue;
                                }
                            }
                            shown += 1;

                            let border_col = match it.status.as_str() {
                                "failed" => ACCENT_ROSE,
                                "partial" | "skipped" => ACCENT_AMBER,
                                _ => BORDER_SUBTLE,
                            };

                            Frame::new()
                                .fill(BG_ROW_SUB)
                                .stroke(Stroke::new(1.0, border_col))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(11))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());

                                    // 条目头部：环徽章 + 策略 + 状态 + 资产名 + 右侧空间变化
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        if let Some(rk) = RingKind::from_code(&it.ring) {
                                            let (br, _) = ui.allocate_exact_size(
                                                Vec2::new(24.0, 18.0),
                                                Sense::hover(),
                                            );
                                            paint_ring_badge(ui.painter(), br, rk);
                                        }
                                        draw_pill(
                                            ui,
                                            strategy_label_str(&it.strategy),
                                            ACCENT_BLUE_BG,
                                            ACCENT_BLUE_TEXT,
                                        );
                                        let (st_bg, st_fg, st_lbl) =
                                            status_badge_style(&it.status, it.undone);
                                        draw_pill(ui, st_lbl, st_bg, st_fg);

                                        let display_name = if !it.item_name.is_empty() {
                                            it.item_name.clone()
                                        } else if !it.tool_id.is_empty() {
                                            format!("{} ({})", it.tool_id, strategy_label_str(&it.strategy))
                                        } else {
                                            it.path.clone()
                                        };
                                        ui.label(
                                            RichText::new(display_name)
                                                .color(TEXT_PRIMARY)
                                                .size(12.6)
                                                .strong(),
                                        );
                                        if !it.tool_id.is_empty() {
                                            ui.label(
                                                RichText::new(format!("[{}]", it.tool_id))
                                                    .monospace()
                                                    .color(TEXT_MUTED)
                                                    .size(10.5),
                                            );
                                        }
                                    });

                                    ui.add_space(4.0);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 10.0;
                                        ui.label(
                                            RichText::new(format!(
                                                "占用变化：{} -> {}",
                                                format_bytes(it.before_disk_bytes),
                                                format_bytes(it.after_disk_bytes),
                                            ))
                                            .color(TEXT_SECONDARY)
                                            .size(11.2),
                                        );
                                        let delta_col = if it.saved_disk_bytes > 0 {
                                            ACCENT_EMERALD_TEXT
                                        } else if it.saved_disk_bytes < 0 {
                                            ACCENT_AMBER_TEXT
                                        } else {
                                            TEXT_MUTED
                                        };
                                        ui.label(
                                            RichText::new(format!(
                                                "净变化 {}",
                                                it.space_label()
                                            ))
                                            .color(delta_col)
                                            .size(11.3)
                                            .strong(),
                                        );
                                        ui.label(
                                            RichText::new(format!("耗时 {:.3}s", it.duration_seconds))
                                                .color(TEXT_MUTED)
                                                .size(10.8),
                                        );
                                    });

                                    // 主路径
                                    ui.add_space(3.0);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 5.0;
                                        ui.label(
                                            RichText::new("主路径:").color(TEXT_MUTED).size(11.0),
                                        );
                                        if path_link_label(ui, &it.path, 11.0, false, true) {
                                            open_explorer_path = Some(it.path.clone());
                                        }
                                    });

                                    if let Some(qp) = &it.quarantine_path {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.spacing_mut().item_spacing.x = 5.0;
                                            ui.label(
                                                RichText::new("暂存/隔离位置:")
                                                    .color(TEXT_MUTED)
                                                    .size(11.0),
                                            );
                                            if path_link_label(ui, qp, 11.0, false, true) {
                                                open_explorer_path = Some(qp.clone());
                                            }
                                        });
                                    }
                                    if let Some(rt) = &it.relocate_target {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.spacing_mut().item_spacing.x = 5.0;
                                            ui.label(
                                                RichText::new("迁移目标:")
                                                    .color(TEXT_MUTED)
                                                    .size(11.0),
                                            );
                                            if path_link_label(ui, rt, 11.0, false, true) {
                                                open_explorer_path = Some(rt.clone());
                                            }
                                        });
                                    }

                                    if !it.message.is_empty() {
                                        ui.add_space(3.0);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&it.message)
                                                    .color(if it.status == "failed" {
                                                        ACCENT_ROSE_TEXT
                                                    } else if it.status == "skipped" {
                                                        ACCENT_AMBER_TEXT
                                                    } else {
                                                        TEXT_SECONDARY
                                                    })
                                                    .size(11.3),
                                            )
                                            .selectable(true)
                                            .wrap(),
                                        );
                                    }

                                    // 涉及具体子路径/文件明细（核心：让批量清理、裁剪、暂存每一步都透明可查！）
                                    if !it.affected_paths.is_empty() {
                                        let filtered_sub: Vec<_> = it
                                            .affected_paths
                                            .iter()
                                            .filter(|ap| {
                                                if state.only_issues
                                                    && !ap.needs_attention()
                                                {
                                                    return false;
                                                }
                                                if q_lower.is_empty() {
                                                    return true;
                                                }
                                                ap.path.to_ascii_lowercase().contains(&q_lower)
                                                    || ap
                                                        .note
                                                        .to_ascii_lowercase()
                                                        .contains(&q_lower)
                                                    || ap
                                                        .target_path
                                                        .as_deref()
                                                        .map(|t| {
                                                            t.to_ascii_lowercase()
                                                                .contains(&q_lower)
                                                        })
                                                        .unwrap_or(false)
                                            })
                                            .collect();

                                        ui.add_space(6.0);
                                        let header_txt = format!(
                                            "具体涉及路径明细（共 {} 项{}）",
                                            it.affected_paths.len(),
                                            if filtered_sub.len() != it.affected_paths.len() {
                                                format!("，当前匹配 {} 项", filtered_sub.len())
                                            } else {
                                                String::new()
                                            }
                                        );
                                        egui::CollapsingHeader::new(
                                            RichText::new(header_txt)
                                                .color(ACCENT_CYAN_TEXT)
                                                .size(11.3)
                                                .strong(),
                                        )
                                        .id_salt(("op_detail_paths", &op.operation_id, idx))
                                        .default_open(
                                            it.affected_paths.len() <= 20 || !q_lower.is_empty(),
                                        )
                                        .show(ui, |ui| {
                                            Frame::new()
                                                .fill(BG_INPUT)
                                                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                                .corner_radius(CornerRadius::same(6))
                                                .inner_margin(Margin::symmetric(9, 7))
                                                .show(ui, |ui| {
                                                    ui.set_width(ui.available_width());
                                                    let show_all =
                                                        state.expanded_full_paths.contains(&idx);
                                                    let cap = if show_all {
                                                        filtered_sub.len()
                                                    } else {
                                                        filtered_sub.len().min(40)
                                                    };
                                                    for ap in filtered_sub.iter().take(cap) {
                                                        let (o_bg, o_fg, o_lbl) =
                                                            outcome_badge_style(&ap.outcome);
                                                        ui.horizontal_wrapped(|ui| {
                                                            ui.spacing_mut().item_spacing.x = 6.0;
                                                            draw_pill(ui, o_lbl, o_bg, o_fg);
                                                            if path_link_label(
                                                                ui, &ap.path, 10.7, false, true,
                                                            ) {
                                                                open_explorer_path =
                                                                    Some(ap.path.clone());
                                                            }
                                                            if ap.bytes > 0 {
                                                                ui.label(
                                                                    RichText::new(format_bytes(
                                                                        ap.bytes,
                                                                    ))
                                                                    .color(ACCENT_CYAN_TEXT)
                                                                    .size(10.6)
                                                                    .strong(),
                                                                );
                                                            }
                                                            if let Some(tgt) = &ap.target_path {
                                                                ui.label(
                                                                    RichText::new("->")
                                                                        .color(TEXT_MUTED)
                                                                        .size(10.5),
                                                                );
                                                                if path_link_label(
                                                                    ui, tgt, 10.6, false, true,
                                                                ) {
                                                                    open_explorer_path =
                                                                        Some(tgt.clone());
                                                                }
                                                            }
                                                        });
                                                        if !ap.note.is_empty() {
                                                            ui.add(
                                                                egui::Label::new(
                                                                    RichText::new(format!(
                                                                        "    {}",
                                                                        ap.note
                                                                    ))
                                                                    .color(TEXT_MUTED)
                                                                    .size(10.3),
                                                                )
                                                                .selectable(true)
                                                                .wrap(),
                                                            );
                                                        }
                                                        ui.add_space(2.0);
                                                    }
                                                    if filtered_sub.len() > cap {
                                                        ui.add_space(3.0);
                                                        if ui
                                                            .add(compact_btn(
                                                                &format!(
                                                                    "展开其余 {} 条路径",
                                                                    filtered_sub.len() - cap
                                                                ),
                                                                BG_CONTROL,
                                                                BORDER_CONTROL,
                                                                ACCENT_BLUE_TEXT,
                                                            ))
                                                            .clicked()
                                                        {
                                                            state.expanded_full_paths.insert(idx);
                                                        }
                                                    }
                                                });
                                        });
                                    }
                                });
                            ui.add_space(6.0);
                        }

                        if shown == 0 {
                            ui.label(
                                RichText::new("当前筛选条件下没有匹配的操作明细。")
                                    .color(TEXT_MUTED)
                                    .size(12.0),
                            );
                        }
                    });

                // 5. 底部快捷操作栏
                let show_jump_history = self.active_tab != ActiveTab::AuditHistory;
                if show_jump_history || can_undo || has_active_q {
                    modal_footer_bar(ui, |ui| {
                        if show_jump_history {
                            if btn_tip(
                                ui.add(styled_btn(
                                    "前往操作审计页",
                                    BG_CONTROL,
                                    BORDER_CONTROL,
                                    TEXT_PRIMARY,
                                )),
                                "跳转到操作审计日志",
                                "关闭当前详情窗口并切换到「操作审计日志」页，查看全部历史操作流水与路径详情。",
                                "点击切换页面。",
                            )
                            .clicked()
                            {
                                jump_history_tab = true;
                            }
                        }
                        if can_undo {
                            if btn_tip_disabled(
                                ui.add_enabled(
                                    self.busy_label.is_none(),
                                    styled_btn(
                                        "一键撤销本批次",
                                        ACCENT_BLUE_BG,
                                        ACCENT_BLUE,
                                        ACCENT_BLUE_TEXT,
                                    ),
                                ),
                                "一键撤销本次可逆操作",
                                format!("按审计记录逆向回滚批次 {} 中全部可逆项。", op.operation_id),
                                "点击立即发起后台回滚并写入新的撤销审计记录。",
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
                                format!("彻底删除批次 {} 保存在跨盘安全隔离区的备份副本。", op.operation_id),
                                "确认业务运行正常后再点击清空。",
                                "当前有后台任务正在执行，请等待完成后再清空。",
                            )
                            .clicked()
                            {
                                pending_purge_q_op = Some(op.operation_id.clone());
                            }
                        }
                    });
                }
            });

        if copy_md_clicked {
            let md = op.render_markdown();
            ctx.copy_text(md);
            self.set_simple_toast(
                format!("已复制操作 {} 的完整审计详情 (Markdown)", op.operation_id),
                ACCENT_EMERALD_TEXT,
            );
        }
        if copy_json_clicked {
            let json = serde_json::to_string_pretty(&op).unwrap_or_else(|_| "{}".into());
            ctx.copy_text(json);
            self.set_simple_toast(
                format!("已复制操作 {} 的原始 JSON 审计记录", op.operation_id),
                ACCENT_EMERALD_TEXT,
            );
        }
        if let Some(target_path) = open_explorer_path {
            self.open_path_in_explorer(&target_path);
        }

        if close_clicked {
            self.operation_detail_modal = None;
        } else if let Some(rel_id) = jump_related_op_id {
            if !self.open_operation_detail_by_id(&rel_id) {
                self.set_simple_toast(
                    format!("未在审计库中找到关联原操作：{rel_id}"),
                    ACCENT_AMBER_TEXT,
                );
                self.operation_detail_modal = Some(state);
            }
        } else if jump_history_tab {
            self.operation_detail_modal = None;
            self.switch_active_tab(ActiveTab::AuditHistory, ctx);
        } else if let Some(op_id) = pending_undo_op {
            self.operation_detail_modal = None;
            self.start_undo_v2_op(ctx, op_id);
        } else if let Some(op_id) = pending_purge_q_op {
            self.operation_detail_modal = None;
            self.start_purge_v2_quarantine(ctx, op_id);
        } else {
            self.operation_detail_modal = Some(state);
        }
    }
}
