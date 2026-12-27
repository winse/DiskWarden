//! 五环页入口、批量操作、表头与可见行布局。
use super::{
    apply_batch_strategy, collect_batch_strategy_candidates, collect_filtered_top_nodes,
    collect_quick_select_targets, collect_sandbox_cache_targets, collect_visible_rows,
    effective_node_action, is_quick_select_active, reset_batch_strategy,
    select_node_resolving_conflicts, toggle_quick_select,
};
use crate::foundation::platform_fs::format_bytes;
use crate::foundation::types::{GovernanceAction, GovernanceNode, RestoreCostTier, RingKind};
use crate::gui::theme_icons::*;
use crate::gui::tooltips::*;
use crate::gui::{DiskWardenApp, TierFilter};
use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Sense, Stroke,
    Vec2,
};
use std::collections::HashSet;

mod row;

fn fixed_col_cell(
    ui: &mut egui::Ui,
    w: f32,
    h: f32,
    layout: Layout,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, h), Sense::empty());
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect).layout(layout));
    child.set_clip_rect(rect.intersect(ui.clip_rect()));
    add_contents(&mut child);
}

struct RingTableCols {
    check: f32,
    name: f32,
    size: f32,
    tier: f32,
    evidence: f32,
    action: f32,
    gap: f32,
}

impl RingTableCols {
    fn compute(full_w: f32) -> Self {
        let inner = (full_w - 28.0).max(680.0);
        let compact = inner < 880.0;
        let gap = if compact { 8.0 } else { 10.0 };
        let check = 24.0;
        let size = if compact { 104.0 } else { 118.0 };
        let tier = if compact { 122.0 } else { 140.0 };
        let action = if compact { 216.0 } else { 236.0 };
        let fixed = check + size + tier + action + gap * 5.0;
        let flex = (inner - fixed).max(200.0);
        let name = (flex * 0.46).clamp(150.0, 380.0);
        let evidence = (flex - name).max(120.0);
        Self {
            check,
            name,
            size,
            tier,
            evidence,
            action,
            gap,
        }
    }
}

impl DiskWardenApp {
    pub fn render_rings_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut quick_sel_l0 = false;
        let mut quick_sel_retain = false;
        let mut quick_sel_sb_caches = false;
        let mut clear_sel = false;
        let mut run_preflight = false;
        let mut batch_apply_action: Option<GovernanceAction> = None;
        let mut batch_reset_default = false;

        // 1. 统一五环治理总览与筛选面板（扫描 + 分区水位 + 五环占比与过滤 + 恢复等级 + 搜索）
        self.render_unified_rings_panel(ui, ctx);
        ui.add_space(8.0);

        let report_opt = self.gov_report.clone();
        let visible_rows: Vec<&GovernanceNode> = report_opt
            .as_ref()
            .map(|r| {
                collect_visible_rows(
                    &r.nodes,
                    self.ring_filter,
                    self.tier_filter,
                    self.drive_filter.as_deref(),
                    &self.ring_search,
                    &self.expanded_nodes,
                )
            })
            .unwrap_or_default();

        let (
            l0_count,
            l0_active,
            retain_count,
            retain_active,
            sb_cache_count,
            sb_cache_bytes,
            sb_cache_active,
        ) = if let Some(report) = &report_opt {
            let l0_targets = collect_quick_select_targets(
                &report.nodes,
                self.drive_filter.as_deref(),
                Some(RestoreCostTier::L0),
                None,
            );
            let retain_targets = collect_quick_select_targets(
                &report.nodes,
                self.drive_filter.as_deref(),
                None,
                Some(GovernanceAction::RetainLatestN),
            );
            let sb_targets =
                collect_sandbox_cache_targets(&report.nodes, self.drive_filter.as_deref());
            let sb_bytes: u64 = sb_targets.iter().map(|n| n.reclaimable_bytes).sum();
            (
                l0_targets.len(),
                is_quick_select_active(&l0_targets, &self.selected_nodes),
                retain_targets.len(),
                is_quick_select_active(&retain_targets, &self.selected_nodes),
                sb_targets.len(),
                sb_bytes,
                is_quick_select_active(&sb_targets, &self.selected_nodes),
            )
        } else {
            (0, false, 0, false, 0, 0, false)
        };

        let sel_cnt = self.selected_nodes.len();
        let batch_uses_selected = sel_cnt > 0;
        let batch_scope_owned: Vec<GovernanceNode> = if batch_uses_selected {
            self.selected_nodes.values().map(|(n, _)| n.clone()).collect()
        } else {
            visible_rows.iter().map(|n| (*n).clone()).collect()
        };
        let batch_scope_refs: Vec<&GovernanceNode> = batch_scope_owned.iter().collect();
        let batch_scope_len = batch_scope_refs.len();
        let batch_candidates = collect_batch_strategy_candidates(&batch_scope_refs);
        let batch_override_cnt = batch_scope_refs
            .iter()
            .filter(|n| {
                effective_node_action(n, &self.node_action_overrides) != n.recommended_action
            })
            .count();

        // 2. 底部固定操作栏（含一键选、批量改策略、跨盘目标与五维风控预检）
        egui::TopBottomPanel::bottom("rings_action_bar")
            .resizable(false)
            .show_separator_line(false)
            .default_height(56.0)
            .frame(Frame::NONE.inner_margin(Margin {
                left: 0,
                right: 0,
                top: 8,
                bottom: 0,
            }))
            .show_inside(ui, |ui| {
                Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(12, 9))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 7.0;
                            let l0_effect = format!(
                                "批量勾选当前磁盘筛选范围内所有无硬阻断锁且可回收的 L0 零成本孤儿垃圾（当前命中 {l0_count} 项），并自动套用推荐策略；此按钮仅负责勾选，不会立刻删除任何文件。"
                            );
                            let l0_usage = if l0_count == 0 {
                                "当前范围暂无可勾选的 L0 项，可清除磁盘过滤或点击上方「全景五环扫描」刷新。".to_string()
                            } else if l0_active {
                                format!("已全选这 {l0_count} 项 L0 资产；再次点击可取消该批勾选，或直接点右侧「五维风控预检并执行」进入二次核验。")
                            } else {
                                format!("点击一键勾选这 {l0_count} 项，随后点右侧「五维风控预检并执行」预览并清理；再次点击可撤销这批勾选。")
                            };
                            if btn_tip(
                                toggle_btn(
                                    ui,
                                    "一键选自动直清 (L0)",
                                    l0_active,
                                    BG_CONTROL,
                                    BORDER_CONTROL,
                                    TEXT_PRIMARY,
                                    SOLID_CYAN,
                                    ACCENT_CYAN_TEXT,
                                    Color32::WHITE,
                                ),
                                "一键勾选自动直清 (L0)",
                                l0_effect,
                                l0_usage,
                            )
                            .clicked()
                            {
                                quick_sel_l0 = true;
                            }

                            let retain_effect = format!(
                                "批量勾选当前磁盘筛选范围内推荐策略为「保留最新 N 项裁剪」的条目（当前命中 {retain_count} 项，如多版本构建哈希缓存），执行时自动保留最新 N 项与注册文件，只清理更旧副本。"
                            );
                            let retain_usage = if retain_count == 0 {
                                "当前范围暂无适用「保留最新 N 项裁剪」的条目。".to_string()
                            } else if retain_active {
                                format!("已全选这 {retain_count} 项裁剪条目；再次点击取消勾选，或点右侧「五维风控预检并执行」检查明细。")
                            } else {
                                format!("点击一键勾选这 {retain_count} 项，随后点右侧「五维风控预检并执行」进行 Dry-Run 或正式裁剪；再次点击可撤销勾选。")
                            };
                            if btn_tip(
                                toggle_btn(
                                    ui,
                                    "一键选保留最新 N 项裁剪",
                                    retain_active,
                                    BG_CONTROL,
                                    BORDER_CONTROL,
                                    TEXT_PRIMARY,
                                    SOLID_EMERALD,
                                    ACCENT_EMERALD_TEXT,
                                    Color32::WHITE,
                                ),
                                "一键勾选保留最新 N 项裁剪",
                                retain_effect,
                                retain_usage,
                            )
                            .clicked()
                            {
                                quick_sel_retain = true;
                            }

                            let sb_lbl = if sb_cache_count > 0 {
                                format!("一键选沙盒构建缓存 ({sb_cache_count})")
                            } else {
                                "一键选沙盒构建缓存".to_string()
                            };
                            let sb_effect = format!(
                                "批量勾选当前磁盘范围内所有 Agent 沙盒与 Git Worktree 内部无硬阻断的可清理构建缓存（当前命中 {sb_cache_count} 项，预计可省 {}），完整保留沙盒源码、脚本与交付物，绝不删除沙盒本身。",
                                format_bytes(sb_cache_bytes)
                            );
                            let sb_usage = if sb_cache_count == 0 {
                                "当前范围暂无可单独清理的沙盒构建缓存；可切换磁盘或点「全景五环扫描」刷新。".to_string()
                            } else if sb_cache_active {
                                format!("已全选这 {sb_cache_count} 处沙盒构建缓存；再次点击可取消勾选，或点右侧「五维风控预检并执行」进行瘦身清理。")
                            } else {
                                format!("不想删除 Agent 沙盒只想清里面构建缓存时点此一键选中这 {sb_cache_count} 项（也会自动取消冲突的整沙盒勾选）；随后可批量改策略或直接进入预检。")
                            };
                            if btn_tip(
                                toggle_btn(
                                    ui,
                                    &sb_lbl,
                                    sb_cache_active,
                                    BG_CONTROL,
                                    BORDER_CONTROL,
                                    TEXT_PRIMARY,
                                    SOLID_BLUE,
                                    ACCENT_BLUE_TEXT,
                                    Color32::WHITE,
                                ),
                                "一键勾选沙盒内部构建缓存（不删沙盒）",
                                sb_effect,
                                sb_usage,
                            )
                            .clicked()
                            {
                                quick_sel_sb_caches = true;
                            }

                            // 批量修改治理策略（已勾选优先作用于已勾选项；未勾选时作用于当前筛选列表可见项）
                            let batch_btn_text = if batch_uses_selected {
                                format!("批量改策略 ({sel_cnt} 已选)")
                            } else if batch_scope_len > 0 {
                                format!("批量改策略 (当前 {batch_scope_len} 项)")
                            } else {
                                "批量改策略".to_string()
                            };
                            let batch_text_col = if batch_uses_selected {
                                ACCENT_BLUE_TEXT
                            } else if batch_scope_len > 0 {
                                TEXT_PRIMARY
                            } else {
                                TEXT_MUTED
                            };
                            let batch_combo = ui.add_enabled_ui(
                                batch_scope_len > 0 && !batch_candidates.is_empty(),
                                |ui| {
                                    egui::ComboBox::from_id_salt("batch_strategy_combo")
                                        .width(164.0)
                                        .selected_text(
                                            RichText::new(&batch_btn_text)
                                                .size(11.5)
                                                .color(batch_text_col)
                                                .strong(),
                                        )
                                        .show_ui(ui, |ui| {
                                            ui.set_min_width(280.0);
                                            let scope_hint = if batch_uses_selected {
                                                format!(
                                                    "对已勾选的 {sel_cnt} 项批量修改治理策略（仅作用于安全允许该策略的条目）："
                                                )
                                            } else {
                                                format!(
                                                    "对当前筛选列表的 {batch_scope_len} 项批量修改策略（仅修改策略，不自动勾选/不执行）："
                                                )
                                            };
                                            ui.label(
                                                RichText::new(scope_hint)
                                                    .color(TEXT_MUTED)
                                                    .size(10.8),
                                            );
                                            ui.separator();

                                            for (act, applicable) in &batch_candidates {
                                                let act_col = action_badge_style(*act).1;
                                                let ratio_txt = if *applicable == batch_scope_len {
                                                    format!("全部 {applicable} 项适用")
                                                } else {
                                                    format!("{applicable}/{batch_scope_len} 项适用")
                                                };
                                                let item_label = RichText::new(format!(
                                                    "{}  ·  {}",
                                                    act.label(),
                                                    ratio_txt
                                                ))
                                                .color(act_col)
                                                .size(11.5);
                                                let guide = governance_action_guide(*act);
                                                if attach_btn_tooltip(
                                                    ui.selectable_label(false, item_label),
                                                    &guide,
                                                )
                                                .clicked()
                                                {
                                                    batch_apply_action = Some(*act);
                                                }
                                            }

                                            ui.separator();
                                            let reset_lbl = if batch_override_cnt > 0 {
                                                format!(
                                                    "恢复默认推荐策略（重置 {batch_override_cnt} 项已改策略）"
                                                )
                                            } else {
                                                "恢复默认推荐策略".to_string()
                                            };
                                            if btn_tip(
                                                ui.selectable_label(
                                                    false,
                                                    RichText::new(reset_lbl)
                                                        .color(TEXT_SECONDARY)
                                                        .size(11.3),
                                                ),
                                                "批量恢复默认推荐策略",
                                                "撤销当前作用范围内所有手动修改过的治理策略，还原为 DiskWarden 扫描推荐的默认策略。",
                                                "点击一键恢复，不会影响已勾选状态。",
                                            )
                                            .clicked()
                                            {
                                                batch_reset_default = true;
                                            }
                                        })
                                },
                            );
                            btn_tip_disabled(
                                batch_combo.inner.response,
                                "批量修改治理策略",
                                if batch_uses_selected {
                                    format!(
                                        "一键将已勾选的 {sel_cnt} 个治理项批量切换为同一种策略（如统一改为「极速直删」或「同盘暂存备份」），自动跳过受 L3/安全约束不支持该策略的项。"
                                    )
                                } else {
                                    format!(
                                        "当前未勾选单行，点击后可直接对当前筛选列表中的 {batch_scope_len} 项批量修改治理策略（也可先点表头复选框全选或勾选部分条目再批量修改）。"
                                    )
                                },
                                "点击下拉选择目标策略即可立即生效（悬停每个策略项可查看详细说明）；本操作仅调整策略，不会直接删文件。",
                                "当前筛选列表暂无可修改策略的治理项。",
                            );

                            if sel_cnt > 0
                                && btn_tip(
                                    ui.add(styled_btn(
                                        "清空勾选",
                                        BG_CONTROL,
                                        BORDER_CONTROL,
                                        TEXT_SECONDARY,
                                    )),
                                    "清空所有已勾选项",
                                    format!(
                                        "一次性取消当前已勾选的全部 {} 个治理项，不会改动已调整过的治理策略。",
                                        sel_cnt
                                    ),
                                    "想重新挑选待处理条目时点击即可全部取消勾选。",
                                )
                                .clicked()
                            {
                                clear_sel = true;
                            }

                            ui.label(RichText::new("跨盘迁往/隔离:").color(TEXT_MUTED).size(11.5));
                            input_tip(
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.custom_destination)
                                        .desired_width(175.0)
                                        .text_color(TEXT_PRIMARY)
                                        .hint_text(r"如 E:\DiskWarden-Storage"),
                                ),
                                "跨盘迁移 / 隔离目标根目录",
                                "当已勾选项采用「跨盘迁移 + Junction」或「跨盘安全隔离」策略时，数据将被迁往此根目录下的对应子目录；留空则使用程序默认隔离目录。",
                                r"输入空间充足的目标盘目录路径（如 E:\DiskWarden-Storage），再勾选需要迁移的资产并点击右侧「五维风控预检并执行」。",
                            );

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let btn_text = format!("五维风控预检并执行 ({sel_cnt})");
                                let btn = styled_btn(
                                    &btn_text,
                                    if sel_cnt > 0 { ACCENT_BLUE } else { BG_CONTROL },
                                    if sel_cnt > 0 {
                                        ACCENT_BLUE_TEXT
                                    } else {
                                        BORDER_SUBTLE
                                    },
                                    if sel_cnt > 0 {
                                        Color32::WHITE
                                    } else {
                                        TEXT_MUTED
                                    },
                                );
                                let disabled_reason = if sel_cnt == 0 {
                                    "请先勾选至少 1 个治理项（可点击表头全选复选框、单行复选框或左下角「一键选」）。"
                                } else {
                                    "当前有后台任务正在执行，请等待完成后再发起预检。"
                                };
                                if btn_tip_disabled(
                                    ui.add_enabled(sel_cnt > 0 && self.busy_label.is_none(), btn),
                                    "五维风控预检并执行",
                                    format!(
                                        "对已勾选的 {sel_cnt} 项资产实时执行五维安全风控检测（进程命令行、Windows 句柄锁、Docker 运行挂载、Git 脏状态、跨脚本引用/租约），并打开预检确认弹窗；绝不会跳过确认直接删文件。"
                                    ),
                                    "先在表格勾选条目或用左下角「一键选」批量选中，再点此打开预检弹窗；弹窗内可先跑 Dry-Run 演练或解锁僵尸孤儿进程，确认无误后再执行。",
                                    disabled_reason,
                                )
                                .clicked()
                                {
                                    run_preflight = true;
                                }
                            });
                        });
                    });
            });

        if let Some(target_action) = batch_apply_action {
            let out = apply_batch_strategy(
                &batch_scope_refs,
                target_action,
                &mut self.node_action_overrides,
                &mut self.selected_nodes,
            );
            let scope_name = if batch_uses_selected {
                "已勾选项"
            } else {
                "当前列表"
            };
            let msg = if out.updated > 0 && out.skipped_unsupported > 0 {
                format!(
                    "已将{scope_name}中 {} 项策略批量修改为「{}」（{} 项受安全约束保持原策略）",
                    out.updated,
                    target_action.label(),
                    out.skipped_unsupported
                )
            } else if out.updated > 0 {
                format!(
                    "已将{scope_name}中 {} 项策略批量修改为「{}」",
                    out.updated,
                    target_action.label()
                )
            } else if out.unchanged > 0 {
                format!(
                    "{scope_name}中适用的 {} 项已全部处于「{}」策略",
                    out.unchanged,
                    target_action.label()
                )
            } else {
                format!(
                    "{scope_name}中没有安全允许切换为「{}」的条目",
                    target_action.label()
                )
            };
            let accent = if out.updated > 0 {
                ACCENT_EMERALD_TEXT
            } else {
                ACCENT_AMBER_TEXT
            };
            self.set_simple_toast(msg, accent);
            ctx.request_repaint();
        }
        if batch_reset_default {
            let cnt = reset_batch_strategy(
                &batch_scope_refs,
                &mut self.node_action_overrides,
                &mut self.selected_nodes,
            );
            self.set_simple_toast(
                if cnt > 0 {
                    format!("已将 {cnt} 项治理策略恢复为默认推荐策略")
                } else {
                    "当前作用范围内所有条目均已使用默认推荐策略".into()
                },
                ACCENT_EMERALD_TEXT,
            );
            ctx.request_repaint();
        }
        if quick_sel_l0 {
            if !self.toggle_select_by_tier_or_action(Some(RestoreCostTier::L0), None)
                && l0_count == 0
            {
                self.set_simple_toast(
                    "当前筛选范围暂无可勾选的自动直清 (L0) 项",
                    TEXT_SECONDARY,
                );
            }
            ctx.request_repaint();
        }
        if quick_sel_retain {
            if !self.toggle_select_by_tier_or_action(None, Some(GovernanceAction::RetainLatestN))
                && retain_count == 0
            {
                self.set_simple_toast(
                    "当前筛选范围暂无可勾选的保留最新 N 项裁剪条目",
                    TEXT_SECONDARY,
                );
            }
            ctx.request_repaint();
        }
        if quick_sel_sb_caches {
            if let Some(report) = &report_opt {
                let targets =
                    collect_sandbox_cache_targets(&report.nodes, self.drive_filter.as_deref());
                if targets.is_empty() {
                    self.set_simple_toast(
                        "当前筛选范围暂无可单独清理的沙盒内部构建缓存",
                        TEXT_SECONDARY,
                    );
                } else {
                    let active_now = toggle_quick_select(
                        &targets,
                        &mut self.selected_nodes,
                        &mut self.node_action_overrides,
                    );
                    if active_now {
                        self.set_simple_toast(
                            format!(
                                "已一键勾选 {} 处沙盒内部构建缓存（预计可省 {}，完整保留沙盒本身）",
                                targets.len(),
                                format_bytes(sb_cache_bytes)
                            ),
                            ACCENT_CYAN_TEXT,
                        );
                    }
                }
            }
            ctx.request_repaint();
        }
        if clear_sel {
            self.selected_nodes.clear();
            ctx.request_repaint();
        }
        if run_preflight {
            self.start_preflight_selected(ctx);
        }

        // 3. 五环治理高密度表格（占据统一治理面板与底部操作栏之间的全部剩余空间）
        egui::CentralPanel::default()
            .frame(Frame::NONE)
            .show_inside(ui, |ui| {
                let Some(report) = report_opt.as_ref() else {
                    Frame::new()
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::same(40))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.vertical_centered(|ui| {
                                if self.scanning {
                                    ui.spinner();
                                    ui.add_space(8.0);
                                    ui.label(
                                        RichText::new("正在并发扫描五环磁盘资产、进程句柄锁、Docker 挂载与 VHDX 空洞...")
                                            .color(TEXT_SECONDARY)
                                            .size(13.0),
                                    );
                                } else {
                                    ui.label(
                                        RichText::new("点击上方「全景五环扫描」开始测绘本机存储。")
                                            .color(TEXT_SECONDARY)
                                            .size(13.0),
                                    );
                                }
                            });
                        });
                    return;
                };

                let full_w = ui.available_width();
                let cols = RingTableCols::compute(full_w);

                let vis_selected_cnt = visible_rows
                    .iter()
                    .filter(|n| self.selected_nodes.contains_key(&n.id))
                    .count();
                let header_check_state = if visible_rows.is_empty() || vis_selected_cnt == 0 {
                    TriCheckState::Unchecked
                } else if vis_selected_cnt == visible_rows.len() {
                    TriCheckState::Checked
                } else {
                    TriCheckState::Indeterminate
                };
                let mut toggle_select_all_visible = false;

                // 表头（含首列三态全选复选框 + 悬停操作提示）
                Frame::new()
                    .fill(BG_TABLE_HEAD)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .corner_radius(CornerRadius {
                        nw: 8,
                        ne: 8,
                        sw: 0,
                        se: 0,
                    })
                    .inner_margin(Margin::symmetric(12, 7))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = cols.gap;
                            fixed_col_cell(
                                ui,
                                cols.check,
                                16.0,
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    let vis_total = visible_rows.len();
                                    let resp = ui.add_enabled_ui(vis_total > 0, |ui| {
                                        sleek_tristate_checkbox(ui, header_check_state)
                                    });
                                    let tip_title = match header_check_state {
                                        TriCheckState::Checked => {
                                            format!("取消全选当前列表 ({vis_total} 项)")
                                        }
                                        _ => format!("全选当前列表 ({vis_total} 项)"),
                                    };
                                    if btn_tip_disabled(
                                        resp.inner,
                                        tip_title,
                                        format!(
                                            "一键勾选或取消当前筛选可见的全部 {vis_total} 个资产（已选 {vis_selected_cnt} 项），便于配合底部「批量改策略」和「五维风控预检并执行」。"
                                        ),
                                        "点击全选或取消全选；勾选后不会立刻删改任何文件。",
                                        "当前筛选列表为空，暂无可勾选条目。",
                                    )
                                    .clicked()
                                    {
                                        toggle_select_all_visible = true;
                                    }
                                },
                            );

                            for (w, title) in [
                                (cols.name, "治理资产 / 路径"),
                                (cols.size, "占用 / 可回收"),
                                (cols.tier, "恢复成本 / 冷热"),
                                (cols.evidence, "风控锁证据 / 诊断说明"),
                            ] {
                                fixed_col_cell(
                                    ui,
                                    w,
                                    16.0,
                                    Layout::left_to_right(Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new(title)
                                                .color(TEXT_SECONDARY)
                                                .size(11.5)
                                                .strong(),
                                        );
                                    },
                                );
                            }

                            fixed_col_cell(
                                ui,
                                cols.action,
                                16.0,
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    let hdr = ui.add(
                                        egui::Label::new(
                                            RichText::new("治理策略 / 实施步骤")
                                                .color(TEXT_SECONDARY)
                                                .size(11.5)
                                                .strong(),
                                        )
                                        .sense(Sense::hover()),
                                    );
                                    input_tip(
                                        hdr,
                                        "治理策略与实施步骤（悬停显示操作 · 支持批量修改）",
                                        "平时静默展示各行当前策略以保持界面清爽；鼠标悬停任意行时自动显示策略下拉框与「步骤」按钮。",
                                        "单行调整请将鼠标移至目标行操作；如需批量修改多行策略，请使用底部操作栏「批量改策略」。",
                                    );
                                },
                            );
                        });
                    });

                if toggle_select_all_visible {
                    if header_check_state == TriCheckState::Checked {
                        for n in &visible_rows {
                            self.selected_nodes.remove(&n.id);
                        }
                    } else {
                        let visible_ids: HashSet<&str> =
                            visible_rows.iter().map(|n| n.id.as_str()).collect();
                        for n in &visible_rows {
                            let act = effective_node_action(n, &self.node_action_overrides);
                            // 若第二环父沙盒本身受保护/仅诊断且其内部构建缓存子节点当前可见，跳过父沙盒让子节点被选中
                            if n.ring == RingKind::AgentSprawl
                                && !n.children.is_empty()
                                && (n.has_hard_blocker()
                                    || act == GovernanceAction::ManualOnly
                                    || n.effective_tier == RestoreCostTier::L3)
                                && n.children
                                    .iter()
                                    .any(|c| visible_ids.contains(c.id.as_str()))
                            {
                                continue;
                            }
                            select_node_resolving_conflicts(n, act, &mut self.selected_nodes);
                        }
                    }
                    ctx.request_repaint();
                }

                // 表体滚动区
                Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .corner_radius(CornerRadius {
                        nw: 0,
                        ne: 0,
                        sw: 8,
                        se: 8,
                    })
                    .inner_margin(Margin::same(0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let h = ui.available_height().max(120.0);
                        ScrollArea::vertical()
                            .id_salt("rings_table_scroll")
                            .max_height(h)
                            .show(ui, |ui| {
                                let sorted_nodes = collect_filtered_top_nodes(
                                    &report.nodes,
                                    self.ring_filter,
                                    self.tier_filter,
                                    self.drive_filter.as_deref(),
                                    &self.ring_search,
                                );
                                let popup_open_before_rows = ctx.memory(|m| m.any_popup_open());
                                let rendered = sorted_nodes.len();
                                for node in sorted_nodes {
                                    self.render_gov_row(
                                        ui,
                                        ctx,
                                        node,
                                        0,
                                        &cols,
                                        popup_open_before_rows,
                                    );
                                }
                                if rendered == 0 {
                                    ui.add_space(40.0);
                                    ui.vertical_centered(|ui| {
                                        if self.scanning {
                                            ui.spinner();
                                            ui.add_space(8.0);
                                            ui.label(
                                                RichText::new("正在并发扫描五环磁盘资产、进程句柄锁、Docker 挂载与 VHDX 空洞，各环结果完成后将实时填充...")
                                                    .color(TEXT_SECONDARY)
                                                    .size(12.5),
                                            );
                                        } else {
                                            ui.label(
                                                RichText::new("当前筛选条件下暂无匹配治理项。")
                                                    .color(TEXT_MUTED)
                                                    .size(12.5),
                                            );
                                            let any_filter = self.drive_filter.is_some()
                                                || self.ring_filter.is_some()
                                                || self.tier_filter != TierFilter::All
                                                || !self.ring_search.trim().is_empty();
                                            if any_filter {
                                                ui.add_space(8.0);
                                                if btn_tip(
                                                    ui.add(styled_btn(
                                                        "重置全部筛选",
                                                        BG_CONTROL,
                                                        BORDER_CONTROL,
                                                        TEXT_PRIMARY,
                                                    )),
                                                    "重置全部筛选条件",
                                                    "一键清除当前的磁盘盘符、五环分类、恢复等级及关键词搜索框，恢复展示完整五环扫描结果。",
                                                    "当组合筛选导致列表为空时点击即可立刻恢复全部治理项。",
                                                )
                                                .clicked()
                                                {
                                                    self.drive_filter = None;
                                                    self.ring_filter = None;
                                                    self.tier_filter = TierFilter::All;
                                                    self.ring_search.clear();
                                                    ctx.request_repaint();
                                                }
                                            }
                                        }
                                    });
                                    ui.add_space(40.0);
                                }
                            });
                    });
            });
    }

    fn toggle_select_by_tier_or_action(
        &mut self,
        tier: Option<RestoreCostTier>,
        action: Option<GovernanceAction>,
    ) -> bool {
        let Some(report) = self.gov_report.clone() else {
            return false;
        };
        let targets = collect_quick_select_targets(
            &report.nodes,
            self.drive_filter.as_deref(),
            tier,
            action,
        );
        toggle_quick_select(
            &targets,
            &mut self.selected_nodes,
            &mut self.node_action_overrides,
        )
    }
}
