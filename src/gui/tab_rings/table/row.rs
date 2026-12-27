//! 单行绘制、交互和子节点展开。
use super::super::{
    child_matches_ring_filters, collect_cleanable_children_of_sandbox, effective_node_action,
    is_quick_select_active, select_node_resolving_conflicts, toggle_quick_select,
};
use super::{fixed_col_cell, RingTableCols};
use crate::domains::agent_sprawl::sandbox_caches::sandbox_cache_stats;
use crate::foundation::history_index::{
    META_HISTORY_CLEAN_COUNT, META_HISTORY_LAST_CLEANED, META_HISTORY_TOTAL_FREED,
};
use crate::foundation::platform_fs::{format_bytes, format_rfc3339_local};
use crate::foundation::types::{
    GovernanceAction, GovernanceNode, RestoreCostTier, RingKind, ThermalTier,
};
use crate::gui::theme_icons::*;
use crate::gui::tooltips::*;
use crate::gui::DiskWardenApp;
use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, Pos2, Rect, RichText, Sense, Stroke,
    Vec2,
};

impl DiskWardenApp {
    pub(super) fn render_gov_row(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        node: &GovernanceNode,
        depth: usize,
        cols: &RingTableCols,
        suppress_bg_expand: bool,
    ) {
        let has_children = !node.children.is_empty();
        let is_expanded = self.expanded_nodes.contains(&node.id);
        let base_bg = match depth {
            0 => BG_ROW_TOOL,
            1 => BG_ROW_SUB,
            _ => BG_ROW_FILE,
        };
        let row_h_key = ui.make_persistent_id(("row_h", &node.id));
        let prev_row_h = ui
            .data(|d| d.get_temp::<f32>(row_h_key))
            .unwrap_or(48.0);
        let row_est_rect = Rect::from_min_size(
            ui.cursor().min,
            Vec2::new(ui.available_width(), prev_row_h),
        );
        let row_vis_rect = row_est_rect.intersect(ui.clip_rect());
        let row_hovered = row_vis_rect.is_positive() && ui.rect_contains_pointer(row_vis_rect);
        let prev_combo_open = self.open_action_combo_node.as_deref() == Some(node.id.as_str());
        let row_bg = if row_hovered || prev_combo_open {
            blend_color(base_bg, BG_CONTROL_HOVER, 0.42)
        } else {
            base_bg
        };

        let mut toggle_expand = false;
        let mut toggle_sandbox_caches = false;
        let mut open_guide = false;
        let mut open_explorer_path: Option<String> = None;

        let cur_action = effective_node_action(node, &self.node_action_overrides);
        let mut checked = self.selected_nodes.contains_key(&node.id);
        let locked = node.has_hard_blocker();
        let is_sandbox_with_caches = node.ring == RingKind::AgentSprawl && has_children;
        let (sb_cache_cnt, sb_cache_disk, sb_cache_rec, sb_whole_rec) = if is_sandbox_with_caches {
            sandbox_cache_stats(node)
        } else {
            (0, 0, 0, 0)
        };
        let sb_cleanable_children = if is_sandbox_with_caches {
            collect_cleanable_children_of_sandbox(node)
        } else {
            Vec::new()
        };
        let sb_cleanable_cnt = sb_cleanable_children.len();
        let sb_caches_all_selected = sb_cleanable_cnt > 0
            && is_quick_select_active(&sb_cleanable_children, &self.selected_nodes);

        // 整行空白区域点击即展开/收起：通过先于子控件注册的 scope_builder 承接底图点击，
        // 复选框、路径链接、等级指南、策略下拉框与步骤按钮等交互控件自然处于更高层而不冲突
        let row_scope = ui.scope_builder(
            egui::UiBuilder::new()
                .id_salt(("gov_row", &node.id))
                .sense(Sense::click()),
            |ui| {
                ui.style_mut().interaction.selectable_labels = false;
                Frame::new()
                    .fill(row_bg)
                    .inner_margin(Margin::symmetric(12, 7))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = cols.gap;

                    // 1. 复选框
                    fixed_col_cell(
                        ui,
                        cols.check,
                        34.0,
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            if btn_tip(
                                sleek_checkbox(ui, &mut checked, ""),
                                if checked {
                                    "取消勾选此治理项"
                                } else {
                                    "勾选加入待治理批次"
                                },
                                format!(
                                    "将「{}」{}待执行队列（当前策略：{}）；勾选本身不会修改磁盘文件。",
                                    node.name,
                                    if checked { "移出" } else { "加入" },
                                    cur_action.label()
                                ),
                                "点击切换勾选状态；选好所有目标后点击右下角「五维风控预检并执行」统一核验并处理。",
                            )
                            .changed()
                            {
                                if checked {
                                    select_node_resolving_conflicts(
                                        node,
                                        cur_action,
                                        &mut self.selected_nodes,
                                    );
                                } else {
                                    self.selected_nodes.remove(&node.id);
                                }
                                ui.ctx().request_repaint();
                            }
                        },
                    );

                    // 2. 展开箭头（每一项均可展开查看详情）+ 环徽章 + 名称 + 系统路径链接
                    fixed_col_cell(
                        ui,
                        cols.name,
                        34.0,
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            let indent = (depth as f32) * 16.0;
                            if indent > 0.0 {
                                ui.add_space(indent);
                            }
                            let (cr, cresp) =
                                ui.allocate_exact_size(Vec2::splat(16.0), Sense::click());
                            if cresp.hovered() {
                                ui.painter().rect_filled(
                                    cr,
                                    CornerRadius::same(4),
                                    BG_CONTROL_HOVER,
                                );
                            }
                            let chev_col = if cresp.hovered() || is_expanded {
                                ACCENT_BLUE_TEXT
                            } else {
                                TEXT_SECONDARY
                            };
                            paint_chevron(ui.painter(), cr.center(), is_expanded, chev_col);
                            let cresp = btn_tip(
                                cresp,
                                if is_expanded {
                                    "收起详情面板"
                                } else if has_children {
                                    "展开详情与下属子资产"
                                } else {
                                    "展开完整资产详情"
                                },
                                if has_children {
                                    format!(
                                        "查看「{}」的完整路径、占用指标、锁证据明细及其下属 {} 个子资产。",
                                        node.name,
                                        node.children.len()
                                    )
                                } else {
                                    format!(
                                        "查看「{}」的完整路径、冷热时间、诊断说明、风控锁明细及涉及成员路径。",
                                        node.name
                                    )
                                },
                                "点击此箭头或整行任意空白处即可切换展开与收起。",
                            );
                            if cresp.clicked() {
                                toggle_expand = true;
                            }

                            let (br, bresp) =
                                ui.allocate_exact_size(Vec2::new(22.0, 18.0), Sense::hover());
                            paint_ring_badge(ui.painter(), br, node.ring);
                            input_tip(
                                bresp,
                                node.ring.short_label(),
                                format!(
                                    "该资产归属「{} {}」，可通过上方同色环过滤按钮快速聚合查看。",
                                    node.ring.badge_code(),
                                    node.ring.label()
                                ),
                                "此徽章仅作所属环标识，展开行或点击顶部环按钮可按环筛选。",
                            );
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                let hist_cnt: u64 = node
                                    .metadata
                                    .get(META_HISTORY_CLEAN_COUNT)
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(0);
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    if hist_cnt > 0 {
                                        let freed_total: u64 = node
                                            .metadata
                                            .get(META_HISTORY_TOTAL_FREED)
                                            .and_then(|s| s.parse().ok())
                                            .unwrap_or(0);
                                        let last_at = node
                                            .metadata
                                            .get(META_HISTORY_LAST_CLEANED)
                                            .map(|s| format_rfc3339_local(s))
                                            .unwrap_or_else(|| "近期".into());
                                        let hp = ui.scope(|ui| {
                                            draw_pill(
                                                ui,
                                                &format!("历史×{hist_cnt}"),
                                                ACCENT_EMERALD_BG,
                                                ACCENT_EMERALD_TEXT,
                                            );
                                        });
                                        input_tip(
                                            hp.response,
                                            format!("历史高频清理目录（已清 {hist_cnt} 次）"),
                                            format!(
                                                "该目录历史上累计已腾出 {}（上次清理：{last_at}），已纳入「历史目录快扫」与应用内守护优先直击队列。",
                                                format_bytes(freed_total)
                                            ),
                                            "下次腾空间或自动守护时会优先直接检查此目录，无需全盘扫描。",
                                        );
                                    }
                                    if is_sandbox_with_caches && sb_cache_cnt > 0 {
                                        let pill_txt = if sb_cache_rec > 0 {
                                            format!(
                                                "构建缓存 {sb_cache_cnt} 处·{}",
                                                format_bytes(sb_cache_rec)
                                            )
                                        } else {
                                            format!("构建缓存 {sb_cache_cnt} 处")
                                        };
                                        let sb_pill = ui.scope(|ui| {
                                            draw_pill(
                                                ui,
                                                &pill_txt,
                                                ACCENT_CYAN_BG,
                                                ACCENT_CYAN_TEXT,
                                            );
                                        });
                                        if btn_tip(
                                            sb_pill.response.interact(Sense::click()),
                                            format!("沙盒内部构建缓存（共 {sb_cache_cnt} 处）"),
                                            format!(
                                                "该沙盒内部检出 {sb_cache_cnt} 处构建/临时缓存（共 {}，可单独清理 {} 而不删除沙盒本身）。",
                                                format_bytes(sb_cache_disk),
                                                format_bytes(sb_cache_rec)
                                            ),
                                            "点击展开查看并逐项勾选内部构建缓存；也可点详情栏或悬停按钮「仅选内部构建缓存」。",
                                        )
                                        .clicked()
                                        {
                                            toggle_expand = true;
                                        }
                                    }
                                    let lbl = btn_tip(
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&node.name)
                                                    .color(TEXT_PRIMARY)
                                                    .size(12.2)
                                                    .strong(),
                                            )
                                            .selectable(false)
                                            .sense(Sense::click())
                                            .truncate(),
                                        ),
                                        node.name.clone(),
                                        if has_children {
                                            format!("点击可展开/收起此资产详情与下属 {} 个子项。", node.children.len())
                                        } else {
                                            "点击可展开/收起此资产的完整路径、锁证据与成员明细。".to_string()
                                        },
                                        if is_expanded {
                                            "当前已展开，再次点击收起。"
                                        } else {
                                            "点击展开查看完整信息。"
                                        },
                                    );
                                    if lbl.clicked() {
                                        toggle_expand = true;
                                    }
                                });
                                if path_link_label(ui, &node.path, 10.2, true, false) {
                                    open_explorer_path = Some(node.path.clone());
                                }
                            });
                        },
                    );

                    // 3. 占用 / 可回收
                    fixed_col_cell(
                        ui,
                        cols.size,
                        34.0,
                        Layout::top_down(Align::LEFT),
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 1.0;
                            ui.label(
                                RichText::new(format_bytes(node.disk_bytes))
                                    .color(TEXT_PRIMARY)
                                    .size(12.0)
                                    .strong(),
                            );
                            if is_sandbox_with_caches && sb_whole_rec == 0 && sb_cache_rec > 0 {
                                ui.label(
                                    RichText::new(format!(
                                        "缓存可省 {}",
                                        format_bytes(sb_cache_rec)
                                    ))
                                    .color(ACCENT_CYAN_TEXT)
                                    .size(10.5),
                                );
                            } else if node.reclaimable_bytes > 0 {
                                ui.label(
                                    RichText::new(format!(
                                        "可省 {}",
                                        format_bytes(node.reclaimable_bytes)
                                    ))
                                    .color(ACCENT_EMERALD_TEXT)
                                    .size(10.5),
                                );
                            } else if node.ntfs_compressed {
                                ui.label(
                                    RichText::new("NTFS 已压缩")
                                        .color(ACCENT_BLUE_TEXT)
                                        .size(10.5),
                                );
                            } else {
                                ui.label(
                                    RichText::new(format!("{} 文件", node.file_count))
                                        .color(TEXT_MUTED)
                                        .size(10.5),
                                );
                            }
                        },
                    );

                    // 4. 恢复成本 L0-L3 + 冷热标签（点击等级徽章可直接打开建议实施步骤）
                    fixed_col_cell(
                        ui,
                        cols.tier,
                        34.0,
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            let (t_bg, t_fg, t_lbl) = tier_badge_style(node.effective_tier);
                            let border =
                                Color32::from_rgba_unmultiplied(t_fg.r(), t_fg.g(), t_fg.b(), 80);
                            ui.scope(|ui| {
                                ui.spacing_mut().button_padding = Vec2::new(7.0, 2.0);
                                let tier_btn = egui::Button::new(
                                    RichText::new(t_lbl).color(t_fg).size(10.5).strong(),
                                )
                                .fill(t_bg)
                                .stroke(Stroke::new(1.0, border))
                                .corner_radius(CornerRadius::same(99));
                                let tier_tip = tier_badge_button_guide(node.effective_tier, cur_action);
                                if attach_btn_tooltip(ui.add(tier_btn), &tier_tip).clicked() {
                                    open_guide = true;
                                }
                            });
                            if node.thermal != ThermalTier::Unknown {
                                let (th_bg, th_fg) = thermal_badge_style(node.thermal);
                                draw_pill(ui, node.thermal.badge(), th_bg, th_fg);
                            }
                        },
                    );

                    // 5. 锁证据 / 警告 / 说明（点击可直接展开查看完整诊断明细）
                    fixed_col_cell(
                        ui,
                        cols.evidence,
                        34.0,
                        Layout::top_down(Align::LEFT),
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            if let Some(first_lock) = node.lock_evidence.first() {
                                let (bg, fg) = if first_lock.is_hard_blocker {
                                    (ACCENT_ROSE_BG, ACCENT_ROSE_TEXT)
                                } else {
                                    (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT)
                                };
                                let lock_resp = btn_tip(
                                    ui.horizontal(|ui| {
                                        draw_pill(ui, &first_lock.summary, bg, fg);
                                        if node.lock_evidence.len() > 1 {
                                            ui.label(
                                                RichText::new(format!(
                                                    "+{}",
                                                    node.lock_evidence.len() - 1
                                                ))
                                                .color(fg)
                                                .size(10.5),
                                            );
                                        }
                                    })
                                    .response
                                    .interact(Sense::click()),
                                    format!("风控锁证据（共 {} 条）", node.lock_evidence.len()),
                                    format!(
                                        "{}{}",
                                        first_lock.summary,
                                        if first_lock.detail.is_empty() {
                                            String::new()
                                        } else {
                                            format!("：{}", first_lock.detail)
                                        }
                                    ),
                                    "点击展开当前行查看全部锁证据、占用进程 PID、容器挂载与引用代码行；如需解锁指引请点右侧「步骤」。",
                                );
                                if lock_resp.clicked() {
                                    toggle_expand = true;
                                }
                            } else if let Some(warn) = node.warnings.first() {
                                let wresp = btn_tip(
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(warn)
                                                .color(ACCENT_AMBER_TEXT)
                                                .size(11.0),
                                        )
                                        .selectable(false)
                                        .sense(Sense::click())
                                        .truncate(),
                                    ),
                                    "诊断提示",
                                    warn.clone(),
                                    "点击展开查看该资产的完整风险提示与成员明细。",
                                );
                                if wresp.clicked() {
                                    toggle_expand = true;
                                }
                            }
                            if !node.notes.is_empty() {
                                let nresp = btn_tip(
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&node.notes)
                                                .color(TEXT_SECONDARY)
                                                .size(10.5),
                                        )
                                        .selectable(false)
                                        .sense(Sense::click())
                                        .truncate(),
                                    ),
                                    "诊断说明",
                                    node.notes.clone(),
                                    "点击展开查看完整诊断说明与治理细节。",
                                );
                                if nresp.clicked() {
                                    toggle_expand = true;
                                }
                            }
                        },
                    );

                    // 6. 策略选择器 + 建议实施步骤入口（平时静默展示当前策略文本，鼠标悬停或下拉展开时再显示交互控件）
                    fixed_col_cell(
                        ui,
                        cols.action,
                        34.0,
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            let mut chosen = cur_action;
                            let mut options = node.available_actions.clone();
                            if !options.contains(&chosen) {
                                options.insert(0, chosen);
                            }
                            let only_manual = !locked
                                && options.len() == 1
                                && chosen == GovernanceAction::ManualOnly;
                            let sandbox_cache_only_quick = is_sandbox_with_caches
                                && sb_cleanable_cnt > 0
                                && (locked
                                    || only_manual
                                    || (node.effective_tier == RestoreCostTier::L3
                                        && chosen == GovernanceAction::ManualOnly));

                            let combo_id =
                                ui.make_persistent_id(egui::Id::new(("act_sel", &node.id)));
                            let combo_open = egui::ComboBox::is_open(ctx, combo_id);
                            let show_controls = row_hovered || combo_open;

                            if !show_controls {
                                if self.open_action_combo_node.as_deref() == Some(node.id.as_str()) {
                                    self.open_action_combo_node = None;
                                }
                                if sandbox_cache_only_quick {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 5.0;
                                        let (dr, _) =
                                            ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                                        let (dot_col, txt_col, txt) = if sb_caches_all_selected {
                                            (
                                                ACCENT_EMERALD,
                                                ACCENT_EMERALD_TEXT,
                                                format!("已选内部缓存 ({sb_cleanable_cnt})"),
                                            )
                                        } else {
                                            (
                                                ACCENT_CYAN,
                                                ACCENT_CYAN_TEXT,
                                                format!(
                                                    "可清内部缓存 {}",
                                                    format_bytes(sb_cache_rec)
                                                ),
                                            )
                                        };
                                        ui.painter().circle_filled(dr.center(), 3.0, dot_col);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(txt).color(txt_col).size(11.2),
                                            )
                                            .selectable(false)
                                            .truncate(),
                                        );
                                    });
                                } else if locked {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 5.0;
                                        let (dr, _) =
                                            ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                                        ui.painter().circle_filled(dr.center(), 3.0, ACCENT_ROSE);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new("活锁保护")
                                                    .color(Color32::from_rgba_unmultiplied(
                                                        251, 113, 133, 210,
                                                    ))
                                                    .size(11.2),
                                            )
                                            .selectable(false)
                                            .truncate(),
                                        );
                                    });
                                } else if only_manual {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new("仅诊断 / 保护")
                                                .color(TEXT_MUTED)
                                                .size(11.0),
                                        )
                                        .selectable(false)
                                        .truncate(),
                                    );
                                } else {
                                    let customized = cur_action != node.recommended_action;
                                    let act_col = blend_color(
                                        action_badge_style(chosen).1,
                                        TEXT_SECONDARY,
                                        0.24,
                                    );
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 5.0;
                                        if customized {
                                            let (dr, _) = ui.allocate_exact_size(
                                                Vec2::splat(6.0),
                                                Sense::hover(),
                                            );
                                            ui.painter().circle_filled(
                                                dr.center(),
                                                2.6,
                                                ACCENT_BLUE_TEXT,
                                            );
                                        }
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(chosen.label())
                                                    .color(act_col)
                                                    .size(11.2),
                                            )
                                            .selectable(false)
                                            .truncate(),
                                        );
                                    });
                                }
                            } else if sandbox_cache_only_quick {
                                let (c_fill, c_border, c_fg, c_lbl) = if sb_caches_all_selected {
                                    (
                                        SOLID_CYAN,
                                        ACCENT_CYAN_TEXT,
                                        Color32::WHITE,
                                        format!("已选缓存 ({sb_cleanable_cnt}) ✓"),
                                    )
                                } else {
                                    (
                                        ACCENT_CYAN_BG,
                                        ACCENT_CYAN,
                                        ACCENT_CYAN_TEXT,
                                        format!("选内部缓存 ({sb_cleanable_cnt})"),
                                    )
                                };
                                let cache_btn = egui::Button::new(
                                    RichText::new(&c_lbl).color(c_fg).size(11.0).strong(),
                                )
                                .fill(c_fill)
                                .stroke(Stroke::new(1.0, c_border))
                                .corner_radius(CornerRadius::same(6))
                                .min_size(Vec2::new((cols.action - 58.0).max(110.0), 22.0));
                                if btn_tip(
                                    ui.add(cache_btn),
                                    if sb_caches_all_selected {
                                        "取消勾选本沙盒内部构建缓存"
                                    } else {
                                        "仅勾选本沙盒内部构建缓存（不删沙盒）"
                                    },
                                    format!(
                                        "整个沙盒当前处于保护/活锁状态，但内部 {sb_cleanable_cnt} 处构建缓存可安全单独清理（预计省 {}），绝不删除沙盒本身。",
                                        format_bytes(sb_cache_rec)
                                    ),
                                    "点击一键勾选或取消这些内部构建缓存，随后点右下角「五维风控预检并执行」；也可展开本行逐项挑选。",
                                )
                                .clicked()
                                {
                                    toggle_sandbox_caches = true;
                                }
                                ui.scope(|ui| {
                                    ui.spacing_mut().button_padding = Vec2::new(7.0, 3.0);
                                    let (s_fill, s_border, s_fg) = if locked {
                                        (ACCENT_ROSE_BG, ACCENT_ROSE, ACCENT_ROSE_TEXT)
                                    } else {
                                        (BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY)
                                    };
                                    let step_btn = egui::Button::new(
                                        RichText::new("步骤").color(s_fg).size(10.8).strong(),
                                    )
                                    .fill(s_fill)
                                    .stroke(Stroke::new(1.0, s_border))
                                    .corner_radius(CornerRadius::same(6))
                                    .min_size(Vec2::new(46.0, 22.0));
                                    if btn_tip(
                                        ui.add(step_btn),
                                        "查看建议实施步骤",
                                        "查看该沙盒的双模式治理指引（保留沙盒仅清内部缓存 vs 解除保护后整沙盒处理）。",
                                        "点击弹出步骤指南。",
                                    )
                                    .clicked()
                                    {
                                        open_guide = true;
                                    }
                                });
                            } else if only_manual {
                                let (fill, border, fg) =
                                    if node.effective_tier == RestoreCostTier::L2 {
                                        (ACCENT_AMBER_BG, ACCENT_AMBER, ACCENT_AMBER_TEXT)
                                    } else {
                                        (ACCENT_BLUE_BG, ACCENT_BLUE, ACCENT_BLUE_TEXT)
                                    };
                                let guide_btn = egui::Button::new(
                                    RichText::new("查看建议实施步骤")
                                        .color(fg)
                                        .size(11.2)
                                        .strong(),
                                )
                                .fill(fill)
                                .stroke(Stroke::new(1.0, border))
                                .corner_radius(CornerRadius::same(6))
                                .min_size(Vec2::new(cols.action - 6.0, 24.0));
                                if btn_tip(
                                    ui.add(guide_btn),
                                    "查看建议实施步骤",
                                    "该资产为「仅诊断 / 保护」手动项，不支持直接一键删改；点此打开分步实施指南，查看风险评估、原理解析与可复制命令。",
                                    "点击弹出操作手册窗口，按步骤复制命令在终端执行，或通过手册底部快捷按钮进入后续紧缩/配置。",
                                )
                                .clicked()
                                {
                                    open_guide = true;
                                }
                            } else {
                                let combo_resp = egui::ComboBox::from_id_salt(("act_sel", &node.id))
                                    .width((cols.action - 60.0).max(110.0))
                                    .selected_text(
                                        RichText::new(if locked {
                                            "活锁保护 (点步骤/预检)"
                                        } else {
                                            chosen.label()
                                        })
                                        .size(11.0)
                                        .color(if locked {
                                            ACCENT_ROSE_TEXT
                                        } else {
                                            action_badge_style(chosen).1
                                        }),
                                    )
                                    .show_ui(ui, |ui| {
                                        for opt in options {
                                            let opt_guide = governance_action_guide(opt);
                                            if attach_btn_tooltip(
                                                ui.selectable_value(&mut chosen, opt, opt.label()),
                                                &opt_guide,
                                            )
                                            .changed()
                                            {
                                                if chosen == node.recommended_action {
                                                    self.node_action_overrides.remove(&node.id);
                                                } else {
                                                    self.node_action_overrides
                                                        .insert(node.id.clone(), chosen);
                                                }
                                                if let Some(entry) =
                                                    self.selected_nodes.get_mut(&node.id)
                                                {
                                                    entry.1 = chosen;
                                                }
                                            }
                                        }
                                    });
                                if egui::ComboBox::is_open(ctx, combo_id) {
                                    self.open_action_combo_node = Some(node.id.clone());
                                } else if self.open_action_combo_node.as_deref()
                                    == Some(node.id.as_str())
                                {
                                    self.open_action_combo_node = None;
                                }

                                let active_guide = if locked {
                                    let base = governance_action_guide(chosen);
                                    TooltipGuide::new(
                                        format!("活锁保护 · 当前策略：{}", chosen.label()),
                                        format!(
                                            "该路径命中硬性风控阻断锁（执行破坏性清理会被拦截）。{}",
                                            base.effect
                                        ),
                                        "点击下拉可预先切换策略；请点击右侧「步骤」查看解锁指南，或勾选后进预检解锁僵尸孤儿进程。",
                                    )
                                } else {
                                    let base = governance_action_guide(chosen);
                                    TooltipGuide::new(
                                        format!("治理策略选择 · {}", chosen.label()),
                                        base.effect,
                                        format!(
                                            "点击下拉切换该项策略（悬停每个选项可查看说明，切换后立即同步到已勾选队列；如需多行同改请用底部「批量改策略」）。{}",
                                            base.usage
                                        ),
                                    )
                                };
                                attach_btn_tooltip(combo_resp.response, &active_guide);

                                let highlight_steps = locked
                                    || node.effective_tier == RestoreCostTier::L2
                                    || chosen == GovernanceAction::ManualOnly;
                                let (s_fill, s_border, s_fg) = if locked {
                                    (ACCENT_ROSE_BG, ACCENT_ROSE, ACCENT_ROSE_TEXT)
                                } else if highlight_steps {
                                    (ACCENT_AMBER_BG, ACCENT_AMBER, ACCENT_AMBER_TEXT)
                                } else {
                                    (BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY)
                                };
                                ui.scope(|ui| {
                                    ui.spacing_mut().button_padding = Vec2::new(7.0, 3.0);
                                    let step_btn = egui::Button::new(
                                        RichText::new("步骤").color(s_fg).size(10.8).strong(),
                                    )
                                    .fill(s_fill)
                                    .stroke(Stroke::new(1.0, s_border))
                                    .corner_radius(CornerRadius::same(6))
                                    .min_size(Vec2::new(46.0, 22.0));
                                    if btn_tip(
                                        ui.add(step_btn),
                                        "查看建议实施步骤",
                                        format!(
                                            "为「{}」生成基于当前策略（{}）的专属操作手册，包含风险评估、预期释放效果、活锁解锁方法及可复制命令。",
                                            node.name,
                                            cur_action.label()
                                        ),
                                        "点击弹出步骤指南；可直接复制单条命令或 Markdown 全文，也可从弹窗底部一键进入预检。",
                                    )
                                    .clicked()
                                    {
                                        open_guide = true;
                                    }
                                });
                            }
                        },
                    );
                        });
                    });
            },
        );

        let row_resp = row_scope
            .response
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        if row_resp.clicked() && !suppress_bg_expand {
            toggle_expand = true;
        }

        // 行底部分割线并记录本行真实高度供下帧悬停判定精准贴合
        let rr = row_resp.rect;
        ui.data_mut(|d| d.insert_temp(row_h_key, rr.height()));
        ui.painter().line_segment(
            [Pos2::new(rr.left(), rr.bottom()), Pos2::new(rr.right(), rr.bottom())],
            Stroke::new(1.0, BORDER_SUBTLE),
        );

        if let Some(target_path) = open_explorer_path {
            self.open_path_in_explorer(&target_path);
        }

        if toggle_sandbox_caches {
            let cleanable = collect_cleanable_children_of_sandbox(node);
            let active_now = toggle_quick_select(
                &cleanable,
                &mut self.selected_nodes,
                &mut self.node_action_overrides,
            );
            if active_now {
                self.set_simple_toast(
                    format!(
                        "已勾选「{}」内部 {} 处构建缓存（预计省 {}，不删除沙盒本身）",
                        node.name,
                        cleanable.len(),
                        format_bytes(sb_cache_rec)
                    ),
                    ACCENT_CYAN_TEXT,
                );
            }
            ctx.request_repaint();
        }

        if open_guide {
            self.open_action_guide(node.clone(), cur_action);
        }

        if toggle_expand {
            if is_expanded {
                self.expanded_nodes.remove(&node.id);
            } else {
                self.expanded_nodes.insert(node.id.clone());
            }
            ctx.request_repaint();
        }

        if self.expanded_nodes.contains(&node.id) {
            self.render_node_detail_panel(ui, ctx, node, depth, cur_action);
            if has_children {
                for child in &node.children {
                    if !child_matches_ring_filters(
                        node,
                        child,
                        self.ring_filter,
                        self.tier_filter,
                        self.drive_filter.as_deref(),
                        &self.ring_search,
                    ) {
                        continue;
                    }
                    self.render_gov_row(ui, ctx, child, depth + 1, cols, suppress_bg_expand);
                }
            }
        }
    }
}
