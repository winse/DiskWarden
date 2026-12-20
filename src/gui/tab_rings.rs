use crate::foundation::platform_fs::format_bytes;
use crate::foundation::types::{
    GovernanceAction, GovernanceNode, RestoreCostTier, RingKind, ThermalTier,
};
use crate::gui::theme_icons::*;
use crate::gui::{DiskWardenApp, TierFilter};
use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, Pos2, RichText, ScrollArea, Sense,
    Stroke, Vec2,
};

fn fixed_col_cell(
    ui: &mut egui::Ui,
    w: f32,
    h: f32,
    layout: Layout,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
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
        let gap = 10.0;
        let inner = (full_w - 28.0).max(880.0);
        let check = 24.0;
        let size = 128.0;
        let tier = 148.0;
        let action = 186.0;
        let fixed = check + size + tier + action + gap * 5.0;
        let flex = (inner - fixed).max(340.0);
        let name = (flex * 0.44).clamp(240.0, 390.0);
        let evidence = (flex - name).max(190.0);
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
        let mut quick_sel_l1 = false;
        let mut quick_sel_retain = false;
        let mut clear_sel = false;
        let mut run_preflight = false;

        // 1. 过滤与快捷动作条
        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(12, 9))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;

                    // 按环过滤
                    let all_active = self.ring_filter.is_none();
                    if ui
                        .add(styled_btn(
                            "全部五环",
                            if all_active { ACCENT_BLUE_BG } else { BG_CONTROL },
                            if all_active { ACCENT_BLUE } else { BORDER_CONTROL },
                            if all_active { ACCENT_BLUE_TEXT } else { TEXT_SECONDARY },
                        ))
                        .clicked()
                    {
                        self.ring_filter = None;
                    }
                    for rk in RingKind::ALL {
                        let active = self.ring_filter == Some(rk);
                        let col = ring_color(rk);
                        if ui
                            .add(styled_btn(
                                rk.label(),
                                if active {
                                    Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 44)
                                } else {
                                    BG_CONTROL
                                },
                                if active { col } else { BORDER_CONTROL },
                                if active { col } else { TEXT_SECONDARY },
                            ))
                            .clicked()
                        {
                            self.ring_filter = if active { None } else { Some(rk) };
                        }
                    }

                    ui.separator();

                    // 按 L0-L3 恢复成本过滤
                    for (tf, lbl) in [
                        (TierFilter::All, "全部等级"),
                        (TierFilter::L0, "L0 直清"),
                        (TierFilter::L1, "L1 暂存"),
                        (TierFilter::L2, "L2 手动"),
                        (TierFilter::L3, "L3 保护"),
                        (TierFilter::LockedOnly, "活锁/引用"),
                    ] {
                        let active = self.tier_filter == tf;
                        if ui
                            .add(styled_btn(
                                lbl,
                                if active { ACCENT_BLUE_BG } else { BG_CONTROL },
                                if active { ACCENT_BLUE } else { BORDER_CONTROL },
                                if active { ACCENT_BLUE_TEXT } else { TEXT_SECONDARY },
                            ))
                            .clicked()
                        {
                            self.tier_filter = tf;
                        }
                    }

                    ui.add(
                        egui::TextEdit::singleline(&mut self.ring_search)
                            .desired_width(175.0)
                            .text_color(TEXT_PRIMARY)
                            .hint_text("过滤名称或路径..."),
                    );
                });

                ui.add_space(7.0);
                ui.separator();
                ui.add_space(7.0);

                // 一键快捷动作栏
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 7.0;
                    if ui
                        .add(styled_btn(
                            "一键选 L0 安全直清",
                            ACCENT_CYAN_BG,
                            ACCENT_CYAN,
                            ACCENT_CYAN_TEXT,
                        ))
                        .clicked()
                    {
                        quick_sel_l0 = true;
                    }
                    if ui
                        .add(styled_btn(
                            "一键选 L1 同盘瞬移暂存",
                            ACCENT_EMERALD_BG,
                            ACCENT_EMERALD,
                            ACCENT_EMERALD_TEXT,
                        ))
                        .clicked()
                    {
                        quick_sel_l1 = true;
                    }
                    if ui
                        .add(styled_btn(
                            "一键选保留最新 N 项裁剪",
                            BG_CONTROL,
                            BORDER_CONTROL,
                            TEXT_PRIMARY,
                        ))
                        .clicked()
                    {
                        quick_sel_retain = true;
                    }
                    if !self.selected_nodes.is_empty()
                        && ui
                            .add(styled_btn("清空勾选", BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY))
                            .clicked()
                    {
                        clear_sel = true;
                    }

                    ui.label(RichText::new("跨盘迁往/隔离:").color(TEXT_MUTED).size(11.5));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.custom_destination)
                            .desired_width(195.0)
                            .text_color(TEXT_PRIMARY)
                            .hint_text(r"如 E:\DiskWarden-Storage"),
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let sel_cnt = self.selected_nodes.len();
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
                        if ui
                            .add_enabled(sel_cnt > 0 && self.busy_label.is_none(), btn)
                            .clicked()
                        {
                            run_preflight = true;
                        }
                    });
                });
            });

        if quick_sel_l0 {
            self.select_by_tier_or_action(Some(RestoreCostTier::L0), None);
        }
        if quick_sel_l1 {
            self.select_by_tier_or_action(Some(RestoreCostTier::L1), None);
        }
        if quick_sel_retain {
            self.select_by_tier_or_action(None, Some(GovernanceAction::RetainLatestN));
        }
        if clear_sel {
            self.selected_nodes.clear();
        }
        if run_preflight {
            self.start_preflight_selected(ctx);
        }

        ui.add_space(8.0);

        // 2. 五环治理高密度表格
        let Some(report) = self.gov_report.clone() else {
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
                                RichText::new("点击右上角「全景五环扫描」开始测绘本机存储。")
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

        // 表头（左对齐精准贴合各列内容）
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
                ui.set_width(full_w - 24.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = cols.gap;
                    ui.allocate_exact_size(Vec2::new(cols.check, 16.0), Sense::hover());
                    for (w, title) in [
                        (cols.name, "治理资产 / 路径"),
                        (cols.size, "占用 / 可回收"),
                        (cols.tier, "恢复成本 / 冷热"),
                        (cols.evidence, "风控锁证据 / 诊断说明"),
                        (cols.action, "治理策略"),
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
                });
            });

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
                ui.set_width(full_w);
                let h = ui.available_height().max(260.0);
                ScrollArea::vertical()
                    .id_salt("rings_table_scroll")
                    .max_height(h)
                    .show(ui, |ui| {
                        let mut sorted_nodes: Vec<&GovernanceNode> = report
                            .nodes
                            .iter()
                            .filter(|n| self.node_matches_ring_filters(n))
                            .collect();
                        sorted_nodes.sort_by(|a, b| {
                            b.reclaimable_bytes
                                .cmp(&a.reclaimable_bytes)
                                .then_with(|| b.disk_bytes.cmp(&a.disk_bytes))
                        });
                        let rendered = sorted_nodes.len();
                        for node in sorted_nodes {
                            self.render_gov_row(ui, node, 0, &cols, full_w);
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
                                }
                            });
                            ui.add_space(40.0);
                        }
                    });
            });
    }

    fn node_matches_ring_filters(&self, node: &GovernanceNode) -> bool {
        if let Some(rf) = self.ring_filter {
            if node.ring != rf {
                return false;
            }
        }
        let q = self.ring_search.trim().to_ascii_lowercase();
        let text_ok = |n: &GovernanceNode| {
            q.is_empty()
                || n.name.to_ascii_lowercase().contains(&q)
                || n.path.to_ascii_lowercase().contains(&q)
                || n.notes.to_ascii_lowercase().contains(&q)
        };
        let tier_ok = |n: &GovernanceNode| match self.tier_filter {
            TierFilter::All => true,
            TierFilter::L0 => n.effective_tier == RestoreCostTier::L0,
            TierFilter::L1 => n.effective_tier == RestoreCostTier::L1,
            TierFilter::L2 => n.effective_tier == RestoreCostTier::L2,
            TierFilter::L3 => n.effective_tier == RestoreCostTier::L3,
            TierFilter::LockedOnly => !n.lock_evidence.is_empty(),
        };

        if text_ok(node) && tier_ok(node) {
            return true;
        }
        // 父节点（如第一环客户端）若有匹配子节点，也显示以便展开查看
        node.children.iter().any(|c| self.node_matches_ring_filters(c))
    }

    fn render_gov_row(
        &mut self,
        ui: &mut egui::Ui,
        node: &GovernanceNode,
        depth: usize,
        cols: &RingTableCols,
        full_w: f32,
    ) {
        let has_children = !node.children.is_empty();
        let is_expanded = self.expanded_nodes.contains(&node.id);
        let row_bg = match depth {
            0 => BG_ROW_TOOL,
            1 => BG_ROW_SUB,
            _ => BG_ROW_FILE,
        };
        let mut toggle_expand = false;

        let cur_action = self
            .node_action_overrides
            .get(&node.id)
            .copied()
            .unwrap_or(node.recommended_action);
        let mut checked = self.selected_nodes.contains_key(&node.id);
        let locked = node.has_hard_blocker();

        let resp = Frame::new()
            .fill(row_bg)
            .inner_margin(Margin::symmetric(12, 7))
            .show(ui, |ui| {
                ui.set_width(full_w - 24.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = cols.gap;

                    // 1. 复选框
                    fixed_col_cell(
                        ui,
                        cols.check,
                        34.0,
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            if sleek_checkbox(ui, &mut checked, "").changed() {
                                if checked {
                                    self.selected_nodes
                                        .insert(node.id.clone(), (node.clone(), cur_action));
                                } else {
                                    self.selected_nodes.remove(&node.id);
                                }
                            }
                        },
                    );

                    // 2. 名称 + 展开箭头 + 环徽章 + 路径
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
                            if has_children {
                                let (cr, cresp) =
                                    ui.allocate_exact_size(Vec2::splat(16.0), Sense::click());
                                paint_chevron(ui.painter(), cr.center(), is_expanded, TEXT_SECONDARY);
                                if cresp.clicked() {
                                    toggle_expand = true;
                                }
                            } else {
                                ui.add_space(4.0);
                            }
                            let (br, _) = ui.allocate_exact_size(Vec2::new(22.0, 18.0), Sense::hover());
                            paint_ring_badge(ui.painter(), br, node.ring);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                let lbl = ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(&node.name)
                                                .color(TEXT_PRIMARY)
                                                .size(12.2)
                                                .strong(),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(&node.path);
                                if has_children && lbl.interact(Sense::click()).clicked() {
                                    toggle_expand = true;
                                }
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&node.path).color(TEXT_MUTED).size(10.2),
                                    )
                                    .truncate(),
                                );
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
                            if node.reclaimable_bytes > 0 {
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

                    // 4. 恢复成本 L0-L3 + 冷热标签
                    fixed_col_cell(
                        ui,
                        cols.tier,
                        34.0,
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            let (t_bg, t_fg, t_lbl) = tier_badge_style(node.effective_tier);
                            draw_pill(ui, t_lbl, t_bg, t_fg);
                            if node.thermal != ThermalTier::Unknown {
                                let (th_bg, th_fg) = thermal_badge_style(node.thermal);
                                draw_pill(ui, node.thermal.badge(), th_bg, th_fg);
                            }
                        },
                    );

                    // 5. 锁证据 / 警告 / 说明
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
                                });
                            } else if let Some(warn) = node.warnings.first() {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(warn).color(ACCENT_AMBER_TEXT).size(11.0),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(warn);
                            }
                            if !node.notes.is_empty() {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&node.notes)
                                            .color(TEXT_SECONDARY)
                                            .size(10.5),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(&node.notes);
                            }
                        },
                    );

                    // 6. 策略选择器
                    fixed_col_cell(
                        ui,
                        cols.action,
                        34.0,
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            let mut chosen = cur_action;
                            let mut options = node.available_actions.clone();
                            if !options.contains(&chosen) {
                                options.insert(0, chosen);
                            }
                            egui::ComboBox::from_id_salt(("act_sel", &node.id))
                                .width(cols.action - 6.0)
                                .selected_text(
                                    RichText::new(if locked {
                                        "活锁保护 (点预检查看)"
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
                                        if ui
                                            .selectable_value(&mut chosen, opt, opt.label())
                                            .changed()
                                        {
                                            self.node_action_overrides.insert(node.id.clone(), chosen);
                                            if let Some(entry) = self.selected_nodes.get_mut(&node.id)
                                            {
                                                entry.1 = chosen;
                                            }
                                        }
                                    }
                                });
                        },
                    );
                });
            });

        // 行底部分割线
        let rr = resp.response.rect;
        ui.painter().line_segment(
            [Pos2::new(rr.left(), rr.bottom()), Pos2::new(rr.right(), rr.bottom())],
            Stroke::new(1.0, BORDER_SUBTLE),
        );

        if toggle_expand {
            if is_expanded {
                self.expanded_nodes.remove(&node.id);
            } else {
                self.expanded_nodes.insert(node.id.clone());
            }
        }

        if has_children && is_expanded {
            for child in &node.children {
                if !self.node_matches_ring_filters(child) {
                    continue;
                }
                self.render_gov_row(ui, child, depth + 1, cols, full_w);
            }
        }
    }

    fn select_by_tier_or_action(
        &mut self,
        tier: Option<RestoreCostTier>,
        action: Option<GovernanceAction>,
    ) {
        let Some(report) = self.gov_report.clone() else {
            return;
        };
        let mut stack: Vec<GovernanceNode> = report.nodes;
        while let Some(n) = stack.pop() {
            if !n.children.is_empty() && n.ring == RingKind::AgentState {
                stack.extend(n.children);
                continue;
            }
            if n.has_hard_blocker() {
                continue;
            }
            let tier_hit = tier.map(|t| n.effective_tier == t).unwrap_or(true);
            let act_hit = action.map(|a| n.recommended_action == a).unwrap_or(true);
            if tier_hit && act_hit && (n.reclaimable_bytes > 0 || n.recommended_action == GovernanceAction::GitWorktreePrune) {
                let act = if tier == Some(RestoreCostTier::L1) {
                    GovernanceAction::SameVolumeTrash
                } else {
                    n.recommended_action
                };
                self.node_action_overrides.insert(n.id.clone(), act);
                self.selected_nodes.insert(n.id.clone(), (n, act));
            }
        }
    }
}
