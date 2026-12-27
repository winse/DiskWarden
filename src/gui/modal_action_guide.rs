use crate::foundation::action_guide::build_action_playbook;
use crate::foundation::audit_store::AuditStore;
use crate::foundation::executor::vhdx_compact::{enable_wsl_sparse_vhd, is_wsl_sparse_vhd_enabled};
use crate::foundation::platform_fs::format_bytes;
use crate::foundation::types::{
    GovernanceAction, GovernanceNode, RestoreCostTier, RingKind, ThermalTier,
};
use crate::gui::theme_icons::*;
use crate::gui::tooltips::*;
use crate::gui::DiskWardenApp;
use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Sense, Stroke,
    Vec2,
};

#[derive(Debug, Clone)]
pub struct ActionGuideModalState {
    pub node: GovernanceNode,
    pub action: GovernanceAction,
}

impl DiskWardenApp {
    pub fn open_action_guide(&mut self, node: GovernanceNode, action: GovernanceAction) {
        self.action_guide_modal = Some(ActionGuideModalState { node, action });
    }

    fn find_docker_vhdx_node(&self) -> Option<GovernanceNode> {
        let rep = self.gov_report.as_ref()?;
        rep.nodes
            .iter()
            .find(|n| {
                n.provider_id == "wsl_vhdx"
                    && (n.path.to_ascii_lowercase().contains("docker_data.vhdx")
                        || n.name.to_ascii_lowercase().contains("docker_data"))
            })
            .cloned()
    }

    pub fn render_action_guide_modal(&mut self, ctx: &egui::Context) {
        let Some(state) = self.action_guide_modal.clone() else {
            return;
        };

        // 按 Esc 快速关闭
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.action_guide_modal = None;
            return;
        }

        let node = &state.node;
        let action = state.action;
        let playbook = build_action_playbook(node, action);
        let docker_vhdx_opt = if playbook.suggest_vhdx_followup {
            self.find_docker_vhdx_node()
        } else {
            None
        };
        let sparse_enabled_now = if playbook.suggest_enable_sparse_vhd {
            is_wsl_sparse_vhd_enabled().0
        } else {
            true
        };

        // 暗色背景遮罩
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("v3_action_guide_scrim"))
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
        let mut copy_cmd: Option<String> = None;
        let mut copy_path_clicked = false;
        let mut open_explorer_path: Option<String> = None;
        let mut trigger_exec_self = false;
        let mut trigger_docker_vhdx: Option<GovernanceNode> = None;
        let mut trigger_enable_sparse = false;
        let mut trigger_archive_sync = false;

        egui::Window::new("建议实施步骤 · Governance Action Playbook")
            .title_bar(false)
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(true)
            .default_width(820.0)
            .min_width(640.0)
            .max_height((screen.height() - 60.0).max(460.0))
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .frame(
                Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0, BORDER_CONTROL))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(16)),
            )
            .show(ctx, |ui| {
                // 0. 顶栏：左侧标题，右上角放置非内容操作（复制全部步骤 / 关闭）
                if modal_header_bar(ui, "建议实施步骤 · Governance Action Playbook", |ui| {
                    if btn_tip(
                        ui.add(styled_btn(
                            "复制全部步骤 (Markdown)",
                            BG_CONTROL,
                            BORDER_CONTROL,
                            TEXT_PRIMARY,
                        )),
                        "复制完整实施步骤 (Markdown)",
                        "将当前资产的诊断摘要、风险评估、解锁说明及全部分步命令整理为结构化 Markdown 文档并复制到剪贴板。",
                        "点击一键复制，可直接粘贴到笔记、工单，或交给 AI 助手按步骤协助处理。",
                    )
                    .clicked()
                    {
                        copy_md_clicked = true;
                    }
                }) {
                    close_clicked = true;
                }

                // 1. 头部资产摘要
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let (br, _) = ui.allocate_exact_size(Vec2::new(24.0, 19.0), Sense::hover());
                    paint_ring_badge(ui.painter(), br, node.ring);
                    let (t_bg, t_fg, t_lbl) = tier_badge_style(node.effective_tier);
                    draw_pill(ui, t_lbl, t_bg, t_fg);
                    let (a_bg, a_fg) = action_badge_style(action);
                    draw_pill(ui, action.label(), a_bg, a_fg);
                    if node.thermal != ThermalTier::Unknown {
                        let (th_bg, th_fg) = thermal_badge_style(node.thermal);
                        draw_pill(ui, node.thermal.badge(), th_bg, th_fg);
                    }
                });

                ui.add_space(6.0);
                ui.label(
                    RichText::new(&playbook.headline)
                        .color(Color32::WHITE)
                        .size(15.5)
                        .strong(),
                );
                ui.add_space(3.0);

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.label(
                        RichText::new(&node.name)
                            .color(TEXT_PRIMARY)
                            .size(12.5)
                            .strong(),
                    );
                    ui.label(
                        RichText::new(format!("占用 {}", format_bytes(node.disk_bytes)))
                            .color(TEXT_SECONDARY)
                            .size(12.0),
                    );
                    if node.reclaimable_bytes > 0 {
                        ui.label(
                            RichText::new(format!(
                                "预计可回收 {}",
                                format_bytes(node.reclaimable_bytes)
                            ))
                            .color(ACCENT_EMERALD_TEXT)
                            .size(12.0)
                            .strong(),
                        );
                    }
                });

                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if path_link_label(ui, &node.path, 11.0, false, true) {
                        open_explorer_path = Some(node.path.clone());
                    }
                    if btn_tip(
                        ui.add(styled_btn("复制路径", BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY)),
                        "复制资产路径",
                        "将当前资产的完整路径或虚拟标识复制到剪贴板，便于粘贴到终端或文件管理器。",
                        "点击一键复制；若需直接在资源管理器查看目录，点击左侧蓝色路径即可。",
                    )
                    .clicked()
                    {
                        copy_path_clicked = true;
                    }
                });

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(8.0);

                // 2. 滚动正文：风险评估 + 完整诊断/锁证据 + 分步实施清单
                let body_max_h = (screen.height() - 280.0).clamp(240.0, 480.0);
                ScrollArea::vertical()
                    .id_salt("v3_action_guide_scroll")
                    .max_height(body_max_h)
                    .show(ui, |ui| {
                        // 2a. 风险与预期效果横幅
                        let (banner_bg, banner_border, banner_fg) = if node.has_hard_blocker() {
                            (ACCENT_ROSE_BG, ACCENT_ROSE, ACCENT_ROSE_TEXT)
                        } else {
                            match node.effective_tier {
                                RestoreCostTier::L0 => (ACCENT_CYAN_BG, ACCENT_CYAN, ACCENT_CYAN_TEXT),
                                RestoreCostTier::L2 => {
                                    (ACCENT_AMBER_BG, ACCENT_AMBER, ACCENT_AMBER_TEXT)
                                }
                                RestoreCostTier::L3 => {
                                    (ACCENT_VIOLET_BG, ACCENT_VIOLET, ACCENT_VIOLET_TEXT)
                                }
                            }
                        };

                        Frame::new()
                            .fill(banner_bg)
                            .stroke(Stroke::new(1.0, banner_border))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(11, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&playbook.risk_summary)
                                            .color(banner_fg)
                                            .size(12.0)
                                            .strong(),
                                    )
                                    .wrap(),
                                );
                                ui.add_space(2.0);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&playbook.estimated_effect)
                                            .color(TEXT_PRIMARY)
                                            .size(11.5),
                                    )
                                    .wrap(),
                                );
                                if !node.notes.is_empty() {
                                    ui.add_space(3.0);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!("完整诊断：{}", node.notes))
                                                .color(TEXT_SECONDARY)
                                                .size(11.0),
                                        )
                                        .selectable(true)
                                        .wrap(),
                                    );
                                }
                                for warn in &node.warnings {
                                    ui.add_space(2.0);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!("• 提示：{warn}"))
                                                .color(ACCENT_AMBER_TEXT)
                                                .size(11.0),
                                        )
                                        .wrap(),
                                    );
                                }
                            });

                        // 2b. 锁证据明细（若有）
                        if !node.lock_evidence.is_empty() {
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new(format!(
                                    "当前路径风控锁证据 ({} 条)",
                                    node.lock_evidence.len()
                                ))
                                .color(ACCENT_ROSE_TEXT)
                                .size(12.5)
                                .strong(),
                            );
                            ui.add_space(4.0);
                            for lk in &node.lock_evidence {
                                Frame::new()
                                    .fill(if lk.is_hard_blocker {
                                        ACCENT_ROSE_BG
                                    } else {
                                        ACCENT_AMBER_BG
                                    })
                                    .corner_radius(CornerRadius::same(6))
                                    .inner_margin(Margin::symmetric(9, 6))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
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
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&lk.detail)
                                                    .color(TEXT_SECONDARY)
                                                    .size(11.0),
                                            )
                                            .selectable(true)
                                            .wrap(),
                                        );
                                        if let (Some(rf), Some(rl), Some(sn)) =
                                            (&lk.ref_file, lk.ref_line, &lk.ref_snippet)
                                        {
                                            ui.horizontal_wrapped(|ui| {
                                                ui.spacing_mut().item_spacing.x = 4.0;
                                                if path_link_label(ui, rf, 10.5, false, true) {
                                                    open_explorer_path = Some(rf.clone());
                                                }
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(format!(":{rl} -> {sn}"))
                                                            .monospace()
                                                            .color(ACCENT_AMBER_TEXT)
                                                            .size(10.5),
                                                    )
                                                    .selectable(true)
                                                    .wrap(),
                                                );
                                            });
                                        }
                                    });
                                ui.add_space(4.0);
                            }
                        }

                        // 2c. 成员路径清单（例如跨盘重复大模型副本、批量旧内核等）
                        if !node.member_paths.is_empty() {
                            ui.add_space(6.0);
                            egui::CollapsingHeader::new(
                                RichText::new(format!(
                                    "涉及成员路径明细（共 {} 项，点击展开）",
                                    node.member_paths.len()
                                ))
                                .color(TEXT_SECONDARY)
                                .size(11.5)
                                .strong(),
                            )
                            .id_salt(("guide_members", &node.id))
                            .default_open(node.member_paths.len() <= 5)
                            .show(ui, |ui| {
                                Frame::new()
                                    .fill(BG_INPUT)
                                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                    .corner_radius(CornerRadius::same(6))
                                    .inner_margin(Margin::same(8))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        for mp in node.member_paths.iter().take(25) {
                                            if path_link_label(ui, mp, 10.5, false, true) {
                                                open_explorer_path = Some(mp.clone());
                                            }
                                        }
                                        if node.member_paths.len() > 25 {
                                            ui.label(
                                                RichText::new(format!(
                                                    "... 以及其余 {} 项",
                                                    node.member_paths.len() - 25
                                                ))
                                                .color(TEXT_MUTED)
                                                .size(10.5),
                                            );
                                        }
                                    });
                            });
                        }

                        // 2d. 分步建议实施步骤
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(format!(
                                "建议实施步骤（共 {} 步，按顺序操作）",
                                playbook.steps.len()
                            ))
                            .color(TEXT_PRIMARY)
                            .size(13.0)
                            .strong(),
                        );
                        ui.add_space(6.0);

                        for step in &playbook.steps {
                            Frame::new()
                                .fill(BG_ROW_SUB)
                                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(11))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 7.0;
                                        draw_pill(
                                            ui,
                                            &format!("步骤 {}", step.step_number),
                                            ACCENT_BLUE_BG,
                                            ACCENT_BLUE_TEXT,
                                        );
                                        ui.label(
                                            RichText::new(&step.title)
                                                .color(TEXT_PRIMARY)
                                                .size(12.5)
                                                .strong(),
                                        );
                                    });
                                    ui.add_space(4.0);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&step.description)
                                                .color(TEXT_SECONDARY)
                                                .size(11.8),
                                        )
                                        .selectable(true)
                                        .wrap(),
                                    );

                                    if let Some(caution) = &step.caution {
                                        ui.add_space(5.0);
                                        Frame::new()
                                            .fill(ACCENT_AMBER_BG)
                                            .stroke(Stroke::new(
                                                1.0,
                                                Color32::from_rgba_unmultiplied(
                                                    ACCENT_AMBER.r(),
                                                    ACCENT_AMBER.g(),
                                                    ACCENT_AMBER.b(),
                                                    110,
                                                ),
                                            ))
                                            .corner_radius(CornerRadius::same(6))
                                            .inner_margin(Margin::symmetric(8, 5))
                                            .show(ui, |ui| {
                                                ui.set_width(ui.available_width());
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(format!("注意：{caution}"))
                                                            .color(ACCENT_AMBER_TEXT)
                                                            .size(11.0),
                                                    )
                                                    .wrap(),
                                                );
                                            });
                                    }

                                    for cmd in &step.commands {
                                        ui.add_space(5.0);
                                        Frame::new()
                                            .fill(BG_INPUT)
                                            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                            .corner_radius(CornerRadius::same(6))
                                            .inner_margin(Margin::symmetric(9, 6))
                                            .show(ui, |ui| {
                                                let total_w = ui.available_width();
                                                ui.horizontal(|ui| {
                                                    let btn_w = 78.0;
                                                    let cmd_w = (total_w - btn_w - 10.0).max(160.0);
                                                    ui.allocate_ui_with_layout(
                                                        Vec2::new(cmd_w, 0.0),
                                                        Layout::top_down(Align::LEFT),
                                                        |ui| {
                                                            ui.add(
                                                                egui::Label::new(
                                                                    RichText::new(cmd)
                                                                        .monospace()
                                                                        .color(ACCENT_CYAN_TEXT)
                                                                        .size(11.3),
                                                                )
                                                                .selectable(true)
                                                                .wrap(),
                                                            );
                                                        },
                                                    );
                                                    ui.with_layout(
                                                        Layout::right_to_left(Align::Center),
                                                        |ui| {
                                                            if btn_tip(
                                                                ui.add(styled_btn(
                                                                    "复制命令",
                                                                    ACCENT_BLUE_BG,
                                                                    ACCENT_BLUE,
                                                                    ACCENT_BLUE_TEXT,
                                                                )),
                                                                "复制该步骤命令",
                                                                "将左侧命令行原样复制到系统剪贴板，不会在后台自动运行。",
                                                                "点击复制后粘贴到 PowerShell 或终端窗口按需执行。",
                                                            )
                                                            .clicked()
                                                            {
                                                                copy_cmd = Some(cmd.clone());
                                                            }
                                                        },
                                                    );
                                                });
                                            });
                                    }
                                });
                            ui.add_space(6.0);
                        }
                    });

                // 3. 底部内容操作栏（仅保留针对当前资产的执行/配置动作）
                let show_exec_self = action != GovernanceAction::ManualOnly;
                let show_orphan_unlock = !show_exec_self
                    && node.has_hard_blocker()
                    && !node.reapable_orphans().is_empty();
                let show_docker_vhdx = docker_vhdx_opt.is_some();
                let show_enable_sparse =
                    playbook.suggest_enable_sparse_vhd && !sparse_enabled_now;
                let show_archive_sync = node.ring == RingKind::AgentState;
                let has_content_actions = show_exec_self
                    || show_orphan_unlock
                    || show_docker_vhdx
                    || show_enable_sparse
                    || show_archive_sync;

                if has_content_actions {
                    modal_footer_bar(ui, |ui| {
                        if show_exec_self {
                            let act_guide = governance_action_guide(action);
                            if btn_tip_disabled(
                                ui.add_enabled(
                                    self.busy_label.is_none(),
                                    styled_btn(
                                        &format!("进入预检：{}", action.label()),
                                        ACCENT_BLUE,
                                        ACCENT_BLUE_TEXT,
                                        Color32::WHITE,
                                    ),
                                ),
                                format!("进入预检：{}", action.label()),
                                format!(
                                    "关闭本指南、自动勾选该资产并套用「{}」策略，随后立刻进入五维风控预检窗口。策略说明：{}",
                                    action.label(),
                                    act_guide.effect
                                ),
                                "确认已阅读上方步骤与注意事项后点击；在下一步预检窗口中仍可先做 Dry-Run 演练再决定是否执行。",
                                "当前有后台任务正在执行，请等待完成后再进入预检。",
                            )
                            .clicked()
                            {
                                trigger_exec_self = true;
                            }
                        } else if show_orphan_unlock {
                            if btn_tip_disabled(
                                ui.add_enabled(
                                    self.busy_label.is_none(),
                                    styled_btn(
                                        "进入预检解锁孤儿进程",
                                        ACCENT_AMBER_BG,
                                        ACCENT_AMBER,
                                        ACCENT_AMBER_TEXT,
                                    ),
                                ),
                                "进入预检解锁僵尸孤儿进程",
                                "跳转到五维风控预检窗口，查看锁住该路径且父进程已退出的僵尸孤儿进程 PID，并在弹窗内经人工二次确认将其安全终止。",
                                "点击打开预检窗口，核对进程命令行后点「结束僵尸孤儿进程并解锁」。",
                                "当前有后台任务正在执行，请等待完成后再进入预检。",
                            )
                            .clicked()
                            {
                                trigger_exec_self = true;
                            }
                        }

                        if let Some(vhdx_node) = docker_vhdx_opt.clone() {
                            if btn_tip_disabled(
                                ui.add_enabled(
                                    self.busy_label.is_none(),
                                    styled_btn(
                                        "后续：紧缩 docker_data.vhdx",
                                        ACCENT_AMBER_BG,
                                        ACCENT_AMBER,
                                        ACCENT_AMBER_TEXT,
                                    ),
                                ),
                                "后续步骤：紧缩 docker_data.vhdx",
                                "Docker 内执行 prune 后虚拟磁盘文件不会自动缩小；点此直接选中 docker_data.vhdx 并进入「VHDX 按需 UAC 紧缩」预检，把虚拟盘内部空闲空间真正还给宿主机。",
                                "先在终端完成上方 Docker 清理命令，再点此按钮进入预检执行 VHDX 紧缩（会短暂关闭 WSL 并弹一次 UAC 提权）。",
                                "当前有后台任务正在执行，请等待完成后再进入预检。",
                            )
                            .clicked()
                            {
                                trigger_docker_vhdx = Some(vhdx_node);
                            }
                        }

                        if show_enable_sparse {
                            if btn_tip(
                                ui.add(styled_btn(
                                    "开启 WSL sparseVhd=true",
                                    ACCENT_EMERALD_BG,
                                    ACCENT_EMERALD,
                                    ACCENT_EMERALD_TEXT,
                                )),
                                "一键开启 WSL sparseVhd=true",
                                "自动在用户目录 .wslconfig 写入 sparseVhd=true（保留其他已有配置），让 WSL2 / Docker 虚拟磁盘今后删文件时自动稀疏回收宿主机空间。",
                                "点击立即写入配置；生效需在终端运行一次 wsl --shutdown 重启 WSL。",
                            )
                            .clicked()
                            {
                                trigger_enable_sparse = true;
                            }
                        }

                        if show_archive_sync {
                            if btn_tip_disabled(
                                ui.add_enabled(
                                    self.busy_label.is_none(),
                                    styled_btn(
                                        "增量同步归档",
                                        BG_CONTROL,
                                        BORDER_CONTROL,
                                        TEXT_PRIMARY,
                                    ),
                                ),
                                "增量同步 AI 会话归档",
                                "增量抓取本机各 AI 客户端的历史对话并写入本地 Zstd FTS5 归档库，便于清理/压缩 C1 客户端前先做好永久对话备份。",
                                "点击立即在后台增量同步对话，完成后可在左侧「会话归档与检索」中离线检索或导出 Markdown。",
                                "当前有后台任务正在执行，请等待完成后再点击同步。",
                            )
                            .clicked()
                            {
                                trigger_archive_sync = true;
                            }
                        }
                    });
                }
            });

        if let Some(cmd) = copy_cmd {
            ctx.copy_text(cmd.clone());
            self.set_simple_toast(format!("已复制命令到剪贴板：{cmd}"), ACCENT_EMERALD_TEXT);
        }
        if copy_path_clicked {
            ctx.copy_text(state.node.path.clone());
            self.set_simple_toast(
                format!("已复制路径：{}", state.node.path),
                ACCENT_EMERALD_TEXT,
            );
        }
        if copy_md_clicked {
            let md = playbook.render_markdown(&state.node, state.action);
            ctx.copy_text(md);
            self.set_simple_toast(
                format!("已复制「{}」的完整实施步骤 (Markdown)", state.node.name),
                ACCENT_EMERALD_TEXT,
            );
        }
        if let Some(target_path) = open_explorer_path {
            self.open_path_in_explorer(&target_path);
        }
        if trigger_enable_sparse {
            let (_, cfg_path) = is_wsl_sparse_vhd_enabled();
            let res = enable_wsl_sparse_vhd();
            let audit = AuditStore::new(self.config.history_db_path());
            let rep = audit.record_wsl_sparse_enable("config_change", &cfg_path, &res);
            self.refresh_history_and_trash();
            match res {
                Ok(msg) => {
                    self.set_op_toast(msg, ACCENT_EMERALD_TEXT, Some(rep.operation_id), None)
                }
                Err(e) => self.set_op_toast(e, ACCENT_ROSE_TEXT, Some(rep.operation_id), None),
            }
        }
        if trigger_archive_sync {
            self.start_archive_sync(ctx);
        }
        if close_clicked {
            self.action_guide_modal = None;
        } else if trigger_exec_self {
            self.action_guide_modal = None;
            self.node_action_overrides
                .insert(state.node.id.clone(), state.action);
            self.selected_nodes
                .insert(state.node.id.clone(), (state.node, state.action));
            self.start_preflight_selected(ctx);
        } else if let Some(vhdx_node) = trigger_docker_vhdx {
            self.action_guide_modal = None;
            let act = GovernanceAction::VhdxCompactElevated;
            self.node_action_overrides.insert(vhdx_node.id.clone(), act);
            self.selected_nodes
                .insert(vhdx_node.id.clone(), (vhdx_node, act));
            self.start_preflight_selected(ctx);
        }
    }
}
