use crate::foundation::action_guide::build_action_playbook;
use crate::foundation::audit_store::AuditStore;
use crate::foundation::guard::orphan_reaper::terminate_verified_orphan;
use crate::foundation::platform_fs::format_bytes;
use crate::foundation::types::{GovernanceAction, GovernanceNode, LockEvidence, RestoreCostTier};
use crate::gui::theme_icons::*;
use crate::gui::tooltips::*;
use crate::gui::DiskWardenApp;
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
    pub space_preview: String,
}

impl DiskWardenApp {
    pub fn render_preflight_modal(&mut self, ctx: &egui::Context) {
        let Some(mut modal) = self.preflight_modal.clone() else {
            return;
        };

        // 按 Esc 快速关闭（若正在确认结束孤儿进程则先取消二次确认）
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            if modal.confirming_orphan.is_some() {
                modal.confirming_orphan = None;
                self.preflight_modal = Some(modal);
            } else {
                self.preflight_modal = None;
            }
            return;
        }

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
        let mut orphan_reap_exec: Option<(u32, String, String)> = None;
        let mut copy_cmd: Option<String> = None;
        let mut open_guide_for: Option<(GovernanceNode, GovernanceAction)> = None;
        let mut open_explorer_path: Option<String> = None;

        let all_manual_only = !modal.items.is_empty()
            && modal
                .items
                .iter()
                .all(|it| it.action == GovernanceAction::ManualOnly);
        let any_manual_only = modal
            .items
            .iter()
            .any(|it| it.action == GovernanceAction::ManualOnly);

        egui::Window::new("五维路径风控预检 · SafetyGuard Pre-flight")
            .title_bar(false)
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(true)
            .default_width(780.0)
            .min_width(600.0)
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
                // 0. 顶栏：左侧标题，右上角放置非内容操作（重新检测锁 / 关闭）
                if modal_header_bar(ui, "五维路径风控预检 · SafetyGuard Pre-flight", |ui| {
                    if btn_tip_disabled(
                        ui.add_enabled(
                            self.busy_label.is_none(),
                            styled_btn("重新检测锁", BG_CONTROL, BORDER_CONTROL, TEXT_PRIMARY),
                        ),
                        "重新实时检测路径风控锁",
                        "重新采集本批所有路径的进程占用、Windows RestartManager 句柄锁、Docker 挂载、Git 脏状态与租约状态，刷新阻断状态。",
                        "当你手动关闭了占用程序、停止了容器或提交了未提交代码后，点击此处刷新检测；阻断解除即可执行。",
                        "当前有后台任务正在执行，请等待完成后再重新检测。",
                    )
                    .clicked()
                    {
                        recheck_clicked = true;
                    }
                }) {
                    close_clicked = true;
                }

                ui.horizontal_wrapped(|ui| {
                    if modal.has_hard_blocker {
                        draw_pill(ui, "存在硬性风控阻断", ACCENT_ROSE_BG, ACCENT_ROSE_TEXT);
                    } else {
                        draw_pill(ui, "风控预检通过", ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT);
                    }
                    ui.label(
                        RichText::new(format!(
                            "已选 {} 项 · 预计释放已知小计 {}",
                            modal.items.len(),
                            format_bytes(modal.total_reclaim_est)
                        ))
                        .color(TEXT_PRIMARY)
                        .size(13.0)
                        .strong(),
                    );
                });

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(8.0);

                let body_max_h = (screen.height() - 300.0).clamp(220.0, 420.0);
                ScrollArea::vertical()
                    .id_salt("v3_preflight_scroll")
                    .max_height(body_max_h)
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
                                            RichText::new(&item.space_preview)
                                            .color(ACCENT_CYAN_TEXT)
                                            .size(12.0),
                                        );
                                    });
                                    if path_link_label(ui, &item.node.path, 11.0, false, false) {
                                        open_explorer_path = Some(item.node.path.clone());
                                    }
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
                                                                if btn_tip(
                                                                    ui.add(styled_btn(
                                                                        &format!("确认结束孤儿 PID {pid}?"),
                                                                        ACCENT_ROSE,
                                                                        ACCENT_ROSE_TEXT,
                                                                        Color32::WHITE,
                                                                    )),
                                                                    format!("确认终止僵尸孤儿进程 PID {pid}"),
                                                                    format!(
                                                                        "立即向已校验的僵尸孤儿进程 {pname} (PID {pid}) 发送终止指令以释放文件句柄锁，并自动重新执行一次风控锁预检。"
                                                                    ),
                                                                    "核对下方详情与命令行确认不再需要该进程后点击；如不确定请点右侧「取消」。",
                                                                )
                                                                .clicked()
                                                                {
                                                                    orphan_reap_exec = Some((
                                                                        pid,
                                                                        pname.clone(),
                                                                        item.node.path.clone(),
                                                                    ));
                                                                }
                                                                if btn_tip(
                                                                    ui.add(styled_btn(
                                                                        "取消",
                                                                        BG_CONTROL,
                                                                        BORDER_CONTROL,
                                                                        TEXT_SECONDARY,
                                                                    )),
                                                                    "取消终止孤儿进程",
                                                                    "放弃结束该进程，保持进程原有运行状态不变。",
                                                                    "点击收起二次确认按钮（或按 Esc 键取消）。",
                                                                )
                                                                .clicked()
                                                                {
                                                                    modal.confirming_orphan = None;
                                                                }
                                                            } else if btn_tip(
                                                                ui.add(styled_btn(
                                                                    "结束僵尸孤儿进程并解锁",
                                                                    ACCENT_AMBER_BG,
                                                                    ACCENT_AMBER,
                                                                    ACCENT_AMBER_TEXT,
                                                                )),
                                                                "手动解锁僵尸孤儿进程（需二次确认）",
                                                                format!(
                                                                    "针对父进程已退出且确认锁住目标路径的僵尸孤儿进程 {pname} (PID {pid}) 发起人工解锁；DiskWarden 绝不会自动杀进程。"
                                                                ),
                                                                "点击后将展开「确认结束孤儿 PID / 取消」二次确认按钮，再次确认才会真正终止。",
                                                            )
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
                                                    ui.horizontal_wrapped(|ui| {
                                                        ui.spacing_mut().item_spacing.x = 4.0;
                                                        ui.label(
                                                            RichText::new("引用代码行")
                                                                .color(ACCENT_AMBER_TEXT)
                                                                .size(10.5),
                                                        );
                                                        if path_link_label(ui, rf, 10.5, false, true)
                                                        {
                                                            open_explorer_path = Some(rf.clone());
                                                        }
                                                        ui.label(
                                                            RichText::new(format!(":{rl}  ->  {sn}"))
                                                                .color(ACCENT_AMBER_TEXT)
                                                                .size(10.5),
                                                        );
                                                    });
                                                }
                                            });
                                    }

                                    // 对于手动项 (ManualOnly)、L2 项或存在实时活锁的项，内联展示建议实施步骤摘要与可复制命令
                                    if item.action == GovernanceAction::ManualOnly
                                        || item.node.effective_tier == RestoreCostTier::L2
                                        || item.live_locks.iter().any(|l| l.is_hard_blocker)
                                    {
                                        let mut guide_node = item.node.clone();
                                        guide_node.lock_evidence = item.live_locks.clone();
                                        let playbook =
                                            build_action_playbook(&guide_node, item.action);
                                        ui.add_space(5.0);
                                        Frame::new()
                                            .fill(BG_INPUT)
                                            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                            .corner_radius(CornerRadius::same(6))
                                            .inner_margin(Margin::symmetric(8, 6))
                                            .show(ui, |ui| {
                                                ui.set_width(ui.available_width());
                                                ui.horizontal(|ui| {
                                                    ui.label(
                                                        RichText::new("建议实施步骤")
                                                            .color(ACCENT_AMBER_TEXT)
                                                            .size(11.2)
                                                            .strong(),
                                                    );
                                                    ui.with_layout(
                                                        Layout::right_to_left(Align::Center),
                                                        |ui| {
                                                            if btn_tip(
                                                                ui.add(styled_btn(
                                                                    "查看完整步骤指南",
                                                                    ACCENT_AMBER_BG,
                                                                    ACCENT_AMBER,
                                                                    ACCENT_AMBER_TEXT,
                                                                )),
                                                                "打开完整实施步骤指南",
                                                                "关闭当前预检弹窗并打开该资产的完整「建议实施步骤」窗口，查看详细原理解释、注意事项与全部可复制命令。",
                                                                "需要进一步了解手动清理命令或解锁流程时点击查看。",
                                                            )
                                                            .clicked()
                                                            {
                                                                open_guide_for = Some((
                                                                    guide_node.clone(),
                                                                    item.action,
                                                                ));
                                                            }
                                                        },
                                                    );
                                                });
                                                ui.add_space(3.0);
                                                for step in &playbook.steps {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(format!(
                                                                "{}. {}",
                                                                step.step_number, step.title
                                                            ))
                                                            .color(TEXT_PRIMARY)
                                                            .size(11.0),
                                                        )
                                                        .wrap(),
                                                    );
                                                    for cmd in &step.commands {
                                                        ui.horizontal_wrapped(|ui| {
                                                            ui.spacing_mut().item_spacing.x = 6.0;
                                                            ui.add(
                                                                egui::Label::new(
                                                                    RichText::new(format!(
                                                                        "  $ {cmd}"
                                                                    ))
                                                                    .monospace()
                                                                    .color(ACCENT_CYAN_TEXT)
                                                                    .size(10.5),
                                                                )
                                                                .selectable(true)
                                                                .wrap(),
                                                            );
                                                            if btn_tip(
                                                                ui.add(
                                                                    egui::Button::new(
                                                                        RichText::new("复制")
                                                                            .color(ACCENT_BLUE_TEXT)
                                                                            .size(10.0),
                                                                    )
                                                                    .fill(ACCENT_BLUE_BG)
                                                                    .stroke(Stroke::new(
                                                                        1.0,
                                                                        ACCENT_BLUE,
                                                                    ))
                                                                    .corner_radius(
                                                                        CornerRadius::same(4),
                                                                    ),
                                                                ),
                                                                "复制该条建议命令",
                                                                "将左侧终端命令原样复制到剪贴板，不会自动执行。",
                                                                "点击复制后粘贴到 PowerShell 或终端手动运行。",
                                                            )
                                                            .clicked()
                                                            {
                                                                copy_cmd = Some(cmd.clone());
                                                            }
                                                        });
                                                    }
                                                }
                                            });
                                    }
                                });
                            ui.add_space(6.0);
                        }
                    });

                let has_cursor_kv_prune = modal
                    .items
                    .iter()
                    .any(|it| it.action == GovernanceAction::CursorKvPruneRebuild);
                let has_grok_migrated_delete = modal.items.iter().any(|it| {
                    it.node.id == "r1:cursor:grok_migrated_sessions"
                        && matches!(
                            it.action,
                            GovernanceAction::SameVolumeTrash
                                | GovernanceAction::FastPurge
                                | GovernanceAction::SafeQuarantine
                        )
                });
                let has_lzx_compress = modal
                    .items
                    .iter()
                    .any(|it| it.action == GovernanceAction::NtfsLzxCompress);

                if has_cursor_kv_prune {
                    ui.add_space(8.0);
                    Frame::new()
                        .fill(ACCENT_AMBER_BG)
                        .stroke(Stroke::new(1.0, ACCENT_AMBER))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(
                                        "⚠️ 界面可见性告警（Cursor state.vscdb 瘦身）：执行后在 Cursor 传统 IDE 侧边栏将看不到旧对话（提示 \"Chat could not be loaded\"），请先确认需要的历史已在 Cursor Agent Window 中可读。原库会单独备份，若当前库已有新写入，恢复将中止并保留双方。",
                                    )
                                    .color(ACCENT_AMBER_TEXT)
                                    .size(11.5)
                                    .strong(),
                                )
                                .wrap(),
                            );
                        });
                }

                if has_grok_migrated_delete {
                    ui.add_space(8.0);
                    Frame::new()
                        .fill(ACCENT_AMBER_BG)
                        .stroke(Stroke::new(1.0, ACCENT_AMBER))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(
                                        "⚠️ 唯一副本告警（~/.grok 迁移会话）：本目录直接支撑 Cursor Agent Window 展示历史对话；若你已对 state.vscdb 执行过瘦身，清理此项后 Agent Window 中超 7 天的旧对话也将一并消失！如需省空间同时保留对话，建议改用「NTFS LZX 高压冷压缩 (可逆)」。",
                                    )
                                    .color(ACCENT_AMBER_TEXT)
                                    .size(11.5)
                                    .strong(),
                                )
                                .wrap(),
                            );
                        });
                }

                if has_lzx_compress {
                    ui.add_space(8.0);
                    Frame::new()
                        .fill(ACCENT_BLUE_BG)
                        .stroke(Stroke::new(1.0, ACCENT_BLUE))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(
                                        "ℹ NTFS LZX 高压冷压缩（无损可逆）：对冷会话/历史大文件执行 Windows WOF LZX 压缩（约 4~5 倍压缩率），对近期活跃文件自动使用写入友好的常规压缩并跳过 WAL/SHM。Cursor Agent Window 等客户端直接透明读取、零内容丢失，随时可一键解压还原。",
                                    )
                                    .color(ACCENT_BLUE_TEXT)
                                    .size(11.5),
                                )
                                .wrap(),
                            );
                        });
                }

                if modal.has_vhdx_uac {
                    ui.add_space(8.0);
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
                }

                if modal.has_irreversible {
                    ui.add_space(6.0);
                    btn_tip(
                        sleek_checkbox(
                            ui,
                            &mut modal.confirm_irreversible,
                            "我已知晓包含不可逆直删或紧缩动作，且已核对上方风控与保留规则",
                        ),
                        "不可逆操作二次确认",
                        "本次预检包含极速直删、保留最新 N 项裁剪或 VHDX 紧缩等无法直接从暂存备份站还原的动作，必须显式勾选以防止误操作。",
                        "核对上方全部目标路径与自动保留交付物规则无误后，勾选此框即可解锁右下角「确认执行治理」按钮。",
                    );
                }

                if any_manual_only && !all_manual_only {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("提示：列表中包含「仅诊断 / 保护」手动项，点击执行时将自动跳过，请按上方建议步骤手动操作。")
                            .color(ACCENT_AMBER_TEXT)
                            .size(11.0),
                    );
                }

                modal_footer_bar(ui, |ui| {
                    let can_exec = !modal.has_hard_blocker
                        && !all_manual_only
                        && (!modal.has_irreversible || modal.confirm_irreversible)
                        && self.busy_label.is_none();
                    let exec_btn = styled_btn(
                        if modal.has_hard_blocker {
                            "存在阻断锁，请先解锁"
                        } else if all_manual_only {
                            "均为手动项（请按建议步骤操作）"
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
                    let exec_disabled_reason = if modal.has_hard_blocker {
                        "存在红色硬性风控阻断锁（如运行中进程或 Docker 挂载），请先关闭对应程序/解锁僵尸孤儿进程，然后点右上角「重新检测锁」。"
                    } else if all_manual_only {
                        "本批条目全部为「仅诊断 / 保护」手动项，不支持自动执行，请按上方建议步骤手动操作。"
                    } else if modal.has_irreversible && !modal.confirm_irreversible {
                        "包含不可逆直删或紧缩动作，请先勾选上方「我已知晓包含不可逆直删或紧缩动作...」确认框后再点击执行。"
                    } else {
                        "当前有后台任务正在执行，请等待完成后再点击执行。"
                    };
                    if btn_tip_disabled(
                        ui.add_enabled(can_exec, exec_btn),
                        "确认执行本批磁盘治理",
                        "按预检清单中每项所选策略正式执行空间治理（自动跳过「仅诊断 / 保护」项），写入持久化操作审计并在完成后自动重新扫描刷新空间。",
                        "确认全部条目无阻断锁后点击执行；同盘暂存可在「暂存备份站」核验后还原，跨盘隔离、NTFS 压缩和 Junction 可在「操作审计日志」一键撤销还原。",
                        exec_disabled_reason,
                    )
                    .clicked()
                    {
                        run_exec = true;
                    }
                    let dry_disabled_reason = if all_manual_only {
                        "当前批次全部为「仅诊断 / 保护」手动项，无需自动演练，请按上方建议步骤手动操作。"
                    } else {
                        "当前有后台任务正在执行，请等待完成后再执行演练。"
                    };
                    if btn_tip_disabled(
                        ui.add_enabled(
                            !all_manual_only && self.busy_label.is_none(),
                            styled_btn("Dry-Run 演练", BG_CONTROL, BORDER_CONTROL, TEXT_PRIMARY),
                        ),
                        "Dry-Run 模拟演练",
                        "完整走一遍当前批次的治理检查与空间测算并生成演练审计记录，不删除、移动或压缩所选目标。",
                        "正式执行批量或大体积清理前建议先点此演练一次；演练结果会保存在「操作审计日志」并标注 Dry-Run。",
                        dry_disabled_reason,
                    )
                    .clicked()
                    {
                        run_dry = true;
                    }
                });
            });

        if let Some(cmd) = copy_cmd {
            ctx.copy_text(cmd.clone());
            self.set_simple_toast(format!("已复制命令到剪贴板：{cmd}"), ACCENT_EMERALD_TEXT);
        }
        if let Some(target_path) = open_explorer_path {
            self.open_path_in_explorer(&target_path);
        }

        if let Some((guide_node, guide_action)) = open_guide_for {
            self.preflight_modal = None;
            self.open_action_guide(guide_node, guide_action);
        } else if close_clicked {
            self.preflight_modal = None;
        } else if let Some((pid, pname, tpath)) = orphan_reap_exec {
            let res = terminate_verified_orphan(pid, Path::new(&tpath));
            let audit = AuditStore::new(self.config.history_db_path());
            let rep = audit.record_orphan_reap("orphan_reap", pid, &pname, &tpath, &res);
            self.refresh_history_and_trash();
            match res {
                Ok(msg) => {
                    self.set_op_toast(msg, ACCENT_EMERALD_TEXT, Some(rep.operation_id), None);
                }
                Err(e) => {
                    self.set_op_toast(e, ACCENT_ROSE_TEXT, Some(rep.operation_id), None);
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
