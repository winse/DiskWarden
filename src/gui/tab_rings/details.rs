//! 展开的节点详情、文件清单与路径操作。
use super::{collect_cleanable_children_of_sandbox, is_quick_select_active, toggle_quick_select};
use crate::domains::agent_sprawl::sandbox_caches::{
    sandbox_cache_stats, META_SANDBOX_CACHE, META_SANDBOX_CACHE_COUNT,
    META_SANDBOX_CACHE_DISK_BYTES, META_SANDBOX_CACHE_RECLAIMABLE_BYTES, META_SANDBOX_NAME,
    META_SANDBOX_ROOT, META_SANDBOX_WHOLE_RECLAIMABLE_BYTES,
};
use crate::foundation::platform_fs::{format_bytes, is_system_path, system_path_exists_cached};
use crate::foundation::types::{GovernanceAction, GovernanceNode, RingKind};
use crate::gui::theme_icons::*;
use crate::gui::tooltips::*;
use crate::gui::DiskWardenApp;
use eframe::egui::{
    self, Color32, CornerRadius, Frame, Margin, Pos2, Rect, RichText, Stroke, Vec2,
};

fn detail_kv(ui: &mut egui::Ui, key: &str, value: &str, value_color: Color32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        ui.label(RichText::new(format!("{key}:")).color(TEXT_MUTED).size(10.5));
        ui.label(
            RichText::new(value)
                .color(value_color)
                .size(10.5)
                .strong(),
        );
    });
}

impl DiskWardenApp {
    pub(super) fn render_node_detail_panel(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        node: &GovernanceNode,
        depth: usize,
        cur_action: GovernanceAction,
    ) {
        let mut open_explorer_path: Option<String> = None;
        let mut copy_toast: Option<(String, String)> = None;
        let mut open_guide = false;
        let mut toggle_list_key: Option<String> = None;
        let mut toggle_sandbox_caches = false;

        let is_sandbox_with_caches =
            node.ring == RingKind::AgentSprawl && !node.children.is_empty();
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

        let panel_bg = if depth == 0 { BG_ROW_FILE } else { BG_INPUT };
        let left_margin = (34usize + depth.saturating_mul(16)).min(96) as i8;
        let accent = ring_color(node.ring);

        let frame_resp = Frame::new()
            .fill(panel_bg)
            .inner_margin(Margin {
                left: left_margin,
                right: 16,
                top: 9,
                bottom: 10,
            })
            .show(ui, |ui| {
                let content_w = ui.available_width().max(320.0);
                ui.set_width(content_w);
                ui.spacing_mut().item_spacing.y = 5.0;

                // 1. 完整路径（点击路径直接用 Explorer 定位）+ 复制 / 步骤按钮
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if is_system_path(&node.path) {
                        if system_path_exists_cached(&node.path) {
                            draw_pill(ui, "系统路径", ACCENT_BLUE_BG, ACCENT_BLUE_TEXT);
                        } else {
                            draw_pill(ui, "路径已不存在", BG_CONTROL, TEXT_MUTED);
                        }
                    } else {
                        draw_pill(ui, "虚拟标识", BG_CONTROL, TEXT_MUTED);
                    }

                    if path_link_label(ui, &node.path, 11.0, false, true) {
                        open_explorer_path = Some(node.path.clone());
                    }

                    ui.scope(|ui| {
                        ui.spacing_mut().button_padding = Vec2::new(7.0, 2.0);
                        if btn_tip(
                            ui.add(compact_btn(
                                "复制路径",
                                BG_CONTROL,
                                BORDER_CONTROL,
                                TEXT_SECONDARY,
                            )),
                            "复制完整路径",
                            "将该资产的完整系统路径或虚拟标识复制到剪贴板，便于粘贴到终端、脚本或资源管理器地址栏。",
                            "点击一键复制，底部通知栏会确认复制成功。",
                        )
                        .clicked()
                        {
                            copy_toast = Some((
                                node.path.clone(),
                                format!("已复制路径：{}", node.path),
                            ));
                        }
                        if btn_tip(
                            ui.add(compact_btn(
                                "建议实施步骤",
                                BG_CONTROL,
                                BORDER_CONTROL,
                                TEXT_PRIMARY,
                            )),
                            "打开建议实施步骤指南",
                            format!(
                                "弹出该资产在「{}」策略下的分步操作指南，展示风险说明、解锁方法及可复制终端命令。",
                                cur_action.label()
                            ),
                            "点击打开步骤弹窗；可导出 Markdown 指南或直接从弹窗底部进入五维风控预检。",
                        )
                        .clicked()
                        {
                            open_guide = true;
                        }
                        if is_sandbox_with_caches && sb_cleanable_cnt > 0 {
                            let (c_fill, c_border, c_fg, c_lbl) = if sb_caches_all_selected {
                                (
                                    SOLID_CYAN,
                                    ACCENT_CYAN_TEXT,
                                    Color32::WHITE,
                                    format!("已选内部构建缓存 ({sb_cleanable_cnt} 项) ✓"),
                                )
                            } else {
                                (
                                    ACCENT_CYAN_BG,
                                    ACCENT_CYAN,
                                    ACCENT_CYAN_TEXT,
                                    format!(
                                        "仅选内部构建缓存 ({sb_cleanable_cnt} 项 · {})",
                                        format_bytes(sb_cache_rec)
                                    ),
                                )
                            };
                            if btn_tip(
                                ui.add(compact_btn(&c_lbl, c_fill, c_border, c_fg)),
                                if sb_caches_all_selected {
                                    "取消勾选本沙盒全部内部构建缓存"
                                } else {
                                    "仅勾选本沙盒内部构建缓存（不删沙盒）"
                                },
                                format!(
                                    "批量勾选下方列出的 {sb_cleanable_cnt} 处无锁可清理构建缓存（预计释放 {}），完整保留沙盒源码、脚本与交付物，并自动取消该整沙盒勾选。",
                                    format_bytes(sb_cache_rec)
                                ),
                                "只想给沙盒瘦身而不删沙盒时点击；若想删整个沙盒请直接勾选沙盒主行复选框。",
                            )
                            .clicked()
                            {
                                toggle_sandbox_caches = true;
                            }
                        }
                    });
                });

                // 2. 核心属性指标带
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    ui.spacing_mut().item_spacing.y = 3.0;
                    detail_kv(ui, "所属环", node.ring.short_label(), accent);
                    detail_kv(ui, "规则来源", &node.provider_id, TEXT_PRIMARY);
                    detail_kv(ui, "物理占用", &format_bytes(node.disk_bytes), TEXT_PRIMARY);
                    if node.logical_bytes > 0 && node.logical_bytes != node.disk_bytes {
                        detail_kv(
                            ui,
                            "逻辑大小",
                            &format_bytes(node.logical_bytes),
                            TEXT_SECONDARY,
                        );
                    }
                    if node.reclaimable_bytes > 0 {
                        detail_kv(
                            ui,
                            "预计可回收",
                            &format_bytes(node.reclaimable_bytes),
                            ACCENT_EMERALD_TEXT,
                        );
                    }
                    if node.file_count > 0 {
                        detail_kv(
                            ui,
                            "文件/条目",
                            &node.file_count.to_string(),
                            TEXT_PRIMARY,
                        );
                    }
                    if node.cluster_waste_bytes > 0 {
                        detail_kv(
                            ui,
                            "NTFS 簇损耗",
                            &format_bytes(node.cluster_waste_bytes),
                            ACCENT_AMBER_TEXT,
                        );
                    }
                    if node.ntfs_compressed {
                        detail_kv(ui, "NTFS 压缩", "已启用", ACCENT_BLUE_TEXT);
                    }
                    if node.deep_latest_mtime > 0.0 {
                        detail_kv(
                            ui,
                            "末次改动",
                            &format_unix_mtime(node.deep_latest_mtime),
                            TEXT_SECONDARY,
                        );
                    }
                    if node.initial_tier != node.effective_tier {
                        detail_kv(
                            ui,
                            "恢复等级",
                            &format!(
                                "{} -> {} (风控提级)",
                                node.initial_tier.code(),
                                node.effective_tier.label()
                            ),
                            ACCENT_AMBER_TEXT,
                        );
                    } else {
                        detail_kv(
                            ui,
                            "恢复等级",
                            node.effective_tier.label(),
                            tier_badge_style(node.effective_tier).1,
                        );
                    }
                    let act_text = if cur_action != node.recommended_action {
                        format!(
                            "{} (推荐: {})",
                            cur_action.label(),
                            node.recommended_action.label()
                        )
                    } else {
                        cur_action.label().to_string()
                    };
                    detail_kv(ui, "当前策略", &act_text, action_badge_style(cur_action).1);
                    if let Some(keep_n) = node.retain_keep_n {
                        detail_kv(
                            ui,
                            "保留规则",
                            &format!("保留最新 {keep_n} 项"),
                            ACCENT_CYAN_TEXT,
                        );
                    }
                    if node.min_age_hours > 0 {
                        detail_kv(
                            ui,
                            "冷却阈值",
                            &format!("≥ {} 小时", node.min_age_hours),
                            TEXT_SECONDARY,
                        );
                    }
                    if node.clear_children_only {
                        detail_kv(
                            ui,
                            "清理方式",
                            "仅清空目录内容（保留空目录）",
                            TEXT_SECONDARY,
                        );
                    }
                    if !node.keep_file_globs.is_empty() {
                        detail_kv(
                            ui,
                            "强制保留交付物",
                            &node.keep_file_globs.join(", "),
                            ACCENT_EMERALD_TEXT,
                        );
                    }
                    if !node.children.is_empty() {
                        if is_sandbox_with_caches {
                            detail_kv(
                                ui,
                                "内部构建缓存",
                                &format!(
                                    "{sb_cache_cnt} 处（共 {} · 可省 {}，下方已列出）",
                                    format_bytes(sb_cache_disk),
                                    format_bytes(sb_cache_rec)
                                ),
                                ACCENT_CYAN_TEXT,
                            );
                            detail_kv(
                                ui,
                                "整沙盒清理",
                                &if sb_whole_rec > 0 {
                                    format!("可整目录回收 {}", format_bytes(sb_whole_rec))
                                } else {
                                    "当前受保护/非冷态（建议仅清内部缓存）".into()
                                },
                                if sb_whole_rec > 0 {
                                    ACCENT_EMERALD_TEXT
                                } else {
                                    TEXT_MUTED
                                },
                            );
                        } else {
                            detail_kv(
                                ui,
                                "子资产",
                                &format!("{} 项（下方已列出）", node.children.len()),
                                ACCENT_BLUE_TEXT,
                            );
                        }
                    }
                });

                // 3. 完整诊断说明（不截断）
                if !node.notes.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        ui.label(
                            RichText::new("完整诊断:")
                                .color(TEXT_MUTED)
                                .size(11.0)
                                .strong(),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(&node.notes)
                                    .color(TEXT_PRIMARY)
                                    .size(11.0),
                            )
                            .selectable(true)
                            .wrap(),
                        );
                    });
                }

                // 4. 全部诊断警告 / 提示
                if !node.warnings.is_empty() {
                    for warn in &node.warnings {
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("• 风险/提示：{warn}"))
                                    .color(ACCENT_AMBER_TEXT)
                                    .size(11.0),
                            )
                            .selectable(true)
                            .wrap(),
                        );
                    }
                }

                // 5. 风控锁与保护证据明细
                if !node.lock_evidence.is_empty() {
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new(format!(
                            "风控锁与保护证据（共 {} 条）",
                            node.lock_evidence.len()
                        ))
                        .color(ACCENT_ROSE_TEXT)
                        .size(11.2)
                        .strong(),
                    );
                    for lk in &node.lock_evidence {
                        let (bg, fg, tag) = if lk.is_hard_blocker {
                            (ACCENT_ROSE_BG, ACCENT_ROSE_TEXT, "硬性阻断")
                        } else {
                            (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT, "保护提示")
                        };
                        Frame::new()
                            .fill(bg)
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(8, 5))
                            .show(ui, |ui| {
                                ui.set_width((content_w - 16.0).max(260.0));
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    draw_pill(ui, tag, BG_INPUT, fg);
                                    ui.label(
                                        RichText::new(&lk.summary)
                                            .color(fg)
                                            .size(11.0)
                                            .strong(),
                                    );
                                    if let Some(pid) = lk.pid {
                                        let proc_txt = match (&lk.process_name, lk.parent_pid) {
                                            (Some(pn), Some(ppid)) => {
                                                format!("PID {pid} ({pn}, PPID {ppid})")
                                            }
                                            (Some(pn), None) => format!("PID {pid} ({pn})"),
                                            _ => format!("PID {pid}"),
                                        };
                                        ui.label(
                                            RichText::new(proc_txt)
                                                .monospace()
                                                .color(TEXT_SECONDARY)
                                                .size(10.3),
                                        );
                                    }
                                    if lk.is_orphan_reapable {
                                        draw_pill(
                                            ui,
                                            "僵尸孤儿可手动解锁",
                                            ACCENT_AMBER_BG,
                                            ACCENT_AMBER_TEXT,
                                        );
                                    }
                                    if let Some(cname) = &lk.container_name {
                                        ui.label(
                                            RichText::new(format!(
                                                "容器 {} ({})",
                                                cname,
                                                if lk.container_running {
                                                    "运行中"
                                                } else {
                                                    "已停止"
                                                }
                                            ))
                                            .color(TEXT_SECONDARY)
                                            .size(10.5),
                                        );
                                    }
                                });
                                if !lk.detail.is_empty() {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&lk.detail)
                                                .color(TEXT_SECONDARY)
                                                .size(10.8),
                                        )
                                        .selectable(true)
                                        .wrap(),
                                    );
                                }
                                if let Some(cmd) = &lk.command_line {
                                    if !cmd.is_empty() {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(format!("命令行: {cmd}"))
                                                    .monospace()
                                                    .color(TEXT_MUTED)
                                                    .size(10.2),
                                            )
                                            .selectable(true)
                                            .wrap(),
                                        );
                                    }
                                }
                                if let Some(rf) = &lk.ref_file {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 4.0;
                                        ui.label(
                                            RichText::new("引用文件:")
                                                .color(TEXT_MUTED)
                                                .size(10.3),
                                        );
                                        if path_link_label(ui, rf, 10.3, false, true) {
                                            open_explorer_path = Some(rf.clone());
                                        }
                                        if let Some(rl) = lk.ref_line {
                                            let sn = lk.ref_snippet.as_deref().unwrap_or("");
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(format!(":{rl} -> {sn}"))
                                                        .monospace()
                                                        .color(ACCENT_AMBER_TEXT)
                                                        .size(10.3),
                                                )
                                                .selectable(true)
                                                .wrap(),
                                            );
                                        }
                                    });
                                }
                            });
                    }
                }

                // 6. 扩展元数据（命令、关联系统路径、Docker Bind-Mount 等）
                if !node.metadata.is_empty() {
                    if let Some(cli) = node.metadata.get("docker_cli_hint") {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            ui.label(
                                RichText::new("参考命令:")
                                    .color(TEXT_MUTED)
                                    .size(10.8)
                                    .strong(),
                            );
                            Frame::new()
                                .fill(BG_INPUT)
                                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                .corner_radius(CornerRadius::same(4))
                                .inner_margin(Margin::symmetric(7, 2))
                                .show(ui, |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(cli)
                                                .monospace()
                                                .color(ACCENT_CYAN_TEXT)
                                                .size(10.8),
                                        )
                                        .selectable(true),
                                    );
                                });
                            ui.scope(|ui| {
                                ui.spacing_mut().button_padding = Vec2::new(6.0, 2.0);
                                if btn_tip(
                                    ui.add(compact_btn(
                                        "复制命令",
                                        ACCENT_BLUE_BG,
                                        ACCENT_BLUE,
                                        ACCENT_BLUE_TEXT,
                                    )),
                                    "复制参考命令",
                                    "将左侧参考 CLI 命令复制到系统剪贴板，不会自动在后台执行。",
                                    "点击复制后粘贴到 PowerShell 或终端中按需运行。",
                                )
                                .clicked()
                                {
                                    copy_toast = Some((
                                        cli.clone(),
                                        format!("已复制命令到剪贴板：{cli}"),
                                    ));
                                }
                            });
                        });
                    }

                    // 关联的系统路径（例如 所属沙盒 / Git 主仓 / 关联 docker_data.vhdx）
                    for (key, label) in [
                        (META_SANDBOX_ROOT, "所属 Agent 沙盒:"),
                        ("main_repo", "关联 Git 主仓:"),
                        ("docker_vhdx_path", "关联虚拟磁盘:"),
                    ] {
                        if let Some(val) = node.metadata.get(key) {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0;
                                ui.label(
                                    RichText::new(label)
                                        .color(TEXT_MUTED)
                                        .size(10.8)
                                        .strong(),
                                );
                                if path_link_label(ui, val, 10.8, false, true) {
                                    open_explorer_path = Some(val.clone());
                                }
                            });
                        }
                    }

                    // 其余标量元数据
                    let mut scalar_items: Vec<(String, String)> = Vec::new();
                    let known_order = [
                        ("docker_kind", "Docker 类别"),
                        ("docker_total_count", "总条目"),
                        ("docker_active_count", "活跃条目"),
                        ("docker_size_raw", "Docker 统计占用"),
                        ("docker_reclaimable_raw", "Docker 统计可回收"),
                        ("docker_running_mounts", "运行中 Bind-Mount"),
                        ("distro_name", "WSL 发行版"),
                        ("sparse_vhd_enabled", "WSL sparseVhd"),
                        ("internal_used_bytes", "虚拟盘内部已用"),
                        ("kept_count", "保留项数"),
                        ("evictable_count", "可裁剪项数"),
                    ];
                    for (k, lbl) in known_order {
                        if let Some(v) = node.metadata.get(k) {
                            let formatted = match k {
                                "sparse_vhd_enabled" => {
                                    if v == "true" {
                                        "已开启".into()
                                    } else {
                                        "未开启".into()
                                    }
                                }
                                "internal_used_bytes" => v
                                    .parse::<u64>()
                                    .map(format_bytes)
                                    .unwrap_or_else(|_| v.clone()),
                                _ => v.clone(),
                            };
                            scalar_items.push((lbl.to_string(), formatted));
                        }
                    }
                    let mut extra_keys: Vec<&String> = node
                        .metadata
                        .keys()
                        .filter(|k| {
                            !matches!(
                                k.as_str(),
                                "docker_cli_hint"
                                    | "docker_bind_mounts_json"
                                    | "docker_vhdx_path"
                                    | "main_repo"
                                    | "docker_kind"
                                    | "docker_total_count"
                                    | "docker_active_count"
                                    | "docker_size_raw"
                                    | "docker_reclaimable_raw"
                                    | "docker_running_mounts"
                                    | "distro_name"
                                    | "sparse_vhd_enabled"
                                    | "internal_used_bytes"
                                    | "kept_count"
                                    | "evictable_count"
                                    | META_SANDBOX_CACHE
                                    | META_SANDBOX_ROOT
                                    | META_SANDBOX_NAME
                                    | META_SANDBOX_CACHE_COUNT
                                    | META_SANDBOX_CACHE_DISK_BYTES
                                    | META_SANDBOX_CACHE_RECLAIMABLE_BYTES
                                    | META_SANDBOX_WHOLE_RECLAIMABLE_BYTES
                            )
                        })
                        .collect();
                    extra_keys.sort();
                    for k in extra_keys {
                        if let Some(v) = node.metadata.get(k) {
                            scalar_items.push((k.clone(), v.clone()));
                        }
                    }

                    if !scalar_items.is_empty() {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 12.0;
                            ui.spacing_mut().item_spacing.y = 2.0;
                            for (k, v) in scalar_items {
                                if is_system_path(&v) {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 4.0;
                                        ui.label(
                                            RichText::new(format!("{k}:"))
                                                .color(TEXT_MUTED)
                                                .size(10.5),
                                        );
                                        if path_link_label(ui, &v, 10.5, false, true) {
                                            open_explorer_path = Some(v.clone());
                                        }
                                    });
                                } else {
                                    detail_kv(ui, &k, &v, TEXT_SECONDARY);
                                }
                            }
                        });
                    }

                    // Docker 容器 Bind-Mount 宿主机路径列表（每条宿主机路径可直接点开 Explorer 定位）
                    if let Some(mounts_raw) = node.metadata.get("docker_bind_mounts_json") {
                        if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(mounts_raw)
                        {
                            if !arr.is_empty() {
                                let list_key = format!("mounts:{}", node.id);
                                let show_all = self.expanded_detail_lists.contains(&list_key);
                                let default_limit = 12usize;
                                let limit = if show_all { arr.len() } else { default_limit };

                                ui.add_space(2.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.label(
                                        RichText::new(format!(
                                            "受保护的容器 Bind-Mount 宿主机路径（共 {} 处，点击路径可定位打开）",
                                            arr.len()
                                        ))
                                        .color(ACCENT_AMBER_TEXT)
                                        .size(11.0)
                                        .strong(),
                                    );
                                    if arr.len() > default_limit {
                                        ui.scope(|ui| {
                                            ui.spacing_mut().button_padding = Vec2::new(6.0, 1.5);
                                            let lbl = if show_all {
                                                "收起列表".into()
                                            } else {
                                                format!("展开全部 {} 处", arr.len())
                                            };
                                            if btn_tip(
                                                ui.add(compact_btn(
                                                    &lbl,
                                                    BG_CONTROL,
                                                    BORDER_CONTROL,
                                                    TEXT_SECONDARY,
                                                )),
                                                if show_all {
                                                    "收起容器挂载列表"
                                                } else {
                                                    "展开全部容器挂载路径"
                                                },
                                                format!(
                                                    "切换展示全部 {} 处受 Docker 容器 Bind-Mount 保护的宿主机路径，方便排查占用来源。",
                                                    arr.len()
                                                ),
                                                "点击展开或收起列表；列表中每条蓝色宿主机路径均可直接点击在 Explorer 中定位。",
                                            )
                                            .clicked()
                                            {
                                                toggle_list_key = Some(list_key.clone());
                                            }
                                        });
                                    }
                                });

                                Frame::new()
                                    .fill(BG_INPUT)
                                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                    .corner_radius(CornerRadius::same(6))
                                    .inner_margin(Margin::symmetric(8, 6))
                                    .show(ui, |ui| {
                                        ui.set_width((content_w - 16.0).max(260.0));
                                        ui.spacing_mut().item_spacing.y = 3.0;
                                        for item in arr.iter().take(limit) {
                                            let cname = item
                                                .get("container")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("container");
                                            let state = item
                                                .get("state")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("unknown");
                                            let running = item
                                                .get("running")
                                                .and_then(|v| v.as_bool())
                                                .unwrap_or(false);
                                            let host = item
                                                .get("host")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("");
                                            let dest = item
                                                .get("dest")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("");

                                            ui.horizontal_wrapped(|ui| {
                                                ui.spacing_mut().item_spacing.x = 5.0;
                                                let (s_bg, s_fg, s_txt) = if running {
                                                    (
                                                        ACCENT_EMERALD_BG,
                                                        ACCENT_EMERALD_TEXT,
                                                        "运行中",
                                                    )
                                                } else {
                                                    (BG_CONTROL, TEXT_MUTED, state)
                                                };
                                                draw_pill(ui, s_txt, s_bg, s_fg);
                                                ui.label(
                                                    RichText::new(cname)
                                                        .color(TEXT_PRIMARY)
                                                        .size(10.5)
                                                        .strong(),
                                                );
                                                if path_link_label(ui, host, 10.5, false, true) {
                                                    open_explorer_path = Some(host.to_string());
                                                }
                                                if !dest.is_empty() {
                                                    ui.label(
                                                        RichText::new(format!("-> {dest}"))
                                                            .monospace()
                                                            .color(TEXT_MUTED)
                                                            .size(10.2),
                                                    );
                                                }
                                            });
                                        }
                                        if !show_all && arr.len() > default_limit {
                                            ui.label(
                                                RichText::new(format!(
                                                    "... 还有 {} 处挂载未展开",
                                                    arr.len() - default_limit
                                                ))
                                                .color(TEXT_MUTED)
                                                .size(10.3),
                                            );
                                        }
                                    });
                            }
                        }
                    }
                }

                // 7. 涉及成员路径明细（每条系统路径可直接点开 Explorer 定位）
                if !node.member_paths.is_empty() {
                    let list_key = format!("members:{}", node.id);
                    let show_all = self.expanded_detail_lists.contains(&list_key);
                    let default_limit = 15usize;
                    let limit = if show_all {
                        node.member_paths.len()
                    } else {
                        default_limit
                    };

                    ui.add_space(2.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.label(
                            RichText::new(format!(
                                "涉及成员路径明细（共 {} 项，点击路径可用 Explorer 定位）",
                                node.member_paths.len()
                            ))
                            .color(TEXT_SECONDARY)
                            .size(11.0)
                            .strong(),
                        );
                        if node.member_paths.len() > default_limit {
                            ui.scope(|ui| {
                                ui.spacing_mut().button_padding = Vec2::new(6.0, 1.5);
                                let lbl = if show_all {
                                    "收起列表".into()
                                } else {
                                    format!("展开全部 {} 项", node.member_paths.len())
                                };
                                if btn_tip(
                                    ui.add(compact_btn(
                                        &lbl,
                                        BG_CONTROL,
                                        BORDER_CONTROL,
                                        TEXT_SECONDARY,
                                    )),
                                    if show_all {
                                        "收起成员路径列表"
                                    } else {
                                        "展开全部成员路径"
                                    },
                                    format!(
                                        "切换展示该聚合资产包含的全部 {} 条实际文件或目录路径，便于清理前逐条核验。",
                                        node.member_paths.len()
                                    ),
                                    "点击展开或收起列表；点击列表中任意蓝色路径即可用 Explorer 定位查看。",
                                )
                                .clicked()
                                {
                                    toggle_list_key = Some(list_key.clone());
                                }
                            });
                        }
                    });

                    Frame::new()
                        .fill(BG_INPUT)
                        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            ui.set_width((content_w - 16.0).max(260.0));
                            ui.spacing_mut().item_spacing.y = 2.0;
                            for (idx, mp) in node.member_paths.iter().take(limit).enumerate() {
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    ui.label(
                                        RichText::new(format!("{}.", idx + 1))
                                            .monospace()
                                            .color(TEXT_MUTED)
                                            .size(10.2),
                                    );
                                    if path_link_label(ui, mp, 10.5, false, true) {
                                        open_explorer_path = Some(mp.clone());
                                    }
                                });
                            }
                            if !show_all && node.member_paths.len() > default_limit {
                                ui.label(
                                    RichText::new(format!(
                                        "... 以及其余 {} 项",
                                        node.member_paths.len() - default_limit
                                    ))
                                    .color(TEXT_MUTED)
                                    .size(10.3),
                                );
                            }
                        });
                }
            });

        // 左侧环色竖条 + 底部分割线
        let dr = frame_resp.response.rect;
        let bar_x = dr.left() + (left_margin as f32 - 12.0).max(8.0);
        ui.painter().rect_filled(
            Rect::from_min_max(
                Pos2::new(bar_x, dr.top() + 4.0),
                Pos2::new(bar_x + 2.5, dr.bottom() - 4.0),
            ),
            CornerRadius::same(2),
            Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 165),
        );
        ui.painter().line_segment(
            [Pos2::new(dr.left(), dr.bottom()), Pos2::new(dr.right(), dr.bottom())],
            Stroke::new(1.0, BORDER_SUBTLE),
        );

        if let Some(target_path) = open_explorer_path {
            self.open_path_in_explorer(&target_path);
        }
        if let Some((text, toast)) = copy_toast {
            ctx.copy_text(text);
            self.set_simple_toast(toast, ACCENT_EMERALD_TEXT);
        }
        if open_guide {
            self.open_action_guide(node.clone(), cur_action);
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
                        "已勾选「{}」内部 {} 处构建缓存（预计省 {}，完整保留沙盒本身）",
                        node.name,
                        cleanable.len(),
                        format_bytes(sb_cache_rec)
                    ),
                    ACCENT_CYAN_TEXT,
                );
            }
            ctx.request_repaint();
        }
        if let Some(k) = toggle_list_key {
            if self.expanded_detail_lists.contains(&k) {
                self.expanded_detail_lists.remove(&k);
            } else {
                self.expanded_detail_lists.insert(k);
            }
            ctx.request_repaint();
        }
    }
}
