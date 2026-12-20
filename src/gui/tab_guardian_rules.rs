use crate::agent_bridge::skill_exporter::{
    install_skills, list_skill_targets, render_mcp_json_snippet,
};
use crate::foundation::executor::vhdx_compact::{enable_wsl_sparse_vhd, is_wsl_sparse_vhd_enabled};
use crate::foundation::platform_fs::format_bytes;
use crate::foundation::types::CustomRuleSpec;
use crate::gui::theme_icons::*;
use crate::gui::AgentVaultApp;
use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Stroke,
};
use std::path::PathBuf;

impl AgentVaultApp {
    pub fn render_guardian_rules_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut run_guardian_dry = false;
        let mut run_guardian_live = false;
        let mut save_guardian = false;
        let mut save_rules = false;
        let mut export_rules = false;
        let mut install_skills_only = false;
        let mut install_skills_mcp = false;
        let mut toggle_wsl_sparse = false;

        ScrollArea::vertical().id_salt("guardian_rules_scroll").show(ui, |ui| {
            // ================================================================
            // 1. 纯绿色应用内定时与水位守护控制台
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
                            RichText::new("应用内纯绿色水位与定时守护引擎 (InAppGuardian)")
                                .size(14.5)
                                .color(TEXT_PRIMARY)
                                .strong(),
                        );
                        draw_pill(
                            ui,
                            "零注册表自启 · 零系统计划任务",
                            ACCENT_EMERALD_BG,
                            ACCENT_EMERALD_TEXT,
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add_enabled(
                                    self.busy_label.is_none(),
                                    styled_btn("立即守护巡检", ACCENT_BLUE, ACCENT_BLUE_TEXT, Color32::WHITE),
                                )
                                .clicked()
                            {
                                run_guardian_live = true;
                            }
                            if ui
                                .add_enabled(
                                    self.busy_label.is_none(),
                                    styled_btn("演练一次 (Dry-Run)", BG_CONTROL, BORDER_CONTROL, TEXT_PRIMARY),
                                )
                                .clicked()
                            {
                                run_guardian_dry = true;
                            }
                        });
                    });
                    ui.label(
                        RichText::new("严格执行恢复成本四级自治契约：仅在窗口运行/最小化期间自动直清 L0、同盘暂存 L1；L2/L3 永不自动动刀，且绝不自动杀任何进程。")
                            .color(TEXT_MUTED)
                            .size(11.5),
                    );
                    ui.add_space(8.0);

                    ui.horizontal_wrapped(|ui| {
                        sleek_checkbox(ui, &mut self.guardian_cfg.enabled, "启用应用内守护");
                        sleek_checkbox(ui, &mut self.guardian_cfg.auto_purge_l0, "自动直清 L0 零成本孤儿垃圾");
                        sleek_checkbox(ui, &mut self.guardian_cfg.auto_trash_l1, "自动将过期 L1 移入同盘 .agentvault-trash");
                    });
                    ui.add_space(6.0);

                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("关注水位(GB):").color(TEXT_SECONDARY).size(12.0));
                        ui.add(egui::DragValue::new(&mut self.guardian_cfg.warning_free_gb).range(5..=200));
                        ui.label(RichText::new("低水位触发(GB):").color(TEXT_SECONDARY).size(12.0));
                        ui.add(egui::DragValue::new(&mut self.guardian_cfg.critical_free_gb).range(2..=100));
                        ui.label(RichText::new("定时巡检(分钟):").color(TEXT_SECONDARY).size(12.0));
                        ui.add(egui::DragValue::new(&mut self.guardian_cfg.sweep_interval_minutes).range(15..=1440));
                        ui.label(RichText::new("暂存后悔期(小时):").color(TEXT_SECONDARY).size(12.0));
                        ui.add(egui::DragValue::new(&mut self.guardian_cfg.trash_retention_hours).range(1..=336));

                        if ui
                            .add(styled_btn("保存守护策略", ACCENT_EMERALD_BG, ACCENT_EMERALD, ACCENT_EMERALD_TEXT))
                            .clicked()
                        {
                            save_guardian = true;
                        }
                    });

                    if !self.guardian_runs.is_empty() {
                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(format!(
                                "近期守护审计日志（累计静默释放 {}）:",
                                format_bytes(self.guardian_total_freed)
                            ))
                            .color(TEXT_SECONDARY)
                            .size(12.0)
                            .strong(),
                        );
                        for r in self.guardian_runs.iter().take(4) {
                            ui.label(
                                RichText::new(format!(
                                    "  • {}  {}",
                                    &r.started_at[..r.started_at.len().min(19)],
                                    r.summary
                                ))
                                .color(TEXT_MUTED)
                                .size(11.0),
                            );
                        }
                    }
                });

            ui.add_space(10.0);

            // ================================================================
            // 2. 一键赋能本机 AI Agent (Disk Guardian Skill + stdio MCP + WSL sparseVhd)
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
                            RichText::new("AI-Native 双向协同桥 · 一键赋能本机 AI Agent")
                                .size(14.5)
                                .color(TEXT_PRIMARY)
                                .strong(),
                        );
                        draw_pill(ui, "Built-in stdio MCP Server", ACCENT_VIOLET_BG, ACCENT_VIOLET_TEXT);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(styled_btn(
                                    "一键安装 Skill + 配置 MCP",
                                    ACCENT_BLUE,
                                    ACCENT_BLUE_TEXT,
                                    Color32::WHITE,
                                ))
                                .clicked()
                            {
                                install_skills_mcp = true;
                            }
                            if ui
                                .add(styled_btn(
                                    "仅安装 Disk Guardian Skill",
                                    BG_CONTROL,
                                    BORDER_CONTROL,
                                    TEXT_PRIMARY,
                                ))
                                .clicked()
                            {
                                install_skills_only = true;
                            }
                        });
                    });
                    ui.label(
                        RichText::new("将 AgentVault 的 disk_guardian_status / register_scratch_lease / reclaim_completed_scratch / inspect_reclaimable_bloat 接入本机 AI 工具，让 AI 学会查水位、登记沙盒 TTL 与受控回收。")
                            .color(TEXT_MUTED)
                            .size(11.5),
                    );
                    ui.add_space(8.0);

                    ui.horizontal_wrapped(|ui| {
                        for t in &self.skill_targets {
                            Frame::new()
                                .fill(BG_ROW_SUB)
                                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(10, 6))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(&t.display_name)
                                                .color(TEXT_PRIMARY)
                                                .size(12.0)
                                                .strong(),
                                        );
                                        if t.installed {
                                            draw_pill(ui, "Skill 已装", ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT);
                                        } else {
                                            draw_pill(ui, "Skill 未装", BG_CONTROL, TEXT_MUTED);
                                        }
                                        if t.mcp_config_path.is_some() {
                                            if t.mcp_configured {
                                                draw_pill(ui, "MCP 已连", ACCENT_BLUE_BG, ACCENT_BLUE_TEXT);
                                            } else {
                                                draw_pill(ui, "MCP 未连", BG_CONTROL, TEXT_MUTED);
                                            }
                                        }
                                    });
                                });
                        }
                    });

                    ui.add_space(8.0);
                    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("agentvault.exe"));
                    let snippet = render_mcp_json_snippet(&exe);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("通用 MCP 配置片段:").color(TEXT_SECONDARY).size(11.5));
                        if ui
                            .add(styled_btn("复制 MCP JSON", BG_CONTROL, BORDER_CONTROL, TEXT_PRIMARY))
                            .clicked()
                        {
                            ctx.copy_text(snippet.clone());
                            self.status_toast =
                                Some(("已复制 AgentVault MCP JSON 配置到剪贴板".into(), ACCENT_EMERALD_TEXT));
                        }
                        let (sparse_on, _) = is_wsl_sparse_vhd_enabled();
                        if ui
                            .add(styled_btn(
                                if sparse_on {
                                    "WSL .wslconfig sparseVhd=true (已开启)"
                                } else {
                                    "一键开启 WSL .wslconfig sparseVhd=true"
                                },
                                if sparse_on { ACCENT_EMERALD_BG } else { ACCENT_AMBER_BG },
                                if sparse_on { ACCENT_EMERALD } else { ACCENT_AMBER },
                                if sparse_on { ACCENT_EMERALD_TEXT } else { ACCENT_AMBER_TEXT },
                            ))
                            .clicked()
                        {
                            toggle_wsl_sparse = true;
                        }
                    });
                });

            ui.add_space(10.0);

            // ================================================================
            // 3. 规则中心与自定义规则编辑器 (rules.toml)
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
                            RichText::new("规则中心 · 固定模式清理、构建裁剪与沙盒目录 (rules.toml)")
                                .size(14.5)
                                .color(TEXT_PRIMARY)
                                .strong(),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(styled_btn("保存规则到 rules.toml", ACCENT_EMERALD_BG, ACCENT_EMERALD, ACCENT_EMERALD_TEXT))
                                .clicked()
                            {
                                save_rules = true;
                            }
                            if ui
                                .add(styled_btn("导出默认规则文件", BG_CONTROL, BORDER_CONTROL, TEXT_PRIMARY))
                                .clicked()
                            {
                                export_rules = true;
                            }
                        });
                    });
                    ui.add_space(6.0);

                    ui.label(RichText::new("%TEMP% 孤儿批次规则:").color(TEXT_SECONDARY).size(12.0).strong());
                    for r in &mut self.rules_cfg.temp_rules {
                        ui.horizontal(|ui| {
                            sleek_checkbox(ui, &mut r.enabled, &r.name);
                            draw_pill(ui, &r.restore_cost, ACCENT_CYAN_BG, ACCENT_CYAN_TEXT);
                            ui.label(
                                RichText::new(format!(
                                    "{} · 冷却 {}h",
                                    r.globs.join(", "),
                                    r.min_age_hours
                                ))
                                .color(TEXT_MUTED)
                                .size(11.0),
                            );
                        });
                    }

                    ui.add_space(6.0);
                    ui.label(RichText::new("工程裁剪与多轮沙盒根:").color(TEXT_SECONDARY).size(12.0).strong());
                    for r in &mut self.rules_cfg.retain_rules {
                        ui.horizontal(|ui| {
                            sleek_checkbox(ui, &mut r.enabled, &r.name);
                            ui.label(
                                RichText::new(format!(
                                    "{} (保留最新 {} 项)",
                                    r.target_rel_suffix, r.keep_latest_n
                                ))
                                .color(TEXT_MUTED)
                                .size(11.0),
                            );
                        });
                    }
                    for s in &mut self.rules_cfg.sandbox_roots {
                        ui.horizontal(|ui| {
                            sleek_checkbox(ui, &mut s.enabled, &s.name);
                            ui.label(
                                RichText::new(format!("{} (depth={})", s.path, s.bucket_depth))
                                    .color(TEXT_MUTED)
                                    .size(11.0),
                            );
                        });
                    }

                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("新增自定义目录 / Glob 规则:")
                            .color(TEXT_PRIMARY)
                            .size(12.5)
                            .strong(),
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.new_rule_name)
                                .desired_width(150.0)
                                .hint_text("规则名称"),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut self.new_rule_dir)
                                .desired_width(210.0)
                                .hint_text(r"目标目录 如 D:\tmp\logs"),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut self.new_rule_glob)
                                .desired_width(130.0)
                                .hint_text("Glob 如 *.log"),
                        );
                        ui.label(RichText::new("冷却(h):").color(TEXT_MUTED).size(11.5));
                        ui.add(egui::DragValue::new(&mut self.new_rule_age_h).range(0..=720));
                        egui::ComboBox::from_id_salt("new_rule_tier")
                            .selected_text(&self.new_rule_tier)
                            .width(66.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.new_rule_tier, "L0".into(), "L0");
                                ui.selectable_value(&mut self.new_rule_tier, "L1".into(), "L1");
                                ui.selectable_value(&mut self.new_rule_tier, "L2".into(), "L2");
                            });
                        if ui
                            .add(styled_btn("添加规则", ACCENT_BLUE_BG, ACCENT_BLUE, ACCENT_BLUE_TEXT))
                            .clicked()
                        {
                            if !self.new_rule_name.trim().is_empty()
                                && !self.new_rule_dir.trim().is_empty()
                            {
                                let globs: Vec<String> = self
                                    .new_rule_glob
                                    .split(',')
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .collect();
                                self.rules_cfg.custom_rules.push(CustomRuleSpec {
                                    id: format!("custom_{}", self.rules_cfg.custom_rules.len() + 1),
                                    name: self.new_rule_name.trim().to_string(),
                                    enabled: true,
                                    root_dir: self.new_rule_dir.trim().to_string(),
                                    globs: if globs.is_empty() {
                                        vec!["*".into()]
                                    } else {
                                        globs
                                    },
                                    min_age_hours: self.new_rule_age_h,
                                    keep_latest_n: None,
                                    restore_cost: self.new_rule_tier.clone(),
                                    action: if self.new_rule_tier == "L0" {
                                        "fast_purge".into()
                                    } else {
                                        "same_volume_trash".into()
                                    },
                                    description: "用户自定义目录清理规则".into(),
                                });
                                self.new_rule_name.clear();
                                self.new_rule_dir.clear();
                                self.new_rule_glob.clear();
                                save_rules = true;
                            }
                        }
                    });

                    if !self.rules_cfg.custom_rules.is_empty() {
                        ui.add_space(6.0);
                        let mut del_idx = None;
                        for (idx, cr) in self.rules_cfg.custom_rules.iter_mut().enumerate() {
                            ui.horizontal(|ui| {
                                sleek_checkbox(ui, &mut cr.enabled, &cr.name);
                                draw_pill(ui, &cr.restore_cost, ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT);
                                ui.label(
                                    RichText::new(format!(
                                        "{} ({:?}, 冷却 {}h)",
                                        cr.root_dir, cr.globs, cr.min_age_hours
                                    ))
                                    .color(TEXT_MUTED)
                                    .size(11.0),
                                );
                                if ui
                                    .add(styled_btn("删除", ACCENT_ROSE_BG, ACCENT_ROSE, ACCENT_ROSE_TEXT))
                                    .clicked()
                                {
                                    del_idx = Some(idx);
                                }
                            });
                        }
                        if let Some(i) = del_idx {
                            self.rules_cfg.custom_rules.remove(i);
                            save_rules = true;
                        }
                    }
                });
        });

        if save_guardian {
            match self.config.save_guardian_config(&self.guardian_cfg) {
                Ok(()) => {
                    self.status_toast = Some((
                        format!("已保存应用内守护策略到 {}", self.config.guardian_config_path().display()),
                        ACCENT_EMERALD_TEXT,
                    ));
                }
                Err(e) => {
                    self.status_toast = Some((format!("保存守护策略失败: {e}"), ACCENT_ROSE_TEXT));
                }
            }
        }
        if save_rules {
            match self.config.save_rules(&self.rules_cfg) {
                Ok(()) => {
                    self.status_toast = Some((
                        format!("已保存规则配置到 {}", self.config.rules_path().display()),
                        ACCENT_EMERALD_TEXT,
                    ));
                }
                Err(e) => {
                    self.status_toast = Some((format!("保存规则失败: {e}"), ACCENT_ROSE_TEXT));
                }
            }
        }
        if export_rules {
            match self.config.export_builtin_rules(true) {
                Ok(p) => {
                    self.status_toast = Some((
                        format!("已导出内置规则库到 {}", p.display()),
                        ACCENT_EMERALD_TEXT,
                    ));
                }
                Err(e) => {
                    self.status_toast = Some((format!("导出失败: {e}"), ACCENT_ROSE_TEXT));
                }
            }
        }
        if install_skills_only || install_skills_mcp {
            let res = install_skills(None, install_skills_mcp, None);
            let ok_cnt = res.iter().filter(|r| r.skill_written).count();
            self.skill_targets = list_skill_targets();
            self.status_toast = Some((
                format!(
                    "已为 {ok_cnt} 个本机 AI 工具安装 Disk Guardian Skill{}",
                    if install_skills_mcp { " 并配置 stdio MCP" } else { "" }
                ),
                ACCENT_EMERALD_TEXT,
            ));
        }
        if toggle_wsl_sparse {
            match enable_wsl_sparse_vhd() {
                Ok(msg) => self.status_toast = Some((msg, ACCENT_EMERALD_TEXT)),
                Err(e) => self.status_toast = Some((e, ACCENT_ROSE_TEXT)),
            }
        }
        if run_guardian_dry {
            self.start_guardian_sweep(ctx, true);
        } else if run_guardian_live {
            self.start_guardian_sweep(ctx, false);
        }
    }
}
