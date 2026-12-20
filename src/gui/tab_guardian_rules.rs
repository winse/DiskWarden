use crate::agent_bridge::skill_exporter::{
    install_skills, list_skill_targets, render_mcp_json_snippet,
};
use crate::foundation::audit_store::{AuditStore, GuardianRunRecord};
use crate::foundation::executor::vhdx_compact::{enable_wsl_sparse_vhd, is_wsl_sparse_vhd_enabled};
use crate::foundation::platform_fs::{format_bytes, format_rfc3339_local};
use crate::foundation::types::CustomRuleSpec;
use crate::gui::theme_icons::*;
use crate::gui::tooltips::*;
use crate::gui::{DiskWardenApp, HistoryCategoryFilter};
use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Stroke,
};
use std::path::PathBuf;

impl DiskWardenApp {
    pub fn render_guardian_rules_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut run_guardian_dry = false;
        let mut run_guardian_live = false;
        let mut save_guardian = false;
        let mut save_rules = false;
        let mut export_rules = false;
        let mut install_skills_only = false;
        let mut install_skills_mcp = false;
        let mut toggle_wsl_sparse = false;
        let mut open_explorer_path: Option<String> = None;
        let mut open_guardian_detail: Option<GuardianRunRecord> = None;
        let mut jump_guardian_history = false;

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
                            if btn_tip_disabled(
                                ui.add_enabled(
                                    self.busy_label.is_none(),
                                    styled_btn("立即守护巡检", ACCENT_BLUE, ACCENT_BLUE_TEXT, Color32::WHITE),
                                ),
                                "立即执行应用内守护巡检",
                                "立刻扫描并自动直清符合条件的 L0 零成本孤儿垃圾，同时销毁已过期的同盘暂存备份；严格遵守三级自治契约，绝不自动碰手动项 (L2)、核心保护项 (L3) 或杀任何进程。",
                                "点击后在后台执行并更新下方审计日志与五环列表；首次使用或刚调完规则，建议先点左侧「演练一次 (Dry-Run)」。",
                                "当前有后台任务正在执行，请等待完成后再触发巡检。",
                            )
                            .clicked()
                            {
                                run_guardian_live = true;
                            }
                            if btn_tip_disabled(
                                ui.add_enabled(
                                    self.busy_label.is_none(),
                                    styled_btn("演练一次 (Dry-Run)", BG_CONTROL, BORDER_CONTROL, TEXT_PRIMARY),
                                ),
                                "守护巡检模拟演练 (Dry-Run)",
                                "完整模拟一次应用内守护巡检并统计将自动清理的 L0 项与预计释放空间，绝不删除或移动磁盘上的任何真实文件。",
                                "修改规则或阈值后先点此演练验证范围，确认安全后再点右侧「立即守护巡检」。",
                                "当前有后台任务正在执行，请等待完成后再演练。",
                            )
                            .clicked()
                            {
                                run_guardian_dry = true;
                            }
                        });
                    });
                    ui.label(
                        RichText::new("严格执行三级自治契约：仅在窗口运行/最小化期间自动直清零成本孤儿垃圾 (L0)；手动处理项（含建议暂存备份项）与核心保护项永不自动动刀，且绝不自动杀任何进程。")
                            .color(TEXT_MUTED)
                            .size(11.5),
                    );
                    ui.add_space(8.0);

                    ui.horizontal_wrapped(|ui| {
                        btn_tip(
                            sleek_checkbox(ui, &mut self.guardian_cfg.enabled, "启用应用内守护"),
                            "启用应用内水位与定时守护",
                            "开启后仅在 DiskWarden 窗口运行或最小化期间静默巡检水位并按策略清理 L0；退出窗口即完全停止，不写注册表、不建系统计划任务。",
                            "勾选开启或取消关闭，调整完毕后务必点击下方「保存守护策略」持久化。",
                        );
                        btn_tip(
                            sleek_checkbox(ui, &mut self.guardian_cfg.auto_purge_l0, "自动直清 L0 零成本孤儿垃圾"),
                            "允许自动直清 L0 孤儿垃圾",
                            "授权守护引擎在定时巡检或低水位触发时自动删除 L0 零恢复成本垃圾（如冷却期满的 %TEMP% 残片与旧构建哈希）；取消勾选则只做水位监测提醒不自动删除。",
                            "勾选或取消后点击下方「保存守护策略」使其生效。",
                        );
                    });
                    ui.add_space(6.0);

                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("关注水位(GB):").color(TEXT_SECONDARY).size(12.0));
                        input_tip(
                            ui.add(egui::DragValue::new(&mut self.guardian_cfg.warning_free_gb).range(5..=200)),
                            "分区关注水位阈值 (GB)",
                            "当某分区剩余空间低于此数值时，顶部水位胶囊将变为琥珀色关注告警，提示提前规划治理。",
                            "左右拖动数值或双击输入具体 GB 数（5-200），改完后点击「保存守护策略」。",
                        );
                        ui.label(RichText::new("低水位触发(GB):").color(TEXT_SECONDARY).size(12.0));
                        input_tip(
                            ui.add(egui::DragValue::new(&mut self.guardian_cfg.critical_free_gb).range(2..=100)),
                            "低水位自动触发阈值 (GB)",
                            "当任意分区剩余空间跌破此数值时，顶部水位变为红色低水位告警，并主动触发应用内守护清理 L0 孤儿垃圾与过期暂存。",
                            "左右拖动或双击输入 GB 数（2-100，应小于关注水位），改完后点击「保存守护策略」。",
                        );
                        ui.label(RichText::new("定时巡检(分钟):").color(TEXT_SECONDARY).size(12.0));
                        input_tip(
                            ui.add(egui::DragValue::new(&mut self.guardian_cfg.sweep_interval_minutes).range(15..=1440)),
                            "应用内定时巡检周期 (分钟)",
                            "程序窗口保持运行期间，每隔指定分钟数自动执行一次常规 L0 守护巡检（默认 360 分钟即 6 小时）。",
                            "拖动或双击输入分钟数（15-1440），改完后点击「保存守护策略」。",
                        );
                        ui.label(RichText::new("暂存备份保留期(小时):").color(TEXT_SECONDARY).size(12.0));
                        input_tip(
                            ui.add(egui::DragValue::new(&mut self.guardian_cfg.trash_retention_hours).range(1..=336)),
                            "同盘暂存备份保留时长 (小时)",
                            "决定新移入 .diskwarden-trash 暂存备份站条目的默认后悔期（默认 48 小时），超期后可被守护或「清理全部到期项」销毁。",
                            "拖动或双击输入小时数（1-336，即最长 14 天），改完后点击「保存守护策略」。",
                        );

                        if btn_tip(
                            ui.add(styled_btn("保存守护策略", ACCENT_EMERALD_BG, ACCENT_EMERALD, ACCENT_EMERALD_TEXT)),
                            "保存守护策略配置",
                            "将上方守护开关、水位阈值、巡检间隔与暂存保留期持久化写入数据目录的 guardian.toml 文件。",
                            "调整任意守护参数后点击保存，下次启动程序会自动加载最新策略。",
                        )
                        .clicked()
                        {
                            save_guardian = true;
                        }
                    });

                    if !self.guardian_runs.is_empty() {
                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "近期守护审计日志（累计静默释放 {} · 共 {} 条）:",
                                    format_bytes(self.guardian_total_freed),
                                    self.guardian_runs.len()
                                ))
                                .color(TEXT_SECONDARY)
                                .size(12.0)
                                .strong(),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if btn_tip(
                                    ui.add(compact_btn(
                                        "查看全部守护记录",
                                        BG_CONTROL,
                                        BORDER_CONTROL,
                                        ACCENT_BLUE_TEXT,
                                    )),
                                    "查看全部应用内守护审计历史",
                                    "跳转到「操作审计日志」页并自动筛选「自动守护」分类，浏览全部历史巡检明细。",
                                    "点击跳转查看完整历史。",
                                )
                                .clicked()
                                {
                                    jump_guardian_history = true;
                                }
                            });
                        });
                        ui.add_space(4.0);
                        for r in self.guardian_runs.iter().take(8) {
                            let (trig_bg, trig_fg, trig_lbl) = if r.dry_run {
                                (ACCENT_CYAN_BG, ACCENT_CYAN_TEXT, "演练")
                            } else {
                                match r.trigger_reason.as_str() {
                                    "low_watermark" => (ACCENT_ROSE_BG, ACCENT_ROSE_TEXT, "低水位触发"),
                                    "scheduled" => (ACCENT_CYAN_BG, ACCENT_CYAN_TEXT, "定时巡检"),
                                    _ => (ACCENT_BLUE_BG, ACCENT_BLUE_TEXT, "手动巡检"),
                                }
                            };
                            Frame::new()
                                .fill(BG_ROW_SUB)
                                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(Margin::symmetric(9, 6))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        if btn_tip(
                                            ui.add(compact_btn(
                                                "查看详情",
                                                ACCENT_BLUE_BG,
                                                ACCENT_BLUE,
                                                ACCENT_BLUE_TEXT,
                                            )),
                                            "查看本次守护巡检完整详情",
                                            "打开操作审计详情弹窗，查看本次自动/手动守护具体删除了哪些路径、哪些项因风控锁跳过，以及释放了多少空间。",
                                            "点击展开本次巡检的完整路径明细。",
                                        )
                                        .clicked()
                                        {
                                            open_guardian_detail = Some(r.clone());
                                        }
                                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;
                                            draw_pill(ui, trig_lbl, trig_bg, trig_fg);
                                            ui.label(
                                                RichText::new(format_rfc3339_local(&r.started_at))
                                                    .color(TEXT_SECONDARY)
                                                    .size(11.0),
                                            );
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&r.summary)
                                                        .color(TEXT_PRIMARY)
                                                        .size(11.2),
                                                )
                                                .truncate(),
                                            );
                                        });
                                    });
                                });
                            ui.add_space(3.0);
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
                            if btn_tip(
                                ui.add(styled_btn(
                                    "一键安装 Skill + 配置 MCP",
                                    ACCENT_BLUE,
                                    ACCENT_BLUE_TEXT,
                                    Color32::WHITE,
                                )),
                                "一键安装 Disk Guardian Skill 并配置 MCP",
                                "自动为本机检测到的 AI 编码工具写入 Disk Guardian Skill 规范，并无损合并接入 DiskWarden 内置 stdio MCP Server（保留已有其他 MCP 配置），让 AI 主动查水位、登记沙盒 TTL 并安全回收临时目录。",
                                "点击一键完成部署，下方各工具状态卡片会即时更新为「Skill 已装 / MCP 已连」；重启对应 AI 客户端即可生效。",
                            )
                            .clicked()
                            {
                                install_skills_mcp = true;
                            }
                            if btn_tip(
                                ui.add(styled_btn(
                                    "仅安装 Disk Guardian Skill",
                                    BG_CONTROL,
                                    BORDER_CONTROL,
                                    TEXT_PRIMARY,
                                )),
                                "仅安装 Disk Guardian Skill",
                                "仅向本机 AI 客户端目录写入 Disk Guardian Skill 提示文档，不修改各工具的 MCP 配置文件。",
                                "适合只想先导入磁盘治理规范、或打算自行手动配置 MCP 服务器时点击。",
                            )
                            .clicked()
                            {
                                install_skills_only = true;
                            }
                        });
                    });
                    ui.label(
                        RichText::new("将 DiskWarden 的 disk_guardian_status / register_scratch_lease / reclaim_completed_scratch / inspect_reclaimable_bloat 接入本机 AI 工具，让 AI 学会查水位、登记沙盒 TTL 与受控回收。")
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
                    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("diskwarden.exe"));
                    let snippet = render_mcp_json_snippet(&exe);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("通用 MCP 配置片段:").color(TEXT_SECONDARY).size(11.5));
                        if btn_tip(
                            ui.add(styled_btn("复制 MCP JSON", BG_CONTROL, BORDER_CONTROL, TEXT_PRIMARY)),
                            "复制通用 MCP JSON 配置片段",
                            "复制指向当前 diskwarden.exe 的标准 stdio MCP JSON 配置到系统剪贴板。",
                            "点击复制后粘贴到任意支持 MCP 的自定义 AI 客户端 mcpServers 配置中即可接入 DiskWarden 工具集。",
                        )
                        .clicked()
                        {
                            ctx.copy_text(snippet.clone());
                            self.set_simple_toast(
                                "已复制 DiskWarden MCP JSON 配置到剪贴板",
                                ACCENT_EMERALD_TEXT,
                            );
                        }
                        let (sparse_on, _) = is_wsl_sparse_vhd_enabled();
                        if btn_tip(
                            ui.add(styled_btn(
                                if sparse_on {
                                    "WSL .wslconfig sparseVhd=true (已开启)"
                                } else {
                                    "一键开启 WSL .wslconfig sparseVhd=true"
                                },
                                if sparse_on { ACCENT_EMERALD_BG } else { ACCENT_AMBER_BG },
                                if sparse_on { ACCENT_EMERALD } else { ACCENT_AMBER },
                                if sparse_on { ACCENT_EMERALD_TEXT } else { ACCENT_AMBER_TEXT },
                            )),
                            "开启 WSL2 稀疏虚拟磁盘 (sparseVhd=true)",
                            "在用户目录 .wslconfig 的 [experimental] 段写入 sparseVhd=true（保留其他已有配置），让 WSL2 / Docker 虚拟磁盘 (.vhdx) 在内部删文件后自动稀疏回收宿主机空间。",
                            if sparse_on {
                                "当前已开启 sparseVhd=true；再次点击可重新校验写入，若刚启用请在终端运行一次 wsl --shutdown 生效。"
                            } else {
                                "点击一键写入 .wslconfig；写入完成后请在终端运行一次 wsl --shutdown 重启 WSL 使其生效。"
                            },
                        )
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
                            if btn_tip(
                                ui.add(styled_btn("保存规则到 rules.toml", ACCENT_EMERALD_BG, ACCENT_EMERALD, ACCENT_EMERALD_TEXT)),
                                "保存当前规则到 rules.toml",
                                "将下方所有内置规则开关状态与自定义目录规则持久化写入本地 rules.toml 文件。",
                                "勾选/取消任意规则后点击保存，再回到「五环磁盘治理」点「全景五环扫描」即可按新规则生效。",
                            )
                            .clicked()
                            {
                                save_rules = true;
                            }
                            if btn_tip(
                                ui.add(styled_btn("导出默认规则文件", BG_CONTROL, BORDER_CONTROL, TEXT_PRIMARY)),
                                "导出内置默认规则模板",
                                "将程序内置的全套默认规则导出写入数据目录的 rules.toml，便于重置为默认规则或用文本编辑器深度定制高级字段。",
                                "点击立即导出并在底部显示文件路径（注意：会覆盖同名 rules.toml 文件）。",
                            )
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
                            let desc = if r.description.is_empty() {
                                format!("匹配 %TEMP% 下的 {}，冷却 {} 小时后纳入扫描（等级 {}）。", r.globs.join(", "), r.min_age_hours, r.restore_cost)
                            } else {
                                r.description.clone()
                            };
                            btn_tip(
                                sleek_checkbox(ui, &mut r.enabled, &r.name),
                                format!("规则开关：{}", r.name),
                                desc,
                                "勾选启用或取消停用该 %TEMP% 规则，调整后请点右上角「保存规则到 rules.toml」。",
                            );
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
                            let desc = if r.description.is_empty() {
                                format!("扫描工程内的 {}，仅保留最新 {} 项，裁剪更旧的构建哈希副本。", r.target_rel_suffix, r.keep_latest_n)
                            } else {
                                r.description.clone()
                            };
                            btn_tip(
                                sleek_checkbox(ui, &mut r.enabled, &r.name),
                                format!("裁剪规则开关：{}", r.name),
                                desc,
                                "勾选启用或取消停用该工程裁剪规则，修改后点右上角「保存规则到 rules.toml」生效。",
                            );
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
                            let desc = if s.description.is_empty() {
                                format!("将该目录（{}）纳入第二环 Agent 沙盒扫描根（扫描深度 {}）。", s.path, s.bucket_depth)
                            } else {
                                s.description.clone()
                            };
                            btn_tip(
                                sleek_checkbox(ui, &mut s.enabled, &s.name),
                                format!("沙盒根目录开关：{}", s.name),
                                desc,
                                "勾选启用或取消停用该沙盒目录扫描，修改后点右上角「保存规则到 rules.toml」。",
                            );
                            if path_link_label(ui, &s.path, 11.0, false, false) {
                                open_explorer_path = Some(s.path.clone());
                            }
                            ui.label(
                                RichText::new(format!("(depth={})", s.bucket_depth))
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
                        input_tip(
                            ui.add(
                                egui::TextEdit::singleline(&mut self.new_rule_name)
                                    .desired_width(150.0)
                                    .hint_text("规则名称"),
                            ),
                            "自定义规则名称",
                            "该规则在五环治理表格和规则列表中显示的易读名称（必填）。",
                            "输入简短描述名称，例如「构建日志目录」或「临时导出包」。",
                        );
                        input_tip(
                            ui.add(
                                egui::TextEdit::singleline(&mut self.new_rule_dir)
                                    .desired_width(210.0)
                                    .hint_text(r"目标目录 如 D:\tmp\logs"),
                            ),
                            "目标扫描目录",
                            "指定规则要扫描的绝对根目录路径（必填）。",
                            r"输入完整磁盘路径，例如 D:\tmp\logs，只扫描该目录下的直接子项。",
                        );
                        input_tip(
                            ui.add(
                                egui::TextEdit::singleline(&mut self.new_rule_glob)
                                    .desired_width(130.0)
                                    .hint_text("Glob 如 *.log"),
                            ),
                            "文件名 Glob 匹配模式",
                            "限定只匹配符合通配符的子文件或子目录（支持多个模式用英文逗号分隔，留空默认匹配 * 全部项）。",
                            "例如输入 *.log, *.tmp 或 build-*。",
                        );
                        ui.label(RichText::new("冷却(h):").color(TEXT_MUTED).size(11.5));
                        input_tip(
                            ui.add(egui::DragValue::new(&mut self.new_rule_age_h).range(0..=720)),
                            "冷却保护小时数",
                            "仅匹配修改时间早于该小时数的文件/目录，防止误扫刚生成的活跃文件（0 表示不限冷却）。",
                            "左右拖动或双击输入小时数（0-720）。",
                        );
                        let tier_combo = egui::ComboBox::from_id_salt("new_rule_tier")
                            .selected_text(if self.new_rule_tier == "L0" {
                                "自动直清 (L0)"
                            } else {
                                "手动处理 (建议暂存备份)"
                            })
                            .width(156.0)
                            .show_ui(ui, |ui| {
                                btn_tip(
                                    ui.selectable_value(&mut self.new_rule_tier, "L0".into(), "自动直清 (L0)"),
                                    "自动直清 (L0 · fast_purge)",
                                    "标记为零成本垃圾：默认策略为极速直删，且允许应用内自动守护静默清理。",
                                    "仅对 100% 可丢弃的日志/临时产物选择此项。",
                                );
                                btn_tip(
                                    ui.selectable_value(
                                        &mut self.new_rule_tier,
                                        "L2".into(),
                                        "手动处理 (建议暂存备份)",
                                    ),
                                    "手动处理 (L2 · 同盘暂存备份)",
                                    "标记为人工决策项：默认策略为 48h 同盘暂存备份，应用内自动守护绝不自动动刀。",
                                    "不确定是否可删的目录优先选择此项，更安全。",
                                );
                            });
                        btn_tip(
                            tier_combo.response,
                            "自定义规则恢复成本等级",
                            "决定该规则命中项的默认治理策略以及是否允许应用内自动守护清理。",
                            "点击下拉在「自动直清 (L0)」与「手动处理 (建议暂存备份)」之间选择。",
                        );
                        let can_add = !self.new_rule_name.trim().is_empty()
                            && !self.new_rule_dir.trim().is_empty();
                        if btn_tip(
                            ui.add(styled_btn("添加规则", ACCENT_BLUE_BG, ACCENT_BLUE, ACCENT_BLUE_TEXT)),
                            "添加自定义目录清理规则",
                            "按左侧填写的名称、目标目录、Glob 模式、冷却时间与等级创建一条新规则，并自动持久化保存到 rules.toml。",
                            if can_add {
                                "点击立即添加并保存，之后回到「五环磁盘治理」点「全景五环扫描」即可生效。"
                            } else {
                                "请先至少填写左侧的「规则名称」和「目标目录」，再点击此按钮添加。"
                            },
                        )
                        .clicked()
                        {
                            if can_add {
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
                                let cr_name = cr.name.clone();
                                btn_tip(
                                    sleek_checkbox(ui, &mut cr.enabled, &cr.name),
                                    format!("自定义规则开关：{cr_name}"),
                                    format!("控制是否启用目录 {} ({:?}) 的扫描规则。", cr.root_dir, cr.globs),
                                    "勾选启用或取消临时停用，修改后点右上角「保存规则到 rules.toml」。",
                                );
                                draw_pill(ui, &cr.restore_cost, ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT);
                                ui.label(
                                    RichText::new(format!(
                                        "{} ({:?}, 冷却 {}h)",
                                        cr.root_dir, cr.globs, cr.min_age_hours
                                    ))
                                    .color(TEXT_MUTED)
                                    .size(11.0),
                                );
                                if btn_tip(
                                    ui.add(styled_btn("删除", ACCENT_ROSE_BG, ACCENT_ROSE, ACCENT_ROSE_TEXT)),
                                    format!("删除自定义规则：{cr_name}"),
                                    "从 rules.toml 中移除此条自定义规则并立即保存，不会删除目标目录中的任何磁盘文件。",
                                    "点击彻底移除该规则；若仅需临时关闭，取消左侧复选框勾选即可。",
                                )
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

        if let Some(target_path) = open_explorer_path {
            self.open_path_in_explorer(&target_path);
        }
        if let Some(run) = open_guardian_detail {
            self.open_guardian_run_detail(run);
        }
        if jump_guardian_history {
            self.history_category = HistoryCategoryFilter::Guardian;
            self.switch_active_tab(ActiveTab::AuditHistory, ctx);
        }
        if save_guardian {
            let cfg_path = self.config.guardian_config_path();
            let audit = AuditStore::new(self.config.history_db_path());
            let detail = format!(
                "enabled={}, auto_purge_l0={}, warning_free_gb={}GB, critical_free_gb={}GB, sweep_interval={}min, trash_retention={}h",
                self.guardian_cfg.enabled,
                self.guardian_cfg.auto_purge_l0,
                self.guardian_cfg.warning_free_gb,
                self.guardian_cfg.critical_free_gb,
                self.guardian_cfg.sweep_interval_minutes,
                self.guardian_cfg.trash_retention_hours
            );
            match self.config.save_guardian_config(&self.guardian_cfg) {
                Ok(()) => {
                    let msg = format!("已保存应用内守护策略到 {}", cfg_path.display());
                    let rep = audit.record_config_save(
                        "config_change",
                        "save_guardian_config",
                        "保存应用内守护策略 (guardian.toml)",
                        &cfg_path,
                        &msg,
                        &detail,
                        true,
                    );
                    self.refresh_history_and_trash();
                    self.set_op_toast(msg, ACCENT_EMERALD_TEXT, Some(rep.operation_id), None);
                }
                Err(e) => {
                    let msg = format!("保存守护策略失败: {e}");
                    let rep = audit.record_config_save(
                        "config_change",
                        "save_guardian_config",
                        "保存应用内守护策略（失败）",
                        &cfg_path,
                        &msg,
                        &e.to_string(),
                        false,
                    );
                    self.refresh_history_and_trash();
                    self.set_op_toast(msg, ACCENT_ROSE_TEXT, Some(rep.operation_id), None);
                }
            }
        }
        if save_rules {
            let rules_path = self.config.rules_path();
            let audit = AuditStore::new(self.config.history_db_path());
            let detail = format!(
                "TEMP 规则 {}/{} 启用 | 裁剪规则 {}/{} 启用 | 沙盒根 {}/{} 启用 | 自定义规则 {} 条",
                self.rules_cfg.temp_rules.iter().filter(|r| r.enabled).count(),
                self.rules_cfg.temp_rules.len(),
                self.rules_cfg.retain_rules.iter().filter(|r| r.enabled).count(),
                self.rules_cfg.retain_rules.len(),
                self.rules_cfg.sandbox_roots.iter().filter(|r| r.enabled).count(),
                self.rules_cfg.sandbox_roots.len(),
                self.rules_cfg.custom_rules.len()
            );
            match self.config.save_rules(&self.rules_cfg) {
                Ok(()) => {
                    let msg = format!("已保存规则配置到 {}", rules_path.display());
                    let rep = audit.record_config_save(
                        "config_change",
                        "save_rules_config",
                        "保存清理规则配置 (rules.toml)",
                        &rules_path,
                        &msg,
                        &detail,
                        true,
                    );
                    self.refresh_history_and_trash();
                    self.set_op_toast(msg, ACCENT_EMERALD_TEXT, Some(rep.operation_id), None);
                }
                Err(e) => {
                    let msg = format!("保存规则失败: {e}");
                    let rep = audit.record_config_save(
                        "config_change",
                        "save_rules_config",
                        "保存清理规则配置（失败）",
                        &rules_path,
                        &msg,
                        &e.to_string(),
                        false,
                    );
                    self.refresh_history_and_trash();
                    self.set_op_toast(msg, ACCENT_ROSE_TEXT, Some(rep.operation_id), None);
                }
            }
        }
        if export_rules {
            let audit = AuditStore::new(self.config.history_db_path());
            match self.config.export_builtin_rules(true) {
                Ok(p) => {
                    let msg = format!("已导出内置规则库到 {}", p.display());
                    let rep = audit.record_config_save(
                        "config_change",
                        "export_builtin_rules",
                        "导出内置默认规则库 (rules.toml)",
                        &p,
                        &msg,
                        &format!("已写入默认规则模板至 {}", p.display()),
                        true,
                    );
                    self.refresh_history_and_trash();
                    self.set_op_toast(msg, ACCENT_EMERALD_TEXT, Some(rep.operation_id), None);
                }
                Err(e) => {
                    let msg = format!("导出失败: {e}");
                    let rep = audit.record_config_save(
                        "config_change",
                        "export_builtin_rules",
                        "导出内置默认规则库（失败）",
                        &self.config.rules_path(),
                        &msg,
                        &e.to_string(),
                        false,
                    );
                    self.refresh_history_and_trash();
                    self.set_op_toast(msg, ACCENT_ROSE_TEXT, Some(rep.operation_id), None);
                }
            }
        }
        if install_skills_only || install_skills_mcp {
            let res = install_skills(None, install_skills_mcp, None);
            let ok_cnt = res.iter().filter(|r| r.skill_written).count();
            self.skill_targets = list_skill_targets();
            let audit = AuditStore::new(self.config.history_db_path());
            let rep = audit.record_skill_install("config_change", install_skills_mcp, &res);
            self.refresh_history_and_trash();
            self.set_op_toast(
                format!(
                    "已为 {ok_cnt} 个本机 AI 工具安装 Disk Guardian Skill{}",
                    if install_skills_mcp { " 并配置 stdio MCP" } else { "" }
                ),
                ACCENT_EMERALD_TEXT,
                Some(rep.operation_id),
                None,
            );
        }
        if toggle_wsl_sparse {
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
        if run_guardian_dry {
            self.start_guardian_sweep(ctx, true);
        } else if run_guardian_live {
            self.start_guardian_sweep(ctx, false);
        }
    }
}
