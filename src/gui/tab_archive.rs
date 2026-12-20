use crate::archive::{ArchiveSearchEngine, ArchiveStore};
use crate::foundation::audit_store::AuditStore;
use crate::foundation::platform_fs::format_bytes;
use crate::gui::theme_icons::*;
use crate::gui::tooltips::*;
use crate::gui::DiskWardenApp;
use eframe::egui::{self, Align, Color32, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Sense, Stroke};
use std::fs;

impl DiskWardenApp {
    pub fn render_archive_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut trigger_search = false;
        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let resp = input_tip(
                        ui.add(
                            egui::TextEdit::singleline(&mut self.search_query)
                                .desired_width(300.0)
                                .text_color(TEXT_PRIMARY)
                                .hint_text("输入关键词或正则跨工具检索（支持中英文）..."),
                        ),
                        "跨工具会话全文 / 正则检索框",
                        "在本地已归档的 AI 对话库（Zstd + FTS5）中离线检索中英文关键词；勾选右侧「正则」后支持正则表达式匹配。",
                        "输入搜索词后按回车键或点击「检索 / 浏览」；留空则按当前筛选与排序浏览全部历史会话。",
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        trigger_search = true;
                    }

                    let tool_combo = egui::ComboBox::from_id_salt("arch_tool")
                        .selected_text(if self.filter_tool.is_empty() {
                            "全部工具"
                        } else {
                            &self.filter_tool
                        })
                        .show_ui(ui, |ui| {
                            for (val, label) in [
                                ("", "全部工具"),
                                ("codex", "Codex"),
                                ("cursor", "Cursor"),
                                ("antigravity", "Antigravity"),
                                ("opencode", "OpenCode"),
                                ("workbuddy", "WorkBuddy"),
                                ("claude_code", "Claude Code"),
                            ] {
                                if ui
                                    .selectable_value(&mut self.filter_tool, val.into(), label)
                                    .changed()
                                {
                                    trigger_search = true;
                                }
                            }
                        });
                    btn_tip(
                        tool_combo.response,
                        "按 AI 客户端工具筛选",
                        "限定只浏览或检索指定 AI 编码工具的归档会话（支持 Codex、Cursor、Antigravity、OpenCode、WorkBuddy、Claude Code）。",
                        "点击下拉切换工具，选定后立即自动刷新左侧会话与命中列表。",
                    );

                    let role_combo = egui::ComboBox::from_id_salt("arch_role")
                        .selected_text(if self.filter_role.is_empty() {
                            "全部角色"
                        } else {
                            &self.filter_role
                        })
                        .show_ui(ui, |ui| {
                            for (val, label) in [
                                ("", "全部角色"),
                                ("user", "User"),
                                ("assistant", "Assistant"),
                                ("tool", "Tool"),
                                ("system", "System"),
                            ] {
                                if ui
                                    .selectable_value(&mut self.filter_role, val.into(), label)
                                    .changed()
                                {
                                    trigger_search = true;
                                }
                            }
                        });
                    btn_tip(
                        role_combo.response,
                        "按对话发言角色筛选",
                        "执行关键词检索时仅匹配指定角色的消息（User 用户提问 / Assistant AI 回复 / Tool 工具输出 / System 系统消息）。",
                        "点击下拉切换角色并自动重新检索；仅在搜索框非空时生效。",
                    );

                    let sort_combo = egui::ComboBox::from_id_salt("arch_sort")
                        .selected_text(match self.sort_by.as_str() {
                            "raw_bytes" => "按原始体积",
                            "message_count" => "按消息数",
                            _ => "按更新时间",
                        })
                        .show_ui(ui, |ui| {
                            if ui
                                .selectable_value(&mut self.sort_by, "updated_at".into(), "按更新时间")
                                .changed()
                            {
                                trigger_search = true;
                            }
                            if ui
                                .selectable_value(&mut self.sort_by, "raw_bytes".into(), "按原始体积")
                                .changed()
                            {
                                trigger_search = true;
                            }
                            if ui
                                .selectable_value(&mut self.sort_by, "message_count".into(), "按消息数")
                                .changed()
                            {
                                trigger_search = true;
                            }
                        });
                    btn_tip(
                        sort_combo.response,
                        "会话列表排序方式",
                        "控制左侧历史会话列表的排序维度：按最近更新时间、原始对话体积或消息总条数降序排列。",
                        "点击下拉切换排序并立即刷新；想找出最占空间的超大历史对话可选「按原始体积」。",
                    );

                    btn_tip(
                        sleek_checkbox(ui, &mut self.use_regex, "正则"),
                        "启用正则表达式检索",
                        "勾选后将搜索框文本按 Rust 正则表达式匹配消息内容；不勾选时使用 SQLite FTS5 高速全文分词检索。",
                        "需要按模式精确检索（如错误码、文件路径、正则符号）时勾选，再点「检索 / 浏览」或按 Enter。",
                    );
                    if btn_tip(
                        ui.add(styled_btn("检索 / 浏览", ACCENT_BLUE, ACCENT_BLUE_TEXT, Color32::WHITE)),
                        "执行全文检索 / 刷新会话列表",
                        "搜索框有关键词时执行跨工具全文或正则检索；搜索框为空时按当前工具与排序条件重新加载历史会话列表。",
                        "输入查询词或调整正则开关后点击执行（也可在搜索框内直接按 Enter 键触发）。",
                    )
                    .clicked()
                    {
                        trigger_search = true;
                    }
                });
                if !self.sync_status_text.is_empty() {
                    ui.add_space(4.0);
                    ui.label(RichText::new(&self.sync_status_text).color(TEXT_MUTED).size(11.5));
                }
            });

        if trigger_search {
            self.refresh_archive(ctx);
        }

        ui.add_space(8.0);
        let mut open_sid: Option<String> = None;
        let avail_w = ui.available_width();
        let avail_h = ui.available_height().max(320.0);
        let left_w = (avail_w * 0.37).clamp(290.0, 460.0);
        let right_w = (avail_w - left_w - 10.0).max(320.0);

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;

            Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(left_w - 20.0);
                    ui.set_min_height(avail_h - 24.0);
                    ui.set_max_height(avail_h - 24.0);

                    let heading = if self.search_query.trim().is_empty() {
                        format!("历史会话列表 ({})", self.archive_total)
                    } else {
                        format!("跨工具检索命中 ({})", self.search_hits.len())
                    };
                    ui.label(RichText::new(heading).size(13.0).color(TEXT_PRIMARY).strong());
                    ui.add_space(4.0);
                    ui.separator();
                    ui.add_space(4.0);

                    if let Some(err) = &self.search_error {
                        ui.label(RichText::new(err).color(ACCENT_ROSE_TEXT).size(12.0));
                    } else if self.search_query.trim().is_empty() {
                        if self.archive_sessions.is_empty() {
                            ui.label(
                                RichText::new("归档库暂无会话，请点击右上角「增量同步归档」")
                                    .color(TEXT_MUTED)
                                    .size(12.0),
                            );
                        } else {
                            ScrollArea::vertical()
                                .id_salt("arch_sessions_scroll")
                                .show(ui, |ui| {
                                    for s in &self.archive_sessions {
                                        let selected =
                                            self.active_session_id.as_deref() == Some(&s.session_id);
                                        let resp = Frame::new()
                                            .fill(if selected { ACCENT_BLUE_BG } else { BG_ROW_SUB })
                                            .stroke(Stroke::new(
                                                1.0,
                                                if selected { ACCENT_BLUE } else { BORDER_SUBTLE },
                                            ))
                                            .corner_radius(CornerRadius::same(8))
                                            .inner_margin(Margin::same(9))
                                            .show(ui, |ui| {
                                                ui.set_width(ui.available_width());
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(&s.title)
                                                            .color(TEXT_PRIMARY)
                                                            .size(12.5)
                                                            .strong(),
                                                    )
                                                    .truncate(),
                                                );
                                                ui.add_space(4.0);
                                                ui.horizontal_wrapped(|ui| {
                                                    let (tc, _) = tool_brand(&s.tool_id);
                                                    draw_pill(
                                                        ui,
                                                        &s.tool_id,
                                                        Color32::from_rgba_unmultiplied(
                                                            tc.r(),
                                                            tc.g(),
                                                            tc.b(),
                                                            32,
                                                        ),
                                                        tc,
                                                    );
                                                    ui.label(
                                                        RichText::new(format!(
                                                            "{} 条 · {} · {}",
                                                            s.message_count,
                                                            format_bytes(s.raw_bytes),
                                                            &s.updated_at[..s.updated_at.len().min(10)]
                                                        ))
                                                        .color(TEXT_MUTED)
                                                        .size(11.0),
                                                    );
                                                });
                                            });
                                        if btn_tip(
                                            resp.response.interact(Sense::click()),
                                            s.title.clone(),
                                            format!(
                                                "来自 {}，共 {} 条消息，原始体积 {}。",
                                                s.tool_id,
                                                s.message_count,
                                                format_bytes(s.raw_bytes)
                                            ),
                                            "点击即时从 Zstd 归档库解压并在右侧阅读完整对话上下文。",
                                        )
                                        .clicked()
                                        {
                                            open_sid = Some(s.session_id.clone());
                                        }
                                        ui.add_space(5.0);
                                    }
                                });
                        }
                    } else if self.search_hits.is_empty() {
                        ui.label(RichText::new("未找到匹配消息").color(TEXT_MUTED).size(12.5));
                    } else {
                        ScrollArea::vertical()
                            .id_salt("arch_hits_scroll")
                            .show(ui, |ui| {
                                for h in &self.search_hits {
                                    let selected =
                                        self.active_session_id.as_deref() == Some(&h.session_id);
                                    let resp = Frame::new()
                                        .fill(if selected { ACCENT_BLUE_BG } else { BG_ROW_SUB })
                                        .stroke(Stroke::new(
                                            1.0,
                                            if selected { ACCENT_BLUE } else { BORDER_SUBTLE },
                                        ))
                                        .corner_radius(CornerRadius::same(8))
                                        .inner_margin(Margin::same(9))
                                        .show(ui, |ui| {
                                            ui.set_width(ui.available_width());
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&h.session_title)
                                                        .color(TEXT_PRIMARY)
                                                        .size(12.5)
                                                        .strong(),
                                                )
                                                .truncate(),
                                            );
                                            ui.add_space(3.0);
                                            ui.horizontal_wrapped(|ui| {
                                                let (tc, _) = tool_brand(&h.tool_id);
                                                draw_pill(
                                                    ui,
                                                    &h.tool_id,
                                                    Color32::from_rgba_unmultiplied(
                                                        tc.r(),
                                                        tc.g(),
                                                        tc.b(),
                                                        32,
                                                    ),
                                                    tc,
                                                );
                                                draw_pill(ui, &h.role, BG_CONTROL, TEXT_SECONDARY);
                                            });
                                            ui.add_space(3.0);
                                            ui.label(
                                                RichText::new(&h.snippet)
                                                    .color(TEXT_SECONDARY)
                                                    .size(11.5),
                                            );
                                        });
                                    if btn_tip(
                                        resp.response.interact(Sense::click()),
                                        h.session_title.clone(),
                                        format!("命中 {} 会话中的 {} 角色消息片段。", h.tool_id, h.role),
                                        "点击打开该会话并在右侧阅读完整上下文。",
                                    )
                                    .clicked()
                                    {
                                        open_sid = Some(h.session_id.clone());
                                    }
                                    ui.add_space(5.0);
                                }
                            });
                    }
                });

            Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(right_w - 24.0);
                    ui.set_min_height(avail_h - 24.0);
                    ui.set_max_height(avail_h - 24.0);

                    let mut open_project_explorer: Option<String> = None;
                    let mut export_session: Option<(String, String)> = None;
                    if let Some(detail) = &self.active_session_detail {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(&detail.title)
                                    .size(14.0)
                                    .color(TEXT_PRIMARY)
                                    .strong(),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if btn_tip(
                                    ui.add(styled_btn(
                                        "导出 Markdown",
                                        BG_CONTROL,
                                        BORDER_CONTROL,
                                        TEXT_PRIMARY,
                                    )),
                                    "导出当前会话为 Markdown",
                                    "将右侧当前打开的完整对话记录（含各角色发言）导出为标准 .md 文件并保存到数据目录的 exports 子文件夹。",
                                    "点击立即生成并保存 .md 文件，底部提示栏会显示导出文件的完整路径。",
                                )
                                .clicked()
                                {
                                    export_session =
                                        Some((detail.session_id.clone(), detail.title.clone()));
                                }
                            });
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            ui.label(
                                RichText::new(format!("{} ·", detail.tool_id))
                                    .color(TEXT_MUTED)
                                    .size(11.5),
                            );
                            if path_link_label(ui, &detail.project_path, 11.5, false, false) {
                                open_project_explorer = Some(detail.project_path.clone());
                            }
                            ui.label(
                                RichText::new(format!(
                                    "· {} 条消息 · 原始 {}",
                                    detail.message_count,
                                    format_bytes(detail.raw_bytes)
                                ))
                                .color(TEXT_MUTED)
                                .size(11.5),
                            );
                        });
                        ui.add_space(4.0);
                        ui.separator();
                        ui.add_space(6.0);

                        ScrollArea::vertical()
                            .id_salt("arch_reader_scroll")
                            .show(ui, |ui| {
                                for m in &detail.messages {
                                    let (role_bg, role_fg, card_bg) = match m.role.as_str() {
                                        "user" => (
                                            ACCENT_BLUE_BG,
                                            ACCENT_BLUE_TEXT,
                                            Color32::from_rgb(18, 29, 52),
                                        ),
                                        "assistant" => {
                                            (ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT, BG_ROW_SUB)
                                        }
                                        _ => (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT, BG_ROW_FILE),
                                    };
                                    Frame::new()
                                        .fill(card_bg)
                                        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                        .corner_radius(CornerRadius::same(8))
                                        .inner_margin(Margin::same(10))
                                        .show(ui, |ui| {
                                            ui.set_width(ui.available_width());
                                            ui.horizontal(|ui| {
                                                draw_pill(
                                                    ui,
                                                    &m.role.to_ascii_uppercase(),
                                                    role_bg,
                                                    role_fg,
                                                );
                                                if let Some(ts) = &m.timestamp {
                                                    ui.label(
                                                        RichText::new(&ts[..ts.len().min(19)])
                                                            .color(TEXT_MUTED)
                                                            .size(11.0),
                                                    );
                                                }
                                            });
                                            ui.add_space(5.0);
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&m.content)
                                                        .color(TEXT_PRIMARY)
                                                        .size(12.5),
                                                )
                                                .selectable(true)
                                                .wrap(),
                                            );
                                        });
                                    ui.add_space(6.0);
                                }
                            });
                    } else {
                        ui.add_space(60.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new("会话阅读器")
                                    .color(TEXT_SECONDARY)
                                    .size(14.0)
                                    .strong(),
                            );
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(
                                    "点击左侧任意会话或检索命中，将即时从 Zstd 归档解压完整上下文。",
                                )
                                .color(TEXT_MUTED)
                                .size(12.0),
                            );
                        });
                    }
                    if let Some((sid, stitle)) = export_session {
                        let eng = ArchiveSearchEngine::new(ArchiveStore::new(
                            self.config.archive_db_path(),
                        ));
                        if let Some(md) = eng.export_session_markdown(&sid) {
                            let exp_dir = self.config.data_dir.join("exports");
                            let _ = fs::create_dir_all(&exp_dir);
                            let safe_name = sid.replace([':', '/', '\\'], "_") + ".md";
                            let out_file = exp_dir.join(safe_name);
                            let bytes = md.len() as u64;
                            let audit = AuditStore::new(self.config.history_db_path());
                            match fs::write(&out_file, md) {
                                Ok(()) => {
                                    let rep = audit.record_archive_export(
                                        "archive",
                                        &sid,
                                        &stitle,
                                        &out_file,
                                        bytes,
                                        true,
                                        None,
                                    );
                                    self.refresh_history_and_trash();
                                    self.set_op_toast(
                                        format!("已导出 Markdown: {}", out_file.display()),
                                        ACCENT_EMERALD_TEXT,
                                        Some(rep.operation_id),
                                        None,
                                    );
                                }
                                Err(e) => {
                                    let rep = audit.record_archive_export(
                                        "archive",
                                        &sid,
                                        &stitle,
                                        &out_file,
                                        bytes,
                                        false,
                                        Some(&e.to_string()),
                                    );
                                    self.refresh_history_and_trash();
                                    self.set_op_toast(
                                        format!("导出 Markdown 失败: {e}"),
                                        ACCENT_ROSE_TEXT,
                                        Some(rep.operation_id),
                                        None,
                                    );
                                }
                            }
                        }
                    }
                    if let Some(target_path) = open_project_explorer {
                        self.open_path_in_explorer(&target_path);
                    }
                });
        });

        if let Some(sid) = open_sid {
            self.open_session_detail(ctx, sid);
        }
    }
}
