use crate::archive::{ArchiveSearchEngine, ArchiveStore};
use crate::foundation::platform_fs::format_bytes;
use crate::gui::theme_icons::*;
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
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.search_query)
                            .desired_width(300.0)
                            .text_color(TEXT_PRIMARY)
                            .hint_text("输入关键词或正则跨工具检索（支持中英文）..."),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        trigger_search = true;
                    }

                    egui::ComboBox::from_id_salt("arch_tool")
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

                    egui::ComboBox::from_id_salt("arch_role")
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

                    egui::ComboBox::from_id_salt("arch_sort")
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

                    sleek_checkbox(ui, &mut self.use_regex, "正则");
                    if ui
                        .add(styled_btn("检索 / 浏览", ACCENT_BLUE, ACCENT_BLUE_TEXT, Color32::WHITE))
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
                                        if resp.response.interact(Sense::click()).clicked() {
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
                                    if resp.response.interact(Sense::click()).clicked() {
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

                    if let Some(detail) = &self.active_session_detail {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(&detail.title)
                                    .size(14.0)
                                    .color(TEXT_PRIMARY)
                                    .strong(),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .add(styled_btn(
                                        "导出 Markdown",
                                        BG_CONTROL,
                                        BORDER_CONTROL,
                                        TEXT_PRIMARY,
                                    ))
                                    .clicked()
                                {
                                    let eng = ArchiveSearchEngine::new(ArchiveStore::new(
                                        self.config.archive_db_path(),
                                    ));
                                    if let Some(md) = eng.export_session_markdown(&detail.session_id)
                                    {
                                        let exp_dir = self.config.data_dir.join("exports");
                                        let _ = fs::create_dir_all(&exp_dir);
                                        let safe_name = detail
                                            .session_id
                                            .replace([':', '/', '\\'], "_")
                                            + ".md";
                                        let out_file = exp_dir.join(safe_name);
                                        if fs::write(&out_file, md).is_ok() {
                                            self.status_toast = Some((
                                                format!("已导出 Markdown: {}", out_file.display()),
                                                ACCENT_EMERALD_TEXT,
                                            ));
                                        }
                                    }
                                }
                            });
                        });
                        ui.label(
                            RichText::new(format!(
                                "{} · {} · {} 条消息 · 原始 {}",
                                detail.tool_id,
                                detail.project_path,
                                detail.message_count,
                                format_bytes(detail.raw_bytes)
                            ))
                            .color(TEXT_MUTED)
                            .size(11.5),
                        );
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
                });
        });

        if let Some(sid) = open_sid {
            self.open_session_detail(ctx, sid);
        }
    }
}
