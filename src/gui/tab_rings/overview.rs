//! 总览、分盘与筛选面板。
use super::{extract_drive_key, summarize_report_for_drive};
use crate::foundation::platform_fs::format_bytes;
use crate::foundation::types::RingKind;
use crate::gui::theme_icons::*;
use crate::gui::tooltips::*;
use crate::gui::{DiskWardenApp, TierFilter};
use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, Pos2, Rect, RichText, Sense, Stroke,
    Vec2,
};

fn ring_capsule_fg(ring: RingKind) -> Color32 {
    match ring {
        RingKind::AgentState => ACCENT_BLUE_TEXT,
        RingKind::AgentSprawl => ACCENT_EMERALD_TEXT,
        RingKind::PatternAndCaches => ACCENT_CYAN_TEXT,
        RingKind::ModelHub => ACCENT_VIOLET_TEXT,
        RingKind::ContainerVhdx => ACCENT_AMBER_TEXT,
    }
}

impl DiskWardenApp {
    /// 统一的五环治理总览与筛选面板（将原先分散在顶栏、双仪表盘和筛选条的三处五环治理控件合而为一）
    pub(super) fn render_unified_rings_panel(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut trigger_history_scan = false;
        let mut trigger_full_scan = false;
        let mut clicked_drive: Option<String> = None;

        let report_snap = self.gov_report.clone();
        let mut scoped_stats = report_snap
            .as_ref()
            .map(|rep| summarize_report_for_drive(rep, self.drive_filter.as_deref()));

        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());

                // 1. 头部：五环磁盘治理标题 + 汇总统计 + 历史热点记忆状态 + 「历史目录快扫」与「全景五环扫描」
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.label(
                        RichText::new("五环磁盘治理")
                            .size(16.5)
                            .strong()
                            .color(Color32::WHITE),
                    );
                    if let Some(stats) = &scoped_stats {
                        let total_lbl = if let Some(df) = self.drive_filter.as_deref() {
                            format!("{df} 总占用 {}", format_bytes(stats.total_disk_bytes))
                        } else {
                            format!("总占用 {}", format_bytes(stats.total_disk_bytes))
                        };
                        draw_pill(ui, &total_lbl, BG_CONTROL, TEXT_SECONDARY);
                        let (rec_bg, rec_fg) = if stats.total_reclaimable_bytes > 0 {
                            (ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT)
                        } else {
                            (BG_CONTROL, TEXT_MUTED)
                        };
                        draw_pill(
                            ui,
                            &format!("可回收 {}", format_bytes(stats.total_reclaimable_bytes)),
                            rec_bg,
                            rec_fg,
                        );
                    }
                    if self.history_summary.total_targets > 0 {
                        let hist_lbl = format!(
                            "历史热点 {} 处",
                            self.history_summary
                                .cleaned_targets
                                .max(self.history_summary.total_targets)
                        );
                        let mode_desc = report_snap
                            .as_ref()
                            .map(|r| match r.scan_mode.as_str() {
                                "history_first" | "history_only" => "当前视图已通过「历史目录快扫」增量刷新（未全盘扫描）",
                                "history_patched" => "清理后已更新受影响的目录和分区水位",
                                _ => "当前视图基于缓存全景快照（重启或清理后不再自动全盘重扫）",
                            })
                            .unwrap_or("已记录历史清理热点目录");
                        let pill_r = ui.scope(|ui| {
                            draw_pill(ui, &hist_lbl, ACCENT_CYAN_BG, ACCENT_CYAN_TEXT);
                        });
                        input_tip(
                            pill_r.response,
                            "历史清理目录热点记忆（免全盘扫优化）",
                            format!(
                                "已记录 {} 个热点目录（其中 {} 个曾清理过，新版累计净释放 {}）。{mode_desc}。",
                                self.history_summary.total_targets,
                                self.history_summary.cleaned_targets,
                                crate::foundation::platform_fs::format_bytes_signed(self.history_summary.cumulative_freed_bytes),
                            ),
                            "日常腾空间请优先点右侧「历史目录快扫」，优先探测高频清理目录；仅在需要探索新目录时再点「全景五环扫描」。",
                        );
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 7.0;
                        if btn_tip_disabled(
                            ui.add_enabled(
                                !self.scanning && self.busy_label.is_none(),
                                styled_btn(
                                    "全景五环扫描",
                                    BG_CONTROL,
                                    BORDER_CONTROL,
                                    TEXT_PRIMARY,
                                ),
                            ),
                            "全景五环磁盘扫描（按需深度发现）",
                            "并发测绘本机全部五环磁盘资产（客户端状态、Agent 沙盒/Worktree、临时与构建缓存、本地大模型、容器与 VHDX），并把新发现的可回收目录记入历史热点库。全盘扫描会读取较多目录，日常腾空间请优先用左侧「历史目录快扫」。",
                            "仅当怀疑出现了此前未清理过的新磁盘黑洞、或刚新增大量工作区规则时点击全盘探索；常规清理后视图会自动本地更新，无需每次重扫。",
                            if self.scanning {
                                "正在执行扫描，请等待本次扫描完成。"
                            } else {
                                "当前有后台任务正在执行，请等待完成后再扫描。"
                            },
                        )
                        .clicked()
                        {
                            trigger_full_scan = true;
                        }
                        if btn_tip_disabled(
                            ui.add_enabled(
                                !self.scanning && self.busy_label.is_none(),
                                styled_btn(
                                    "历史目录快扫",
                                    ACCENT_BLUE,
                                    ACCENT_BLUE_TEXT,
                                    Color32::WHITE,
                                ),
                            ),
                            "优先按历史清理目录极速快扫（免全盘扫描）",
                            format!(
                                "直接跳过全盘目录遍历，优先定向复查历史上清理过或已知的高产热点目录（当前已记忆 {} 处，优先聚焦当前选中盘或低水位告警盘），把最新体积与风控锁实时合并到下方列表。",
                                self.history_summary.total_targets
                            ),
                            "点击即可刷新已知清理目录并快速腾出空间，大幅减少磁盘 I/O；若尚无任何历史记录会自动引导执行一次全景扫描。",
                            if self.scanning {
                                "正在执行扫描，请等待本次扫描完成。"
                            } else {
                                "当前有后台任务正在执行，请等待完成后再快扫。"
                            },
                        )
                        .clicked()
                        {
                            trigger_history_scan = true;
                        }
                        if self.scanning {
                            ui.label(
                                RichText::new(if self.scanning_history {
                                    "历史快扫中..."
                                } else {
                                    "五环扫描中..."
                                })
                                .color(ACCENT_AMBER_TEXT)
                                .size(11.5),
                            );
                            ui.spinner();
                        } else if let Some(lbl) = &self.busy_label {
                            ui.label(RichText::new(lbl).color(ACCENT_BLUE_TEXT).size(11.5));
                            ui.spinner();
                        }
                    });
                });

                ui.add_space(7.0);
                let line_w = ui.available_width();
                let (lr1, _) = ui.allocate_exact_size(Vec2::new(line_w, 1.0), Sense::hover());
                ui.painter().line_segment(
                    [Pos2::new(lr1.left(), lr1.center().y), Pos2::new(lr1.right(), lr1.center().y)],
                    Stroke::new(1.0, BORDER_SUBTLE),
                );
                ui.add_space(7.0);

                // 2. 分区水位灯带（点击按盘符过滤，选中实色胶囊）
                if !self.drives.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.spacing_mut().item_spacing.y = 4.0;
                        ui.label(
                            RichText::new("分区水位:")
                                .color(TEXT_SECONDARY)
                                .size(11.2)
                                .strong(),
                        );
                        for d in &self.drives {
                            let drive_key = extract_drive_key(&d.drive)
                                .unwrap_or_else(|| d.drive.trim().to_ascii_uppercase());
                            let active = self.drive_filter.as_deref() == Some(drive_key.as_str());
                            let (bg, fg) = watermark_color(d.level);
                            let (solid_bg, solid_border, solid_fg) = watermark_solid_style(d.level);
                            let label = format!(
                                "{} 剩 {} ({:.0}%)",
                                d.drive,
                                format_bytes(d.free_bytes),
                                d.used_percent
                            );
                            let tip = drive_capsule_guide(d, active);
                            if attach_btn_tooltip(
                                filter_capsule(
                                    ui,
                                    &label,
                                    10.8,
                                    true,
                                    active,
                                    bg,
                                    fg,
                                    solid_bg,
                                    solid_border,
                                    solid_fg,
                                ),
                                &tip,
                            )
                            .clicked()
                            {
                                clicked_drive = Some(drive_key);
                            }
                        }
                    });
                    ui.add_space(7.0);
                }

                // 若本帧点击了分区水位胶囊，立即生效并重算当前盘统计，使下方五环、清理数据与表格同帧同步
                if let Some(dk) = clicked_drive.take() {
                    self.drive_filter = if self.drive_filter.as_deref() == Some(dk.as_str()) {
                        None
                    } else {
                        Some(dk)
                    };
                    scoped_stats = report_snap
                        .as_ref()
                        .map(|rep| summarize_report_for_drive(rep, self.drive_filter.as_deref()));
                    ctx.request_repaint();
                }

                // 3. 五环空间占比条 + 唯一合并后的五环统计筛选胶囊（随选定磁盘实时同步更新）
                if let Some(stats) = &scoped_stats {
                    let total = stats.total_disk_bytes.max(1) as f32;
                    let bar_w = ui.available_width().max(200.0);
                    let (bar_rect, _) =
                        ui.allocate_exact_size(Vec2::new(bar_w, 8.0), Sense::hover());
                    ui.painter()
                        .rect_filled(bar_rect, CornerRadius::same(4), BG_INPUT);

                    let mut cur_x = bar_rect.left();
                    for rk in RingKind::ALL {
                        let Some(s) = stats.ring_summary(rk) else {
                            continue;
                        };
                        if s.total_disk_bytes == 0 {
                            continue;
                        }
                        let frac = (s.total_disk_bytes as f32 / total).clamp(0.015, 1.0);
                        let seg_w = (bar_w * frac).min(bar_rect.right() - cur_x);
                        if seg_w <= 0.5 {
                            continue;
                        }
                        let seg_rect = Rect::from_min_max(
                            Pos2::new(cur_x, bar_rect.top()),
                            Pos2::new(cur_x + seg_w, bar_rect.bottom()),
                        );
                        let col = ring_color(rk);
                        let seg_col = match self.ring_filter {
                            Some(active_rk) if active_rk != rk => {
                                Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 90)
                            }
                            _ => col,
                        };
                        ui.painter()
                            .rect_filled(seg_rect, CornerRadius::same(3), seg_col);
                        let seg_tip = ring_filter_guide(rk, self.ring_filter == Some(rk), Some(s));
                        if attach_btn_tooltip(
                            ui.interact(
                                seg_rect,
                                ui.id().with(("unified_ring_bar", rk.code())),
                                Sense::click(),
                            ),
                            &seg_tip,
                        )
                        .clicked()
                        {
                            self.ring_filter = if self.ring_filter == Some(rk) {
                                None
                            } else {
                                Some(rk)
                            };
                        }
                        cur_x += seg_w + 1.5;
                    }
                    ui.add_space(6.0);
                }

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.spacing_mut().item_spacing.y = 5.0;

                    let all_active = self.ring_filter.is_none();
                    let all_label = if let Some(stats) = &scoped_stats {
                        if stats.total_disk_bytes > 0 || self.drive_filter.is_some() {
                            format!("全部五环 {}", format_bytes(stats.total_disk_bytes))
                        } else {
                            "全部五环".to_string()
                        }
                    } else {
                        "全部五环".to_string()
                    };
                    if btn_tip(
                        filter_capsule(
                            ui,
                            &all_label,
                            11.0,
                            false,
                            all_active,
                            BG_CONTROL,
                            TEXT_SECONDARY,
                            SOLID_BLUE,
                            ACCENT_BLUE_TEXT,
                            Color32::WHITE,
                        ),
                        "显示全部五环资产",
                        "取消按五环分类筛选，同时展示客户端状态、Agent 沙盒/Worktree、临时与构建缓存、本地大模型、容器与 VHDX 全部五个环的资产。",
                        if all_active {
                            "当前已显示全部五环；点击右侧任一环胶囊可聚焦单环排查。"
                        } else {
                            "点击立即取消单环过滤，恢复查看全部五环治理项。"
                        },
                    )
                    .clicked()
                    {
                        self.ring_filter = None;
                    }

                    for rk in RingKind::ALL {
                        let active = self.ring_filter == Some(rk);
                        let summary = scoped_stats.as_ref().and_then(|s| s.ring_summary(rk));
                        let sb_cache_info = scoped_stats.as_ref().and_then(|st| {
                            (rk == RingKind::PatternAndCaches && st.sandbox_cache_disk_bytes > 0)
                                .then_some((
                                    st.sandbox_cache_count,
                                    st.sandbox_cache_disk_bytes,
                                    st.sandbox_cache_reclaimable_bytes,
                                ))
                        });
                        let ring_prefix = format!("{} {}", rk.badge_code(), rk.label());
                        let capsule_text = if let Some((_, sb_disk, sb_rec)) = sb_cache_info {
                            match summary {
                                Some(s) if s.total_disk_bytes > 0 => {
                                    format!(
                                        "{} {} (+沙盒 {})",
                                        ring_prefix,
                                        format_bytes(s.total_disk_bytes),
                                        format_bytes(sb_disk)
                                    )
                                }
                                _ if sb_rec > 0 => {
                                    format!(
                                        "{} 含沙盒 {} (省 {})",
                                        ring_prefix,
                                        format_bytes(sb_disk),
                                        format_bytes(sb_rec)
                                    )
                                }
                                _ => format!("{} 含沙盒 {}", ring_prefix, format_bytes(sb_disk)),
                            }
                        } else {
                            match summary {
                                Some(s) if s.total_disk_bytes > 0 && s.total_reclaimable_bytes > 0 => {
                                    format!(
                                        "{} {} (省 {})",
                                        ring_prefix,
                                        format_bytes(s.total_disk_bytes),
                                        format_bytes(s.total_reclaimable_bytes)
                                    )
                                }
                                Some(s) if s.total_disk_bytes > 0 => {
                                    format!("{} {}", ring_prefix, format_bytes(s.total_disk_bytes))
                                }
                                Some(_) => format!("{} 0 B", ring_prefix),
                                None => ring_prefix,
                            }
                        };
                        let (solid_bg, solid_border, solid_fg) = ring_solid_style(rk);
                        let mut ring_tip = ring_filter_guide(rk, active, summary);
                        if let Some((sb_cnt, sb_disk, sb_rec)) = sb_cache_info {
                            ring_tip.effect.push_str(&format!(
                                " 另在 Agent 沙盒/Worktree 内部检出 {sb_cnt} 处构建缓存（共 {}，可单独清理 {} 而不删除沙盒；不重复计入「全部五环」总占用）。",
                                format_bytes(sb_disk),
                                format_bytes(sb_rec)
                            ));
                        }
                        if attach_btn_tooltip(
                            filter_capsule(
                                ui,
                                &capsule_text,
                                10.8,
                                true,
                                active,
                                BG_CONTROL,
                                ring_capsule_fg(rk),
                                solid_bg,
                                solid_border,
                                solid_fg,
                            ),
                            &ring_tip,
                        )
                        .clicked()
                        {
                            self.ring_filter = if active { None } else { Some(rk) };
                        }
                    }
                });

                ui.add_space(7.0);
                let line_w2 = ui.available_width();
                let (lr2, _) = ui.allocate_exact_size(Vec2::new(line_w2, 1.0), Sense::hover());
                ui.painter().line_segment(
                    [Pos2::new(lr2.left(), lr2.center().y), Pos2::new(lr2.right(), lr2.center().y)],
                    Stroke::new(1.0, BORDER_SUBTLE),
                );
                ui.add_space(7.0);

                // 4. 恢复成本等级（随磁盘与五环筛选同步更新可清理体积）+ 关键词搜索 + 盘符/重置快捷操作
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.spacing_mut().item_spacing.y = 5.0;

                    let (l0_hint, l2_hint, l3_hint) = scoped_stats
                        .as_ref()
                        .map(|stats| {
                            let (l0, l2, l3, _) = stats.tier_breakdown(self.ring_filter);
                            (Some(l0), Some(l2), Some(l3))
                        })
                        .unwrap_or((None, None, None));
                    let show_zero = self.drive_filter.is_some() || self.ring_filter.is_some();
                    let l0_lbl = match l0_hint {
                        Some(b) if b > 0 || show_zero => format!("自动直清 {}", format_bytes(b)),
                        _ => "自动直清".to_string(),
                    };
                    let l2_lbl = match l2_hint {
                        Some(b) if b > 0 || show_zero => format!("手动处理 {}", format_bytes(b)),
                        _ => "手动处理".to_string(),
                    };

                    for (tf, lbl) in [
                        (TierFilter::All, "全部等级".to_string()),
                        (TierFilter::L0, l0_lbl),
                        (TierFilter::L2, l2_lbl),
                        (TierFilter::L3, "核心保护".to_string()),
                        (TierFilter::LockedOnly, "活锁/引用".to_string()),
                    ] {
                        let active = self.tier_filter == tf;
                        let (solid_bg, solid_border, solid_fg) = tier_filter_solid_style(tf);
                        let bytes_hint = match tf {
                            TierFilter::L0 => l0_hint,
                            TierFilter::L2 => l2_hint,
                            TierFilter::L3 => l3_hint,
                            _ => None,
                        };
                        let tier_tip = tier_filter_guide(tf, active, bytes_hint);
                        if attach_btn_tooltip(
                            toggle_btn(
                                ui,
                                &lbl,
                                active,
                                BG_CONTROL,
                                BORDER_CONTROL,
                                TEXT_SECONDARY,
                                solid_bg,
                                solid_border,
                                solid_fg,
                            ),
                            &tier_tip,
                        )
                        .clicked()
                        {
                            self.tier_filter = if active && tf != TierFilter::All {
                                TierFilter::All
                            } else {
                                tf
                            };
                        }
                    }

                    input_tip(
                        ui.add(
                            egui::TextEdit::singleline(&mut self.ring_search)
                                .desired_width(190.0)
                                .text_color(TEXT_PRIMARY)
                                .hint_text("过滤名称或路径..."),
                        ),
                        "关键词实时过滤",
                        "按资产名称、完整路径或诊断说明进行模糊匹配（不区分大小写），若子节点匹配则父节点也会保留以便展开。",
                        "直接输入关键词（如 temp、cargo、docker、worktree）即时筛选；清空输入框即恢复全部显示。",
                    );

                    if let Some(df) = self.drive_filter.clone() {
                        let (solid_bg, solid_border, solid_fg) = self
                            .drives
                            .iter()
                            .find(|d| extract_drive_key(&d.drive).as_deref() == Some(df.as_str()))
                            .map(|d| watermark_solid_style(d.level))
                            .unwrap_or((SOLID_BLUE, ACCENT_BLUE_TEXT, Color32::WHITE));
                        if btn_tip(
                            filter_capsule(
                                ui,
                                &format!("磁盘 {df} ×"),
                                10.8,
                                false,
                                true,
                                BG_CONTROL,
                                TEXT_SECONDARY,
                                solid_bg,
                                solid_border,
                                solid_fg,
                            ),
                            format!("清除磁盘 {df} 过滤"),
                            format!("当前五环汇总、清理数据、表格和底部「一键选」均仅限定在 {df} 盘范围内。"),
                            format!("点击此胶囊即可取消 {df} 盘过滤，恢复查看本机全部磁盘分区的治理项。"),
                        )
                        .clicked()
                        {
                            self.drive_filter = None;
                            ctx.request_repaint();
                        }
                    }

                    let any_filter = self.drive_filter.is_some()
                        || self.ring_filter.is_some()
                        || self.tier_filter != TierFilter::All
                        || !self.ring_search.trim().is_empty();
                    if any_filter
                        && btn_tip(
                            ui.add(styled_btn(
                                "重置筛选",
                                BG_CONTROL,
                                BORDER_CONTROL,
                                TEXT_SECONDARY,
                            )),
                            "重置全部筛选条件",
                            "一键清除当前的磁盘盘符、五环分类、恢复等级及关键词搜索框，恢复展示完整五环资产。",
                            "点击立即清空全部筛选条件。",
                        )
                        .clicked()
                    {
                        self.drive_filter = None;
                        self.ring_filter = None;
                        self.tier_filter = TierFilter::All;
                        self.ring_search.clear();
                        ctx.request_repaint();
                    }
                });
            });

        if trigger_history_scan {
            self.start_history_scan(ctx);
        } else if trigger_full_scan {
            self.start_full_scan(ctx);
        }
    }
}
