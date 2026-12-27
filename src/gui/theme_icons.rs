use crate::foundation::types::{
    GovernanceAction, RestoreCostTier, RingKind, ThermalTier, WatermarkLevel,
};
use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Frame, Margin, Pos2, Rect,
    RichText, Sense, Stroke, StrokeKind, Vec2,
};
use std::fs;

// ============================================================================
// Design Tokens — Deep Obsidian / Slate Pro Dark Theme (#0B1120)
// ============================================================================

pub const BG_CANVAS: Color32 = Color32::from_rgb(11, 17, 32); // #0B1120
pub const BG_HEADER: Color32 = Color32::from_rgb(14, 21, 38); // #0E1526
pub const BG_CARD: Color32 = Color32::from_rgb(18, 27, 46); // #121B2E
pub const BG_ROW_TOOL: Color32 = Color32::from_rgb(22, 33, 56); // #162138
pub const BG_ROW_SUB: Color32 = Color32::from_rgb(15, 23, 40); // #0F1728
pub const BG_ROW_FILE: Color32 = Color32::from_rgb(12, 19, 34); // #0C1322
pub const BG_CONTROL: Color32 = Color32::from_rgb(24, 35, 56); // #182338
pub const BG_CONTROL_HOVER: Color32 = Color32::from_rgb(33, 48, 76); // #21304C
pub const BG_CONTROL_ACTIVE: Color32 = Color32::from_rgb(41, 60, 94); // #293C5E
pub const BG_INPUT: Color32 = Color32::from_rgb(8, 13, 24); // #080D18
pub const BG_TABLE_HEAD: Color32 = Color32::from_rgb(20, 30, 50); // #141E32

pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(30, 44, 70); // #1E2C46
pub const BORDER_CONTROL: Color32 = Color32::from_rgb(44, 62, 95); // #2C3E5F
pub const BORDER_FOCUS: Color32 = Color32::from_rgb(76, 139, 245); // #4C8BF5

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 249); // #F1F5F9
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(156, 173, 199); // #9CADC7
pub const TEXT_MUTED: Color32 = Color32::from_rgb(104, 122, 150); // #687A96

pub const ACCENT_BLUE: Color32 = Color32::from_rgb(59, 130, 246);
pub const ACCENT_BLUE_TEXT: Color32 = Color32::from_rgb(96, 165, 250);
pub const ACCENT_BLUE_BG: Color32 = Color32::from_rgb(22, 41, 74);

pub const ACCENT_CYAN: Color32 = Color32::from_rgb(6, 182, 212);
pub const ACCENT_CYAN_TEXT: Color32 = Color32::from_rgb(34, 211, 238);
pub const ACCENT_CYAN_BG: Color32 = Color32::from_rgb(14, 46, 58);

pub const ACCENT_EMERALD: Color32 = Color32::from_rgb(16, 185, 129);
pub const ACCENT_EMERALD_TEXT: Color32 = Color32::from_rgb(52, 211, 153);
pub const ACCENT_EMERALD_BG: Color32 = Color32::from_rgb(16, 49, 44);

pub const ACCENT_AMBER: Color32 = Color32::from_rgb(245, 158, 11);
pub const ACCENT_AMBER_TEXT: Color32 = Color32::from_rgb(251, 191, 36);
pub const ACCENT_AMBER_BG: Color32 = Color32::from_rgb(56, 41, 19);

pub const ACCENT_ROSE: Color32 = Color32::from_rgb(244, 63, 94);
pub const ACCENT_ROSE_TEXT: Color32 = Color32::from_rgb(251, 113, 133);
pub const ACCENT_ROSE_BG: Color32 = Color32::from_rgb(58, 22, 34);

pub const ACCENT_VIOLET: Color32 = Color32::from_rgb(139, 92, 246);
pub const ACCENT_VIOLET_TEXT: Color32 = Color32::from_rgb(196, 181, 253);
pub const ACCENT_VIOLET_BG: Color32 = Color32::from_rgb(39, 28, 66);

// Solid capsule fills for active filter chips (high-contrast against pure white text on #0B1120)
pub const SOLID_BLUE: Color32 = Color32::from_rgb(37, 99, 235);
pub const SOLID_CYAN: Color32 = Color32::from_rgb(8, 145, 178);
pub const SOLID_EMERALD: Color32 = Color32::from_rgb(5, 150, 105);
pub const SOLID_AMBER: Color32 = Color32::from_rgb(196, 102, 6);
pub const SOLID_ROSE: Color32 = Color32::from_rgb(225, 29, 72);
pub const SOLID_VIOLET: Color32 = Color32::from_rgb(124, 58, 237);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Rings,
    AuditHistory,
    TrashBackup,
    GuardianRules,
    Archive,
}

pub fn ring_color(ring: RingKind) -> Color32 {
    match ring {
        RingKind::AgentState => ACCENT_BLUE,
        RingKind::AgentSprawl => ACCENT_EMERALD,
        RingKind::PatternAndCaches => ACCENT_CYAN,
        RingKind::ModelHub => ACCENT_VIOLET,
        RingKind::ContainerVhdx => ACCENT_AMBER,
    }
}

pub fn ring_badge_letter(ring: RingKind) -> &'static str {
    ring.badge_code()
}

pub fn tier_badge_style(tier: RestoreCostTier) -> (Color32, Color32, &'static str) {
    match tier {
        RestoreCostTier::L0 => (ACCENT_CYAN_BG, ACCENT_CYAN_TEXT, "自动直清"),
        RestoreCostTier::L2 => (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT, "手动"),
        RestoreCostTier::L3 => (ACCENT_VIOLET_BG, ACCENT_VIOLET_TEXT, "核心保护"),
    }
}

pub fn thermal_badge_style(t: ThermalTier) -> (Color32, Color32) {
    match t {
        ThermalTier::Hot => (ACCENT_ROSE_BG, ACCENT_ROSE_TEXT),
        ThermalTier::Warm => (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT),
        ThermalTier::Cold => (ACCENT_CYAN_BG, ACCENT_CYAN_TEXT),
        ThermalTier::Unknown => (BG_CONTROL, TEXT_MUTED),
    }
}

pub fn watermark_color(level: WatermarkLevel) -> (Color32, Color32) {
    match level {
        WatermarkLevel::Healthy => (ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT),
        WatermarkLevel::Warning => (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT),
        WatermarkLevel::Critical => (ACCENT_ROSE_BG, ACCENT_ROSE_TEXT),
    }
}

/// 选中过滤状态下的实色胶囊配色：(实色背景, 亮色描边, 高对比前景色)
pub fn watermark_solid_style(level: WatermarkLevel) -> (Color32, Color32, Color32) {
    match level {
        WatermarkLevel::Healthy => (SOLID_EMERALD, ACCENT_EMERALD_TEXT, Color32::WHITE),
        WatermarkLevel::Warning => (SOLID_AMBER, ACCENT_AMBER_TEXT, Color32::WHITE),
        WatermarkLevel::Critical => (SOLID_ROSE, ACCENT_ROSE_TEXT, Color32::WHITE),
    }
}

/// 五环选中过滤状态下的实色胶囊配色：(实色背景, 亮色描边, 高对比前景色)
pub fn ring_solid_style(ring: RingKind) -> (Color32, Color32, Color32) {
    match ring {
        RingKind::AgentState => (SOLID_BLUE, ACCENT_BLUE_TEXT, Color32::WHITE),
        RingKind::AgentSprawl => (SOLID_EMERALD, ACCENT_EMERALD_TEXT, Color32::WHITE),
        RingKind::PatternAndCaches => (SOLID_CYAN, ACCENT_CYAN_TEXT, Color32::WHITE),
        RingKind::ModelHub => (SOLID_VIOLET, ACCENT_VIOLET_TEXT, Color32::WHITE),
        RingKind::ContainerVhdx => (SOLID_AMBER, ACCENT_AMBER_TEXT, Color32::WHITE),
    }
}

/// 恢复等级/活锁选中过滤状态下的实色配色：(实色背景, 亮色描边, 高对比前景色)
pub fn tier_filter_solid_style(tf: crate::gui::TierFilter) -> (Color32, Color32, Color32) {
    match tf {
        crate::gui::TierFilter::All => (SOLID_BLUE, ACCENT_BLUE_TEXT, Color32::WHITE),
        crate::gui::TierFilter::L0 => (SOLID_CYAN, ACCENT_CYAN_TEXT, Color32::WHITE),
        crate::gui::TierFilter::L2 => (SOLID_AMBER, ACCENT_AMBER_TEXT, Color32::WHITE),
        crate::gui::TierFilter::L3 => (SOLID_VIOLET, ACCENT_VIOLET_TEXT, Color32::WHITE),
        crate::gui::TierFilter::LockedOnly => (SOLID_ROSE, ACCENT_ROSE_TEXT, Color32::WHITE),
    }
}

pub fn tool_brand(tool_id: &str) -> (Color32, &'static str) {
    match tool_id {
        "codex" => (ACCENT_EMERALD, "C"),
        "cursor" => (ACCENT_BLUE, "U"),
        "antigravity" => (ACCENT_VIOLET, "A"),
        "opencode" => (ACCENT_CYAN, "O"),
        "workbuddy" => (ACCENT_AMBER, "W"),
        "claude_code" => (Color32::from_rgb(249, 115, 22), "K"),
        "windsurf" => (Color32::from_rgb(45, 212, 191), "S"),
        "cline" => (Color32::from_rgb(236, 72, 153), "L"),
        _ => (TEXT_SECONDARY, "T"),
    }
}

pub fn action_badge_style(a: GovernanceAction) -> (Color32, Color32) {
    match a {
        GovernanceAction::FastPurge | GovernanceAction::RetainLatestN => {
            (ACCENT_CYAN_BG, ACCENT_CYAN_TEXT)
        }
        GovernanceAction::SameVolumeTrash | GovernanceAction::HardlinkDedup => {
            (ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT)
        }
        GovernanceAction::SafeQuarantine => (ACCENT_BLUE_BG, ACCENT_BLUE_TEXT),
        GovernanceAction::RelocateJunction => (ACCENT_VIOLET_BG, ACCENT_VIOLET_TEXT),
        GovernanceAction::SqliteVacuum
        | GovernanceAction::CursorKvPruneRebuild
        | GovernanceAction::VhdxCompactElevated => {
            (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT)
        }
        GovernanceAction::NtfsCompress
        | GovernanceAction::NtfsLzxCompress
        | GovernanceAction::GitWorktreePrune => (ACCENT_BLUE_BG, ACCENT_BLUE_TEXT),
        GovernanceAction::ManualOnly => (BG_CONTROL, TEXT_MUTED),
    }
}

pub fn strategy_label_str(s: &str) -> &'static str {
    match s {
        "fast_purge" | "direct_delete" => "极速直删",
        "same_volume_trash" => "同盘暂存备份",
        "restore_same_volume_trash" => "暂存还原",
        "purge_same_volume_trash" => "销毁暂存备份",
        "purge_expired_trash" => "到期暂存清理",
        "retain_latest_n" => "保留最新 N 项裁剪",
        "safe_quarantine" => "跨盘安全隔离",
        "relocate_junction" => "跨盘迁移 + Junction",
        "hardlink_dedup" => "同盘硬链接去重",
        "ntfs_compress" => "NTFS 透明压缩",
        "ntfs_decompress" => "NTFS 解压还原",
        "ntfs_lzx_compress" => "NTFS LZX 高压冷压缩",
        "ntfs_lzx_decompress" => "LZX 解压还原",
        "sqlite_vacuum" => "SQLite VACUUM",
        "cursor_kv_prune_rebuild" => "Cursor 库瘦身重建",
        "vhdx_compact_elevated" => "VHDX UAC 紧缩",
        "git_worktree_prune" => "Worktree Prune",
        "restore_quarantine" => "隔离区还原",
        "restore_junction" => "联接回迁",
        "purge_quarantine" => "清空隔离副本",
        "reap_orphan_process" => "结束僵尸进程",
        "enable_wsl_sparse_vhd" => "开启 WSL sparseVhd",
        "install_ai_skill" => "安装 AI Skill/MCP",
        "save_guardian_config" => "保存守护策略",
        "save_rules_config" => "保存清理规则",
        "export_builtin_rules" => "导出默认规则",
        "agent_upsert_rule" => "AI 新增/更新规则",
        "agent_toggle_rule" => "AI 启停规则",
        "agent_remove_rule" => "AI 移除规则",
        "register_sandbox_lease" => "登记沙盒租约",
        "mark_keep_protected" => "写入永久保护",
        "archive_sync" => "归档增量同步",
        "archive_export" => "导出会话 Markdown",
        "manual_only" => "仅诊断 / 保护",
        _ => "治理动作",
    }
}

pub fn source_badge_style(source: &str) -> (Color32, Color32) {
    match source {
        "guardian_auto_low_watermark" => (ACCENT_ROSE_BG, ACCENT_ROSE_TEXT),
        "guardian_auto_scheduled" => (ACCENT_CYAN_BG, ACCENT_CYAN_TEXT),
        "guardian_manual" => (ACCENT_BLUE_BG, ACCENT_BLUE_TEXT),
        "trash_restore" | "undo_operation" => (ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT),
        "trash_purge" | "trash_purge_expired" | "purge_quarantine" => {
            (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT)
        }
        "orphan_reap" => (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT),
        "mcp" => (ACCENT_VIOLET_BG, ACCENT_VIOLET_TEXT),
        "cli" => (BG_CONTROL, ACCENT_CYAN_TEXT),
        "config_change" | "archive" => (BG_CONTROL, TEXT_SECONDARY),
        _ => (ACCENT_BLUE_BG, ACCENT_BLUE_TEXT),
    }
}

pub fn status_badge_style(status: &str, undone: bool) -> (Color32, Color32, &'static str) {
    if undone {
        return (BG_CONTROL, TEXT_MUTED, "已撤销");
    }
    match status {
        "success" => (ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT, "成功"),
        "dry_run" => (ACCENT_CYAN_BG, ACCENT_CYAN_TEXT, "演练"),
        "partial" => (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT, "部分完成"),
        "skipped" => (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT, "已跳过"),
        "failed" => (ACCENT_ROSE_BG, ACCENT_ROSE_TEXT, "失败"),
        _ => (BG_CONTROL, TEXT_SECONDARY, "已完成"),
    }
}

pub fn outcome_badge_style(outcome: &str) -> (Color32, Color32, &'static str) {
    match outcome {
        "deleted" => (ACCENT_CYAN_BG, ACCENT_CYAN_TEXT, "已删除"),
        "purged" => (ACCENT_ROSE_BG, ACCENT_ROSE_TEXT, "已销毁"),
        "trashed" => (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT, "已暂存"),
        "staged_pending" => (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT, "已移动，待核对"),
        "restored_pending" => (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT, "已还原，待核对"),
        "needs_recovery" => (ACCENT_ROSE_BG, ACCENT_ROSE_TEXT, "待恢复"),
        "partial" => (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT, "部分处理"),
        "restored" => (ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT, "已还原"),
        "kept" => (ACCENT_VIOLET_BG, ACCENT_VIOLET_TEXT, "已保留"),
        "deduplicated" => (ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT, "已硬链去重"),
        "skipped" => (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT, "已跳过"),
        "failed" => (ACCENT_ROSE_BG, ACCENT_ROSE_TEXT, "失败"),
        "dry_run" => (BG_CONTROL, ACCENT_CYAN_TEXT, "演练"),
        "updated" => (ACCENT_BLUE_BG, ACCENT_BLUE_TEXT, "已更新"),
        _ => (BG_CONTROL, TEXT_SECONDARY, "已处理"),
    }
}

pub fn setup_chinese_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let candidates = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simsun.ttc",
        "/System/Library/Fonts/PingFang.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    ];
    for p in candidates {
        if let Ok(bytes) = fs::read(p) {
            fonts
                .font_data
                .insert("cjk_system".into(), FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "cjk_system".into());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push("cjk_system".into());
            break;
        }
    }
    ctx.set_fonts(fonts);
}

pub fn setup_theme(ctx: &egui::Context) {
    let mut v = egui::Visuals::dark();
    v.dark_mode = true;
    v.override_text_color = Some(TEXT_PRIMARY);
    v.panel_fill = BG_CANVAS;
    v.window_fill = BG_CARD;
    v.extreme_bg_color = BG_INPUT;
    v.faint_bg_color = BG_ROW_FILE;
    v.code_bg_color = BG_INPUT;

    v.window_corner_radius = CornerRadius::same(12);
    v.window_stroke = Stroke::new(1.0, BORDER_CONTROL);
    v.menu_corner_radius = CornerRadius::same(8);
    v.widgets.noninteractive.bg_fill = BG_CARD;
    v.widgets.noninteractive.weak_bg_fill = BG_CARD;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    v.widgets.inactive.bg_fill = BG_CONTROL;
    v.widgets.inactive.weak_bg_fill = BG_CONTROL;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_CONTROL);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    v.widgets.inactive.corner_radius = CornerRadius::same(6);

    v.widgets.hovered.bg_fill = BG_CONTROL_HOVER;
    v.widgets.hovered.weak_bg_fill = BG_CONTROL_HOVER;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_FOCUS);
    v.widgets.hovered.fg_stroke = Stroke::new(1.2, Color32::WHITE);
    v.widgets.hovered.corner_radius = CornerRadius::same(6);
    v.widgets.hovered.expansion = 0.0;

    v.widgets.active.bg_fill = BG_CONTROL_ACTIVE;
    v.widgets.active.weak_bg_fill = BG_CONTROL_ACTIVE;
    v.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT_BLUE);
    v.widgets.active.fg_stroke = Stroke::new(1.5, Color32::WHITE);
    v.widgets.active.corner_radius = CornerRadius::same(6);
    v.widgets.active.expansion = 0.0;

    v.widgets.open.bg_fill = BG_CONTROL_HOVER;
    v.widgets.open.weak_bg_fill = BG_CONTROL_HOVER;
    v.widgets.open.bg_stroke = Stroke::new(1.0, ACCENT_BLUE);
    v.widgets.open.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    v.widgets.open.corner_radius = CornerRadius::same(6);

    v.selection.bg_fill = Color32::from_rgba_unmultiplied(59, 130, 246, 75);
    v.selection.stroke = Stroke::new(1.0, ACCENT_BLUE_TEXT);
    v.hyperlink_color = ACCENT_BLUE_TEXT;
    v.warn_fg_color = ACCENT_AMBER_TEXT;
    v.error_fg_color = ACCENT_ROSE_TEXT;
    v.striped = false;

    ctx.set_theme(egui::Theme::Dark);
    ctx.set_visuals_of(egui::Theme::Dark, v.clone());
    ctx.set_visuals_of(egui::Theme::Light, v);

    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = Vec2::new(8.0, 6.0);
        style.spacing.button_padding = Vec2::new(10.0, 5.0);
        style.spacing.combo_height = 260.0;
        style.spacing.tooltip_width = 360.0;
        style.spacing.scroll = egui::style::ScrollStyle {
            bar_width: 7.0,
            floating_width: 7.0,
            floating_allocated_width: 0.0,
            foreground_color: true,
            ..egui::style::ScrollStyle::floating()
        };
        style.interaction.tooltip_delay = 0.25;
    });
}

fn seg_dist(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let vx = bx - ax;
    let vy = by - ay;
    let wx = px - ax;
    let wy = py - ay;
    let l2 = vx * vx + vy * vy;
    let t = if l2 == 0.0 {
        0.0
    } else {
        ((wx * vx + wy * vy) / l2).clamp(0.0, 1.0)
    };
    (px - (ax + t * vx)).hypot(py - (ay + t * vy))
}

fn point_in_poly(px: f32, py: f32, poly: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let mut j = poly.len() - 1;
    for i in 0..poly.len() {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        if ((yi > py) != (yj > py)) && (px < (xj - xi) * (py - yi) / (yj - yi + 1e-12) + xi) {
            inside = !inside;
        }
        j = i;
    }
    inside
}

fn build_shield_polygon() -> Vec<(f32, f32)> {
    let mut pts = vec![(0.0f32, -0.64f32), (0.56, -0.45), (0.56, -0.02)];
    let (p0, p1, p2) = ((0.56f32, -0.02f32), (0.54f32, 0.42f32), (0.0f32, 0.68f32));
    let steps = 16usize;
    for i in 1..=steps {
        let t = i as f32 / steps as f32;
        let mt = 1.0 - t;
        pts.push((
            mt * mt * p0.0 + 2.0 * mt * t * p1.0 + t * t * p2.0,
            mt * mt * p0.1 + 2.0 * mt * t * p1.1 + t * t * p2.1,
        ));
    }
    let mirror_len = pts.len() - 1;
    for i in (1..mirror_len).rev() {
        pts.push((-pts[i].0, pts[i].1));
    }
    pts
}

pub fn build_app_icon() -> egui::IconData {
    let size = 128usize;
    let ss = 2usize;
    let px_aa = 1.6 / size as f32;
    let shield_poly = build_shield_polygon();
    let w_pts: [(f32, f32); 5] = [
        (-0.33, -0.19),
        (-0.18, 0.24),
        (0.00, -0.06),
        (0.18, 0.24),
        (0.33, -0.19),
    ];

    let sample = |nx: f32, ny: f32| -> (f32, f32, f32, f32) {
        let half = 0.96f32;
        let rad = 0.44f32;
        let dx = nx.abs() - (half - rad);
        let dy = ny.abs() - (half - rad);
        let d_bg = dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - rad;
        if d_bg > px_aa {
            return (0.0, 0.0, 0.0, 0.0);
        }

        let t = ((nx + ny + 2.0) * 0.25).clamp(0.0, 1.0);
        let (mut r, mut g, mut b) = if t < 0.5 {
            let u = t * 2.0;
            (
                37.0 + (14.0 - 37.0) * u,
                99.0 + (165.0 - 99.0) * u,
                235.0 + (220.0 - 235.0) * u,
            )
        } else {
            let u = (t - 0.5) * 2.0;
            (
                14.0 + (16.0 - 14.0) * u,
                165.0 + (185.0 - 165.0) * u,
                220.0 + (129.0 - 220.0) * u,
            )
        };

        let sheen = (1.0 - (nx + 0.35).hypot(ny + 0.55) * 0.85).max(0.0);
        let sheen = sheen * sheen * 0.14;
        r += (255.0 - r) * sheen;
        g += (255.0 - g) * sheen;
        b += (255.0 - b) * sheen;

        if d_bg > -0.06 && d_bg <= 0.0 {
            let rim = (1.0 - (d_bg + 0.025).abs() / 0.035).max(0.0) * 0.16;
            r += (255.0 - r) * rim;
            g += (255.0 - g) * rim;
            b += (255.0 - b) * rim;
        }

        let mut d_shield = f32::MAX;
        let mut d_shield_sh = f32::MAX;
        let sy = ny - 0.042;
        for i in 0..shield_poly.len() {
            let a = shield_poly[i];
            let b0 = shield_poly[(i + 1) % shield_poly.len()];
            d_shield = d_shield.min(seg_dist(nx, ny, a.0, a.1, b0.0, b0.1));
            d_shield_sh = d_shield_sh.min(seg_dist(nx, sy, a.0, a.1, b0.0, b0.1));
        }

        let mut d_w = f32::MAX;
        let mut d_w_sh = f32::MAX;
        for i in 0..(w_pts.len() - 1) {
            let a = w_pts[i];
            let b0 = w_pts[i + 1];
            d_w = d_w.min(seg_dist(nx, ny, a.0, a.1, b0.0, b0.1));
            d_w_sh = d_w_sh.min(seg_dist(nx, sy, a.0, a.1, b0.0, b0.1));
        }

        let shield_hw = 0.072f32;
        let w_hw = 0.066f32;

        if point_in_poly(nx, ny, &shield_poly) {
            let fill_a = 0.13;
            r = r * (1.0 - fill_a) + 255.0 * fill_a;
            g = g * (1.0 - fill_a) + 255.0 * fill_a;
            b = b * (1.0 - fill_a) + 255.0 * fill_a;
        }

        let d_shadow = (d_shield_sh - shield_hw).min(d_w_sh - w_hw);
        if d_shadow < 0.09 {
            let sh_a = ((0.09 - d_shadow) / 0.14).clamp(0.0, 1.0) * 0.24;
            r = r * (1.0 - sh_a) + 8.0 * sh_a;
            g = g * (1.0 - sh_a) + 18.0 * sh_a;
            b = b * (1.0 - sh_a) + 38.0 * sh_a;
        }

        let d_fg = (d_shield - shield_hw).min(d_w - w_hw);
        let fg_cov = ((0.5 * px_aa - d_fg) / px_aa).clamp(0.0, 1.0);
        if fg_cov > 0.0 {
            r = r * (1.0 - fg_cov) + 250.0 * fg_cov;
            g = g * (1.0 - fg_cov) + 253.0 * fg_cov;
            b = b * (1.0 - fg_cov) + 255.0 * fg_cov;
        }

        let bg_cov = ((0.5 * px_aa - d_bg) / px_aa).clamp(0.0, 1.0);
        (r, g, b, bg_cov)
    };

    let mut rgba = vec![0u8; size * size * 4];
    let inv_ss2 = 1.0 / (ss * ss) as f32;
    let s = size as f32;
    for y in 0..size {
        for x in 0..size {
            let (mut ar, mut ag, mut ab, mut aa) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
            for sy in 0..ss {
                for sx in 0..ss {
                    let fx = x as f32 + (sx as f32 + 0.5) / ss as f32;
                    let fy = y as f32 + (sy as f32 + 0.5) / ss as f32;
                    let nx = (fx / s) * 2.0 - 1.0;
                    let ny = (fy / s) * 2.0 - 1.0;
                    let (cr, cg, cb, ca) = sample(nx, ny);
                    ar += cr * ca;
                    ag += cg * ca;
                    ab += cb * ca;
                    aa += ca;
                }
            }
            aa *= inv_ss2;
            if aa > 1e-4 {
                let idx = (y * size + x) * 4;
                rgba[idx] = (ar * inv_ss2 / aa).round().clamp(0.0, 255.0) as u8;
                rgba[idx + 1] = (ag * inv_ss2 / aa).round().clamp(0.0, 255.0) as u8;
                rgba[idx + 2] = (ab * inv_ss2 / aa).round().clamp(0.0, 255.0) as u8;
                rgba[idx + 3] = (aa * 255.0).round().clamp(0.0, 255.0) as u8;
            }
        }
    }

    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

#[cfg(windows)]
pub fn apply_windows_dark_titlebar() -> bool {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, RECT};
    use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowRect, GetWindowThreadProcessId, IsWindowVisible, SetWindowPos,
        SWP_FRAMECHANGED, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
    };

    struct Ctx {
        pid: u32,
        applied: bool,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let state = &mut *(lparam as *mut Ctx);
        let mut wpid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut wpid);
        if wpid == state.pid && IsWindowVisible(hwnd) != 0 {
            let mut r = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if GetWindowRect(hwnd, &mut r) != 0
                && (r.right - r.left) > 400
                && (r.bottom - r.top) > 300
            {
                let dark: u32 = 1;
                let _ = DwmSetWindowAttribute(hwnd, 20, (&dark as *const u32).cast(), 4);
                let border_bgr: u32 = (70 << 16) | (44 << 8) | 30;
                let _ = DwmSetWindowAttribute(hwnd, 34, (&border_bgr as *const u32).cast(), 4);
                let caption_bgr: u32 = (38 << 16) | (21 << 8) | 14;
                let _ = DwmSetWindowAttribute(hwnd, 35, (&caption_bgr as *const u32).cast(), 4);
                let text_bgr: u32 = (249 << 16) | (245 << 8) | 241;
                let _ = DwmSetWindowAttribute(hwnd, 36, (&text_bgr as *const u32).cast(), 4);
                let _ = SetWindowPos(
                    hwnd,
                    std::ptr::null_mut(),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
                );
                state.applied = true;
            }
        }
        1
    }

    let mut state = Ctx {
        pid: unsafe { GetCurrentProcessId() },
        applied: false,
    };
    unsafe {
        EnumWindows(Some(enum_cb), (&mut state as *mut Ctx) as LPARAM);
    }
    state.applied
}

#[cfg(not(windows))]
pub fn apply_windows_dark_titlebar() -> bool {
    true
}

pub fn paint_chevron(painter: &egui::Painter, center: Pos2, expanded: bool, color: Color32) {
    let s = 3.5;
    let stroke = Stroke::new(1.7, color);
    if expanded {
        painter.line_segment(
            [
                Pos2::new(center.x - s, center.y - s * 0.45),
                Pos2::new(center.x, center.y + s * 0.65),
            ],
            stroke,
        );
        painter.line_segment(
            [
                Pos2::new(center.x, center.y + s * 0.65),
                Pos2::new(center.x + s, center.y - s * 0.45),
            ],
            stroke,
        );
    } else {
        painter.line_segment(
            [
                Pos2::new(center.x - s * 0.45, center.y - s),
                Pos2::new(center.x + s * 0.65, center.y),
            ],
            stroke,
        );
        painter.line_segment(
            [
                Pos2::new(center.x + s * 0.65, center.y),
                Pos2::new(center.x - s * 0.45, center.y + s),
            ],
            stroke,
        );
    }
}

pub fn paint_ring_badge(painter: &egui::Painter, rect: Rect, ring: RingKind) {
    let accent = ring_color(ring);
    let bg = Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 42);
    painter.rect_filled(rect, CornerRadius::same(5), bg);
    painter.rect_stroke(
        rect,
        CornerRadius::same(5),
        Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 140),
        ),
        StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        ring_badge_letter(ring),
        egui::FontId::proportional(9.5),
        accent,
    );
}

pub fn paint_tab_icon(painter: &egui::Painter, rect: Rect, tab: ActiveTab, color: Color32) {
    let stroke = Stroke::new(1.4, color);
    let c = rect.center();
    match tab {
        ActiveTab::Rings => {
            painter.circle_stroke(c, 5.5, stroke);
            painter.circle_stroke(c, 2.4, stroke);
        }
        ActiveTab::GuardianRules => {
            // Shield outline
            let pts = vec![
                Pos2::new(c.x, c.y - 5.5),
                Pos2::new(c.x + 4.8, c.y - 3.0),
                Pos2::new(c.x + 4.2, c.y + 2.2),
                Pos2::new(c.x, c.y + 5.6),
                Pos2::new(c.x - 4.2, c.y + 2.2),
                Pos2::new(c.x - 4.8, c.y - 3.0),
            ];
            painter.add(egui::Shape::closed_line(pts, stroke));
        }
        ActiveTab::AuditHistory => {
            // Clock / audit timeline icon
            painter.circle_stroke(c, 5.3, stroke);
            painter.line_segment([c, Pos2::new(c.x, c.y - 3.0)], stroke);
            painter.line_segment([c, Pos2::new(c.x + 2.7, c.y + 1.2)], stroke);
        }
        ActiveTab::TrashBackup => {
            // Archive / staging backup box icon (lid + body + inner handle)
            let lid = Rect::from_min_max(
                Pos2::new(c.x - 5.5, c.y - 5.0),
                Pos2::new(c.x + 5.5, c.y - 2.3),
            );
            let body = Rect::from_min_max(
                Pos2::new(c.x - 4.7, c.y - 2.3),
                Pos2::new(c.x + 4.7, c.y + 5.0),
            );
            painter.rect_stroke(lid, CornerRadius::same(1), stroke, StrokeKind::Inside);
            painter.rect_stroke(body, CornerRadius::same(1), stroke, StrokeKind::Inside);
            painter.line_segment(
                [Pos2::new(c.x - 1.9, c.y + 1.0), Pos2::new(c.x + 1.9, c.y + 1.0)],
                stroke,
            );
        }
        ActiveTab::Archive => {
            let mc = Pos2::new(c.x - 1.2, c.y - 1.2);
            painter.circle_stroke(mc, 4.0, stroke);
            painter.line_segment(
                [
                    Pos2::new(mc.x + 2.9, mc.y + 2.9),
                    Pos2::new(c.x + 5.0, c.y + 5.0),
                ],
                Stroke::new(1.7, color),
            );
        }
    }
}

pub fn paint_sidebar_toggle_icon(
    painter: &egui::Painter,
    rect: Rect,
    collapsed: bool,
    color: Color32,
) {
    let c = rect.center();
    let box_rect = Rect::from_center_size(c, Vec2::new(14.0, 12.0));
    let stroke = Stroke::new(1.35, color);
    painter.rect_stroke(box_rect, CornerRadius::same(2), stroke, StrokeKind::Inside);
    let div_x = box_rect.left() + 4.8;
    painter.line_segment(
        [
            Pos2::new(div_x, box_rect.top() + 1.0),
            Pos2::new(div_x, box_rect.bottom() - 1.0),
        ],
        stroke,
    );
    // Tiny directional arrow inside the right pane area indicating collapse (<) or expand (>)
    let ax = (div_x + box_rect.right()) * 0.5;
    let ay = c.y;
    let d = 2.0;
    if collapsed {
        painter.line_segment([Pos2::new(ax - d * 0.5, ay - d), Pos2::new(ax + d * 0.7, ay)], stroke);
        painter.line_segment([Pos2::new(ax + d * 0.7, ay), Pos2::new(ax - d * 0.5, ay + d)], stroke);
    } else {
        painter.line_segment([Pos2::new(ax + d * 0.5, ay - d), Pos2::new(ax - d * 0.7, ay)], stroke);
        painter.line_segment([Pos2::new(ax - d * 0.7, ay), Pos2::new(ax + d * 0.5, ay + d)], stroke);
    }
}

pub fn paint_check_mark(painter: &egui::Painter, center: Pos2, size: f32, color: Color32) {
    let stroke = Stroke::new(1.8, color);
    painter.line_segment(
        [
            Pos2::new(center.x - size * 0.42, center.y + size * 0.02),
            Pos2::new(center.x - size * 0.10, center.y + size * 0.35),
        ],
        stroke,
    );
    painter.line_segment(
        [
            Pos2::new(center.x - size * 0.10, center.y + size * 0.35),
            Pos2::new(center.x + size * 0.45, center.y - size * 0.32),
        ],
        stroke,
    );
}

pub fn sleek_checkbox(ui: &mut egui::Ui, checked: &mut bool, label: &str) -> egui::Response {
    let resp = ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let (box_rect, box_resp) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::click());
        let mut clicked = box_resp.clicked();
        let mut hovered = box_resp.hovered();
        let mut combined = box_resp;

        if !label.is_empty() {
            let lbl_resp = ui.add(
                egui::Label::new(
                    RichText::new(label)
                        .size(12.0)
                        .color(if *checked { TEXT_PRIMARY } else { TEXT_SECONDARY }),
                )
                .sense(Sense::click()),
            );
            clicked |= lbl_resp.clicked();
            hovered |= lbl_resp.hovered();
            combined = combined.union(lbl_resp);
        }
        if clicked {
            *checked = !*checked;
        }
        let p = ui.painter();
        let fill = if *checked {
            ACCENT_BLUE
        } else if hovered {
            BG_CONTROL_HOVER
        } else {
            BG_INPUT
        };
        let border = if *checked {
            ACCENT_BLUE_TEXT
        } else if hovered {
            BORDER_FOCUS
        } else {
            BORDER_CONTROL
        };
        p.rect_filled(box_rect, CornerRadius::same(4), fill);
        p.rect_stroke(
            box_rect,
            CornerRadius::same(4),
            Stroke::new(1.1, border),
            StrokeKind::Inside,
        );
        if *checked {
            paint_check_mark(p, box_rect.center(), 9.0, Color32::WHITE);
        }
        (combined, clicked)
    });
    let mut r = resp.inner.0.on_hover_cursor(egui::CursorIcon::PointingHand);
    if resp.inner.1 {
        r.mark_changed();
    }
    r
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriCheckState {
    Unchecked,
    Indeterminate,
    Checked,
}

pub fn sleek_tristate_checkbox(ui: &mut egui::Ui, state: TriCheckState) -> egui::Response {
    let (box_rect, resp) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::click());
    let hovered = resp.hovered();
    let active = state != TriCheckState::Unchecked;
    let p = ui.painter();
    let fill = if active {
        ACCENT_BLUE
    } else if hovered {
        BG_CONTROL_HOVER
    } else {
        BG_INPUT
    };
    let border = if active {
        ACCENT_BLUE_TEXT
    } else if hovered {
        BORDER_FOCUS
    } else {
        BORDER_CONTROL
    };
    p.rect_filled(box_rect, CornerRadius::same(4), fill);
    p.rect_stroke(
        box_rect,
        CornerRadius::same(4),
        Stroke::new(1.1, border),
        StrokeKind::Inside,
    );
    match state {
        TriCheckState::Checked => {
            paint_check_mark(p, box_rect.center(), 9.0, Color32::WHITE);
        }
        TriCheckState::Indeterminate => {
            let c = box_rect.center();
            p.line_segment(
                [Pos2::new(c.x - 4.0, c.y), Pos2::new(c.x + 4.0, c.y)],
                Stroke::new(1.8, Color32::WHITE),
            );
        }
        TriCheckState::Unchecked => {}
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn draw_pill(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) {
    let border = Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 65);
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(99))
        .inner_margin(Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(fg).size(10.5).strong());
        });
}

pub fn blend_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |ca: u8, cb: u8| -> u8 {
        ((ca as f32) * (1.0 - t) + (cb as f32) * t)
            .round()
            .clamp(0.0, 255.0) as u8
    };
    Color32::from_rgb(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()))
}

#[allow(clippy::too_many_arguments)]
fn paint_toggle_surface(
    ui: &mut egui::Ui,
    text: &str,
    font_size: f32,
    pad_x: f32,
    pad_y: f32,
    min_h: f32,
    corner_radius: u8,
    show_dot: bool,
    selected: bool,
    inactive_bg: Color32,
    inactive_border: Color32,
    inactive_hover_border: Color32,
    inactive_fg: Color32,
    solid_bg: Color32,
    solid_border: Color32,
    solid_fg: Color32,
) -> egui::Response {
    let galley = egui::WidgetText::from(RichText::new(text).size(font_size).strong()).into_galley(
        ui,
        Some(egui::TextWrapMode::Extend),
        f32::INFINITY,
        egui::TextStyle::Button,
    );
    let dot_space = if show_dot { 10.0 } else { 0.0 };
    let size = Vec2::new(
        pad_x * 2.0 + dot_space + galley.size().x,
        (pad_y * 2.0 + galley.size().y).max(min_h),
    );
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);

    if ui.is_rect_visible(rect) {
        let hovered = resp.hovered();
        let (fill, border, stroke_w, fg, dot_col) = if selected {
            let f = if hovered {
                blend_color(solid_bg, Color32::WHITE, 0.12)
            } else {
                solid_bg
            };
            let b = if hovered { Color32::WHITE } else { solid_border };
            (f, b, 1.2, solid_fg, solid_fg)
        } else {
            let f = if hovered {
                blend_color(inactive_bg, solid_bg, 0.28)
            } else {
                inactive_bg
            };
            let b = if hovered {
                inactive_hover_border
            } else {
                inactive_border
            };
            let text_col = if hovered { Color32::WHITE } else { inactive_fg };
            (f, b, 1.0, text_col, inactive_fg)
        };

        let p = ui.painter();
        p.rect_filled(rect, CornerRadius::same(corner_radius), fill);
        p.rect_stroke(
            rect,
            CornerRadius::same(corner_radius),
            Stroke::new(stroke_w, border),
            StrokeKind::Inside,
        );
        if show_dot {
            let dot_center = Pos2::new(rect.left() + pad_x + 3.0, rect.center().y);
            p.circle_filled(dot_center, 3.0, dot_col);
        }
        let text_pos = Pos2::new(
            rect.left() + pad_x + dot_space,
            rect.center().y - galley.size().y * 0.5,
        );
        p.add(egui::epaint::TextShape::new(text_pos, galley, fg).with_override_text_color(fg));
    }

    resp
}

/// 可点击的过滤胶囊：未选中为暗底透色胶囊，选中后自动切换为高对比实色胶囊（支持可选前置圆点）
#[allow(clippy::too_many_arguments)]
pub fn filter_capsule(
    ui: &mut egui::Ui,
    text: &str,
    font_size: f32,
    show_dot: bool,
    selected: bool,
    inactive_bg: Color32,
    inactive_fg: Color32,
    solid_bg: Color32,
    solid_border: Color32,
    solid_fg: Color32,
) -> egui::Response {
    let pad_x = if show_dot { 8.5 } else { 8.0 };
    let pad_y = if show_dot { 3.0 } else { 2.5 };
    let inactive_border =
        Color32::from_rgba_unmultiplied(inactive_fg.r(), inactive_fg.g(), inactive_fg.b(), 80);
    let hover_border =
        Color32::from_rgba_unmultiplied(inactive_fg.r(), inactive_fg.g(), inactive_fg.b(), 190);
    paint_toggle_surface(
        ui,
        text,
        font_size,
        pad_x,
        pad_y,
        21.0,
        99,
        show_dot,
        selected,
        inactive_bg,
        inactive_border,
        hover_border,
        inactive_fg,
        solid_bg,
        solid_border,
        solid_fg,
    )
}

/// 可切换状态的实色圆角按钮：未选中为暗底描边按钮，悬停向语义实色过渡，选中后与分区胶囊一致切换为高对比实色填充 + 亮色描边 + 白色文字
#[allow(clippy::too_many_arguments)]
pub fn toggle_btn(
    ui: &mut egui::Ui,
    text: &str,
    selected: bool,
    inactive_bg: Color32,
    inactive_border: Color32,
    inactive_fg: Color32,
    solid_bg: Color32,
    solid_border: Color32,
    solid_fg: Color32,
) -> egui::Response {
    let pad = ui.spacing().button_padding;
    let min_h = ui.spacing().interact_size.y;
    let hover_border =
        Color32::from_rgba_unmultiplied(solid_border.r(), solid_border.g(), solid_border.b(), 200);
    paint_toggle_surface(
        ui,
        text,
        12.0,
        pad.x,
        pad.y,
        min_h,
        6,
        false,
        selected,
        inactive_bg,
        inactive_border,
        hover_border,
        inactive_fg,
        solid_bg,
        solid_border,
        solid_fg,
    )
}

pub fn styled_btn(text: &str, fill: Color32, border: Color32, fg: Color32) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).color(fg).size(12.0).strong())
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(6))
}

pub fn compact_btn(text: &str, fill: Color32, border: Color32, fg: Color32) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).color(fg).size(10.5).strong())
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(5))
}

/// 统一的模态对话框顶栏：左侧显示标题，右上角放置非内容操作（由调用方注入，如复制/刷新）与最右侧关闭按钮。
/// 返回 `true` 表示点击了关闭按钮。
pub fn modal_header_bar(
    ui: &mut egui::Ui,
    title: &str,
    add_extra_right_actions: impl FnOnce(&mut egui::Ui),
) -> bool {
    let mut close_clicked = false;
    let header_h = ui.spacing().interact_size.y.max(28.0);
    ui.allocate_ui_with_layout(
        Vec2::new(ui.available_width(), header_h),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.label(
                RichText::new(title)
                    .color(Color32::WHITE)
                    .size(16.0)
                    .strong(),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 7.0;
                if crate::gui::tooltips::btn_tip(
                    ui.add(styled_btn("关闭", BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY)),
                    "关闭当前窗口 (Esc)",
                    "关闭对话框并返回主界面，不会对磁盘执行任何改动。",
                    "点击此按钮，或直接按键盘 Esc 键快速关闭。",
                )
                .clicked()
                {
                    close_clicked = true;
                }
                add_extra_right_actions(ui);
            });
        },
    );
    ui.add_space(6.0);
    ui.separator();
    ui.add_space(8.0);
    close_clicked
}

/// 统一的模态对话框底部内容操作栏：上方分隔线 + 右对齐内容治理操作按钮。
pub fn modal_footer_bar(ui: &mut egui::Ui, add_right_actions: impl FnOnce(&mut egui::Ui)) {
    ui.add_space(8.0);
    ui.separator();
    ui.add_space(8.0);
    let footer_h = ui.spacing().interact_size.y.max(28.0);
    ui.allocate_ui_with_layout(
        Vec2::new(ui.available_width(), footer_h),
        egui::Layout::right_to_left(egui::Align::Center),
        |ui| {
            ui.spacing_mut().item_spacing.x = 7.0;
            add_right_actions(ui);
        },
    );
}

/// 渲染路径文本：仅当路径为本机系统路径且当前真实存在于磁盘时，渲染为可点击蓝色链接（悬停高亮+下划线+手型光标，点击返回 true 以便用 Explorer 定位打开）；
/// 若为虚拟路径（如 `docker://Containers`）或路径已不存在于磁盘，则渲染为不可点击的置灰只读文本（返回 false）。
pub fn path_link_label(
    ui: &mut egui::Ui,
    path: &str,
    font_size: f32,
    truncate: bool,
    monospace: bool,
) -> bool {
    let is_sys = crate::foundation::platform_fs::is_system_path(path);
    let exists = is_sys && crate::foundation::platform_fs::system_path_exists_cached(path);
    if !exists {
        let mut rt = RichText::new(path).color(TEXT_MUTED).size(font_size);
        if monospace {
            rt = rt.monospace();
        }
        let lbl = if truncate {
            egui::Label::new(rt)
                .selectable(false)
                .sense(Sense::hover())
                .truncate()
        } else {
            egui::Label::new(rt).selectable(true).wrap()
        };
        let resp = ui.add(lbl);
        if is_sys {
            resp.on_hover_ui(|ui| {
                ui.label(
                    RichText::new("路径已不存在，不可在资源管理器中打开")
                        .color(TEXT_MUTED)
                        .size(11.0),
                );
            });
        }
        return false;
    }

    let base_color = Color32::from_rgb(130, 174, 228);
    let mut rt = RichText::new(path).size(font_size);
    if monospace {
        rt = rt.monospace();
    }
    let mut lbl = egui::Label::new(rt)
        .selectable(false)
        .sense(Sense::click());
    lbl = if truncate { lbl.truncate() } else { lbl.wrap() };

    let (galley_pos, galley, resp) = lbl.layout_in_ui(ui);
    if ui.is_rect_visible(resp.rect) {
        let hovered = resp.hovered();
        let color = if hovered {
            ACCENT_BLUE_TEXT
        } else {
            base_color
        };
        let underline = if hovered {
            Stroke::new(1.0, ACCENT_BLUE_TEXT)
        } else {
            Stroke::NONE
        };
        ui.painter().add(
            egui::epaint::TextShape::new(galley_pos, galley, color)
                .with_override_text_color(color)
                .with_underline(underline),
        );
    }
    let resp = crate::gui::tooltips::btn_tip(
        resp,
        "用 Explorer 定位路径",
        format!("在 Windows 资源管理器中打开并高亮选中该路径：\n{path}"),
        "直接点击蓝色路径即可打开目录核对文件，不会修改或删除任何内容。",
    );
    resp.clicked()
}

/// 将 Unix 秒时间戳格式化为本地日期时间 + 相对时长
pub fn format_unix_mtime(ts: f64) -> String {
    if ts <= 0.0 || !ts.is_finite() {
        return "-".into();
    }
    use chrono::{Local, TimeZone};
    let secs = ts as i64;
    let abs_str = Local
        .timestamp_opt(secs, 0)
        .single()
        .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| format!("{secs}"));
    let now = Local::now().timestamp();
    let diff = (now - secs).max(0);
    let rel = if diff < 60 {
        "刚刚".to_string()
    } else if diff < 3600 {
        format!("{} 分钟前", diff / 60)
    } else if diff < 86400 {
        format!("{:.1} 小时前", diff as f64 / 3600.0)
    } else {
        format!("{:.1} 天前", diff as f64 / 86400.0)
    };
    format!("{abs_str} ({rel})")
}
