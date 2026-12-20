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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Rings,
    GuardianRules,
    HistoryTrash,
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
    match ring {
        RingKind::AgentState => "R1",
        RingKind::AgentSprawl => "R2",
        RingKind::PatternAndCaches => "R3",
        RingKind::ModelHub => "R4",
        RingKind::ContainerVhdx => "R5",
    }
}

pub fn tier_badge_style(tier: RestoreCostTier) -> (Color32, Color32, &'static str) {
    match tier {
        RestoreCostTier::L0 => (ACCENT_CYAN_BG, ACCENT_CYAN_TEXT, "L0 直清"),
        RestoreCostTier::L1 => (ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT, "L1 暂存"),
        RestoreCostTier::L2 => (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT, "L2 手动"),
        RestoreCostTier::L3 => (ACCENT_VIOLET_BG, ACCENT_VIOLET_TEXT, "L3 保护"),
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
        GovernanceAction::SqliteVacuum | GovernanceAction::VhdxCompactElevated => {
            (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT)
        }
        GovernanceAction::NtfsCompress | GovernanceAction::GitWorktreePrune => {
            (ACCENT_BLUE_BG, ACCENT_BLUE_TEXT)
        }
        GovernanceAction::ManualOnly => (BG_CONTROL, TEXT_MUTED),
    }
}

pub fn strategy_label_str(s: &str) -> &'static str {
    match s {
        "fast_purge" | "direct_delete" => "极速直删",
        "same_volume_trash" => "同盘瞬移暂存",
        "retain_latest_n" => "保留最新 N 项裁剪",
        "safe_quarantine" => "跨盘安全隔离",
        "relocate_junction" => "跨盘迁移 + Junction",
        "hardlink_dedup" => "同盘硬链接去重",
        "ntfs_compress" => "NTFS 透明压缩",
        "ntfs_decompress" => "NTFS 解压还原",
        "sqlite_vacuum" => "SQLite VACUUM",
        "vhdx_compact_elevated" => "VHDX UAC 紧缩",
        "git_worktree_prune" => "Worktree Prune",
        "restore_quarantine" => "隔离区还原",
        "restore_junction" => "联接回迁",
        "purge_quarantine" => "清空隔离副本",
        _ => "治理动作",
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

pub fn build_app_icon() -> egui::IconData {
    let size = 64usize;
    let mut rgba = vec![0u8; size * size * 4];
    let r = 14.0f32;
    let s = size as f32;

    for y in 0..size {
        for x in 0..size {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;
            let dx = (fx - s * 0.5).abs() - (s * 0.5 - r);
            let dy = (fy - s * 0.5).abs() - (s * 0.5 - r);
            let dist = dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - r;
            let alpha = (0.5 - dist).clamp(0.0, 1.0);
            if alpha <= 0.0 {
                continue;
            }
            let t = ((fx + fy) / (2.0 * s)).clamp(0.0, 1.0);
            let mut cr = 37.0 + (16.0 - 37.0) * t;
            let mut cg = 99.0 + (185.0 - 99.0) * t;
            let mut cb = 235.0 + (129.0 - 235.0) * t;

            // Crisp geometric white shield + warden 'W' / disk-ring emblem
            let nx = (fx - s * 0.5) / (s * 0.5);
            let ny = (fy - s * 0.5) / (s * 0.5);
            let ax = nx.abs();
            // Shield outline: arched top + tapered bottom tip
            let top_y = -0.56 + ax * 0.22;
            let bot_y = 0.62 - ax * 1.08;
            let in_shield = ax <= 0.56 && ny >= top_y && ny <= bot_y;
            let on_shield_border = in_shield
                && (ax >= 0.44 || (ny - top_y) <= 0.11 || (bot_y - ny) <= 0.12);
            // Inner crisp geometric 'W' warden crest
            let w_arm = (ny - (-0.18 + (ax - 0.26).abs() * 1.45)).abs() <= 0.085
                && ax <= 0.34
                && ny >= -0.22
                && ny <= 0.26;
            let w_center_peak = ax <= 0.11 && (ny - (-0.06 + ax * 1.45)).abs() <= 0.085;

            if on_shield_border || w_arm || w_center_peak {
                cr = 250.0;
                cg = 252.0;
                cb = 255.0;
            }
            let idx = (y * size + x) * 4;
            rgba[idx] = cr.round() as u8;
            rgba[idx + 1] = cg.round() as u8;
            rgba[idx + 2] = cb.round() as u8;
            rgba[idx + 3] = (alpha * 255.0).round() as u8;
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
        ActiveTab::HistoryTrash => {
            painter.circle_stroke(c, 5.3, stroke);
            painter.line_segment([c, Pos2::new(c.x, c.y - 3.0)], stroke);
            painter.line_segment([c, Pos2::new(c.x + 2.7, c.y + 1.2)], stroke);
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
        (box_resp, clicked)
    });
    let mut r = resp.inner.0;
    if resp.inner.1 {
        r.mark_changed();
    }
    r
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

pub fn styled_btn(text: &str, fill: Color32, border: Color32, fg: Color32) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).color(fg).size(12.0).strong())
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(6))
}
