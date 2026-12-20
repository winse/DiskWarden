use crate::archive::{ArchiveSearchEngine, ArchiveStore, ArchiveSyncEngine};
use crate::config::AgentVaultConfig;
use crate::diff_store::DiffStore;
use crate::models::{
    ArchiveStats, AssetNode, DiffReport, DiskDriveInfo, OptimizationTarget, PreflightReport,
    ScanReport, SearchHit, SessionDetail, SessionSummary, SyncSummary,
};
use crate::optimizer::InPlaceOptimizer;
use crate::platform_fs::{format_bytes, format_bytes_signed, list_disk_drives};
use crate::scanner::{summarize_tool_metrics, AssetScanner};
use eframe::egui::{
    self, Align, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Frame, Layout,
    Margin, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, StrokeKind, Vec2,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;

// ============================================================================
// Design Tokens — Deep Obsidian / Slate Pro Dark Theme
// ============================================================================

const BG_CANVAS: Color32 = Color32::from_rgb(11, 17, 32); // #0B1120
const BG_HEADER: Color32 = Color32::from_rgb(14, 21, 38); // #0E1526
const BG_CARD: Color32 = Color32::from_rgb(18, 27, 46); // #121B2E
const BG_ROW_TOOL: Color32 = Color32::from_rgb(22, 33, 56); // #162138
const BG_ROW_SUB: Color32 = Color32::from_rgb(15, 23, 40); // #0F1728
const BG_ROW_FILE: Color32 = Color32::from_rgb(12, 19, 34); // #0C1322
const BG_CONTROL: Color32 = Color32::from_rgb(24, 35, 56); // #182338
const BG_CONTROL_HOVER: Color32 = Color32::from_rgb(33, 48, 76); // #21304C
const BG_CONTROL_ACTIVE: Color32 = Color32::from_rgb(41, 60, 94); // #293C5E
const BG_INPUT: Color32 = Color32::from_rgb(8, 13, 24); // #080D18
const BG_TABLE_HEAD: Color32 = Color32::from_rgb(20, 30, 50); // #141E32

const BORDER_SUBTLE: Color32 = Color32::from_rgb(30, 44, 70); // #1E2C46
const BORDER_CONTROL: Color32 = Color32::from_rgb(44, 62, 95); // #2C3E5F
const BORDER_FOCUS: Color32 = Color32::from_rgb(76, 139, 245); // #4C8BF5

const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 249); // #F1F5F9
const TEXT_SECONDARY: Color32 = Color32::from_rgb(156, 173, 199); // #9CADC7
const TEXT_MUTED: Color32 = Color32::from_rgb(104, 122, 150); // #687A96

const ACCENT_BLUE: Color32 = Color32::from_rgb(59, 130, 246); // #3B82F6
const ACCENT_BLUE_TEXT: Color32 = Color32::from_rgb(96, 165, 250); // #60A5FA
const ACCENT_BLUE_BG: Color32 = Color32::from_rgb(22, 41, 74);

const ACCENT_EMERALD: Color32 = Color32::from_rgb(16, 185, 129); // #10B981
const ACCENT_EMERALD_TEXT: Color32 = Color32::from_rgb(52, 211, 153); // #34D399
const ACCENT_EMERALD_BG: Color32 = Color32::from_rgb(16, 49, 44);

const ACCENT_AMBER: Color32 = Color32::from_rgb(245, 158, 11); // #F59E0B
const ACCENT_AMBER_TEXT: Color32 = Color32::from_rgb(251, 191, 36); // #FBBF24
const ACCENT_AMBER_BG: Color32 = Color32::from_rgb(56, 41, 19);

const ACCENT_ROSE: Color32 = Color32::from_rgb(244, 63, 94); // #F43F5E
const ACCENT_ROSE_TEXT: Color32 = Color32::from_rgb(251, 113, 133); // #FB7185
const ACCENT_ROSE_BG: Color32 = Color32::from_rgb(58, 22, 34);

const ACCENT_VIOLET: Color32 = Color32::from_rgb(139, 92, 246); // #8B5CF6
const ACCENT_CYAN: Color32 = Color32::from_rgb(6, 182, 212); // #06B6D4

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Scanner,
    History,
    Archive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScannerFilter {
    All,
    SafeOnly,
    AlertsOnly,
}

#[derive(Debug, Clone)]
struct SelectedEntry {
    path: String,
    tool_id: String,
    name: String,
    strategy: String,
    clear_children_only: bool,
    estimated_bytes: u64,
}

enum BgEvent {
    ScanToolDone {
        node: AssetNode,
        reclaimable: u64,
    },
    ScanFinished(ScanReport),
    PreflightDone(PreflightReport),
    OptimizeDone(Result<DiffReport, String>),
    UndoDone(Result<DiffReport, String>),
    PurgeDone(Result<DiffReport, String>),
    SyncDone(SyncSummary),
    ArchiveLoaded {
        stats: ArchiveStats,
        sessions: Vec<SessionSummary>,
        total_sessions: usize,
        hits: Vec<SearchHit>,
        search_error: Option<String>,
    },
    SessionDetailLoaded(Option<SessionDetail>),
}

fn tool_brand(tool_id: &str) -> (Color32, &'static str) {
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

fn strategy_label(s: &str) -> &'static str {
    match s {
        "ntfs_compress" => "NTFS 透明压缩 (可逆)",
        "ntfs_decompress" => "NTFS 解压还原",
        "sqlite_vacuum" => "SQLite 原地 VACUUM",
        "safe_quarantine" => "安全移入隔离区 (可还原)",
        "direct_delete" => "直接清理删除 (不可逆)",
        "purge_quarantine" => "彻底清空隔离副本",
        "relocate_junction" => "跨盘迁移 + Junction",
        "restore_quarantine" => "从隔离区还原",
        "restore_junction" => "卸载联接并回迁",
        _ => "NTFS 透明压缩 (可逆)",
    }
}

fn strategy_badge_style(s: &str) -> (Color32, Color32) {
    match s {
        "direct_delete" | "purge_quarantine" => (ACCENT_ROSE_BG, ACCENT_ROSE_TEXT),
        "safe_quarantine" => (ACCENT_BLUE_BG, ACCENT_BLUE_TEXT),
        "relocate_junction" => (Color32::from_rgb(39, 28, 66), Color32::from_rgb(196, 181, 253)),
        "sqlite_vacuum" => (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT),
        _ => (ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT),
    }
}

fn default_strategy_for(node: &AssetNode) -> String {
    if node.cleanup_tier == "safe" {
        return "safe_quarantine".into();
    }
    if node.is_sqlite {
        if let Some(h) = &node.sqlite_health {
            if h.reclaimable_bytes >= 1024 * 1024 || h.reclaimable_ratio >= 0.05 {
                return "sqlite_vacuum".into();
            }
        }
    }
    "ntfs_compress".into()
}

// ============================================================================
// Fonts, Theme & Windows Dark Titlebar + App Icon
// ============================================================================

fn setup_chinese_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let candidates = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simsun.ttc",
        "/System/Library/Fonts/PingFang.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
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

fn build_obsidian_visuals() -> egui::Visuals {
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
    v.window_shadow = egui::epaint::Shadow {
        offset: [0, 12],
        blur: 28,
        spread: 0,
        color: Color32::from_black_alpha(150),
    };
    v.popup_shadow = egui::epaint::Shadow {
        offset: [0, 8],
        blur: 20,
        spread: 0,
        color: Color32::from_black_alpha(140),
    };

    // Noninteractive (labels, separators, frames)
    v.widgets.noninteractive.bg_fill = BG_CARD;
    v.widgets.noninteractive.weak_bg_fill = BG_CARD;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    // Inactive interactive controls (buttons, comboboxes, scrollbars)
    v.widgets.inactive.bg_fill = BG_CONTROL;
    v.widgets.inactive.weak_bg_fill = BG_CONTROL;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_CONTROL);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    v.widgets.inactive.corner_radius = CornerRadius::same(6);

    // Hovered controls
    v.widgets.hovered.bg_fill = BG_CONTROL_HOVER;
    v.widgets.hovered.weak_bg_fill = BG_CONTROL_HOVER;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_FOCUS);
    v.widgets.hovered.fg_stroke = Stroke::new(1.2, Color32::WHITE);
    v.widgets.hovered.corner_radius = CornerRadius::same(6);
    v.widgets.hovered.expansion = 0.0;

    // Active / pressed controls
    v.widgets.active.bg_fill = BG_CONTROL_ACTIVE;
    v.widgets.active.weak_bg_fill = BG_CONTROL_ACTIVE;
    v.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT_BLUE);
    v.widgets.active.fg_stroke = Stroke::new(1.5, Color32::WHITE);
    v.widgets.active.corner_radius = CornerRadius::same(6);
    v.widgets.active.expansion = 0.0;

    // Open ComboBox / menus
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
    v
}

fn setup_theme(ctx: &egui::Context) {
    let visuals = build_obsidian_visuals();
    // 强制锁定暗色主题，并同时覆写 Dark/Light 两套 Visuals，防止 Windows 浅色系统主题把控件重置为白底黑字
    ctx.set_theme(egui::Theme::Dark);
    ctx.set_visuals_of(egui::Theme::Dark, visuals.clone());
    ctx.set_visuals_of(egui::Theme::Light, visuals);

    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = Vec2::new(8.0, 6.0);
        style.spacing.button_padding = Vec2::new(11.0, 5.5);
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

/// 生成 64×64 圆角渐变 AgentVault 窗口图标（替代默认灰色 'e' 图标）
fn build_app_icon() -> egui::IconData {
    let size = 64usize;
    let mut rgba = vec![0u8; size * size * 4];
    let r = 14.0f32;
    let s = size as f32;

    for y in 0..size {
        for x in 0..size {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;
            // Signed distance to rounded square
            let dx = (fx - s * 0.5).abs() - (s * 0.5 - r);
            let dy = (fy - s * 0.5).abs() - (s * 0.5 - r);
            let dist = dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - r;
            let alpha = (0.5 - dist).clamp(0.0, 1.0);
            if alpha <= 0.0 {
                continue;
            }
            // Smooth diagonal gradient: #2563EB -> #06B6D4 -> #10B981
            let t = ((fx + fy) / (2.0 * s)).clamp(0.0, 1.0);
            let mut cr = 37.0 + (16.0 - 37.0) * t;
            let mut cg = 99.0 + (185.0 - 99.0) * t;
            let mut cb = 235.0 + (129.0 - 235.0) * t;

            // Crisp geometric white vault emblem (chevron + inner diamond bar)
            let nx = (fx - s * 0.5) / (s * 0.5);
            let ny = (fy - s * 0.5) / (s * 0.5);
            // Outer 'A' / vault roof chevron
            let roof_y = -0.38 + nx.abs() * 0.95;
            let on_roof = nx.abs() <= 0.52 && (ny - roof_y).abs() <= 0.105;
            // Middle horizontal vault bar
            let on_bar = nx.abs() <= 0.28 && (ny - 0.14).abs() <= 0.08;
            // Lower V accent
            let v_y = 0.52 - nx.abs() * 0.72;
            let on_v = nx.abs() <= 0.34 && ny >= 0.25 && (ny - v_y).abs() <= 0.085;

            if on_roof || on_bar || on_v {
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

/// 在 Windows 10/11 上自动为原生窗口标题栏启用暗色沉浸模式与深空底色，彻底消除白边标题栏
#[cfg(windows)]
fn apply_windows_dark_titlebar() -> bool {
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
            if GetWindowRect(hwnd, &mut r) != 0 && (r.right - r.left) > 400 && (r.bottom - r.top) > 300 {
                let dark: u32 = 1;
                // DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (Win10 20H1+ / Win11)
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    20,
                    (&dark as *const u32).cast(),
                    std::mem::size_of::<u32>() as u32,
                );
                // DWMWA_BORDER_COLOR = 34 (Win11): BORDER_SUBTLE (30,44,70)
                let border_bgr: u32 = (70 << 16) | (44 << 8) | 30;
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    34,
                    (&border_bgr as *const u32).cast(),
                    std::mem::size_of::<u32>() as u32,
                );
                // DWMWA_CAPTION_COLOR = 35 (Win11): COLORREF 0x00BBGGRR matching BG_HEADER (14,21,38)
                let caption_bgr: u32 = (38 << 16) | (21 << 8) | 14;
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    35,
                    (&caption_bgr as *const u32).cast(),
                    std::mem::size_of::<u32>() as u32,
                );
                // DWMWA_TEXT_COLOR = 36 (Win11): TEXT_PRIMARY (241,245,249)
                let text_bgr: u32 = (249 << 16) | (245 << 8) | 241;
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    36,
                    (&text_bgr as *const u32).cast(),
                    std::mem::size_of::<u32>() as u32,
                );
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
fn apply_windows_dark_titlebar() -> bool {
    true
}

// ============================================================================
// Crisp Vector Icons & Custom Styled Widgets (Zero Emoji Tofu Boxes!)
// ============================================================================

fn paint_brand_logo(ui: &mut egui::Ui, tex: &egui::TextureHandle, size: f32) {
    ui.add(egui::Image::new((tex.id(), Vec2::splat(size))));
}

fn paint_chevron(painter: &egui::Painter, center: Pos2, expanded: bool, color: Color32) {
    let s = 3.6;
    let stroke = Stroke::new(1.7, color);
    if expanded {
        painter.line_segment(
            [Pos2::new(center.x - s, center.y - s * 0.45), Pos2::new(center.x, center.y + s * 0.65)],
            stroke,
        );
        painter.line_segment(
            [Pos2::new(center.x, center.y + s * 0.65), Pos2::new(center.x + s, center.y - s * 0.45)],
            stroke,
        );
    } else {
        painter.line_segment(
            [Pos2::new(center.x - s * 0.45, center.y - s), Pos2::new(center.x + s * 0.65, center.y)],
            stroke,
        );
        painter.line_segment(
            [Pos2::new(center.x + s * 0.65, center.y), Pos2::new(center.x - s * 0.45, center.y + s)],
            stroke,
        );
    }
}

fn paint_tool_badge(painter: &egui::Painter, rect: Rect, tool_id: &str) {
    let (accent, letter) = tool_brand(tool_id);
    let bg = Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 44);
    painter.rect_filled(rect, CornerRadius::same(5), bg);
    painter.rect_stroke(
        rect,
        CornerRadius::same(5),
        Stroke::new(1.0, Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 145)),
        StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        letter,
        egui::FontId::proportional(10.5),
        accent,
    );
}

fn paint_folder_icon(painter: &egui::Painter, rect: Rect, color: Color32) {
    let r = rect.shrink(1.0);
    let tab = Rect::from_min_max(
        Pos2::new(r.left(), r.top() + 1.0),
        Pos2::new(r.left() + r.width() * 0.48, r.top() + 4.2),
    );
    let body = Rect::from_min_max(Pos2::new(r.left(), r.top() + 3.2), r.max);
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 42);
    painter.rect_filled(tab, CornerRadius::same(2), color);
    painter.rect_filled(body, CornerRadius::same(2), fill);
    painter.rect_stroke(body, CornerRadius::same(2), Stroke::new(1.3, color), StrokeKind::Inside);
}

fn paint_db_icon(painter: &egui::Painter, rect: Rect, color: Color32) {
    let r = rect.shrink(1.5);
    let stroke = Stroke::new(1.3, color);
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 36);
    painter.rect_filled(r, CornerRadius::same(3), fill);
    painter.rect_stroke(r, CornerRadius::same(3), stroke, StrokeKind::Inside);
    let y1 = r.top() + r.height() * 0.34;
    let y2 = r.top() + r.height() * 0.67;
    painter.line_segment([Pos2::new(r.left() + 1.0, y1), Pos2::new(r.right() - 1.0, y1)], stroke);
    painter.line_segment([Pos2::new(r.left() + 1.0, y2), Pos2::new(r.right() - 1.0, y2)], stroke);
}

fn paint_file_icon(painter: &egui::Painter, rect: Rect, color: Color32) {
    let r = Rect::from_center_size(rect.center(), Vec2::new(rect.width() * 0.72, rect.height() * 0.88));
    let stroke = Stroke::new(1.25, color);
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 28);
    painter.rect_filled(r, CornerRadius::same(2), fill);
    painter.rect_stroke(r, CornerRadius::same(2), stroke, StrokeKind::Inside);
    let x1 = r.left() + 2.5;
    let x2 = r.right() - 2.5;
    painter.line_segment([Pos2::new(x1, r.center().y - 1.5), Pos2::new(x2, r.center().y - 1.5)], Stroke::new(1.0, color));
    painter.line_segment([Pos2::new(x1, r.center().y + 1.8), Pos2::new(x2 - 2.0, r.center().y + 1.8)], Stroke::new(1.0, color));
}

fn paint_tab_icon(painter: &egui::Painter, rect: Rect, tab: ActiveTab, color: Color32) {
    let stroke = Stroke::new(1.4, color);
    let c = rect.center();
    match tab {
        ActiveTab::Scanner => {
            // Stacked storage layers
            let w = 6.0;
            painter.line_segment([Pos2::new(c.x - w, c.y - 3.5), Pos2::new(c.x + w, c.y - 3.5)], stroke);
            painter.line_segment([Pos2::new(c.x - w, c.y), Pos2::new(c.x + w, c.y)], stroke);
            painter.line_segment([Pos2::new(c.x - w, c.y + 3.5), Pos2::new(c.x + w, c.y + 3.5)], stroke);
        }
        ActiveTab::History => {
            // Clock circle + hands
            painter.circle_stroke(c, 5.5, stroke);
            painter.line_segment([c, Pos2::new(c.x, c.y - 3.2)], stroke);
            painter.line_segment([c, Pos2::new(c.x + 2.8, c.y + 1.2)], stroke);
        }
        ActiveTab::Archive => {
            // Search magnifier
            let mc = Pos2::new(c.x - 1.2, c.y - 1.2);
            painter.circle_stroke(mc, 4.2, stroke);
            painter.line_segment([Pos2::new(mc.x + 3.0, mc.y + 3.0), Pos2::new(c.x + 5.2, c.y + 5.2)], Stroke::new(1.7, color));
        }
    }
}

fn paint_warning_icon(painter: &egui::Painter, center: Pos2, color: Color32) {
    let pts = vec![
        Pos2::new(center.x, center.y - 5.2),
        Pos2::new(center.x + 5.4, center.y + 4.4),
        Pos2::new(center.x - 5.4, center.y + 4.4),
    ];
    painter.add(egui::Shape::closed_line(pts, Stroke::new(1.3, color)));
    painter.line_segment(
        [Pos2::new(center.x, center.y - 2.0), Pos2::new(center.x, center.y + 1.2)],
        Stroke::new(1.3, color),
    );
    painter.circle_filled(Pos2::new(center.x, center.y + 2.9), 0.9, color);
}

fn paint_check_mark(painter: &egui::Painter, center: Pos2, size: f32, color: Color32) {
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

/// 精致的暗色自定义复选框（圆角、细边框、勾选态高对比蓝色+矢量对勾）
fn sleek_checkbox(ui: &mut egui::Ui, checked: &mut bool, label: &str) -> egui::Response {
    let resp = ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let (box_rect, box_resp) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::click());
        let mut clicked = box_resp.clicked();
        let mut hovered = box_resp.hovered();

        if !label.is_empty() {
            let lbl_resp = ui.add(
                egui::Label::new(
                    RichText::new(label)
                        .size(12.5)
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
        p.rect_stroke(box_rect, CornerRadius::same(4), Stroke::new(1.1, border), StrokeKind::Inside);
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

fn draw_pill(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) {
    let border = Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 65);
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(99))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(fg).size(11.0).strong());
        });
}

fn styled_btn(text: &str, fill: Color32, border: Color32, fg: Color32) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).size(12.5).color(fg).strong())
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(7))
}

fn draw_kpi_card(
    ui: &mut egui::Ui,
    label: &str,
    value: &str,
    sub: &str,
    value_color: Color32,
    dot_color: Color32,
) {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(15, 12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                ui.painter().circle_filled(dot_rect.center(), 3.5, dot_color);
                ui.label(RichText::new(label).color(TEXT_SECONDARY).size(11.5));
            });
            ui.add_space(4.0);
            ui.label(RichText::new(value).color(value_color).size(22.0).strong());
            ui.add_space(3.0);
            ui.label(RichText::new(sub).color(TEXT_MUTED).size(11.0));
        });
}

// ============================================================================
// Application State & Background Workers
// ============================================================================

struct AgentVaultApp {
    config: AgentVaultConfig,
    tx: Sender<BgEvent>,
    rx: Receiver<BgEvent>,
    titlebar_styled: bool,
    logo_tex: egui::TextureHandle,

    active_tab: ActiveTab,
    scanner_filter: ScannerFilter,
    include_optional: bool,
    scanning: bool,
    busy_label: Option<String>,
    status_toast: Option<(String, Color32)>,

    drives: Vec<DiskDriveInfo>,
    dest_base_dir: String,

    scan_report: Option<ScanReport>,
    done_reclaimable: HashMap<String, u64>,
    expanded_nodes: HashSet<String>,
    tree_initialized: bool,
    row_strategies: HashMap<String, String>,
    selected: HashMap<String, SelectedEntry>,

    preflight_modal: Option<PreflightReport>,
    direct_delete_confirmed: bool,
    latest_diff: Option<DiffReport>,
    history_items: Vec<DiffReport>,
    confirm_purge_op: Option<String>,

    archive_stats: ArchiveStats,
    search_query: String,
    filter_tool: String,
    filter_role: String,
    sort_by: String,
    use_regex: bool,
    archive_sessions: Vec<SessionSummary>,
    archive_total: usize,
    search_hits: Vec<SearchHit>,
    search_error: Option<String>,
    active_session_id: Option<String>,
    active_session_detail: Option<SessionDetail>,
    sync_status_text: String,
}

impl AgentVaultApp {
    fn new(cc: &eframe::CreationContext<'_>, config: AgentVaultConfig) -> Self {
        setup_chinese_fonts(&cc.egui_ctx);
        setup_theme(&cc.egui_ctx);

        let icon = build_app_icon();
        let logo_img = egui::ColorImage::from_rgba_unmultiplied(
            [icon.width as usize, icon.height as usize],
            &icon.rgba,
        );
        let logo_tex = cc.egui_ctx.load_texture(
            "agentvault_logo",
            logo_img,
            egui::TextureOptions::LINEAR,
        );

        let (tx, rx) = mpsc::channel();
        let drives = list_disk_drives();
        let default_dest = drives
            .iter()
            .filter(|d| !d.drive.eq_ignore_ascii_case("C:"))
            .max_by_key(|d| d.free_bytes)
            .map(|d| {
                let sep = if d.root.ends_with('\\') || d.root.ends_with('/') {
                    ""
                } else {
                    "\\"
                };
                format!("{}{sep}AgentVault-Storage", d.root)
            })
            .unwrap_or_else(|| config.resolved_quarantine_dir().to_string_lossy().into_owned());

        let diff_store = DiffStore::new(config.history_db_path());
        let history_items = diff_store.list_reports(30);
        let archive_store = ArchiveStore::new(config.archive_db_path());
        let archive_stats = archive_store.get_stats();
        let search_eng = ArchiveSearchEngine::new(archive_store);
        let (archive_total, archive_sessions) =
            search_eng.browse_sessions(None, None, "updated_at", 50, 0);

        let mut app = Self {
            config,
            tx,
            rx,
            titlebar_styled: false,
            logo_tex,
            active_tab: ActiveTab::Scanner,
            scanner_filter: ScannerFilter::All,
            include_optional: false,
            scanning: false,
            busy_label: None,
            status_toast: None,
            drives,
            dest_base_dir: default_dest,
            scan_report: None,
            done_reclaimable: HashMap::new(),
            expanded_nodes: HashSet::new(),
            tree_initialized: false,
            row_strategies: HashMap::new(),
            selected: HashMap::new(),
            preflight_modal: None,
            direct_delete_confirmed: false,
            latest_diff: None,
            history_items,
            confirm_purge_op: None,
            archive_stats,
            search_query: String::new(),
            filter_tool: String::new(),
            filter_role: String::new(),
            sort_by: "updated_at".into(),
            use_regex: false,
            archive_sessions,
            archive_total,
            search_hits: Vec::new(),
            search_error: None,
            active_session_id: None,
            active_session_detail: None,
            sync_status_text: String::new(),
        };

        if let Ok(raw) = fs::read_to_string(app.config.scan_snapshot_path()) {
            if let Ok(snap) = serde_json::from_str::<ScanReport>(&raw) {
                for t in &snap.tools {
                    if t.exists {
                        app.expanded_nodes.insert(t.id.clone());
                    }
                }
                app.tree_initialized = true;
                app.scan_report = Some(snap);
            }
        }
        app.start_scan(&cc.egui_ctx);
        app
    }

    fn start_scan(&mut self, ctx: &egui::Context) {
        if self.scanning {
            return;
        }
        self.scanning = true;
        self.done_reclaimable.clear();
        self.drives = list_disk_drives();

        let scanner = AssetScanner::new(self.config.clone());
        let inc_opt = self.include_optional;
        if self.scan_report.is_none() {
            let skeleton = scanner.discover_skeleton(None, inc_opt);
            for t in &skeleton.tools {
                if t.exists {
                    self.expanded_nodes.insert(t.id.clone());
                }
            }
            self.tree_initialized = true;
            self.scan_report = Some(skeleton);
        } else if let Some(rep) = &mut self.scan_report {
            for t in &mut rep.tools {
                if t.exists {
                    t.scanning = true;
                }
            }
        }

        let tx = self.tx.clone();
        let cfg = self.config.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let sc = AssetScanner::new(cfg.clone());
            let report = sc.scan_all(None, inc_opt, |node, recl| {
                let _ = tx.send(BgEvent::ScanToolDone {
                    node: node.clone(),
                    reclaimable: recl,
                });
                ctx_c.request_repaint();
            });
            if let Ok(json) = serde_json::to_string(&report) {
                let _ = fs::write(cfg.scan_snapshot_path(), json);
            }
            let _ = tx.send(BgEvent::ScanFinished(report));
            ctx_c.request_repaint();
        });
    }

    fn build_targets(&self) -> Vec<OptimizationTarget> {
        let base = self.dest_base_dir.trim().trim_end_matches(['\\', '/']);
        let sep = if base.contains('/') && !base.contains('\\') {
            "/"
        } else {
            "\\"
        };
        let q_dir = if !base.is_empty() {
            Some(format!("{base}{sep}quarantine"))
        } else {
            None
        };

        self.selected
            .values()
            .map(|entry| {
                let dest = if entry.strategy == "safe_quarantine" {
                    q_dir.clone()
                } else if entry.strategy == "relocate_junction" && !base.is_empty() {
                    let safe_name: String = format!("{}_{}", entry.tool_id, entry.name)
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                                c
                            } else {
                                '_'
                            }
                        })
                        .collect();
                    Some(format!("{base}{sep}relocated{sep}{safe_name}"))
                } else {
                    None
                };
                OptimizationTarget {
                    path: entry.path.clone(),
                    tool_id: entry.tool_id.clone(),
                    strategy: entry.strategy.clone(),
                    destination: dest,
                    clear_children_only: entry.clear_children_only,
                    estimated_bytes: Some(entry.estimated_bytes),
                }
            })
            .collect()
    }

    fn start_preflight(&mut self, ctx: &egui::Context) {
        let targets = self.build_targets();
        if targets.is_empty() {
            return;
        }
        self.direct_delete_confirmed = false;
        self.busy_label = Some("正在执行前置风控预检...".into());
        let cfg = self.config.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let opt = InPlaceOptimizer::new(cfg);
            let pre = opt.preflight(&targets);
            let _ = tx.send(BgEvent::PreflightDone(pre));
            ctx_c.request_repaint();
        });
    }

    fn start_optimize(&mut self, ctx: &egui::Context, dry_run: bool) {
        let Some(pre) = &self.preflight_modal else {
            return;
        };
        let targets = pre.targets.clone();
        self.preflight_modal = None;
        self.direct_delete_confirmed = false;
        self.busy_label = Some(if dry_run {
            "正在执行 Dry-Run 演练...".into()
        } else {
            "正在执行空间优化，请勿关闭窗口...".into()
        });
        let cfg = self.config.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let opt = InPlaceOptimizer::new(cfg);
            let res = opt.execute(&targets, dry_run, false).map_err(|e| e.to_string());
            let _ = tx.send(BgEvent::OptimizeDone(res));
            ctx_c.request_repaint();
        });
    }

    fn start_undo(&mut self, ctx: &egui::Context, op_id: String) {
        self.busy_label = Some(format!("正在撤销操作 {op_id}..."));
        let cfg = self.config.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let opt = InPlaceOptimizer::new(cfg);
            let res = opt.undo_operation(&op_id, false).map_err(|e| e.to_string());
            let _ = tx.send(BgEvent::UndoDone(res));
            ctx_c.request_repaint();
        });
    }

    fn start_purge_quarantine(&mut self, ctx: &egui::Context, op_id: String) {
        self.confirm_purge_op = None;
        self.busy_label = Some(format!("正在彻底清空隔离副本 {op_id}..."));
        let cfg = self.config.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let opt = InPlaceOptimizer::new(cfg);
            let res = opt
                .purge_quarantine_operation(&op_id, false)
                .map_err(|e| e.to_string());
            let _ = tx.send(BgEvent::PurgeDone(res));
            ctx_c.request_repaint();
        });
    }

    fn start_archive_sync(&mut self, ctx: &egui::Context) {
        self.busy_label = Some("正在增量同步六大工具对话至归档库...".into());
        self.sync_status_text = "正在增量同步六大工具历史对话...".into();
        let cfg = self.config.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let engine = ArchiveSyncEngine::new(cfg);
            let summary = engine.sync(None, false);
            let _ = tx.send(BgEvent::SyncDone(summary));
            ctx_c.request_repaint();
        });
    }

    fn refresh_archive(&mut self, ctx: &egui::Context) {
        let cfg = self.config.clone();
        let q = self.search_query.trim().to_string();
        let tool = self.filter_tool.clone();
        let role = self.filter_role.clone();
        let sort = self.sort_by.clone();
        let use_regex = self.use_regex;
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let store = ArchiveStore::new(cfg.archive_db_path());
            let stats = store.get_stats();
            let search = ArchiveSearchEngine::new(store);
            let tool_opt = if tool.is_empty() { None } else { Some(tool.as_str()) };
            let role_opt = if role.is_empty() { None } else { Some(role.as_str()) };
            if q.is_empty() {
                let (total, sessions) = search.browse_sessions(tool_opt, None, &sort, 60, 0);
                let _ = tx.send(BgEvent::ArchiveLoaded {
                    stats,
                    sessions,
                    total_sessions: total,
                    hits: Vec::new(),
                    search_error: None,
                });
            } else {
                match search.search_messages(&q, tool_opt, role_opt, use_regex, 60) {
                    Ok((_tot, hits)) => {
                        let _ = tx.send(BgEvent::ArchiveLoaded {
                            stats,
                            sessions: Vec::new(),
                            total_sessions: hits.len(),
                            hits,
                            search_error: None,
                        });
                    }
                    Err(err) => {
                        let _ = tx.send(BgEvent::ArchiveLoaded {
                            stats,
                            sessions: Vec::new(),
                            total_sessions: 0,
                            hits: Vec::new(),
                            search_error: Some(err),
                        });
                    }
                }
            }
            ctx_c.request_repaint();
        });
    }

    fn open_session_detail(&mut self, ctx: &egui::Context, sid: String) {
        self.active_session_id = Some(sid.clone());
        let cfg = self.config.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let engine = ArchiveSearchEngine::new(ArchiveStore::new(cfg.archive_db_path()));
            let detail = engine.get_session_detail(&sid);
            let _ = tx.send(BgEvent::SessionDetailLoaded(detail));
            ctx_c.request_repaint();
        });
    }

    fn select_all_safe_items(&mut self, strategy: &str) {
        let Some(report) = self.scan_report.clone() else {
            return;
        };
        let mut count = 0usize;
        let mut est_total = 0u64;
        fn walk(
            node: &AssetNode,
            parent_tier: &str,
            strategy: &str,
            selected: &mut HashMap<String, SelectedEntry>,
            row_strats: &mut HashMap<String, String>,
            count: &mut usize,
            est_total: &mut u64,
        ) {
            if node.node_type == "subdir"
                && node.exists
                && node.cleanup_tier == "safe"
                && node.disk_bytes > 0
                && parent_tier != "safe"
            {
                row_strats.insert(node.path.clone(), strategy.into());
                selected.insert(
                    node.path.clone(),
                    SelectedEntry {
                        path: node.path.clone(),
                        tool_id: node.tool_id.clone(),
                        name: node.name.clone(),
                        strategy: strategy.into(),
                        clear_children_only: node.clear_children_only,
                        estimated_bytes: node.disk_bytes,
                    },
                );
                *count += 1;
                *est_total += node.disk_bytes;
            }
            for c in &node.children {
                walk(c, &node.cleanup_tier, strategy, selected, row_strats, count, est_total);
            }
        }
        for t in &report.tools {
            if t.exists {
                self.expanded_nodes.insert(t.id.clone());
            }
            walk(
                t,
                "",
                strategy,
                &mut self.selected,
                &mut self.row_strategies,
                &mut count,
                &mut est_total,
            );
        }
        let (mode_name, tone) = if strategy == "direct_delete" {
            ("直接清理删除（不可逆）", ACCENT_ROSE_TEXT)
        } else {
            ("安全移入隔离区（可还原）", ACCENT_BLUE_TEXT)
        };
        self.status_toast = Some(if count > 0 {
            (
                format!(
                    "已一键勾选 {count} 项第一波安全项（预计释放 {}），策略：{mode_name}",
                    format_bytes(est_total)
                ),
                tone,
            )
        } else {
            ("当前未发现非空的第一波安全清理目录".into(), TEXT_SECONDARY)
        });
    }

    fn expand_all(&mut self) {
        let Some(rep) = &self.scan_report else {
            return;
        };
        fn collect(node: &AssetNode, out: &mut HashSet<String>) {
            if !node.children.is_empty() {
                out.insert(node.id.clone());
                for c in &node.children {
                    collect(c, out);
                }
            }
        }
        for t in &rep.tools {
            collect(t, &mut self.expanded_nodes);
        }
    }

    fn poll_bg_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                BgEvent::ScanToolDone { node, reclaimable } => {
                    self.done_reclaimable.insert(node.tool_id.clone(), reclaimable);
                    if let Some(rep) = &mut self.scan_report {
                        if let Some(existing) = rep.tools.iter_mut().find(|t| t.tool_id == node.tool_id) {
                            *existing = node;
                        } else {
                            rep.tools.push(node);
                        }
                        rep.total_logical_bytes = rep.tools.iter().map(|t| t.logical_bytes).sum();
                        rep.total_disk_bytes = rep.tools.iter().map(|t| t.disk_bytes).sum();
                        rep.total_reclaimable_sqlite_bytes = self.done_reclaimable.values().sum();
                        let mut safe_sum = 0u64;
                        let mut alert_sum = 0usize;
                        for t in &rep.tools {
                            let (s, a) = summarize_tool_metrics(t);
                            safe_sum += s;
                            alert_sum += a;
                        }
                        rep.total_safe_cleanup_bytes = safe_sum;
                        rep.bloat_alert_count = alert_sum;
                    }
                }
                BgEvent::ScanFinished(report) => {
                    self.scanning = false;
                    if !self.tree_initialized {
                        for t in &report.tools {
                            if t.exists {
                                self.expanded_nodes.insert(t.id.clone());
                            }
                        }
                        self.tree_initialized = true;
                    }
                    self.status_toast = Some((
                        format!(
                            "盘点完成（耗时 {:.2}s），发现第一波可安全清理/隔离空间 {}",
                            report.duration_seconds,
                            format_bytes(report.total_safe_cleanup_bytes)
                        ),
                        ACCENT_EMERALD_TEXT,
                    ));
                    self.scan_report = Some(report);
                }
                BgEvent::PreflightDone(pre) => {
                    self.busy_label = None;
                    self.preflight_modal = Some(pre);
                }
                BgEvent::OptimizeDone(res) => {
                    self.busy_label = None;
                    match res {
                        Ok(diff) => {
                            let (msg, col) = if diff.dry_run {
                                (
                                    format!("Dry-Run 演练完成 ({})", diff.operation_id),
                                    ACCENT_BLUE_TEXT,
                                )
                            } else {
                                (
                                    format!(
                                        "空间优化完成！共释放 {} ({:.1}%)",
                                        format_bytes_signed(diff.total_saved_disk_bytes),
                                        diff.total_saved_percent
                                    ),
                                    ACCENT_EMERALD_TEXT,
                                )
                            };
                            self.status_toast = Some((msg, col));
                            let was_real = !diff.dry_run;
                            self.latest_diff = Some(diff);
                            self.history_items =
                                DiffStore::new(self.config.history_db_path()).list_reports(30);
                            if was_real {
                                self.selected.clear();
                                self.start_scan(ctx);
                            }
                        }
                        Err(err) => {
                            self.status_toast = Some((format!("执行失败: {err}"), ACCENT_ROSE_TEXT));
                        }
                    }
                }
                BgEvent::UndoDone(res) => {
                    self.busy_label = None;
                    match res {
                        Ok(diff) => {
                            self.status_toast = Some((
                                format!("一键撤销还原完成 ({})", diff.operation_id),
                                ACCENT_EMERALD_TEXT,
                            ));
                            self.history_items =
                                DiffStore::new(self.config.history_db_path()).list_reports(30);
                            self.start_scan(ctx);
                        }
                        Err(err) => {
                            self.status_toast = Some((format!("撤销失败: {err}"), ACCENT_ROSE_TEXT));
                        }
                    }
                }
                BgEvent::PurgeDone(res) => {
                    self.busy_label = None;
                    match res {
                        Ok(diff) => {
                            self.status_toast = Some((
                                format!(
                                    "已彻底清空隔离区副本，额外回收目标盘 {}",
                                    format_bytes_signed(diff.total_saved_disk_bytes)
                                ),
                                ACCENT_EMERALD_TEXT,
                            ));
                            self.history_items =
                                DiffStore::new(self.config.history_db_path()).list_reports(30);
                            self.drives = list_disk_drives();
                        }
                        Err(err) => {
                            self.status_toast =
                                Some((format!("清空隔离副本失败: {err}"), ACCENT_ROSE_TEXT));
                        }
                    }
                }
                BgEvent::SyncDone(summary) => {
                    self.busy_label = None;
                    self.sync_status_text = format!(
                        "同步完成：检查 {} 个源文件，跳过未变更 {} 个，更新 {} 个会话（{} 条消息），耗时 {:.2}s",
                        summary.sources_checked,
                        summary.sources_skipped_unchanged,
                        summary.sessions_upserted,
                        summary.messages_upserted,
                        summary.duration_seconds
                    );
                    self.status_toast = Some((
                        format!("归档同步完成，更新 {} 个会话", summary.sessions_upserted),
                        ACCENT_EMERALD_TEXT,
                    ));
                    self.refresh_archive(ctx);
                }
                BgEvent::ArchiveLoaded {
                    stats,
                    sessions,
                    total_sessions,
                    hits,
                    search_error,
                } => {
                    self.archive_stats = stats;
                    self.archive_sessions = sessions;
                    self.archive_total = total_sessions;
                    self.search_hits = hits;
                    self.search_error = search_error;
                }
                BgEvent::SessionDetailLoaded(detail) => {
                    self.active_session_detail = detail;
                }
            }
        }
    }

    // ========================================================================
    // Top Metrics & Stacked Storage Distribution Bar
    // ========================================================================

    fn render_kpi_cards(&self, ui: &mut egui::Ui) {
        let rep = self.scan_report.as_ref();
        let total_log = rep.map(|r| r.total_logical_bytes).unwrap_or(0);
        let total_disk = rep.map(|r| r.total_disk_bytes).unwrap_or(0);
        let saved_ntfs = total_log.saturating_sub(total_disk);
        let safe_bytes = rep.map(|r| r.total_safe_cleanup_bytes).unwrap_or(0);
        let recl_bytes = rep.map(|r| r.total_reclaimable_sqlite_bytes).unwrap_or(0);
        let alerts = rep.map(|r| r.bloat_alert_count).unwrap_or(0);
        let detected = rep
            .map(|r| r.tools.iter().filter(|t| t.exists).count())
            .unwrap_or(0);
        let total_tools = rep.map(|r| r.tools.len()).unwrap_or(6);

        ui.columns(4, |cols| {
            draw_kpi_card(
                &mut cols[0],
                "总逻辑体积 (Logical)",
                &format_bytes(total_log),
                &format!("已检测 {detected} / {total_tools} 个 AI 工具目录"),
                TEXT_PRIMARY,
                ACCENT_BLUE,
            );
            draw_kpi_card(
                &mut cols[1],
                "实际磁盘占用 (Size on Disk)",
                &format_bytes(total_disk),
                &format!("NTFS 透明压缩已省 {}", format_bytes(saved_ntfs)),
                TEXT_PRIMARY,
                ACCENT_VIOLET,
            );
            draw_kpi_card(
                &mut cols[2],
                "第一波可安全清理 / 隔离",
                &format_bytes(safe_bytes),
                &format!("SQLite 空闲页 {} · 膨胀告警 {} 项", format_bytes(recl_bytes), alerts),
                ACCENT_AMBER_TEXT,
                ACCENT_AMBER,
            );
            draw_kpi_card(
                &mut cols[3],
                "归档库规模与压缩比",
                &format!(
                    "{} 会话 · {:.2}:1",
                    self.archive_stats.session_count, self.archive_stats.content_compression_ratio
                ),
                &format!(
                    "{} -> {} ({})",
                    format_bytes(self.archive_stats.total_raw_bytes),
                    format_bytes(self.archive_stats.total_compressed_bytes),
                    self.archive_stats.codec
                ),
                ACCENT_EMERALD_TEXT,
                ACCENT_EMERALD,
            );
        });

        // 占用分布可视化条（类似 macOS Storage / DaisyDisk 视觉概览）
        if let Some(rep) = rep {
            if rep.total_disk_bytes > 0 {
                ui.add_space(10.0);
                Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(14, 8))
                    .show(ui, |ui| {
                        let active_tools: Vec<&AssetNode> = rep
                            .tools
                            .iter()
                            .filter(|t| t.exists && t.disk_bytes > 0)
                            .collect();
                        let bar_h = 8.0;
                        let avail_w = ui.available_width();
                        let (bar_rect, _) =
                            ui.allocate_exact_size(Vec2::new(avail_w, bar_h), Sense::hover());
                        let painter = ui.painter();
                        painter.rect_filled(bar_rect, CornerRadius::same(4), BG_INPUT);

                        let mut cursor_x = bar_rect.left();
                        let total_f = rep.total_disk_bytes as f32;
                        for (idx, t) in active_tools.iter().enumerate() {
                            let frac = (t.disk_bytes as f32 / total_f).clamp(0.0, 1.0);
                            let seg_w = if idx + 1 == active_tools.len() {
                                (bar_rect.right() - cursor_x).max(0.0)
                            } else {
                                (avail_w * frac).max(3.0)
                            };
                            if seg_w <= 0.5 {
                                continue;
                            }
                            let seg_rect = Rect::from_min_max(
                                Pos2::new(cursor_x, bar_rect.top()),
                                Pos2::new((cursor_x + seg_w - 1.5).max(cursor_x + 1.0), bar_rect.bottom()),
                            );
                            let (col, _) = tool_brand(&t.tool_id);
                            painter.rect_filled(seg_rect, CornerRadius::same(3), col);
                            cursor_x += seg_w;
                        }

                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 14.0;
                            for t in &active_tools {
                                let (col, _) = tool_brand(&t.tool_id);
                                let pct = (t.disk_bytes as f64 / rep.total_disk_bytes as f64) * 100.0;
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    let (dr, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                                    ui.painter().circle_filled(dr.center(), 3.2, col);
                                    ui.label(
                                        RichText::new(format!(
                                            "{} {} ({:.1}%)",
                                            t.name,
                                            format_bytes(t.disk_bytes),
                                            pct
                                        ))
                                        .size(11.0)
                                        .color(TEXT_SECONDARY),
                                    );
                                });
                            }
                        });
                    });
            }
        }
    }

    // ========================================================================
    // Tab 1: Scanner & Optimizer
    // ========================================================================

    fn node_matches_filter(node: &AssetNode, filter: ScannerFilter) -> bool {
        match filter {
            ScannerFilter::All => true,
            ScannerFilter::SafeOnly => {
                node.cleanup_tier == "safe"
                    || node.children.iter().any(|c| Self::node_matches_filter(c, filter))
            }
            ScannerFilter::AlertsOnly => {
                !node.bloat_warnings.is_empty()
                    || node
                        .sqlite_health
                        .as_ref()
                        .map(|h| h.reclaimable_bytes >= 1024 * 1024 || h.error.is_some())
                        .unwrap_or(false)
                    || node.children.iter().any(|c| Self::node_matches_filter(c, filter))
            }
        }
    }

    fn render_scanner_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let sel_count = self.selected.len();
        let sel_bytes: u64 = self.selected.values().map(|s| s.estimated_bytes).sum();

        // Action Toolbar
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;

            if sel_count == 0 {
                draw_pill(ui, "未勾选目标", BG_CONTROL, TEXT_MUTED);
            } else {
                draw_pill(
                    ui,
                    &format!("已勾选 {} 项 · {}", sel_count, format_bytes(sel_bytes)),
                    ACCENT_BLUE_BG,
                    ACCENT_BLUE_TEXT,
                );
            }

            // Segmented quick filter
            Frame::new()
                .fill(BG_INPUT)
                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(7))
                .inner_margin(Margin::same(2))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 2.0;
                        for (flt, lbl) in [
                            (ScannerFilter::All, "全部"),
                            (ScannerFilter::SafeOnly, "安全清理项"),
                            (ScannerFilter::AlertsOnly, "膨胀告警"),
                        ] {
                            let active = self.scanner_filter == flt;
                            let b = egui::Button::new(
                                RichText::new(lbl)
                                    .size(11.5)
                                    .color(if active { Color32::WHITE } else { TEXT_SECONDARY }),
                            )
                            .fill(if active { BG_CONTROL_ACTIVE } else { Color32::TRANSPARENT })
                            .stroke(Stroke::NONE)
                            .corner_radius(CornerRadius::same(5));
                            if ui.add(b).clicked() {
                                self.scanner_filter = flt;
                                if flt != ScannerFilter::All {
                                    self.expand_all();
                                }
                            }
                        }
                    });
                });

            if sleek_checkbox(ui, &mut self.include_optional, "扩展工具").changed() {
                self.tree_initialized = false;
                self.scan_report = None;
                self.start_scan(ctx);
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 7.0;

                // Primary CTA: Preflight
                let pre_text = if sel_count > 0 {
                    format!("前置风控预检 ({sel_count})")
                } else {
                    "前置风控预检".into()
                };
                let pre_btn = styled_btn(
                    &pre_text,
                    if sel_count == 0 { BG_CONTROL } else { ACCENT_BLUE },
                    if sel_count == 0 { BORDER_SUBTLE } else { ACCENT_BLUE_TEXT },
                    if sel_count == 0 { TEXT_MUTED } else { Color32::WHITE },
                );
                if ui
                    .add_enabled(sel_count > 0 && self.busy_label.is_none(), pre_btn)
                    .clicked()
                {
                    self.start_preflight(ctx);
                }

                // Direct Cleanup One-Click (NEW!)
                let direct_btn = styled_btn(
                    "一键选安全直清",
                    ACCENT_ROSE_BG,
                    Color32::from_rgba_unmultiplied(244, 63, 94, 125),
                    ACCENT_ROSE_TEXT,
                );
                if ui
                    .add(direct_btn)
                    .on_hover_text("一键勾选全部第一波安全项并设为「直接清理删除（不可逆）」，不占用 E 盘中转空间，直接释放 C 盘")
                    .clicked()
                {
                    self.select_all_safe_items("direct_delete");
                }

                // Safe Quarantine One-Click
                let quar_btn = styled_btn(
                    "一键选安全隔离",
                    ACCENT_BLUE_BG,
                    Color32::from_rgba_unmultiplied(59, 130, 246, 125),
                    ACCENT_BLUE_TEXT,
                );
                if ui
                    .add(quar_btn)
                    .on_hover_text("一键勾选全部第一波安全项并设为「安全移入隔离区（可还原）」，移到下方目标盘备份")
                    .clicked()
                {
                    self.select_all_safe_items("safe_quarantine");
                }

                // Secondary subtle controls
                if ui
                    .add(styled_btn("清空", BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY))
                    .clicked()
                {
                    self.selected.clear();
                }
                if ui
                    .add(styled_btn("折叠", BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY))
                    .clicked()
                {
                    self.expanded_nodes.clear();
                }
                if ui
                    .add(styled_btn("展开", BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY))
                    .clicked()
                {
                    self.expand_all();
                }
            });
        });

        ui.add_space(7.0);

        // Target Drive Strip
        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(12, 7))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.label(
                        RichText::new("隔离 / 跨盘迁移目录")
                            .color(TEXT_SECONDARY)
                            .size(12.0),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.dest_base_dir)
                            .desired_width(250.0)
                            .text_color(TEXT_PRIMARY)
                            .hint_text(r"例如 E:\AgentVault-Storage"),
                    );
                    for d in &self.drives {
                        let free_gb = d.free_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
                        let is_low = d.free_bytes < 20 * 1024 * 1024 * 1024;
                        let is_selected_drive = self
                            .dest_base_dir
                            .to_ascii_uppercase()
                            .starts_with(&d.drive.to_ascii_uppercase());
                        let label = format!("{} 剩 {:.1}G", d.drive, free_gb);
                        let (fill, border, fg) = if is_selected_drive {
                            (ACCENT_BLUE_BG, ACCENT_BLUE, ACCENT_BLUE_TEXT)
                        } else if is_low {
                            (ACCENT_ROSE_BG, Color32::from_rgba_unmultiplied(244, 63, 94, 110), ACCENT_ROSE_TEXT)
                        } else {
                            (BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY)
                        };
                        let chip = egui::Button::new(RichText::new(label).size(11.5).color(fg).strong())
                            .fill(fill)
                            .stroke(Stroke::new(1.0, border))
                            .corner_radius(CornerRadius::same(6));
                        if ui.add(chip).clicked() {
                            let sep = if d.root.ends_with('\\') || d.root.ends_with('/') {
                                ""
                            } else {
                                "\\"
                            };
                            self.dest_base_dir = format!("{}{sep}AgentVault-Storage", d.root);
                        }
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new("直接清理删除无需中转盘空间")
                                .color(TEXT_MUTED)
                                .size(11.0),
                        );
                    });
                });
            });

        // Latest optimization result banner
        if let Some(diff) = &self.latest_diff {
            ui.add_space(7.0);
            let is_dry = diff.dry_run;
            let (bg, border, accent) = if is_dry {
                (ACCENT_BLUE_BG, ACCENT_BLUE, ACCENT_BLUE_TEXT)
            } else {
                (ACCENT_EMERALD_BG, ACCENT_EMERALD, ACCENT_EMERALD_TEXT)
            };
            let mut dismiss = false;
            Frame::new()
                .fill(bg)
                .stroke(Stroke::new(1.0, border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let head = if is_dry { "演练报告" } else { "优化完成" };
                        draw_pill(ui, head, BG_CANVAS, accent);
                        ui.label(
                            RichText::new(format!(
                                "{} · 处理前 {} -> 处理后 {} · 释放 {} ({:.1}%) · 耗时 {:.2}s",
                                diff.operation_id,
                                format_bytes(diff.total_before_disk_bytes),
                                format_bytes(diff.total_after_disk_bytes),
                                format_bytes_signed(diff.total_saved_disk_bytes),
                                diff.total_saved_percent,
                                diff.total_duration_seconds
                            ))
                            .size(12.0)
                            .color(TEXT_PRIMARY),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(styled_btn("收起", BG_CANVAS, BORDER_SUBTLE, TEXT_SECONDARY))
                                .clicked()
                            {
                                dismiss = true;
                            }
                        });
                    });
                });
            if dismiss {
                self.latest_diff = None;
            }
        }

        ui.add_space(8.0);

        // Precision Sticky-Header Tree Table
        let tools_snapshot = self
            .scan_report
            .as_ref()
            .map(|r| r.tools.clone())
            .unwrap_or_default();
        let total_disk_all = self
            .scan_report
            .as_ref()
            .map(|r| r.total_disk_bytes)
            .unwrap_or(0);

        Frame::new()
            .fill(BG_ROW_SUB)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::same(0))
            .show(ui, |ui| {
                let full_w = ui.available_width();
                let cols = TableCols::compute(full_w);

                // Sticky Table Header (exact locked column widths!)
                Frame::new()
                    .fill(BG_TABLE_HEAD)
                    .corner_radius(CornerRadius {
                        nw: 10,
                        ne: 10,
                        sw: 0,
                        se: 0,
                    })
                    .inner_margin(Margin::symmetric(12, 9))
                    .show(ui, |ui| {
                        ui.set_width((full_w - 24.0).max(200.0));
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = cols.gap;
                            ui.allocate_exact_size(Vec2::new(cols.check, 16.0), Sense::hover());
                            ui.allocate_ui_with_layout(
                                Vec2::new(cols.name, 16.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_min_width(cols.name);
                                    ui.set_max_width(cols.name);
                                    ui.label(
                                        RichText::new("工具 / 目录 / 大文件")
                                            .size(11.5)
                                            .color(TEXT_SECONDARY)
                                            .strong(),
                                    );
                                },
                            );
                            ui.allocate_ui_with_layout(
                                Vec2::new(cols.logical, 16.0),
                                Layout::right_to_left(Align::Center),
                                |ui| {
                                    ui.set_min_width(cols.logical);
                                    ui.set_max_width(cols.logical);
                                    ui.label(
                                        RichText::new("逻辑体积")
                                            .size(11.5)
                                            .color(TEXT_SECONDARY)
                                            .strong(),
                                    );
                                },
                            );
                            ui.allocate_ui_with_layout(
                                Vec2::new(cols.disk, 16.0),
                                Layout::right_to_left(Align::Center),
                                |ui| {
                                    ui.set_min_width(cols.disk);
                                    ui.set_max_width(cols.disk);
                                    ui.label(
                                        RichText::new("磁盘占用")
                                            .size(11.5)
                                            .color(TEXT_SECONDARY)
                                            .strong(),
                                    );
                                },
                            );
                            ui.allocate_ui_with_layout(
                                Vec2::new(cols.info, 16.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_min_width(cols.info);
                                    ui.set_max_width(cols.info);
                                    ui.label(
                                        RichText::new("诊断标签、SQLite 空闲页与膨胀告警")
                                            .size(11.5)
                                            .color(TEXT_SECONDARY)
                                            .strong(),
                                    );
                                },
                            );
                            ui.allocate_ui_with_layout(
                                Vec2::new(cols.strat, 16.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_min_width(cols.strat);
                                    ui.set_max_width(cols.strat);
                                    ui.label(
                                        RichText::new("优化策略")
                                            .size(11.5)
                                            .color(TEXT_SECONDARY)
                                            .strong(),
                                    );
                                },
                            );
                        });
                    });

                // Header bottom hairline
                let (sep_rect, _) = ui.allocate_exact_size(Vec2::new(full_w, 1.0), Sense::hover());
                ui.painter().rect_filled(sep_rect, CornerRadius::ZERO, BORDER_CONTROL);

                // Scrollable Body
                ScrollArea::vertical()
                    .id_salt("scanner_tree_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        let mut rendered_any = false;
                        for tool in &tools_snapshot {
                            if !Self::node_matches_filter(tool, self.scanner_filter) {
                                continue;
                            }
                            rendered_any = true;
                            let tool_ref_bytes = tool.disk_bytes.max(1);
                            self.render_tree_node(
                                ui,
                                tool,
                                0,
                                &cols,
                                full_w,
                                total_disk_all.max(1),
                                tool_ref_bytes,
                            );
                        }
                        if !rendered_any {
                            ui.add_space(40.0);
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    RichText::new("当前筛选条件下没有匹配项目")
                                        .color(TEXT_MUTED)
                                        .size(13.0),
                                );
                            });
                            ui.add_space(40.0);
                        }
                    });
            });
    }

    #[allow(clippy::too_many_arguments)]
    fn render_tree_node(
        &mut self,
        ui: &mut egui::Ui,
        node: &AssetNode,
        depth: usize,
        cols: &TableCols,
        full_w: f32,
        total_disk_all: u64,
        tool_disk_bytes: u64,
    ) {
        let has_children = !node.children.is_empty();
        let is_expanded = self.expanded_nodes.contains(&node.id);
        let is_selected = self.selected.contains_key(&node.path);
        let current_strat = self
            .row_strategies
            .entry(node.path.clone())
            .or_insert_with(|| default_strategy_for(node))
            .clone();

        let base_bg = if is_selected {
            Color32::from_rgb(20, 36, 66)
        } else if depth == 0 {
            BG_ROW_TOOL
        } else if depth == 1 {
            BG_ROW_SUB
        } else {
            BG_ROW_FILE
        };

        let mut toggle_expand = false;

        let row_resp = Frame::new()
            .fill(base_bg)
            .inner_margin(Margin::symmetric(12, if depth == 0 { 9 } else { 7 }))
            .show(ui, |ui| {
                ui.set_width((full_w - 24.0).max(200.0));
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = cols.gap;

                    // Col 0: Custom Checkbox
                    ui.allocate_ui_with_layout(
                        Vec2::new(cols.check, 24.0),
                        Layout::centered_and_justified(egui::Direction::LeftToRight),
                        |ui| {
                            ui.set_min_width(cols.check);
                            ui.set_max_width(cols.check);
                            if node.exists {
                                let mut checked = is_selected;
                                if sleek_checkbox(ui, &mut checked, "").changed() {
                                    if checked {
                                        self.selected.insert(
                                            node.path.clone(),
                                            SelectedEntry {
                                                path: node.path.clone(),
                                                tool_id: node.tool_id.clone(),
                                                name: node.name.clone(),
                                                strategy: current_strat.clone(),
                                                clear_children_only: node.clear_children_only,
                                                estimated_bytes: node.disk_bytes,
                                            },
                                        );
                                    } else {
                                        self.selected.remove(&node.path);
                                    }
                                }
                            }
                        },
                    );

                    // Col 1: Tree Indentation + Chevron + Vector Icon + Name & Path
                    ui.allocate_ui_with_layout(
                        Vec2::new(cols.name, 20.0),
                        Layout::top_down(Align::LEFT),
                        |ui| {
                            ui.set_min_width(cols.name);
                            ui.set_max_width(cols.name);
                            let indent = (depth as f32) * 18.0;

                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0;
                                if indent > 0.0 {
                                    let (g_rect, _) =
                                        ui.allocate_exact_size(Vec2::new(indent, 18.0), Sense::hover());
                                    // Subtle tree guide line
                                    let gx = g_rect.right() - 8.0;
                                    ui.painter().line_segment(
                                        [Pos2::new(gx, g_rect.top() - 7.0), Pos2::new(gx, g_rect.bottom() + 7.0)],
                                        Stroke::new(1.0, BORDER_SUBTLE),
                                    );
                                }

                                // Expand chevron target
                                if has_children {
                                    let (chev_rect, chev_resp) =
                                        ui.allocate_exact_size(Vec2::splat(18.0), Sense::click());
                                    if chev_resp.hovered() {
                                        ui.painter().rect_filled(
                                            chev_rect,
                                            CornerRadius::same(4),
                                            BG_CONTROL_HOVER,
                                        );
                                    }
                                    paint_chevron(
                                        ui.painter(),
                                        chev_rect.center(),
                                        is_expanded,
                                        if chev_resp.hovered() { TEXT_PRIMARY } else { TEXT_SECONDARY },
                                    );
                                    if chev_resp.clicked() {
                                        toggle_expand = true;
                                    }
                                } else {
                                    ui.allocate_exact_size(Vec2::new(18.0, 18.0), Sense::hover());
                                }

                                // Crisp Vector Node Icon
                                let (icon_rect, _) =
                                    ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                                if depth == 0 {
                                    paint_tool_badge(ui.painter(), icon_rect, &node.tool_id);
                                } else if node.is_sqlite {
                                    paint_db_icon(ui.painter(), icon_rect, ACCENT_AMBER_TEXT);
                                } else if node.node_type == "subdir" {
                                    let fc = if node.cleanup_tier == "safe" {
                                        ACCENT_BLUE_TEXT
                                    } else {
                                        TEXT_SECONDARY
                                    };
                                    paint_folder_icon(ui.painter(), icon_rect, fc);
                                } else {
                                    paint_file_icon(ui.painter(), icon_rect, TEXT_MUTED);
                                }

                                // Node Name
                                let name_col = if !node.exists {
                                    TEXT_MUTED
                                } else if depth == 0 {
                                    Color32::WHITE
                                } else {
                                    TEXT_PRIMARY
                                };
                                let name_rt = RichText::new(&node.name)
                                    .size(if depth == 0 { 13.5 } else { 12.5 })
                                    .color(name_col)
                                    .strong();
                                let name_resp = ui.add(
                                    egui::Label::new(name_rt)
                                        .truncate()
                                        .sense(if has_children { Sense::click() } else { Sense::hover() }),
                                );
                                if has_children && name_resp.clicked() {
                                    toggle_expand = true;
                                }

                                if has_children && !node.scanning {
                                    ui.label(
                                        RichText::new(format!("{} 项", node.children.len()))
                                            .size(10.5)
                                            .color(TEXT_MUTED),
                                    );
                                }
                                if node.scanning {
                                    ui.spinner();
                                }
                            });

                            // Truncated Path Line
                            ui.horizontal(|ui| {
                                ui.add_space(indent + 24.0);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&node.path).color(TEXT_MUTED).size(10.5),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(&node.path);
                            });
                        },
                    );

                    // Col 2: Logical Size (Right-aligned)
                    ui.allocate_ui_with_layout(
                        Vec2::new(cols.logical, 24.0),
                        Layout::right_to_left(Align::Center),
                        |ui| {
                            ui.set_min_width(cols.logical);
                            ui.set_max_width(cols.logical);
                            if !node.exists {
                                ui.label(RichText::new("--").color(TEXT_MUTED).size(12.0));
                            } else if node.scanning && node.logical_bytes == 0 {
                                ui.spinner();
                            } else {
                                ui.label(
                                    RichText::new(format_bytes(node.logical_bytes))
                                        .color(TEXT_SECONDARY)
                                        .size(12.0),
                                );
                            }
                        },
                    );

                    // Col 3: Disk Size + Mini Usage Progress Bar
                    ui.allocate_ui_with_layout(
                        Vec2::new(cols.disk, 28.0),
                        Layout::top_down(Align::RIGHT),
                        |ui| {
                            ui.set_min_width(cols.disk);
                            ui.set_max_width(cols.disk);
                            if !node.exists {
                                ui.label(RichText::new("--").color(TEXT_MUTED).size(12.0));
                            } else if node.scanning && node.logical_bytes == 0 {
                                ui.spinner();
                            } else {
                                let size_col = if node.disk_bytes >= 20 * 1024 * 1024 * 1024 {
                                    ACCENT_ROSE_TEXT
                                } else if node.disk_bytes >= 5 * 1024 * 1024 * 1024 {
                                    ACCENT_AMBER_TEXT
                                } else {
                                    TEXT_PRIMARY
                                };
                                ui.label(
                                    RichText::new(format_bytes(node.disk_bytes))
                                        .color(size_col)
                                        .size(12.5)
                                        .strong(),
                                );

                                // Mini proportion bar
                                let denom = if depth == 0 {
                                    total_disk_all
                                } else {
                                    tool_disk_bytes
                                };
                                let ratio = (node.disk_bytes as f32 / denom as f32).clamp(0.0, 1.0);
                                let bar_w = (cols.disk - 8.0).max(40.0);
                                let (br, _) =
                                    ui.allocate_exact_size(Vec2::new(bar_w, 3.5), Sense::hover());
                                ui.painter().rect_filled(br, CornerRadius::same(2), BG_INPUT);
                                if ratio > 0.005 {
                                    let fill_w = (bar_w * ratio).max(3.0);
                                    let fill_rect = Rect::from_min_size(
                                        Pos2::new(br.right() - fill_w, br.top()),
                                        Vec2::new(fill_w, br.height()),
                                    );
                                    let bar_col = if depth == 0 {
                                        tool_brand(&node.tool_id).0
                                    } else if node.cleanup_tier == "safe" {
                                        ACCENT_BLUE
                                    } else if node.disk_bytes >= 5 * 1024 * 1024 * 1024 {
                                        ACCENT_AMBER
                                    } else {
                                        BORDER_CONTROL
                                    };
                                    ui.painter().rect_filled(fill_rect, CornerRadius::same(2), bar_col);
                                }
                            }
                        },
                    );

                    // Col 4: Badges, SQLite Freelist & Bloat Warnings
                    ui.allocate_ui_with_layout(
                        Vec2::new(cols.info, 24.0),
                        Layout::top_down(Align::LEFT),
                        |ui| {
                            ui.set_min_width(cols.info);
                            ui.set_max_width(cols.info);
                            let mut has_pills = false;
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(5.0, 4.0);
                                if !node.exists {
                                    draw_pill(ui, "未检测到", BG_CONTROL, TEXT_MUTED);
                                    has_pills = true;
                                }
                                if node.exists && node.cleanup_tier == "safe" {
                                    draw_pill(ui, "安全可清理", ACCENT_BLUE_BG, ACCENT_BLUE_TEXT);
                                    has_pills = true;
                                }
                                if node.ntfs_compressed {
                                    draw_pill(ui, "NTFS 已压缩", ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT);
                                    has_pills = true;
                                }
                                if let Some(h) = &node.sqlite_health {
                                    has_pills = true;
                                    if h.error.is_some() {
                                        draw_pill(ui, "SQLite 诊断异常", ACCENT_ROSE_BG, ACCENT_ROSE_TEXT);
                                    } else if h.reclaimable_bytes >= 1024 * 1024
                                        || h.reclaimable_ratio >= 0.05
                                    {
                                        let txt = format!(
                                            "空闲页 {} ({:.1}%)",
                                            format_bytes(h.reclaimable_bytes),
                                            h.reclaimable_ratio * 100.0
                                        );
                                        draw_pill(ui, &txt, ACCENT_AMBER_BG, ACCENT_AMBER_TEXT);
                                    } else {
                                        let txt = format!(
                                            "空闲页 {}",
                                            format_bytes(h.reclaimable_bytes)
                                        );
                                        draw_pill(ui, &txt, BG_CONTROL, TEXT_MUTED);
                                    }
                                }
                            });

                            for w in &node.bloat_warnings {
                                if has_pills {
                                    ui.add_space(2.0);
                                }
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    let (wr, _) =
                                        ui.allocate_exact_size(Vec2::splat(13.0), Sense::hover());
                                    paint_warning_icon(ui.painter(), wr.center(), ACCENT_ROSE_TEXT);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(w).color(ACCENT_ROSE_TEXT).size(11.5),
                                        )
                                        .wrap(),
                                    );
                                });
                            }

                            if !node.notes.is_empty() {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&node.notes).color(TEXT_MUTED).size(11.0),
                                    )
                                    .wrap(),
                                );
                            }
                        },
                    );

                    // Col 5: Strategy Selector (including direct_delete!)
                    ui.allocate_ui_with_layout(
                        Vec2::new(cols.strat, 26.0),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.set_min_width(cols.strat);
                            ui.set_max_width(cols.strat);
                            if node.exists {
                                let mut chosen = current_strat.clone();
                                let is_dir = node.node_type == "tool" || node.node_type == "subdir";
                                // Highlight border subtly if direct_delete is selected
                                ui.scope(|ui| {
                                    if chosen == "direct_delete" {
                                        ui.visuals_mut().widgets.inactive.bg_fill = ACCENT_ROSE_BG;
                                        ui.visuals_mut().widgets.inactive.weak_bg_fill = ACCENT_ROSE_BG;
                                        ui.visuals_mut().widgets.inactive.bg_stroke = Stroke::new(
                                            1.0,
                                            Color32::from_rgba_unmultiplied(244, 63, 94, 150),
                                        );
                                        ui.visuals_mut().widgets.inactive.fg_stroke =
                                            Stroke::new(1.0, ACCENT_ROSE_TEXT);
                                    }
                                    egui::ComboBox::from_id_salt(format!("strat_{}", node.id))
                                        .selected_text(
                                            RichText::new(strategy_label(&chosen))
                                                .size(11.5)
                                                .color(if chosen == "direct_delete" {
                                                    ACCENT_ROSE_TEXT
                                                } else {
                                                    TEXT_PRIMARY
                                                }),
                                        )
                                        .width(cols.strat - 6.0)
                                        .show_ui(ui, |ui| {
                                            ui.selectable_value(
                                                &mut chosen,
                                                "safe_quarantine".into(),
                                                strategy_label("safe_quarantine"),
                                            );
                                            ui.selectable_value(
                                                &mut chosen,
                                                "direct_delete".into(),
                                                RichText::new(strategy_label("direct_delete"))
                                                    .color(ACCENT_ROSE_TEXT),
                                            );
                                            ui.selectable_value(
                                                &mut chosen,
                                                "ntfs_compress".into(),
                                                strategy_label("ntfs_compress"),
                                            );
                                            if is_dir {
                                                ui.selectable_value(
                                                    &mut chosen,
                                                    "relocate_junction".into(),
                                                    strategy_label("relocate_junction"),
                                                );
                                            }
                                            if node.is_sqlite {
                                                ui.selectable_value(
                                                    &mut chosen,
                                                    "sqlite_vacuum".into(),
                                                    strategy_label("sqlite_vacuum"),
                                                );
                                            }
                                            if node.ntfs_compressed {
                                                ui.selectable_value(
                                                    &mut chosen,
                                                    "ntfs_decompress".into(),
                                                    strategy_label("ntfs_decompress"),
                                                );
                                            }
                                        });
                                });
                                if chosen != current_strat {
                                    self.row_strategies.insert(node.path.clone(), chosen.clone());
                                    if let Some(sel) = self.selected.get_mut(&node.path) {
                                        sel.strategy = chosen;
                                    }
                                }
                            } else {
                                ui.label(RichText::new("--").color(TEXT_MUTED).size(12.0));
                            }
                        },
                    );
                });
            });

        // Tool brand left stripe & row bottom divider
        let rect = row_resp.response.rect;
        if depth == 0 {
            let (accent, _) = tool_brand(&node.tool_id);
            let stripe = Rect::from_min_max(rect.min, Pos2::new(rect.left() + 3.0, rect.bottom()));
            ui.painter().rect_filled(stripe, CornerRadius::ZERO, accent);
        } else if is_selected {
            let stripe = Rect::from_min_max(rect.min, Pos2::new(rect.left() + 2.5, rect.bottom()));
            ui.painter().rect_filled(stripe, CornerRadius::ZERO, ACCENT_BLUE);
        }
        if row_resp.response.hovered() && !is_selected {
            ui.painter().rect_filled(
                rect,
                CornerRadius::ZERO,
                Color32::from_rgba_unmultiplied(255, 255, 255, 7),
            );
        }
        ui.painter().line_segment(
            [Pos2::new(rect.left(), rect.bottom()), Pos2::new(rect.right(), rect.bottom())],
            Stroke::new(1.0, BORDER_SUBTLE),
        );

        if toggle_expand {
            if is_expanded {
                self.expanded_nodes.remove(&node.id);
            } else {
                self.expanded_nodes.insert(node.id.clone());
            }
        }

        if has_children && is_expanded {
            for child in &node.children {
                if !Self::node_matches_filter(child, self.scanner_filter) {
                    continue;
                }
                self.render_tree_node(
                    ui,
                    child,
                    depth + 1,
                    cols,
                    full_w,
                    total_disk_all,
                    tool_disk_bytes,
                );
            }
        }
    }

    // ========================================================================
    // Tab 2: History & Undo / Purge Quarantine
    // ========================================================================

    fn render_history_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("持久化记录每次优化前后的双口径体积；可逆操作支持一键撤销还原，隔离副本支持验证后彻底清空。")
                    .color(TEXT_SECONDARY)
                    .size(12.5),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add(styled_btn("刷新历史", BG_CONTROL, BORDER_CONTROL, TEXT_PRIMARY))
                    .clicked()
                {
                    self.history_items =
                        DiffStore::new(self.config.history_db_path()).list_reports(30);
                }
            });
        });
        ui.add_space(10.0);

        if self.history_items.is_empty() {
            Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(40))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("暂无优化操作记录").color(TEXT_SECONDARY).size(14.0).strong());
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new("在「资产盘点与空间优化」中执行 Dry-Run、安全隔离、直接清理或压缩后，将自动记录于此。")
                                .color(TEXT_MUTED)
                                .size(12.0),
                        );
                    });
                });
            return;
        }

        let mut pending_undo: Option<String> = None;
        let mut pending_purge: Option<String> = None;

        ScrollArea::vertical().id_salt("history_scroll").show(ui, |ui| {
            for op in &self.history_items {
                let can_undo = !op.dry_run
                    && op.items.iter().any(|i| {
                        matches!(
                            i.strategy.as_str(),
                            "ntfs_compress" | "safe_quarantine" | "relocate_junction"
                        ) && i.status == "success"
                            && !i.undone
                    });
                let has_active_quarantine = !op.dry_run
                    && op.items.iter().any(|i| {
                        i.strategy == "safe_quarantine"
                            && i.status == "success"
                            && !i.undone
                            && i.quarantine_path
                                .as_deref()
                                .map(|p| std::path::Path::new(p).exists())
                                .unwrap_or(false)
                    });

                let card_resp = Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&op.operation_id).color(TEXT_PRIMARY).size(13.5).strong());
                            ui.label(
                                RichText::new(&op.created_at[..op.created_at.len().min(19)])
                                    .color(TEXT_MUTED)
                                    .size(11.5),
                            );
                            if op.dry_run {
                                draw_pill(ui, "Dry-Run 演练", BG_CONTROL, TEXT_SECONDARY);
                            }

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if can_undo {
                                    let ub = styled_btn(
                                        "一键撤销还原",
                                        ACCENT_BLUE_BG,
                                        ACCENT_BLUE,
                                        ACCENT_BLUE_TEXT,
                                    );
                                    if ui.add_enabled(self.busy_label.is_none(), ub).clicked() {
                                        pending_undo = Some(op.operation_id.clone());
                                    }
                                }
                                if has_active_quarantine {
                                    let confirming =
                                        self.confirm_purge_op.as_deref() == Some(&op.operation_id);
                                    if confirming {
                                        let cb = styled_btn(
                                            "确认永久清空?",
                                            ACCENT_ROSE,
                                            ACCENT_ROSE_TEXT,
                                            Color32::WHITE,
                                        );
                                        if ui.add_enabled(self.busy_label.is_none(), cb).clicked() {
                                            pending_purge = Some(op.operation_id.clone());
                                        }
                                        if ui
                                            .add(styled_btn("取消", BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY))
                                            .clicked()
                                        {
                                            self.confirm_purge_op = None;
                                        }
                                    } else {
                                        let pb = styled_btn(
                                            "清空隔离副本",
                                            ACCENT_ROSE_BG,
                                            Color32::from_rgba_unmultiplied(244, 63, 94, 120),
                                            ACCENT_ROSE_TEXT,
                                        );
                                        if ui
                                            .add_enabled(self.busy_label.is_none(), pb)
                                            .on_hover_text("验证原工具正常后，永久删除目标盘上的隔离备份以回收空间")
                                            .clicked()
                                        {
                                            self.confirm_purge_op = Some(op.operation_id.clone());
                                        }
                                    }
                                }
                                ui.label(
                                    RichText::new(format!(
                                        "释放 {} ({:.1}%) · {:.2}s",
                                        format_bytes_signed(op.total_saved_disk_bytes),
                                        op.total_saved_percent,
                                        op.total_duration_seconds
                                    ))
                                    .color(ACCENT_EMERALD_TEXT)
                                    .size(12.5)
                                    .strong(),
                                );
                            });
                        });

                        ui.add_space(6.0);
                        ui.separator();
                        ui.add_space(4.0);

                        for it in &op.items {
                            let (s_bg, s_fg) = strategy_badge_style(&it.strategy);
                            ui.horizontal_wrapped(|ui| {
                                draw_pill(ui, strategy_label(&it.strategy), s_bg, s_fg);
                                ui.label(RichText::new(&it.path).color(TEXT_PRIMARY).size(12.0));
                                ui.label(
                                    RichText::new(format!(
                                        "{} -> {} (释放 {})",
                                        format_bytes(it.before_disk_bytes),
                                        format_bytes(it.after_disk_bytes),
                                        format_bytes_signed(it.saved_disk_bytes),
                                    ))
                                    .color(TEXT_SECONDARY)
                                    .size(11.5),
                                );
                                let st_txt = if it.undone { "已撤销/已清理" } else { &it.status };
                                let (st_bg, st_fg) = if it.status == "failed" {
                                    (ACCENT_ROSE_BG, ACCENT_ROSE_TEXT)
                                } else if it.undone {
                                    (BG_CONTROL, TEXT_MUTED)
                                } else {
                                    (ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT)
                                };
                                draw_pill(ui, st_txt, st_bg, st_fg);
                            });
                            if let Some(qp) = &it.quarantine_path {
                                ui.label(RichText::new(format!("    隔离路径: {qp}")).color(TEXT_MUTED).size(11.0));
                            }
                            if let Some(rt) = &it.relocate_target {
                                ui.label(RichText::new(format!("    迁移目标: {rt}")).color(TEXT_MUTED).size(11.0));
                            }
                            if !it.message.is_empty() {
                                ui.label(RichText::new(format!("    说明: {}", it.message)).color(TEXT_MUTED).size(11.0));
                            }
                            ui.add_space(4.0);
                        }
                    });

                // Subtle left status bar
                let cr = card_resp.response.rect;
                let bar_col = if op.dry_run { TEXT_MUTED } else { ACCENT_EMERALD };
                ui.painter().rect_filled(
                    Rect::from_min_max(
                        Pos2::new(cr.left(), cr.top() + 8.0),
                        Pos2::new(cr.left() + 3.0, cr.bottom() - 8.0),
                    ),
                    CornerRadius::same(2),
                    bar_col,
                );
                ui.add_space(8.0);
            }
        });

        if let Some(op_id) = pending_undo {
            self.start_undo(ctx, op_id);
        } else if let Some(op_id) = pending_purge {
            self.start_purge_quarantine(ctx, op_id);
        }
    }

    // ========================================================================
    // Tab 3: Archive & Cross-Tool Full-Text Search
    // ========================================================================

    fn render_archive_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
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
                            .desired_width(310.0)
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
                                if ui.selectable_value(&mut self.filter_tool, val.into(), label).changed() {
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
                                if ui.selectable_value(&mut self.filter_role, val.into(), label).changed() {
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
                            if ui.selectable_value(&mut self.sort_by, "updated_at".into(), "按更新时间").changed() {
                                trigger_search = true;
                            }
                            if ui.selectable_value(&mut self.sort_by, "raw_bytes".into(), "按原始体积").changed() {
                                trigger_search = true;
                            }
                            if ui.selectable_value(&mut self.sort_by, "message_count".into(), "按消息数").changed() {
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
        let left_w = (avail_w * 0.37).clamp(300.0, 460.0);
        let right_w = (avail_w - left_w - 10.0).max(320.0);

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;

            // Left Session / Hit List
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
                            ScrollArea::vertical().id_salt("arch_sessions_scroll").show(ui, |ui| {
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
                                                    Color32::from_rgba_unmultiplied(tc.r(), tc.g(), tc.b(), 32),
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
                                            if !s.project_path.is_empty() {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(&s.project_path)
                                                            .color(TEXT_MUTED)
                                                            .size(10.5),
                                                    )
                                                    .truncate(),
                                                );
                                            }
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
                        ScrollArea::vertical().id_salt("arch_hits_scroll").show(ui, |ui| {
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
                                                Color32::from_rgba_unmultiplied(tc.r(), tc.g(), tc.b(), 32),
                                                tc,
                                            );
                                            draw_pill(ui, &h.role, BG_CONTROL, TEXT_SECONDARY);
                                        });
                                        ui.add_space(3.0);
                                        ui.label(RichText::new(&h.snippet).color(TEXT_SECONDARY).size(11.5));
                                    });
                                if resp.response.interact(Sense::click()).clicked() {
                                    open_sid = Some(h.session_id.clone());
                                }
                                ui.add_space(5.0);
                            }
                        });
                    }
                });

            // Right Session Reader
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
                            ui.label(RichText::new(&detail.title).size(14.0).color(TEXT_PRIMARY).strong());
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
                                    if let Some(md) = eng.export_session_markdown(&detail.session_id) {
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

                        ScrollArea::vertical().id_salt("arch_reader_scroll").show(ui, |ui| {
                            for m in &detail.messages {
                                let (role_bg, role_fg, card_bg) = match m.role.as_str() {
                                    "user" => (ACCENT_BLUE_BG, ACCENT_BLUE_TEXT, Color32::from_rgb(18, 29, 52)),
                                    "assistant" => (ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT, BG_ROW_SUB),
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
                                            draw_pill(ui, &m.role.to_ascii_uppercase(), role_bg, role_fg);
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
                                RichText::new("点击左侧任意会话或检索命中，将即时从 Zstd 归档解压完整上下文。")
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

    // ========================================================================
    // Preflight Modal (with Backdrop Scrim & Direct-Delete Safety Confirmation)
    // ========================================================================

    fn render_preflight_modal(&mut self, ctx: &egui::Context) {
        let Some(pre) = self.preflight_modal.clone() else {
            return;
        };

        // Dimmed backdrop scrim
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("preflight_backdrop"))
            .order(egui::Order::Middle)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click());
                ui.painter().rect_filled(
                    rect,
                    CornerRadius::ZERO,
                    Color32::from_rgba_unmultiplied(4, 8, 18, 185),
                );
            });

        let has_direct_delete = pre.targets.iter().any(|t| t.strategy == "direct_delete");
        let total_est: u64 = pre
            .targets
            .iter()
            .filter_map(|t| t.estimated_bytes)
            .sum();

        let mut close_clicked = false;
        let mut run_dry = false;
        let mut run_exec = false;

        egui::Window::new("前置风控预检 · Pre-flight Guard")
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(true)
            .default_width(740.0)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .frame(
                Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0, BORDER_CONTROL))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(16))
                    .shadow(egui::epaint::Shadow {
                        offset: [0, 14],
                        blur: 32,
                        spread: 0,
                        color: Color32::from_black_alpha(180),
                    }),
            )
            .show(ctx, |ui| {
                // Status summary banner
                ui.horizontal_wrapped(|ui| {
                    if pre.can_execute {
                        draw_pill(
                            ui,
                            "硬性风控全部通过，允许执行",
                            ACCENT_EMERALD_BG,
                            ACCENT_EMERALD_TEXT,
                        );
                    } else {
                        draw_pill(
                            ui,
                            &format!("存在 {} 项阻断条件，禁止执行", pre.blocker_count),
                            ACCENT_ROSE_BG,
                            ACCENT_ROSE_TEXT,
                        );
                    }
                    if pre.warning_count > 0 {
                        draw_pill(
                            ui,
                            &format!("{} 项风险提示", pre.warning_count),
                            ACCENT_AMBER_BG,
                            ACCENT_AMBER_TEXT,
                        );
                    }
                    draw_pill(
                        ui,
                        &format!("共 {} 个目标 · 预计涉及 {}", pre.targets.len(), format_bytes(total_est)),
                        BG_CONTROL,
                        TEXT_SECONDARY,
                    );
                });
                ui.add_space(10.0);

                ScrollArea::vertical()
                    .id_salt("preflight_body_scroll")
                    .max_height(410.0)
                    .show(ui, |ui| {
                        ui.label(RichText::new("待执行目标").color(TEXT_PRIMARY).size(12.5).strong());
                        ui.add_space(4.0);
                        for t in &pre.targets {
                            let (s_bg, s_fg) = strategy_badge_style(&t.strategy);
                            let dest_txt = t
                                .destination
                                .as_deref()
                                .map(|d| format!(" -> {d}"))
                                .unwrap_or_default();
                            Frame::new()
                                .fill(BG_ROW_SUB)
                                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                .corner_radius(CornerRadius::same(6))
                                .inner_margin(Margin::symmetric(10, 6))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal_wrapped(|ui| {
                                        draw_pill(ui, strategy_label(&t.strategy), s_bg, s_fg);
                                        ui.label(
                                            RichText::new(format!("[{}] {}{dest_txt}", t.tool_id, t.path))
                                                .size(11.5)
                                                .color(TEXT_PRIMARY),
                                        );
                                    });
                                });
                            ui.add_space(4.0);
                        }

                        ui.add_space(8.0);
                        ui.label(RichText::new("风控检查结果").color(TEXT_PRIMARY).size(12.5).strong());
                        ui.add_space(4.0);
                        for c in &pre.checks {
                            let (b_bg, b_fg, badge_txt) = match c.severity.as_str() {
                                "blocker" => (ACCENT_ROSE_BG, ACCENT_ROSE_TEXT, "阻断"),
                                "warning" => (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT, "提示"),
                                _ => (ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT, "通过"),
                            };
                            Frame::new()
                                .fill(BG_ROW_FILE)
                                .stroke(Stroke::new(
                                    1.0,
                                    Color32::from_rgba_unmultiplied(b_fg.r(), b_fg.g(), b_fg.b(), 105),
                                ))
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(Margin::symmetric(10, 7))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        draw_pill(ui, badge_txt, b_bg, b_fg);
                                        ui.label(RichText::new(&c.title).color(TEXT_PRIMARY).size(12.0).strong());
                                    });
                                    ui.add_space(2.0);
                                    ui.label(RichText::new(&c.detail).color(TEXT_SECONDARY).size(11.5));
                                });
                            ui.add_space(4.0);
                        }

                        ui.add_space(8.0);
                        ui.label(RichText::new("策略副作用与可逆性说明").color(TEXT_PRIMARY).size(12.5).strong());
                        ui.add_space(4.0);
                        for s in &pre.side_effects {
                            let is_del = s.strategy == "direct_delete";
                            let (f_bg, f_stroke) = if is_del {
                                (ACCENT_ROSE_BG, ACCENT_ROSE)
                            } else {
                                (ACCENT_BLUE_BG, ACCENT_BLUE)
                            };
                            Frame::new()
                                .fill(Color32::from_rgba_unmultiplied(f_bg.r(), f_bg.g(), f_bg.b(), 170))
                                .stroke(Stroke::new(
                                    1.0,
                                    Color32::from_rgba_unmultiplied(f_stroke.r(), f_stroke.g(), f_stroke.b(), 120),
                                ))
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(Margin::symmetric(10, 8))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            RichText::new(strategy_label(&s.strategy))
                                                .color(TEXT_PRIMARY)
                                                .size(12.0)
                                                .strong(),
                                        );
                                        draw_pill(
                                            ui,
                                            &s.reversibility_label,
                                            BG_CANVAS,
                                            if s.reversible { ACCENT_EMERALD_TEXT } else { ACCENT_ROSE_TEXT },
                                        );
                                    });
                                    ui.add_space(3.0);
                                    ui.label(RichText::new(&s.summary).color(TEXT_PRIMARY).size(11.5));
                                    for d in &s.details {
                                        ui.label(RichText::new(format!("  · {d}")).color(TEXT_SECONDARY).size(11.0));
                                    }
                                });
                            ui.add_space(4.0);
                        }
                    });

                // Extra safety checkbox when direct_delete is included
                if has_direct_delete {
                    ui.add_space(8.0);
                    Frame::new()
                        .fill(ACCENT_ROSE_BG)
                        .stroke(Stroke::new(1.0, ACCENT_ROSE))
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::symmetric(10, 8))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            sleek_checkbox(
                                ui,
                                &mut self.direct_delete_confirmed,
                                "我已确认：包含「直接清理删除」的目标将被永久删除且无法一键撤销",
                            );
                        });
                }

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(8.0);

                let exec_allowed =
                    pre.can_execute && (!has_direct_delete || self.direct_delete_confirmed);

                ui.horizontal(|ui| {
                    if ui
                        .add(styled_btn("取消", BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY))
                        .clicked()
                    {
                        close_clicked = true;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let exec_label = if has_direct_delete {
                            "确认永久清理并执行"
                        } else {
                            "确认执行"
                        };
                        let exec_fill = if !exec_allowed {
                            BG_CONTROL
                        } else if has_direct_delete {
                            ACCENT_ROSE
                        } else {
                            ACCENT_BLUE
                        };
                        let exec_btn = styled_btn(
                            exec_label,
                            exec_fill,
                            if exec_allowed { Color32::from_rgba_unmultiplied(255, 255, 255, 55) } else { BORDER_SUBTLE },
                            if exec_allowed { Color32::WHITE } else { TEXT_MUTED },
                        );
                        if ui.add_enabled(exec_allowed, exec_btn).clicked() {
                            run_exec = true;
                        }
                        if ui
                            .add(styled_btn("Dry-Run 演练", BG_CONTROL, BORDER_CONTROL, TEXT_PRIMARY))
                            .clicked()
                        {
                            run_dry = true;
                        }
                    });
                });
            });

        if close_clicked {
            self.preflight_modal = None;
            self.direct_delete_confirmed = false;
        } else if run_dry {
            self.start_optimize(ctx, true);
        } else if run_exec {
            self.start_optimize(ctx, false);
        }
    }
}

struct TableCols {
    check: f32,
    name: f32,
    logical: f32,
    disk: f32,
    info: f32,
    strat: f32,
    gap: f32,
}

impl TableCols {
    fn compute(full_w: f32) -> Self {
        let gap = 12.0;
        let inner = (full_w - 36.0).max(860.0);
        let check = 24.0;
        let logical = 82.0;
        let disk = 108.0;
        let strat = 196.0;
        let fixed = check + logical + disk + strat + gap * 5.0;
        let flex = (inner - fixed).max(360.0);
        let name = (flex * 0.41).clamp(250.0, 360.0);
        let info = (flex - name).max(200.0);
        Self {
            check,
            name,
            logical,
            disk,
            info,
            strat,
            gap,
        }
    }
}

// ============================================================================
// Main App Frame Loop
// ============================================================================

impl eframe::App for AgentVaultApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.titlebar_styled {
            self.titlebar_styled = apply_windows_dark_titlebar();
        }
        self.poll_bg_events(ctx);

        // Top Header Bar
        egui::TopBottomPanel::top("topbar")
            .frame(
                Frame::new()
                    .fill(BG_HEADER)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(18, 12)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    paint_brand_logo(ui, &self.logo_tex, 36.0);
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("AgentVault")
                                    .size(18.5)
                                    .strong()
                                    .color(Color32::WHITE),
                            );
                            draw_pill(ui, "v2.0 · Rust Native", ACCENT_BLUE_BG, ACCENT_BLUE_TEXT);
                        });
                        ui.label(
                            RichText::new("六大 AI 工具极速盘点 · SQLite 热点诊断 · 直接清理 / 安全隔离 / 跨盘联接 · 全文归档")
                                .color(TEXT_MUTED)
                                .size(11.5),
                        );
                    });

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;

                        let sync_btn = styled_btn(
                            "增量同步归档",
                            ACCENT_BLUE,
                            ACCENT_BLUE_TEXT,
                            Color32::WHITE,
                        );
                        if ui.add_enabled(self.busy_label.is_none(), sync_btn).clicked() {
                            self.start_archive_sync(ctx);
                        }

                        let rescan_btn = styled_btn(
                            "重新盘点",
                            BG_CONTROL,
                            BORDER_CONTROL,
                            TEXT_PRIMARY,
                        );
                        if ui
                            .add_enabled(!self.scanning && self.busy_label.is_none(), rescan_btn)
                            .clicked()
                        {
                            self.start_scan(ctx);
                        }

                        if self.scanning {
                            ui.label(RichText::new("后台盘点中...").color(ACCENT_AMBER_TEXT).size(12.0));
                            ui.spinner();
                        } else if let Some(lbl) = &self.busy_label {
                            ui.label(RichText::new(lbl).color(ACCENT_BLUE_TEXT).size(12.0));
                            ui.spinner();
                        } else if let Some(rep) = &self.scan_report {
                            Frame::new()
                                .fill(BG_CONTROL)
                                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                .corner_radius(CornerRadius::same(99))
                                .inner_margin(Margin::symmetric(10, 4))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let (dr, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                                        ui.painter().circle_filled(dr.center(), 3.0, ACCENT_EMERALD);
                                        ui.label(
                                            RichText::new(format!(
                                                "{} · {:.1}s",
                                                rep.hostname, rep.duration_seconds
                                            ))
                                            .color(TEXT_SECONDARY)
                                            .size(11.5),
                                        );
                                    });
                                });
                        }
                    });
                });
            });

        // Bottom Status Toast
        if let Some((toast, accent)) = self.status_toast.clone() {
            egui::TopBottomPanel::bottom("status_footer")
                .frame(
                    Frame::new()
                        .fill(BG_HEADER)
                        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                        .inner_margin(Margin::symmetric(18, 7)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        let (dr, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                        ui.painter().circle_filled(dr.center(), 3.5, accent);
                        ui.label(RichText::new(toast).color(TEXT_PRIMARY).size(12.0));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(styled_btn("关闭", BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY))
                                .clicked()
                            {
                                self.status_toast = None;
                            }
                        });
                    });
                });
        }

        // Main Workspace
        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG_CANVAS).inner_margin(Margin::symmetric(18, 14)))
            .show(ctx, |ui| {
                self.render_kpi_cards(ui);
                ui.add_space(12.0);

                // Sleek Underline Tab Bar
                let tab_bar_resp = ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let hist_count = self.history_items.len();
                    let arch_count = self.archive_stats.session_count;

                    let tabs = [
                        (ActiveTab::Scanner, "资产盘点与空间优化".to_string(), None),
                        (
                            ActiveTab::History,
                            "操作历史与撤销".to_string(),
                            if hist_count > 0 { Some(hist_count) } else { None },
                        ),
                        (
                            ActiveTab::Archive,
                            "归档浏览与跨工具检索".to_string(),
                            if arch_count > 0 { Some(arch_count as usize) } else { None },
                        ),
                    ];

                    for (tab, label, count) in tabs {
                        let active = self.active_tab == tab;
                        let resp = ui
                            .scope(|ui| {
                                let inner = Frame::new()
                                    .fill(Color32::TRANSPARENT)
                                    .inner_margin(Margin::symmetric(12, 8))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;
                                            let fg = if active { Color32::WHITE } else { TEXT_SECONDARY };
                                            let (ir, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                                            paint_tab_icon(
                                                ui.painter(),
                                                ir,
                                                tab,
                                                if active { ACCENT_BLUE_TEXT } else { TEXT_MUTED },
                                            );
                                            ui.label(RichText::new(label).size(13.0).color(fg).strong());
                                            if let Some(c) = count {
                                                draw_pill(
                                                    ui,
                                                    &c.to_string(),
                                                    if active { ACCENT_BLUE_BG } else { BG_CONTROL },
                                                    if active { ACCENT_BLUE_TEXT } else { TEXT_MUTED },
                                                );
                                            }
                                        });
                                    });
                                let rect = inner.response.rect;
                                let click_resp = ui.interact(
                                    rect,
                                    ui.id().with(("tab_btn", tab as u8)),
                                    Sense::click(),
                                );
                                if click_resp.hovered() && !active {
                                    ui.painter().rect_filled(
                                        rect,
                                        CornerRadius::same(6),
                                        Color32::from_rgba_unmultiplied(255, 255, 255, 10),
                                    );
                                }
                                if active {
                                    let line = Rect::from_min_max(
                                        Pos2::new(rect.left() + 8.0, rect.bottom() - 2.5),
                                        Pos2::new(rect.right() - 8.0, rect.bottom()),
                                    );
                                    ui.painter().rect_filled(line, CornerRadius::same(2), ACCENT_BLUE);
                                }
                                click_resp
                            })
                            .inner;

                        if resp.clicked() {
                            self.active_tab = tab;
                            if tab == ActiveTab::History {
                                self.history_items =
                                    DiffStore::new(self.config.history_db_path()).list_reports(30);
                            } else if tab == ActiveTab::Archive {
                                self.refresh_archive(ctx);
                            }
                        }
                    }
                });

                // Tab bar bottom hairline
                let tb_rect = tab_bar_resp.response.rect;
                ui.painter().line_segment(
                    [
                        Pos2::new(tb_rect.left(), tb_rect.bottom()),
                        Pos2::new(tb_rect.left() + ui.available_width(), tb_rect.bottom()),
                    ],
                    Stroke::new(1.0, BORDER_SUBTLE),
                );
                ui.add_space(10.0);

                match self.active_tab {
                    ActiveTab::Scanner => self.render_scanner_tab(ui, ctx),
                    ActiveTab::History => self.render_history_tab(ui, ctx),
                    ActiveTab::Archive => self.render_archive_tab(ui, ctx),
                }
            });

        self.render_preflight_modal(ctx);
    }
}

pub fn run_gui(config: AgentVaultConfig) -> i32 {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("AgentVault v2 — AI Agent 本地存储优化与可检索归档")
            .with_icon(Arc::new(build_app_icon()))
            .with_inner_size([1340.0, 860.0])
            .with_min_inner_size([980.0, 640.0]),
        ..Default::default()
    };

    match eframe::run_native(
        "AgentVault",
        options,
        Box::new(move |cc| Ok(Box::new(AgentVaultApp::new(cc, config)))),
    ) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("启动桌面 GUI 失败: {e}");
            1
        }
    }
}
