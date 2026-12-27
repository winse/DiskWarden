use crate::foundation::platform_fs::format_bytes;
use crate::foundation::types::{
    DriveWatermarkStatus, GovernanceAction, RestoreCostTier, RingKind, RingSummary,
};
use crate::gui::theme_icons::*;
use crate::gui::TierFilter;
use eframe::egui::{self, Color32, FontId, TextFormat};

/// 结构化按钮/交互控件引导 Tooltip 内容（明确「作用」与「用法」，禁用态可附加解锁提示）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TooltipGuide {
    pub title: String,
    pub effect: String,
    pub usage: String,
    pub disabled_reason: Option<String>,
}

impl TooltipGuide {
    pub fn new(
        title: impl Into<String>,
        effect: impl Into<String>,
        usage: impl Into<String>,
    ) -> Self {
        Self {
            title: title.into(),
            effect: effect.into(),
            usage: usage.into(),
            disabled_reason: None,
        }
    }

    pub fn with_disabled_reason(mut self, reason: impl Into<String>) -> Self {
        let r = reason.into();
        if !r.is_empty() {
            self.disabled_reason = Some(r);
        }
        self
    }
}

fn append_labeled_paragraph(
    ui: &mut egui::Ui,
    max_w: f32,
    tag: &str,
    tag_color: Color32,
    body: &str,
    body_color: Color32,
) {
    let mut job = egui::text::LayoutJob::default();
    job.wrap.max_width = max_w;
    job.append(
        tag,
        0.0,
        TextFormat {
            font_id: FontId::proportional(11.3),
            color: tag_color,
            ..Default::default()
        },
    );
    job.append(
        body,
        0.0,
        TextFormat {
            font_id: FontId::proportional(11.3),
            color: body_color,
            ..Default::default()
        },
    );
    ui.add(egui::Label::new(job));
}

fn render_guide_ui(ui: &mut egui::Ui, guide: &TooltipGuide, is_disabled: bool) {
    let max_w = ui.spacing().tooltip_width.clamp(260.0, 360.0);
    ui.set_max_width(max_w);
    ui.spacing_mut().item_spacing.y = 4.0;

    if !guide.title.is_empty() {
        let mut title_job = egui::text::LayoutJob::default();
        title_job.wrap.max_width = max_w;
        title_job.append(
            &guide.title,
            0.0,
            TextFormat {
                font_id: FontId::proportional(12.2),
                color: Color32::WHITE,
                ..Default::default()
            },
        );
        ui.add(egui::Label::new(title_job));
    }

    if !guide.effect.is_empty() {
        append_labeled_paragraph(
            ui,
            max_w,
            "作用：",
            ACCENT_CYAN_TEXT,
            &guide.effect,
            TEXT_PRIMARY,
        );
    }

    if !guide.usage.is_empty() {
        append_labeled_paragraph(
            ui,
            max_w,
            "用法：",
            ACCENT_EMERALD_TEXT,
            &guide.usage,
            TEXT_SECONDARY,
        );
    }

    if is_disabled {
        if let Some(reason) = guide.disabled_reason.as_deref() {
            append_labeled_paragraph(
                ui,
                max_w,
                "当前不可用：",
                ACCENT_AMBER_TEXT,
                reason,
                ACCENT_AMBER_TEXT,
            );
        }
    }
}

/// 为任意按钮/可点击控件挂载统一的结构化 Tooltip（启用态与禁用态悬停均可正常显示，启用态附带手型光标）
pub fn attach_btn_tooltip(resp: egui::Response, guide: &TooltipGuide) -> egui::Response {
    let resp = if resp.enabled() {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    };
    resp.on_hover_ui(|ui| render_guide_ui(ui, guide, false))
        .on_disabled_hover_ui(|ui| render_guide_ui(ui, guide, true))
}

/// 便捷版按钮 Tooltip（始终可用或无需额外禁用说明的按钮）
pub fn btn_tip(
    resp: egui::Response,
    title: impl Into<String>,
    effect: impl Into<String>,
    usage: impl Into<String>,
) -> egui::Response {
    let guide = TooltipGuide::new(title, effect, usage);
    attach_btn_tooltip(resp, &guide)
}

/// 带禁用原因说明的按钮 Tooltip（禁用态悬停仍可看到作用、用法及当前不可用原因）
pub fn btn_tip_disabled(
    resp: egui::Response,
    title: impl Into<String>,
    effect: impl Into<String>,
    usage: impl Into<String>,
    disabled_reason: impl Into<String>,
) -> egui::Response {
    let guide = TooltipGuide::new(title, effect, usage).with_disabled_reason(disabled_reason);
    attach_btn_tooltip(resp, &guide)
}

/// 为输入框 / 数值拖动框挂载 Tooltip（不覆盖其默认文本/拖拽光标）
pub fn input_tip(
    resp: egui::Response,
    title: impl Into<String>,
    effect: impl Into<String>,
    usage: impl Into<String>,
) -> egui::Response {
    let guide = TooltipGuide::new(title, effect, usage);
    resp.on_hover_ui(|ui| render_guide_ui(ui, &guide, false))
        .on_disabled_hover_ui(|ui| render_guide_ui(ui, &guide, true))
}

// ============================================================================
// 领域语义 Tooltip 目录（五环 / 恢复等级 / 十一大治理策略 / 主导航 / 分区水位）
// ============================================================================

/// 各治理策略的清晰中文说明：(作用说明, 用法建议)
pub fn governance_action_guide(action: GovernanceAction) -> TooltipGuide {
    let (effect, usage) = match action {
        GovernanceAction::FastPurge => (
            "直接删除目标文件或目录，跳过回收站和暂存备份站，无法撤销。预计回收量仅供参考。",
            "只选择确认不再需要的文件。执行前核对路径和例外，执行后查看失败项与实际净释放。",
        ),
        GovernanceAction::SameVolumeTrash => (
            "将文件移入同盘 .diskwarden-trash，暂存量不计入净释放。默认保留 48 小时，实际到期时间以该条记录为准。",
            "在销毁前可尝试还原。若原路径已有新文件或状态为 needs_recovery，请保留两份数据并对照详情处理。永久销毁不可撤销。",
        ),
        GovernanceAction::RetainLatestN => (
            "按修改时间排序，仅保留最新 N 个构建哈希或版本目录及受保护文件，自动删除更早的旧副本（不可撤销）。",
            "适用于多版本构建缓存（如 .dart_tool/flutter_build）；执行前可展开行详情确认「保留规则」与成员路径，再通过预检执行。",
        ),
        GovernanceAction::SafeQuarantine => (
            "先复制并校验隔离副本，再清理原路径。新副本仍占用磁盘，源盘腾出的空间和全机净释放可能不同。",
            "确认隔离目录所在盘有足够空间，预检时核对目标路径。需要还原时先检查原路径是否已被占用。",
        ),
        GovernanceAction::RelocateJunction => (
            "迁移数据后在原路径创建 NTFS 目录联接。核对目标盘占用和应用兼容性，源盘变化与全机净释放分开统计。",
            "务必先在底部「跨盘迁往/隔离」输入空间充足的目标盘根目录（如 E:\\DiskWarden-Storage），关闭占用该目录的程序后通过预检执行。",
        ),
        GovernanceAction::HardlinkDedup => (
            "将同一分区内内容相同的文件替换为硬链接。多个路径会指向同一个文件，原地写入可能同时影响其他路径。",
            "仅对无需独立修改的副本使用。先核对保留路径，完成后查看实际净释放。",
        ),
        GovernanceAction::NtfsCompress => (
            "调用 Windows 的 compact /c 压缩 NTFS 文件。实际效果取决于文件内容、卷格式和写入情况。",
            "先关闭写入程序并保留重要数据副本。历史文件可另选 LZX 压缩，解压前请预留空间。",
        ),
        GovernanceAction::NtfsLzxCompress => (
            "用 Windows WOF LZX 压缩较少改写的历史文件。跳过 WAL 和 SHM，实际净释放取决于文件内容和处理结果。",
            "先关闭对应客户端并演练，核对跳过项。重写文件可能使占用回升，解压前请预留空间。",
        ),
        GovernanceAction::SqliteVacuum => (
            "使用 SQLite VACUUM 整理空闲页。执行期间需要临时空间，空闲页较少时回收量有限。",
            "执行前请先关闭正在访问该数据库的客户端，避免数据库文件锁冲突，再勾选并通过预检执行。",
        ),
        GovernanceAction::CursorKvPruneRebuild => (
            "重建 state.vscdb 会移除部分 cursorDiskKV 历史键。传统 IDE 可能无法打开旧聊天，Agent Window 也可能缺少这些会话。默认同盘保留原库，新旧库并存会增加占用。",
            "先核对重要对话并退出 Cursor。可通过 --backup-dir 指定不会自动过期的外部备份。保留备份编号，恢复时若新库有后续写入，请保留两份并人工核对。",
        ),
        GovernanceAction::VhdxCompactElevated => (
            "尝试关闭 WSL 并调用 Optimize-VHD 或 diskpart 紧缩虚拟盘，可能需要 UAC 提权。宿主机实际回收量以操作结果为准。",
            "先保存工作并停止相关容器，确认 WSL 可中断。按需清理虚拟盘内数据后再预检，操作完成后检查服务状态。",
        ),
        GovernanceAction::GitWorktreePrune => (
            "对关联 Git 主仓执行 git worktree prune，清理物理目录已缺失但仍残留在 .git/worktrees 中的损坏元数据。",
            "适用于已失效的幽灵 Worktree 记录；勾选并通过预检执行即可整理主仓状态。",
        ),
        GovernanceAction::ManualOnly => (
            "该资产属于核心保护对象、存在实时风控活锁，或需通过专用命令行（如 docker prune）处理，DiskWarden 不直接自动删改以防破坏环境。",
            "请将鼠标悬停到该行后点击右侧「步骤」按钮打开「建议实施步骤」，按分步指南复制命令手动执行或先解除风控锁。",
        ),
    };
    TooltipGuide::new(action.label(), effect, usage)
}

/// 五环过滤按钮 / 堆叠条 / 图例 Tooltip
pub fn ring_filter_guide(rk: RingKind, active: bool, summary: Option<&RingSummary>) -> TooltipGuide {
    let scope = match rk {
        RingKind::AgentState => {
            "聚焦 C1（客户端状态）：涵盖 Cursor、Claude Code、Codex、Antigravity、OpenCode、WorkBuddy 等 AI 客户端的主目录、日志、缓存与僵尸工作区。"
        }
        RingKind::AgentSprawl => {
            "聚焦 C2（Agent 沙盒/Worktree）：涵盖 AI 并行实验沙盒、Git Worktree 分支工作树与 Playwright 浏览器现场；既支持整沙盒暂存/清理，也支持展开或一键仅清理沙盒内部构建缓存。"
        }
        RingKind::PatternAndCaches => {
            "聚焦 C3（临时与构建缓存）：涵盖 %TEMP% 孤儿残片、工程构建缓存（Flutter/Rust/Gradle/Node/Python）、包管理器全局缓存，以及 Agent 沙盒/Worktree 内部检出的构建缓存（可单独清理缓存而不删沙盒）。"
        }
        RingKind::ModelHub => {
            "聚焦 C4（本地大模型）：涵盖 Ollama、HuggingFace、LM Studio 等本地权重目录、下载残片、历史快照与重复权重去重项。"
        }
        RingKind::ContainerVhdx => {
            "聚焦 C5（容器与 VHDX）：涵盖 Docker 镜像/容器/数据卷/BuildKit 缓存及 WSL2 / Docker Desktop 的 .vhdx 虚拟磁盘。"
        }
    };
    let effect = if let Some(s) = summary {
        format!(
            "{scope} 当前总占用 {}，预计可回收 {}（{} 项）。",
            format_bytes(s.total_disk_bytes),
            format_bytes(s.total_reclaimable_bytes),
            s.node_count
        )
    } else {
        scope.to_string()
    };
    let usage = if active {
        format!(
            "当前已仅显示「{}」；再次点击（或点「全部五环」）取消过滤。",
            rk.label()
        )
    } else {
        format!(
            "点击仅查看「{}」资产并切到治理表，再次点击取消过滤；可与分区水位、恢复等级、搜索框叠加筛选。",
            rk.label()
        )
    };
    TooltipGuide::new(rk.short_label(), effect, usage)
}

/// 恢复成本等级 / 活锁过滤按钮 Tooltip
pub fn tier_filter_guide(tf: TierFilter, active: bool, bytes_hint: Option<u64>) -> TooltipGuide {
    let (title, base_effect) = match tf {
        TierFilter::All => (
            "全部恢复等级".to_string(),
            "显示全部恢复等级，包括 L0 清理候选、L2 手动处理项、L3 保护项和存在阻断的项目。".to_string(),
        ),
        TierFilter::L0 => (
            match bytes_hint {
                Some(b) => format!("L0 清理候选 · 预计回收 {}", format_bytes(b)),
                None => "L0 清理候选".to_string(),
            },
            "仅显示恢复成本较低的 L0 候选。新安装默认只监测，保存清理授权后守护才会对通过检查的候选执行永久删除。".to_string(),
        ),
        TierFilter::L2 => (
            match bytes_hint {
                Some(b) => format!("手动处理 (L2) · 预计回收 {}", format_bytes(b)),
                None => "手动处理 (L2 人工决策)".to_string(),
            },
            "显示需人工核对的 L2 项。守护不会直接清理这些项。手动暂存后请查看到期时间，已授权的守护可销毁到期暂存。".to_string(),
        ),
        TierFilter::L3 => (
            match bytes_hint {
                Some(b) => format!("核心保护 (L3) · 受保护 {}", format_bytes(b)),
                None => "核心保护 (L3 禁删保护)".to_string(),
            },
            "仅显示 L3 不可再生或核心保护资产（AI 客户端记忆数据、未提交代码脏 Worktree、活跃容器挂载等），默认禁删，仅建议归档、透明压缩或解除风险后再评估。".to_string(),
        ),
        TierFilter::LockedOnly => (
            "活锁 / 引用保护项".to_string(),
            "仅显示命中五维路径风控锁的资产（运行中宿主应用或活跃进程引用、Windows 句柄/内核共享锁、僵尸孤儿进程、Docker 运行中挂载、跨脚本硬编码引用、.diskwardenkeep 或有效沙盒租约）。".to_string(),
        ),
    };

    let usage = match (tf, active) {
        (TierFilter::All, true) => {
            "当前已展示全部等级；点击右侧任一等级按钮可快速缩小排查范围。".to_string()
        }
        (TierFilter::All, false) => "点击恢复显示全部恢复等级的治理项。".to_string(),
        (_, true) => "当前已启用该筛选；再次点击此按钮（或点「全部等级」）取消过滤。".to_string(),
        (TierFilter::L0, false) => {
            "点击仅查看 L0 清理候选，核对具体路径与预计回收量。再次点击取消。".to_string()
        }
        (TierFilter::LockedOnly, false) => {
            "点击集中排查被锁住的资产，展开行详情或点「步骤」可查看具体占用进程/容器及解锁方法；再次点击取消。".to_string()
        }
        (_, false) => "点击仅查看该类别治理项，再次点击可取消过滤；支持与盘符、五环和关键词组合使用。".to_string(),
    };

    TooltipGuide::new(title, base_effect, usage)
}

/// 表格内单个恢复成本等级徽章按钮 Tooltip
pub fn tier_badge_button_guide(tier: RestoreCostTier, action: GovernanceAction) -> TooltipGuide {
    let (title, effect) = match tier {
        RestoreCostTier::L0 => (
            "恢复等级：L0 清理候选",
            "L0 表示恢复成本较低。默认只监测，守护需要清理授权并通过检查后才能永久删除候选。",
        ),
        RestoreCostTier::L2 => {
            if action == GovernanceAction::SameVolumeTrash {
                (
                    "恢复等级：手动处理 (建议先暂存备份)",
                    "需人工确认的 L2 资产。暂存期间仍占用原盘空间，请在到期前核对并按需还原。",
                )
            } else {
                (
                    "恢复等级：手动处理 (L2)",
                    "具备一定重建或重新下载成本的资产，不参与守护的 L0 自动删除。请先核对再预检。",
                )
            }
        }
        RestoreCostTier::L3 => (
            "恢复等级：核心保护 / 活锁 (L3)",
            "不可再生数据、受保护白名单或正被运行中进程/容器/脏代码锁定的资产，默认禁止直接删除。",
        ),
    };
    TooltipGuide::new(
        title,
        effect,
        "点击此等级徽章可直接打开「建议实施步骤」弹窗，查看风险评估、解锁指引与可复制命令。",
    )
}

/// 顶部多盘实时水位胶囊 Tooltip
pub fn drive_capsule_guide(d: &DriveWatermarkStatus, active: bool) -> TooltipGuide {
    let title = format!("分区 {} 水位过滤（{}）", d.drive, d.level.label());
    let effect = format!(
        "按盘符筛选五环治理视图，同步更新五环占比、清理等级数据与资产列表，仅统计并显示归属 {} 盘的资产（含跨盘聚合项成员路径与 Docker VHDX 所在盘）。当前总容量 {}，剩余 {}，已用 {:.1}%（关注阈值 {} GB / 低水位阈值 {} GB）。",
        d.drive,
        format_bytes(d.total_bytes),
        format_bytes(d.free_bytes),
        d.used_percent,
        d.warning_threshold_gb,
        d.critical_threshold_gb,
    );
    let usage = if active {
        format!(
            "当前已开启 {} 盘过滤；再次点击此胶囊（或点筛选栏「磁盘 {} ×」）取消过滤。",
            d.drive, d.drive
        )
    } else {
        format!(
            "点击仅查看 {} 盘资产，底部「一键选」也会同步限定在 {} 盘内；再次点击取消。",
            d.drive, d.drive
        )
    };
    TooltipGuide::new(title, effect, usage)
}

/// 主导航五个标签页 Tooltip
pub fn active_tab_guide(tab: ActiveTab) -> TooltipGuide {
    match tab {
        ActiveTab::Rings => TooltipGuide::new(
            "五环磁盘治理",
            "查看五环资产的占用、预计回收量、恢复成本和阻断原因。执行后请到操作审计日志核对实际结果。",
            "点击切换至此页；支持按分区水位、五环、等级与关键词筛选，勾选目标后点右下角「五维风控预检并执行」。",
        ),
        ActiveTab::AuditHistory => TooltipGuide::new(
            "操作审计日志",
            "按操作查看路径、结果、预计回收、暂存和净释放。演练不计入净释放，旧记录可能缺少新统计字段。",
            "点击切换并从 operations.db 刷新最新流水；支持按分类筛选、关键词搜索与点击「查看详情」核对每一项改动。",
        ),
        ActiveTab::TrashBackup => TooltipGuide::new(
            "同盘暂存备份站",
            "查看暂存条目和 Cursor 原库备份，核对路径、状态和到期时间。外部 Cursor 备份不随暂存期自动销毁。",
            "在销毁前可尝试还原。若存在路径冲突或 needs_recovery 标记，请保留双方文件并检查详情。永久销毁不可撤销。",
        ),
        ActiveTab::GuardianRules => TooltipGuide::new(
            "守护策略 · 规则 · AI 协同",
            "配置低水位和定时守护，管理规则及 AI 工具。新安装默认只监测，授权后允许清理 L0 和销毁到期暂存。",
            "修改后请保存并核对状态。旧配置保留显式授权，旧版沙盒示例需手动导入并核对路径。",
        ),
        ActiveTab::Archive => TooltipGuide::new(
            "会话归档与全文检索",
            "离线浏览和跨工具全文/正则检索本机各 AI 客户端的历史对话（Zstd 压缩存于本地 SQLite FTS5），支持单会话导出为 Markdown。",
            "点击切换并加载归档库；如尚未归档或需同步最新对话，请点击本页右上角「增量同步归档」。",
        ),
    }
}
