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
            "多线程直接永久删除目标文件或目录，立即释放磁盘空间（不可撤销，不进回收站或暂存备份站）。",
            "适用于零成本临时残片、重建成本低的缓存或确认不再需要的数据；勾选后点右下角「五维风控预检并执行」并在弹窗内勾选不可逆确认即可执行。",
        ),
        GovernanceAction::SameVolumeTrash => (
            "通过同盘原子重命名 1 秒移入本盘 .diskwarden-trash 暂存区作为安全备份（零拷贝），并自动保留声明的交付物文件；默认保留 48 小时后悔期，期间暂不真正释放空间。",
            "最稳妥的手动清理策略：移入后观察业务正常，再去「暂存备份站」点「永久销毁」腾出空间；若发现误删可点「1 秒撤销还原」。",
        ),
        GovernanceAction::RetainLatestN => (
            "按修改时间排序，仅保留最新 N 个构建哈希或版本目录及受保护文件，自动删除更早的旧副本（不可撤销）。",
            "适用于多版本构建缓存（如 .dart_tool/flutter_build）；执行前可展开行详情确认「保留规则」与成员路径，再通过预检执行。",
        ),
        GovernanceAction::SafeQuarantine => (
            "先将目标安全复制到其他大空间磁盘的隔离区并校验，再清理原盘文件，立刻释放原盘空间同时保留完整可还原副本。",
            "先在底部「跨盘迁往/隔离」填入目标盘路径（留空则使用默认隔离目录），再勾选执行；后续可在「操作审计日志」一键还原或清空隔离副本。",
        ),
        GovernanceAction::RelocateJunction => (
            "把数据整体迁移到另一块大空间磁盘，并在原路径创建 NTFS 目录联接 (Junction)，原程序无感知正常读写且系统盘空间立即释放（支持一键回迁）。",
            "务必先在底部「跨盘迁往/隔离」输入空间充足的目标盘根目录（如 E:\\DiskWarden-Storage），关闭占用该目录的程序后通过预检执行。",
        ),
        GovernanceAction::HardlinkDedup => (
            "对同一分区内 BLAKE3 内容完全一致的重复大文件（如跨工具重复的模型权重）替换为 NTFS 硬链接，多处路径照常可用但底层仅占 1 份物理空间。",
            "仅对同盘重复文件生效且无损数据；勾选后通过预检执行即可直接省出冗余体积。",
        ),
        GovernanceAction::NtfsCompress => (
            "为目录启用 Windows 原生 NTFS 透明压缩（compact /c），对日志、文本、JSON、代码等高冗余目录减小物理占用，所有程序透明读写且随时可无损解压。",
            "适合不愿删除但占用较大的 AI 客户端目录（建议先在「会话归档与检索」页点击「增量同步归档」备份对话）；如需复原可在历史审计页点「一键撤销」。",
        ),
        GovernanceAction::SqliteVacuum => (
            "对体积膨胀的 SQLite 数据库执行原生 VACUUM 碎片整理并回收内部空闲页，不丢失任何数据记录。",
            "执行前请先关闭正在访问该数据库的客户端，避免数据库文件锁冲突，再勾选并通过预检执行。",
        ),
        GovernanceAction::VhdxCompactElevated => (
            "自动执行 wsl --shutdown 并按需弹出一次 Windows UAC 提权，调用 Optimize-VHD / diskpart 紧缩 .vhdx 虚拟磁盘内部空洞，将空间真正归还给宿主机。",
            "请先在 WSL 或 Docker 内删掉无用镜像/缓存，再勾选 .vhdx 项进入预检执行；紧缩期间 WSL 与 Docker 容器会短暂停止。",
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
            "聚焦第一环（客户端状态）：涵盖 Cursor、Claude Code、Codex、Antigravity、OpenCode、WorkBuddy 等 AI 客户端的主目录、日志、缓存与僵尸工作区。"
        }
        RingKind::AgentSprawl => {
            "聚焦第二环（Agent 沙盒/Worktree）：涵盖 AI 并行实验沙盒、Git Worktree 分支工作树与 Playwright 浏览器现场。"
        }
        RingKind::PatternAndCaches => {
            "聚焦第三环（临时与构建缓存）：涵盖 %TEMP% 孤儿残片、工程构建哈希缓存（如 Flutter/Rust/Gradle）及包管理器全局缓存。"
        }
        RingKind::ModelHub => {
            "聚焦第四环（本地大模型）：涵盖 Ollama、HuggingFace、LM Studio 等本地权重目录、下载残片、历史快照与重复权重去重项。"
        }
        RingKind::ContainerVhdx => {
            "聚焦第五环（容器与 VHDX）：涵盖 Docker 镜像/容器/数据卷/BuildKit 缓存及 WSL2 / Docker Desktop 的 .vhdx 虚拟磁盘。"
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
            "取消按恢复成本与活锁过滤，同时展示自动直清 (L0)、手动处理 (L2)、核心保护 (L3) 及所有活锁项。".to_string(),
        ),
        TierFilter::L0 => (
            match bytes_hint {
                Some(b) => format!("自动直清 (L0) · 可省 {}", format_bytes(b)),
                None => "自动直清 (L0 零恢复成本)".to_string(),
            },
            "仅显示 L0 零恢复成本的纯孤儿垃圾（如临时残片、过期构建哈希），删除后可无痛自动重建，也是应用内守护唯一允许自动清理的级别。".to_string(),
        ),
        TierFilter::L2 => (
            match bytes_hint {
                Some(b) => format!("手动处理 (L2) · 可省 {}", format_bytes(b)),
                None => "手动处理 (L2 人工决策)".to_string(),
            },
            "仅显示需人工确认的 L2 治理项（包缓存、沙盒、Worktree、旧模型快照、Docker/VHDX 等），应用内守护永不自动动刀，部分项建议先同盘暂存 48h 备份。".to_string(),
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
            "仅显示命中五维路径风控锁的资产（活跃进程占用、Windows 句柄锁、僵尸孤儿进程、Docker 运行中挂载、跨脚本硬编码引用、.diskwardenkeep 或有效沙盒租约）。".to_string(),
        ),
    };

    let usage = match (tf, active) {
        (TierFilter::All, true) => {
            "当前已展示全部等级；点击右侧任一等级按钮可快速缩小排查范围。".to_string()
        }
        (TierFilter::All, false) => "点击恢复显示全部恢复等级的治理项。".to_string(),
        (_, true) => "当前已启用该筛选；再次点击此按钮（或点「全部等级」）取消过滤。".to_string(),
        (TierFilter::L0, false) => {
            "点击仅查看 L0 自动直清项，便于配合底部「一键选自动直清 (L0)」批量核验清理；再次点击取消。".to_string()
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
            "恢复等级：自动直清 (L0)",
            "零恢复成本孤儿垃圾，删除后不影响业务且可自动重建，支持安全直删或由应用内守护静默清理。",
        ),
        RestoreCostTier::L2 => {
            if action == GovernanceAction::SameVolumeTrash {
                (
                    "恢复等级：手动处理 (建议先暂存备份)",
                    "需人工确认的 L2 资产，自动守护永不自动清理；推荐先用「同盘暂存备份 (48h 可撤销)」观察无异常后再销毁。",
                )
            } else {
                (
                    "恢复等级：手动处理 (L2)",
                    "具备一定重建或重下载成本的资产，自动守护绝不自动动刀，请人工核对后再通过预检执行或按命令处理。",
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
            "集中查看全盘五环可治理资产、物理占用与可回收空间、恢复成本等级、冷热活跃度及实时风控锁证据。",
            "点击切换至此页；支持按分区水位、五环、等级与关键词筛选，勾选目标后点右下角「五维风控预检并执行」。",
        ),
        ActiveTab::AuditHistory => TooltipGuide::new(
            "操作审计日志",
            "集中浏览每次自动守护、五环治理、暂存还原/销毁、一键撤销、配置变更与 MCP/CLI 的持久化操作记录，并支持展开每条受影响的具体路径明细与一键撤销可逆操作。",
            "点击切换并从 operations.db 刷新最新流水；支持按分类筛选、关键词搜索与点击「查看详情」核对每一项改动。",
        ),
        ActiveTab::TrashBackup => TooltipGuide::new(
            "同盘暂存备份站",
            "独立管理各分区 .diskwarden-trash 48h 同盘暂存备份条目，支持按分区与关键词查找、1 秒无损原路撤销还原、单条永久销毁或一键清理到期备份。",
            "点击切换并刷新暂存备份列表；误暂存点「1 秒撤销还原」，确认无碍后点「永久销毁」腾出真实磁盘空间。",
        ),
        ActiveTab::GuardianRules => TooltipGuide::new(
            "守护策略 · 规则 · AI 协同",
            "配置纯绿色应用内低水位自动守护（仅自动清 L0，关窗即停）、一键为本机 AI 工具安装 Skill / 配置 MCP，以及管理 rules.toml 清理规则。",
            "点击切换并自动刷新本机 AI 工具检测状态；修改参数或规则后请点击对应卡片右上角的保存按钮生效。",
        ),
        ActiveTab::Archive => TooltipGuide::new(
            "会话归档与全文检索",
            "离线浏览和跨工具全文/正则检索本机各 AI 客户端的历史对话（Zstd 压缩存于本地 SQLite FTS5），支持单会话导出为 Markdown。",
            "点击切换并加载归档库；如尚未归档或需同步最新对话，请点击本页右上角「增量同步归档」。",
        ),
    }
}
