mod archive;
mod cursor;
mod guard;
mod history;
mod lease;
mod legacy_restore;
mod lzx;
mod optimize;
mod rules;
mod scan;
mod skill;
mod trash;
mod vhdx;

use crate::agent_bridge::mcp_stdio::run_mcp_stdio_server;
use crate::config::DiskWardenConfig;
use crate::foundation::guardian::{GuardianRunOptions, GuardianScanMode};
use crate::foundation::types::RingKind;
use crate::models::OptimizationTarget;
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "diskwarden",
    version,
    about = concat!("DiskWarden v", env!("CARGO_PKG_VERSION"), " — AI 时代的纯 Rust 原生磁盘守护工具（五环治理 · 自动直清/手动处理/核心保护三级自治 · 路径级风控 · 内置 MCP/Skill）")
)]
pub struct Cli {
    /// 自定义 DiskWarden 数据目录（存 archive.db / operations.db / rules.toml / guardian.toml）
    #[arg(long, global = true)]
    pub data_dir: Option<PathBuf>,

    /// 自定义跨盘安全隔离区目录（如 E:\DiskWarden-Storage\quarantine）
    #[arg(long, global = true)]
    pub quarantine_dir: Option<PathBuf>,

    /// 覆盖 AI 客户端数据路径，如 --override cursor=D:\mock\Cursor
    #[arg(long = "override", global = true)]
    pub overrides: Vec<String>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// 启动原生暗色桌面工作台 GUI（不带参数直接运行程序时的默认行为）
    Gui,

    /// 盘点本地存储占用：默认兼容 v2 AI 客户端盘点；传入 --rings 执行 v3 五环全景治理扫描
    Scan {
        /// 仅扫描指定 AI 客户端 ID（如 codex cursor antigravity opencode workbuddy claude_code）
        #[arg(long, num_args = 0..)]
        tools: Option<Vec<String>>,
        /// v3 五环治理扫描过滤（all / c1 / c2 / c3 / c4 / c5 / agent_state / agent_sprawl / pattern_and_caches / model_hub / container_vhdx，兼容 r1-r5）
        #[arg(long, num_args = 1.., value_parser = parse_scan_ring)]
        rings: Option<Vec<String>>,
        /// 包含预留扩展工具（Windsurf / Cline）
        #[arg(long)]
        include_optional: bool,
        /// 开启 Win32 Restart Manager 句柄级锁扫描
        #[arg(long)]
        deep_locks: bool,
        /// 优先仅按历史清理目录与已知热点快扫（免全盘读目录；冷启动零历史时才回退一次全盘建库）
        #[arg(long, alias = "fast")]
        history_first: bool,
        /// 严格仅扫描历史清理目录与已知热点，绝不回退全盘扫描
        #[arg(long, conflicts_with = "history_first")]
        history_only: bool,
        /// 可选：优先/限定扫描目标盘符（如 C: 或 D:）
        #[arg(long, value_parser = parse_drive)]
        drive: Option<String>,
        /// 以 JSON 格式输出完整盘点报告
        #[arg(long)]
        json: bool,
    },

    /// 列出本机各磁盘分区余量与水位告警状态
    Drives {
        #[arg(long)]
        json: bool,
    },

    /// 应用内纯绿色守护引擎（不写注册表/计划任务）：支持单次巡检或前台水位哨兵循环
    Guard {
        /// 按已保存的清理授权运行一次。默认只监测，传 --dry-run 可预览。
        #[arg(long, conflicts_with_all = ["daemon", "status"])]
        once: bool,
        /// 限定巡检的治理环（all / c1 / c2 / c3 / c4，兼容 r1-r4）
        #[arg(long, num_args = 1.., value_parser = guard::parse_ring)]
        rings: Option<Vec<String>>,
        /// 保留兼容参数（当前守护默认仅自动直清 L0，手动与保护项均不自动处理）
        #[arg(long)]
        l0_only: bool,
        /// 严格仅按历史清理目录与到期暂存处理，绝不回退全盘扫描
        #[arg(long, conflicts_with = "full_scan")]
        history_only: bool,
        /// 强制执行轻量 L0 全量探索扫描（默认采用历史优先策略，免全盘扫）
        #[arg(long)]
        full_scan: bool,
        /// 可选：优先清理指定盘符（如 C:）的历史热点目录
        #[arg(long, value_parser = parse_drive)]
        drive: Option<String>,
        /// 前台持续监测与定时巡检（Ctrl+C 即停）。--dry-run 对每一轮有效，--json 输出逐行 JSON。
        #[arg(long)]
        daemon: bool,
        /// 查看近期守护运行审计记录与当前水位
        #[arg(long, conflicts_with_all = ["daemon", "dry_run", "history_only", "full_scan", "rings", "drive", "l0_only"])]
        status: bool,
        /// 演练模式，不删除或移动任何文件
        #[arg(long)]
        dry_run: bool,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },

    /// 管理 %TEMP% / 工程裁剪 / 沙盒规则库 (rules.toml)
    Rules {
        #[command(subcommand)]
        cmd: RulesCommands,
    },

    /// 管理 AI 沙盒租约 (.diskwarden.toml) 与永久保护哨兵 (.diskwardenkeep)
    Lease {
        #[command(subcommand)]
        cmd: LeaseCommands,
    },

    /// 管理暂存记录和备份，支持列出、恢复和销毁
    Trash {
        #[command(subcommand)]
        cmd: TrashCommands,
    },

    /// 启动标准 JSON-RPC 2.0 over stdio MCP Server（供 Codex / Claude Code / Cursor / Antigravity / OpenCode / WorkBuddy 调用）
    Mcp,

    /// 导出或一键安装 DiskWarden Skill 与 MCP 配置到本机 AI 工具
    Skill {
        #[command(subcommand)]
        cmd: SkillCommands,
    },

    /// 诊断跨盘 WSL2 / Docker .vhdx 虚拟磁盘空洞与按需单次 UAC 提权紧缩
    Vhdx {
        #[command(subcommand)]
        cmd: VhdxCommands,
    },

    /// 备份并重建 Cursor 数据库。会移除部分历史键并影响旧聊天，请先演练。
    #[command(name = "cursor-prune-db")]
    CursorPruneDb {
        /// 可选：指定 state.vscdb 路径（默认自动定位 Cursor User/globalStorage/state.vscdb）
        #[arg(long)]
        db: Option<PathBuf>,
        /// 原库备份目录。显式指定时备份不自动过期，留空则沿用同盘暂存保留期。
        #[arg(long)]
        backup_dir: Option<PathBuf>,
        /// 演练模式（评估数据库变化并记录演练审计，不替换原库）
        #[arg(long)]
        dry_run: bool,
        /// 以 JSON 格式输出结果
        #[arg(long)]
        json: bool,
    },

    /// 使用 NTFS LZX 压缩冷文件，可用 --undo 解压，节省量取决于文件内容
    #[command(name = "lzx-compress")]
    LzxCompress {
        /// 目标目录或文件路径（默认指向 ~/.grok/agent-host-daemon/sessions）
        #[arg(long)]
        path: Option<PathBuf>,
        /// 冷文件判定天数（默认 7 天；超过此天数用 LZX，近期活跃文件仅在 --compress-active 时用常规 LZNT1）
        #[arg(long, default_value_t = 7)]
        min_age_days: u64,
        /// 是否同时对未满天数的活跃非 WAL 文件执行常规 LZNT1 压缩（默认关闭，仅压缩冷文件）
        #[arg(long)]
        compress_active: bool,
        /// 一键解压还原目标路径下的所有 LZX 与 LZNT1 压缩文件
        #[arg(long)]
        undo: bool,
        /// 演练模式，不修改磁盘文件
        #[arg(long)]
        dry_run: bool,
        /// 以 JSON 格式输出结果
        #[arg(long)]
        json: bool,
    },

    /// 内部保留命令：按需单次 UAC 提权执行 .vhdx 紧缩子进程
    #[command(hide = true, name = "internal-compact-vhdx")]
    InternalCompactVhdx {
        #[arg(long)]
        vhdx: PathBuf,
        #[arg(long)]
        result_file: Option<PathBuf>,
    },

    /// 执行前置风控预检或空间优化（压缩 / VACUUM / 隔离清理 / 跨盘联接）
    Optimize {
        /// 所属工具 ID（codex / cursor / antigravity / opencode / workbuddy / claude_code）
        #[arg(long)]
        tool: String,
        /// 目标文件或目录路径
        #[arg(long)]
        path: String,
        /// 优化策略：ntfs_compress / ntfs_decompress / sqlite_vacuum / safe_quarantine / direct_delete / relocate_junction
        #[arg(long)]
        strategy: String,
        /// 目标路径（relocate_junction 必填；safe_quarantine 可选自定义隔离根目录）
        #[arg(long)]
        destination: Option<String>,
        /// safe_quarantine 或 direct_delete 时仅清理目录内子项，保留空父目录
        #[arg(long)]
        clear_children_only: bool,
        /// 仅运行前置风控预检，不执行
        #[arg(long)]
        preflight_only: bool,
        /// 演练模式，不修改磁盘文件
        #[arg(long)]
        dry_run: bool,
    },

    /// 一键撤销历史可逆操作（NTFS 解压 / 隔离区还原 / 跨盘联接回迁）
    Undo {
        operation_id: String,
        #[arg(long)]
        dry_run: bool,
    },

    /// 查看优化前后对比历史记录（支持按 --id 查看单条完整详情，或 --hotspots 查看历史清理热点目录）
    History {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// 指定单条操作 ID 查看完整详情 JSON
        #[arg(long)]
        id: Option<String>,
        /// 查看按优先级排序的历史清理热点目录索引（用于下一次免全盘扫极速腾空间）
        #[arg(long)]
        hotspots: bool,
        /// 可选：配合 --hotspots 优先排列指定盘符（如 C:）
        #[arg(long)]
        drive: Option<String>,
    },

    /// 高压缩归档同步、浏览与跨工具全文检索
    Archive {
        #[command(subcommand)]
        cmd: ArchiveCommands,
    },
}

#[derive(Args, Debug, Clone)]
pub struct RuleSpecCliArgs {
    /// 可选：直接通过 JSON 字符串传入完整规则定义（字段与 MCP add_cleanup_rule 完全一致）
    #[arg(long)]
    pub json_spec: Option<String>,
    /// 可选：从 JSON 文件读取规则定义
    #[arg(long)]
    pub from_file: Option<PathBuf>,
    /// 规则类别：custom / temp / retain / workspace_artifact / sandbox_root / extra_workspace_root / protected_glob
    #[arg(long)]
    pub category: Option<String>,
    /// 可选唯一规则 ID（留空自动生成）
    #[arg(long)]
    pub id: Option<String>,
    /// 规则易读名称
    #[arg(long)]
    pub name: Option<String>,
    /// 规则描述说明
    #[arg(long)]
    pub description: Option<String>,
    /// 来源 Agent 标识（如 codex / antigravity / opencode / claude_code / cursor）
    #[arg(long, alias = "owner")]
    pub agent: Option<String>,
    /// [custom] 目标扫描绝对目录路径
    #[arg(long)]
    pub root_dir: Option<String>,
    /// [sandbox_root / extra_workspace_root / custom别名] 目标绝对路径
    #[arg(long)]
    pub path: Option<String>,
    /// [custom / temp] 文件/目录匹配 Glob（可重复传入多次，如 --glob "*.log" --glob "tmp-*"）
    #[arg(long = "glob")]
    pub globs: Vec<String>,
    /// 冷却保护小时数（L0 强制 >= 1）
    #[arg(long)]
    pub min_age_hours: Option<u64>,
    /// [custom / retain / temp] 保留最新 N 项（必须 >= 1）
    #[arg(long)]
    pub keep_latest_n: Option<usize>,
    /// 恢复成本等级：L0（自动直清） / L2（手动处理，默认） / L3（核心保护）
    #[arg(long, alias = "restore-cost")]
    pub tier: Option<String>,
    /// 推荐清理策略：same_volume_trash / fast_purge / retain_latest_n / manual_only
    #[arg(long)]
    pub action: Option<String>,
    /// [temp / custom] 关联可能占用临时或缓存文件的进程名提示（可重复传入）
    #[arg(long = "lock-hint")]
    pub lock_hints: Vec<String>,
    /// [retain] 工程内目标相对子目录（如 .dart_tool/flutter_build）
    #[arg(long)]
    pub target_rel_suffix: Option<String>,
    /// [retain / custom] 仅淘汰 32 位十六进制构建哈希目录
    #[arg(long)]
    pub hash_dirs_only: bool,
    /// [retain / custom] 保留文件名或相对规则根目录的路径 Glob（如 dist/*.zip，可重复传入）
    #[arg(long = "keep-glob")]
    pub keep_file_globs: Vec<String>,
    /// [workspace_artifact] 子类型：subdir_pattern / rel_path / kondo_build_dir
    #[arg(long)]
    pub kind: Option<String>,
    /// [workspace_artifact:subdir_pattern] 工程内父目录相对路径
    #[arg(long)]
    pub parent_dir: Option<String>,
    /// [workspace_artifact:subdir_pattern] 父目录下匹配子项 Glob（可重复传入）
    #[arg(long = "entry-glob-item")]
    pub entry_globs: Vec<String>,
    /// [workspace_artifact:rel_path / kondo_build_dir] 工程内目标相对路径
    #[arg(long)]
    pub rel_path: Option<String>,
    /// [workspace_artifact] 工程特征标志文件（可重复传入，如 --marker Cargo.toml）
    #[arg(long = "marker")]
    pub marker_files: Vec<String>,
    /// [sandbox_root] 可选：匹配根目录一级子目录的通配符（如 experiment-*）
    #[arg(long)]
    pub entry_glob: Option<String>,
    /// [sandbox_root] 分桶深度（1 或 2）
    #[arg(long)]
    pub bucket_depth: Option<usize>,
    /// [extra_workspace_root / protected_glob] 目标值或保护通配模式
    #[arg(long, alias = "pattern")]
    pub value: Option<String>,
    /// 新增后默认设为停用状态
    #[arg(long)]
    pub disabled: bool,
    /// 若同 ID 规则已存在，允许覆盖更新
    #[arg(long)]
    pub overwrite: bool,
    /// 演练模式：仅校验并试扫预览，不写入 rules.toml
    #[arg(long)]
    pub dry_run: bool,
    /// 以 JSON 格式输出完整结果
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand, Debug)]
pub enum RulesCommands {
    /// 列出当前生效的所有内置与自定义规则（支持按类别与启用状态过滤）
    List {
        /// 可选按类别过滤：all / custom / temp / retain / workspace_artifact / sandbox_root / extra_workspace_root / protected_glob
        #[arg(long)]
        category: Option<String>,
        /// 仅显示已启用的规则
        #[arg(long)]
        enabled_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// 新增或更新一条清理/裁剪/沙盒/工程根/永久保护规则（带安全风控校验与审计落库）
    Add(RuleSpecCliArgs),
    /// 校验并只读试扫一条规则的命中范围，绝不写入 rules.toml 或删除文件
    Preview(RuleSpecCliArgs),
    /// 启用指定 ID 的规则
    Enable {
        id: String,
        #[arg(long)]
        category: Option<String>,
        #[arg(long, alias = "owner")]
        agent: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 停用指定 ID 的规则
    Disable {
        id: String,
        #[arg(long)]
        category: Option<String>,
        #[arg(long, alias = "owner")]
        agent: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 移除一条规则（按 id，或对 extra_workspace_root / protected_glob 按原值移除）
    Remove {
        id: String,
        #[arg(long)]
        category: Option<String>,
        /// 允许删除内置规则（默认受保护拒绝，推荐优先使用 disable）
        #[arg(long)]
        allow_builtin: bool,
        #[arg(long, alias = "owner")]
        agent: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 导出官方规则库到 %LOCALAPPDATA%\DiskWarden\rules.toml 便于自定义编辑
    Export {
        #[arg(long)]
        force: bool,
    },
    /// 打印 rules.toml 与 guardian.toml 路径
    Path,
    /// 预览旧版个人路径和临时文件规则。导入后保持停用，已有同 ID 规则不变。
    ImportLegacyExamples {
        /// 将预览中列出的规则合并到 rules.toml
        #[arg(long)]
        apply: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum LeaseCommands {
    /// 为临时实验沙盒登记 .diskwarden.toml 租约
    Register {
        #[arg(long)]
        path: PathBuf,
        #[arg(long, default_value = "manual")]
        owner: String,
        #[arg(long, default_value = "experiment")]
        purpose: String,
        #[arg(long, default_value_t = 24)]
        ttl_hours: i64,
        #[arg(long = "keep")]
        keep_globs: Vec<String>,
        #[arg(long, default_value = "same_volume_trash")]
        on_expire: String,
    },
    /// 检查指定目录的沙盒租约与保护状态
    Inspect {
        #[arg(long)]
        path: PathBuf,
    },
    /// 在目录中写入 .diskwardenkeep 永久保护标记
    Keep {
        #[arg(long)]
        path: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
pub enum TrashCommands {
    /// 列出各盘 .diskwarden-trash 中的暂存记录
    List {
        /// 重新发现后来上线的卷上的孤立暂存清单，只登记待核对记录。
        #[arg(long)]
        rediscover: bool,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// 按暂存 ID 请求还原。若原路径存在冲突，请先核对双方内容。
    Restore {
        trash_id: String,
        /// 将可核验的 Cursor 备份或旧版待核对项复制到新路径。旧版另存要求父目录已存在。
        #[arg(long)]
        to: Option<PathBuf>,
    },
    /// 永久销毁单条同盘暂存项
    Purge { trash_id: String },
    /// 清理所有已超过后悔期的暂存项
    PurgeExpired {
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum SkillCommands {
    /// 查看本机 AI 客户端 Skill 与 MCP 接入状态
    List {
        #[arg(long)]
        json: bool,
    },
    /// 一键安装 DiskWarden Skill 与 MCP 到 Codex / Antigravity / OpenCode / Claude Code / Cursor / WorkBuddy
    Install {
        #[arg(long, num_args = 0..)]
        targets: Option<Vec<String>>,
        /// 同时非破坏性写入 MCP Server 配置
        #[arg(long)]
        with_mcp: bool,
        #[arg(long)]
        json: bool,
    },
    /// 打印 SKILL.md 与通用 MCP JSON 配置片段
    Print,
}

#[derive(Subcommand, Debug)]
pub enum VhdxCommands {
    /// 扫描全盘 WSL2 与 Docker .vhdx 虚拟磁盘及空洞诊断
    List {
        #[arg(long)]
        json: bool,
    },
    /// 对指定 .vhdx 发起按需单次 UAC 提权紧缩
    Compact {
        #[arg(long)]
        vhdx: PathBuf,
        #[arg(long)]
        dry_run: bool,
    },
    /// 检测并在 %USERPROFILE%\.wslconfig 开启 sparseVhd=true
    EnableSparse,
}

#[derive(Subcommand, Debug)]
pub enum ArchiveCommands {
    /// 增量同步各工具对话到统一归档库
    Sync {
        #[arg(long, num_args = 0..)]
        tools: Option<Vec<String>>,
        #[arg(long)]
        full: bool,
    },
    /// 查看归档库统计信息与压缩比
    Stats,
    /// 按工具/项目/时间/体积浏览历史会话
    List {
        #[arg(long)]
        tool: Option<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long, default_value = "updated_at")]
        sort: String,
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// 跨工具全文检索与正则搜索
    Search {
        query: String,
        #[arg(long)]
        tool: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        regex: bool,
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// 将指定会话一键导出为 Markdown
    Export {
        session_id: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

fn parse_scan_ring(raw: &str) -> Result<String, String> {
    if raw.eq_ignore_ascii_case("all") || RingKind::from_code(raw).is_some() {
        Ok(raw.to_owned())
    } else {
        Err(format!("无法识别治理环 {raw}，请使用 all 或 c1 至 c5"))
    }
}

fn parse_drive(raw: &str) -> Result<String, String> {
    match raw.trim().as_bytes() {
        [letter] | [letter, b':'] | [letter, b':', b'\\' | b'/'] if letter.is_ascii_alphabetic() =>
            Ok(format!("{}:", letter.to_ascii_uppercase() as char)),
        _ => Err(format!("无效盘符 {raw}，请使用 C: 这样的盘符")),
    }
}

pub fn build_config(cli: &Cli) -> DiskWardenConfig {
    let mut cfg = cli.data_dir.clone().map(DiskWardenConfig::with_data_dir).unwrap_or_default();
    if let Some(q) = &cli.quarantine_dir {
        cfg.quarantine_dir = Some(q.clone());
    }
    for pair in &cli.overrides {
        if let Some((k, v)) = pair.split_once('=') {
            cfg.tool_path_overrides
                .insert(k.trim().to_ascii_lowercase(), PathBuf::from(v.trim()));
        }
    }
    cfg
}

pub fn run_cli(cli: Cli) -> i32 {
    let cfg = build_config(&cli);
    let Some(cmd) = cli.command else {
        return crate::gui::run_gui(cfg);
    };

    match cmd {
        Commands::Gui => crate::gui::run_gui(cfg),
        Commands::Mcp => run_mcp_stdio_server(cfg),
        Commands::InternalCompactVhdx { vhdx, result_file } => vhdx::internal_compact(
            vhdx,
            result_file,
        ),
        Commands::CursorPruneDb {
            db,
            backup_dir,
            dry_run,
            json,
        } => cursor::run(cfg, db, backup_dir, dry_run, json),
        Commands::LzxCompress {
            path,
            min_age_days,
            compress_active,
            undo,
            dry_run,
            json,
        } => lzx::run(cfg, path, min_age_days, compress_active, undo, dry_run, json),
        Commands::Drives { json } => scan::drives(cfg, json),
        Commands::Scan {
            tools,
            rings,
            include_optional,
            deep_locks,
            history_first,
            history_only,
            drive,
            json,
        } => scan::run(
            cfg,
            scan::Options {
                tools,
                rings,
                include_optional,
                deep_locks,
                history_first,
                history_only,
                drive,
                json,
            },
        ),
        Commands::Guard {
            once,
            rings,
            l0_only,
            history_only,
            full_scan,
            drive,
            daemon,
            status,
            dry_run,
            json,
        } => {
            let _ = (once, l0_only);
            let rings = match guard::ring_filter(rings.as_deref()) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            };
            let options = GuardianRunOptions {
                dry_run,
                rings,
                mode: if full_scan {
                    GuardianScanMode::ForceFullScan
                } else if history_only {
                    GuardianScanMode::HistoryOnly
                } else {
                    GuardianScanMode::HistoryFirst
                },
                preferred_drives: drive.into_iter().collect(),
            };
            guard::run(cfg, options, daemon, status, json)
        }
        Commands::Rules { cmd } => rules::run(cfg, cmd),
        Commands::Lease { cmd } => lease::run(cfg, cmd),
        Commands::Trash { cmd } => trash::run(cfg, cmd),
        Commands::Skill { cmd } => skill::run(cfg, cmd),
        Commands::Vhdx { cmd } => vhdx::run(cfg, cmd),
        Commands::Optimize {
            tool,
            path,
            strategy,
            destination,
            clear_children_only,
            preflight_only,
            dry_run,
        } => optimize::run(
            cfg,
            OptimizationTarget {
                path,
                tool_id: tool,
                strategy,
                destination,
                clear_children_only,
                estimated_bytes: None,
            },
            preflight_only,
            dry_run,
        ),
        Commands::Undo {
            operation_id,
            dry_run,
        } => optimize::undo(cfg, operation_id, dry_run),
        Commands::History {
            limit,
            id,
            hotspots,
            drive,
        } => history::run(cfg, limit, id, hotspots, drive),
        Commands::Archive { cmd } => archive::run(cfg, cmd),
    }
}
