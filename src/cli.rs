use crate::agent_bridge::mcp_stdio::run_mcp_stdio_server;
use crate::agent_bridge::skill_exporter::{
    install_skills, list_skill_targets, render_disk_guardian_skill_md, render_mcp_json_snippet,
};
use crate::archive::{ArchiveSearchEngine, ArchiveStore, ArchiveSyncEngine};
use crate::config::DiskWardenConfig;
use crate::diff_store::DiffStore;
use crate::domains::RingRegistry;
use crate::foundation::audit_store::AuditStore;
use crate::foundation::executor::same_vol_trash::{
    purge_expired_trash, purge_same_volume_trash_entry, restore_from_same_volume_trash,
};
use crate::foundation::executor::vhdx_compact::{
    enable_wsl_sparse_vhd, is_wsl_sparse_vhd_enabled, request_elevated_vhdx_compact,
    run_internal_compact_vhdx,
};
use crate::foundation::guard::ref_and_lease::{
    inspect_sandbox_lease, write_sandbox_lease, LeaseStatus, KEEP_MARKER_FILE,
};
use crate::foundation::guardian::InAppGuardian;
use crate::foundation::platform_fs::{format_bytes, format_rfc3339_local, list_disk_drives};
use crate::foundation::types::{RingKind, SandboxLease};
use crate::models::{AffectedPathDetail, DiffItem, OptimizationTarget};
use crate::optimizer::{InPlaceOptimizer, OptimizerError};
use crate::scanner::AssetScanner;
use chrono::{Duration, Utc};
use clap::{Parser, Subcommand};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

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
        /// v3 五环治理扫描过滤（all / r1 / r2 / r3 / r4 / r5 / agent_state / agent_sprawl / pattern_and_caches / model_hub / container_vhdx）
        #[arg(long, num_args = 0..)]
        rings: Option<Vec<String>>,
        /// 包含预留扩展工具（Windsurf / Cline）
        #[arg(long)]
        include_optional: bool,
        /// 开启 Win32 Restart Manager 句柄级锁扫描
        #[arg(long)]
        deep_locks: bool,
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
        /// 仅执行一次受自动直清 (L0) 契约约束的巡检后退出
        #[arg(long)]
        once: bool,
        /// 限定巡检的治理环（如 r1 / r2 / r3 / r4）
        #[arg(long, num_args = 0..)]
        rings: Option<Vec<String>>,
        /// 保留兼容参数（当前守护默认仅自动直清 L0，手动与保护项均不自动处理）
        #[arg(long)]
        l0_only: bool,
        /// 前台持续运行 60s 水位哨兵 + 定时巡检循环（Ctrl+C 即停，零系统残留）
        #[arg(long)]
        daemon: bool,
        /// 查看近期守护运行审计记录与当前水位
        #[arg(long)]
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

    /// 管理各盘同盘暂存备份站 (.diskwarden-trash)：列表 / 1 秒撤销还原 / 销毁
    Trash {
        #[command(subcommand)]
        cmd: TrashCommands,
    },

    /// 启动标准 JSON-RPC 2.0 over stdio MCP Server（供 Codex / Claude Code / Cursor / Antigravity 调用）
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

    /// 查看优化前后对比历史记录（支持按 --id 查看单条完整详情）
    History {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// 指定单条操作 ID 查看完整详情 JSON
        #[arg(long)]
        id: Option<String>,
    },

    /// 高压缩归档同步、浏览与跨工具全文检索
    Archive {
        #[command(subcommand)]
        cmd: ArchiveCommands,
    },
}

#[derive(Subcommand, Debug)]
pub enum RulesCommands {
    /// 列出当前生效的所有内置与自定义规则
    List {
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
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// 1 秒原路撤销还原同盘暂存项
    Restore { trash_id: String },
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
    /// 一键安装 Disk Guardian Skill 到 Codex / Claude Code / Antigravity / Cursor / WorkBuddy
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

pub fn build_config(cli: &Cli) -> DiskWardenConfig {
    let mut cfg = DiskWardenConfig::default();
    if let Some(d) = &cli.data_dir {
        cfg.data_dir = d.clone();
        cfg.ensure_data_dir();
    }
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

        Commands::InternalCompactVhdx { vhdx, result_file } => {
            let res = run_internal_compact_vhdx(&vhdx, result_file.as_deref());
            if res.success { 0 } else { 1 }
        }

        Commands::Drives { json } => {
            let gcfg = cfg.load_guardian_config();
            let drives: Vec<_> = list_disk_drives()
                .iter()
                .map(|d| {
                    crate::foundation::types::DriveWatermarkStatus::from_drive(
                        d,
                        gcfg.warning_free_gb,
                        gcfg.critical_free_gb,
                    )
                })
                .collect();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&drives).unwrap_or_else(|_| "[]".into())
                );
            } else {
                println!("=== DiskWarden v3 本机磁盘分区余量与水位 ===");
                for d in drives {
                    println!(
                        "  {:<4} 总计 {:>10} | 可用 {:>10} | 已用 {:>5.1}% | [{}]",
                        d.drive,
                        format_bytes(d.total_bytes),
                        format_bytes(d.free_bytes),
                        d.used_percent,
                        d.level.label()
                    );
                }
            }
            0
        }

        Commands::Scan {
            tools,
            rings,
            include_optional,
            deep_locks,
            json,
        } => {
            if let Some(ring_args) = rings {
                let parsed: Vec<RingKind> = if ring_args.is_empty()
                    || ring_args.iter().any(|s| s.eq_ignore_ascii_case("all"))
                {
                    Vec::new()
                } else {
                    ring_args
                        .iter()
                        .filter_map(|s| RingKind::from_code(s))
                        .collect()
                };
                let rules = cfg.load_rules();
                let gcfg = cfg.load_guardian_config();
                let registry = RingRegistry::default_all(include_optional);
                let report = registry.scan_rings(
                    &cfg,
                    &rules,
                    &gcfg,
                    if parsed.is_empty() {
                        None
                    } else {
                        Some(&parsed)
                    },
                    deep_locks,
                );
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
                    );
                    return 0;
                }
                print_v3_report(&report);
                return 0;
            }

            // 向后兼容 v2 AI 客户端盘点输出
            let scanner = AssetScanner::new(cfg);
            let report = scanner.scan_all(tools.as_deref(), include_optional, |_, _| {});
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
                );
                return 0;
            }
            print_v2_report(&report);
            0
        }

        Commands::Guard {
            once,
            rings,
            l0_only,
            daemon,
            status,
            dry_run,
            json,
        } => {
            let rules = cfg.load_rules();
            let gcfg = cfg.load_guardian_config();
            let guardian = InAppGuardian::new(cfg.clone(), rules, gcfg);
            let audit = AuditStore::new(cfg.history_db_path());

            if status {
                let drives = guardian.poll_drive_watermarks();
                let runs = audit.list_guardian_runs(10);
                let total_freed = audit.total_guardian_freed_bytes();
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "drives": drives,
                            "total_freed_bytes": total_freed,
                            "recent_runs": runs,
                        }))
                        .unwrap_or_else(|_| "{}".into())
                    );
                } else {
                    println!(
                        "=== DiskWarden 应用内守护状态 (累计静默释放 {}) ===",
                        format_bytes(total_freed)
                    );
                    for d in drives {
                        println!(
                            "  {} 可用 {} ({:.1}% 已用) [{}]",
                            d.drive,
                            format_bytes(d.free_bytes),
                            d.used_percent,
                            d.level.label()
                        );
                    }
                    println!("\n近期守护巡检记录:");
                    for r in runs {
                        let op_tag = r
                            .operation_id
                            .as_deref()
                            .map(|id| format!(" [op: {id}]"))
                            .unwrap_or_default();
                        println!(
                            "  - {} | {}{}",
                            format_rfc3339_local(&r.started_at),
                            r.summary,
                            op_tag
                        );
                    }
                }
                return 0;
            }

            if daemon {
                println!(
                    "DiskWarden 应用内水位守护已启动（每 {}s 轮询磁盘水位，每 {} 分钟定时巡检，纯绿色无注册表驻留，按 Ctrl+C 停止）...",
                    guardian.guardian_cfg.watermark_poll_seconds,
                    guardian.guardian_cfg.sweep_interval_minutes
                );
                let stop = Arc::new(AtomicBool::new(false));
                let handle = guardian.spawn_background(stop, |ev| {
                    if !ev.low_watermark_drives.is_empty() {
                        println!(
                            "[低水位告警] {}",
                            ev.low_watermark_drives.join(", ")
                        );
                    }
                    if let Some(rec) = ev.run_record {
                        println!("[守护执行] {}", rec.summary);
                    }
                });
                let _ = handle.join();
                return 0;
            }

            // 默认或 --once：执行一次受控巡检
            let _ = once;
            let ring_list: Vec<RingKind> = rings
                .as_deref()
                .map(|rs| {
                    rs.iter()
                        .filter_map(|s| RingKind::from_code(s))
                        .collect()
                })
                .unwrap_or_default();
            let rec = if ring_list.is_empty() && !l0_only {
                guardian.run_once("manual", dry_run)
            } else {
                let effective_rings = if ring_list.is_empty() {
                    vec![
                        RingKind::AgentState,
                        RingKind::AgentSprawl,
                        RingKind::PatternAndCaches,
                        RingKind::ModelHub,
                    ]
                } else {
                    ring_list
                };
                guardian.run_once_filtered("manual", dry_run, &effective_rings, l0_only)
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rec).unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!("=== DiskWarden 守护巡检完成 ===");
                println!("{}", rec.summary);
            }
            0
        }

        Commands::Rules { cmd } => match cmd {
            RulesCommands::List { json } => {
                let rules = cfg.load_rules();
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rules).unwrap_or_else(|_| "{}".into())
                    );
                } else {
                    println!("=== DiskWarden 规则库 ({}) ===", cfg.rules_path().display());
                    println!(
                        "TEMP 规则: {} 条 | 保留最新 N 项规则: {} 条 | 工程产物规则: {} 条 | 沙盒根: {} 个 | 自定义规则: {} 条",
                        rules.temp_rules.len(),
                        rules.retain_rules.len(),
                        rules.workspace_artifact_rules.len(),
                        rules.sandbox_roots.len(),
                        rules.custom_rules.len()
                    );
                    for r in &rules.temp_rules {
                        println!(
                            "  [TEMP][{}][{}] {} ({:?}, 冷却 {}h)",
                            if r.enabled { "ON" } else { "OFF" },
                            r.restore_cost,
                            r.name,
                            r.globs,
                            r.min_age_hours
                        );
                    }
                    for r in &rules.retain_rules {
                        println!(
                            "  [RETAIN][{}][{}] {} ({} -> 保留最新 {})",
                            if r.enabled { "ON" } else { "OFF" },
                            r.restore_cost,
                            r.name,
                            r.target_rel_suffix,
                            r.keep_latest_n
                        );
                    }
                    for r in &rules.sandbox_roots {
                        println!(
                            "  [SANDBOX][{}] {} -> {} (depth={})",
                            if r.enabled { "ON" } else { "OFF" },
                            r.name,
                            r.path,
                            r.bucket_depth
                        );
                    }
                }
                0
            }
            RulesCommands::Export { force } => {
                let audit = AuditStore::new(cfg.history_db_path());
                match cfg.export_builtin_rules(force) {
                    Ok(p) => {
                        let summary = format!("已导出内置规则库到 {}", p.display());
                        let _ = audit.record_config_save(
                            "config_change",
                            "export_builtin_rules",
                            "CLI 导出内置规则库 (rules.toml)",
                            &p,
                            &summary,
                            &format!("force={force} · 写入路径 {}", p.display()),
                            true,
                        );
                        println!("{summary}");
                        0
                    }
                    Err(e) => {
                        let _ = audit.record_config_save(
                            "config_change",
                            "export_builtin_rules",
                            "CLI 导出内置规则库（失败）",
                            &cfg.rules_path(),
                            &format!("导出规则库失败: {e}"),
                            &e.to_string(),
                            false,
                        );
                        eprintln!("导出规则库失败: {e}");
                        1
                    }
                }
            }
            RulesCommands::Path => {
                println!("rules.toml    : {}", cfg.rules_path().display());
                println!("guardian.toml : {}", cfg.guardian_config_path().display());
                0
            }
        },

        Commands::Lease { cmd } => match cmd {
            LeaseCommands::Register {
                path,
                owner,
                purpose,
                ttl_hours,
                keep_globs,
                on_expire,
            } => {
                let now = Utc::now();
                let lease = SandboxLease {
                    schema_version: 1,
                    owner,
                    purpose,
                    created_at: now.to_rfc3339(),
                    expires_at: (now + Duration::hours(ttl_hours.clamp(1, 720))).to_rfc3339(),
                    on_expire,
                    keep_globs,
                };
                let audit = AuditStore::new(cfg.history_db_path());
                match write_sandbox_lease(&path, &lease) {
                    Ok(fp) => {
                        let detail = format!(
                            "owner={}, purpose={}, ttl={}h, expires={}, keep={:?}",
                            lease.owner, lease.purpose, ttl_hours, lease.expires_at, lease.keep_globs
                        );
                        let _ = audit.record_lease_action(
                            "cli",
                            "register_sandbox_lease",
                            "CLI 登记沙盒租约 (.diskwarden.toml)",
                            &path,
                            &fp,
                            &format!("已登记沙盒租约：{}", fp.display()),
                            &detail,
                            true,
                        );
                        println!("已登记沙盒租约: {}", fp.display());
                        println!("{}", serde_json::to_string_pretty(&lease).unwrap_or_default());
                        0
                    }
                    Err(e) => {
                        let _ = audit.record_lease_action(
                            "cli",
                            "register_sandbox_lease",
                            "CLI 登记沙盒租约（失败）",
                            &path,
                            &path.join(".diskwarden.toml"),
                            &format!("登记沙盒租约失败: {e}"),
                            &e.to_string(),
                            false,
                        );
                        eprintln!("登记沙盒租约失败: {e}");
                        1
                    }
                }
            }
            LeaseCommands::Inspect { path } => {
                let keep = path.join(KEEP_MARKER_FILE).exists();
                match inspect_sandbox_lease(&path) {
                    LeaseStatus::None => {
                        println!(
                            "路径 {} 无 .diskwarden.toml 租约 (永久保护标记 .diskwardenkeep: {})",
                            path.display(),
                            if keep { "存在" } else { "无" }
                        );
                    }
                    LeaseStatus::Active {
                        lease,
                        remaining_hours,
                        file_path,
                    } => {
                        println!(
                            "有效租约 ({})：owner={}, purpose={}, 剩余 {:.1}h, keep_globs={:?}",
                            file_path.display(),
                            lease.owner,
                            lease.purpose,
                            remaining_hours,
                            lease.keep_globs
                        );
                    }
                    LeaseStatus::Expired {
                        lease,
                        overdue_hours,
                        file_path,
                    } => {
                        println!(
                            "已过期租约 ({})：owner={}, purpose={}, 已过期 {:.1}h (已转入手动处理，建议暂存备份，保留 {:?})",
                            file_path.display(),
                            lease.owner,
                            lease.purpose,
                            overdue_hours,
                            lease.keep_globs
                        );
                    }
                }
                0
            }
            LeaseCommands::Keep { path } => {
                let audit = AuditStore::new(cfg.history_db_path());
                let marker = path.join(KEEP_MARKER_FILE);
                if let Err(e) = fs::create_dir_all(&path).and_then(|_| {
                    fs::write(
                        &marker,
                        format!("# Protected by DiskWarden on {}\n", Utc::now().to_rfc3339()),
                    )
                }) {
                    let _ = audit.record_lease_action(
                        "cli",
                        "mark_keep_protected",
                        "CLI 写入永久保护哨兵（失败）",
                        &path,
                        &marker,
                        &format!("写入保护标记失败: {e}"),
                        &e.to_string(),
                        false,
                    );
                    eprintln!("写入保护标记失败: {e}");
                    return 1;
                }
                let _ = audit.record_lease_action(
                    "cli",
                    "mark_keep_protected",
                    "CLI 写入永久保护哨兵 (.diskwardenkeep)",
                    &path,
                    &marker,
                    &format!("已写入永久保护哨兵: {}", marker.display()),
                    "目录将永久视为 L3 核心保护，拒绝自动清理",
                    true,
                );
                println!("已写入永久保护哨兵: {}", marker.display());
                0
            }
        },

        Commands::Trash { cmd } => {
            let audit = AuditStore::new(cfg.history_db_path());
            match cmd {
                TrashCommands::List { all, json } => {
                    let entries = audit.list_trash_entries(!all, 200);
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&entries).unwrap_or_else(|_| "[]".into())
                        );
                    } else if entries.is_empty() {
                        println!("同盘 .diskwarden-trash 暂存备份区为空。");
                    } else {
                        println!("=== 同盘暂存备份站 (.diskwarden-trash) ===");
                        for e in entries {
                            println!(
                                "  [{}] {} | {} | {} | 到期 {} | 原路径 {}",
                                e.status,
                                e.id,
                                e.name,
                                format_bytes(e.disk_bytes),
                                e.expires_at,
                                e.original_path
                            );
                        }
                    }
                    0
                }
                TrashCommands::Restore { trash_id } => {
                    match restore_from_same_volume_trash(&trash_id, &audit) {
                        Ok(rec) => {
                            println!("已 1 秒原路还原 {} -> {}", rec.id, rec.original_path);
                            0
                        }
                        Err(e) => {
                            eprintln!("还原失败: {e}");
                            1
                        }
                    }
                }
                TrashCommands::Purge { trash_id } => {
                    match purge_same_volume_trash_entry(&trash_id, &audit) {
                        Ok((rec, bytes)) => {
                            println!(
                                "已永久销毁暂存项 {} ({} · 释放 {})",
                                rec.id,
                                rec.name,
                                format_bytes(bytes)
                            );
                            0
                        }
                        Err(e) => {
                            eprintln!("销毁失败: {e}");
                            1
                        }
                    }
                }
                TrashCommands::PurgeExpired { dry_run } => {
                    let (cnt, freed, errs) = purge_expired_trash(&audit, dry_run);
                    println!(
                        "{}清理到期暂存项 {} 条，释放 {}",
                        if dry_run { "[演练] " } else { "" },
                        cnt,
                        format_bytes(freed)
                    );
                    for err in errs {
                        eprintln!("  警告: {err}");
                    }
                    0
                }
            }
        }

        Commands::Skill { cmd } => match cmd {
            SkillCommands::List { json } => {
                let list = list_skill_targets();
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into())
                    );
                } else {
                    println!("=== 本机 AI 客户端 Disk Guardian Skill / MCP 状态 ===");
                    for t in list {
                        println!(
                            "  {:<12} Skill: {:<6} | MCP: {:<6} | {}",
                            t.display_name,
                            if t.installed { "已安装" } else { "未安装" },
                            if t.mcp_configured { "已配置" } else { "未配置" },
                            t.skill_file.display()
                        );
                    }
                }
                0
            }
            SkillCommands::Install {
                targets,
                with_mcp,
                json,
            } => {
                let res = install_skills(targets.as_deref(), with_mcp, None);
                let audit = AuditStore::new(cfg.history_db_path());
                let _ = audit.record_skill_install("config_change", with_mcp, &res);
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&res).unwrap_or_else(|_| "[]".into())
                    );
                } else {
                    for r in res {
                        println!("  [{}] {}", r.display_name, r.message);
                    }
                }
                0
            }
            SkillCommands::Print => {
                let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("diskwarden.exe"));
                println!("{}", render_disk_guardian_skill_md(&exe));
                println!("\n=== 通用 MCP JSON 配置片段 ===\n{}", render_mcp_json_snippet(&exe));
                0
            }
        },

        Commands::Vhdx { cmd } => match cmd {
            VhdxCommands::List { json } => {
                let rules = cfg.load_rules();
                let gcfg = cfg.load_guardian_config();
                let registry = RingRegistry::default_all(false);
                let report = registry.scan_rings(
                    &cfg,
                    &rules,
                    &gcfg,
                    Some(&[RingKind::ContainerVhdx]),
                    false,
                );
                let (sparse_on, wslcfg) = is_wsl_sparse_vhd_enabled();
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "sparse_vhd_enabled": sparse_on,
                            "wslconfig_path": wslcfg,
                            "nodes": report.nodes,
                        }))
                        .unwrap_or_else(|_| "{}".into())
                    );
                } else {
                    println!(
                        "=== WSL2 / Docker 容器与 .vhdx 虚拟磁盘诊断 (.wslconfig sparseVhd={}) ===",
                        sparse_on
                    );
                    for n in &report.nodes {
                        println!(
                            "  - {} | 物理 {} | 可回收 {} | {}",
                            n.name,
                            format_bytes(n.disk_bytes),
                            format_bytes(n.reclaimable_bytes),
                            n.path
                        );
                        println!("      {}", n.notes);
                    }
                }
                0
            }
            VhdxCommands::Compact { vhdx, dry_run } => {
                let audit = AuditStore::new(cfg.history_db_path());
                match request_elevated_vhdx_compact(&vhdx, dry_run) {
                    Ok(res) => {
                        let status = if dry_run {
                            "dry_run"
                        } else if res.success {
                            "success"
                        } else {
                            "failed"
                        };
                        let item = DiffItem {
                            path: res.vhdx_path.clone(),
                            tool_id: "wsl_vhdx".into(),
                            strategy: "vhdx_compact_elevated".into(),
                            reversible: false,
                            status: status.into(),
                            before_logical_bytes: res.before_bytes,
                            before_disk_bytes: res.before_bytes,
                            after_logical_bytes: res.after_bytes,
                            after_disk_bytes: res.after_bytes,
                            saved_disk_bytes: res.saved_bytes,
                            saved_percent: if res.before_bytes > 0 {
                                ((res.saved_bytes as f64 / res.before_bytes as f64) * 10000.0)
                                    .round()
                                    / 100.0
                            } else {
                                0.0
                            },
                            compression_ratio: 1.0,
                            duration_seconds: res.duration_seconds,
                            message: res.message.clone(),
                            item_name: vhdx
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| res.vhdx_path.clone()),
                            ring: RingKind::ContainerVhdx.code().into(),
                            affected_paths: vec![AffectedPathDetail {
                                path: res.vhdx_path.clone(),
                                outcome: if dry_run {
                                    "dry_run"
                                } else if res.success {
                                    "updated"
                                } else {
                                    "failed"
                                }
                                .into(),
                                bytes: res.before_bytes,
                                target_path: None,
                                note: format!("方式: {} · {}", res.method, res.message),
                            }],
                            ..Default::default()
                        };
                        let _ = audit.record_event(
                            "cli",
                            "cli:vhdx_compact",
                            if dry_run {
                                "CLI VHDX 紧缩 (演练)"
                            } else {
                                "CLI VHDX 按需 UAC 紧缩"
                            },
                            &res.message,
                            dry_run,
                            res.duration_seconds,
                            vec![item],
                            None,
                            None,
                        );
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".into())
                        );
                        if res.success { 0 } else { 1 }
                    }
                    Err(e) => {
                        let item = DiffItem {
                            path: vhdx.to_string_lossy().into_owned(),
                            tool_id: "wsl_vhdx".into(),
                            strategy: "vhdx_compact_elevated".into(),
                            reversible: false,
                            status: "failed".into(),
                            message: e.clone(),
                            item_name: vhdx
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| vhdx.display().to_string()),
                            ring: RingKind::ContainerVhdx.code().into(),
                            affected_paths: vec![AffectedPathDetail {
                                path: vhdx.to_string_lossy().into_owned(),
                                outcome: "failed".into(),
                                bytes: 0,
                                target_path: None,
                                note: e.clone(),
                            }],
                            ..Default::default()
                        };
                        let _ = audit.record_event(
                            "cli",
                            "cli:vhdx_compact",
                            "CLI VHDX 按需 UAC 紧缩（失败）",
                            &e,
                            dry_run,
                            0.0,
                            vec![item],
                            None,
                            None,
                        );
                        eprintln!("VHDX 紧缩失败: {e}");
                        1
                    }
                }
            }
            VhdxCommands::EnableSparse => {
                let audit = AuditStore::new(cfg.history_db_path());
                let (_, cfg_path) = is_wsl_sparse_vhd_enabled();
                let res = enable_wsl_sparse_vhd();
                let _ = audit.record_wsl_sparse_enable("config_change", &cfg_path, &res);
                match res {
                    Ok(msg) => {
                        println!("{msg}");
                        0
                    }
                    Err(e) => {
                        eprintln!("开启 sparseVhd 失败: {e}");
                        1
                    }
                }
            }
        },

        Commands::Optimize {
            tool,
            path,
            strategy,
            destination,
            clear_children_only,
            preflight_only,
            dry_run,
        } => {
            let opt = InPlaceOptimizer::new(cfg);
            let target = OptimizationTarget {
                path,
                tool_id: tool,
                strategy,
                destination,
                clear_children_only,
                estimated_bytes: None,
            };
            if preflight_only {
                let pre = opt.preflight(&[target]);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&pre).unwrap_or_else(|_| "{}".into())
                );
                return if pre.can_execute { 0 } else { 2 };
            }
            match opt.execute(&[target], dry_run, false) {
                Ok(diff) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&diff).unwrap_or_else(|_| "{}".into())
                    );
                    0
                }
                Err(OptimizerError::PreflightBlocked(pre)) => {
                    let payload = serde_json::json!({
                        "error": format!("前置风控未通过 ({} 项阻断)", pre.blocker_count),
                        "preflight": pre
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into())
                    );
                    2
                }
                Err(e) => {
                    eprintln!("执行失败: {e}");
                    1
                }
            }
        }

        Commands::Undo {
            operation_id,
            dry_run,
        } => {
            let opt = InPlaceOptimizer::new(cfg);
            match opt.undo_operation(&operation_id, dry_run) {
                Ok(diff) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&diff).unwrap_or_else(|_| "{}".into())
                    );
                    0
                }
                Err(e) => {
                    eprintln!("撤销失败: {e}");
                    1
                }
            }
        }

        Commands::History { limit, id } => {
            let store = DiffStore::new(cfg.history_db_path());
            if let Some(op_id) = id {
                match store.get_report(&op_id) {
                    Some(rep) => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())
                        );
                        0
                    }
                    None => {
                        eprintln!("未找到操作审计记录: {op_id}");
                        1
                    }
                }
            } else {
                let list = store.list_reports(limit);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into())
                );
                0
            }
        }

        Commands::Archive { cmd } => match cmd {
            ArchiveCommands::Sync { tools, full } => {
                let audit = AuditStore::new(cfg.history_db_path());
                let archive_db = cfg.archive_db_path();
                let engine = ArchiveSyncEngine::new(cfg);
                let summary = engine.sync(tools.as_deref(), full);
                let _ = audit.record_archive_sync("archive", &archive_db, &summary);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).unwrap_or_else(|_| "{}".into())
                );
                0
            }
            ArchiveCommands::Stats => {
                let store = ArchiveStore::new(cfg.archive_db_path());
                let stats = store.get_stats();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&stats).unwrap_or_else(|_| "{}".into())
                );
                0
            }
            ArchiveCommands::List {
                tool,
                project,
                sort,
                limit,
            } => {
                let engine = ArchiveSearchEngine::new(ArchiveStore::new(cfg.archive_db_path()));
                let (total, items) = engine.browse_sessions(
                    tool.as_deref(),
                    project.as_deref(),
                    &sort,
                    limit,
                    0,
                );
                let payload = serde_json::json!({ "total": total, "items": items });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into())
                );
                0
            }
            ArchiveCommands::Search {
                query,
                tool,
                role,
                regex,
                limit,
            } => {
                let engine = ArchiveSearchEngine::new(ArchiveStore::new(cfg.archive_db_path()));
                match engine.search_messages(&query, tool.as_deref(), role.as_deref(), regex, limit)
                {
                    Ok((total, items)) => {
                        let payload = serde_json::json!({ "total": total, "items": items });
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into())
                        );
                        0
                    }
                    Err(e) => {
                        eprintln!("检索失败: {e}");
                        1
                    }
                }
            }
            ArchiveCommands::Export { session_id, output } => {
                let audit = AuditStore::new(cfg.history_db_path());
                let engine = ArchiveSearchEngine::new(ArchiveStore::new(cfg.archive_db_path()));
                let Some(md) = engine.export_session_markdown(&session_id) else {
                    eprintln!("未找到会话: {session_id}");
                    return 1;
                };
                if let Some(out_path) = output {
                    if let Err(e) = fs::write(&out_path, &md) {
                        let _ = audit.record_archive_export(
                            "archive",
                            &session_id,
                            &session_id,
                            &out_path,
                            md.len() as u64,
                            false,
                            Some(&e.to_string()),
                        );
                        eprintln!("写入文件失败: {e}");
                        return 1;
                    }
                    let _ = audit.record_archive_export(
                        "archive",
                        &session_id,
                        &session_id,
                        &out_path,
                        md.len() as u64,
                        true,
                        None,
                    );
                    println!("已导出到 {}", out_path.display());
                } else {
                    println!("{md}");
                }
                0
            }
        },
    }
}

fn print_v3_report(report: &crate::foundation::types::FullGovernanceReport) {
    println!(
        "=== DiskWarden v{} 五环磁盘守护全景报告 ({} · 耗时 {:.2}s) ===",
        env!("CARGO_PKG_VERSION"),
        report.platform,
        report.duration_seconds
    );
    println!(
        "总纳管占用: {} | 可回收合计: {} [自动直清 (L0): {} | 手动处理: {}] | 核心保护: {}\n",
        format_bytes(report.total_disk_bytes),
        format_bytes(report.total_reclaimable_bytes),
        format_bytes(report.total_l0_reclaimable_bytes),
        format_bytes(report.total_l2_reclaimable_bytes),
        format_bytes(report.total_l3_protected_bytes),
    );
    println!("分区水位:");
    for d in &report.drives {
        println!(
            "  {:<4} 可用 {:>10} / {:>10} ({:>5.1}% 已用) [{}]",
            d.drive,
            format_bytes(d.free_bytes),
            format_bytes(d.total_bytes),
            d.used_percent,
            d.level.label()
        );
    }
    println!("\n五环空间汇总:");
    for s in &report.ring_summaries {
        println!(
            "  {:<18} 项数 {:>3} | 总占 {:>10} | 可回收 {:>10} (直清 {} / 手动 {}) | 锁定 {} 项",
            s.label,
            s.node_count,
            format_bytes(s.total_disk_bytes),
            format_bytes(s.total_reclaimable_bytes),
            format_bytes(s.l0_bytes),
            format_bytes(s.l2_bytes),
            s.locked_count
        );
    }
    println!("\n重点治理项 (Top 30):");
    let mut sorted = report.nodes.clone();
    sorted.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.disk_bytes.cmp(&a.disk_bytes))
    });
    for n in sorted.iter().take(30) {
        let locks: Vec<String> = n.lock_evidence.iter().map(|e| e.summary.clone()).collect();
        let lock_tag = if locks.is_empty() {
            String::new()
        } else {
            format!(" [锁: {}]", locks.join("; "))
        };
        println!(
            "  [{}][{}] {} | 占 {} / 可省 {} | 建议 {} | {}{}",
            n.ring.short_label(),
            n.effective_tier.code(),
            n.name,
            format_bytes(n.disk_bytes),
            format_bytes(n.reclaimable_bytes),
            n.recommended_action.as_str(),
            Path::new(&n.path).display(),
            lock_tag
        );
    }
}

fn print_v2_report(report: &crate::models::ScanReport) {
    println!(
        "=== DiskWarden AI 客户端资产盘点报告 ({} · 耗时 {:.2}s) ===",
        report.platform, report.duration_seconds
    );
    println!(
        "总逻辑大小: {} | 总磁盘占用: {} | 第一波可安全清理/隔离: {} | SQLite 空闲页: {} | 异常告警: {} 项\n",
        format_bytes(report.total_logical_bytes),
        format_bytes(report.total_disk_bytes),
        format_bytes(report.total_safe_cleanup_bytes),
        format_bytes(report.total_reclaimable_sqlite_bytes),
        report.bloat_alert_count
    );
    for t in &report.tools {
        let status = if t.exists { "已检测" } else { "未找到" };
        let comp = if t.ntfs_compressed { " [NTFS已压缩]" } else { "" };
        println!(
            "- {} ({}){} : 逻辑 {} / 占用 {} ({} 文件) | {}",
            t.name,
            status,
            comp,
            format_bytes(t.logical_bytes),
            format_bytes(t.disk_bytes),
            t.file_count,
            t.path
        );
        for sub in &t.children {
            if !sub.exists {
                continue;
            }
            let mut tags = Vec::new();
            if sub.cleanup_tier == "safe" {
                tags.push("安全可隔离".to_string());
            }
            if let Some(h) = &sub.sqlite_health {
                if h.error.is_none() {
                    tags.push(format!(
                        "SQLite 空闲页 {} ({:.1}%)",
                        format_bytes(h.reclaimable_bytes),
                        h.reclaimable_ratio * 100.0
                    ));
                    if !h.diagnosis_summary.is_empty()
                        && !sub.bloat_warnings.iter().any(|w| w == &h.diagnosis_summary)
                    {
                        tags.push(h.diagnosis_summary.clone());
                    }
                }
            }
            tags.extend(sub.bloat_warnings.iter().cloned());
            let extra = if tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", tags.join(" | "))
            };
            println!(
                "    ├─ {} ({}): 逻辑 {} / 占用 {}{}",
                sub.name,
                sub.node_type,
                format_bytes(sub.logical_bytes),
                format_bytes(sub.disk_bytes),
                extra
            );
        }
    }
}
