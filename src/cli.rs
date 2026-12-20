use crate::archive::{ArchiveSearchEngine, ArchiveStore, ArchiveSyncEngine};
use crate::config::AgentVaultConfig;
use crate::diff_store::DiffStore;
use crate::models::OptimizationTarget;
use crate::optimizer::{InPlaceOptimizer, OptimizerError};
use crate::platform_fs::{format_bytes, list_disk_drives};
use crate::scanner::AssetScanner;
use clap::{Parser, Subcommand};
use std::fs;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "agentvault",
    version,
    about = "AgentVault — 纯 Rust 原生 AI Agent 本地存储诊断、可逆优化与可检索归档工具"
)]
pub struct Cli {
    /// 自定义 AgentVault 数据目录（存 archive.db 与 operations.db）
    #[arg(long, global = true)]
    pub data_dir: Option<PathBuf>,

    /// 自定义安全隔离区目录（如 E:\AgentVault-Storage\quarantine）
    #[arg(long, global = true)]
    pub quarantine_dir: Option<PathBuf>,

    /// 覆盖工具数据路径，如 --override cursor=D:\mock\Cursor
    #[arg(long = "override", global = true)]
    pub overrides: Vec<String>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// 启动原生桌面 GUI（不带参数直接运行程序时的默认行为）
    Gui,

    /// 盘点各 AI Agent 工具的本地存储占用、异常膨胀与 SQLite 热点
    Scan {
        /// 仅扫描指定工具 ID（如 codex cursor antigravity opencode workbuddy claude_code）
        #[arg(long, num_args = 0..)]
        tools: Option<Vec<String>>,
        /// 包含预留扩展工具（Windsurf / Cline）
        #[arg(long)]
        include_optional: bool,
        /// 以 JSON 格式输出完整盘点报告
        #[arg(long)]
        json: bool,
    },

    /// 列出本机各磁盘分区及剩余空间
    Drives {
        #[arg(long)]
        json: bool,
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

    /// 查看优化前后对比历史记录
    History {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },

    /// 高压缩归档同步、浏览与跨工具全文检索
    Archive {
        #[command(subcommand)]
        cmd: ArchiveCommands,
    },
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

pub fn build_config(cli: &Cli) -> AgentVaultConfig {
    let mut cfg = AgentVaultConfig::default();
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
        Commands::Drives { json } => {
            let drives = list_disk_drives();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&drives).unwrap_or_else(|_| "[]".into())
                );
            } else {
                println!("=== 本机磁盘分区余量 ===");
                for d in drives {
                    println!(
                        "  {:<4} 总计 {:>10} | 可用 {:>10} | 已用 {:>5.1}%",
                        d.drive,
                        format_bytes(d.total_bytes),
                        format_bytes(d.free_bytes),
                        d.used_percent
                    );
                }
            }
            0
        }
        Commands::Scan {
            tools,
            include_optional,
            json,
        } => {
            let scanner = AssetScanner::new(cfg);
            let report = scanner.scan_all(tools.as_deref(), include_optional, |_, _| {});
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
                );
                return 0;
            }
            println!(
                "=== AgentVault v2 资产盘点报告 ({} · 耗时 {:.2}s) ===",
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
                    for child in &sub.children {
                        if child.is_sqlite {
                            if let Some(h) = &child.sqlite_health {
                                if !h.diagnosis_summary.is_empty() {
                                    println!(
                                        "    │   └─ {} ({}): {}",
                                        child.name,
                                        format_bytes(child.disk_bytes),
                                        h.diagnosis_summary
                                    );
                                }
                            }
                        }
                    }
                }
            }
            0
        }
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
        Commands::History { limit } => {
            let store = DiffStore::new(cfg.history_db_path());
            let list = store.list_reports(limit);
            println!(
                "{}",
                serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into())
            );
            0
        }
        Commands::Archive { cmd } => match cmd {
            ArchiveCommands::Sync { tools, full } => {
                let engine = ArchiveSyncEngine::new(cfg);
                let summary = engine.sync(tools.as_deref(), full);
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
                let engine = ArchiveSearchEngine::new(ArchiveStore::new(cfg.archive_db_path()));
                let Some(md) = engine.export_session_markdown(&session_id) else {
                    eprintln!("未找到会话: {session_id}");
                    return 1;
                };
                if let Some(out_path) = output {
                    if let Err(e) = fs::write(&out_path, &md) {
                        eprintln!("写入文件失败: {e}");
                        return 1;
                    }
                    println!("已导出到 {}", out_path.display());
                } else {
                    println!("{md}");
                }
                0
            }
        },
    }
}
