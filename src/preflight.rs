use crate::adapters::get_adapter;
use crate::config::DiskWardenConfig;
use crate::models::{OptimizationTarget, PreflightCheckItem, PreflightReport, SideEffectNotice};
use crate::platform_fs::{
    check_write_permission, format_bytes, get_dir_size_info, get_free_disk_bytes, is_reparse_point,
    is_windows, same_volume,
};
use crate::sqlite_diag::{diagnose_sqlite, is_sqlite_file};
use chrono::Utc;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};

pub type ProcessProvider = Box<dyn Fn() -> HashSet<String> + Send + Sync>;
pub type FreeSpaceProvider = Box<dyn Fn(&Path) -> u64 + Send + Sync>;

pub fn list_running_process_names() -> HashSet<String> {
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::new());
    sys.processes()
        .values()
        .map(|p| p.name().to_string_lossy().to_ascii_lowercase())
        .collect()
}

fn estimate_target_bytes(path: &Path) -> u64 {
    if !path.exists() {
        return 0;
    }
    if path.is_file() {
        return fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    }
    let (_log, disk, _cnt, _comp) = get_dir_size_info(path);
    disk
}

fn is_subpath(child: &Path, parent: &Path) -> bool {
    let norm = |p: &Path| -> PathBuf {
        fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
    };
    let c = norm(child);
    let p = norm(parent);
    if c.starts_with(&p) {
        return true;
    }
    // 兼容目标路径尚不存在的情况（沿祖先向上 canonicalize）
    let mut probe = child.to_path_buf();
    while !probe.exists() {
        if let Some(par) = probe.parent() {
            if par == probe {
                break;
            }
            probe = par.to_path_buf();
        } else {
            break;
        }
    }
    norm(&probe).starts_with(&p)
}

pub struct PreflightGuard {
    pub config: DiskWardenConfig,
    process_provider: ProcessProvider,
    free_space_provider: FreeSpaceProvider,
}

impl PreflightGuard {
    pub fn new(config: DiskWardenConfig) -> Self {
        Self {
            config,
            process_provider: Box::new(list_running_process_names),
            free_space_provider: Box::new(get_free_disk_bytes),
        }
    }

    pub fn with_providers(
        config: DiskWardenConfig,
        process_provider: ProcessProvider,
        free_space_provider: FreeSpaceProvider,
    ) -> Self {
        Self {
            config,
            process_provider,
            free_space_provider,
        }
    }

    pub fn check(&self, targets: &[OptimizationTarget]) -> PreflightReport {
        let mut checks: Vec<PreflightCheckItem> = Vec::new();
        if targets.is_empty() {
            checks.push(PreflightCheckItem {
                code: "NO_TARGETS".into(),
                category: "target".into(),
                severity: "blocker".into(),
                passed: false,
                title: "未勾选任何优化目标".into(),
                detail: "请至少勾选一个工具目录或数据库文件后再执行预检。".into(),
                target_path: None,
            });
            return Self::finalize(checks, Vec::new(), targets);
        }

        let running_procs = (self.process_provider)();
        let mut checked_tools: HashSet<String> = HashSet::new();
        let mut used_strategies: HashSet<String> = HashSet::new();

        for item in targets {
            let tpath = Path::new(&item.path);
            let tname = tpath
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| item.path.clone());
            used_strategies.insert(item.strategy.clone());

            // 进程占用校验
            if checked_tools.insert(item.tool_id.clone()) {
                let adapter = get_adapter(&item.tool_id);
                let display = adapter
                    .as_ref()
                    .map(|a| a.display_name().to_string())
                    .unwrap_or_else(|| item.tool_id.clone());
                let expected = adapter.as_ref().map(|a| a.process_names()).unwrap_or(&[]);
                let mut seen_low = HashSet::new();
                let mut matched = Vec::new();
                for p in expected {
                    let low = p.to_ascii_lowercase();
                    if running_procs.contains(&low) && seen_low.insert(low) {
                        matched.push(*p);
                    }
                }
                if !matched.is_empty() {
                    checks.push(PreflightCheckItem {
                        code: "PROCESS_RUNNING".into(),
                        category: "process".into(),
                        severity: "blocker".into(),
                        passed: false,
                        title: format!("检测到 {display} 正在运行"),
                        detail: format!(
                            "活动进程: {}。为避免文件句柄锁定、移动中断或 SQLite 损坏，请先完全退出对应工具后再执行。",
                            matched.join(", ")
                        ),
                        target_path: Some(item.path.clone()),
                    });
                } else {
                    checks.push(PreflightCheckItem {
                        code: "PROCESS_CLEAR".into(),
                        category: "process".into(),
                        severity: "ok".into(),
                        passed: true,
                        title: format!("{display} 进程未占用"),
                        detail: "未检测到相关客户端活动进程，可安全操作。".into(),
                        target_path: Some(item.path.clone()),
                    });
                }
            }

            if item.strategy == "restore_quarantine" {
                let ok = item
                    .destination
                    .as_deref()
                    .map(|d| Path::new(d).exists())
                    .unwrap_or(false);
                if !ok {
                    checks.push(PreflightCheckItem {
                        code: "QUARANTINE_MISSING".into(),
                        category: "target".into(),
                        severity: "blocker".into(),
                        passed: false,
                        title: format!("隔离区副本不存在: {tname}"),
                        detail: format!("隔离路径 {:?} 已不存在，无法还原。", item.destination),
                        target_path: Some(item.path.clone()),
                    });
                }
                continue;
            }

            if item.strategy == "restore_junction" {
                let src_ok = item
                    .destination
                    .as_deref()
                    .map(|d| Path::new(d).exists())
                    .unwrap_or(false);
                if !src_ok {
                    checks.push(PreflightCheckItem {
                        code: "RELOCATE_SOURCE_MISSING".into(),
                        category: "target".into(),
                        severity: "blocker".into(),
                        passed: false,
                        title: format!("迁移目标目录不存在: {tname}"),
                        detail: format!("迁移数据 {:?} 不存在，无法回迁。", item.destination),
                        target_path: Some(item.path.clone()),
                    });
                } else if !is_reparse_point(tpath) {
                    checks.push(PreflightCheckItem {
                        code: "NOT_A_JUNCTION".into(),
                        category: "target".into(),
                        severity: "blocker".into(),
                        passed: false,
                        title: format!("原路径并非目录联接: {tname}"),
                        detail: format!("路径 {} 不是 Junction/符号链接，拒绝覆盖。", item.path),
                        target_path: Some(item.path.clone()),
                    });
                }
                continue;
            }

            if !tpath.exists() {
                checks.push(PreflightCheckItem {
                    code: "TARGET_MISSING".into(),
                    category: "target".into(),
                    severity: "blocker".into(),
                    passed: false,
                    title: format!("目标路径不存在: {tname}"),
                    detail: format!("路径 {} 不存在或已被移动。", item.path),
                    target_path: Some(item.path.clone()),
                });
                continue;
            }

            if item.strategy == "sqlite_vacuum" && !is_sqlite_file(tpath) {
                checks.push(PreflightCheckItem {
                    code: "NOT_SQLITE".into(),
                    category: "target".into(),
                    severity: "blocker".into(),
                    passed: false,
                    title: format!("非有效 SQLite 文件: {tname}"),
                    detail: "SQLite VACUUM 仅适用于有效的 .sqlite / .db / .vscdb 数据库文件。".into(),
                    target_path: Some(item.path.clone()),
                });
                continue;
            }

            let (perm_ok, perm_msg) = check_write_permission(tpath);
            checks.push(PreflightCheckItem {
                code: if perm_ok { "PERMISSION_OK" } else { "PERMISSION_DENIED" }.into(),
                category: "permission".into(),
                severity: if perm_ok { "ok" } else { "blocker" }.into(),
                passed: perm_ok,
                title: format!("权限校验: {tname}"),
                detail: perm_msg,
                target_path: Some(item.path.clone()),
            });

            if item.strategy == "sqlite_vacuum" {
                let db_size = fs::metadata(tpath).map(|m| m.len()).unwrap_or(0);
                let required = (db_size as f64 * self.config.vacuum_free_space_multiplier) as u64;
                let free_bytes = (self.free_space_provider)(tpath);
                if free_bytes < required {
                    checks.push(PreflightCheckItem {
                        code: "DISK_SPACE_INSUFFICIENT".into(),
                        category: "disk_space".into(),
                        severity: "blocker".into(),
                        passed: false,
                        title: format!("同盘符剩余空间不足 ({tname})"),
                        detail: format!(
                            "VACUUM 需预留数据库体积的 {}x 空间（需 {}，当前剩余 {}）。",
                            self.config.vacuum_free_space_multiplier,
                            format_bytes(required),
                            format_bytes(free_bytes)
                        ),
                        target_path: Some(item.path.clone()),
                    });
                } else {
                    checks.push(PreflightCheckItem {
                        code: "DISK_SPACE_OK".into(),
                        category: "disk_space".into(),
                        severity: "ok".into(),
                        passed: true,
                        title: format!("磁盘剩余空间充足 ({tname})"),
                        detail: format!(
                            "当前剩余 {}，满足 VACUUM 所需的 {} (1.2x)。",
                            format_bytes(free_bytes),
                            format_bytes(required)
                        ),
                        target_path: Some(item.path.clone()),
                    });
                }

                let health = diagnose_sqlite(tpath);
                if health.error.is_none()
                    && health.logical_bytes >= 50 * 1024 * 1024
                    && health.reclaimable_ratio < 0.01
                {
                    checks.push(PreflightCheckItem {
                        code: "SQLITE_LOW_FREELIST".into(),
                        category: "target".into(),
                        severity: "warning".into(),
                        passed: true,
                        title: format!("空闲页极少，直接 VACUUM 几乎无法缩容 ({tname})"),
                        detail: if !health.diagnosis_summary.is_empty() {
                            health.diagnosis_summary
                        } else {
                            format!(
                                "当前 freelist 仅 {}，建议先清理旧记录再执行 VACUUM。",
                                format_bytes(health.reclaimable_bytes)
                            )
                        },
                        target_path: Some(item.path.clone()),
                    });
                }
            }

            if item.strategy == "direct_delete" {
                if is_reparse_point(tpath) {
                    checks.push(PreflightCheckItem {
                        code: "TARGET_IS_JUNCTION".into(),
                        category: "target".into(),
                        severity: "blocker".into(),
                        passed: false,
                        title: format!("目标为目录联接，禁止直接清理 ({tname})"),
                        detail: "为防止误删联接指向的真实目录，请先在历史记录中卸载联接或直接操作目标真实路径。".into(),
                        target_path: Some(item.path.clone()),
                    });
                    continue;
                }
                checks.push(PreflightCheckItem {
                    code: "DIRECT_DELETE_SPACE_OK".into(),
                    category: "disk_space".into(),
                    severity: "ok".into(),
                    passed: true,
                    title: format!("直接清理无需中转空间 ({tname})"),
                    detail: if item.clear_children_only && tpath.is_dir() {
                        "将直接清空目录内子项并保留空父目录，执行后立即释放原盘空间。".into()
                    } else {
                        "将直接永久删除该目标，执行后立即释放原盘空间（不占用目标盘隔离区）。".into()
                    },
                    target_path: Some(item.path.clone()),
                });

                let is_known_safe = Self::is_known_safe_target(&self.config, &item.tool_id, tpath);
                if is_known_safe {
                    checks.push(PreflightCheckItem {
                        code: "DIRECT_DELETE_SAFE_CONFIRM".into(),
                        category: "safety".into(),
                        severity: "warning".into(),
                        passed: true,
                        title: format!("直接永久清理（第一波安全项）: {tname}"),
                        detail: "该目录属于缓存/快照/临时构建产物，直接清理不影响核心文字对话，但删除后不可一键撤销。".into(),
                        target_path: Some(item.path.clone()),
                    });
                } else {
                    checks.push(PreflightCheckItem {
                        code: "DIRECT_DELETE_HIGH_RISK".into(),
                        category: "safety".into(),
                        severity: "warning".into(),
                        passed: true,
                        title: format!("高风险永久删除提示: {tname}"),
                        detail: "该目标可能包含核心对话或状态数据库，直接清理将永久删除且无法撤销！建议先执行「增量同步归档」或改用「安全移入隔离区 (可还原)」。".into(),
                        target_path: Some(item.path.clone()),
                    });
                }
            }

            if item.strategy == "purge_quarantine" {
                if is_reparse_point(tpath) {
                    checks.push(PreflightCheckItem {
                        code: "TARGET_IS_JUNCTION".into(),
                        category: "target".into(),
                        severity: "blocker".into(),
                        passed: false,
                        title: format!("隔离副本路径异常 ({tname})"),
                        detail: "隔离区路径不应为目录联接，已拒绝删除。".into(),
                        target_path: Some(item.path.clone()),
                    });
                    continue;
                }
            }

            if item.strategy == "safe_quarantine" {
                if is_reparse_point(tpath) {
                    checks.push(PreflightCheckItem {
                        code: "TARGET_IS_JUNCTION".into(),
                        category: "target".into(),
                        severity: "blocker".into(),
                        passed: false,
                        title: format!("目标为目录联接，禁止直接隔离 ({tname})"),
                        detail: "请确认该联接指向的真实目录，避免误操作联接节点。".into(),
                        target_path: Some(item.path.clone()),
                    });
                    continue;
                }
                let q_root = item
                    .destination
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.config.resolved_quarantine_dir());
                if !same_volume(tpath, &q_root) {
                    let sz = item
                        .estimated_bytes
                        .unwrap_or_else(|| estimate_target_bytes(tpath));
                    let req = (sz as f64 * 1.05) as u64;
                    let free_q = (self.free_space_provider)(&q_root);
                    if req > 0 && free_q < req {
                        checks.push(PreflightCheckItem {
                            code: "DISK_SPACE_INSUFFICIENT".into(),
                            category: "disk_space".into(),
                            severity: "blocker".into(),
                            passed: false,
                            title: format!("隔离区目标盘空间不足 ({tname})"),
                            detail: format!(
                                "跨盘移入隔离区 {} 需至少 {}，当前剩余 {}。",
                                q_root.display(),
                                format_bytes(req),
                                format_bytes(free_q)
                            ),
                            target_path: Some(item.path.clone()),
                        });
                    } else {
                        checks.push(PreflightCheckItem {
                            code: "QUARANTINE_SPACE_OK".into(),
                            category: "disk_space".into(),
                            severity: "ok".into(),
                            passed: true,
                            title: format!("隔离区空间校验通过 ({tname})"),
                            detail: format!(
                                "将移入隔离区 {}（目标盘剩余 {}）。",
                                q_root.display(),
                                format_bytes(free_q)
                            ),
                            target_path: Some(item.path.clone()),
                        });
                    }
                }
            }

            if item.strategy == "relocate_junction" {
                if !tpath.is_dir() {
                    checks.push(PreflightCheckItem {
                        code: "NOT_A_DIRECTORY".into(),
                        category: "target".into(),
                        severity: "blocker".into(),
                        passed: false,
                        title: format!("跨盘联接仅支持目录 ({tname})"),
                        detail: "NTFS Junction 只能作用于文件夹，请勾选目录节点而非单个文件。".into(),
                        target_path: Some(item.path.clone()),
                    });
                    continue;
                }
                if is_reparse_point(tpath) {
                    checks.push(PreflightCheckItem {
                        code: "ALREADY_JUNCTION".into(),
                        category: "target".into(),
                        severity: "blocker".into(),
                        passed: false,
                        title: format!("目标已是目录联接 ({tname})"),
                        detail: format!("目录 {} 已经迁移并建立 Junction，无需重复迁移。", item.path),
                        target_path: Some(item.path.clone()),
                    });
                    continue;
                }
                let Some(dest_str) = item.destination.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                    checks.push(PreflightCheckItem {
                        code: "DEST_REQUIRED".into(),
                        category: "target".into(),
                        severity: "blocker".into(),
                        passed: false,
                        title: format!("缺少跨盘迁移目标路径 ({tname})"),
                        detail: "请在顶部目标盘栏指定目标路径（如 E:\\DiskWarden-Storage）。".into(),
                        target_path: Some(item.path.clone()),
                    });
                    continue;
                };
                let dest = Path::new(dest_str);
                if is_subpath(dest, tpath) {
                    checks.push(PreflightCheckItem {
                        code: "DEST_INSIDE_SOURCE".into(),
                        category: "target".into(),
                        severity: "blocker".into(),
                        passed: false,
                        title: format!("目标路径不能位于源目录内部 ({tname})"),
                        detail: format!("禁止将 {} 移动到其自身子目录 {}。", item.path, dest.display()),
                        target_path: Some(item.path.clone()),
                    });
                    continue;
                }
                if dest.exists() {
                    let non_empty = dest.is_file()
                        || fs::read_dir(dest)
                            .map(|mut rd| rd.next().is_some())
                            .unwrap_or(true);
                    if non_empty {
                        checks.push(PreflightCheckItem {
                            code: "DEST_NOT_EMPTY".into(),
                            category: "target".into(),
                            severity: "blocker".into(),
                            passed: false,
                            title: format!("迁移目标路径已存在且非空 ({})", dest.display()),
                            detail: "请指定一个新的空路径，目标目录中已有文件。".into(),
                            target_path: Some(item.path.clone()),
                        });
                        continue;
                    }
                }
                if !same_volume(tpath, dest) {
                    let sz = item
                        .estimated_bytes
                        .unwrap_or_else(|| estimate_target_bytes(tpath));
                    let req = (sz as f64 * 1.1) as u64;
                    let free_d = (self.free_space_provider)(dest);
                    if req > 0 && free_d < req {
                        checks.push(PreflightCheckItem {
                            code: "DISK_SPACE_INSUFFICIENT".into(),
                            category: "disk_space".into(),
                            severity: "blocker".into(),
                            passed: false,
                            title: format!("目标盘剩余空间不足 ({tname})"),
                            detail: format!(
                                "迁移至 {} 需至少 {} (1.1x)，当前剩余 {}。",
                                dest.display(),
                                format_bytes(req),
                                format_bytes(free_d)
                            ),
                            target_path: Some(item.path.clone()),
                        });
                    } else {
                        checks.push(PreflightCheckItem {
                            code: "RELOCATE_SPACE_OK".into(),
                            category: "disk_space".into(),
                            severity: "ok".into(),
                            passed: true,
                            title: format!("迁移目标盘空间充足 ({tname})"),
                            detail: format!(
                                "将迁至 {} 并建透明联接（目标盘剩余 {}）。",
                                dest.display(),
                                format_bytes(free_d)
                            ),
                            target_path: Some(item.path.clone()),
                        });
                    }
                }
            }

            if matches!(item.strategy.as_str(), "ntfs_compress" | "ntfs_decompress") && !is_windows() {
                checks.push(PreflightCheckItem {
                    code: "NON_WINDOWS_NTFS".into(),
                    category: "platform".into(),
                    severity: "warning".into(),
                    passed: true,
                    title: "当前为非 Windows 环境".into(),
                    detail: "NTFS 透明压缩 (compact.exe) 仅在 Windows NTFS 分区生效。".into(),
                    target_path: Some(item.path.clone()),
                });
            }
        }

        let side_effects = Self::build_side_effects(&used_strategies);
        Self::finalize(checks, side_effects, targets)
    }

    fn build_side_effects(strategies: &HashSet<String>) -> Vec<SideEffectNotice> {
        let mut notices = Vec::new();
        if strategies.contains("ntfs_compress") {
            notices.push(SideEffectNotice {
                strategy: "ntfs_compress".into(),
                reversible: true,
                reversibility_label: "100% 可逆（支持一键 compact /u 解压还原）".into(),
                summary: "原地启用 Windows NTFS 透明压缩，不修改路径、不删除任何数据。".into(),
                details: vec![
                    "对纯文本 JSONL / 日志 / SQLite 压缩比高（通常可省 50%–75%），对已压缩的 .zst/.jpg/.jar 收益较小。".into(),
                    "对目录开启 NTFS 压缩后，后续新建文件会自动继承压缩属性。".into(),
                    "任何时候均可在操作历史中点击“一键撤销”解压还原。".into(),
                ],
            });
        }
        if strategies.contains("ntfs_decompress") {
            notices.push(SideEffectNotice {
                strategy: "ntfs_decompress".into(),
                reversible: true,
                reversibility_label: "100% 可逆（可随时重新启用压缩）".into(),
                summary: "移除目标文件/目录的 NTFS 压缩属性，恢复未压缩物理占用。".into(),
                details: vec!["解压后磁盘实际占用将恢复至接近逻辑大小，请确认目标分区空间充足。".into()],
            });
        }
        if strategies.contains("sqlite_vacuum") {
            notices.push(SideEffectNotice {
                strategy: "sqlite_vacuum".into(),
                reversible: false,
                reversibility_label: "不可逆（数据 100% 无损，仅回收空闲页）".into(),
                summary: "执行 SQLite 原地 VACUUM 重组数据库文件，回收已删除记录留下的 freelist 空闲页。".into(),
                details: vec![
                    "不会删除任何表或对话记录，仅消除内部页碎片并收缩文件体积。".into(),
                    "若数据库 freelist 接近 0，直接 VACUUM 无法缩小体积，需先在原工具中清理旧会话/GC。".into(),
                    "执行期间会生成临时副本，必须保证同盘符可用空间 > 1.2x 数据库体积。".into(),
                ],
            });
        }
        if strategies.contains("direct_delete") {
            notices.push(SideEffectNotice {
                strategy: "direct_delete".into(),
                reversible: false,
                reversibility_label: "不可逆（直接永久删除，无法一键撤销）".into(),
                summary: "直接永久删除目标文件或清空目录内子项，立即释放原盘空间，无需目标盘中转。".into(),
                details: vec![
                    "针对安全清理目录（如 visualizations / cache / .tmp / snapshots）默认仅清空内部子项，保留空父目录以防工具报错。".into(),
                    "清理后不占用隔离区空间，但也无法在「操作历史」中一键恢复。".into(),
                    "若目标是核心会话或数据库，请先执行「增量同步归档」或改用「安全移入隔离区 (可还原)」。".into(),
                ],
            });
        }
        if strategies.contains("purge_quarantine") {
            notices.push(SideEffectNotice {
                strategy: "purge_quarantine".into(),
                reversible: false,
                reversibility_label: "不可逆（彻底清空隔离区备份副本）".into(),
                summary: "永久删除隔离区中已验证无需还原的历史副本，回收目标盘空间。".into(),
                details: vec!["清空后该条历史记录将不再支持“一键撤销还原”。".into()],
            });
        }
        if strategies.contains("safe_quarantine") {
            notices.push(SideEffectNotice {
                strategy: "safe_quarantine".into(),
                reversible: true,
                reversibility_label: "100% 可逆（移入隔离区，支持一键还原）".into(),
                summary: "将目标缓存/快照/安装包/异常构建产物安全移入隔离区，立即释放原盘空间而不做永久删除。".into(),
                details: vec![
                    "默认仅针对第一波安全清理项，不影响核心文字对话历史。".into(),
                    "建议移入空闲盘（如 E:/H:）的隔离区观察 1–2 天，确认无误后再手动清空隔离区。".into(),
                    "可在“优化历史”标签页点击“一键撤销”完整移回原路径。".into(),
                ],
            });
        }
        if strategies.contains("relocate_junction") {
            notices.push(SideEffectNotice {
                strategy: "relocate_junction".into(),
                reversible: true,
                reversibility_label: "100% 可逆（支持一键回迁还原）".into(),
                summary: "将整个目录迁移至目标盘并在原路径创建 NTFS Junction 透明联接，原软件零配置无感访问。".into(),
                details: vec![
                    "源盘（如 C 盘）占用立即归零，数据完整保存在目标盘。".into(),
                    "对 Codex 亦可选择官方环境变量 CODEX_HOME 指向目标盘。".into(),
                    "随时可在“优化历史”中点击“一键撤销”卸载联接并将数据回迁至原路径。".into(),
                ],
            });
        }
        if strategies.contains("restore_quarantine") || strategies.contains("restore_junction") {
            notices.push(SideEffectNotice {
                strategy: "restore".into(),
                reversible: true,
                reversibility_label: "100% 可逆".into(),
                summary: "正在将历史隔离或迁移的数据还原回原路径。".into(),
                details: vec!["还原前请确保原工具已彻底退出。".into()],
            });
        }
        notices
    }

    fn is_known_safe_target(config: &DiskWardenConfig, tool_id: &str, target: &Path) -> bool {
        let Some(adapter) = get_adapter(tool_id) else {
            return false;
        };
        let norm = |p: &Path| -> String {
            fs::canonicalize(p)
                .unwrap_or_else(|_| p.to_path_buf())
                .to_string_lossy()
                .to_ascii_lowercase()
                .trim_end_matches(['\\', '/'])
                .to_string()
        };
        let t_norm = norm(target);
        let root = adapter.resolve_root_path(config);
        for spec in adapter.core_subdirs_for(&root) {
            if spec.cleanup_tier == "safe" && norm(&root.join(&spec.rel_path)) == t_norm {
                return true;
            }
        }
        for extra in adapter.resolve_extra_roots(config) {
            if extra.cleanup_tier == "safe" && norm(&extra.path) == t_norm {
                return true;
            }
            for sub in extra.subdirs {
                if sub.cleanup_tier == "safe" && norm(&extra.path.join(&sub.rel_path)) == t_norm {
                    return true;
                }
            }
        }
        // 兼容 OpenCode 超过 30 天未更新而被动态标记为 safe 的 storage 目录
        if tool_id == "opencode"
            && target
                .file_name()
                .map(|n| n.to_string_lossy().eq_ignore_ascii_case("storage"))
                .unwrap_or(false)
        {
            return true;
        }
        false
    }

    fn finalize(
        checks: Vec<PreflightCheckItem>,
        side_effects: Vec<SideEffectNotice>,
        targets: &[OptimizationTarget],
    ) -> PreflightReport {
        let blocker_count = checks
            .iter()
            .filter(|c| c.severity == "blocker" && !c.passed)
            .count();
        let warning_count = checks.iter().filter(|c| c.severity == "warning").count();
        PreflightReport {
            checked_at: Utc::now().to_rfc3339(),
            can_execute: blocker_count == 0,
            blocker_count,
            warning_count,
            checks,
            side_effects,
            targets: targets.to_vec(),
        }
    }
}
