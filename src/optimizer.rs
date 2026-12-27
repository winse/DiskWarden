use crate::config::DiskWardenConfig;
use crate::diff_store::DiffStore;
use crate::models::{AffectedPathDetail, DiffItem, DiffReport, OptimizationTarget, PreflightReport};
use crate::platform_fs::{
    create_directory_junction, decode_windows_oem_output, get_dir_size_info, get_file_size_info,
    is_reparse_point, is_windows, move_path_cross_volume, remove_directory_junction,
};
use crate::preflight::PreflightGuard;
use chrono::Utc;
use rusqlite::Connection;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub type CompactRunner = Box<dyn Fn(&Path, bool) -> (bool, String) + Send + Sync>;

#[derive(Debug)]
pub enum OptimizerError {
    PreflightBlocked(PreflightReport),
    InvalidOperation(String),
}

impl fmt::Display for OptimizerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OptimizerError::PreflightBlocked(pre) => {
                let reasons: Vec<String> = pre
                    .checks
                    .iter()
                    .filter(|c| c.severity == "blocker" && !c.passed)
                    .map(|c| c.title.clone())
                    .collect();
                write!(
                    f,
                    "前置风控未通过 ({} 项阻断): {}",
                    pre.blocker_count,
                    reasons.join("; ")
                )
            }
            OptimizerError::InvalidOperation(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for OptimizerError {}

pub struct InPlaceOptimizer {
    pub config: DiskWardenConfig,
    pub guard: PreflightGuard,
    pub diff_store: DiffStore,
    compact_runner: CompactRunner,
}

impl InPlaceOptimizer {
    pub fn new(config: DiskWardenConfig) -> Self {
        let guard = PreflightGuard::new(config.clone());
        let diff_store = DiffStore::new(config.history_db_path());
        Self {
            config,
            guard,
            diff_store,
            compact_runner: Box::new(run_windows_compact),
        }
    }

    pub fn with_components(
        config: DiskWardenConfig,
        guard: PreflightGuard,
        diff_store: DiffStore,
        compact_runner: Option<CompactRunner>,
    ) -> Self {
        Self {
            config,
            guard,
            diff_store,
            compact_runner: compact_runner.unwrap_or_else(|| Box::new(run_windows_compact)),
        }
    }

    pub fn preflight(&self, targets: &[OptimizationTarget]) -> PreflightReport {
        self.guard.check(targets)
    }

    pub fn execute(
        &self,
        targets: &[OptimizationTarget],
        dry_run: bool,
        force_skip_preflight: bool,
    ) -> Result<DiffReport, OptimizerError> {
        self.execute_with_meta(
            targets,
            dry_run,
            force_skip_preflight,
            true,
            "cli",
            "optimize",
            "",
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_with_meta(
        &self,
        targets: &[OptimizationTarget],
        dry_run: bool,
        force_skip_preflight: bool,
        save_audit: bool,
        source: &str,
        trigger_reason: &str,
        title: &str,
        related_operation_id: Option<String>,
    ) -> Result<DiffReport, OptimizerError> {
        if !force_skip_preflight {
            let pre = self.guard.check(targets);
            if !pre.can_execute && !dry_run {
                return Err(OptimizerError::PreflightBlocked(pre));
            }
        }

        let op_id = format!(
            "op_{}_{}",
            Utc::now().format("%Y%m%d_%H%M%S"),
            &Uuid::new_v4().simple().to_string()[..6]
        );
        let t0 = Instant::now();
        let mut items = Vec::with_capacity(targets.len());

        for (idx, target) in targets.iter().enumerate() {
            items.push(self.execute_single(target, &op_id, idx, dry_run));
        }

        let total_duration = (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
        let tot_b_log: u64 = items.iter().map(|i| i.before_logical_bytes).sum();
        let tot_b_disk: u64 = items.iter().map(|i| i.before_disk_bytes).sum();
        let tot_a_log: u64 = items.iter().map(|i| i.after_logical_bytes).sum();
        let tot_a_disk: u64 = items.iter().map(|i| i.after_disk_bytes).sum();
        let mut report = DiffReport {
            operation_id: op_id,
            created_at: Utc::now().to_rfc3339(),
            dry_run,
            total_before_logical_bytes: tot_b_log,
            total_before_disk_bytes: tot_b_disk,
            total_after_logical_bytes: tot_a_log,
            total_after_disk_bytes: tot_a_disk,
            total_duration_seconds: total_duration,
            items,
            source: source.to_string(),
            trigger_reason: trigger_reason.to_string(),
            title: title.to_string(),
            summary: String::new(),
            guardian_run_id: None,
            related_operation_id,
            ..Default::default()
        };
        report.account_space();
        report.summary = report.effective_summary();
        let history_ctx = if !dry_run && save_audit {
            let audit = crate::foundation::audit_store::AuditStore::new(
                self.config.history_db_path(),
            );
            let rules = self.config.load_rules();
            audit.ensure_history_backfilled(&rules);
            Some((audit, rules))
        } else {
            None
        };
        if save_audit {
            if let Err(e) = self.diff_store.save_report(&report) {
                report.audit_error = Some(e.to_string());
                report.summary.push_str(&format!(" · 审计写入失败：{e}，请核对已执行项"));
            }
        }
        if let Some((audit, rules)) = history_ctx {
            for item in &report.items {
                if item.status == "success" {
                    if let Some(up) = crate::foundation::history_index::upsert_from_diff_item(
                        item,
                        &rules,
                        &report.created_at,
                    ) {
                        let _ = audit.record_cleaned_history_target(&up);
                    }
                }
            }
        }
        Ok(report)
    }

    pub fn undo_operation(
        &self,
        operation_id: &str,
        dry_run: bool,
    ) -> Result<DiffReport, OptimizerError> {
        let Some(original) = self.diff_store.get_report(operation_id) else {
            return Err(OptimizerError::InvalidOperation(format!(
                "未找到操作记录: {operation_id}"
            )));
        };

        let mut undo_targets = Vec::new();
        for item in &original.items {
            if item.status != "success" || item.undone {
                continue;
            }
            if item.strategy == "ntfs_compress" {
                undo_targets.push(OptimizationTarget {
                    path: item.path.clone(),
                    tool_id: item.tool_id.clone(),
                    strategy: "ntfs_decompress".into(),
                    destination: None,
                    clear_children_only: false,
                    estimated_bytes: None,
                });
            } else if item.strategy == "ntfs_lzx_compress" {
                undo_targets.push(OptimizationTarget {
                    path: item.path.clone(),
                    tool_id: item.tool_id.clone(),
                    strategy: "ntfs_lzx_decompress".into(),
                    destination: None,
                    clear_children_only: false,
                    estimated_bytes: None,
                });
            } else if item.strategy == "safe_quarantine" {
                if let Some(qp) = &item.quarantine_path {
                    undo_targets.push(OptimizationTarget {
                        path: item.path.clone(),
                        tool_id: item.tool_id.clone(),
                        strategy: "restore_quarantine".into(),
                        destination: Some(qp.clone()),
                        clear_children_only: item.clear_children_only,
                        estimated_bytes: None,
                    });
                }
            } else if item.strategy == "relocate_junction" {
                if let Some(rt) = &item.relocate_target {
                    undo_targets.push(OptimizationTarget {
                        path: item.path.clone(),
                        tool_id: item.tool_id.clone(),
                        strategy: "restore_junction".into(),
                        destination: Some(rt.clone()),
                        clear_children_only: false,
                        estimated_bytes: None,
                    });
                }
            }
        }

        if undo_targets.is_empty() {
            return Err(OptimizerError::InvalidOperation(format!(
                "操作 {operation_id} 中没有可撤销的记录（仅支持未撤销的压缩/隔离/迁移项）"
            )));
        }

        let undo_report = self.execute_with_meta(
            &undo_targets,
            dry_run,
            false,
            true,
            "undo_operation",
            "undo",
            &format!(
                "一键撤销历史操作 {}{}",
                operation_id,
                if dry_run { " (演练)" } else { "" }
            ),
            Some(operation_id.to_string()),
        )?;
        if !dry_run {
            self.diff_store.mark_undone(operation_id);
        }
        Ok(undo_report)
    }

    /// 彻底清空指定历史隔离操作对应的隔离区副本（释放目标盘空间，清空后不可再还原）
    pub fn purge_quarantine_operation(
        &self,
        operation_id: &str,
        dry_run: bool,
    ) -> Result<DiffReport, OptimizerError> {
        let Some(original) = self.diff_store.get_report(operation_id) else {
            return Err(OptimizerError::InvalidOperation(format!(
                "未找到操作记录: {operation_id}"
            )));
        };

        let mut purge_targets = Vec::new();
        for item in &original.items {
            if item.status != "success" || item.undone || item.strategy != "safe_quarantine" {
                continue;
            }
            if let Some(qp) = &item.quarantine_path {
                if Path::new(qp).exists() {
                    purge_targets.push(OptimizationTarget {
                        path: qp.clone(),
                        tool_id: item.tool_id.clone(),
                        strategy: "purge_quarantine".into(),
                        destination: None,
                        clear_children_only: false,
                        estimated_bytes: None,
                    });
                }
            }
        }

        if purge_targets.is_empty() {
            return Err(OptimizerError::InvalidOperation(format!(
                "操作 {operation_id} 中没有可清空的隔离区副本"
            )));
        }

        // 隔离副本在隔离区目录中，与客户端运行进程无关，直接跳过进程检查但保留路径/联接安全检查
        let purge_report = self.execute_with_meta(
            &purge_targets,
            dry_run,
            true,
            true,
            "purge_quarantine",
            "purge_quarantine",
            &format!(
                "清空跨盘隔离副本 {}{}",
                operation_id,
                if dry_run { " (演练)" } else { "" }
            ),
            Some(operation_id.to_string()),
        )?;
        if !dry_run {
            self.diff_store.mark_undone(operation_id);
        }
        Ok(purge_report)
    }

    fn measure_path(&self, path: &Path) -> (u64, u64) {
        if !path.exists() || is_reparse_point(path) {
            return (0, 0);
        }
        if path.is_file() {
            let info = get_file_size_info(path);
            return (info.logical_bytes, info.disk_bytes);
        }
        let (log, disk, _cnt, _comp) = get_dir_size_info(path);
        (log, disk)
    }

    fn execute_single(
        &self,
        target: &OptimizationTarget,
        op_id: &str,
        idx: usize,
        dry_run: bool,
    ) -> DiffItem {
        let path = Path::new(&target.path);
        let (b_log, b_disk) = self.measure_path(path);
        let t0 = Instant::now();
        let reversible = matches!(
            target.strategy.as_str(),
            "ntfs_compress"
                | "ntfs_decompress"
                | "ntfs_lzx_compress"
                | "ntfs_lzx_decompress"
                | "safe_quarantine"
                | "restore_quarantine"
                | "relocate_junction"
                | "restore_junction"
        );

        if dry_run {
            let est_after_disk = if matches!(
                target.strategy.as_str(),
                "safe_quarantine" | "relocate_junction" | "direct_delete" | "purge_quarantine"
            ) {
                0
            } else {
                b_disk
            };
            let est_saved = b_disk as i64 - est_after_disk as i64;
            let est_pct = if b_disk > 0 {
                ((est_saved as f64 / b_disk as f64) * 10000.0).round() / 100.0
            } else {
                0.0
            };
            let dry_msg = if target.strategy == "direct_delete" {
                "演练模式（Dry-Run）：预计将直接永久清理目标内容，未修改任何磁盘文件"
            } else {
                "演练模式（Dry-Run）：未修改任何磁盘文件"
            };
            return DiffItem {
                path: target.path.clone(),
                tool_id: target.tool_id.clone(),
                strategy: target.strategy.clone(),
                reversible,
                status: "dry_run".into(),
                before_logical_bytes: b_log,
                before_disk_bytes: b_disk,
                after_logical_bytes: if matches!(
                    target.strategy.as_str(),
                    "safe_quarantine" | "direct_delete" | "purge_quarantine"
                ) {
                    0
                } else {
                    b_log
                },
                after_disk_bytes: est_after_disk,
                saved_disk_bytes: est_saved,
                saved_percent: est_pct,
                compression_ratio: if b_disk > 0 {
                    ((b_log as f64 / b_disk as f64) * 1000.0).round() / 1000.0
                } else {
                    1.0
                },
                duration_seconds: (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
                message: dry_msg.into(),
                undone: false,
                quarantine_path: None,
                relocate_target: None,
                clear_children_only: target.clear_children_only,
                item_name: path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| target.path.clone()),
                ring: String::new(),
                affected_paths: vec![AffectedPathDetail {
                    path: target.path.clone(),
                    outcome: "dry_run".into(),
                    bytes: b_disk,
                    target_path: target.destination.clone(),
                    note: dry_msg.into(),
                }],
                ..Default::default()
            };
        }

        let mut status = "success".to_string();
        let message: String;
        let mut quarantine_path = None;
        let mut relocate_target = None;
        let mut override_after: Option<(u64, u64)> = None;

        match target.strategy.as_str() {
            "ntfs_compress" => {
                let (ok, msg) = (self.compact_runner)(path, true);
                if !ok {
                    status = "failed".into();
                }
                message = msg;
            }
            "ntfs_decompress" => {
                let (ok, msg) = (self.compact_runner)(path, false);
                if !ok {
                    status = "failed".into();
                }
                message = msg;
            }
            "ntfs_lzx_compress" => {
                match crate::foundation::executor::lzx_compress::execute_ntfs_lzx_compress(
                    path,
                    &[],
                    168,
                    true,
                    false,
                ) {
                    Ok(res) => {
                        if res.failed_batches > 0 && res.saved_bytes == 0 {
                            status = "failed".into();
                        }
                        message = res.message;
                    }
                    Err(e) => {
                        status = "failed".into();
                        message = format!("NTFS LZX 压缩失败: {e}");
                    }
                }
            }
            "ntfs_lzx_decompress" => {
                match crate::foundation::executor::lzx_compress::execute_ntfs_lzx_decompress(
                    path,
                    &[],
                    false,
                ) {
                    Ok(res) => {
                        if res.failed_batches > 0 && res.after_disk_bytes <= res.before_disk_bytes {
                            status = "failed".into();
                        }
                        message = res.message;
                    }
                    Err(e) => {
                        status = "failed".into();
                        message = format!("NTFS LZX 解压还原失败: {e}");
                    }
                }
            }
            "sqlite_vacuum" => match run_sqlite_vacuum(path) {
                Ok(msg) => message = msg,
                Err(e) => {
                    status = "failed".into();
                    message = format!("SQLite VACUUM 失败: {e}");
                }
            },
            "direct_delete" => match self.run_direct_delete(target) {
                Ok(msg) => message = msg,
                Err(e) => {
                    status = "failed".into();
                    message = format!("直接清理失败: {e}");
                }
            },
            "purge_quarantine" => match self.run_purge_quarantine(target) {
                Ok(msg) => message = msg,
                Err(e) => {
                    status = "failed".into();
                    message = format!("清空隔离副本失败: {e}");
                }
            },
            "safe_quarantine" => match self.run_safe_quarantine(target, op_id, idx) {
                Ok((q_dest, msg)) => {
                    quarantine_path = Some(q_dest.to_string_lossy().into_owned());
                    message = msg;
                }
                Err(e) => {
                    status = "failed".into();
                    message = format!("隔离失败: {e}");
                }
            },
            "restore_quarantine" => match self.run_restore_quarantine(target) {
                Ok(msg) => message = msg,
                Err(e) => {
                    status = "failed".into();
                    message = format!("从隔离区还原失败: {e}");
                }
            },
            "relocate_junction" => match self.run_relocate_junction(target) {
                Ok((dest, msg)) => {
                    relocate_target = Some(dest.to_string_lossy().into_owned());
                    message = msg;
                    override_after = Some((b_log, 0));
                }
                Err(e) => {
                    status = "failed".into();
                    message = format!("跨盘迁移失败: {e}");
                }
            },
            "restore_junction" => match self.run_restore_junction(target) {
                Ok(msg) => message = msg,
                Err(e) => {
                    status = "failed".into();
                    message = format!("回迁联接失败: {e}");
                }
            },
            other => {
                status = "failed".into();
                message = format!("不支持的优化策略: {other}");
            }
        }

        let (a_log, a_disk) = if status == "success" {
            override_after.unwrap_or_else(|| self.measure_path(path))
        } else {
            self.measure_path(path)
        };
        let saved = b_disk as i64 - a_disk as i64;
        let saved_pct = if b_disk > 0 {
            ((saved as f64 / b_disk as f64) * 10000.0).round() / 100.0
        } else {
            0.0
        };
        let comp_ratio = if a_disk > 0 {
            ((a_log as f64 / a_disk as f64) * 1000.0).round() / 1000.0
        } else {
            1.0
        };

        let detail_outcome = if status != "success" {
            "failed"
        } else {
            match target.strategy.as_str() {
                "direct_delete" | "purge_quarantine" => "deleted",
                "safe_quarantine" => "trashed",
                "restore_quarantine"
                | "restore_junction"
                | "ntfs_decompress"
                | "ntfs_lzx_decompress" => "restored",
                _ => "updated",
            }
        };
        let detail_target = quarantine_path
            .clone()
            .or_else(|| relocate_target.clone())
            .or_else(|| target.destination.clone());
        let item_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| target.path.clone());

        DiffItem {
            path: target.path.clone(),
            tool_id: target.tool_id.clone(),
            strategy: target.strategy.clone(),
            reversible,
            status,
            before_logical_bytes: b_log,
            before_disk_bytes: b_disk,
            after_logical_bytes: a_log,
            after_disk_bytes: a_disk,
            saved_disk_bytes: saved,
            saved_percent: saved_pct,
            compression_ratio: comp_ratio,
            duration_seconds: (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
            message: message.clone(),
            undone: false,
            quarantine_path,
            relocate_target,
            clear_children_only: target.clear_children_only,
            item_name,
            ring: String::new(),
            affected_paths: vec![AffectedPathDetail {
                path: target.path.clone(),
                outcome: detail_outcome.into(),
                bytes: b_disk.max(a_disk),
                target_path: detail_target,
                note: message,
            }],
            ..Default::default()
        }
    }

    fn run_direct_delete(&self, target: &OptimizationTarget) -> Result<String, String> {
        let src = Path::new(&target.path);
        if !src.exists() {
            return Ok("目标路径已不存在，无需清理".into());
        }
        if is_reparse_point(src) {
            return Err("目标为目录联接（Junction），拒绝直接删除".into());
        }
        if target.clear_children_only && src.is_dir() {
            let mut deleted = 0usize;
            let mut skipped_junctions = 0usize;
            for entry in fs::read_dir(src).map_err(|e| e.to_string())?.flatten() {
                let child = entry.path();
                if is_reparse_point(&child) {
                    skipped_junctions += 1;
                    continue;
                }
                remove_path_safe(&child).map_err(|e| format!("{}: {e}", child.display()))?;
                deleted += 1;
            }
            if skipped_junctions > 0 {
                return Ok(format!(
                    "已直接清理目录内 {deleted} 项（保留空目录，跳过 {skipped_junctions} 个目录联接）"
                ));
            }
            return Ok(format!(
                "已直接永久清理目录内 {deleted} 项（已保留空父目录）"
            ));
        }
        remove_path_safe(src).map_err(|e| e.to_string())?;
        Ok(format!("已直接永久清理: {}", src.display()))
    }

    fn run_purge_quarantine(&self, target: &OptimizationTarget) -> Result<String, String> {
        let q_path = Path::new(&target.path);
        if !q_path.exists() {
            return Ok("隔离区副本已不存在".into());
        }
        if is_reparse_point(q_path) {
            return Err("拒绝删除目录联接".into());
        }
        remove_path_safe(q_path).map_err(|e| e.to_string())?;
        // 若上级操作隔离文件夹已空，一并清理
        if let Some(parent) = q_path.parent() {
            let is_empty = fs::read_dir(parent)
                .map(|mut rd| rd.next().is_none())
                .unwrap_or(false);
            if is_empty {
                let _ = fs::remove_dir(parent);
            }
        }
        Ok(format!("已彻底清空隔离区副本: {}", q_path.display()))
    }

    fn run_safe_quarantine(
        &self,
        target: &OptimizationTarget,
        op_id: &str,
        idx: usize,
    ) -> Result<(PathBuf, String), String> {
        let src = Path::new(&target.path);
        let q_root = target
            .destination
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| self.config.resolved_quarantine_dir());
        let fname = src
            .file_name()
            .map(|n| n.to_string_lossy().replace(':', "_"))
            .unwrap_or_else(|| "item".into());
        let q_dest = q_root
            .join(op_id)
            .join(format!("{idx:02}_{}_{fname}", target.tool_id));

        if target.clear_children_only && src.is_dir() {
            fs::create_dir_all(&q_dest).map_err(|e| e.to_string())?;
            let mut moved = 0usize;
            for entry in fs::read_dir(src).map_err(|e| e.to_string())?.flatten() {
                let child = entry.path();
                if is_reparse_point(&child) {
                    continue;
                }
                move_path_cross_volume(&child, &q_dest.join(entry.file_name()))
                    .map_err(|e| e.to_string())?;
                moved += 1;
            }
            return Ok((
                q_dest.clone(),
                format!("已将目录内 {moved} 项安全移入隔离区: {}", q_dest.display()),
            ));
        }

        move_path_cross_volume(src, &q_dest).map_err(|e| e.to_string())?;
        Ok((
            q_dest.clone(),
            format!("已安全移入隔离区: {}", q_dest.display()),
        ))
    }

    fn run_restore_quarantine(&self, target: &OptimizationTarget) -> Result<String, String> {
        let orig = Path::new(&target.path);
        let q_str = target
            .destination
            .as_deref()
            .ok_or_else(|| "缺少隔离区源路径".to_string())?;
        let q_src = Path::new(q_str);
        if !q_src.exists() {
            return Err(format!("隔离区副本不存在: {}", q_src.display()));
        }

        if target.clear_children_only && q_src.is_dir() {
            fs::create_dir_all(orig).map_err(|e| e.to_string())?;
            let mut restored = 0usize;
            for entry in fs::read_dir(q_src).map_err(|e| e.to_string())?.flatten() {
                move_path_cross_volume(&entry.path(), &orig.join(entry.file_name()))
                    .map_err(|e| e.to_string())?;
                restored += 1;
            }
            let _ = fs::remove_dir_all(q_src);
            return Ok(format!(
                "已从隔离区还原 {restored} 项至: {}",
                orig.display()
            ));
        }

        move_path_cross_volume(q_src, orig).map_err(|e| e.to_string())?;
        Ok(format!("已从隔离区完整还原至: {}", orig.display()))
    }

    fn run_relocate_junction(&self, target: &OptimizationTarget) -> Result<(PathBuf, String), String> {
        let src = Path::new(&target.path);
        let dest_str = target
            .destination
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "缺少跨盘迁移目标路径".to_string())?;
        let dest = PathBuf::from(dest_str);
        move_path_cross_volume(src, &dest).map_err(|e| e.to_string())?;
        if let Err(e) = create_directory_junction(src, &dest) {
            // 建联接失败时自动回滚原目录
            if !src.exists() && dest.exists() {
                let _ = move_path_cross_volume(&dest, src);
            }
            return Err(e.to_string());
        }
        let canon = fs::canonicalize(&dest).unwrap_or(dest);
        Ok((
            canon.clone(),
            format!("已迁移至 {} 并在原路径建立透明目录联接", canon.display()),
        ))
    }

    fn run_restore_junction(&self, target: &OptimizationTarget) -> Result<String, String> {
        let link_path = Path::new(&target.path);
        let rel_str = target
            .destination
            .as_deref()
            .ok_or_else(|| "缺少迁移目标路径".to_string())?;
        let rel_src = Path::new(rel_str);
        remove_directory_junction(link_path).map_err(|e| e.to_string())?;
        move_path_cross_volume(rel_src, link_path).map_err(|e| e.to_string())?;
        Ok(format!("已卸载目录联接并将数据回迁至: {}", link_path.display()))
    }
}

/// 从 Windows `compact.exe` 的完整输出中提取尾部汇总段落并压缩多余空白行，
/// 避免将冗长逐目录过程日志（如“设置目录.../正在压缩...”）截断展示在审计详情中。
pub fn summarize_compact_output(raw_text: &str) -> String {
    let normalized = raw_text.replace("\r\n", "\n").replace('\r', "\n");
    let mut paragraphs: Vec<Vec<&str>> = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    for line in normalized.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if !current.is_empty() {
                paragraphs.push(std::mem::take(&mut current));
            }
        } else {
            current.push(trimmed);
        }
    }
    if !current.is_empty() {
        paragraphs.push(current);
    }
    let Some(last) = paragraphs.last() else {
        return String::new();
    };
    last.join(" ").chars().take(240).collect()
}

fn collapse_console_lines(raw_text: &str, max_chars: usize) -> String {
    let normalized = raw_text.replace("\r\n", "\n").replace('\r', "\n");
    normalized
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max_chars)
        .collect()
}

fn run_windows_compact(path: &Path, compress: bool) -> (bool, String) {
    if !is_windows() {
        return (false, "当前操作系统不支持 Windows NTFS compact 命令".into());
    }
    let flag = if compress { "/c" } else { "/u" };
    let mut cmd = Command::new("compact");
    if path.is_dir() {
        cmd.args([flag, &format!("/s:{}", path.display()), "/i", "/q"]);
    } else {
        cmd.args([flag, "/i", "/q", &path.to_string_lossy()]);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    match cmd.output() {
        Ok(out) if out.status.success() => {
            let action = if compress {
                "NTFS 压缩完成"
            } else {
                "NTFS 解压还原完成"
            };
            let decoded = decode_windows_oem_output(&out.stdout);
            let summary = summarize_compact_output(&decoded);
            if summary.is_empty() {
                (true, action.to_string())
            } else {
                (true, format!("{action}: {summary}"))
            }
        }
        Ok(out) => {
            let err = decode_windows_oem_output(&out.stderr);
            let stdout = decode_windows_oem_output(&out.stdout);
            let err_clean = collapse_console_lines(&err, 240);
            let msg = if err_clean.is_empty() {
                summarize_compact_output(&stdout)
            } else {
                err_clean
            };
            (
                false,
                format!("compact 返回错误码 {:?}: {}", out.status.code(), msg),
            )
        }
        Err(e) => (false, format!("调用 compact 失败: {e}")),
    }
}

fn clear_readonly(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

/// 递归安全删除文件或目录：遇到 NTFS Junction/Reparse Point 仅卸载联接本身（不递归进入），
/// 并自动清除 Windows 只读属性（如 .git/objects/pack 与缓存 JAR）。
fn remove_path_safe(path: &Path) -> std::io::Result<()> {
    if !path.exists() && fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    if is_reparse_point(path) {
        return remove_directory_junction(path);
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.is_file() || meta.file_type().is_symlink() {
        clear_readonly(path);
        return fs::remove_file(path);
    }
    if meta.is_dir() {
        clear_readonly(path);
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            remove_path_safe(&entry.path())?;
        }
        fs::remove_dir(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_summarize_compact_output_chinese_and_english() {
        let zh_compress = "\r\n 设置目录 C:\\Users\\P16\\.local\\share\\opencode\\ 以压缩新文件 \r\n \
            正在压缩 C:\\Users\\P16\\.local\\share\\opencode\\ 中的文件\r\n\r\n\r\n \
            正在压缩 C:\\Users\\P16\\.local\\share\\opencode\\bin\\ 中的文件\r\n\r\n\r\n\
            已压缩 3 个目录中的 4 个文件。\r\n\
            总共 12,004 字节的数据保存在 8,192 字节中。\r\n\
            压缩率为 1.5 到 1。\r\n";
        assert_eq!(
            summarize_compact_output(zh_compress),
            "已压缩 3 个目录中的 4 个文件。 总共 12,004 字节的数据保存在 8,192 字节中。 压缩率为 1.5 到 1。"
        );

        let zh_decompress = "\r\n 设置目录 C:\\tmp\\ 不压缩新文件 \r\n\r\n\
            在目录 3 下的 4 个文件已解压缩。\r\n\r\n";
        assert_eq!(
            summarize_compact_output(zh_decompress),
            "在目录 3 下的 4 个文件已解压缩。"
        );

        let en_compress = "\r\n Setting the directory C:\\tmp\\ to compress new files [OK]\r\n\r\n\
            4 files within 3 directories were compressed.\r\n\
            12,004 total bytes of data are stored in 8,192 bytes.\r\n\
            The compression ratio is 1.5 to 1.\r\n";
        assert_eq!(
            summarize_compact_output(en_compress),
            "4 files within 3 directories were compressed. 12,004 total bytes of data are stored in 8,192 bytes. The compression ratio is 1.5 to 1."
        );

        assert_eq!(summarize_compact_output("   \r\n  "), "");
    }

    #[cfg(windows)]
    #[test]
    fn test_run_windows_compact_no_mojibake_on_temp_dir() {
        let td = tempfile::tempdir().expect("create tempdir");
        let sub = td.path().join("sub");
        fs::create_dir_all(&sub).expect("create subdir");
        fs::write(td.path().join("a.txt"), "hello world ".repeat(512)).expect("write a.txt");
        fs::write(sub.join("b.txt"), "diskwarden ".repeat(512)).expect("write b.txt");

        let (ok_c, msg_c) = run_windows_compact(td.path(), true);
        assert!(ok_c, "compact /c failed: {msg_c}");
        assert!(msg_c.starts_with("NTFS 压缩完成:"), "unexpected msg: {msg_c}");
        assert!(!msg_c.contains('\u{fffd}'), "mojibake found: {msg_c}");
        assert!(!msg_c.contains("Ŀ¼"), "gbk-as-utf8 mojibake found: {msg_c}");
        assert!(!msg_c.contains('\n') && !msg_c.contains('\r'), "uncollapsed newlines: {msg_c}");

        let (ok_u, msg_u) = run_windows_compact(td.path(), false);
        assert!(ok_u, "compact /u failed: {msg_u}");
        assert!(msg_u.starts_with("NTFS 解压还原完成:"), "unexpected msg: {msg_u}");
        assert!(!msg_u.contains('\u{fffd}'), "mojibake found: {msg_u}");
        assert!(!msg_u.contains("Ŀ¼"), "gbk-as-utf8 mojibake found: {msg_u}");
        assert!(!msg_u.contains('\n') && !msg_u.contains('\r'), "uncollapsed newlines: {msg_u}");
    }
}

fn run_sqlite_vacuum(db_path: &Path) -> Result<String, String> {
    let con = Connection::open(db_path).map_err(|e| e.to_string())?;
    con.busy_timeout(Duration::from_secs(5))
        .map_err(|e| e.to_string())?;
    con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
        .map_err(|e| e.to_string())?;
    Ok("SQLite VACUUM 重组完成，空闲页已回收".into())
}
