pub mod dedup_hardlink;
pub mod fast_purge;
pub mod inplace;
pub mod quarantine_junction;
pub mod retain_trimmer;
pub mod same_vol_trash;
pub mod vhdx_compact;

use crate::config::DiskWardenConfig;
use crate::foundation::audit_store::AuditStore;
use crate::foundation::executor::dedup_hardlink::execute_hardlink_dedup;
use crate::foundation::executor::fast_purge::{fast_purge_batch, fast_purge_path};
use crate::foundation::executor::inplace::{run_ntfs_compress, run_sqlite_vacuum};
use crate::foundation::executor::quarantine_junction::{run_relocate_junction, run_safe_quarantine};
use crate::foundation::executor::retain_trimmer::{execute_retain_latest_n, plan_retain_latest_n};
use crate::foundation::executor::same_vol_trash::move_to_same_volume_trash;
use crate::foundation::executor::vhdx_compact::request_elevated_vhdx_compact;
use crate::foundation::guard::git_guard::run_git_silent;
use crate::foundation::guard::SafetyGuard;
use crate::foundation::platform_fs::format_bytes;
use crate::foundation::scanner::scan_tree_aggregate;
use crate::foundation::types::{GovernanceAction, GovernanceNode, GuardianConfig};
use crate::models::{DiffItem, DiffReport};
use chrono::Utc;
use std::path::{Path, PathBuf};
use std::time::Instant;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct GovernanceExecRequest {
    pub node: GovernanceNode,
    pub action: GovernanceAction,
    pub destination: Option<String>,
}

/// 八策略统一空间治理执行器（接入路径级风控复核 + operations.db 审计落库）
pub struct CleanupExecutor {
    pub config: DiskWardenConfig,
    pub audit: AuditStore,
    pub guardian_cfg: GuardianConfig,
}

impl CleanupExecutor {
    pub fn new(config: DiskWardenConfig, guardian_cfg: GuardianConfig) -> Self {
        let audit = AuditStore::new(config.history_db_path());
        Self {
            config,
            audit,
            guardian_cfg,
        }
    }

    pub fn execute_batch(
        &self,
        requests: &[GovernanceExecRequest],
        guard: Option<&SafetyGuard>,
        dry_run: bool,
    ) -> DiffReport {
        let op_id = format!(
            "v3_{}_{}",
            Utc::now().format("%Y%m%d_%H%M%S"),
            &Uuid::new_v4().simple().to_string()[..6]
        );
        let t0 = Instant::now();
        let mut items = Vec::with_capacity(requests.len());

        for (idx, req) in requests.iter().enumerate() {
            items.push(self.execute_one(req, guard, &op_id, idx, dry_run));
        }

        let total_duration = (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
        let tot_b_log: u64 = items.iter().map(|i| i.before_logical_bytes).sum();
        let tot_b_disk: u64 = items.iter().map(|i| i.before_disk_bytes).sum();
        let tot_a_log: u64 = items.iter().map(|i| i.after_logical_bytes).sum();
        let tot_a_disk: u64 = items.iter().map(|i| i.after_disk_bytes).sum();
        let tot_saved = tot_b_disk as i64 - tot_a_disk as i64;
        let tot_pct = if tot_b_disk > 0 {
            ((tot_saved as f64 / tot_b_disk as f64) * 10000.0).round() / 100.0
        } else {
            0.0
        };

        let report = DiffReport {
            operation_id: op_id,
            created_at: Utc::now().to_rfc3339(),
            dry_run,
            total_before_logical_bytes: tot_b_log,
            total_before_disk_bytes: tot_b_disk,
            total_after_logical_bytes: tot_a_log,
            total_after_disk_bytes: tot_a_disk,
            total_saved_disk_bytes: tot_saved,
            total_saved_percent: tot_pct,
            total_duration_seconds: total_duration,
            items,
        };
        let _ = self.audit.save_diff_report(&report);
        report
    }

    fn execute_one(
        &self,
        req: &GovernanceExecRequest,
        guard: Option<&SafetyGuard>,
        op_id: &str,
        idx: usize,
        dry_run: bool,
    ) -> DiffItem {
        let t0 = Instant::now();
        let node = &req.node;
        let action = req.action;
        let path = Path::new(&node.path);

        // 执行前再次实时风控校验（特别是破坏性动作绝不允许绕过活锁/白名单）
        if !dry_run
            && matches!(
                action,
                GovernanceAction::FastPurge
                    | GovernanceAction::SameVolumeTrash
                    | GovernanceAction::SafeQuarantine
            )
        {
            if let Some(g) = guard {
                if node.member_paths.is_empty() {
                    let (evs, _, _) = g.inspect_path(path, false, true);
                    if let Some(blk) = evs.iter().find(|e| e.is_hard_blocker) {
                        return DiffItem {
                            path: node.path.clone(),
                            tool_id: node.provider_id.clone(),
                            strategy: action.as_str().into(),
                            reversible: action.is_reversible(),
                            status: "skipped".into(),
                            before_logical_bytes: node.logical_bytes,
                            before_disk_bytes: node.disk_bytes,
                            after_logical_bytes: node.logical_bytes,
                            after_disk_bytes: node.disk_bytes,
                            saved_disk_bytes: 0,
                            saved_percent: 0.0,
                            compression_ratio: 1.0,
                            duration_seconds: t0.elapsed().as_secs_f64(),
                            message: format!("风控阻断已跳过: {} ({})", blk.summary, blk.detail),
                            ..Default::default()
                        };
                    }
                }
            }
        }

        let before_agg = if node.member_paths.is_empty() && path.exists() {
            scan_tree_aggregate(path)
        } else {
            crate::foundation::scanner::TreeAggregate {
                logical_bytes: node.logical_bytes,
                disk_bytes: node.disk_bytes,
                ..Default::default()
            }
        };

        let mut status = if dry_run { "dry_run" } else { "success" }.to_string();
        let mut message = String::new();
        let mut quarantine_path = None;
        let mut relocate_target = None;
        let mut after_logical = before_agg.logical_bytes;
        let mut after_disk = before_agg.disk_bytes;

        match action {
            GovernanceAction::FastPurge => {
                if dry_run {
                    after_logical = 0;
                    after_disk = 0;
                    message = format!(
                        "演练模式：将极速直删 {}（预计释放 {}）",
                        node.name,
                        format_bytes(node.reclaimable_bytes.max(before_agg.disk_bytes))
                    );
                } else if !node.member_paths.is_empty() {
                    let paths: Vec<PathBuf> = node.member_paths.iter().map(PathBuf::from).collect();
                    let st = fast_purge_batch(&paths);
                    after_logical = 0;
                    after_disk = 0;
                    if !st.errors.is_empty() {
                        status = if st.files_removed + st.dirs_removed > 0 {
                            "success"
                        } else {
                            "failed"
                        }
                        .into();
                        message = format!(
                            "批量删除 {} 文件 / {} 目录（部分跳过: {}）",
                            st.files_removed,
                            st.dirs_removed,
                            st.errors.into_iter().take(2).collect::<Vec<_>>().join("; ")
                        );
                    } else {
                        message = format!(
                            "已批量极速直删 {} 项（{} 文件 / {} 目录）",
                            paths.len(),
                            st.files_removed,
                            st.dirs_removed
                        );
                    }
                } else {
                    let st = fast_purge_path(path, node.clear_children_only, &node.keep_file_globs);
                    let after_agg = if path.exists() {
                        scan_tree_aggregate(path)
                    } else {
                        Default::default()
                    };
                    after_logical = after_agg.logical_bytes;
                    after_disk = after_agg.disk_bytes;
                    if !st.errors.is_empty() && after_disk >= before_agg.disk_bytes && before_agg.disk_bytes > 0 {
                        status = "failed".into();
                        message = format!(
                            "极速直删失败: {}",
                            st.errors.into_iter().take(2).collect::<Vec<_>>().join("; ")
                        );
                    } else {
                        let kept_note = if st.kept_items > 0 {
                            format!("，已保留 {} 个交付物", st.kept_items)
                        } else {
                            String::new()
                        };
                        message = format!(
                            "已极速直删 {} 文件 / {} 目录{}",
                            st.files_removed, st.dirs_removed, kept_note
                        );
                    }
                }
            }
            GovernanceAction::SameVolumeTrash => {
                if dry_run {
                    after_logical = 0;
                    after_disk = 0;
                    message = format!(
                        "演练模式：将毫秒级移入同盘 .diskwarden-trash（保留 {}h 后悔期）",
                        self.guardian_cfg.trash_retention_hours
                    );
                } else if !node.member_paths.is_empty() {
                    let mut moved = 0usize;
                    let mut errs = Vec::new();
                    for (sub_i, mp) in node.member_paths.iter().enumerate() {
                        match move_to_same_volume_trash(
                            Path::new(mp),
                            op_id,
                            idx * 100 + sub_i,
                            node.ring.code(),
                            self.guardian_cfg.trash_retention_hours,
                            &node.keep_file_globs,
                            &self.audit,
                        ) {
                            Ok(rec) => {
                                moved += 1;
                                if quarantine_path.is_none() {
                                    quarantine_path = Some(rec.trash_path);
                                }
                            }
                            Err(e) => errs.push(e),
                        }
                    }
                    after_logical = 0;
                    after_disk = 0;
                    if moved == 0 && !errs.is_empty() {
                        status = "failed".into();
                        message = errs.into_iter().take(2).collect::<Vec<_>>().join("; ");
                    } else {
                        message = format!(
                            "已同盘瞬移 {moved} 项至 .diskwarden-trash（{}h 后自动销毁）",
                            self.guardian_cfg.trash_retention_hours
                        );
                    }
                } else {
                    match move_to_same_volume_trash(
                        path,
                        op_id,
                        idx,
                        node.ring.code(),
                        self.guardian_cfg.trash_retention_hours,
                        &node.keep_file_globs,
                        &self.audit,
                    ) {
                        Ok(rec) => {
                            quarantine_path = Some(rec.trash_path.clone());
                            let rem = if path.exists() {
                                scan_tree_aggregate(path)
                            } else {
                                Default::default()
                            };
                            after_logical = rem.logical_bytes;
                            after_disk = rem.disk_bytes;
                            message = format!(
                                "已同盘瞬移至 {}（ID: {}，可在 {}h 内 1 秒撤销还原）",
                                rec.trash_path, rec.id, self.guardian_cfg.trash_retention_hours
                            );
                        }
                        Err(e) => {
                            status = "failed".into();
                            message = e;
                        }
                    }
                }
            }
            GovernanceAction::RetainLatestN => {
                let keep_n = node.retain_keep_n.unwrap_or(1);
                let plan = plan_retain_latest_n(
                    path,
                    keep_n,
                    node.retain_hash_dirs_only,
                    &node.keep_file_globs,
                    node.min_age_hours,
                    guard,
                );
                let (removed, freed, errs) = execute_retain_latest_n(&plan, dry_run);
                if dry_run {
                    after_disk = before_agg.disk_bytes.saturating_sub(freed);
                    after_logical = before_agg.logical_bytes.saturating_sub(freed);
                    message = format!(
                        "演练模式：保留最新 {keep_n} 项，将裁剪 {removed} 个旧条目（预计释放 {}）",
                        format_bytes(freed)
                    );
                } else {
                    let rem = scan_tree_aggregate(path);
                    after_logical = rem.logical_bytes;
                    after_disk = rem.disk_bytes;
                    if !errs.is_empty() && removed == 0 {
                        status = "failed".into();
                        message = errs.into_iter().take(2).collect::<Vec<_>>().join("; ");
                    } else {
                        message = format!(
                            "保留最新 {keep_n} 项，已裁剪 {removed} 个历史条目（释放 {}）",
                            format_bytes(freed)
                        );
                    }
                }
            }
            GovernanceAction::SafeQuarantine => {
                match run_safe_quarantine(
                    &self.config,
                    &node.provider_id,
                    path,
                    req.destination.as_deref(),
                    node.clear_children_only,
                    dry_run,
                    true,
                ) {
                    Ok(rep) => {
                        if let Some(first) = rep.items.into_iter().next() {
                            return first;
                        }
                    }
                    Err(e) => {
                        status = "failed".into();
                        message = e;
                    }
                }
            }
            GovernanceAction::RelocateJunction => {
                let Some(dest) = req.destination.as_deref().filter(|s| !s.trim().is_empty()) else {
                    status = "failed".into();
                    message = "跨盘迁移 + Junction 必须指定目标目录路径".into();
                    return build_diff_item(
                        node, action, status, before_agg.logical_bytes, before_agg.disk_bytes,
                        after_logical, after_disk, t0.elapsed().as_secs_f64(), message,
                        quarantine_path, relocate_target,
                    );
                };
                match run_relocate_junction(&self.config, &node.provider_id, path, dest, dry_run, true) {
                    Ok(rep) => {
                        if let Some(first) = rep.items.into_iter().next() {
                            return first;
                        }
                        relocate_target = Some(dest.to_string());
                    }
                    Err(e) => {
                        status = "failed".into();
                        message = e;
                    }
                }
            }
            GovernanceAction::HardlinkDedup => {
                let primary = Path::new(&node.path);
                let dups: Vec<&Path> = node
                    .member_paths
                    .iter()
                    .map(|s| Path::new(s.as_str()))
                    .filter(|p| *p != primary)
                    .collect();
                match execute_hardlink_dedup(primary, &dups, dry_run) {
                    Ok(res) => {
                        after_disk = before_agg.disk_bytes.saturating_sub(res.saved_bytes);
                        after_logical = before_agg.logical_bytes;
                        message = format!(
                            "硬链接去重完成：合并 {} 个副本，释放 {}（保留全部路径可访问）",
                            res.deduplicated_paths.len(),
                            format_bytes(res.saved_bytes)
                        );
                    }
                    Err(e) => {
                        status = "failed".into();
                        message = e;
                    }
                }
            }
            GovernanceAction::NtfsCompress => {
                match run_ntfs_compress(&self.config, &node.provider_id, path, dry_run, true) {
                    Ok(rep) => {
                        if let Some(first) = rep.items.into_iter().next() {
                            return first;
                        }
                    }
                    Err(e) => {
                        status = "failed".into();
                        message = e;
                    }
                }
            }
            GovernanceAction::SqliteVacuum => {
                match run_sqlite_vacuum(&self.config, &node.provider_id, path, dry_run, true) {
                    Ok(rep) => {
                        if let Some(first) = rep.items.into_iter().next() {
                            return first;
                        }
                    }
                    Err(e) => {
                        status = "failed".into();
                        message = e;
                    }
                }
            }
            GovernanceAction::VhdxCompactElevated => {
                match request_elevated_vhdx_compact(path, dry_run) {
                    Ok(res) => {
                        if !res.success {
                            status = "failed".into();
                        }
                        after_disk = res.after_bytes;
                        after_logical = res.after_bytes;
                        message = res.message;
                    }
                    Err(e) => {
                        status = "failed".into();
                        message = e;
                    }
                }
            }
            GovernanceAction::GitWorktreePrune => {
                let repo = node
                    .metadata
                    .get("main_repo")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| path.to_path_buf());
                if dry_run {
                    message = format!("演练模式：将在 {} 执行 git worktree prune", repo.display());
                } else if run_git_silent(&repo, &["worktree", "prune"]).is_some() {
                    message = format!("已在 {} 执行 git worktree prune 清理失联工作树元数据", repo.display());
                } else {
                    status = "failed".into();
                    message = format!("在 {} 执行 git worktree prune 失败", repo.display());
                }
            }
            GovernanceAction::ManualOnly => {
                status = "skipped".into();
                message = "该条目属于保护资产或需人工评估，未执行自动清理".into();
            }
        }

        build_diff_item(
            node,
            action,
            status,
            before_agg.logical_bytes,
            before_agg.disk_bytes,
            after_logical,
            after_disk,
            t0.elapsed().as_secs_f64(),
            message,
            quarantine_path,
            relocate_target,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn build_diff_item(
    node: &GovernanceNode,
    action: GovernanceAction,
    status: String,
    before_logical: u64,
    before_disk: u64,
    after_logical: u64,
    after_disk: u64,
    duration_seconds: f64,
    message: String,
    quarantine_path: Option<String>,
    relocate_target: Option<String>,
) -> DiffItem {
    let saved = before_disk as i64 - after_disk as i64;
    let saved_pct = if before_disk > 0 {
        ((saved as f64 / before_disk as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };
    let comp_ratio = if after_disk > 0 {
        ((after_logical as f64 / after_disk as f64) * 1000.0).round() / 1000.0
    } else {
        1.0
    };
    DiffItem {
        path: node.path.clone(),
        tool_id: node.provider_id.clone(),
        strategy: action.as_str().into(),
        reversible: action.is_reversible(),
        status,
        before_logical_bytes: before_logical,
        before_disk_bytes: before_disk,
        after_logical_bytes: after_logical,
        after_disk_bytes: after_disk,
        saved_disk_bytes: saved,
        saved_percent: saved_pct,
        compression_ratio: comp_ratio,
        duration_seconds: (duration_seconds * 1000.0).round() / 1000.0,
        message,
        undone: false,
        quarantine_path,
        relocate_target,
        clear_children_only: node.clear_children_only,
    }
}
