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
use crate::foundation::executor::fast_purge::fast_purge_path;
use crate::foundation::executor::inplace::{run_ntfs_compress, run_sqlite_vacuum};
use crate::foundation::executor::quarantine_junction::{run_relocate_junction, run_safe_quarantine};
use crate::foundation::executor::retain_trimmer::plan_retain_latest_n;
use crate::foundation::executor::same_vol_trash::move_to_same_volume_trash;
use crate::foundation::executor::vhdx_compact::request_elevated_vhdx_compact;
use crate::foundation::guard::git_guard::run_git_silent;
use crate::foundation::guard::SafetyGuard;
use crate::foundation::platform_fs::{format_bytes, is_reparse_point};
use crate::foundation::scanner::scan_tree_aggregate;
use crate::foundation::types::{GovernanceAction, GovernanceNode, GuardianConfig};
use crate::models::{AffectedPathDetail, DiffItem, DiffReport};
use chrono::Utc;
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct GovernanceExecRequest {
    pub node: GovernanceNode,
    pub action: GovernanceAction,
    pub destination: Option<String>,
}

/// 执行批次审计上下文（标识来源、触发原因、标题及是否立刻落库）
#[derive(Debug, Clone)]
pub struct ExecAuditContext {
    pub source: String,
    pub trigger_reason: String,
    pub title: String,
    pub summary: Option<String>,
    pub guardian_run_id: Option<String>,
    pub related_operation_id: Option<String>,
    pub save_to_audit: bool,
}

impl Default for ExecAuditContext {
    fn default() -> Self {
        Self {
            source: "gui_manual".into(),
            trigger_reason: "manual".into(),
            title: String::new(),
            summary: None,
            guardian_run_id: None,
            related_operation_id: None,
            save_to_audit: true,
        }
    }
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
        self.execute_batch_with_context(requests, guard, dry_run, ExecAuditContext::default())
    }

    pub fn execute_batch_with_context(
        &self,
        requests: &[GovernanceExecRequest],
        guard: Option<&SafetyGuard>,
        dry_run: bool,
        audit_ctx: ExecAuditContext,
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

        let mut report = DiffReport {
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
            source: audit_ctx.source,
            trigger_reason: audit_ctx.trigger_reason,
            title: audit_ctx.title,
            summary: audit_ctx.summary.unwrap_or_default(),
            guardian_run_id: audit_ctx.guardian_run_id,
            related_operation_id: audit_ctx.related_operation_id,
        };
        if report.summary.is_empty() {
            report.summary = report.effective_summary();
        }
        if audit_ctx.save_to_audit {
            let _ = self.audit.save_diff_report(&report);
        }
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
                        let block_msg = format!("风控阻断已跳过: {} ({})", blk.summary, blk.detail);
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
                            duration_seconds: (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
                            message: block_msg.clone(),
                            item_name: node.name.clone(),
                            ring: node.ring.code().into(),
                            affected_paths: vec![AffectedPathDetail {
                                path: node.path.clone(),
                                outcome: "skipped".into(),
                                bytes: node.disk_bytes,
                                target_path: None,
                                note: block_msg,
                            }],
                            ..Default::default()
                        };
                    }
                }
            }
        }

        let mut before_agg = if node.member_paths.is_empty() && path.exists() {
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
        let mut affected_paths: Vec<AffectedPathDetail> = Vec::new();

        match action {
            GovernanceAction::FastPurge => {
                if dry_run {
                    after_logical = 0;
                    after_disk = 0;
                    if !node.member_paths.is_empty() {
                        let mut sum_disk = 0u64;
                        let mut sum_log = 0u64;
                        for mp in &node.member_paths {
                            let p = Path::new(mp);
                            let agg = if p.exists() {
                                scan_tree_aggregate(p)
                            } else {
                                Default::default()
                            };
                            sum_disk += agg.disk_bytes;
                            sum_log += agg.logical_bytes;
                            affected_paths.push(AffectedPathDetail {
                                path: mp.clone(),
                                outcome: "dry_run".into(),
                                bytes: agg.disk_bytes,
                                target_path: None,
                                note: format!(
                                    "演练：预计极速直删（{} 文件）",
                                    agg.file_count
                                ),
                            });
                        }
                        if sum_disk > 0 {
                            before_agg.disk_bytes = sum_disk;
                            before_agg.logical_bytes = sum_log;
                        }
                    } else if node.clear_children_only && path.is_dir() {
                        for (child_p, c_bytes) in snapshot_direct_children(path, 200) {
                            affected_paths.push(AffectedPathDetail {
                                path: child_p.to_string_lossy().into_owned(),
                                outcome: "dry_run".into(),
                                bytes: c_bytes,
                                target_path: None,
                                note: "演练：预计清理目录子项".into(),
                            });
                        }
                    } else {
                        affected_paths.push(AffectedPathDetail {
                            path: node.path.clone(),
                            outcome: "dry_run".into(),
                            bytes: before_agg.disk_bytes,
                            target_path: None,
                            note: "演练：预计极速直删".into(),
                        });
                    }
                    message = format!(
                        "演练模式：将极速直删 {}（预计释放 {}）",
                        node.name,
                        format_bytes(node.reclaimable_bytes.max(before_agg.disk_bytes))
                    );
                } else if !node.member_paths.is_empty() {
                    let paths: Vec<PathBuf> = node.member_paths.iter().map(PathBuf::from).collect();
                    let per_item: Vec<(u64, u64, u64, u64, u64, u64, Vec<String>, AffectedPathDetail)> = paths
                        .par_iter()
                        .map(|mp| {
                            let agg_b = if mp.exists() || fs::symlink_metadata(mp).is_ok() {
                                scan_tree_aggregate(mp)
                            } else {
                                Default::default()
                            };
                            let st = fast_purge_path(mp, false, &[]);
                            let agg_a = if mp.exists() {
                                scan_tree_aggregate(mp)
                            } else {
                                Default::default()
                            };
                            let (outcome, note) = if st.errors.is_empty() && !mp.exists() {
                                (
                                    "deleted".to_string(),
                                    format!("已删除（{} 文件 / {} 目录）", st.files_removed, st.dirs_removed),
                                )
                            } else if agg_a.disk_bytes < agg_b.disk_bytes {
                                (
                                    "deleted".to_string(),
                                    format!(
                                        "已部分删除（{} 文件 / {} 目录，残留 {}：{}）",
                                        st.files_removed,
                                        st.dirs_removed,
                                        format_bytes(agg_a.disk_bytes),
                                        st.errors.iter().take(2).cloned().collect::<Vec<_>>().join("; ")
                                    ),
                                )
                            } else if !st.errors.is_empty() {
                                (
                                    "failed".to_string(),
                                    format!(
                                        "删除失败: {}",
                                        st.errors.iter().take(2).cloned().collect::<Vec<_>>().join("; ")
                                    ),
                                )
                            } else {
                                ("deleted".to_string(), "路径已不存在或已清理".to_string())
                            };
                            let detail = AffectedPathDetail {
                                path: mp.to_string_lossy().into_owned(),
                                outcome,
                                bytes: agg_b.disk_bytes,
                                target_path: None,
                                note,
                            };
                            (
                                agg_b.logical_bytes,
                                agg_b.disk_bytes,
                                agg_a.logical_bytes,
                                agg_a.disk_bytes,
                                st.files_removed,
                                st.dirs_removed,
                                st.errors,
                                detail,
                            )
                        })
                        .collect();

                    let mut tot_b_log = 0u64;
                    let mut tot_b_disk = 0u64;
                    let mut tot_a_log = 0u64;
                    let mut tot_a_disk = 0u64;
                    let mut files_removed = 0u64;
                    let mut dirs_removed = 0u64;
                    let mut all_errors: Vec<String> = Vec::new();
                    for (bl, bd, al, ad, fr, dr, errs, detail) in per_item {
                        tot_b_log += bl;
                        tot_b_disk += bd;
                        tot_a_log += al;
                        tot_a_disk += ad;
                        files_removed += fr;
                        dirs_removed += dr;
                        all_errors.extend(errs);
                        affected_paths.push(detail);
                    }
                    if tot_b_disk > 0 || tot_b_log > 0 {
                        before_agg.logical_bytes = tot_b_log;
                        before_agg.disk_bytes = tot_b_disk;
                    }
                    after_logical = tot_a_log;
                    after_disk = tot_a_disk;
                    if !all_errors.is_empty() {
                        status = if files_removed + dirs_removed > 0 {
                            "success"
                        } else {
                            "failed"
                        }
                        .into();
                        message = format!(
                            "批量删除 {} 文件 / {} 目录（部分跳过: {}）",
                            files_removed,
                            dirs_removed,
                            all_errors.into_iter().take(2).collect::<Vec<_>>().join("; ")
                        );
                    } else {
                        message = format!(
                            "已批量极速直删 {} 项（{} 文件 / {} 目录）",
                            paths.len(),
                            files_removed,
                            dirs_removed
                        );
                    }
                } else {
                    let pre_children = if (node.clear_children_only || !node.keep_file_globs.is_empty())
                        && path.is_dir()
                    {
                        snapshot_direct_children(path, 200)
                    } else {
                        Vec::new()
                    };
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
                            st.errors.iter().take(2).cloned().collect::<Vec<_>>().join("; ")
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
                    if !pre_children.is_empty() {
                        for (child_p, c_bytes) in pre_children {
                            let still_exists = child_p.exists() || fs::symlink_metadata(&child_p).is_ok();
                            let (outcome, note) = if !still_exists {
                                ("deleted", "已删除".to_string())
                            } else if is_reparse_point(&child_p) {
                                ("kept", "目录联接，已保留/跳过穿透".to_string())
                            } else if st.kept_items > 0 {
                                ("kept", "受 keep_file_globs 规则保护，原地保留".to_string())
                            } else {
                                ("failed", "未能删除（可能存在文件占用或权限受限）".to_string())
                            };
                            affected_paths.push(AffectedPathDetail {
                                path: child_p.to_string_lossy().into_owned(),
                                outcome: outcome.into(),
                                bytes: c_bytes,
                                target_path: None,
                                note,
                            });
                        }
                    } else {
                        affected_paths.push(AffectedPathDetail {
                            path: node.path.clone(),
                            outcome: if status == "failed" { "failed" } else { "deleted" }.into(),
                            bytes: before_agg.disk_bytes,
                            target_path: None,
                            note: message.clone(),
                        });
                    }
                }
            }
            GovernanceAction::SameVolumeTrash => {
                if dry_run {
                    after_logical = 0;
                    after_disk = 0;
                    if !node.member_paths.is_empty() {
                        for mp in &node.member_paths {
                            let agg = if Path::new(mp).exists() {
                                scan_tree_aggregate(Path::new(mp))
                            } else {
                                Default::default()
                            };
                            affected_paths.push(AffectedPathDetail {
                                path: mp.clone(),
                                outcome: "dry_run".into(),
                                bytes: agg.disk_bytes,
                                target_path: None,
                                note: format!(
                                    "演练：预计移入同盘 .diskwarden-trash（保留 {}h）",
                                    self.guardian_cfg.trash_retention_hours
                                ),
                            });
                        }
                    } else {
                        affected_paths.push(AffectedPathDetail {
                            path: node.path.clone(),
                            outcome: "dry_run".into(),
                            bytes: before_agg.disk_bytes,
                            target_path: None,
                            note: format!(
                                "演练：预计移入同盘 .diskwarden-trash（保留 {}h）",
                                self.guardian_cfg.trash_retention_hours
                            ),
                        });
                    }
                    message = format!(
                        "演练模式：将毫秒级移入同盘 .diskwarden-trash（保留 {}h 后悔期）",
                        self.guardian_cfg.trash_retention_hours
                    );
                } else if !node.member_paths.is_empty() {
                    let mut moved = 0usize;
                    let mut tot_b_disk = 0u64;
                    let mut tot_a_disk = 0u64;
                    let mut errs = Vec::new();
                    for (sub_i, mp) in node.member_paths.iter().enumerate() {
                        let mp_path = Path::new(mp);
                        let item_b = if mp_path.exists() {
                            scan_tree_aggregate(mp_path).disk_bytes
                        } else {
                            0
                        };
                        tot_b_disk += item_b;
                        match move_to_same_volume_trash(
                            mp_path,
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
                                    quarantine_path = Some(rec.trash_path.clone());
                                }
                                affected_paths.push(AffectedPathDetail {
                                    path: rec.original_path,
                                    outcome: "trashed".into(),
                                    bytes: rec.disk_bytes,
                                    target_path: Some(rec.trash_path),
                                    note: format!(
                                        "暂存 ID: {} · 保留 {}h",
                                        rec.id, self.guardian_cfg.trash_retention_hours
                                    ),
                                });
                            }
                            Err(e) => {
                                tot_a_disk += item_b;
                                affected_paths.push(AffectedPathDetail {
                                    path: mp.clone(),
                                    outcome: "failed".into(),
                                    bytes: item_b,
                                    target_path: None,
                                    note: e.clone(),
                                });
                                errs.push(e);
                            }
                        }
                    }
                    if tot_b_disk > 0 {
                        before_agg.disk_bytes = tot_b_disk;
                        before_agg.logical_bytes = tot_b_disk;
                    }
                    after_logical = tot_a_disk;
                    after_disk = tot_a_disk;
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
                            affected_paths.push(AffectedPathDetail {
                                path: rec.original_path,
                                outcome: "trashed".into(),
                                bytes: rec.disk_bytes,
                                target_path: Some(rec.trash_path),
                                note: format!(
                                    "暂存 ID: {} · 保留 {}h",
                                    rec.id, self.guardian_cfg.trash_retention_hours
                                ),
                            });
                            if rem.disk_bytes > 0 && !node.keep_file_globs.is_empty() {
                                affected_paths.push(AffectedPathDetail {
                                    path: node.path.clone(),
                                    outcome: "kept".into(),
                                    bytes: rem.disk_bytes,
                                    target_path: None,
                                    note: format!(
                                        "按 keep_file_globs ({:?}) 原地保留交付物（{} 文件）",
                                        node.keep_file_globs, rem.file_count
                                    ),
                                });
                            }
                        }
                        Err(e) => {
                            status = "failed".into();
                            message = e.clone();
                            affected_paths.push(AffectedPathDetail {
                                path: node.path.clone(),
                                outcome: "failed".into(),
                                bytes: before_agg.disk_bytes,
                                target_path: None,
                                note: e,
                            });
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
                let mut removed = 0usize;
                let mut freed = 0u64;
                let mut errs = Vec::new();
                for cand in &plan.evictable {
                    if dry_run {
                        removed += 1;
                        freed += cand.agg.disk_bytes;
                        affected_paths.push(AffectedPathDetail {
                            path: cand.path.to_string_lossy().into_owned(),
                            outcome: "dry_run".into(),
                            bytes: cand.agg.disk_bytes,
                            target_path: None,
                            note: format!("演练：超出保留最新 {keep_n} 项策略，预计裁剪"),
                        });
                    } else {
                        let st = fast_purge_path(&cand.path, false, &[]);
                        if st.errors.is_empty() {
                            removed += 1;
                            freed += cand.agg.disk_bytes;
                            affected_paths.push(AffectedPathDetail {
                                path: cand.path.to_string_lossy().into_owned(),
                                outcome: "deleted".into(),
                                bytes: cand.agg.disk_bytes,
                                target_path: None,
                                note: format!(
                                    "已裁剪旧条目（{} 文件 / {} 目录）",
                                    st.files_removed, st.dirs_removed
                                ),
                            });
                        } else {
                            let err_s = st.errors.iter().take(2).cloned().collect::<Vec<_>>().join("; ");
                            errs.extend(st.errors);
                            affected_paths.push(AffectedPathDetail {
                                path: cand.path.to_string_lossy().into_owned(),
                                outcome: "failed".into(),
                                bytes: cand.agg.disk_bytes,
                                target_path: None,
                                note: format!("裁剪失败: {err_s}"),
                            });
                        }
                    }
                }
                for kept in &plan.kept {
                    affected_paths.push(AffectedPathDetail {
                        path: kept.path.to_string_lossy().into_owned(),
                        outcome: "kept".into(),
                        bytes: kept.agg.disk_bytes,
                        target_path: None,
                        note: kept
                            .keep_reason
                            .clone()
                            .unwrap_or_else(|| "按策略原样保留".into()),
                    });
                }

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
                            "保留最新 {keep_n} 项，已裁剪 {removed} 个历史条目（释放 {}），保留 {} 项",
                            format_bytes(freed),
                            plan.kept.len()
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
                        if let Some(mut first) = rep.items.into_iter().next() {
                            first.item_name = node.name.clone();
                            first.ring = node.ring.code().into();
                            return first;
                        }
                    }
                    Err(e) => {
                        status = "failed".into();
                        message = e.clone();
                        affected_paths.push(AffectedPathDetail {
                            path: node.path.clone(),
                            outcome: "failed".into(),
                            bytes: before_agg.disk_bytes,
                            target_path: req.destination.clone(),
                            note: e,
                        });
                    }
                }
            }
            GovernanceAction::RelocateJunction => {
                let Some(dest) = req.destination.as_deref().filter(|s| !s.trim().is_empty()) else {
                    status = "failed".into();
                    message = "跨盘迁移 + Junction 必须指定目标目录路径".into();
                    affected_paths.push(AffectedPathDetail {
                        path: node.path.clone(),
                        outcome: "failed".into(),
                        bytes: before_agg.disk_bytes,
                        target_path: None,
                        note: message.clone(),
                    });
                    return build_diff_item(
                        node, action, status, before_agg.logical_bytes, before_agg.disk_bytes,
                        after_logical, after_disk, t0.elapsed().as_secs_f64(), message,
                        quarantine_path, relocate_target, affected_paths,
                    );
                };
                match run_relocate_junction(&self.config, &node.provider_id, path, dest, dry_run, true) {
                    Ok(rep) => {
                        if let Some(mut first) = rep.items.into_iter().next() {
                            first.item_name = node.name.clone();
                            first.ring = node.ring.code().into();
                            return first;
                        }
                        relocate_target = Some(dest.to_string());
                    }
                    Err(e) => {
                        status = "failed".into();
                        message = e.clone();
                        affected_paths.push(AffectedPathDetail {
                            path: node.path.clone(),
                            outcome: "failed".into(),
                            bytes: before_agg.disk_bytes,
                            target_path: Some(dest.to_string()),
                            note: e,
                        });
                    }
                }
            }
            GovernanceAction::HardlinkDedup => {
                let primary = Path::new(&node.path);
                let primary_len = fs::metadata(primary).map(|m| m.len()).unwrap_or(0);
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
                        affected_paths.push(AffectedPathDetail {
                            path: res.primary_path.clone(),
                            outcome: "kept".into(),
                            bytes: primary_len,
                            target_path: None,
                            note: "主物理文件（保留原副本）".into(),
                        });
                        for dp in &res.deduplicated_paths {
                            affected_paths.push(AffectedPathDetail {
                                path: dp.clone(),
                                outcome: if dry_run { "dry_run" } else { "deduplicated" }.into(),
                                bytes: primary_len,
                                target_path: Some(res.primary_path.clone()),
                                note: if dry_run {
                                    "演练：预计替换为指向主文件的 NTFS 硬链接".into()
                                } else {
                                    "已替换为指向主文件的 NTFS 硬链接".into()
                                },
                            });
                        }
                        for (sp, reason) in &res.skipped_paths {
                            affected_paths.push(AffectedPathDetail {
                                path: sp.clone(),
                                outcome: "skipped".into(),
                                bytes: 0,
                                target_path: None,
                                note: reason.clone(),
                            });
                        }
                        message = format!(
                            "硬链接去重完成：合并 {} 个副本，释放 {}（保留全部路径可访问）",
                            res.deduplicated_paths.len(),
                            format_bytes(res.saved_bytes)
                        );
                    }
                    Err(e) => {
                        status = "failed".into();
                        message = e.clone();
                        affected_paths.push(AffectedPathDetail {
                            path: node.path.clone(),
                            outcome: "failed".into(),
                            bytes: before_agg.disk_bytes,
                            target_path: None,
                            note: e,
                        });
                    }
                }
            }
            GovernanceAction::NtfsCompress => {
                match run_ntfs_compress(&self.config, &node.provider_id, path, dry_run, true) {
                    Ok(rep) => {
                        if let Some(mut first) = rep.items.into_iter().next() {
                            first.item_name = node.name.clone();
                            first.ring = node.ring.code().into();
                            return first;
                        }
                    }
                    Err(e) => {
                        status = "failed".into();
                        message = e.clone();
                        affected_paths.push(AffectedPathDetail {
                            path: node.path.clone(),
                            outcome: "failed".into(),
                            bytes: before_agg.disk_bytes,
                            target_path: None,
                            note: e,
                        });
                    }
                }
            }
            GovernanceAction::SqliteVacuum => {
                match run_sqlite_vacuum(&self.config, &node.provider_id, path, dry_run, true) {
                    Ok(rep) => {
                        if let Some(mut first) = rep.items.into_iter().next() {
                            first.item_name = node.name.clone();
                            first.ring = node.ring.code().into();
                            return first;
                        }
                    }
                    Err(e) => {
                        status = "failed".into();
                        message = e.clone();
                        affected_paths.push(AffectedPathDetail {
                            path: node.path.clone(),
                            outcome: "failed".into(),
                            bytes: before_agg.disk_bytes,
                            target_path: None,
                            note: e,
                        });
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
                        message = res.message.clone();
                        affected_paths.push(AffectedPathDetail {
                            path: res.vhdx_path,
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
                        });
                    }
                    Err(e) => {
                        status = "failed".into();
                        message = e.clone();
                        affected_paths.push(AffectedPathDetail {
                            path: node.path.clone(),
                            outcome: "failed".into(),
                            bytes: before_agg.disk_bytes,
                            target_path: None,
                            note: e,
                        });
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
                affected_paths.push(AffectedPathDetail {
                    path: repo.to_string_lossy().into_owned(),
                    outcome: if dry_run {
                        "dry_run"
                    } else if status == "failed" {
                        "failed"
                    } else {
                        "updated"
                    }
                    .into(),
                    bytes: before_agg.disk_bytes,
                    target_path: None,
                    note: message.clone(),
                });
            }
            GovernanceAction::ManualOnly => {
                status = "skipped".into();
                message = "该条目属于保护资产或需人工评估，未执行自动清理".into();
                affected_paths.push(AffectedPathDetail {
                    path: node.path.clone(),
                    outcome: "skipped".into(),
                    bytes: before_agg.disk_bytes,
                    target_path: None,
                    note: message.clone(),
                });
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
            affected_paths,
        )
    }
}

fn snapshot_direct_children(dir: &Path, limit: usize) -> Vec<(PathBuf, u64)> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten().take(limit) {
        let p = entry.path();
        let bytes = if is_reparse_point(&p) {
            0
        } else {
            scan_tree_aggregate(&p).disk_bytes
        };
        out.push((p, bytes));
    }
    out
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
    affected_paths: Vec<AffectedPathDetail>,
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
        item_name: node.name.clone(),
        ring: node.ring.code().into(),
        affected_paths,
    }
}
