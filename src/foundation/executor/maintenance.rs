//! Shared reporting for maintenance operations that do not select files for removal.
use super::{
    build_diff_item, format_bytes, scan_tree_aggregate, AffectedPathDetail, CleanupExecutor,
    DiffItem, GovernanceAction, GovernanceExecRequest, GovernanceNode,
};
use crate::foundation::executor::cursor_db_prune::prune_and_rebuild_cursor_state_db;
use crate::foundation::executor::dedup_hardlink::execute_hardlink_dedup;
use crate::foundation::executor::inplace::{run_ntfs_compress, run_sqlite_vacuum};
use crate::foundation::executor::lzx_compress::execute_ntfs_lzx_compress;
use crate::foundation::executor::quarantine_junction::{
    run_relocate_junction, run_safe_quarantine,
};
use crate::foundation::executor::vhdx_compact::request_elevated_vhdx_compact;
use crate::foundation::guard::git_guard::run_git_silent;
use crate::foundation::scanner::TreeAggregate;
use std::{
    fs,
    path::{Path, PathBuf},
    time::Instant,
};
pub(super) struct Operation<'a> {
    pub executor: &'a CleanupExecutor,
    pub req: &'a GovernanceExecRequest,
    pub node: &'a GovernanceNode,
    pub op_id: &'a str,
    pub dry_run: bool,
    pub t0: Instant,
}
struct Outcome {
    before_agg: TreeAggregate,
    after_disk: u64,
    after_logical: u64,
    status: String,
    message: String,
    quarantine_path: Option<String>,
    relocate_target: Option<String>,
    removed_storage: Option<u64>,
    affected_paths: Vec<AffectedPathDetail>,
}
impl Operation<'_> {
    fn initial(&self) -> Outcome {
        let node = self.node;
        let path = Path::new(&node.path);
        let before_agg = if node.member_paths.is_empty()
            && path.exists()
            && node.disk_bytes == 0
            && self.req.action != GovernanceAction::NtfsLzxCompress
        {
            scan_tree_aggregate(path)
        } else {
            TreeAggregate {
                logical_bytes: node.logical_bytes,
                disk_bytes: node.disk_bytes,
                ..Default::default()
            }
        };
        Outcome {
            after_logical: before_agg.logical_bytes,
            after_disk: before_agg.disk_bytes,
            before_agg,
            status: if self.dry_run { "dry_run" } else { "success" }.into(),
            message: String::new(),
            quarantine_path: None,
            relocate_target: None,
            removed_storage: None,
            affected_paths: Vec::new(),
        }
    }

    fn finish(&self, out: Outcome) -> DiffItem {
        let mut item = build_diff_item(
            self.node,
            self.req.action,
            out.status,
            out.before_agg.logical_bytes,
            out.before_agg.disk_bytes,
            out.after_logical,
            out.after_disk,
            self.t0.elapsed().as_secs_f64(),
            out.message,
            out.quarantine_path,
            out.relocate_target,
            out.affected_paths,
        );
        if let Some(bytes) = out.removed_storage {
            item.saved_disk_bytes = bytes as i64;
        }
        item
    }

    pub(super) fn safe_quarantine(&self) -> DiffItem {
        let node = self.node;
        let path = Path::new(&node.path);
        let req = self.req;
        let dry_run = self.dry_run;
        let mut out = self.initial();
        match run_safe_quarantine(
            &self.executor.config,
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
                out.status = "failed".into();
                out.message = e.clone();
                out.affected_paths.push(AffectedPathDetail {
                    path: node.path.clone(),
                    outcome: "failed".into(),
                    bytes: out.before_agg.disk_bytes,
                    target_path: req.destination.clone(),
                    note: e,
                });
            }
        }
        self.finish(out)
    }

    pub(super) fn relocate_junction(&self) -> DiffItem {
        let node = self.node;
        let path = Path::new(&node.path);
        let req = self.req;
        let dry_run = self.dry_run;
        let mut out = self.initial();
        let Some(dest) = req.destination.as_deref().filter(|s| !s.trim().is_empty()) else {
            out.status = "failed".into();
            out.message = "跨盘迁移 + Junction 必须指定目标目录路径".into();
            out.affected_paths.push(AffectedPathDetail {
                path: node.path.clone(),
                outcome: "failed".into(),
                bytes: out.before_agg.disk_bytes,
                target_path: None,
                note: out.message.clone(),
            });
            return self.finish(out);
        };
        match run_relocate_junction(
            &self.executor.config,
            &node.provider_id,
            path,
            dest,
            dry_run,
            true,
        ) {
            Ok(rep) => {
                if let Some(mut first) = rep.items.into_iter().next() {
                    first.item_name = node.name.clone();
                    first.ring = node.ring.code().into();
                    return first;
                }
                out.relocate_target = Some(dest.to_string());
            }
            Err(e) => {
                out.status = "failed".into();
                out.message = e.clone();
                out.affected_paths.push(AffectedPathDetail {
                    path: node.path.clone(),
                    outcome: "failed".into(),
                    bytes: out.before_agg.disk_bytes,
                    target_path: Some(dest.to_string()),
                    note: e,
                });
            }
        }
        self.finish(out)
    }

    pub(super) fn hardlink_dedup(&self) -> DiffItem {
        let node = self.node;
        let dry_run = self.dry_run;
        let mut out = self.initial();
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
                out.after_disk = out.before_agg.disk_bytes.saturating_sub(res.saved_bytes);
                out.after_logical = out.before_agg.logical_bytes;
                out.affected_paths.push(AffectedPathDetail {
                    path: res.primary_path.clone(),
                    outcome: "kept".into(),
                    bytes: primary_len,
                    target_path: None,
                    note: "主物理文件（保留原副本）".into(),
                });
                for dp in &res.deduplicated_paths {
                    out.affected_paths.push(AffectedPathDetail {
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
                    out.affected_paths.push(AffectedPathDetail {
                        path: sp.clone(),
                        outcome: "skipped".into(),
                        bytes: 0,
                        target_path: None,
                        note: reason.clone(),
                    });
                }
                if !res.skipped_paths.is_empty() {
                    out.status = if res.deduplicated_paths.is_empty() {
                        "skipped"
                    } else {
                        "partial"
                    }
                    .into();
                }
                out.removed_storage = Some(res.saved_bytes);
                out.message = format!(
                    "{}合并 {} 个副本，{}释放 {}，跳过 {} 项",
                    if dry_run { "演练：" } else { "" },
                    res.deduplicated_paths.len(),
                    if dry_run { "预计" } else { "估计净" },
                    format_bytes(res.saved_bytes),
                    res.skipped_paths.len()
                );
            }
            Err(e) => {
                out.status = "failed".into();
                out.message = e.clone();
                out.affected_paths.push(AffectedPathDetail {
                    path: node.path.clone(),
                    outcome: "failed".into(),
                    bytes: out.before_agg.disk_bytes,
                    target_path: None,
                    note: e,
                });
            }
        }
        self.finish(out)
    }

    pub(super) fn ntfs_compress(&self) -> DiffItem {
        let node = self.node;
        let path = Path::new(&node.path);
        let dry_run = self.dry_run;
        let mut out = self.initial();
        match run_ntfs_compress(
            &self.executor.config,
            &node.provider_id,
            path,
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
                out.status = "failed".into();
                out.message = e.clone();
                out.affected_paths.push(AffectedPathDetail {
                    path: node.path.clone(),
                    outcome: "failed".into(),
                    bytes: out.before_agg.disk_bytes,
                    target_path: None,
                    note: e,
                });
            }
        }
        self.finish(out)
    }

    pub(super) fn ntfs_lzx_compress(&self) -> DiffItem {
        let node = self.node;
        let path = Path::new(&node.path);
        let dry_run = self.dry_run;
        let mut out = self.initial();
        let cold_age_hours = if !node.member_paths.is_empty() || path.is_file() {
            0
        } else if node.min_age_hours > 0 {
            node.min_age_hours
        } else {
            168
        };
        match execute_ntfs_lzx_compress(path, &node.member_paths, cold_age_hours, true, dry_run) {
            Ok(res) => {
                out.before_agg.logical_bytes = res.before_logical_bytes;
                out.before_agg.disk_bytes = res.before_disk_bytes;
                out.after_logical = res.after_logical_bytes;
                out.after_disk = res.after_disk_bytes;
                if !dry_run
                    && res.failed_batches > 0
                    && res.saved_bytes == 0
                    && res.lzx_compressed_files + res.lzx_upgraded_from_lznt1_files > 0
                {
                    out.status = "failed".into();
                }
                out.message = res.message.clone();
                out.affected_paths.push(AffectedPathDetail {
                    path: node.path.clone(),
                    outcome: if dry_run {
                        "dry_run"
                    } else if out.status == "failed" {
                        "failed"
                    } else {
                        "updated"
                    }
                    .into(),
                    bytes: res.saved_bytes.max(res.before_disk_bytes),
                    target_path: None,
                    note: res.message,
                });
            }
            Err(e) => {
                out.status = "failed".into();
                out.message = e.clone();
                out.affected_paths.push(AffectedPathDetail {
                    path: node.path.clone(),
                    outcome: "failed".into(),
                    bytes: out.before_agg.disk_bytes,
                    target_path: None,
                    note: e,
                });
            }
        }
        self.finish(out)
    }

    pub(super) fn sqlite_vacuum(&self) -> DiffItem {
        let node = self.node;
        let path = Path::new(&node.path);
        let dry_run = self.dry_run;
        let mut out = self.initial();
        match run_sqlite_vacuum(
            &self.executor.config,
            &node.provider_id,
            path,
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
                out.status = "failed".into();
                out.message = e.clone();
                out.affected_paths.push(AffectedPathDetail {
                    path: node.path.clone(),
                    outcome: "failed".into(),
                    bytes: out.before_agg.disk_bytes,
                    target_path: None,
                    note: e,
                });
            }
        }
        self.finish(out)
    }

    pub(super) fn cursor_kv_prune_rebuild(&self) -> DiffItem {
        let node = self.node;
        let path = Path::new(&node.path);
        let req = self.req;
        let dry_run = self.dry_run;
        let op_id = self.op_id;
        let mut out = self.initial();
        let backup_dir_opt = req
            .destination
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        match prune_and_rebuild_cursor_state_db(
            path,
            backup_dir_opt.as_deref(),
            Some(&self.executor.audit),
            op_id,
            self.executor.guardian_cfg.trash_retention_hours,
            dry_run,
        ) {
            Ok(res) => {
                out.before_agg.disk_bytes = res.before_bytes;
                out.before_agg.logical_bytes = res.before_bytes;
                out.after_disk = res.after_bytes;
                out.after_logical = res.after_bytes;
                out.quarantine_path = res.backup_path.clone();
                out.message = res.message.clone();
                out.affected_paths.push(AffectedPathDetail {
                    path: res.db_path,
                    outcome: if dry_run { "dry_run" } else { "updated" }.into(),
                    bytes: res.saved_bytes,
                    target_path: res.backup_path,
                    note: res.message,
                });
            }
            Err(e) => {
                out.status = "failed".into();
                out.message = e.clone();
                out.affected_paths.push(AffectedPathDetail {
                    path: node.path.clone(),
                    outcome: "failed".into(),
                    bytes: out.before_agg.disk_bytes,
                    target_path: req.destination.clone(),
                    note: e,
                });
            }
        }
        self.finish(out)
    }

    pub(super) fn vhdx_compact_elevated(&self) -> DiffItem {
        let node = self.node;
        let path = Path::new(&node.path);
        let dry_run = self.dry_run;
        let mut out = self.initial();
        match request_elevated_vhdx_compact(path, dry_run) {
            Ok(res) => {
                if !res.success {
                    out.status = "failed".into();
                }
                out.after_disk = res.after_bytes;
                out.after_logical = res.after_bytes;
                out.message = res.message.clone();
                out.affected_paths.push(AffectedPathDetail {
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
                out.status = "failed".into();
                out.message = e.clone();
                out.affected_paths.push(AffectedPathDetail {
                    path: node.path.clone(),
                    outcome: "failed".into(),
                    bytes: out.before_agg.disk_bytes,
                    target_path: None,
                    note: e,
                });
            }
        }
        self.finish(out)
    }

    pub(super) fn git_worktree_prune(&self) -> DiffItem {
        let node = self.node;
        let path = Path::new(&node.path);
        let dry_run = self.dry_run;
        let mut out = self.initial();
        let repo = node
            .metadata
            .get("main_repo")
            .map(PathBuf::from)
            .unwrap_or_else(|| path.to_path_buf());
        if dry_run {
            out.message = format!("演练模式：将在 {} 执行 git worktree prune", repo.display());
        } else if run_git_silent(&repo, &["worktree", "prune"]).is_some() {
            out.message = format!(
                "已在 {} 执行 git worktree prune 清理失联工作树元数据",
                repo.display()
            );
        } else {
            out.status = "failed".into();
            out.message = format!("在 {} 执行 git worktree prune 失败", repo.display());
        }
        out.affected_paths.push(AffectedPathDetail {
            path: repo.to_string_lossy().into_owned(),
            outcome: if dry_run {
                "dry_run"
            } else if out.status == "failed" {
                "failed"
            } else {
                "updated"
            }
            .into(),
            bytes: out.before_agg.disk_bytes,
            target_path: None,
            note: out.message.clone(),
        });
        self.finish(out)
    }

    pub(super) fn manual_only(&self) -> DiffItem {
        let node = self.node;
        let mut out = self.initial();
        out.status = "skipped".into();
        out.message = node
            .metadata
            .get("mcp_skip_reason")
            .cloned()
            .unwrap_or_else(|| "该条目属于保护资产或需人工评估，未执行自动清理".into());
        out.affected_paths.push(AffectedPathDetail {
            path: node.path.clone(),
            outcome: "skipped".into(),
            bytes: out.before_agg.disk_bytes,
            target_path: None,
            note: out.message.clone(),
        });
        self.finish(out)
    }
}
