pub mod cursor_db_prune;
pub mod dedup_hardlink;
pub mod fast_purge;
pub mod inplace;
pub(crate) mod lease_policy;
pub mod lzx_compress;
pub mod quarantine_junction;
mod retain_execution;
mod maintenance;
mod purge_execution;
pub mod retain_trimmer;
pub mod same_vol_trash;
mod stage_execution;
pub mod vhdx_compact;

use crate::config::DiskWardenConfig;
use crate::foundation::audit_store::AuditStore;
use crate::foundation::executor::fast_purge::{fast_purge_path, plan_kept_paths};
use crate::foundation::guard::SafetyGuard;
use crate::foundation::history_index::history_upsert_from_node;
use crate::foundation::platform_fs::{format_bytes, is_reparse_point};
use crate::foundation::scanner::scan_tree_aggregate;
use crate::foundation::types::{
    GovernanceAction, GovernanceNode, GuardianConfig,
};
use crate::models::{AffectedPathDetail, DiffItem, DiffReport};
use chrono::Utc;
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
            let mut item = self.execute_one(req, guard, &op_id, idx, dry_run, audit_ctx.source == "mcp");
            item.node_id = Some(req.node.id.clone());
            items.push(item);
        }

        // A hard-linked file can be selected by two separate purge requests in
        // one batch.  Estimating each request in isolation reports zero for
        // both links even though removing the second one releases the shared
        // allocation.  Recompute the fast-purge estimates over the complete
        // batch so preview and execution use the same file-identity union.
        if dry_run {
            let mut selected = Vec::<PathBuf>::new();
            for item in &mut items {
                if item.strategy != GovernanceAction::FastPurge.as_str() {
                    continue;
                }
                let paths: Vec<PathBuf> = item
                    .affected_paths
                    .iter()
                    .filter(|p| p.outcome == "dry_run")
                    .map(|p| PathBuf::from(&p.path))
                    .collect();
                if paths.is_empty() {
                    continue;
                }
                let before = dedup_hardlink::predicted_release(&selected);
                selected.extend(paths);
                let after = dedup_hardlink::predicted_release(&selected);
                let incremental = after.saturating_sub(before);
                item.estimated_reclaim_bytes = Some(incremental);
            }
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
            source: audit_ctx.source,
            trigger_reason: audit_ctx.trigger_reason,
            title: audit_ctx.title,
            summary: audit_ctx.summary.unwrap_or_default(),
            guardian_run_id: audit_ctx.guardian_run_id,
            related_operation_id: audit_ctx.related_operation_id,
            ..Default::default()
        };
        report.account_space();
        if report.summary.is_empty() {
            report.summary = report.effective_summary();
        }
        let rules_for_history = if !dry_run {
            let r = self.config.load_rules();
            // 先于本次落库完成存量旧审计记录的一次性幂等回填，防止本次操作被回填重复计数
            self.audit.ensure_history_backfilled(&r);
            Some(r)
        } else {
            None
        };
        if audit_ctx.save_to_audit {
            if let Err(e) = self.audit.save_diff_report(&report) {
                report.audit_error = Some(e.to_string());
                report.summary.push_str(&format!(" · 审计写入失败：{e}，请核对已执行项"));
            }
        }
        // 自动记录本次真实清理成功的目录/规则到历史热点表，供下次优先按历史目录腾空间（免全盘扫）
        if let Some(rules) = rules_for_history {
            for (req, item) in requests.iter().zip(report.items.iter()) {
                if item.status == "success" {
                    if let Some(up) =
                        history_upsert_from_node(&req.node, req.action, &rules, item.saved_disk_bytes)
                    {
                        let _ = self.audit.record_cleaned_history_target(&up);
                    }
                }
            }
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
        mcp: bool,
    ) -> DiffItem {
        let t0 = Instant::now();
        let action = req.action;
        let mut leased_node;
        let mut node = &req.node;
        let mut copies;
        // 旧同盘分组的成员含主件。预检和执行共用过滤，空组不得回退成处理主路径。
        if node.provider_id == "model_dedup"
            && matches!(action, GovernanceAction::SameVolumeTrash | GovernanceAction::FastPurge)
        {
            use crate::foundation::platform_fs::storage_path_key;
            let primary = Path::new(&node.path);
            if !primary.is_file() || is_reparse_point(primary) {
                return unchanged(node, action, "skipped", "主件不可用，已保留全部副本，请重新扫描".into());
            }
            let mut seen = std::collections::HashSet::from([storage_path_key(primary)]);
            copies = node.clone();
            copies.member_paths.retain(|m| seen.insert(storage_path_key(Path::new(m))));
            if copies.member_paths.is_empty() {
                return unchanged(node, action, "skipped", "只有主件，无可处理的副本".into());
            }
            node = &copies;
        }
        let mut completed = false;
        if matches!(action, GovernanceAction::FastPurge | GovernanceAction::SameVolumeTrash
            | GovernanceAction::RetainLatestN | GovernanceAction::SafeQuarantine) {
            let (extra, finish) = match lease_policy::validate(node,mcp) {
                Ok(v) => v,
                Err(e) => return unchanged(node, action, "skipped", e),
            };
            completed = finish;
            if !extra.is_empty() {
                leased_node=node.clone();
                for g in extra {
                    if !leased_node.keep_file_globs.contains(&g) { leased_node.keep_file_globs.push(g); }
                }
                node=&leased_node;
            }
            if action == GovernanceAction::SafeQuarantine {
                let root = Path::new(&node.path);
                match plan_kept_paths(root, &node.keep_file_globs) {
                    Ok(paths) if paths.len() == 1 && paths[0] == root => {}
                    Ok(_) => return unchanged(node, action, "skipped", "目录中有受保护项，不允许整目录隔离".into()),
                    Err(e) => return unchanged(node, action, "skipped", e),
                }
            }
        }

        // Permanent protected globs apply to every descendant. The shallow
        // node check is insufficient when a destructive operation removes an
        // entire directory in one call.
        if matches!(
            action,
            GovernanceAction::FastPurge
                | GovernanceAction::SameVolumeTrash
                | GovernanceAction::RetainLatestN
                | GovernanceAction::SafeQuarantine
        ) {
            if let Some(g) = guard {
                let roots: Vec<&Path> = if node.member_paths.is_empty() {
                    vec![Path::new(&node.path)]
                } else {
                    node.member_paths.iter().map(Path::new).collect()
                };
                for root in roots {
                    if let Some(reason) = g.whitelist.match_tree(root) {
                        return unchanged(
                            node,
                            action,
                            "skipped",
                            format!("永久保护白名单阻断了递归清理: {reason}"),
                        );
                    }
                }
            }
        }
        // 执行前再次实时风控校验（涵盖宿主进程、所属工程活跃进程、命令行/句柄/内核共享锁、白名单与租约，绝不允许绕过活锁）
        if !dry_run
            && matches!(
                action,
                GovernanceAction::FastPurge
                    | GovernanceAction::SameVolumeTrash
                    | GovernanceAction::SafeQuarantine
                    | GovernanceAction::RetainLatestN
                    | GovernanceAction::GitWorktreePrune
                    | GovernanceAction::CursorKvPruneRebuild
                    | GovernanceAction::NtfsLzxCompress
            )
        {
            if let Some(g) = guard {
                let mut pre_evs = g.inspect_node_context_blockers(node);
                if node.member_paths.is_empty()
                    && !matches!(
                        action,
                        GovernanceAction::RetainLatestN | GovernanceAction::GitWorktreePrune
                    )
                {
                    pre_evs.extend(g.inspect_node_live(node));
                }
                if let Some(blk) = pre_evs.iter().find(|e| e.is_hard_blocker &&
                    !(completed && e.kind==crate::foundation::types::LockKind::ActiveLease)) {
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

        if dry_run && matches!(action, GovernanceAction::FastPurge | GovernanceAction::SameVolumeTrash) {
            return stage_execution::preview(node, action, t0);
        }
        let op = maintenance::Operation {executor:self, req, node, op_id, dry_run, t0};
        match action {
            GovernanceAction::FastPurge => purge_execution::execute(node, guard, t0),
            GovernanceAction::SameVolumeTrash => stage_execution::execute(self, node, guard, op_id, idx, t0),
            GovernanceAction::RetainLatestN => retain_execution::execute(node, guard, dry_run, t0),
            GovernanceAction::SafeQuarantine => op.safe_quarantine(),
            GovernanceAction::RelocateJunction => op.relocate_junction(),
            GovernanceAction::HardlinkDedup => op.hardlink_dedup(),
            GovernanceAction::NtfsCompress => op.ntfs_compress(),
            GovernanceAction::NtfsLzxCompress => op.ntfs_lzx_compress(),
            GovernanceAction::SqliteVacuum => op.sqlite_vacuum(),
            GovernanceAction::CursorKvPruneRebuild => op.cursor_kv_prune_rebuild(),
            GovernanceAction::VhdxCompactElevated => op.vhdx_compact_elevated(),
            GovernanceAction::GitWorktreePrune => op.git_worktree_prune(),
            GovernanceAction::ManualOnly => op.manual_only(),
        }
    }
}

fn unchanged(node:&GovernanceNode, action:GovernanceAction, outcome:&str, message:String) -> DiffItem {
    build_diff_item(node,action,outcome.into(),node.logical_bytes,node.disk_bytes,node.logical_bytes,
        node.disk_bytes,0.0,message.clone(),None,None,vec![AffectedPathDetail{
            path:node.path.clone(),outcome:outcome.into(),note:message,..Default::default()
        }])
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
        ..Default::default()
    }
}
