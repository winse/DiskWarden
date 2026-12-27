//! Execute the same per-entry retention plan for previews and cleanup.
use super::retain_trimmer::{decode_retain_entry_globs, plan_retain_latest_n_with_globs};
use super::{build_diff_item, fast_purge_path, format_bytes, scan_tree_aggregate, unchanged};
use crate::foundation::guard::{parse_hint_processes, SafetyGuard};
use crate::foundation::types::{GovernanceAction, GovernanceNode, RestoreCostTier};
use crate::models::{AffectedPathDetail, DiffItem};
use std::path::Path;
use std::time::Instant;

pub(super) fn execute(
    node: &GovernanceNode,
    guard: Option<&SafetyGuard>,
    dry_run: bool,
    t0: Instant,
) -> DiffItem {
    let path = Path::new(&node.path);
    let action = GovernanceAction::RetainLatestN;
    let mut status = if dry_run { "dry_run" } else { "success" }.to_string();
    let mut affected_paths = Vec::new();
    let (after_logical, after_disk, message);
    let keep_n = node.retain_keep_n.unwrap_or(1);
    let entry_globs = decode_retain_entry_globs(node);
    let strict_l0 =
        node.initial_tier == RestoreCostTier::L0 || node.effective_tier == RestoreCostTier::L0;
    let hints = if strict_l0 {
        parse_hint_processes(node)
    } else {
        Vec::new()
    };
    let plan = plan_retain_latest_n_with_globs(
        path,
        keep_n,
        node.retain_hash_dirs_only,
        &entry_globs,
        &node.keep_file_globs,
        node.min_age_hours,
        guard,
        true,
        &hints,
    );
    if let Some(error) = plan.error {
        return unchanged(node, action, "failed", error);
    }
    let plan_logical_total: u64 = plan
        .kept
        .iter()
        .chain(plan.evictable.iter())
        .map(|c| c.agg.logical_bytes)
        .sum();

    let mut removed = 0usize;
    let mut freed = 0u64;
    let mut failed_rem_disk = 0u64;
    let mut failed_rem_logical = 0u64;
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
            freed += st.bytes_removed;
            if st.errors.is_empty() {
                removed += 1;
                affected_paths.push(AffectedPathDetail {
                    path: cand.path.to_string_lossy().into_owned(),
                    outcome: "deleted".into(),
                    bytes: st.bytes_removed,
                    target_path: None,
                    note: format!(
                        "已裁剪旧条目（{} 文件 / {} 目录）",
                        st.files_removed, st.dirs_removed
                    ),
                });
            } else {
                let rem_cand = if cand.path.exists() {
                    scan_tree_aggregate(&cand.path)
                } else {
                    Default::default()
                };
                failed_rem_disk += rem_cand.disk_bytes;
                failed_rem_logical += rem_cand.logical_bytes;
                let err_s = st
                    .errors
                    .iter()
                    .take(2)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ");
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
        after_disk = plan.total_disk_bytes.saturating_sub(freed);
        after_logical = plan_logical_total.saturating_sub(freed);
        message = format!(
            "演练模式：保留最新 {keep_n} 项，将裁剪 {removed} 个旧条目（预计释放 {}）",
            format_bytes(freed)
        );
    } else {
        // 直接由 plan.kept + 失败残留计算剩余体积，免去删后再扫整棵目录树
        let kept_disk: u64 = plan.kept.iter().map(|k| k.agg.disk_bytes).sum();
        let kept_logical: u64 = plan.kept.iter().map(|k| k.agg.logical_bytes).sum();
        after_disk = kept_disk.saturating_add(failed_rem_disk);
        after_logical = kept_logical.saturating_add(failed_rem_logical);

        if !errs.is_empty() {
            status = if removed == 0 && freed == 0 {
                "failed"
            } else {
                "partial"
            }
            .into();
            message = errs.into_iter().take(2).collect::<Vec<_>>().join("; ");
        } else {
            if removed == 0 {
                status = "skipped".into();
            }
            message = format!(
                "保留最新 {keep_n} 项，已裁剪 {removed} 个历史条目（释放 {}），保留 {} 项",
                format_bytes(freed),
                plan.kept.len()
            );
        }
    }
    let mut item = build_diff_item(
        node,
        action,
        status,
        plan_logical_total,
        plan.total_disk_bytes,
        after_logical,
        after_disk,
        t0.elapsed().as_secs_f64(),
        message,
        None,
        None,
        affected_paths,
    );
    if !dry_run {
        item.saved_disk_bytes = freed as i64;
    }
    item
}
