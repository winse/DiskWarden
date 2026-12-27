//! Preview and stage exactly the same eligible paths, including individually protected members.
use super::{
    build_diff_item, dedup_hardlink::predicted_release, fast_purge::keep_plan,
    same_vol_trash::stage_for_execution, scan_tree_aggregate, snapshot_direct_children, unchanged,
    AffectedPathDetail, CleanupExecutor, DiffItem, GovernanceAction, GovernanceNode, SafetyGuard,
};
use crate::foundation::platform_fs::format_bytes;
use std::path::Path;
use std::time::Instant;

/// Aggregated custom rules own their relative keep patterns. A model group, on
/// the other hand, has a file as its primary path and unrelated sibling paths.
pub(super) fn selection_base<'a>(node: &'a GovernanceNode, member: &'a Path) -> &'a Path {
    let base = Path::new(&node.path);
    if !node.keep_file_globs.is_empty() && member.starts_with(base) {
        base
    } else {
        member
    }
}

fn roots(node: &GovernanceNode) -> Vec<&Path> {
    if node.member_paths.is_empty() {
        vec![Path::new(&node.path)]
    } else {
        node.member_paths.iter().map(Path::new).collect()
    }
}

pub(super) fn preview(node: &GovernanceNode, action: GovernanceAction, t0: Instant) -> DiffItem {
    let mut paths = Vec::new();
    let mut total = 0u64;
    let mut selected = 0u64;
    let mut removable = Vec::new();
    for root in roots(node) {
        let targets =
            match keep_plan::select(selection_base(node, root), root, &node.keep_file_globs) {
                Ok(p) => p.removable,
                Err(e) => return unchanged(node, action, "failed", e),
            };
        let size = scan_tree_aggregate(root).disk_bytes;
        total = total.saturating_add(size);
        for target in targets {
            let bytes = if target == root {
                size
            } else {
                scan_tree_aggregate(&target).disk_bytes
            };
            selected = selected.saturating_add(bytes);
            let entries = if action == GovernanceAction::FastPurge
                && node.clear_children_only
                && target == root
                && root.is_dir()
            {
                snapshot_direct_children(root, 200)
            } else {
                vec![(target.clone(), bytes)]
            };
            for (path, bytes) in entries {
                paths.push(AffectedPathDetail {
                    path: path.display().to_string(),
                    outcome: "dry_run".into(),
                    bytes,
                    target_path: None,
                    note: format!("演练：{}", action.label()),
                });
            }
            removable.push(target);
        }
    }
    let left = total.saturating_sub(selected);
    let mut item = build_diff_item(
        node,
        action,
        "dry_run".into(),
        total,
        total,
        left,
        left,
        t0.elapsed().as_secs_f64(),
        format!(
            "演练：将处理 {}，保留 {}",
            format_bytes(selected),
            format_bytes(left)
        ),
        None,
        None,
        paths,
    );
    item.estimated_reclaim_bytes = Some(if action == GovernanceAction::FastPurge {
        predicted_release(&removable)
    } else {
        0
    });
    item
}

pub(super) fn execute(
    executor: &CleanupExecutor,
    node: &GovernanceNode,
    guard: Option<&SafetyGuard>,
    op: &str,
    index: usize,
    t0: Instant,
) -> DiffItem {
    let hours = executor.guardian_cfg.trash_retention_hours;
    let mut paths = Vec::new();
    let mut first_dest = None;
    let mut before = 0u64;
    let mut after = 0u64;
    let mut moved = 0;
    let mut skipped = 0;
    let mut errors = Vec::new();
    for (sub, root) in roots(node).into_iter().enumerate() {
        let batch = !node.member_paths.is_empty();
        let lock = guard.filter(|_| batch).and_then(|g| {
            g.inspect_member_live(root, node)
                .into_iter()
                .find(|e| e.is_hard_blocker)
        });
        let mut outcome = "failed";
        let note;
        let mut record = None;
        if let Some(blocker) = lock {
            skipped += 1;
            outcome = "skipped";
            note = format!("风控阻断：{} ({})", blocker.summary, blocker.detail);
        } else {
            let slot = if batch { index * 100 + sub } else { index };
            match stage_for_execution(
                root,
                op,
                slot,
                node.ring.code(),
                hours,
                &node.keep_file_globs,
                &executor.audit,
                Some(selection_base(node, root)),
            ) {
                Ok(done) => {
                    moved += 1;
                    let rec = done.record;
                    first_dest.get_or_insert_with(|| rec.trash_path.clone());
                    if let Some(error) = done.commit_error {
                        outcome = "staged_pending";
                        note = format!("已移动，最终登记待核对，请勿重试。{error}");
                        errors.push(note.clone());
                    } else {
                        outcome = "trashed";
                        note = format!("暂存 ID: {} · 保留 {}h", rec.id, hours);
                    }
                    record = Some(rec);
                }
                Err(e) if e == super::same_vol_trash::ALL_PROTECTED => {
                    outcome = "kept";
                    note = e;
                }
                Err(e) => {
                    if e.starts_with("needs_recovery:") {
                        outcome = "needs_recovery";
                    }
                    note = e;
                    errors.push(note.clone());
                }
            }
        }
        let remaining = if root.exists() {
            scan_tree_aggregate(root).disk_bytes
        } else {
            0
        };
        let bytes = record.as_ref().map_or(remaining, |r| r.disk_bytes);
        after = after.saturating_add(remaining);
        before = before
            .saturating_add(remaining)
            .saturating_add(record.as_ref().map_or(0, |r| r.disk_bytes));
        paths.push(AffectedPathDetail {
            path: root.display().to_string(),
            outcome: outcome.into(),
            bytes,
            target_path: record.map(|r| r.trash_path),
            note,
        });
        if remaining > 0 && matches!(outcome, "trashed" | "staged_pending") {
            paths.push(AffectedPathDetail {
                path: root.display().to_string(),
                outcome: "kept".into(),
                bytes: remaining,
                target_path: None,
                note: "已原地保留受保护的文件".into(),
            });
        }
    }
    let status = match (moved, errors.is_empty(), skipped) {
        (0, true, _) => "skipped",
        (0, false, _) => "failed",
        (_, true, 0) => "success",
        _ => "partial",
    };
    let message = if let Some(error) = errors.first() {
        format!("已移动 {moved} 项，{} 项异常：{error}", errors.len())
    } else if moved == 0 {
        "全部受保护或被占用，未移动".into()
    } else {
        format!("已同盘暂存 {moved} 项（保留期 {hours}h，不立即释放空间），风控跳过 {skipped} 项")
    };
    build_diff_item(
        node,
        GovernanceAction::SameVolumeTrash,
        status.into(),
        before,
        before,
        after,
        after,
        t0.elapsed().as_secs_f64(),
        message,
        first_dest,
        None,
        paths,
    )
}
