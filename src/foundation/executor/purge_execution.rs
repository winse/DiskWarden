//! Physical deletion is separate from selection, staging, and other maintenance actions.
use super::{
    build_diff_item, fast_purge, fast_purge_path, format_bytes, is_reparse_point,
    scan_tree_aggregate, snapshot_direct_children, stage_execution, AffectedPathDetail, DiffItem,
    GovernanceAction, GovernanceNode, SafetyGuard,
};
use rayon::prelude::*;
use std::{
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

pub(super) fn execute(node: &GovernanceNode, guard: Option<&SafetyGuard>, t0: Instant) -> DiffItem {
    let path = Path::new(&node.path);
    let mut before_agg = crate::foundation::scanner::TreeAggregate {
        logical_bytes: node.logical_bytes,
        disk_bytes: node.disk_bytes,
        ..Default::default()
    };
    let removed_storage;
    let mut status = "success".to_owned();
    let message: String;
    let after_logical;
    let after_disk;
    let mut affected_paths = Vec::new();
    if !node.member_paths.is_empty() {
        let paths: Vec<PathBuf> = node.member_paths.iter().map(PathBuf::from).collect();
        let per_item: Vec<(
            u64,
            u64,
            u64,
            u64,
            u64,
            u64,
            bool,
            Vec<String>,
            AffectedPathDetail,
        )> = paths
            .par_iter()
            .map(|mp| {
                // 批量成员执行前逐项实时复核运行中进程/句柄锁，杜绝 TOCTOU 竞态误删
                if let Some(g) = guard {
                    let evs = g.inspect_member_live(mp, node);
                    if let Some(blk) = evs.iter().find(|e| e.is_hard_blocker) {
                        let agg_b = if mp.exists() || fs::symlink_metadata(mp).is_ok() {
                            scan_tree_aggregate(mp)
                        } else {
                            Default::default()
                        };
                        let note = format!("风控阻断已跳过: {} ({})", blk.summary, blk.detail);
                        let detail = AffectedPathDetail {
                            path: mp.to_string_lossy().into_owned(),
                            outcome: "skipped".into(),
                            bytes: agg_b.disk_bytes,
                            target_path: None,
                            note,
                        };
                        return (
                            agg_b.logical_bytes,
                            agg_b.disk_bytes,
                            agg_b.logical_bytes,
                            agg_b.disk_bytes,
                            0,
                            0,
                            true,
                            Vec::new(),
                            detail,
                        );
                    }
                }
                // 单遍删除并顺带统计 bytes_removed（彻底免去删前先 scan_tree_aggregate 遍历一遍磁盘）
                let st = fast_purge::purge_member(
                    stage_execution::selection_base(node, mp),
                    mp,
                    false,
                    &node.keep_file_globs,
                );
                let still_exists = mp.exists();
                let agg_a = if still_exists {
                    scan_tree_aggregate(mp)
                } else {
                    Default::default()
                };
                let before_disk_item = st.bytes_removed.saturating_add(agg_a.disk_bytes);
                let before_log_item = st.bytes_removed.saturating_add(agg_a.logical_bytes);
                let (outcome, note) = if st.errors.is_empty() && !still_exists {
                    (
                        "deleted".to_string(),
                        format!(
                            "已删除（{} 文件 / {} 目录）",
                            st.files_removed, st.dirs_removed
                        ),
                    )
                } else if st.errors.is_empty() && st.kept_items > 0 {
                    (
                        if st.files_removed + st.dirs_removed > 0 {
                            "deleted"
                        } else {
                            "kept"
                        }
                        .to_string(),
                        format!("保留 {} 个交付物", st.kept_items),
                    )
                } else if st.bytes_removed > 0 || st.files_removed > 0 {
                    (
                        "deleted".to_string(),
                        format!(
                            "已部分删除（{} 文件 / {} 目录，残留 {}：{}）",
                            st.files_removed,
                            st.dirs_removed,
                            format_bytes(agg_a.disk_bytes),
                            st.errors
                                .iter()
                                .take(2)
                                .cloned()
                                .collect::<Vec<_>>()
                                .join("; ")
                        ),
                    )
                } else if !st.errors.is_empty() {
                    (
                        "failed".to_string(),
                        format!(
                            "删除失败: {}",
                            st.errors
                                .iter()
                                .take(2)
                                .cloned()
                                .collect::<Vec<_>>()
                                .join("; ")
                        ),
                    )
                } else {
                    ("deleted".to_string(), "路径已不存在或已清理".to_string())
                };
                let detail = AffectedPathDetail {
                    path: mp.to_string_lossy().into_owned(),
                    outcome: outcome.clone(),
                    bytes: if outcome == "deleted" {
                        st.bytes_removed
                    } else {
                        before_disk_item
                    },
                    target_path: None,
                    note,
                };
                (
                    before_log_item,
                    before_disk_item,
                    agg_a.logical_bytes,
                    agg_a.disk_bytes,
                    st.files_removed,
                    st.dirs_removed,
                    false,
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
        let mut skipped_locked = 0usize;
        let mut all_errors: Vec<String> = Vec::new();
        for (bl, bd, al, ad, fr, dr, was_skipped, errs, detail) in per_item {
            tot_b_log += bl;
            tot_b_disk += bd;
            tot_a_log += al;
            tot_a_disk += ad;
            files_removed += fr;
            dirs_removed += dr;
            if was_skipped {
                skipped_locked += 1;
            }
            all_errors.extend(errs);
            affected_paths.push(detail);
        }
        if tot_b_disk > 0 || tot_b_log > 0 {
            before_agg.logical_bytes = tot_b_log;
            before_agg.disk_bytes = tot_b_disk;
        }
        after_logical = tot_a_log;
        after_disk = tot_a_disk;
        removed_storage = tot_b_disk.saturating_sub(tot_a_disk);
        if skipped_locked == paths.len() && skipped_locked > 0 {
            status = "skipped".into();
            message = format!("批次全部 {skipped_locked} 项均命中实时风控锁，已安全跳过");
        } else if !all_errors.is_empty() {
            status = if files_removed + dirs_removed > 0 {
                "partial"
            } else {
                "failed"
            }
            .into();
            message = format!(
                "批量删除 {} 文件 / {} 目录（风控跳过 {} 项，部分异常: {}）",
                files_removed,
                dirs_removed,
                skipped_locked,
                all_errors
                    .into_iter()
                    .take(2)
                    .collect::<Vec<_>>()
                    .join("; ")
            );
        } else if files_removed + dirs_removed == 0 {
            status = "skipped".into();
            message = "没有可删除的成员".into();
        } else if skipped_locked > 0 {
            status = "partial".into();
            message = format!(
                "已批量极速直删 {} 项（{} 文件 / {} 目录），另有 {skipped_locked} 项因运行中引用已自动跳过",
                paths.len().saturating_sub(skipped_locked),
                files_removed,
                dirs_removed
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
        let pre_children =
            if (node.clear_children_only || !node.keep_file_globs.is_empty()) && path.is_dir() {
                snapshot_direct_children(path, 200)
            } else {
                Vec::new()
            };
        let st = fast_purge_path(path, node.clear_children_only, &node.keep_file_globs);
        removed_storage = st.bytes_removed;
        let after_agg = if path.exists() {
            if node.clear_children_only && st.errors.is_empty() && st.kept_items == 0 {
                Default::default()
            } else {
                scan_tree_aggregate(path)
            }
        } else {
            Default::default()
        };
        after_logical = after_agg.logical_bytes;
        after_disk = after_agg.disk_bytes;
        if before_agg.disk_bytes == 0 {
            before_agg.disk_bytes = st.bytes_removed.saturating_add(after_disk);
            before_agg.logical_bytes = st.bytes_removed.saturating_add(after_logical);
        } else if st.bytes_removed > 0
            && st.bytes_removed.saturating_add(after_disk) > before_agg.disk_bytes
        {
            before_agg.disk_bytes = st.bytes_removed.saturating_add(after_disk);
            before_agg.logical_bytes = st.bytes_removed.saturating_add(after_logical);
        }
        if !st.errors.is_empty() {
            status = if st.files_removed + st.dirs_removed > 0 {
                "partial"
            } else {
                "failed"
            }
            .into();
            message = format!(
                "极速直删失败: {}",
                st.errors
                    .iter()
                    .take(2)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ")
            );
        } else {
            if st.files_removed + st.dirs_removed == 0 {
                status = "skipped".into();
            }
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
                    (
                        "failed",
                        "未能删除（可能存在文件占用或权限受限）".to_string(),
                    )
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
                outcome: match status.as_str() {
                    "failed" => "failed",
                    "skipped" => "kept",
                    _ if path.exists() && st.kept_items > 0 => "partial",
                    _ => "deleted",
                }
                .into(),
                bytes: before_agg.disk_bytes,
                target_path: None,
                note: message.clone(),
            });
        }
    }
    let mut item = build_diff_item(
        node,
        GovernanceAction::FastPurge,
        status,
        before_agg.logical_bytes,
        before_agg.disk_bytes,
        after_logical,
        after_disk,
        t0.elapsed().as_secs_f64(),
        message,
        None,
        None,
        affected_paths,
    );
    item.saved_disk_bytes = removed_storage as i64;
    item
}
