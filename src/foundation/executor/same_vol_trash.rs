use crate::foundation::audit_store::{AuditStore, TrashEntryRecord};
#[path = "trash_journal.rs"]
mod journal;
pub(crate) use journal::{rename_new, stage_locked};
pub use journal::{cursor_trash_root, lock_trash_entry, reconcile_interrupted_trash, reconcile_trash, reconcile_trash_root, rediscover_trash};
use crate::foundation::platform_fs::{format_bytes, volume_root};
use crate::models::{AffectedPathDetail, DiffItem, DiffReport};
use chrono::Utc;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, Default)]
pub struct ExpiredTrashPurgeResult {
    pub count: usize,
    pub freed_bytes: u64,
    pub details: Vec<AffectedPathDetail>,
    pub errors: Vec<String>,
    pub duration_seconds: f64,
}

pub(super) const ALL_PROTECTED: &str = "所有条目均受保留规则保护，未暂存";
pub const SAME_VOL_TRASH_DIR: &str = ".diskwarden-trash";

/// 计算给定路径所在分区的同盘暂存根目录（如 `H:\.diskwarden-trash`）
pub fn same_volume_trash_root(target: &Path) -> PathBuf {
    let vol = volume_root(target);
    #[cfg(windows)]
    {
        vol.join(SAME_VOL_TRASH_DIR)
    }
    #[cfg(not(windows))]
    {
        let _ = vol;
        target
            .parent()
            .unwrap_or_else(|| Path::new("/tmp"))
            .join(SAME_VOL_TRASH_DIR)
    }
}

/// 同盘暂存，登记、移动并核验后才返回成功。
pub fn move_to_same_volume_trash(
    target: &Path,
    op_id: &str,
    idx: usize,
    ring: &str,
    retention_hours: u64,
    keep_globs: &[String],
    audit: &AuditStore,
) -> Result<TrashEntryRecord, String> {
    move_to_same_volume_trash_with_hint(
        target,
        op_id,
        idx,
        ring,
        retention_hours,
        keep_globs,
        audit,
        None,
    )
}

/// 保留已有调用参数，记账以本次实际选中的文件为准。
#[allow(clippy::too_many_arguments)]
pub fn move_to_same_volume_trash_with_hint(
    target: &Path,
    op_id: &str,
    idx: usize,
    ring: &str,
    retention_hours: u64,
    keep_globs: &[String],
    audit: &AuditStore,
    _estimated_disk_bytes: Option<u64>,
) -> Result<TrashEntryRecord, String> {
    let staged = stage_for_execution(target, op_id, idx, ring, retention_hours, keep_globs, audit, None)?;
    match staged.commit_error {
        Some(e) => Err(e),
        None => Ok(staged.record),
    }
}

/// 文件操作已经完成。最终写库失败必须与未移动区分，避免调用方盲目重试。
pub(super) struct CompletedMove {
    pub record: TrashEntryRecord,
    pub commit_error: Option<String>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn stage_for_execution(
    target: &Path, op_id: &str, idx: usize, ring: &str, retention_hours: u64,
    keep_globs: &[String], audit: &AuditStore, rule_root: Option<&Path>,
) -> Result<CompletedMove, String> {
    let (mut rec, _lock) = journal::stage_locked(
        target, op_id, idx, ring, retention_hours, keep_globs, audit, rule_root, |_| Ok(()),
    )?;
    let commit_error = journal::commit_stage(audit, &mut rec).err();
    Ok(CompletedMove { record: rec, commit_error })
}

/// 按清单撤销还原同盘暂存项（并自动写入持久化审计记录）
pub fn restore_from_same_volume_trash(
    trash_id: &str,
    audit: &AuditStore,
) -> Result<TrashEntryRecord, String> {
    let (result, report) = restore_from_same_volume_trash_audited(trash_id, audit, "trash_restore");
    if result.is_ok() && report.audit_error.is_some() {
        return Err(format!("已还原，但审计失败，请勿重试。{}", report.summary));
    }
    result
}

/// 按清单撤销还原同盘暂存项，返回结果与持久化审计报告（成功/失败均留痕）
pub fn restore_from_same_volume_trash_audited(
    trash_id: &str,
    audit: &AuditStore,
    source: &str,
) -> (Result<TrashEntryRecord, String>, DiffReport) {
    let t0 = Instant::now();
    let existing = audit.get_trash_entry(trash_id);
    let mut restore_message = None;
    let mut pending = None;
    let res = journal::restore(trash_id, audit).map(|(moved, message)| {
        restore_message = message;
        pending = moved.commit_error;
        moved.record
    });
    let dur = (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;

    let (mut item, mut summary, mut title, related_op) = match &res {
        Ok(rec) => {
            let msg = restore_message.clone().unwrap_or_else(|| format!(
                "已原路还原（暂存 ID: {}）：{} -> {}",
                rec.id, rec.trash_path, rec.original_path
            ));
            let it = DiffItem {
                path: rec.original_path.clone(),
                tool_id: "same_vol_trash".into(),
                strategy: if rec.expires_at == "never" { "restore_cursor_external" } else { "restore_same_volume_trash" }.into(),
                reversible: false,
                status: "success".into(),
                before_logical_bytes: 0,
                before_disk_bytes: 0,
                after_logical_bytes: rec.disk_bytes,
                after_disk_bytes: rec.disk_bytes,
                // An external restore makes another copy while keeping both versions.
                saved_disk_bytes: if rec.expires_at == "never" { -(rec.disk_bytes as i64) } else { 0 },
                saved_percent: 0.0,
                compression_ratio: 1.0,
                duration_seconds: dur,
                message: msg.clone(),
                undone: false,
                quarantine_path: Some(rec.trash_path.clone()),
                relocate_target: None,
                clear_children_only: false,
                item_name: rec.name.clone(),
                ring: rec.ring.clone(),
                affected_paths: vec![AffectedPathDetail {
                    path: rec.trash_path.clone(),
                    outcome: "restored".into(),
                    bytes: rec.disk_bytes,
                    target_path: Some(rec.original_path.clone()),
                    note: format!("暂存 ID: {} · 原路还原成功", rec.id),
                }],
                ..Default::default()
            };
            (
                it,
                restore_message.unwrap_or_else(|| format!("已原路还原 {}（{}）-> {}", rec.name, format_bytes(rec.disk_bytes), rec.original_path)),
                format!("同盘暂存撤销还原 · {}", rec.name),
                Some(rec.operation_id.clone()),
            )
        }
        Err(err) => {
            let (orig_p, trash_p, name, ring, bytes, rel) = match existing {
                Some(ref e) => (
                    e.original_path.clone(),
                    Some(e.trash_path.clone()),
                    e.name.clone(),
                    e.ring.clone(),
                    e.disk_bytes,
                    Some(e.operation_id.clone()),
                ),
                None => (
                    trash_id.to_string(),
                    None,
                    trash_id.to_string(),
                    String::new(),
                    0,
                    None,
                ),
            };
            let it = DiffItem {
                path: orig_p.clone(),
                tool_id: "same_vol_trash".into(),
                strategy: "restore_same_volume_trash".into(),
                reversible: false,
                status: "failed".into(),
                before_logical_bytes: bytes,
                before_disk_bytes: bytes,
                after_logical_bytes: bytes,
                after_disk_bytes: bytes,
                saved_disk_bytes: 0,
                saved_percent: 0.0,
                compression_ratio: 1.0,
                duration_seconds: dur,
                message: err.clone(),
                undone: false,
                quarantine_path: trash_p.clone(),
                relocate_target: None,
                clear_children_only: false,
                item_name: name.clone(),
                ring,
                affected_paths: vec![AffectedPathDetail {
                    path: trash_p.unwrap_or(orig_p),
                    outcome: "failed".into(),
                    bytes,
                    target_path: existing.as_ref().map(|e| e.original_path.clone()),
                    note: err.clone(),
                }],
                ..Default::default()
            };
            (
                it,
                format!("同盘暂存还原失败 ({trash_id})：{err}"),
                format!("同盘暂存撤销还原（失败） · {name}"),
                rel,
            )
        }
    };

    let res = if let Some(error) = pending {
        summary = format!("文件已还原，最终记录待核对，请勿重试。{error}");
        title = format!("还原已执行，待核对 · {}", item.item_name);
        item.status = "partial".into();
        item.message = summary.clone();
        for path in &mut item.affected_paths {
            path.outcome = "restored_pending".into();
            path.note = summary.clone();
        }
        Err(summary.clone())
    } else {
        res
    };
    let report = audit.record_event(
        source,
        "restore_same_volume_trash",
        &title,
        &summary,
        false,
        dur,
        vec![item],
        None,
        related_op,
    );
    (res, report)
}

pub fn purge_same_volume_trash_entry(
    trash_id: &str,
    audit: &AuditStore,
) -> Result<(TrashEntryRecord, u64), String> {
    let (result, report) = purge_same_volume_trash_entry_audited(trash_id, audit, "trash_purge");
    if result.is_ok() && report.audit_error.is_some() {
        return Err(format!("已销毁，但审计失败，请勿重试。{}", report.summary));
    }
    result
}

/// 永久销毁单条同盘暂存记录，返回结果与持久化审计报告（成功/失败均留痕）
pub fn purge_same_volume_trash_entry_audited(
    trash_id: &str,
    audit: &AuditStore,
    source: &str,
) -> (Result<(TrashEntryRecord, u64), String>, DiffReport) {
    let t0 = Instant::now();
    let existing = audit.get_trash_entry(trash_id);
    let mut removed = 0;
    let res = journal::purge(trash_id, audit, &mut removed);
    let dur = (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;

    let (item, summary, title, related_op) = match &res {
        Ok((rec, bytes)) => {
            let msg = format!(
                "已永久销毁暂存备份（ID: {}，原路径: {}），释放 {}",
                rec.id,
                rec.original_path,
                format_bytes(*bytes)
            );
            let it = DiffItem {
                path: rec.original_path.clone(),
                tool_id: "same_vol_trash".into(),
                strategy: "purge_same_volume_trash".into(),
                reversible: false,
                status: "success".into(),
                before_logical_bytes: *bytes,
                before_disk_bytes: *bytes,
                after_logical_bytes: 0,
                after_disk_bytes: 0,
                saved_disk_bytes: *bytes as i64,
                saved_percent: if *bytes > 0 { 100.0 } else { 0.0 },
                compression_ratio: 1.0,
                duration_seconds: dur,
                message: msg.clone(),
                undone: false,
                quarantine_path: Some(rec.trash_path.clone()),
                relocate_target: None,
                clear_children_only: false,
                item_name: rec.name.clone(),
                ring: rec.ring.clone(),
                affected_paths: vec![AffectedPathDetail {
                    path: rec.trash_path.clone(),
                    outcome: "purged".into(),
                    bytes: *bytes,
                    target_path: None,
                    note: format!("原路径: {} · 暂存 ID: {}", rec.original_path, rec.id),
                }],
                ..Default::default()
            };
            (
                it,
                format!("已永久销毁暂存项 {}（释放 {}）", rec.name, format_bytes(*bytes)),
                format!("永久销毁同盘暂存备份 · {}", rec.name),
                Some(rec.operation_id.clone()),
            )
        }
        Err(err) => {
            let (orig_p, trash_p, name, ring, bytes, rel) = match existing {
                Some(ref e) => (
                    e.original_path.clone(),
                    Some(e.trash_path.clone()),
                    e.name.clone(),
                    e.ring.clone(),
                    e.disk_bytes,
                    Some(e.operation_id.clone()),
                ),
                None => (
                    trash_id.to_string(),
                    None,
                    trash_id.to_string(),
                    String::new(),
                    0,
                    None,
                ),
            };
            let it = DiffItem {
                path: orig_p.clone(),
                tool_id: "same_vol_trash".into(),
                strategy: "purge_same_volume_trash".into(),
                reversible: false,
                status: if removed > 0 { "partial" } else { "failed" }.into(),
                before_logical_bytes: bytes,
                before_disk_bytes: bytes,
                after_logical_bytes: bytes.saturating_sub(removed),
                after_disk_bytes: bytes.saturating_sub(removed),
                saved_disk_bytes: removed as i64,
                saved_percent: 0.0,
                compression_ratio: 1.0,
                duration_seconds: dur,
                message: err.clone(),
                undone: false,
                quarantine_path: trash_p.clone(),
                relocate_target: None,
                clear_children_only: false,
                item_name: name.clone(),
                ring,
                affected_paths: vec![AffectedPathDetail {
                    path: trash_p.unwrap_or(orig_p),
                    outcome: "failed".into(),
                    bytes,
                    target_path: None,
                    note: err.clone(),
                }],
                ..Default::default()
            };
            (
                it,
                format!("永久销毁暂存项失败 ({trash_id})：{err}"),
                format!("永久销毁同盘暂存备份（失败） · {name}"),
                rel,
            )
        }
    };

    let report = audit.record_event(
        source,
        "purge_same_volume_trash",
        &title,
        &summary,
        false,
        dur,
        vec![item],
        None,
        related_op,
    );
    (res, report)
}

/// 底层批量清理到期暂存项（返回逐条明细，不单独写审计报告，供守护引擎合并落库或外层统一落库）
pub fn purge_expired_trash_detailed(audit: &AuditStore, dry_run: bool) -> ExpiredTrashPurgeResult {
    let t0 = Instant::now();
    let mut out = ExpiredTrashPurgeResult::default();
    let expired = match audit.try_expired_staged_trash(Utc::now()) {
        Ok(expired) => expired,
        Err(e) => {
            out.errors.push(format!("暂存到期查询失败，未销毁: {e}"));
            return out;
        }
    };
    for entry in expired {
        let mut removed = 0;
        let result = match journal::expire(&entry, audit, dry_run, &mut removed) {
            journal::Expiry::Attempted(result) => result,
            journal::Expiry::Skipped(reason) => {
                out.details.push(AffectedPathDetail {
                    path: entry.trash_path.clone(),
                    outcome: "skipped".into(),
                    bytes: entry.disk_bytes,
                    target_path: Some(entry.original_path.clone()),
                    note: format!("已保留，待核对 ({}): {reason}", entry.id),
                });
                continue;
            }
            journal::Expiry::Preview => {
                out.count += 1;
                out.freed_bytes += entry.disk_bytes;
                out.details.push(AffectedPathDetail {
                    path: entry.trash_path.clone(),
                    outcome: "dry_run".into(),
                    bytes: entry.disk_bytes,
                    target_path: None,
                    note: format!("原路径: {} · 已到期 (暂存 ID: {})", entry.original_path, entry.id),
                });
                continue;
            }
        };
        match result {
            Ok((rec, b)) => {
                out.count += 1;
                out.freed_bytes += b;
                out.details.push(AffectedPathDetail {
                    path: rec.trash_path,
                    outcome: "purged".into(),
                    bytes: b,
                    target_path: None,
                    note: format!("原路径: {} · 到期自动销毁 (暂存 ID: {})", rec.original_path, rec.id),
                });
            }
            Err(e) => {
                out.errors.push(e.clone());
                if removed > 0 {
                    out.freed_bytes += removed;
                    out.details.push(AffectedPathDetail {
                        path: entry.trash_path.clone(),
                        outcome: "purged".into(),
                        bytes: removed,
                        target_path: None,
                        note: format!("已移除部分内容，其余待核对: {}", entry.id),
                    });
                }
                out.details.push(AffectedPathDetail {
                    path: entry.trash_path,
                    outcome: "failed".into(),
                    bytes: entry.disk_bytes.saturating_sub(removed),
                    target_path: None,
                    note: format!("原路径: {} · 销毁失败: {e}", entry.original_path),
                });
            }
        }
    }
    out.duration_seconds = (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
    out
}

/// 构造到期暂存清理的单个汇总 DiffItem（供外层审计报告或守护引擎复用）
pub fn build_expired_trash_diff_item(
    res: &ExpiredTrashPurgeResult,
    dry_run: bool,
) -> Option<DiffItem> {
    if res.details.is_empty() {
        return None;
    }
    let failed_cnt = res.details.iter().filter(|d| d.outcome == "failed").count();
    let total_before: u64 = res.details.iter().map(|d| d.bytes).sum();
    let after_bytes = total_before.saturating_sub(res.freed_bytes);
    let status = if dry_run {
        "dry_run"
    } else if failed_cnt > 0 {
        if res.count == 0 && res.freed_bytes == 0 { "failed" } else { "partial" }
    } else if res.count == 0 {
        "skipped"
    } else {
        "success"
    };
    let message = if dry_run {
        format!(
            "演练模式：将清理 {} 项已到期暂存备份（预计释放 {}）",
            res.count,
            format_bytes(res.freed_bytes)
        )
    } else if failed_cnt > 0 {
        format!(
            "已销毁 {} 项到期暂存备份（释放 {}），{} 项失败：{}",
            res.count,
            format_bytes(res.freed_bytes),
            failed_cnt,
            res.errors.iter().take(2).cloned().collect::<Vec<_>>().join("; ")
        )
    } else {
        format!(
            "已销毁 {} 项超过后悔期的同盘暂存备份，释放 {}",
            res.count,
            format_bytes(res.freed_bytes)
        )
    };
    Some(DiffItem {
        path: ".diskwarden-trash (已到期暂存备份)".into(),
        tool_id: "same_vol_trash".into(),
        strategy: "purge_expired_trash".into(),
        reversible: false,
        status: status.into(),
        before_logical_bytes: total_before,
        before_disk_bytes: total_before,
        after_logical_bytes: after_bytes,
        after_disk_bytes: after_bytes,
        saved_disk_bytes: if dry_run { 0 } else { res.freed_bytes as i64 },
        estimated_reclaim_bytes: dry_run.then_some(res.freed_bytes),
        saved_percent: if total_before > 0 {
            ((res.freed_bytes as f64 / total_before as f64) * 10000.0).round() / 100.0
        } else {
            0.0
        },
        compression_ratio: 1.0,
        duration_seconds: res.duration_seconds,
        message,
        undone: false,
        quarantine_path: None,
        relocate_target: None,
        clear_children_only: false,
        item_name: format!("到期同盘暂存备份清理（{} 项）", res.details.len()),
        ring: String::new(),
        affected_paths: res.details.clone(),
        ..Default::default()
    })
}

/// 批量清理到期暂存项并写入一条完整审计记录（即使 0 项到期也留痕）
pub fn purge_expired_trash_audited(
    audit: &AuditStore,
    dry_run: bool,
    source: &str,
) -> (ExpiredTrashPurgeResult, DiffReport) {
    let res = purge_expired_trash_detailed(audit, dry_run);
    let items: Vec<DiffItem> = build_expired_trash_diff_item(&res, dry_run)
        .into_iter()
        .collect();
    let summary = if res.details.is_empty() && !res.errors.is_empty() {
        res.errors.join("; ")
    } else if res.details.is_empty() {
        format!(
            "{}当前没有超过后悔期的同盘暂存备份项（0 项）",
            if dry_run { "[演练] " } else { "" }
        )
    } else if !res.errors.is_empty() {
        format!(
            "{}已清理 {} 项到期暂存备份，释放 {}（{} 项失败）",
            if dry_run { "[演练] " } else { "" },
            res.count,
            format_bytes(res.freed_bytes),
            res.errors.len()
        )
    } else {
        format!(
            "{}已清理 {} 项到期暂存备份，释放 {}",
            if dry_run { "[演练] " } else { "" },
            res.count,
            format_bytes(res.freed_bytes)
        )
    };
    let title = if dry_run {
        "清理全部到期暂存备份 (演练)"
    } else {
        "清理全部到期暂存备份"
    };
    let report = audit.record_event(
        source,
        "purge_expired_trash",
        title,
        &summary,
        dry_run,
        res.duration_seconds,
        items,
        None,
        None,
    );
    (res, report)
}

/// 后台或手动清空超过后悔期（默认 48h）的暂存项（并持久化记录）
pub fn purge_expired_trash(audit: &AuditStore, dry_run: bool) -> (usize, u64, Vec<String>) {
    let (mut res, report) = purge_expired_trash_audited(audit, dry_run, "trash_purge_expired");
    if let Some(err) = report.audit_error {
        res.errors.push(format!("审计失败，先核对已完成项: {err}"));
    }
    (res.count, res.freed_bytes, res.errors)
}
