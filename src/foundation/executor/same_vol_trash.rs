use crate::foundation::audit_store::{AuditStore, TrashEntryRecord};
use crate::foundation::executor::fast_purge::{fast_purge_path, remove_dir_if_empty};
use crate::foundation::platform_fs::{format_bytes, is_reparse_point, volume_root};
use crate::foundation::scanner::{compile_globset, scan_tree_aggregate};
use crate::models::{AffectedPathDetail, DiffItem, DiffReport};
use chrono::{Duration, Utc};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use uuid::Uuid;

#[derive(Debug, Clone, Default)]
pub struct ExpiredTrashPurgeResult {
    pub count: usize,
    pub freed_bytes: u64,
    pub details: Vec<AffectedPathDetail>,
    pub errors: Vec<String>,
    pub duration_seconds: f64,
}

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

/// 毫秒级同盘瞬移至 `<盘符>:\.diskwarden-trash\<op_id>\<idx>_<name>`，写入 `operations.db` 并支持 1 秒原路撤销
pub fn move_to_same_volume_trash(
    target: &Path,
    op_id: &str,
    idx: usize,
    ring: &str,
    retention_hours: u64,
    keep_globs: &[String],
    audit: &AuditStore,
) -> Result<TrashEntryRecord, String> {
    if !target.exists() {
        return Err(format!("目标路径不存在: {}", target.display()));
    }
    if is_reparse_point(target) {
        return Err(format!("目标为目录联接，拒绝移入暂存区: {}", target.display()));
    }

    let vol = volume_root(target);
    let trash_base = same_volume_trash_root(target).join(op_id);
    fs::create_dir_all(&trash_base)
        .map_err(|e| format!("创建同盘暂存目录 {} 失败: {e}", trash_base.display()))?;

    let orig_name = target
        .file_name()
        .map(|n| n.to_string_lossy().replace(':', "_"))
        .unwrap_or_else(|| "item".into());
    let dest = trash_base.join(format!("{idx:02}_{orig_name}"));
    let agg = scan_tree_aggregate(target);

    // 若租约声明了 keep_globs 且目标是目录，仅将非保留子项移入暂存目录，将交付物留在原地
    if !keep_globs.is_empty() && target.is_dir() {
        if let Some(gs) = compile_globset(keep_globs) {
            fs::create_dir_all(&dest).map_err(|e| e.to_string())?;
            let mut moved = 0usize;
            for entry in fs::read_dir(target).map_err(|e| e.to_string())?.flatten() {
                let ep = entry.path();
                let ename = entry.file_name().to_string_lossy().into_owned();
                if gs.is_match(&ename) || is_reparse_point(&ep) {
                    continue;
                }
                let child_dest = dest.join(&ename);
                fs::rename(&ep, &child_dest)
                    .map_err(|e| format!("同盘瞬移 {} 失败: {e}", ep.display()))?;
                moved += 1;
            }
            if moved == 0 {
                let _ = fs::remove_dir(&dest);
                return Err("目录内所有条目均受 keep_globs 保护，未移入任何项目".into());
            }
        } else {
            fs::rename(target, &dest)
                .map_err(|e| format!("同盘瞬移 {} -> {} 失败: {e}", target.display(), dest.display()))?;
        }
    } else {
        fs::rename(target, &dest)
            .map_err(|e| format!("同盘瞬移 {} -> {} 失败: {e}", target.display(), dest.display()))?;
    }

    let now = Utc::now();
    let expires = now + Duration::hours(retention_hours.max(1) as i64);
    let rec = TrashEntryRecord {
        id: format!("tr_{}", &Uuid::new_v4().simple().to_string()[..10]),
        operation_id: op_id.to_string(),
        original_path: target.to_string_lossy().into_owned(),
        trash_path: dest.to_string_lossy().into_owned(),
        volume_root: vol.to_string_lossy().into_owned(),
        ring: ring.to_string(),
        name: orig_name,
        disk_bytes: agg.disk_bytes,
        created_at: now.to_rfc3339(),
        expires_at: expires.to_rfc3339(),
        status: "staged".into(),
    };

    // 额外在暂存目录旁写元数据便于人工排查
    let meta_path = trash_base.join(format!("{idx:02}_meta.json"));
    if let Ok(raw) = serde_json::to_string_pretty(&rec) {
        let _ = fs::write(meta_path, raw);
    }
    let _ = audit.insert_trash_entry(&rec);
    Ok(rec)
}

/// 1 秒原路撤销还原同盘暂存项（并自动写入持久化审计记录）
pub fn restore_from_same_volume_trash(
    trash_id: &str,
    audit: &AuditStore,
) -> Result<TrashEntryRecord, String> {
    restore_from_same_volume_trash_audited(trash_id, audit, "trash_restore").0
}

/// 1 秒原路撤销还原同盘暂存项，返回结果与持久化审计报告（成功/失败均留痕）
pub fn restore_from_same_volume_trash_audited(
    trash_id: &str,
    audit: &AuditStore,
    source: &str,
) -> (Result<TrashEntryRecord, String>, DiffReport) {
    let t0 = Instant::now();
    let existing = audit.get_trash_entry(trash_id);
    let res = restore_from_same_volume_trash_raw(trash_id, audit);
    let dur = (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;

    let (item, summary, title, related_op) = match &res {
        Ok(rec) => {
            let msg = format!(
                "已 1 秒无损原路撤销还原（暂存 ID: {}）：{} -> {}",
                rec.id, rec.trash_path, rec.original_path
            );
            let it = DiffItem {
                path: rec.original_path.clone(),
                tool_id: "same_vol_trash".into(),
                strategy: "restore_same_volume_trash".into(),
                reversible: false,
                status: "success".into(),
                before_logical_bytes: 0,
                before_disk_bytes: 0,
                after_logical_bytes: rec.disk_bytes,
                after_disk_bytes: rec.disk_bytes,
                saved_disk_bytes: -(rec.disk_bytes as i64),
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
            };
            (
                it,
                format!("已原路还原 {}（{}）-> {}", rec.name, format_bytes(rec.disk_bytes), rec.original_path),
                format!("同盘暂存 1 秒撤销还原 · {}", rec.name),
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
            };
            (
                it,
                format!("同盘暂存还原失败 ({trash_id})：{err}"),
                format!("同盘暂存 1 秒撤销还原（失败） · {name}"),
                rel,
            )
        }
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

fn restore_from_same_volume_trash_raw(
    trash_id: &str,
    audit: &AuditStore,
) -> Result<TrashEntryRecord, String> {
    let Some(mut rec) = audit.get_trash_entry(trash_id) else {
        return Err(format!("未找到同盘暂存记录: {trash_id}"));
    };
    if rec.status != "staged" {
        return Err(format!("暂存记录 {trash_id} 当前状态为 {}，无法还原", rec.status));
    }
    let src = Path::new(&rec.trash_path);
    let dst = Path::new(&rec.original_path);
    if !src.exists() {
        return Err(format!("暂存路径已不存在: {}", src.display()));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    if dst.exists() && dst.is_dir() && src.is_dir() {
        // 原目录因保留交付物而依然存在 -> 合并迁回子项
        for entry in fs::read_dir(src).map_err(|e| e.to_string())?.flatten() {
            let target_child = dst.join(entry.file_name());
            if target_child.exists() {
                return Err(format!("原路径已存在同名条目，拒绝覆盖: {}", target_child.display()));
            }
            fs::rename(entry.path(), &target_child).map_err(|e| e.to_string())?;
        }
        let _ = fs::remove_dir_all(src);
    } else if dst.exists() {
        return Err(format!("原路径已被占用，拒绝覆盖: {}", dst.display()));
    } else {
        fs::rename(src, dst)
            .map_err(|e| format!("原路还原 {} -> {} 失败: {e}", src.display(), dst.display()))?;
    }

    if let Some(parent) = src.parent() {
        let _ = remove_dir_if_empty(parent);
    }
    rec.status = "restored".into();
    let _ = audit.update_trash_status(&rec.id, "restored");
    Ok(rec)
}

/// 永久销毁单条同盘暂存记录（并自动写入持久化审计记录）
pub fn purge_same_volume_trash_entry(
    trash_id: &str,
    audit: &AuditStore,
) -> Result<(TrashEntryRecord, u64), String> {
    purge_same_volume_trash_entry_audited(trash_id, audit, "trash_purge").0
}

/// 永久销毁单条同盘暂存记录，返回结果与持久化审计报告（成功/失败均留痕）
pub fn purge_same_volume_trash_entry_audited(
    trash_id: &str,
    audit: &AuditStore,
    source: &str,
) -> (Result<(TrashEntryRecord, u64), String>, DiffReport) {
    let t0 = Instant::now();
    let existing = audit.get_trash_entry(trash_id);
    let res = purge_same_volume_trash_entry_raw(trash_id, audit);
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
                    target_path: None,
                    note: err.clone(),
                }],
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

fn purge_same_volume_trash_entry_raw(
    trash_id: &str,
    audit: &AuditStore,
) -> Result<(TrashEntryRecord, u64), String> {
    let Some(mut rec) = audit.get_trash_entry(trash_id) else {
        return Err(format!("未找到同盘暂存记录: {trash_id}"));
    };
    let src = Path::new(&rec.trash_path);
    let bytes = if src.exists() {
        let agg = scan_tree_aggregate(src);
        let st = fast_purge_path(src, false, &[]);
        if !st.errors.is_empty() && src.exists() {
            return Err(format!("销毁暂存项部分失败: {}", st.errors.join("; ")));
        }
        if let Some(parent) = src.parent() {
            let _ = remove_dir_if_empty(parent);
        }
        agg.disk_bytes.max(rec.disk_bytes)
    } else {
        0
    };
    rec.status = "purged".into();
    let _ = audit.update_trash_status(&rec.id, "purged");
    Ok((rec, bytes))
}

/// 底层批量清理到期暂存项（返回逐条明细，不单独写审计报告，供守护引擎合并落库或外层统一落库）
pub fn purge_expired_trash_detailed(audit: &AuditStore, dry_run: bool) -> ExpiredTrashPurgeResult {
    let t0 = Instant::now();
    let expired = audit.list_expired_staged_trash(Utc::now());
    let mut out = ExpiredTrashPurgeResult::default();
    for entry in expired {
        if dry_run {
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
        match purge_same_volume_trash_entry_raw(&entry.id, audit) {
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
                out.details.push(AffectedPathDetail {
                    path: entry.trash_path,
                    outcome: "failed".into(),
                    bytes: entry.disk_bytes,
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
    let after_bytes = if dry_run {
        total_before.saturating_sub(res.freed_bytes)
    } else {
        total_before.saturating_sub(res.freed_bytes)
    };
    let status = if dry_run {
        "dry_run"
    } else if res.count == 0 && failed_cnt > 0 {
        "failed"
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
        saved_disk_bytes: res.freed_bytes as i64,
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
    let summary = if res.details.is_empty() {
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
    let (res, _) = purge_expired_trash_audited(audit, dry_run, "trash_purge_expired");
    (res.count, res.freed_bytes, res.errors)
}
