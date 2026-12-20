use crate::foundation::audit_store::{AuditStore, TrashEntryRecord};
use crate::foundation::executor::fast_purge::{fast_purge_path, remove_dir_if_empty};
use crate::foundation::platform_fs::{is_reparse_point, volume_root};
use crate::foundation::scanner::{compile_globset, scan_tree_aggregate};
use chrono::{Duration, Utc};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub const SAME_VOL_TRASH_DIR: &str = ".agentvault-trash";

/// 计算给定路径所在分区的同盘暂存根目录（如 `H:\.agentvault-trash`）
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

/// 毫秒级同盘瞬移至 `<盘符>:\.agentvault-trash\<op_id>\<idx>_<name>`，写入 `operations.db` 并支持 1 秒原路撤销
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

/// 1 秒原路撤销还原同盘暂存项
pub fn restore_from_same_volume_trash(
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

/// 永久销毁单条同盘暂存记录
pub fn purge_same_volume_trash_entry(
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

/// 后台到期自动清空超过后悔期（默认 48h）的暂存项
pub fn purge_expired_trash(audit: &AuditStore, dry_run: bool) -> (usize, u64, Vec<String>) {
    let expired = audit.list_expired_staged_trash(Utc::now());
    let mut count = 0usize;
    let mut freed = 0u64;
    let mut errors = Vec::new();
    for entry in expired {
        if dry_run {
            count += 1;
            freed += entry.disk_bytes;
            continue;
        }
        match purge_same_volume_trash_entry(&entry.id, audit) {
            Ok((_, b)) => {
                count += 1;
                freed += b;
            }
            Err(e) => errors.push(e),
        }
    }
    (count, freed, errors)
}
