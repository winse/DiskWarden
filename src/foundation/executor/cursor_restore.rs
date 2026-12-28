//! Cursor replacements are restored only against the exact rebuilt image.
use crate::foundation::audit_store::{AuditStore, TrashEntryRecord};
use crate::foundation::executor::same_vol_trash::{lock_trash_entry, rename_new, stage_locked};
use crate::foundation::fingerprint::compute_full_blake3;
use crate::foundation::platform_fs::{get_free_disk_bytes, is_reparse_point, volume_root};
use chrono::Utc;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

type Result<T> = std::result::Result<T, String>;
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[derive(Serialize, Deserialize)]
struct Marker {
    id: String,
    original: String,
    original_hash: String,
    rebuilt_hash: String,
    external: bool,
    ready: bool,
}
fn marker_path(rec: &TrashEntryRecord) -> PathBuf {
    PathBuf::from(format!("{}.cursor-restore.json", rec.trash_path))
}

pub(super) fn check_space(dir: &Path, needed: u64) -> Result<()> {
    #[cfg(not(test))]
    let free = get_free_disk_bytes(dir);
    #[cfg(test)]
    let free = tests::FREE_BYTES
        .with(|v| v.get())
        .unwrap_or_else(|| get_free_disk_bytes(dir));
    if free < needed.saturating_add(1024 * 1024) {
        return Err(format!("{} 空间不足，未换库", dir.display()));
    }
    Ok(())
}

pub(super) fn require_clean_journal(path: &Path) -> Result<()> {
    for ext in ["-wal", "-journal"] {
        let f = PathBuf::from(format!("{}{ext}", path.display()));
        match fs::metadata(&f) {
            Ok(m) if m.len() > 0 => {
                return Err(format!("{} 存在未合并日志，停止换库", f.display()))
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(err(e)),
            _ => {}
        }
    }
    Ok(())
}

fn check_idle(path: &Path) -> Result<()> {
    if is_reparse_point(path)
        || crate::foundation::guard::process_lock::probe_active_handle_lock(path, 1).is_some()
    {
        return Err(format!(
            "{} 正在使用或为联接点，请关闭 Cursor 后重试",
            path.display()
        ));
    }
    Ok(())
}

pub(super) fn verify_file(path: &Path) -> Result<String> {
    require_clean_journal(path)?;
    let con = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(err)?;
    let integrity: String = con
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(err)?;
    if integrity != "ok" {
        return Err(format!("{} 完整性检查失败: {integrity}", path.display()));
    }
    for table in ["ItemTable", "cursorDiskKV"] {
        con.prepare(&format!("SELECT key,value FROM {table} LIMIT 0"))
            .map_err(err)?;
    }
    drop(con);
    require_clean_journal(path)?;
    compute_full_blake3(path).map_err(err)
}

pub(super) fn checkpoint_and_verify(path: &Path) -> Result<String> {
    check_idle(path)?;
    // Do not delete a WAL. Busy readers/writers or an incomplete checkpoint stop the operation.
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(err)?;
    db.busy_timeout(std::time::Duration::from_millis(250))
        .map_err(err)?;
    let (busy, pages, done): (i64, i64, i64) = db
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(err)?;
    if busy != 0 || pages != done {
        return Err("SQLite 检查点未完成，保留原库和 WAL".into());
    }
    db.close().map_err(|(_, e)| err(e))?;
    verify_file(path)
}

fn matches(path: &Path, expected: &str) -> Result<()> {
    require_clean_journal(path)?;
    if compute_full_blake3(path).map_err(err)? != expected {
        return Err(format!(
            "{} 内容已变化，保留两个版本，拒绝覆盖",
            path.display()
        ));
    }
    require_clean_journal(path)
}

fn copy_checked(src: &Path, dst: &Path, hash: &str) -> Result<()> {
    let mut from = File::open(src).map_err(err)?;
    let mut to = File::create_new(dst).map_err(err)?;
    let copy = std::io::copy(&mut from, &mut to).and_then(|_| to.sync_all());
    drop(to);
    let checked = copy
        .map_err(err)
        .and_then(|_| verify_file(dst))
        .and_then(|actual| {
            if actual == hash {
                Ok(())
            } else {
                Err("数据库副本校验失败".to_string())
            }
        });
    if let Err(e) = checked {
        let _ = fs::remove_file(dst);
        return Err(format!("复制或校验 {} 失败：{e}", dst.display()));
    }
    Ok(())
}

// Only create a new name. A target which appeared during the operation must never be overwritten.
fn place(src: &Path, dst: &Path) -> Result<()> {
    super::super::same_vol_trash::rename_new(src, dst)
        .map_err(|e| format!("{} → {}: {e}", src.display(), dst.display()))
}

fn write_marker(rec: &TrashEntryRecord, marker: &Marker) -> Result<()> {
    let path = marker_path(rec);
    let tmp = path.with_file_name(format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("cursor-restore"),
        Uuid::new_v4().simple()
    ));
    let result = (|| -> Result<()> {
        let mut f = File::create_new(&tmp).map_err(err)?;
        f.write_all(&serde_json::to_vec(marker).map_err(err)?)
            .map_err(err)?;
        f.sync_all().map_err(err)?;
        rename_new(&tmp, &path).map_err(err)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

// 原件第一次移走前在审计目录落盘，外部备份盘离线时仍能定位本地的两份库。
// 这份意图只用于列出路径和无覆盖另存，绝不能授权换库或到期销毁。
#[derive(Serialize, Deserialize)]
struct RecoveryPlan {
    id: String,
    original: PathBuf,
    backup: PathBuf,
    candidate: PathBuf,
    original_hash: String,
    rebuilt_hash: String,
}

fn plan_path(audit: &AuditStore, rec: &TrashEntryRecord) -> PathBuf {
    let key = blake3::hash(rec.id.as_bytes()).to_hex();
    audit
        .db_path
        .with_file_name("cursor-recovery")
        .join(format!("{key}.json"))
}

fn write_plan(
    audit: &AuditStore,
    rec: &TrashEntryRecord,
    candidate: &Path,
    old: &str,
    new: &str,
) -> Result<()> {
    let plan = RecoveryPlan {
        id: rec.id.clone(),
        original: rec.original_path.clone().into(),
        backup: rec.trash_path.clone().into(),
        candidate: candidate.to_owned(),
        original_hash: old.into(),
        rebuilt_hash: new.into(),
    };
    let path = plan_path(audit, rec);
    fs::create_dir_all(path.parent().ok_or("缺少恢复记录目录")?).map_err(err)?;
    let mut file = File::create_new(path).map_err(err)?;
    file.write_all(&serde_json::to_vec(&plan).map_err(err)?)
        .map_err(err)?;
    file.sync_all().map_err(err)
}

fn read_plan(audit: &AuditStore, rec: &TrashEntryRecord) -> Result<RecoveryPlan> {
    let path = plan_path(audit, rec);
    if is_reparse_point(&path) {
        return Err("恢复记录路径异常".into());
    }
    let plan: RecoveryPlan = serde_json::from_slice(&fs::read(path).map_err(err)?).map_err(err)?;
    if plan.id != rec.id
        || plan.original != Path::new(&rec.original_path)
        || plan.backup != Path::new(&rec.trash_path)
        || plan.candidate.parent() != plan.original.parent()
    {
        return Err("恢复记录与暂存条目不一致".into());
    }
    Ok(plan)
}

fn holding_path(rec: &TrashEntryRecord) -> PathBuf {
    Path::new(&rec.original_path).with_file_name(format!(".{}.original", rec.id))
}

fn held_path(rec: &TrashEntryRecord) -> PathBuf {
    Path::new(&rec.original_path).with_file_name(format!("state.vscdb.before-restore.{}", rec.id))
}

fn incoming_path(rec: &TrashEntryRecord) -> PathBuf {
    Path::new(&rec.original_path).with_file_name(format!(".cursor-restore-{}.tmp", rec.id))
}

pub(crate) fn recovery_paths(audit: &AuditStore, rec: &TrashEntryRecord) -> Vec<PathBuf> {
    if rec.status != "needs_recovery" {
        return Vec::new();
    }
    let mut paths = Vec::new();
    if let Ok(plan) = read_plan(audit, rec) {
        paths.push(plan.candidate);
    } else if !rec.id.starts_with("cursor_") && !marker_path(rec).is_file() {
        return paths;
    }
    paths.push(held_path(rec));
    if rec.expires_at == "never" {
        paths.extend([holding_path(rec), incoming_path(rec)]);
    }
    paths
}

#[allow(clippy::too_many_arguments)]
pub(super) fn replace_db(
    path: &Path,
    new: &Path,
    dir: Option<&Path>,
    audit: Option<&AuditStore>,
    op: &str,
    hours: u64,
    old_hash: &str,
    new_hash: &str,
) -> Result<TrashEntryRecord> {
    let audit = audit.ok_or("需要可写的恢复记录库，原库未替换")?;
    let bytes = fs::metadata(path).map_err(err)?.len();
    check_idle(path)?;
    matches(path, old_hash)?;
    let external = dir.is_some();
    let register_plan = |rec: &TrashEntryRecord| write_plan(audit, rec, new, old_hash, new_hash);
    let (mut rec, _lock) = if let Some(dir) = dir {
        let id = format!("cursor_{}", Uuid::new_v4().simple());
        let lock = lock_trash_entry(audit, &id)?;
        let slot = std::path::absolute(dir)
            .map_err(err)?
            .join(format!("cursor_state_vscdb_{id}"));
        fs::create_dir_all(&slot).map_err(err)?;
        let backup = slot.join("state.vscdb");
        let rec = TrashEntryRecord {
            id,
            operation_id: op.into(),
            original_path: path.to_string_lossy().into_owned(),
            trash_path: backup.to_string_lossy().into_owned(),
            volume_root: volume_root(&backup).display().to_string(),
            ring: "agent_state".into(),
            name: "Cursor 外部备份".into(),
            disk_bytes: bytes,
            created_at: Utc::now().to_rfc3339(),
            expires_at: "never".into(),
            status: "staging".into(),
        };
        if audit.insert_missing_trash_entry(&rec).map_err(err)? != 1 {
            return Err("无法登记外部备份".into());
        }
        if let Err(e) = register_plan(&rec).and_then(|_| copy_checked(path, &backup, old_hash)) {
            let state = if backup.try_exists().unwrap_or(true) {
                "needs_recovery"
            } else {
                "rolled_back"
            };
            audit
                .transition_trash_status(&rec.id, "staging", state)
                .map_err(err)?;
            return Err(format!(
                "外部备份未完成，原库未移动 {}：{e}",
                backup.display()
            ));
        }
        (rec, lock)
    } else {
        stage_locked(
            path,
            op,
            0,
            "cursor_backup",
            hours,
            &[],
            audit,
            None,
            register_plan,
        )?
    };
    let backup = Path::new(&rec.trash_path);
    let holding = if external {
        holding_path(&rec)
    } else {
        backup.to_owned()
    };
    let mut moved = !external;
    let mut installed = false;
    let replace = (|| -> Result<()> {
        if external {
            check_idle(path)?;
            matches(path, old_hash)?;
            place(path, &holding)?;
            moved = true;
        }
        #[cfg(test)]
        process_tests::checkpoint("replace");
        matches(&holding, old_hash)?;
        require_clean_journal(path)?;
        place(new, path)?;
        installed = true;
        matches(path, new_hash)?;
        write_marker(
            &rec,
            &Marker {
                id: rec.id.clone(),
                original: rec.original_path.clone(),
                original_hash: old_hash.into(),
                rebuilt_hash: new_hash.into(),
                external,
                ready: true,
            },
        )?;
        Ok(())
    })();
    if let Err(e) = replace {
        let rollback = (|| -> Result<()> {
            if installed {
                check_idle(path)?;
                matches(path, new_hash)?;
                place(path, new)?;
            }
            if moved {
                place(&holding, path)?;
            }
            Ok(())
        })();
        let state = if rollback.is_ok() {
            "rolled_back"
        } else {
            "needs_recovery"
        };
        if let Err(r) = audit.transition_trash_status(&rec.id, "staging", state) {
            return Err(format!(
                "needs_recovery: {e}；登记失败 {r}；请核对 {} 和 {}",
                holding.display(),
                backup.display()
            ));
        }
        if let Err(r) = rollback {
            return Err(format!(
                "needs_recovery: {e}；回滚失败 {r}；原库 {}，备份 {}",
                holding.display(),
                backup.display()
            ));
        }
        return Err(format!("换库中止，原库已保留：{e}"));
    }
    // 新库已生效。标记或最终提交失败时必须保留两份库，不能重放换库。
    let finish = (|| -> Result<()> {
        if external {
            matches(backup, old_hash)?;
            matches(&holding, old_hash)?;
            fs::remove_file(&holding).map_err(err)?;
        }
        audit
            .transition_trash_status(&rec.id, "staging", "staged")
            .map_err(err)
    })();
    if let Err(e) = finish {
        let _ = audit.transition_trash_status(&rec.id, "staging", "needs_recovery");
        return Err(format!(
            "needs_recovery: 新库已生效，登记未完成。请核对 {} 和备份 {}：{e}",
            path.display(),
            backup.display()
        ));
    }
    rec.status = "staged".into();
    Ok(rec)
}

pub fn try_restore_cursor_backup(
    rec: &TrashEntryRecord,
    _audit: &AuditStore,
) -> Option<Result<String>> {
    let marker = marker_path(rec);
    if !marker.exists() {
        return None;
    }
    Some(restore(rec, &marker))
}

/// 到期销毁只读核验。现库允许正常写入后的版本，只有旧备份需要与原始摘要完全相同。
pub(crate) fn verify_cursor_for_expiry(rec: &TrashEntryRecord) -> Result<File> {
    // 使用不可变 URI，不重放日志、不创建或修改 -wal / -shm。不能退回普通 SQLite 打开。
    fn check_db(path: &Path) -> Result<()> {
        let abs = fs::canonicalize(path).map_err(err)?;
        let raw = abs.to_str().ok_or("无法编码数据库路径")?;
        let name = raw.strip_prefix(r"\\?\").unwrap_or(raw).replace('\\', "/");
        if name.starts_with("UNC/") || name.starts_with("//") {
            return Err("无法确认网络卷数据库状态，保留备份".into());
        }
        let mut uri = String::from("file:");
        for b in name.bytes() {
            if b.is_ascii_alphanumeric() || b"/:-_.".contains(&b) {
                uri.push(b as char);
            } else {
                uri.push_str(&format!("%{b:02X}"));
            }
        }
        uri.push_str("?mode=ro&immutable=1");
        let con = Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )
        .map_err(err)?;
        let integrity: String = con
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(err)?;
        if integrity != "ok" {
            return Err(format!("{} 完整性检查失败: {integrity}", path.display()));
        }
        for table in ["ItemTable", "cursorDiskKV"] {
            let exists: bool = con
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
                    [table],
                    |r| r.get(0),
                )
                .map_err(err)?;
            if !exists {
                return Err(format!("{} 缺少表 {table}", path.display()));
            }
            con.prepare(&format!("SELECT key,value FROM {table} LIMIT 0"))
                .map_err(err)?;
        }
        con.close().map_err(|(_, e)| err(e))
    }

    fn hold_read_only(path: &Path) -> Result<File> {
        if !path.is_file() || is_reparse_point(path) {
            return Err(format!("文件不可用或为联接点: {}", path.display()));
        }
        check_idle(path)?;
        let mut open = fs::OpenOptions::new();
        open.read(true);
        // immutable 连接跳过 SQLite 自身的锁，因此验证期间要拒绝写入或替换。
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            open.share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ);
        }
        open.open(path)
            .map_err(|e| format!("无法只读锁定 {}: {e}", path.display()))
    }

    let marker = marker_path(rec);
    let _marker_lock = hold_read_only(&marker)?;
    let m: Marker = serde_json::from_slice(&fs::read(&marker).map_err(err)?).map_err(err)?;
    if !m.ready
        || m.external
        || rec.expires_at == "never"
        || m.id != rec.id
        || m.original != rec.original_path
        || blake3::Hash::from_hex(&m.rebuilt_hash).is_err()
    {
        return Err("Cursor 备份说明缺失或不匹配，暂停销毁".into());
    }
    let current = Path::new(&rec.original_path);
    let backup = Path::new(&rec.trash_path);
    let current_lock = hold_read_only(current)?;
    let _backup_lock = hold_read_only(backup)?;
    for path in [current, backup] {
        require_clean_journal(path)?;
        check_db(path)?;
    }
    if compute_full_blake3(backup).map_err(err)? != m.original_hash {
        return Err("Cursor 备份摘要已变化，暂停销毁".into());
    }
    require_clean_journal(backup)?;
    require_clean_journal(current)?;
    // 交给销毁方持有至删除完成，避免通过核验后现库又被移走。
    Ok(current_lock)
}

fn checked_backup(rec: &TrashEntryRecord, marker: &Path) -> Result<Marker> {
    if is_reparse_point(marker) {
        return Err("恢复说明为联接点，拒绝使用".into());
    }
    let m: Marker = serde_json::from_slice(&fs::read(marker).map_err(err)?).map_err(err)?;
    if !m.ready
        || m.id != rec.id
        || m.original != rec.original_path
        || m.external != (rec.expires_at == "never")
    {
        return Err("备份记录与恢复说明不一致，拒绝覆盖".into());
    }
    let backup = Path::new(&rec.trash_path);
    check_idle(backup)?;
    if verify_file(backup)? != m.original_hash {
        return Err("备份内容与原库不符".into());
    }
    Ok(m)
}

fn checked_recovery_plan_backup(audit: &AuditStore, rec: &TrashEntryRecord) -> Result<String> {
    let plan = read_plan(audit, rec)?;
    let backup = Path::new(&rec.trash_path);
    check_idle(backup)?;
    if verify_file(backup)? != plan.original_hash {
        return Err("中断备份未通过恢复记录中的完整性和摘要核验，拒绝另存".into());
    }
    Ok(plan.original_hash)
}

fn restore(rec: &TrashEntryRecord, marker: &Path) -> Result<String> {
    let m = checked_backup(rec, marker)?;
    let dst = Path::new(&rec.original_path);
    let backup = Path::new(&rec.trash_path);
    let exists = dst.try_exists().map_err(err)?;
    let held = held_path(rec);
    let verify_current = || -> Result<()> {
        require_clean_journal(dst)?;
        if exists {
            check_idle(dst)?;
            matches(dst, &m.rebuilt_hash)
                .map_err(|e| format!("{e}。原库备份仍在 {}", backup.display()))?;
        }
        Ok(())
    };
    verify_current()?;
    let incoming = if m.external {
        check_space(dst.parent().ok_or("缺少目标目录")?, rec.disk_bytes)?;
        let tmp = incoming_path(rec);
        copy_checked(backup, &tmp, &m.original_hash)?;
        tmp
    } else {
        backup.to_owned()
    };
    let mut moved = false;
    let mut installed = false;
    let result = (|| -> Result<()> {
        verify_current()?;
        if exists {
            place(dst, &held)?;
            moved = true;
            #[cfg(test)]
            process_tests::checkpoint("restore");
            matches(&held, &m.rebuilt_hash)?;
        }
        require_clean_journal(dst)?;
        place(&incoming, dst)?;
        installed = true;
        if verify_file(dst)? != m.original_hash {
            return Err("还原后校验失败".into());
        }
        Ok(())
    })();
    if let Err(e) = result {
        let rollback = (|| -> Result<()> {
            if installed {
                check_idle(dst)?;
                matches(dst, &m.original_hash)?;
                place(dst, &incoming)?;
            }
            if moved {
                place(&held, dst)?;
            }
            Ok(())
        })();
        if let Err(r) = rollback {
            return Err(format!(
                "needs_recovery: {e}，回滚失败 {r}，请核对 {} 与 {}",
                incoming.display(),
                held.display()
            ));
        }
        if m.external {
            let _ = fs::remove_file(incoming);
        }
        return Err(e);
    }
    let kept = if moved {
        format!("，原先的新库保留在 {}", held.display())
    } else {
        String::new()
    };
    Ok(format!("已恢复并核验 {}{kept}", dst.display()))
}

/// 另存为不会替换当前库，也不消耗备份。已存在的 SQLite 伴随文件即使为空也要保留。
fn require_new_destination(dst: &Path, rec: &TrashEntryRecord) -> Result<()> {
    use crate::foundation::platform_fs::normalize_path_key;
    let key = normalize_path_key(dst);
    if key == normalize_path_key(Path::new(&rec.original_path))
        || key == normalize_path_key(Path::new(&rec.trash_path))
        || ["-wal", "-shm", "-journal"]
            .iter()
            .any(|ext| key.ends_with(*ext))
    {
        return Err("请选择独立的新文件，不能使用原库、备份或 SQLite 日志路径".into());
    }
    for ext in ["", "-wal", "-shm", "-journal"] {
        let mut file = dst.as_os_str().to_owned();
        file.push(ext);
        match fs::symlink_metadata(&file) {
            Ok(_) => {
                return Err(format!(
                    "目标或关联日志已存在，拒绝覆盖: {}",
                    Path::new(&file).display()
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(err(e)),
        }
    }
    Ok(())
}

fn copy_as_new(audit: &AuditStore, rec: &TrashEntryRecord, dst: &Path) -> Result<()> {
    if !matches!(
        rec.status.as_str(),
        "staged" | "restore_conflict" | "needs_recovery"
    ) && !(rec.status == "restored" && rec.expires_at == "never")
    {
        return Err(format!("当前状态 {} 无法另存备份", rec.status));
    }
    let dir = dst.parent().ok_or("缺少目标目录")?;
    require_new_destination(dst, rec)?;
    let src = Path::new(&rec.trash_path);
    let hash = if rec.status == "needs_recovery" {
        // 换库后 marker 可能只写入了一部分。只要恢复计划和备份仍能通过
        // 摘要核验，就允许无覆盖另存，避免半写 marker 把安全恢复也锁死。
        match marker_path(rec).try_exists().map_err(err)? {
            true => checked_backup(rec, &marker_path(rec))
                .map(|m| m.original_hash)
                .or_else(|_| checked_recovery_plan_backup(audit, rec))?,
            false => checked_recovery_plan_backup(audit, rec)?,
        }
    } else {
        checked_backup(rec, &marker_path(rec))?.original_hash
    };
    check_space(dir, fs::metadata(src).map_err(err)?.len())?;
    fs::create_dir_all(dir).map_err(err)?;
    let tmp = dir.join(format!(".cursor-copy-{}.tmp", Uuid::new_v4().simple()));
    copy_checked(src, &tmp, &hash)?;
    // 复制耗时较长。发布前再次确认两端，最终改名使用不可覆盖语义。
    let publish = (|| -> Result<()> {
        check_idle(src)?;
        matches(src, &hash)?;
        require_new_destination(dst, rec)?;
        place(&tmp, dst)
    })();
    if publish.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    publish
}

/// 将可核验的 Cursor 原库备份另存为新文件，保留原备份的状态和到期时间。
pub fn copy_cursor_backup_to(
    trash_id: &str,
    audit: &AuditStore,
    destination: &Path,
) -> Result<String> {
    use crate::models::{AffectedPathDetail, DiffItem};
    let started = std::time::Instant::now();
    let dst = std::path::absolute(destination).map_err(err)?;
    let _lock = super::super::same_vol_trash::lock_trash_entry(audit, trash_id)?;
    let rec = audit.get_trash_entry(trash_id).ok_or("无法读取备份记录")?;
    let result = copy_as_new(audit, &rec, &dst);
    let (status, logical, disk, message) = match &result {
        Ok(()) => {
            let info = crate::platform_fs::get_file_size_info(&dst);
            (
                "success",
                info.logical_bytes,
                info.disk_bytes,
                format!(
                    "已将 Cursor 备份 {trash_id} 另存至 {}，原库及备份状态不变",
                    dst.display()
                ),
            )
        }
        Err(e) => (
            "failed",
            0,
            0,
            format!("Cursor 备份 {trash_id} 另存失败: {e}"),
        ),
    };
    let duration = started.elapsed().as_secs_f64();
    let item = DiffItem {
        path: dst.display().to_string(),
        tool_id: "cursor".into(),
        strategy: "copy_cursor_backup".into(),
        status: status.into(),
        after_logical_bytes: logical,
        after_disk_bytes: disk,
        saved_disk_bytes: -i64::try_from(disk).unwrap_or(i64::MAX),
        duration_seconds: duration,
        message: message.clone(),
        item_name: "Cursor 备份另存".into(),
        ring: rec.ring.clone(),
        affected_paths: vec![AffectedPathDetail {
            path: rec.trash_path.clone(),
            outcome: if result.is_ok() { "copied" } else { "failed" }.into(),
            bytes: disk,
            target_path: Some(dst.display().to_string()),
            note: message.clone(),
        }],
        ..Default::default()
    };
    let report = audit.record_event(
        "trash_restore",
        "copy_cursor_backup",
        "Cursor 备份另存",
        &message,
        false,
        duration,
        vec![item],
        None,
        Some(rec.operation_id),
    );
    if let Some(e) = report.audit_error {
        return Err(format!("{message}。审计写入失败: {e}，请先核对目标文件"));
    }
    result.map(|_| message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foundation::executor::cursor_db_prune::prune_and_rebuild_cursor_state_db;
    use std::cell::Cell;

    // The override is compiled only into unit tests and is local to the current test thread.
    thread_local! {
        pub(super) static FREE_BYTES: Cell<Option<u64>> = const { Cell::new(None) };
    }

    fn create_db(path: &Path) {
        Connection::open(path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);
             CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);
             INSERT INTO ItemTable VALUES ('theme','blue');
             INSERT INTO cursorDiskKV VALUES ('bubbleId:test','message');",
            )
            .unwrap();
    }

    #[test]
    fn cursor_restore_sqlite_full_during_rebuild_preserves_original() {
        let tmp = tempfile::tempdir().unwrap();
        let audit = AuditStore::new(tmp.path().join("operations.db"));
        let path = tmp.path().join("original.db");
        create_db(&path);
        let original = fs::read(&path).unwrap();
        super::super::LIMIT_REBUILD_PAGES.with(|v| v.set(true));
        let failure =
            prune_and_rebuild_cursor_state_db(&path, None, Some(&audit), "test", 48, false)
                .unwrap_err();
        assert!(failure.contains("database or disk is full"), "{failure}");
        assert_eq!(fs::read(&path).unwrap(), original);
        verify_file(&path).unwrap();
        assert!(audit.list_trash_entries(false, 1).is_empty());
        assert!(!fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .any(|f| { f.file_name().to_string_lossy().contains("dw_rebuild") }));
    }

    #[test]
    fn cursor_restore_rejects_source_version_change_before_swap() {
        let tmp = tempfile::tempdir().unwrap();
        let audit = AuditStore::new(tmp.path().join("operations.db"));
        let source = tmp.path().join("source.db");
        let rebuilt = tmp.path().join("rebuild.tmp");
        create_db(&source);
        let original_hash = checkpoint_and_verify(&source).unwrap();
        fs::copy(&source, &rebuilt).unwrap();
        Connection::open(&rebuilt)
            .unwrap()
            .execute_batch("DELETE FROM cursorDiskKV WHERE key='bubbleId:test';")
            .unwrap();
        let rebuilt_hash = verify_file(&rebuilt).unwrap();

        // A writer commits a same-length update after the read snapshot but before the swap.
        Connection::open(&source)
            .unwrap()
            .execute_batch("UPDATE ItemTable SET value='cyan' WHERE key='theme';")
            .unwrap();
        let changed = fs::read(&source).unwrap();
        let backup = tmp.path().join("backup");
        for folder in [None, Some(backup.as_path())] {
            let failure = replace_db(
                &source,
                &rebuilt,
                folder,
                Some(&audit),
                "test",
                48,
                &original_hash,
                &rebuilt_hash,
            )
            .unwrap_err();
            assert!(failure.contains("内容已变化"), "{failure}");
            assert_eq!(fs::read(&source).unwrap(), changed);
            assert_eq!(verify_file(&rebuilt).unwrap(), rebuilt_hash);
            assert!(audit.list_trash_entries(false, 1).is_empty());
            assert!(!backup.exists());
        }
    }

    #[test]
    fn cursor_restore_rejects_low_space_before_rebuild_and_external_restore() {
        let tmp = tempfile::tempdir().unwrap();
        let audit = AuditStore::new(tmp.path().join("operations.db"));
        let path = tmp.path().join("source.db");
        let backup = tmp.path().join("backup");
        create_db(&path);
        let original = fs::read(&path).unwrap();

        FREE_BYTES.with(|v| v.set(Some(0)));
        let failure =
            prune_and_rebuild_cursor_state_db(&path, Some(&backup), Some(&audit), "op", 48, false)
                .unwrap_err();
        FREE_BYTES.with(|v| v.set(None));
        assert!(failure.contains("空间不足"), "{failure}");
        assert_eq!(fs::read(&path).unwrap(), original);
        assert!(audit.list_trash_entries(false, 1).is_empty());
        assert!(!backup.exists());

        let result =
            prune_and_rebuild_cursor_state_db(&path, Some(&backup), Some(&audit), "op", 48, false)
                .unwrap();
        let rec = audit.get_trash_entry(&result.trash_id.unwrap()).unwrap();
        let current = fs::read(&path).unwrap();
        FREE_BYTES.with(|v| v.set(Some(0)));
        let failure = try_restore_cursor_backup(&rec, &audit)
            .unwrap()
            .unwrap_err();
        FREE_BYTES.with(|v| v.set(None));
        assert!(failure.contains("空间不足"), "{failure}");
        assert_eq!(fs::read(&path).unwrap(), current);
        assert_eq!(fs::read(&rec.trash_path).unwrap(), original);
    }
}

#[cfg(test)]
#[path = "cursor_process_tests.rs"]
mod process_tests;
