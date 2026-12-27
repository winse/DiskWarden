//! 同盘暂存日志。文件系统与 SQLite 无法共用一个事务，先持久化意图，
//! 以数据库状态抢占操作，按清单逐项改名。丢失最终状态时禁止自动销毁。
use super::{same_volume_trash_root, SAME_VOL_TRASH_DIR};
use crate::foundation::audit_store::{AuditStore, TrashEntryRecord};
use crate::foundation::executor::cursor_db_prune::try_restore_cursor_backup;
use crate::foundation::executor::fast_purge::{fast_purge_path, plan_kept_paths};
use crate::foundation::platform_fs::{is_reparse_point, volume_root};
use crate::foundation::scanner::scan_tree_aggregate;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use uuid::Uuid;

type Result<T> = std::result::Result<T, String>;
const MANIFEST: &str = "manifest.json";

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    version: u32,
    action: String,
    record: TrashEntryRecord,
    /// 空相对路径代表整个根。非空项是互不重叠的可搬子树。
    paths: Vec<PathBuf>,
    /// 显式结束无交付物的租约时，声明随整树移入。之后新增或改写的租约不能销毁。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_lease_hash: Option<String>,
}

fn root_lease_hash(root: &Path) -> Result<Option<String>> {
    use crate::foundation::executor::fast_purge::keep_plan::has_declaration;
    use crate::foundation::guard::ref_and_lease::LEASE_FILE;
    let lease = root.join(LEASE_FILE);
    if !root.is_dir() || !has_declaration(&lease)? {
        return Ok(None);
    }
    if is_reparse_point(&lease) || !lease.is_file() {
        return Err(format!("无法核验租约：{}", lease.display()));
    }
    Ok(Some(blake3::hash(&fs::read(&lease).map_err(error)?).to_hex().to_string()))
}

fn error(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn test_root(audit: &AuditStore) -> Result<Option<PathBuf>> {
    if cfg!(debug_assertions) {
        if let Some(dir) = std::env::var_os("DISKWARDEN_TEST_TRASH_ROOT") {
            let dir = fs::canonicalize(dir).map_err(error)?;
            let tmp = fs::canonicalize(std::env::temp_dir()).map_err(error)?;
            if dir == tmp || !dir.starts_with(tmp) || !dir.is_dir() {
                return Err("测试暂存目录必须是 TEMP 下已创建的独立子目录".into());
            }
            let db = blake3::hash(audit.db_path.as_os_str().as_encoded_bytes());
            return Ok(Some(dir.join(db.to_hex().to_string())));
        }
    }
    // Cargo 的单元和集成测试即使遗漏测试变量，也不能在真实卷根创建暂存项。
    if cfg!(test) || std::env::current_exe().is_ok_and(|exe| {
        let hash = exe.file_stem().and_then(|s| s.to_str()).and_then(|s| s.rsplit_once('-'));
        exe.parent().and_then(Path::file_name).is_some_and(|s| s == "deps")
            && hash.is_some_and(|(_, h)| h.len() == 16 && h.bytes().all(|c| c.is_ascii_hexdigit()))
    })
    {
        let dir = audit.db_path.parent().ok_or("隔离测试必须指定数据库目录")?;
        return Ok(Some(dir.join("test-trash")));
    }
    Ok(None)
}

pub fn cursor_trash_root(target: &Path, audit: &AuditStore) -> Result<PathBuf> {
    Ok(test_root(audit)?.unwrap_or_else(|| same_volume_trash_root(target)))
}

fn path_string(p: &Path) -> Result<String> {
    p.to_str().map(str::to_owned).ok_or_else(|| format!("路径无法完整写入清单: {}", p.display()))
}

fn subpath(base: &Path, rel: &Path) -> PathBuf {
    if rel.as_os_str().is_empty() { base.to_owned() } else { base.join(rel) }
}

fn slot(rec: &TrashEntryRecord) -> Result<&Path> {
    Path::new(&rec.trash_path).parent().ok_or_else(|| "暂存路径缺失父目录".into())
}

fn sync_create(file: &Path, body: &[u8]) -> Result<()> {
    let mut file = File::create_new(file).map_err(error)?;
    file.write_all(body).and_then(|_| file.sync_all()).map_err(error)
}

// 不依赖时钟判定持有者是否存活。进程退出后系统自动释放文件锁。
pub fn lock_trash_entry(audit: &AuditStore, id: &str) -> Result<File> {
    let dir = audit.db_path.parent().ok_or("审计目录无效")?.join("trash-locks");
    fs::create_dir_all(&dir).map_err(error)?;
    let path = dir.join(blake3::hash(id.as_bytes()).to_hex().to_string());
    let file = OpenOptions::new().create(true).truncate(false).read(true).write(true)
        .open(path).map_err(error)?;
    file.try_lock().map_err(|e| format!("暂存项 {id} 正在处理或无法锁定: {e}"))?;
    Ok(file)
}

fn mark(audit: &AuditStore, rec: &TrashEntryRecord, from: &str, to: &str) -> Result<()> {
    audit.transition_trash_status(&rec.id, from, to)
        .map_err(|e| format!("暂存项 {} 状态改变或写入失败 ({from} → {to}): {e}", rec.id))
}

fn pending(rec: &TrashEntryRecord, e: impl std::fmt::Display) -> String {
    format!("needs_recovery: {} 待核对，原路径 {}，暂存路径 {}。{}",
        rec.id, rec.original_path, rec.trash_path, e)
}

fn manifest(rec: &TrashEntryRecord) -> Result<Manifest> {
    let parent = slot(rec)?;
    if !rec.id.starts_with("tr32_") || parent.file_name() != Some(rec.id.as_ref())
        || is_reparse_point(parent) || is_reparse_point(Path::new(&rec.trash_path))
    {
        return Err("缺少可核实的暂存清单，请核对原件".into());
    }
    let data = fs::read(parent.join(MANIFEST)).map_err(error)?;
    let doc: Manifest = serde_json::from_slice(&data).map_err(error)?;
    if doc.version != 1 || doc.record.id != rec.id || doc.record.operation_id != rec.operation_id
        || doc.record.trash_path != rec.trash_path || doc.record.original_path != rec.original_path
        || doc.record.volume_root != rec.volume_root || doc.record.created_at != rec.created_at
        || doc.record.name != rec.name || doc.record.disk_bytes != rec.disk_bytes
        || !matches!(doc.action.as_str(), "same_volume_trash" | "cursor_backup")
        || doc.paths.is_empty()
        || doc.paths.iter().any(|p| p.components().any(|c| !matches!(c, Component::Normal(_))))
    {
        return Err("磁盘清单和暂存记录不一致".into());
    }
    Ok(doc)
}

fn validate_parents(path: &Path, base: &Path) -> Result<()> {
    for p in path.ancestors().skip(1) {
        if !p.starts_with(base) { break; }
        if is_reparse_point(p) || (p.try_exists().map_err(error)? && !p.is_dir()) {
            return Err(format!("路径父级已改变，不能合并: {}", p.display()));
        }
    }
    Ok(())
}

fn check_pairs(sources: &[(PathBuf, PathBuf)], src: &Path, dst: &Path) -> Result<()> {
    for (from, to) in sources {
        validate_parents(from, src)?;
        validate_parents(to, dst)?;
        if !from.try_exists().map_err(error)? || is_reparse_point(from) {
            return Err(format!("来源不存在、离线或为联接点: {}", from.display()));
        }
        if to.try_exists().map_err(error)? || fs::symlink_metadata(to).is_ok() {
            return Err(format!("原路径已被占用，拒绝覆盖: {}", to.display()));
        }
    }
    Ok(())
}

pub(crate) fn rename_new(src: &Path, dst: &Path) -> io::Result<()> {
    if let Some(parent) = dst.parent() { fs::create_dir_all(parent)?; }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
        let a: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
        let b: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
        // 与 fs::rename 不同，禁止替换预检结束后才出现的同名文件。
        if unsafe { MoveFileExW(a.as_ptr(), b.as_ptr(), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        if dst.try_exists()? { return Err(io::ErrorKind::AlreadyExists.into()); }
        fs::rename(src, dst)
    }
}

fn move_batch(
    pairs: &[(PathBuf, PathBuf)], slot: &Path, phase: &str,
) -> Result<()> {
    let mut progress = OpenOptions::new().append(true).create(true)
        .open(slot.join("moves.log")).map_err(error)?;
    let mut moved = 0;
    let run = (|| -> io::Result<()> {
        for (i, (src, dst)) in pairs.iter().enumerate() {
            writeln!(progress, "{phase} {i} begin")?;
            progress.sync_data()?;
            rename_new(src, dst)?;
            moved += 1;
            if src.try_exists()? || !dst.try_exists()? {
                return Err(io::Error::other("移动后核对失败"));
            }
            writeln!(progress, "{phase} {i} done")?;
            progress.sync_data()?;
        }
        Ok(())
    })();
    if let Err(e) = run {
        let mut failures = vec![];
        for (src, dst) in pairs[..moved].iter().rev() {
            if let Err(err) = rename_new(dst, src) {
                failures.push(format!("{}: {err}", dst.display()));
            }
        }
        if !failures.is_empty() {
            return Err(format!("needs_recovery: {e}；回滚不完整: {}", failures.join(", ")));
        }
        return Err(format!("移动失败，已回滚: {e}"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn stage_locked(
    target: &Path, op: &str, index: usize, ring: &str, hours: u64, keeps: &[String],
    audit: &AuditStore, rule_root: Option<&Path>,
    before_move: impl FnOnce(&TrashEntryRecord) -> Result<()>,
) -> Result<(TrashEntryRecord, File)> {
    let target = std::path::absolute(target).map_err(error)?;
    if !target.try_exists().map_err(error)? || is_reparse_point(&target) {
        return Err(format!("目标不存在或为联接点: {}", target.display()));
    }
    let base = rule_root.map(std::path::absolute).transpose().map_err(error)?;
    let mut selection = crate::foundation::executor::fast_purge::keep_plan::select(
        base.as_deref().unwrap_or(&target), &target, keeps,
    )?.removable;
    selection.sort();
    if selection.is_empty() { return Err(super::ALL_PROTECTED.into()); }
    let id = format!("tr32_{}", Uuid::new_v4().simple());
    let guard = lock_trash_entry(audit, &id)?;
    let root = cursor_trash_root(&target, audit)?;
    if root.starts_with(&target) || is_reparse_point(&root) {
        return Err("暂存根不能位于待移动目录内或为联接点".into());
    }
    let parent = root.join(&id);
    let name = target.file_name().ok_or("无文件名，不能暂存卷根")?.to_str()
        .ok_or("文件名无法写入清单")?.to_owned();
    let dest = parent.join(format!("{index:02}_{name}"));
    let paths = selection.iter().map(|p| p.strip_prefix(&target).map(Path::to_owned).map_err(error))
        .collect::<Result<Vec<_>>>()?;
    let pairs: Vec<_> = paths.iter().map(|p| (subpath(&target, p), subpath(&dest, p))).collect();
    check_pairs(&pairs, &target, &dest)?;
    let now = Utc::now();
    let expires = now.checked_add_signed(Duration::try_hours(
        i64::try_from(hours.max(1)).map_err(error)?).ok_or("保留时间超出范围")?)
        .ok_or("保留时间超出范围")?;
    let rec = TrashEntryRecord {
        id, operation_id: op.into(), original_path: path_string(&target)?,
        trash_path: path_string(&dest)?, volume_root: path_string(&volume_root(&target))?,
        ring: if ring == "cursor_backup" { "agent_state" } else { ring }.into(), name,
        // 节点大小可能来自历史快照。按已核验的实际搬移清单登记本次暂存量。
        disk_bytes: selection.iter().map(|p| scan_tree_aggregate(p).disk_bytes).sum(),
        created_at: now.to_rfc3339(), expires_at: expires.to_rfc3339(), status: "staging".into(),
    };
    let manifest = Manifest {
        version: 1,
        action: if ring == "cursor_backup" { "cursor_backup" } else { "same_volume_trash" }.into(),
        root_lease_hash: if selection.len() == 1 && selection[0] == target {
            root_lease_hash(&target)?
        } else {
            None
        },
        record: rec.clone(), paths,
    };
    fs::create_dir_all(&root).map_err(error)?;
    fs::create_dir(&parent).map_err(error)?;
    sync_create(&parent.join(MANIFEST), &serde_json::to_vec(&manifest).map_err(error)?)?;
    if audit.insert_missing_trash_entry(&rec).map_err(|e| format!("暂存登记失败，原件未动: {e}"))? != 1 {
        return Err("暂存 ID 冲突，原件未动".into());
    }
    if let Err(e) = before_move(&rec).and_then(|_| move_batch(&pairs, &parent, "stage")) {
        let incomplete = e.starts_with("needs_recovery:");
        let state = if incomplete { "needs_recovery" } else { "rolled_back" };
        mark(audit, &rec, "staging", state).map_err(|err| pending(&rec, err))?;
        return Err(if incomplete { pending(&rec, e) } else { e });
    }
    // 调用者持有记录锁直至文件和恢复元数据均就绪。
    Ok((rec, guard))
}

pub(super) fn commit_stage(audit: &AuditStore, rec: &mut TrashEntryRecord) -> Result<()> {
    mark(audit, rec, "staging", "staged").map_err(|e| pending(rec, e))?;
    rec.status = "staged".into();
    Ok(())
}

fn backup_marker(rec: &TrashEntryRecord) -> PathBuf {
    PathBuf::from(format!("{}.cursor-restore.json", rec.trash_path))
}

struct VerifiedPayload {
    doc: Manifest,
    _current_db: Option<File>,
}

fn verified_payload(rec: &TrashEntryRecord) -> Result<VerifiedPayload> {
    let doc = manifest(rec)?;
    let current_db = if doc.action == "cursor_backup" {
        Some(crate::foundation::executor::cursor_db_prune::verify_cursor_for_expiry(rec)?)
    } else {
        None
    };
    let root = Path::new(&rec.trash_path);
    // 先核验整个暂存根，再销毁清单中的任何一项。中间目录也可能新添了保护声明。
    let eligible = plan_kept_paths(root, &[])?;
    if root_lease_hash(root)? != doc.root_lease_hash
        || eligible.len() != 1 || eligible[0] != root
    {
        return Err(format!("暂存区出现新的租约、保护标记或联接点，暂停销毁：{}", root.display()));
    }
    for rel in &doc.paths {
        let p = subpath(root, rel);
        validate_parents(&p, root)?;
        if !p.try_exists().map_err(error)? || is_reparse_point(&p) {
            return Err(format!("暂存内容缺失、卷离线或位置改变: {}", p.display()));
        }
    }
    Ok(VerifiedPayload { doc, _current_db: current_db })
}

fn check_due(rec: &TrashEntryRecord) -> Result<()> {
    if rec.status != "staged" || DateTime::parse_from_rfc3339(&rec.expires_at)
        .map_err(error)?.with_timezone(&Utc) > Utc::now()
    {
        return Err("未到期或不在暂存状态".into());
    }
    Ok(())
}

fn entry(id: &str, audit: &AuditStore) -> Result<TrashEntryRecord> {
    audit.get_trash_entry(id).ok_or_else(|| format!("无法读取暂存记录: {id}"))
}

pub(super) fn restore(
    id: &str, audit: &AuditStore,
) -> Result<(super::CompletedMove, Option<String>)> {
    let _guard = lock_trash_entry(audit, id)?;
    let mut rec = entry(id, audit)?;
    if !matches!(rec.status.as_str(), "staged" | "legacy_review" | "restore_conflict") {
        return Err(format!("暂存项 {id} 当前状态为 {}，无法还原", rec.status));
    }
    // 用户已请求取回。先锁定状态，再读卷上的清单，防止离线失败后重连即被到期销毁。
    mark(audit, &rec, &rec.status, "restoring")?;
    let result = (|| -> Result<Option<String>> {
        let src = Path::new(&rec.trash_path);
        let dst = Path::new(&rec.original_path);
        let doc = if id.starts_with("tr32_") {
            Some(manifest(&rec).map_err(|e| {
                format!("清单核验失败，已暂停到期销毁，请核对 {}: {e}", src.display())
            })?)
        } else {
            None
        };
        if doc.as_ref().is_some_and(|d| d.action == "cursor_backup")
            || id.starts_with("cursor_") || backup_marker(&rec).is_file()
        {
            return try_restore_cursor_backup(&rec, audit)
                .unwrap_or_else(|| Err("Cursor 恢复说明缺失，拒绝自动换库".into())).map(Some);
        }
        // 历史记录只允许无覆盖取回，不根据旧根目录的名称猜测可合并的子项。
        let mut pairs = Vec::new();
        if let Some(d) = doc {
            pairs.extend(d.paths.iter().map(|p| (subpath(src, p), subpath(dst, p))));
        } else {
            pairs.push((src.to_owned(), dst.to_owned()));
        }
        check_pairs(&pairs, src, dst)?;
        move_batch(&pairs, slot(&rec)?, "restore")?;
        remove_empty_containers(&pairs, src);
        Ok(None)
    })();
    let message = match result {
        Ok(message) => message,
        Err(e) => {
            let state = if e.starts_with("needs_recovery:") {
                "needs_recovery"
            } else if rec.status == "staged" {
                "restore_conflict"
            } else {
                &rec.status
            };
            mark(audit, &rec, "restoring", state).map_err(|err| pending(&rec, err))?;
            return Err(e);
        }
    };
    let commit_error = mark(audit, &rec, "restoring", "restored")
        .map_err(|e| pending(&rec, e)).err();
    rec.status = if commit_error.is_some() { "needs_recovery" } else { "restored" }.into();
    Ok((super::CompletedMove { record: rec, commit_error }, message))
}

fn remove_empty_containers(pairs: &[(PathBuf, PathBuf)], root: &Path) {
    for (p, _) in pairs {
        for dir in p.ancestors().skip(1).take_while(|d| d.starts_with(root)) {
            // 只移除清单生成的空父目录，未列入清单的内容绝不递归删除。
            if fs::remove_dir(dir).is_err() { break; }
        }
    }
}

pub(super) fn purge(
    id: &str, audit: &AuditStore, removed: &mut u64,
) -> Result<(TrashEntryRecord, u64)> {
    let _guard = lock_trash_entry(audit, id)?;
    let rec = entry(id, audit)?;
    if rec.status != "staged" { return Err(format!("暂存项当前状态为 {}，不能销毁", rec.status)); }
    let doc = verified_payload(&rec)?;
    purge_verified(rec, doc, audit, removed)
}

pub(super) enum Expiry {
    Skipped(String),
    Preview,
    Attempted(Result<(TrashEntryRecord, u64)>),
}

/// 演练不创建锁文件。实清拿锁后重读记录，完整核验只做一次。
pub(super) fn expire(
    rec: &TrashEntryRecord, audit: &AuditStore, dry_run: bool, removed: &mut u64,
) -> Expiry {
    if dry_run {
        return match check_due(rec).and_then(|_| verified_payload(rec)) {
            Ok(_) => Expiry::Preview,
            Err(e) => Expiry::Skipped(e),
        };
    }
    let _guard = match lock_trash_entry(audit, &rec.id) {
        Ok(guard) => guard,
        Err(e) => return Expiry::Skipped(e),
    };
    let checked = entry(&rec.id, audit).and_then(|current| {
        check_due(&current)?;
        let doc = verified_payload(&current)?;
        Ok((current, doc))
    });
    match checked {
        Ok((current, doc)) => Expiry::Attempted(purge_verified(current, doc, audit, removed)),
        Err(e) => Expiry::Skipped(e),
    }
}

fn purge_verified(
    mut rec: TrashEntryRecord, verified: VerifiedPayload, audit: &AuditStore, removed: &mut u64,
) -> Result<(TrashEntryRecord, u64)> {
    let root = Path::new(&rec.trash_path);
    let paths: Vec<_> = verified.doc.paths.iter().map(|rel| (subpath(root, rel), PathBuf::new())).collect();
    mark(audit, &rec, "staged", "purging")?;
    let mut bytes = 0;
    for (p, _) in &paths {
        let st = fast_purge_path(p, false, &[]);
        bytes += st.bytes_removed;
        *removed = bytes;
        if !st.errors.is_empty() || p.try_exists().unwrap_or(true)
            || st.files_removed + st.dirs_removed + st.junctions_detached == 0
        {
            let _ = mark(audit, &rec, "purging", "needs_recovery");
            return Err(pending(&rec, format!("销毁未完成，已移除 {bytes} 字节: {}", st.errors.join("; "))));
        }
    }
    remove_empty_containers(&paths, root);
    if root.try_exists().unwrap_or(true) {
        let _ = mark(audit, &rec, "purging", "needs_recovery");
        return Err(pending(&rec, "仍有清单外内容，已保留"));
    }
    mark(audit, &rec, "purging", "purged").map_err(|e| pending(&rec, e))?;
    rec.status = "purged".into();
    Ok((rec, bytes))
}

/// 可显式核对某个卷的旧暂存根。孤立清单只登记到待核对列表，不会触发文件移动。
pub fn reconcile_trash_root(audit: &AuditStore, root: &Path) -> Result<usize> {
    if !root.is_dir() || is_reparse_point(root) { return Ok(0); }
    let mut count = 0;
    for slot in fs::read_dir(root).map_err(error)? {
        let slot = slot.map_err(error)?.path();
        if !slot.is_dir() || is_reparse_point(&slot) { continue; }
        let Ok(list) = fs::read_dir(&slot) else { continue };
        for file in list.flatten() {
            let name = file.file_name();
            let name = name.to_string_lossy();
            let current = name == MANIFEST;
            if !current && !name.ends_with("_meta.json") { continue; }
            let Ok(raw) = fs::read(file.path()) else { continue };
            let mut rec = if current {
                let Ok(doc) = serde_json::from_slice::<Manifest>(&raw) else { continue };
                doc.record
            } else {
                let Ok(rec) = serde_json::from_slice::<TrashEntryRecord>(&raw) else { continue };
                rec
            };
            let path = Path::new(&rec.trash_path);
            if path.parent() != Some(&slot) || !path.exists() || is_reparse_point(path)
                || !Path::new(&rec.original_path).is_absolute()
            { continue; }
            let Ok(_guard) = lock_trash_entry(audit, &rec.id) else { continue };
            if audit.get_trash_entry(&rec.id).is_some() { continue; }
            rec.status = if current { "needs_recovery" } else { "legacy_review" }.into();
            count += audit.insert_missing_trash_entry(&rec).map_err(error)?;
        }
    }
    Ok(count)
}

/// 只核对库中未完成的记录。跳过活跃任务，不遍历卷根或重放文件动作。
pub fn reconcile_interrupted_trash(audit: &AuditStore) -> Result<usize> {
    let mut count = 0;
    for id in audit.interrupted_trash_ids().map_err(error)? {
        let Ok(_guard) = lock_trash_entry(audit, &id) else { continue };
        let rec = entry(&id, audit)?;
        if matches!(rec.status.as_str(), "staging" | "restoring" | "purging") {
            mark(audit, &rec, &rec.status, "needs_recovery")?;
            count += 1;
        }
    }
    Ok(count)
}

/// 启动时同时发现历史孤立清单。不能从卷离线或路径消失推断已销毁。
pub fn reconcile_trash(audit: &AuditStore) -> Result<usize> {
    reconcile_available(audit, false)
}

/// 用户主动要求重新核对后来上线的卷。只登记孤立清单，不恢复或销毁文件。
pub fn rediscover_trash(audit: &AuditStore) -> Result<usize> {
    reconcile_available(audit, true)
}

fn reconcile_available(audit: &AuditStore, rescan: bool) -> Result<usize> {
    let mut count = reconcile_interrupted_trash(audit)?;
    if rescan || audit.needs_legacy_trash_review().map_err(error)? {
        if let Some(root) = test_root(audit)? {
            count += reconcile_trash_root(audit, &root)?;
        } else {
            // 仅迁移或显式重新发现时检查各卷上约定的目录。
            for disk in crate::platform_fs::list_disk_drives() {
                count += reconcile_trash_root(audit, &Path::new(&disk.root).join(SAME_VOL_TRASH_DIR))?;
            }
        }
    }
    count += audit.mark_legacy_trash_reviewed().map_err(error)?;
    Ok(count)
}
