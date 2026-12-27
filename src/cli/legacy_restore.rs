//! v3.1 暂存项没有逐项清单。只复制可读取的普通文件和目录，不合并、不消费旧备份。
use crate::foundation::audit_store::{AuditStore, TrashEntryRecord};
use crate::foundation::executor::same_vol_trash::{
    cursor_trash_root, lock_trash_entry, rename_new, SAME_VOL_TRASH_DIR,
};
use crate::foundation::fingerprint::compute_full_blake3;
use crate::foundation::platform_fs::{
    get_file_size_info, get_free_disk_bytes, is_path_same_or_descendant, is_reparse_point,
    storage_path_key,
};
use crate::models::{AffectedPathDetail, DiffItem};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Component, Path};
use std::time::Instant;
use uuid::Uuid;

// Windows 上固定祖先目录，禁止在检查和发布之间替换路径。每层都从根开始验证。
fn open_plain(path: &Path, directory: bool) -> io::Result<File> {
    let md = fs::symlink_metadata(path)?;
    if is_reparse_point(path) || md.is_symlink()
        || (directory && !md.is_dir()) || (!directory && !md.is_file())
    {
        return Err(io::Error::other(format!("拒绝联接点、符号链接或特殊路径：{}", path.display())));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
        if directory {
            opts.access_mode(FILE_READ_ATTRIBUTES).share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
        } else {
            opts.share_mode(FILE_SHARE_READ);
        }
    }
    let handle = opts.open(path)?;
    if is_reparse_point(path) || handle.metadata()?.is_dir() != directory {
        return Err(io::Error::other("路径已变更，拒绝另存"));
    }
    Ok(handle)
}

fn hold_parents(path: &Path) -> io::Result<Vec<File>> {
    if !path.is_absolute() || path.file_name().is_none() || path.components().any(|c| {
        match c {
            Component::ParentDir => true,
            Component::Normal(name) if cfg!(windows) => {
                let text = name.to_string_lossy();
                text.contains(':') || text.ends_with([' ', '.'])
            }
            _ => false,
        }
    }) {
        return Err(io::Error::other("路径无效，请指定独立的本地文件或目录"));
    }
    let parents: Vec<_> = path.ancestors().skip(1).collect();
    parents.into_iter().rev().map(|p| open_plain(p, true)).collect()
}

fn require_unused(dst: &Path) -> io::Result<()> {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut file = dst.as_os_str().to_owned();
        file.push(suffix);
        match fs::symlink_metadata(&file) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            Ok(_) => return Err(io::Error::other(format!(
                "目标或关联日志已存在，拒绝覆盖：{}", Path::new(&file).display()
            ))),
        }
    }
    Ok(())
}

// 返回实际写入的逻辑长度及磁盘占用。隐藏文件和空目录都复制，遇到无法验证的项则放弃发布。
fn copy_tree(src: &Path, dst: &Path) -> io::Result<(u64, u64)> {
    let directory = fs::symlink_metadata(src)?.is_dir();
    let mut source = open_plain(src, directory)?;
    if directory {
        fs::create_dir(dst)?;
        let _target = open_plain(dst, true)?;
        let mut size = (0u64, 0u64);
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let (logical, disk) = copy_tree(&entry.path(), &dst.join(entry.file_name()))?;
            size.0 = size.0.saturating_add(logical);
            size.1 = size.1.saturating_add(disk);
        }
        return Ok(size);
    }
    let len = source.metadata()?.len();
    if get_free_disk_bytes(dst) < len {
        return Err(io::Error::other("目标盘空间不足"));
    }
    let mut target = File::create_new(dst)?;
    let copied = io::copy(&mut source, &mut target)?;
    target.sync_all()?;
    drop(target);
    if copied != len || compute_full_blake3(src)? != compute_full_blake3(dst)? {
        return Err(io::Error::other(format!("副本校验失败：{}", src.display())));
    }
    Ok((copied, get_file_size_info(dst).disk_bytes))
}

fn copy_legacy(rec: &TrashEntryRecord, audit: &AuditStore, dst: &Path) -> io::Result<(u64, u64)> {
    if !rec.id.starts_with("tr_") || !matches!(rec.status.as_str(), "legacy_review" | "restore_conflict")
        || rec.expires_at == "never"
    {
        return Err(io::Error::other("仅旧版待核对或还原冲突的暂存项允许这样另存"));
    }
    let src = Path::new(&rec.trash_path);
    let original = Path::new(&rec.original_path);
    let trash = cursor_trash_root(original, audit).map_err(io::Error::other)?;
    if !original.is_absolute() || src.parent().and_then(Path::parent) != Some(trash.as_path())
        || src.parent().and_then(Path::file_name) != Some(rec.operation_id.as_ref())
    {
        return Err(io::Error::other("旧版暂存路径与记录不一致，请人工核对"));
    }
    let _source_dirs = hold_parents(src)?;
    let _target_dirs = hold_parents(dst)?;
    let parent = dst.parent().ok_or_else(|| io::Error::other("缺少目标父目录"))?;
    let target = fs::canonicalize(parent)?.join(dst.file_name().unwrap());
    let key = storage_path_key(&target);
    let backup_root = fs::canonicalize(&trash)?;
    if [&backup_root, original].into_iter()
        .any(|root| is_path_same_or_descendant(Path::new(&key), Path::new(&storage_path_key(root))))
        || target.components().any(|c| c.as_os_str().to_string_lossy().eq_ignore_ascii_case(SAME_VOL_TRASH_DIR))
        || ["-wal", "-shm", "-journal"].iter().any(|suffix| key.ends_with(*suffix))
    {
        return Err(io::Error::other("请在原路径和暂存区之外选择独立的新路径"));
    }
    require_unused(dst)?;
    let stage = parent.join(format!(".diskwarden-copy-{}", Uuid::new_v4().simple()));
    fs::create_dir(&stage)?;
    let result = (|| {
        let _stage = open_plain(&stage, true)?;
        let payload = stage.join("payload");
        let size = copy_tree(src, &payload)?;
        require_unused(dst)?;
        rename_new(&payload, dst)?;
        Ok(size)
    })();
    // 只清理本次独占创建的临时目录，不对用户给定的源或目标执行删除。
    let _ = fs::remove_dir_all(&stage);
    result
}

pub(super) fn copy_to(id: &str, audit: &AuditStore, destination: &Path) -> Result<String, String> {
    let start = Instant::now();
    let _lock = lock_trash_entry(audit, id)?;
    let rec = audit.get_trash_entry(id).ok_or("无法读取旧暂存记录")?;
    let dst = std::path::absolute(destination).map_err(|e| e.to_string())?;
    let result = copy_legacy(&rec, audit, &dst);
    let (status, logical, disk, msg) = match &result {
        Ok((logical, disk)) => ("success", *logical, *disk, format!(
            "已另存旧版备份至 {}，原件及记录状态不变。旧版缺少完整清单，请核对内容。", dst.display()
        )),
        Err(e) => ("failed", 0, 0, format!("旧版备份另存失败：{e}")),
    };
    let duration = start.elapsed().as_secs_f64();
    let item = DiffItem {
        path: dst.display().to_string(), tool_id: "same_vol_trash".into(),
        strategy: "copy_legacy_backup".into(), status: status.into(),
        after_logical_bytes: logical, after_disk_bytes: disk,
        saved_disk_bytes: -i64::try_from(disk).unwrap_or(i64::MAX), duration_seconds: duration,
        message: msg.clone(), item_name: rec.name, ring: rec.ring,
        affected_paths: vec![AffectedPathDetail {
            path: rec.trash_path, outcome: if result.is_ok() { "copied" } else { "failed" }.into(),
            bytes: disk, target_path: Some(dst.display().to_string()), note: msg.clone(),
        }],
        ..Default::default()
    };
    let report = audit.record_event("trash_restore", "copy_legacy_backup", "旧版暂存另存",
        &msg, false, duration, vec![item], None, Some(rec.operation_id));
    if let Some(e) = report.audit_error {
        return Err(format!("{msg} 审计写入失败，请先核对目标，勿直接重试：{e}"));
    }
    result.map(|_| msg).map_err(|e| e.to_string())
}
