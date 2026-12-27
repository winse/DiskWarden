use crate::foundation::platform_fs::{
    clear_readonly_attr, is_reparse_point, remove_directory_junction,
};
#[path = "keep_plan.rs"]
pub(crate) mod keep_plan;
pub use keep_plan::plan_kept_paths;
use rayon::prelude::*;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Default)]
pub struct FastPurgeStats {
    pub files_removed: u64,
    pub dirs_removed: u64,
    pub bytes_removed: u64,
    pub junctions_detached: u64,
    pub kept_items: u64,
    pub errors: Vec<String>,
}

/// Rayon 多线程极速安全删除：
/// - 保护 NTFS ReparsePoint/Junction，绝不递归穿透真实目标；
/// - 自动清除 Windows FILE_ATTRIBUTE_READONLY（解决 .git/objects/pack 与 Gradle JAR 拒删）；
/// - 支持 `clear_children_only` 保留空父目录；
/// - 支持 `keep_globs` 保留租约声明的交付物文件。
pub fn fast_purge_path(
    target: &Path,
    clear_children_only: bool,
    keep_globs: &[String],
) -> FastPurgeStats {
    purge_member(target, target, clear_children_only, keep_globs)
}

pub(super) fn purge_member(
    base: &Path, target: &Path, clear_children_only: bool, keep_globs: &[String],
) -> FastPurgeStats {
    let mut stats = FastPurgeStats::default();
    if !target.exists() && fs::symlink_metadata(target).is_err() {
        return stats;
    }

    // 即使当前目标没有 glob，也必须先找出子目录自己的保护声明。
    match keep_plan::select(base, target, keep_globs) {
        Err(e) => stats.errors.push(e),
        Ok(plan) => {
            stats.kept_items = plan.kept.len() as u64;
            for p in plan.removable {
                let r = purge_selected(&p, clear_children_only && p == target);
                stats.files_removed += r.files_removed;
                stats.dirs_removed += r.dirs_removed;
                stats.bytes_removed += r.bytes_removed;
                stats.junctions_detached += r.junctions_detached;
                stats.errors.extend(r.errors);
            }
        }
    }
    stats
}

fn purge_selected(target: &Path, clear_children_only: bool) -> FastPurgeStats {
    let mut stats = FastPurgeStats::default();
    if is_reparse_point(target) {
        if let Err(e) = remove_directory_junction(target) {
            stats.errors.push(format!("{}: {e}", target.display()));
        } else {
            stats.junctions_detached += 1;
        }
        return stats;
    }

    let meta = match fs::symlink_metadata(target) {
        Ok(m) => m,
        Err(e) => {
            stats.errors.push(format!("{}: {e}", target.display()));
            return stats;
        }
    };

    if meta.is_file() || meta.file_type().is_symlink() {
        match remove_file_counted(target) {
            Ok(len) => {
                stats.files_removed += 1;
                stats.bytes_removed += len;
            }
            Err(e) => stats.errors.push(format!("{}: {e}", target.display())),
        }
        return stats;
    }

    // 无保留规则：先收集一级子项并用 Rayon 并行极速销毁
    let Ok(rd) = fs::read_dir(target) else {
        stats
            .errors
            .push(format!("无法读取目录: {}", target.display()));
        return stats;
    };
    let children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();

    let files_ctr = AtomicU64::new(0);
    let dirs_ctr = AtomicU64::new(0);
    let bytes_ctr = AtomicU64::new(0);
    let junc_ctr = AtomicU64::new(0);

    let errs: Vec<String> = children
        .par_iter()
        .filter_map(|child| {
            let mut local_errs = Vec::new();
            purge_recursive_atomic(
                child,
                &files_ctr,
                &dirs_ctr,
                &bytes_ctr,
                &junc_ctr,
                &mut local_errs,
            );
            if local_errs.is_empty() {
                None
            } else {
                Some(local_errs.join("; "))
            }
        })
        .collect();

    stats.files_removed = files_ctr.load(Ordering::Relaxed);
    stats.dirs_removed = dirs_ctr.load(Ordering::Relaxed);
    stats.bytes_removed = bytes_ctr.load(Ordering::Relaxed);
    stats.junctions_detached = junc_ctr.load(Ordering::Relaxed);
    stats.errors = errs;

    if !clear_children_only {
        clear_readonly_attr(target);
        if let Err(e) = fs::remove_dir(target) {
            if target.exists() {
                stats.errors.push(format!("{}: {e}", target.display()));
            }
        } else {
            stats.dirs_removed += 1;
        }
    }

    stats
}

// 同批并发删除两个别名时，必须等上一次删除结束后再查链接数，否则最后一个也会算成 0。
fn remove_file_counted(path: &Path) -> io::Result<u64> {
    use crate::foundation::platform_fs::get_file_identity;
    static LINK_REMOVAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let initial = get_file_identity(path);
    let _guard = initial.as_ref().filter(|id| id.num_links > 1)
        .map(|_| LINK_REMOVAL.lock().unwrap_or_else(|poison| poison.into_inner()));
    let last_link = if _guard.is_some() {
        get_file_identity(path).is_some_and(|id| id.num_links == 1)
    } else {
        initial.is_some_and(|id| id.num_links == 1)
    };
    let len = if last_link { crate::platform_fs::get_file_size_info(path).disk_bytes } else { 0 };
    clear_readonly_attr(path);
    fs::remove_file(path)?;
    Ok(len)
}

fn purge_recursive_atomic(
    path: &Path,
    files_ctr: &AtomicU64,
    dirs_ctr: &AtomicU64,
    bytes_ctr: &AtomicU64,
    junc_ctr: &AtomicU64,
    errs: &mut Vec<String>,
) {
    if is_reparse_point(path) {
        if let Err(e) = remove_directory_junction(path) {
            errs.push(format!("{}: {e}", path.display()));
        } else {
            junc_ctr.fetch_add(1, Ordering::Relaxed);
        }
        return;
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return,
    };
    if meta.is_file() || meta.file_type().is_symlink() {
        match remove_file_counted(path) {
            Ok(len) => {
                files_ctr.fetch_add(1, Ordering::Relaxed);
                bytes_ctr.fetch_add(len, Ordering::Relaxed);
            }
            Err(e) => errs.push(format!("{}: {e}", path.display())),
        }
        return;
    }
    if meta.is_dir() {
        clear_readonly_attr(path);
        if let Ok(rd) = fs::read_dir(path) {
            for entry in rd.flatten() {
                purge_recursive_atomic(
                    &entry.path(),
                    files_ctr,
                    dirs_ctr,
                    bytes_ctr,
                    junc_ctr,
                    errs,
                );
            }
        }
        match fs::remove_dir(path) {
            Ok(()) => {
                dirs_ctr.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => errs.push(format!("{}: {e}", path.display())),
        }
    }
}

/// 批量并行删除一组独立路径（用于 %TEMP% 批次聚合节点）
pub fn fast_purge_batch(paths: &[PathBuf]) -> FastPurgeStats {
    let results: Vec<FastPurgeStats> = paths
        .par_iter()
        .map(|p| fast_purge_path(p, false, &[]))
        .collect();
    let mut total = FastPurgeStats::default();
    for r in results {
        total.files_removed += r.files_removed;
        total.dirs_removed += r.dirs_removed;
        total.bytes_removed += r.bytes_removed;
        total.junctions_detached += r.junctions_detached;
        total.kept_items += r.kept_items;
        total.errors.extend(r.errors);
    }
    total
}

/// 安全移除空父目录（不报错）
pub fn remove_dir_if_empty(dir: &Path) -> io::Result<()> {
    let is_empty = fs::read_dir(dir)?.next().is_none();
    if is_empty {
        fs::remove_dir(dir)?;
    }
    Ok(())
}
