use crate::foundation::platform_fs::{
    clear_readonly_attr, is_reparse_point, remove_directory_junction,
};
use crate::foundation::scanner::compile_globset;
use globset::GlobSet;
use rayon::prelude::*;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Default)]
pub struct FastPurgeStats {
    pub files_removed: u64,
    pub dirs_removed: u64,
    pub junctions_detached: u64,
    pub kept_items: u64,
    pub errors: Vec<String>,
}

/// Rayon 多线程极速安全删除：
/// - 遇到 NTFS ReparsePoint/Junction 仅断开联接本身，绝不递归穿透真实目标；
/// - 自动清除 Windows FILE_ATTRIBUTE_READONLY（解决 .git/objects/pack 与 Gradle JAR 拒删）；
/// - 支持 `clear_children_only` 保留空父目录；
/// - 支持 `keep_globs` 保留租约声明的交付物文件。
pub fn fast_purge_path(
    target: &Path,
    clear_children_only: bool,
    keep_globs: &[String],
) -> FastPurgeStats {
    let mut stats = FastPurgeStats::default();
    if !target.exists() && fs::symlink_metadata(target).is_err() {
        return stats;
    }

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
        clear_readonly_attr(target);
        match fs::remove_file(target) {
            Ok(()) => stats.files_removed += 1,
            Err(e) => stats.errors.push(format!("{}: {e}", target.display())),
        }
        return stats;
    }

    let keep_set = compile_globset(keep_globs);
    if keep_set.is_some() {
        // 含交付物保留规则：递归定向清理非保留文件与空目录，绝不删除匹配 keep_globs 的交付物
        let kept = purge_dir_with_keep(target, target, keep_set.as_ref().unwrap(), &mut stats);
        if !clear_children_only && !kept {
            clear_readonly_attr(target);
            if fs::remove_dir(target).is_ok() {
                stats.dirs_removed += 1;
            }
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
    let junc_ctr = AtomicU64::new(0);

    let errs: Vec<String> = children
        .par_iter()
        .filter_map(|child| {
            let mut local_errs = Vec::new();
            purge_recursive_atomic(child, &files_ctr, &dirs_ctr, &junc_ctr, &mut local_errs);
            if local_errs.is_empty() {
                None
            } else {
                Some(local_errs.join("; "))
            }
        })
        .collect();

    stats.files_removed = files_ctr.load(Ordering::Relaxed);
    stats.dirs_removed = dirs_ctr.load(Ordering::Relaxed);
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

fn purge_recursive_atomic(
    path: &Path,
    files_ctr: &AtomicU64,
    dirs_ctr: &AtomicU64,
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
        clear_readonly_attr(path);
        match fs::remove_file(path) {
            Ok(()) => {
                files_ctr.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => errs.push(format!("{}: {e}", path.display())),
        }
        return;
    }
    if meta.is_dir() {
        clear_readonly_attr(path);
        if let Ok(rd) = fs::read_dir(path) {
            for entry in rd.flatten() {
                purge_recursive_atomic(&entry.path(), files_ctr, dirs_ctr, junc_ctr, errs);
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

/// 返回 true 表示当前子树中保留了至少一个匹配 keep_globs 的交付物
fn purge_dir_with_keep(
    root: &Path,
    dir: &Path,
    keep_set: &GlobSet,
    stats: &mut FastPurgeStats,
) -> bool {
    let mut kept_any = false;
    let Ok(rd) = fs::read_dir(dir) else {
        return true;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let rel = p.strip_prefix(root).unwrap_or(&p);
        let rel_slash = rel.to_string_lossy().replace('\\', "/");
        let fname = entry.file_name().to_string_lossy().into_owned();
        if keep_set.is_match(&rel_slash) || keep_set.is_match(&fname) {
            stats.kept_items += 1;
            kept_any = true;
            continue;
        }
        if is_reparse_point(&p) {
            if remove_directory_junction(&p).is_ok() {
                stats.junctions_detached += 1;
            }
            continue;
        }
        if p.is_dir() {
            let child_kept = purge_dir_with_keep(root, &p, keep_set, stats);
            if child_kept {
                kept_any = true;
            } else {
                clear_readonly_attr(&p);
                if fs::remove_dir(&p).is_ok() {
                    stats.dirs_removed += 1;
                }
            }
        } else {
            clear_readonly_attr(&p);
            match fs::remove_file(&p) {
                Ok(()) => stats.files_removed += 1,
                Err(e) => stats.errors.push(format!("{}: {e}", p.display())),
            }
        }
    }
    kept_any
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
