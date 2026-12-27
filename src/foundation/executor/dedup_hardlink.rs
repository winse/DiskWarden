use crate::foundation::fingerprint::{are_already_hardlinked, compute_full_blake3};
use crate::foundation::platform_fs::{
    get_file_identity, get_file_size_info, is_reparse_point, same_volume, storage_path_key,
    walk_tree_visit,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// 演练按本次选择的全部路径计算。只移除部分硬链接时仍有其他路径占用该文件。
pub(super) fn predicted_release(roots: &[PathBuf]) -> u64 {
    let mut total = 0u64;
    let mut linked = HashMap::new();
    let mut visit = |path: &Path, bytes: u64| {
        let Some(id) = get_file_identity(path) else { return };
        if id.num_links <= 1 {
            total = total.saturating_add(bytes);
        } else {
            let names = linked.entry((id.volume_serial, id.file_index))
                .or_insert_with(HashSet::new);
            if names.insert(storage_path_key(path)) && names.len() == id.num_links as usize {
                total = total.saturating_add(bytes);
            }
        }
    };
    let selected: HashMap<_, _> = roots.iter().map(|p| (storage_path_key(p), p)).collect();
    for (key, path) in &selected {
        if is_reparse_point(path) || Path::new(key).ancestors().skip(1)
            .any(|p| p.to_str().is_some_and(|k| selected.contains_key(k)))
        {
            continue;
        }
        if path.is_dir() {
            walk_tree_visit(path, |entry| visit(&entry.path, entry.disk_bytes));
        } else if path.is_file() {
            visit(path, get_file_size_info(path).disk_bytes);
        }
    }
    total
}

#[derive(Debug, Clone)]
pub struct HardlinkDedupResult {
    pub primary_path: String,
    pub deduplicated_paths: Vec<String>,
    pub skipped_paths: Vec<(String, String)>,
    pub saved_bytes: u64,
}

/// 同盘大权重硬链接去重：
/// 1. 校验同分区、非 ReparsePoint、尚未硬链接、文件字节大小一致；
/// 2. 对主文件与每个副本做全量 BLAKE3 字节级复核（杜绝采样哈希碰撞）；
/// 3. 保留临时备份直至新链接可用，仅在旧文件的最后一个链接移除后计入释放量。
pub fn execute_hardlink_dedup(
    primary: &Path,
    duplicates: &[&Path],
    dry_run: bool,
) -> Result<HardlinkDedupResult, String> {
    if !primary.is_file() || is_reparse_point(primary) {
        return Err(format!("主权重文件无效: {}", primary.display()));
    }
    let primary_len = fs::metadata(primary)
        .map_err(|e| e.to_string())?
        .len();
    let primary_hash = compute_full_blake3(primary)
        .map_err(|e| format!("计算主文件全量 BLAKE3 失败: {e}"))?;

    let mut res = HardlinkDedupResult {
        primary_path: primary.to_string_lossy().into_owned(),
        deduplicated_paths: Vec::new(),
        skipped_paths: Vec::new(),
        saved_bytes: 0,
    };

    for &dup in duplicates {
        if dup == primary {
            continue;
        }
        if !dup.is_file() || is_reparse_point(dup) {
            res.skipped_paths
                .push((dup.display().to_string(), "非普通文件".into()));
            continue;
        }
        if !same_volume(primary, dup) {
            res.skipped_paths.push((
                dup.display().to_string(),
                "与主文件不在同一分区（不支持 NTFS 硬链接，请改用跨盘副本清理）".into(),
            ));
            continue;
        }
        if are_already_hardlinked(primary, dup) {
            res.skipped_paths
                .push((dup.display().to_string(), "已指向同一物理硬链接，无需重复合并".into()));
            continue;
        }
        let dup_len = match fs::metadata(dup) {
            Ok(m) => m.len(),
            Err(e) => {
                res.skipped_paths
                    .push((dup.display().to_string(), format!("读取元数据失败: {e}")));
                continue;
            }
        };
        if dup_len != primary_len {
            res.skipped_paths
                .push((dup.display().to_string(), "文件体积不一致，拒绝合并".into()));
            continue;
        }
        let dup_hash = match compute_full_blake3(dup) {
            Ok(h) => h,
            Err(e) => {
                res.skipped_paths
                    .push((dup.display().to_string(), format!("计算全量 BLAKE3 失败: {e}")));
                continue;
            }
        };
        if dup_hash != primary_hash {
            res.skipped_paths.push((
                dup.display().to_string(),
                "全量 BLAKE3 内容复核不一致，拒绝合并".into(),
            ));
            continue;
        }

        if dry_run {
            res.deduplicated_paths.push(dup.display().to_string());
            continue;
        }

        let backup = dup.with_file_name(format!(".dw_dedup_{}.bak", uuid::Uuid::new_v4()));
        if let Err(e) = super::same_vol_trash::rename_new(dup, &backup) {
            res.skipped_paths.push((
                dup.display().to_string(),
                format!("重命名备份失败（可能被进程锁定）: {e}"),
            ));
            continue;
        }
        match fs::hard_link(primary, dup) {
            Ok(()) => {
                let released = if get_file_identity(&backup).is_some_and(|id| id.num_links == 1) {
                    get_file_size_info(&backup).disk_bytes
                } else {
                    0
                };
                res.deduplicated_paths.push(dup.display().to_string());
                match fs::remove_file(&backup) {
                    Ok(()) => res.saved_bytes = res.saved_bytes.saturating_add(released),
                    Err(e) => res.skipped_paths.push((
                        backup.display().to_string(),
                        format!("链接已生效，未能移除旧副本，暂不计入释放量: {e}"),
                    )),
                }
            }
            Err(e) => {
                let reason = match super::same_vol_trash::rename_new(&backup, dup) {
                    Ok(()) => format!("创建 NTFS 硬链接失败并已回滚: {e}"),
                    Err(err) => format!("链接失败 {e}，回滚失败 {err}，原件位于 {}", backup.display()),
                };
                res.skipped_paths.push((dup.display().to_string(), reason));
            }
        }
    }

    if dry_run {
        let selected: Vec<_> = res.deduplicated_paths.iter().map(PathBuf::from).collect();
        res.saved_bytes = predicted_release(&selected);
    }
    Ok(res)
}
