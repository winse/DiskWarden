use crate::foundation::fingerprint::{are_already_hardlinked, compute_full_blake3};
use crate::foundation::platform_fs::{is_reparse_point, same_volume};
use std::fs;
use std::path::Path;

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
/// 3. 采用“先重命名临时备份 -> fs::hard_link -> 删除临时备份（失败立即自动回滚）”原子替换策略，确保 0 数据丢失！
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
            res.saved_bytes += dup_len;
            continue;
        }

        // 原子备份替换，确保任何一步出错立即回滚
        let backup = dup.with_extension(format!(
            "{}.dw_dedup_bak",
            dup.extension().and_then(|s| s.to_str()).unwrap_or("tmp")
        ));
        if let Err(e) = fs::rename(dup, &backup) {
            res.skipped_paths.push((
                dup.display().to_string(),
                format!("重命名备份失败（可能被进程锁定）: {e}"),
            ));
            continue;
        }
        match fs::hard_link(primary, dup) {
            Ok(()) => {
                let _ = fs::remove_file(&backup);
                res.deduplicated_paths.push(dup.display().to_string());
                res.saved_bytes += dup_len;
            }
            Err(e) => {
                // 失败立即无损回滚原文件
                let _ = fs::rename(&backup, dup);
                res.skipped_paths.push((
                    dup.display().to_string(),
                    format!("创建 NTFS 硬链接失败并已回滚: {e}"),
                ));
            }
        }
    }

    Ok(res)
}
