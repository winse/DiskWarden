use crate::foundation::executor::fast_purge::fast_purge_path;
use crate::foundation::guard::SafetyGuard;
use crate::foundation::platform_fs::is_reparse_point;
use crate::foundation::scanner::{
    compile_globset, is_32_hex_hash, now_unix_secs, scan_tree_aggregate, TreeAggregate,
};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct RetainCandidate {
    pub path: PathBuf,
    pub name: String,
    pub is_dir: bool,
    pub agg: TreeAggregate,
    pub keep_reason: Option<String>,
    pub locked: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RetainPlan {
    pub target_dir: PathBuf,
    pub kept: Vec<RetainCandidate>,
    pub evictable: Vec<RetainCandidate>,
    pub total_disk_bytes: u64,
    pub reclaimable_bytes: u64,
}

/// 按目录树深层最新 mtime 规划“保留最新 N 项”裁剪方案：
/// - `keep_latest_n`: 保留最新 N 个候选条目（如 `.dart_tool/flutter_build` 保留最新 1 个 32 位哈希目录）；
/// - `hash_dirs_only`: 为 true 时仅将 32 位十六进制目录纳入淘汰候选，其它非哈希目录/文件一律保留；
/// - `keep_file_globs`: 强制保留匹配的文件（如 `dart_plugin_registrant.dart`）；
/// - `min_age_hours`: 淘汰项必须超过冷却小时数，避免刚生成的构建被误裁。
pub fn plan_retain_latest_n(
    target_dir: &Path,
    keep_latest_n: usize,
    hash_dirs_only: bool,
    keep_file_globs: &[String],
    min_age_hours: u64,
    guard: Option<&SafetyGuard>,
) -> RetainPlan {
    let mut plan = RetainPlan {
        target_dir: target_dir.to_path_buf(),
        ..Default::default()
    };
    if !target_dir.is_dir() || is_reparse_point(target_dir) {
        return plan;
    }

    let keep_gs = compile_globset(keep_file_globs);
    let now = now_unix_secs();
    let min_age_secs = (min_age_hours as f64) * 3600.0;

    let Ok(rd) = fs::read_dir(target_dir) else {
        return plan;
    };

    let mut ranked_candidates: Vec<RetainCandidate> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if is_reparse_point(&p) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_dir = p.is_dir();
        let agg = scan_tree_aggregate(&p);
        plan.total_disk_bytes += agg.disk_bytes;

        if let Some(gs) = &keep_gs {
            if gs.is_match(&name) {
                plan.kept.push(RetainCandidate {
                    path: p,
                    name,
                    is_dir,
                    agg,
                    keep_reason: Some("匹配 keep_file_globs 保留规则".into()),
                    locked: false,
                });
                continue;
            }
        }

        if hash_dirs_only && (!is_dir || !is_32_hex_hash(&name)) {
            plan.kept.push(RetainCandidate {
                path: p,
                name,
                is_dir,
                agg,
                keep_reason: Some("非 32 位构建哈希目录，原样保留".into()),
                locked: false,
            });
            continue;
        }

        let locked = guard
            .map(|g| g.inspect_path(&p, false, false).0.iter().any(|e| e.is_hard_blocker))
            .unwrap_or(false);

        ranked_candidates.push(RetainCandidate {
            path: p,
            name,
            is_dir,
            agg,
            keep_reason: None,
            locked,
        });
    }

    // 按深层最新 mtime 降序排列（最新的在前）
    ranked_candidates.sort_by(|a, b| {
        b.agg
            .deep_latest_mtime
            .partial_cmp(&a.agg.deep_latest_mtime)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    for (idx, mut cand) in ranked_candidates.into_iter().enumerate() {
        if idx < keep_latest_n {
            cand.keep_reason = Some(format!("保留最新 Top {keep_latest_n}"));
            plan.kept.push(cand);
        } else if cand.locked {
            cand.keep_reason = Some("正被进程或保护哨兵锁定".into());
            plan.kept.push(cand);
        } else if min_age_secs > 0.0
            && cand.agg.deep_latest_mtime > 0.0
            && (now - cand.agg.deep_latest_mtime) < min_age_secs
        {
            cand.keep_reason = Some(format!("仍在 {min_age_hours}h 冷却期内"));
            plan.kept.push(cand);
        } else {
            plan.reclaimable_bytes += cand.agg.disk_bytes;
            plan.evictable.push(cand);
        }
    }

    plan
}

/// 执行保留最新 N 项裁剪（仅清理 `evictable` 条目）
pub fn execute_retain_latest_n(
    plan: &RetainPlan,
    dry_run: bool,
) -> (usize, u64, Vec<String>) {
    let mut removed = 0usize;
    let mut freed = 0u64;
    let mut errors = Vec::new();
    for item in &plan.evictable {
        if dry_run {
            removed += 1;
            freed += item.agg.disk_bytes;
            continue;
        }
        let st = fast_purge_path(&item.path, false, &[]);
        if st.errors.is_empty() {
            removed += 1;
            freed += item.agg.disk_bytes;
        } else {
            errors.extend(st.errors);
        }
    }
    (removed, freed, errors)
}
