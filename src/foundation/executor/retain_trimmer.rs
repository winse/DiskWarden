use crate::foundation::executor::fast_purge::{fast_purge_path, keep_plan};
use crate::foundation::guard::SafetyGuard;
use crate::foundation::platform_fs::is_reparse_point;
use crate::foundation::scanner::{
    compile_globset, is_32_hex_hash, now_unix_secs, scan_tree_aggregate, TreeAggregate,
};
use crate::foundation::types::GovernanceNode;
use std::fs;
use std::path::{Path, PathBuf};

/// GovernanceNode.metadata 键：RetainLatestN 可选子项白名单过滤 Glob（JSON 字符串数组）
pub const META_RETAIN_ENTRY_GLOBS: &str = "retain_entry_globs";

/// 判断子项 Glob 过滤列表是否等价于“匹配目录全部直接子项”
pub fn is_match_all_entry_globs(globs: &[String]) -> bool {
    let non_empty: Vec<&str> = globs
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if non_empty.is_empty() {
        return true;
    }
    non_empty
        .iter()
        .any(|g| matches!(*g, "*" | "*.*" | "**" | "**/*"))
}

/// 将具体子项过滤 Glob 编码为 metadata 值（若为全匹配 `*` 或空则返回 None）
pub fn encode_retain_entry_globs(globs: &[String]) -> Option<String> {
    if is_match_all_entry_globs(globs) {
        return None;
    }
    serde_json::to_string(globs).ok()
}

/// 从 GovernanceNode.metadata 解码 RetainLatestN 子项过滤 Glob
pub fn decode_retain_entry_globs(node: &GovernanceNode) -> Vec<String> {
    node.metadata
        .get(META_RETAIN_ENTRY_GLOBS)
        .and_then(|raw| serde_json::from_str::<Vec<String>>(raw).ok())
        .unwrap_or_default()
}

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
    pub error: Option<String>,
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
    let strict_handles = guard.map(|g| g.enable_restart_manager).unwrap_or(false);
    plan_retain_latest_n_strict(
        target_dir,
        keep_latest_n,
        hash_dirs_only,
        keep_file_globs,
        min_age_hours,
        guard,
        strict_handles,
    )
}

/// 严格模式「保留最新 N 项」规划：`strict_handles = true` 时对每个候选条目强制执行 RestartManager + Win32 内核共享句柄探测
pub fn plan_retain_latest_n_strict(
    target_dir: &Path,
    keep_latest_n: usize,
    hash_dirs_only: bool,
    keep_file_globs: &[String],
    min_age_hours: u64,
    guard: Option<&SafetyGuard>,
    strict_handles: bool,
) -> RetainPlan {
    plan_retain_latest_n_with_globs(
        target_dir,
        keep_latest_n,
        hash_dirs_only,
        &[],
        keep_file_globs,
        min_age_hours,
        guard,
        strict_handles,
        &[],
    )
}

/// 支持子项白名单过滤 (`entry_globs`) 与关联进程存活期提示 (`hint_process_names`) 的完整「保留最新 N 项」规划：
/// - 当 `entry_globs` 非空且非通配全集 `*` 时，**仅对命中 `entry_globs` 的直接子项进行统计、排序与裁剪**，
///   目录中其他无关文件/子目录完全跳过不读取、不计入体积、绝不误删（例如在 `%TEMP%` 中仅裁剪 `flutter_tools*`）。
pub fn plan_retain_latest_n_with_globs(
    target_dir: &Path,
    keep_latest_n: usize,
    hash_dirs_only: bool,
    entry_globs: &[String],
    keep_file_globs: &[String],
    min_age_hours: u64,
    guard: Option<&SafetyGuard>,
    strict_handles: bool,
    hint_process_names: &[String],
) -> RetainPlan {
    let mut plan = RetainPlan {
        target_dir: target_dir.to_path_buf(),
        ..Default::default()
    };
    if !target_dir.is_dir() || is_reparse_point(target_dir) {
        return plan;
    }

    let entry_gs = if is_match_all_entry_globs(entry_globs) {
        None
    } else {
        match compile_globset(entry_globs) {
            Some(gs) => Some(gs),
            // 非空但无法编译为有效 GlobSet 时安全退回空计划，绝不退化为全目录匹配
            None => return plan,
        }
    };

    let keep_gs = match keep_plan::strict_globs(keep_file_globs) {
        Ok(g) => g,
        Err(e) => {
            plan.error = Some(e);
            return plan;
        }
    };
    let now = now_unix_secs();
    let min_age_secs = (min_age_hours as f64) * 3600.0;

    let rd = match fs::read_dir(target_dir) {
        Ok(rd) => rd,
        Err(e) => {
            plan.error = Some(format!("无法读取 {}: {e}", target_dir.display()));
            return plan;
        }
    };

    let mut ranked_candidates: Vec<RetainCandidate> = Vec::new();
    for entry in rd {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                plan.error = Some(format!("无法列出 {}: {e}", target_dir.display()));
                return plan;
            }
        };
        let p = entry.path();
        if is_reparse_point(&p) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(egs) = &entry_gs {
            if !egs.is_match(&name) {
                continue;
            }
        }
        let is_dir = p.is_dir();
        let agg = scan_tree_aggregate(&p);
        plan.total_disk_bytes += agg.disk_bytes;

        if keep_gs.is_match(&name) || name.eq_ignore_ascii_case(".diskwarden.toml")
            || name.eq_ignore_ascii_case(".diskwardenkeep")
        {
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
            .map(|g| {
                let run_rm = strict_handles || g.enable_restart_manager;
                let mut blocked = g
                    .inspect_path_strict(&p, false, run_rm, run_rm)
                    .0
                    .iter()
                    .any(|e| e.is_hard_blocker);
                if !blocked && strict_handles && !hint_process_names.is_empty() {
                    blocked = g
                        .check_hint_process_lifetime_lock(
                            hint_process_names,
                            &p,
                            agg.deep_latest_mtime,
                            now,
                        )
                        .iter()
                        .any(|e| e.is_hard_blocker);
                }
                blocked
            })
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

    // 按深层最新 mtime 降序排列（最新的在前；mtime 相同时按名称降序保证稳定性）
    ranked_candidates.sort_by(|a, b| {
        b.agg
            .deep_latest_mtime
            .partial_cmp(&a.agg.deep_latest_mtime)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.name.cmp(&a.name))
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
            let parts = match keep_plan::select(target_dir, &cand.path, keep_file_globs) {
                Ok(s) => s,
                Err(e) => {
                    plan.error = Some(e);
                    plan.evictable.clear();
                    plan.reclaimable_bytes = 0;
                    return plan;
                }
            };
            let child = |p: PathBuf, kept: bool| RetainCandidate {
                name: p.file_name().unwrap_or_default().to_string_lossy().into_owned(),
                is_dir: p.is_dir(),
                agg: scan_tree_aggregate(&p),
                path: p,
                keep_reason: kept.then(|| "按保留清单保留".to_string()),
                locked: false,
            };
            plan.kept.extend(parts.kept.into_iter().map(|p| child(p, true)));
            for path in parts.removable {
                let item = child(path, false);
                plan.reclaimable_bytes += item.agg.disk_bytes;
                plan.evictable.push(item);
            }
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
    if let Some(e) = &plan.error {
        return (0, 0, vec![e.clone()]);
    }
    let mut errors = Vec::new();
    for item in &plan.evictable {
        if dry_run {
            removed += 1;
            freed += item.agg.disk_bytes;
            continue;
        }
        let st = fast_purge_path(&item.path, false, &[]);
        freed += st.bytes_removed;
        if st.errors.is_empty() {
            removed += usize::from(st.files_removed + st.dirs_removed > 0);
        } else {
            errors.extend(st.errors);
        }
    }
    (removed, freed, errors)
}
