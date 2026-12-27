use crate::adapters::get_adapter;
use crate::domains::agent_sprawl::sandbox_caches::{
    is_sandbox_cache_node, recompute_sandbox_cache_rollup, sandbox_cache_stats, META_SANDBOX_CACHE,
    META_SANDBOX_NAME, META_SANDBOX_ROOT,
};
use crate::domains::agent_sprawl::{scan_git_worktrees, scan_playwright_browsers};
use crate::domains::agent_state::{scan_cursor_zombie_workspaces, DEFAULT_RING1_L0_MIN_AGE_HOURS};
use crate::domains::model_hub::{
    try_scan_hf_incompletes, scan_ollama_partials_fast, DEFAULT_PARTIAL_MIN_AGE_HOURS,
};
use crate::domains::pattern_and_caches::{
    scan_custom_rule, scan_single_retain_target, scan_single_workspace_artifact,
    scan_temp_rules_batch, scan_workspace_subdir_pattern_dir,
};
use crate::domains::recompute_report_summaries;
use crate::foundation::audit_store::AuditStore;
use crate::foundation::executor::retain_trimmer::{decode_retain_entry_globs, META_RETAIN_ENTRY_GLOBS};
use crate::foundation::guard::{
    NodeGuardContext, SafetyGuard, META_HINT_PROCESSES, META_OWNER_PROCESSES, META_PARENT_WORKSPACE,
};
use crate::foundation::platform_fs::{
    extract_drive_key, is_reparse_point, is_system_path, list_disk_drives, normalize_path_key, storage_path_key,
};
use crate::foundation::rule_manager::is_forbidden_rule_target;
use crate::foundation::scanner::{now_unix_secs, scan_tree_aggregate, shallow_mtime};
use crate::foundation::types::{
    DriveWatermarkStatus, FullGovernanceReport, GovernanceAction, GovernanceNode, GuardianConfig,
    RestoreCostTier, RingKind, RulesConfig, TempRuleSpec, ThermalTier,
};
use crate::models::{DiffItem, DiffReport};
use chrono::{DateTime, Utc};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::env;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// 节点元数据键：标注该节点曾被历史清理过多少次、累计释放多少字节与上次清理时间
pub const META_HISTORY_CLEAN_COUNT: &str = "history_clean_count";
pub const META_HISTORY_TOTAL_FREED: &str = "history_total_freed_bytes";
pub const META_HISTORY_LAST_CLEANED: &str = "history_last_cleaned_at";
pub(crate) const META_HISTORY_DRIVE: &str = "history_drive";

/// 持久化在 operations.db (`cleanup_history_targets`) 中的历史清理目录/热点记录
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupHistoryTarget {
    pub target_key: String,
    /// "temp_rule" | "custom_rule" | "retain_dir" | "workspace_artifact_dir" | "workspace_subdir_pattern"
    /// | "exact_dir" | "ollama_partial" | "hf_incomplete" | "playwright" | "cursor_zombie_ws" | "git_worktree_prune"
    pub target_kind: String,
    pub ring: String,
    pub provider_id: String,
    pub name: String,
    pub path: String,
    pub drive: String,
    pub tier: String,
    pub action: String,
    pub clear_children_only: bool,
    pub retain_keep_n: Option<usize>,
    pub retain_hash_dirs_only: bool,
    pub min_age_hours: u64,
    pub keep_file_globs: Vec<String>,
    pub retain_entry_globs: Vec<String>,
    pub metadata: HashMap<String, String>,
    pub clean_count: u64,
    pub total_freed_bytes: u64,
    pub last_freed_bytes: u64,
    pub last_cleaned_at: Option<String>,
    pub last_seen_bytes: u64,
    pub last_seen_at: String,
    pub last_probed_at: Option<String>,
    pub consecutive_misses: u64,
    /// "cleanup"（真实清理过，最高优先级） | "scan_hotspot"（历史扫描发现的可回收热点）
    pub source: String,
}

#[derive(Debug, Clone)]
pub struct CleanupHistoryUpsert {
    pub target_key: String,
    pub target_kind: String,
    pub ring: String,
    pub provider_id: String,
    pub name: String,
    pub path: String,
    pub drive: String,
    pub tier: String,
    pub action: String,
    pub clear_children_only: bool,
    pub retain_keep_n: Option<usize>,
    pub retain_hash_dirs_only: bool,
    pub min_age_hours: u64,
    pub keep_file_globs: Vec<String>,
    pub retain_entry_globs: Vec<String>,
    pub metadata: HashMap<String, String>,
    pub freed_bytes: i64,
    pub seen_bytes: u64,
    pub observed_at: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CleanupHistorySummary {
    pub total_targets: usize,
    pub cleaned_targets: usize,
    pub l0_targets: usize,
    pub l2_targets: usize,
    pub cumulative_freed_bytes: i64,
    pub cached_l2_alert_bytes: u64,
    pub top_targets: Vec<CleanupHistoryTarget>,
}

#[derive(Debug, Clone, Default)]
pub struct HistoryProbeResult {
    pub nodes: Vec<GovernanceNode>,
    pub probed_count: usize,
    pub hit_count: usize,
    pub miss_count: usize,
    pub probed_paths: HashSet<String>,
    pub probed_rule_ids: HashSet<String>,
    pub unreadable_targets: HashSet<String>,
    pub duration_seconds: f64,
}

pub fn build_target_key(target_kind: &str, provider_id: &str, path: &str) -> String {
    let norm = normalize_path_key(Path::new(path));
    format!(
        "{}|{}|{}",
        target_kind.trim().to_ascii_lowercase(),
        provider_id.trim().to_ascii_lowercase(),
        norm
    )
}

/// 从治理节点 + 执行动作提取持久化历史目标配方（供 CleanupExecutor 与全盘扫描热点记忆复用）
pub fn history_upsert_from_node(
    node: &GovernanceNode,
    action: GovernanceAction,
    rules: &RulesConfig,
    freed_bytes: i64,
) -> Option<CleanupHistoryUpsert> {
    if node.path.trim().is_empty()
        || node.path.contains("://")
        || matches!(
            action,
            GovernanceAction::ManualOnly | GovernanceAction::HardlinkDedup
        )
    {
        return None;
    }

    let mut path_str = node.path.clone();
    let mut metadata = HashMap::new();
    for k in [
        META_OWNER_PROCESSES,
        META_HINT_PROCESSES,
        META_PARENT_WORKSPACE,
        META_RETAIN_ENTRY_GLOBS,
        META_SANDBOX_CACHE,
        META_SANDBOX_ROOT,
        META_SANDBOX_NAME,
        "main_repo",
    ] {
        if let Some(v) = node.metadata.get(k) {
            metadata.insert(k.to_string(), v.clone());
        }
    }

    let is_sb_cache = is_sandbox_cache_node(node);
    let target_kind: String = if is_sb_cache && node.id.starts_with("r2:sbcache:temp:") {
        "sandbox_temp_dir".into()
    } else if node.id.starts_with("r3:temp:")
        || (!is_sb_cache && rules.temp_rules.iter().any(|r| r.id == node.provider_id))
    {
        "temp_rule".into()
    } else if node.id.starts_with("r3:custom:")
        || rules.custom_rules.iter().any(|r| r.id == node.provider_id)
    {
        "custom_rule".into()
    } else if node.id.starts_with("r3:retain:")
        || (is_sb_cache && action == GovernanceAction::RetainLatestN)
        || (!is_sb_cache && rules.retain_rules.iter().any(|r| r.id == node.provider_id))
        || action == GovernanceAction::RetainLatestN
    {
        if !metadata.contains_key(META_PARENT_WORKSPACE) {
            if let Some(rr) = rules.retain_rules.iter().find(|r| r.id == node.provider_id) {
                if let Some(proj) = derive_project_dir_from_suffix(Path::new(&path_str), &rr.target_rel_suffix) {
                    metadata.insert(META_PARENT_WORKSPACE.into(), proj.to_string_lossy().into_owned());
                }
            }
        }
        "retain_dir".into()
    } else if node.id.starts_with("r2:sbcache:ws:")
        || node.id.starts_with("r3:ws:")
        || (!is_sb_cache && rules.workspace_artifact_rules.iter().any(|r| r.id == node.provider_id))
    {
        if let Some(ar) = rules
            .workspace_artifact_rules
            .iter()
            .find(|r| r.id == node.provider_id)
        {
            if ar.kind == "subdir_pattern" {
                // subdir_pattern（例如 .dart_tool/*verify*）：记住父目录 .dart_tool 以便下次直接扫该目录内新增匹配文件
                if let Some(parent) = Path::new(&path_str).parent() {
                    if let Some(parent_rel) = &ar.parent_dir {
                        if !metadata.contains_key(META_PARENT_WORKSPACE) {
                            if let Some(proj) = derive_project_dir_from_suffix(parent, parent_rel) {
                                metadata.insert(
                                    META_PARENT_WORKSPACE.into(),
                                    proj.to_string_lossy().into_owned(),
                                );
                            }
                        }
                    }
                    path_str = parent.to_string_lossy().into_owned();
                }
                "workspace_subdir_pattern".into()
            } else {
                if !metadata.contains_key(META_PARENT_WORKSPACE) {
                    if let Some(rel) = &ar.rel_path {
                        if let Some(proj) = derive_project_dir_from_suffix(Path::new(&path_str), rel) {
                            metadata.insert(
                                META_PARENT_WORKSPACE.into(),
                                proj.to_string_lossy().into_owned(),
                            );
                        }
                    }
                }
                "workspace_artifact_dir".into()
            }
        } else {
            "workspace_artifact_dir".into()
        }
    } else if node.id.starts_with("r4:ollama:partial:") {
        "ollama_partial".into()
    } else if node.id.starts_with("r4:hf:incomplete:") {
        "hf_incomplete".into()
    } else if node.id == "r2:ms_playwright" || node.provider_id == "ms_playwright" {
        "playwright".into()
    } else if node.id == "r1:cursor:zombie_workspace_storage" {
        "cursor_zombie_ws".into()
    } else if node.id.starts_with("r2:wt_prune:") || action == GovernanceAction::GitWorktreePrune {
        "git_worktree_prune".into()
    } else {
        // exact_dir：必须为真实本机单目录路径（不含多成员聚合批次），且绝不录入系统关键目录/盘符根/用户主目录
        if !node.member_paths.is_empty()
            || !is_system_path(&path_str)
            || is_forbidden_rule_target(Path::new(&path_str)).is_some()
        {
            return None;
        }
        // 第一环客户端子目录：补全宿主进程名
        if node.ring == RingKind::AgentState && !metadata.contains_key(META_OWNER_PROCESSES) {
            if let Some(adapter) = get_adapter(&node.provider_id) {
                let procs = adapter.process_names();
                if !procs.is_empty() {
                    metadata.insert(META_OWNER_PROCESSES.into(), procs.join(","));
                }
            }
        }
        "exact_dir".into()
    };

    let drive = extract_drive_key(&path_str).unwrap_or_default();
    let tier = match node.initial_tier {
        RestoreCostTier::L0 => "L0",
        RestoreCostTier::L2 => "L2",
        RestoreCostTier::L3 => match node.effective_tier {
            RestoreCostTier::L0 => "L0",
            RestoreCostTier::L2 => "L2",
            RestoreCostTier::L3 => "L2",
        },
    };
    let target_key = build_target_key(&target_kind, &node.provider_id, &path_str);
    let retain_entry_globs = decode_retain_entry_globs(node);

    Some(CleanupHistoryUpsert {
        target_key,
        target_kind,
        ring: node.ring.code().to_string(),
        provider_id: node.provider_id.clone(),
        name: node.name.clone(),
        path: path_str,
        drive,
        tier: tier.to_string(),
        action: action.as_str().to_string(),
        clear_children_only: node.clear_children_only,
        retain_keep_n: node.retain_keep_n,
        retain_hash_dirs_only: node.retain_hash_dirs_only,
        min_age_hours: node.min_age_hours,
        keep_file_globs: node.keep_file_globs.clone(),
        retain_entry_globs,
        metadata,
        freed_bytes,
        seen_bytes: node.reclaimable_bytes.max(node.disk_bytes),
        observed_at: None,
    })
}

/// 从存量 `operations` 表的 `DiffItem` 保守反推历史清理目录配方（用于首次升级自动回填，绝不将未知 L2 提升为 L0）
pub fn upsert_from_diff_item(
    item: &DiffItem,
    rules: &RulesConfig,
    created_at: &str,
) -> Option<CleanupHistoryUpsert> {
    if item.path.trim().is_empty() || item.path.contains("://") {
        return None;
    }
    let cleanup_strategy = matches!(
        item.strategy.as_str(),
        "fast_purge"
            | "direct_delete"
            | "same_volume_trash"
            | "retain_latest_n"
            | "safe_quarantine"
            | "git_worktree_prune"
            | "ntfs_compress"
            | "sqlite_vacuum"
            | "vhdx_compact_elevated"
    );
    if !cleanup_strategy {
        return None;
    }

    let mut path_str = item.path.clone();
    let mut metadata = HashMap::new();
    let mut retain_keep_n = None;
    let mut retain_hash_dirs_only = false;
    let mut keep_file_globs = Vec::new();
    let mut min_age_hours = 0u64;
    let mut ring = if !item.ring.is_empty() {
        RingKind::from_code(&item.ring)
            .map(|r| r.code().to_string())
            .unwrap_or_else(|| item.ring.clone())
    } else {
        RingKind::PatternAndCaches.code().to_string()
    };

    let (target_kind, tier, action) = if let Some(tr) = rules.temp_rules.iter().find(|r| r.id == item.tool_id) {
        ring = RingKind::PatternAndCaches.code().into();
        min_age_hours = tr.min_age_hours;
        retain_keep_n = tr.keep_latest_n;
        (
            "temp_rule".to_string(),
            RestoreCostTier::from_str_loose(&tr.restore_cost).code().to_string(),
            tr.action.clone(),
        )
    } else if let Some(cr) = rules.custom_rules.iter().find(|r| r.id == item.tool_id) {
        ring = RingKind::PatternAndCaches.code().into();
        min_age_hours = cr.min_age_hours;
        retain_keep_n = cr.keep_latest_n;
        retain_hash_dirs_only = cr.hash_dirs_only;
        keep_file_globs = cr.keep_file_globs.clone();
        (
            "custom_rule".to_string(),
            RestoreCostTier::from_str_loose(&cr.restore_cost).code().to_string(),
            cr.action.clone(),
        )
    } else if let Some(rr) = rules.retain_rules.iter().find(|r| r.id == item.tool_id) {
        ring = RingKind::PatternAndCaches.code().into();
        min_age_hours = rr.min_age_hours;
        retain_keep_n = Some(rr.keep_latest_n);
        retain_hash_dirs_only = rr.hash_dirs_only;
        keep_file_globs = rr.keep_file_globs.clone();
        if let Some(proj) = derive_project_dir_from_suffix(Path::new(&path_str), &rr.target_rel_suffix) {
            metadata.insert(META_PARENT_WORKSPACE.into(), proj.to_string_lossy().into_owned());
        }
        (
            "retain_dir".to_string(),
            RestoreCostTier::from_str_loose(&rr.restore_cost).code().to_string(),
            GovernanceAction::RetainLatestN.as_str().to_string(),
        )
    } else if let Some(ar) = rules.workspace_artifact_rules.iter().find(|r| r.id == item.tool_id) {
        ring = RingKind::PatternAndCaches.code().into();
        min_age_hours = ar.min_age_hours;
        let kind = if ar.kind == "subdir_pattern" {
            if let Some(parent) = Path::new(&path_str).parent() {
                if let Some(parent_rel) = &ar.parent_dir {
                    if let Some(proj) = derive_project_dir_from_suffix(parent, parent_rel) {
                        metadata.insert(META_PARENT_WORKSPACE.into(), proj.to_string_lossy().into_owned());
                    }
                }
                path_str = parent.to_string_lossy().into_owned();
            }
            "workspace_subdir_pattern"
        } else {
            if let Some(rel) = &ar.rel_path {
                if let Some(proj) = derive_project_dir_from_suffix(Path::new(&path_str), rel) {
                    metadata.insert(META_PARENT_WORKSPACE.into(), proj.to_string_lossy().into_owned());
                }
            }
            "workspace_artifact_dir"
        };
        (
            kind.to_string(),
            RestoreCostTier::from_str_loose(&ar.restore_cost).code().to_string(),
            ar.action.clone(),
        )
    } else if item.strategy == "retain_latest_n" {
        ring = RingKind::PatternAndCaches.code().into();
        retain_keep_n = Some(1);
        min_age_hours = 1;
        ("retain_dir".to_string(), "L2".to_string(), "retain_latest_n".to_string())
    } else if item.tool_id == "ollama" && item.item_name.contains("残片") {
        ring = RingKind::ModelHub.code().into();
        min_age_hours = DEFAULT_PARTIAL_MIN_AGE_HOURS;
        ("ollama_partial".to_string(), "L0".to_string(), "fast_purge".to_string())
    } else if item.tool_id == "huggingface" && item.item_name.contains("incomplete") {
        ring = RingKind::ModelHub.code().into();
        min_age_hours = DEFAULT_PARTIAL_MIN_AGE_HOURS;
        ("hf_incomplete".to_string(), "L0".to_string(), "fast_purge".to_string())
    } else if matches!(item.tool_id.as_str(), "huggingface" | "ollama" | "model_dedup") {
        // Old snapshot/dedup records describe a selection, never the whole repository.
        return None;
    } else if item.tool_id == "ms_playwright" {
        ring = RingKind::AgentSprawl.code().into();
        ("playwright".to_string(), "L2".to_string(), "fast_purge".to_string())
    } else if item.tool_id == "cursor" && item.item_name.contains("workspaceStorage") {
        ring = RingKind::AgentState.code().into();
        ("cursor_zombie_ws".to_string(), "L2".to_string(), "same_volume_trash".to_string())
    } else if item.strategy == "git_worktree_prune" {
        ring = RingKind::AgentSprawl.code().into();
        ("git_worktree_prune".to_string(), "L0".to_string(), "git_worktree_prune".to_string())
    } else {
        if !is_system_path(&path_str) || is_forbidden_rule_target(Path::new(&path_str)).is_some() {
            return None;
        }
        let mut inferred_tier = "L2".to_string();
        if let Some(adapter) = get_adapter(&item.tool_id) {
            ring = RingKind::AgentState.code().into();
            let procs = adapter.process_names();
            if !procs.is_empty() {
                metadata.insert(META_OWNER_PROCESSES.into(), procs.join(","));
            }
            let base_lower = Path::new(&path_str)
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let is_pure_l0_cache = (base_lower.contains("tmp")
                || base_lower.contains("cache")
                || base_lower.contains("updater")
                || base_lower == "visualizations"
                || base_lower == "cacheddata")
                && base_lower != "webstorage"
                && base_lower != "cachedextensionvsixs";
            if is_pure_l0_cache && matches!(item.strategy.as_str(), "fast_purge" | "direct_delete") {
                inferred_tier = "L0".to_string();
                min_age_hours = DEFAULT_RING1_L0_MIN_AGE_HOURS;
            }
        }
        let norm_act = GovernanceAction::from_str_loose(&item.strategy).as_str().to_string();
        ("exact_dir".to_string(), inferred_tier, norm_act)
    };

    let drive = extract_drive_key(&path_str).unwrap_or_default();
    let provider = if item.tool_id.is_empty() {
        "history".to_string()
    } else {
        item.tool_id.clone()
    };
    let name = if !item.item_name.is_empty() {
        item.item_name.clone()
    } else {
        Path::new(&path_str)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path_str.clone())
    };
    let target_key = build_target_key(&target_kind, &provider, &path_str);

    Some(CleanupHistoryUpsert {
        target_key,
        target_kind,
        ring,
        provider_id: provider,
        name,
        path: path_str,
        drive,
        tier,
        action,
        clear_children_only: item.clear_children_only,
        retain_keep_n,
        retain_hash_dirs_only,
        min_age_hours,
        keep_file_globs,
        retain_entry_globs: Vec::new(),
        metadata,
        freed_bytes: item.saved_disk_bytes,
        seen_bytes: item.before_disk_bytes.max(item.saved_disk_bytes.max(0) as u64),
        observed_at: Some(created_at.to_string()),
    })
}

/// 将全盘扫描发现的可回收 L0/L2 热点写入历史索引（不覆盖已真实清理过的目录的优先级和计数）
pub fn record_scan_report_hotspots(
    audit: &AuditStore,
    report: &FullGovernanceReport,
    rules: &RulesConfig,
) {
    fn visit(node: &GovernanceNode, audit: &AuditStore, rules: &RulesConfig) {
        if !node.children.is_empty() && node.ring == RingKind::AgentState {
            for c in &node.children {
                visit(c, audit, rules);
            }
            return;
        }
        if !node.children.is_empty() && node.ring == RingKind::AgentSprawl {
            for c in &node.children {
                visit(c, audit, rules);
            }
            let (_, _, _, whole_rec) = sandbox_cache_stats(node);
            if node.effective_tier == RestoreCostTier::L3 || whole_rec == 0 {
                return;
            }
        }
        let eligible = matches!(
            node.effective_tier,
            RestoreCostTier::L0 | RestoreCostTier::L2
        ) && (node.reclaimable_bytes > 0
            || node.recommended_action == GovernanceAction::GitWorktreePrune);
        if !eligible {
            return;
        }
        if let Some(up) = history_upsert_from_node(node, node.recommended_action, rules, 0) {
            let _ = audit.record_scan_hotspot_target(&up);
        }
    }
    for n in &report.nodes {
        visit(n, audit, rules);
    }
}

/// 对历史清理目标按优先级排序：
/// 1. 命中告警/指定目标盘（如低水位盘 C:）优先；
/// 2. 真实清理过的历史目录（clean_count > 0）优先于仅扫描发现的热点；
/// 3. 综合「历史释放体量 × 频次 × 近期权重 / (1 + 连续未命中)^2」降序。
pub fn rank_history_targets(
    mut targets: Vec<CleanupHistoryTarget>,
    preferred_drives: &[String],
    ring_filter: Option<&[RingKind]>,
    l0_only: bool,
    limit: usize,
) -> Vec<CleanupHistoryTarget> {
    let pref_norm: Vec<String> = preferred_drives
        .iter()
        .filter_map(|d| extract_drive_key(d))
        .collect();
    let ring_codes: Option<HashSet<&'static str>> = ring_filter
        .filter(|rf| !rf.is_empty())
        .map(|rf| rf.iter().map(RingKind::code).collect());

    targets.retain(|t| {
        // A v1 inferred directory lacks enough evidence to safely reproduce a model operation.
        if t.target_kind == "exact_dir"
            && matches!(t.provider_id.as_str(), "huggingface" | "ollama" | "model_dedup") {
            return false;
        }
        if l0_only && t.tier != "L0" {
            return false;
        }
        if let Some(rc) = &ring_codes {
            if !rc.contains(t.ring.as_str()) {
                return false;
            }
        }
        // 纯扫描热点若连续 5 次未命中（已消失/无内容），跳过避免白费探测
        if t.clean_count == 0 && t.consecutive_misses >= 5 {
            return false;
        }
        true
    });

    let now = Utc::now();
    targets.sort_by(|a, b| {
        let drive_rank = |t: &CleanupHistoryTarget| {
            pref_norm.iter().position(|d| d == &t.drive).unwrap_or(usize::MAX)
        };
        let a_cleaned = a.clean_count > 0;
        let b_cleaned = b.clean_count > 0;
        let a_score = compute_target_priority_score(a, now);
        let b_score = compute_target_priority_score(b, now);

        drive_rank(a)
            .cmp(&drive_rank(b))
            .then_with(|| b_cleaned.cmp(&a_cleaned))
            .then_with(|| {
                b_score
                    .partial_cmp(&a_score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| b.last_cleaned_at.cmp(&a.last_cleaned_at))
            .then_with(|| a.target_key.cmp(&b.target_key))
    });

    if limit > 0 && targets.len() > limit {
        targets.truncate(limit);
    }
    targets
}

fn compute_target_priority_score(t: &CleanupHistoryTarget, now: DateTime<Utc>) -> f64 {
    let miss_divisor = ((1 + t.consecutive_misses) as f64).powi(2);
    let recency_boost = t
        .last_cleaned_at
        .as_deref()
        .or(Some(t.last_seen_at.as_str()))
        .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
        .map(|dt| {
            let age_days = (now - dt.with_timezone(&Utc)).num_hours().max(0) as f64 / 24.0;
            1.0 + 1.5 / (1.0 + age_days / 7.0)
        })
        .unwrap_or(1.0);

    let base_mb = if t.clean_count > 0 {
        let effective_bytes = t.total_freed_bytes.max(t.last_seen_bytes);
        let mb = (effective_bytes as f64) / (1024.0 * 1024.0);
        (mb + 1.0) * (1.0 + (t.clean_count as f64).ln_1p()) * recency_boost
    } else {
        let mb = (t.last_seen_bytes as f64) / (1024.0 * 1024.0);
        (mb + 0.1) * recency_boost
    };
    base_mb / miss_divisor
}

/// 仅探测指定历史清理目标列表（零全盘扫描、零工作区树遍历、%TEMP% 规则单次 read_dir 批处理）
pub fn probe_history_targets(
    targets: &[CleanupHistoryTarget],
    rules: &RulesConfig,
    guard: &SafetyGuard,
    audit: Option<&AuditStore>,
) -> HistoryProbeResult {
    let t0 = Instant::now();
    let now = now_unix_secs();
    let mut probed_paths = HashSet::new();
    let mut probed_rule_ids = HashSet::new();

    if targets.is_empty() {
        return HistoryProbeResult::default();
    }

    // 1. 将 temp_rule 目标按 temp_dir 分组，同一目录只 read_dir 一次
    let mut temp_groups: HashMap<String, (PathBuf, Vec<&CleanupHistoryTarget>)> = HashMap::new();
    let mut other_targets: Vec<&CleanupHistoryTarget> = Vec::new();
    for t in targets {
        probed_paths.insert(normalize_path_key(Path::new(&t.path)));
        probed_rule_ids.insert(t.provider_id.clone());
        if t.target_kind == "temp_rule" {
            let p = PathBuf::from(&t.path);
            let k = normalize_path_key(&p);
            temp_groups
                .entry(k)
                .or_insert_with(|| (p, Vec::new()))
                .1
                .push(t);
        } else {
            other_targets.push(t);
        }
    }

    let mut all_nodes: Vec<GovernanceNode> = Vec::new();
    let mut hit_count = 0usize;
    let mut miss_count = 0usize;

    // 1a. 批量探测历史 %TEMP% 规则
    for (_k, (temp_dir, group)) in temp_groups {
        let mut active_specs: Vec<&TempRuleSpec> = Vec::new();
        let mut by_rule_id: HashMap<&str, &CleanupHistoryTarget> = HashMap::new();
        for t in &group {
            if let Some(spec) = rules
                .temp_rules
                .iter()
                .find(|r| r.id == t.provider_id && r.enabled)
            {
                active_specs.push(spec);
                by_rule_id.insert(spec.id.as_str(), t);
            }
        }
        // 旧 TEMP 路径离线时不能改查当前进程使用的另一个目录。
        let found = scan_temp_rules_batch(&temp_dir, &active_specs, now, rules, guard);
        let mut hit_ids: HashSet<String> = HashSet::new();
        for mut n in found {
            if let Some(t) = by_rule_id.get(n.provider_id.as_str()) {
                attach_history_metadata(&mut n, t);
                hit_ids.insert(t.target_key.clone());
                if let Some(a) = audit {
                    let _ = a.record_history_probe_outcome(&t.target_key, Some(n.reclaimable_bytes.max(n.disk_bytes)));
                }
            }
            all_nodes.push(n);
        }
        for t in group {
            if hit_ids.contains(&t.target_key) {
                hit_count += 1;
            } else {
                miss_count += 1;
                if let Some(a) = audit {
                    let _ = a.record_history_probe_outcome(&t.target_key, None);
                }
            }
        }
    }

    // 1b. 并行探测其余历史直击目录（retain_dir / workspace_artifact / exact_dir / custom_rule / ollama / hf / playwright / cursor / worktree）
    let other_outcomes: Vec<_> = other_targets
        .par_iter()
        .map(|t| {
            let mut produced = if t.target_kind == "hf_incomplete" {
                match try_scan_hf_incompletes(
                    Path::new(&t.path), rules, guard, now,
                    t.min_age_hours.max(DEFAULT_PARTIAL_MIN_AGE_HOURS),
                ) {
                    Ok(n) => n.into_iter().collect(),
                    Err(_) => return (t.target_key.clone(), None),
                }
            } else {
                probe_single_history_target(t, rules, guard, now)
            };
            for n in &mut produced { attach_history_metadata(n, t); }
            (t.target_key.clone(), Some(produced))
        })
        .collect();

    let mut unreadable_targets = HashSet::new();
    for (key, produced) in other_outcomes {
        let Some(produced) = produced else {
            unreadable_targets.insert(key);
            continue;
        };
        if produced.is_empty() {
            miss_count += 1;
            if let Some(a) = audit {
                let _ = a.record_history_probe_outcome(&key, None);
            }
        } else {
            hit_count += 1;
            let bytes: u64 = produced
                .iter()
                .map(|n| n.reclaimable_bytes.max(n.disk_bytes))
                .sum();
            if let Some(a) = audit {
                let _ = a.record_history_probe_outcome(&key, Some(bytes));
            }
            all_nodes.extend(produced);
        }
    }

    // 按 id 去重并按可回收空间降序排序
    let mut seen_ids = HashSet::new();
    let mut deduped = Vec::with_capacity(all_nodes.len());
    for n in all_nodes {
        if seen_ids.insert(n.id.clone()) {
            deduped.push(n);
        }
    }
    deduped.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.disk_bytes.cmp(&a.disk_bytes))
    });

    HistoryProbeResult {
        nodes: deduped,
        probed_count: targets.len(),
        hit_count,
        miss_count,
        probed_paths,
        probed_rule_ids,
        unreadable_targets,
        duration_seconds: (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
    }
}

fn attach_history_metadata(node: &mut GovernanceNode, target: &CleanupHistoryTarget) {
    for key in [META_SANDBOX_CACHE, META_SANDBOX_ROOT, META_SANDBOX_NAME] {
        if let Some(value) = target.metadata.get(key) {
            node.metadata.insert(key.into(), value.clone());
        }
    }
    if let Some(drive) = extract_drive_key(&target.drive) {
        node.metadata.insert(META_HISTORY_DRIVE.into(), drive);
    }
    if target.clean_count > 0 {
        node.metadata.insert(
            META_HISTORY_CLEAN_COUNT.into(),
            target.clean_count.to_string(),
        );
        node.metadata.insert(
            META_HISTORY_TOTAL_FREED.into(),
            target.total_freed_bytes.to_string(),
        );
        if let Some(ts) = &target.last_cleaned_at {
            node.metadata
                .insert(META_HISTORY_LAST_CLEANED.into(), ts.clone());
        }
    }
}

fn probe_single_history_target(
    t: &CleanupHistoryTarget,
    rules: &RulesConfig,
    guard: &SafetyGuard,
    now: f64,
) -> Vec<GovernanceNode> {
    let path = Path::new(&t.path);
    // 旧版将沙盒构建产物记为 exact_dir。仍需当前规则、路径和工程标记共同授权。
    let legacy_sandbox = t.target_kind == "exact_dir"
        && t.tier == "L0"
        && t.metadata.get(META_SANDBOX_CACHE).is_some_and(|v| v == "true");
    let kind = if legacy_sandbox { "workspace_artifact_dir" } else { t.target_kind.as_str() };
    match kind {
        "custom_rule" => rules
            .custom_rules
            .iter()
            .find(|r| r.id == t.provider_id && r.enabled &&
                normalize_path_key(&crate::foundation::rule_manager::expand_rule_path(&r.root_dir))
                    == normalize_path_key(path))
            .and_then(|rule| scan_custom_rule(rule, now, rules, guard))
            .into_iter()
            .collect(),

        "retain_dir" => {
            if !path.is_dir() || is_reparse_point(path) {
                return Vec::new();
            }
            // 客户端的裁剪由专用扫描器定义。不可根据历史目录推断整目录裁剪规则。
            if t.ring == RingKind::AgentState.code() {
                use crate::domains::agent_state::client_bloat::{
                    scan_claude_old_local_versions, scan_codex_old_sandbox_runners,
                };
                let owners = get_adapter(&t.provider_id).map(|a| a.process_names()).unwrap_or(&[]);
                return match t.provider_id.as_str() {
                    "codex" if path.ends_with(".sandbox-bin") => path.parent().and_then(|root|
                        scan_codex_old_sandbox_runners(root, owners, t.min_age_hours, rules, guard)),
                    "claude_code" if path.ends_with("versions") =>
                        scan_claude_old_local_versions(path, owners, t.min_age_hours, rules, guard),
                    _ => None,
                }.into_iter().collect();
            }
            let Some(rule) = rules.retain_rules.iter().find(|r| r.id == t.provider_id && r.enabled) else {
                return Vec::new();
            };
            let Some(proj_dir) = derive_project_dir_from_suffix(path, &rule.target_rel_suffix) else {
                return Vec::new();
            };
            scan_single_retain_target(path, &proj_dir, rule, now, rules, guard)
                .into_iter()
                .collect()
        }

        "workspace_artifact_dir" => {
            if !path.exists() || is_reparse_point(path) {
                return Vec::new();
            }
            let Some(rule) = rules
                .workspace_artifact_rules
                .iter()
                .find(|r| r.id == t.provider_id && r.enabled)
            else {
                return Vec::new();
            };
            let proj_dir = match rule.kind.as_str() {
                "rel_path" | "kondo_build_dir" => rule.rel_path.as_deref()
                    .and_then(|rel| derive_project_dir_from_suffix(path, rel)),
                "subdir_pattern" if legacy_sandbox => {
                    let Some(globs) = crate::foundation::scanner::compile_globset(&rule.entry_globs) else {
                        return Vec::new();
                    };
                    if !path.file_name().is_some_and(|name| globs.is_match(name)) {
                        return Vec::new();
                    }
                    path.parent().zip(rule.parent_dir.as_deref())
                        .and_then(|(p, rel)| derive_project_dir_from_suffix(p, rel))
                }
                _ => None,
            };
            let Some(proj_dir) = proj_dir else { return Vec::new() };
            scan_single_workspace_artifact(path, &proj_dir, 0.0, rule, now, rules, guard)
                .into_iter()
                .collect()
        }

        "workspace_subdir_pattern" => {
            if !path.is_dir() || is_reparse_point(path) {
                return Vec::new();
            }
            let Some(rule) = rules
                .workspace_artifact_rules
                .iter()
                .find(|r| r.id == t.provider_id && r.enabled)
            else {
                return Vec::new();
            };
            let Some(proj_dir) = rule.parent_dir.as_deref()
                .and_then(|rel| derive_project_dir_from_suffix(path, rel)) else {
                return Vec::new();
            };
            if rule.kind != "subdir_pattern" {
                return Vec::new();
            }
            scan_workspace_subdir_pattern_dir(path, &proj_dir, rule, now, rules, guard)
        }

        "ollama_partial" => scan_ollama_partials_fast(
            path,
            rules,
            guard,
            now,
            t.min_age_hours.max(DEFAULT_PARTIAL_MIN_AGE_HOURS),
        )
        .into_iter()
        .collect(),

        "playwright" => scan_playwright_browsers(path, rules, guard, now)
            .into_iter()
            .collect(),

        "cursor_zombie_ws" => scan_cursor_zombie_workspaces(path, guard),

        "git_worktree_prune" => {
            let Some(main_repo) = t.metadata.get("main_repo").map(PathBuf::from) else {
                return Vec::new();
            };
            if !main_repo.is_dir() {
                return Vec::new();
            }
            scan_git_worktrees(&[main_repo], false, rules, guard, now)
                .into_iter()
                .filter(|n| n.recommended_action == GovernanceAction::GitWorktreePrune)
                .collect()
        }

        "sandbox_temp_dir" => {
            if !path.is_dir() || is_reparse_point(path) {
                return Vec::new();
            }
            let Some(spec) = rules
                .temp_rules
                .iter()
                .find(|r| r.id == t.provider_id && r.enabled)
            else {
                return Vec::new();
            };
            let mut found = scan_temp_rules_batch(path, &[spec], now, rules, guard);
            for n in &mut found {
                n.id = format!("r2:sbcache:temp:{}:{}", n.provider_id, path.display());
                if !t.name.is_empty() {
                    n.name = t.name.clone();
                }
            }
            found
        }

        "exact_dir" => probe_exact_dir_target(t, rules, guard, now)
            .into_iter()
            .collect(),

        _ => Vec::new(),
    }
}

fn probe_exact_dir_target(
    t: &CleanupHistoryTarget,
    rules: &RulesConfig,
    guard: &SafetyGuard,
    now: f64,
) -> Option<GovernanceNode> {
    let path = Path::new(&t.path);
    if !path.exists()
        || is_reparse_point(path)
        || !is_system_path(&t.path)
        || is_forbidden_rule_target(path).is_some()
    {
        return None;
    }
    let agg = scan_tree_aggregate(path);
    if agg.disk_bytes == 0 {
        return None;
    }

    let eff_mtime = if agg.deep_latest_mtime > 0.0 {
        agg.deep_latest_mtime
    } else {
        shallow_mtime(path)
    };
    let age_hours = if eff_mtime > 0.0 {
        (now - eff_mtime).max(0.0) / 3600.0
    } else {
        0.0
    };

    let ring = RingKind::from_code(&t.ring).unwrap_or(RingKind::PatternAndCaches);
    let mut init_tier = RestoreCostTier::from_str_loose(&t.tier);
    let mut rec_action = GovernanceAction::from_str_loose(&t.action);
    let mut warnings = Vec::new();

    // L0 安全复核：未满冷却期自动降级为 L2 手动处理（绝不绕过冷却保护）
    if init_tier == RestoreCostTier::L0 && t.min_age_hours > 0 {
        if eff_mtime <= 0.0 || age_hours < t.min_age_hours as f64 {
            init_tier = RestoreCostTier::L2;
            rec_action = GovernanceAction::SameVolumeTrash;
            warnings.push(format!(
                "近期 ({:.1}h 前) 仍有写入活动，未满 {}h 冷却期，已自动降级为手动处理",
                age_hours, t.min_age_hours
            ));
        }
    }

    let avail = match rec_action {
        GovernanceAction::NtfsCompress => vec![
            GovernanceAction::NtfsCompress,
            GovernanceAction::NtfsLzxCompress,
            GovernanceAction::RelocateJunction,
        ],
        GovernanceAction::NtfsLzxCompress => vec![
            GovernanceAction::NtfsLzxCompress,
            GovernanceAction::NtfsCompress,
            GovernanceAction::RelocateJunction,
        ],
        GovernanceAction::SqliteVacuum => {
            vec![GovernanceAction::SqliteVacuum, GovernanceAction::NtfsCompress]
        }
        GovernanceAction::CursorKvPruneRebuild => {
            vec![GovernanceAction::CursorKvPruneRebuild, GovernanceAction::NtfsCompress]
        }
        GovernanceAction::VhdxCompactElevated => {
            vec![GovernanceAction::VhdxCompactElevated, GovernanceAction::ManualOnly]
        }
        _ => vec![
            GovernanceAction::FastPurge,
            GovernanceAction::SameVolumeTrash,
            GovernanceAction::SafeQuarantine,
        ],
    };

    let mut metadata = t.metadata.clone();
    // 第一环客户端目录确保始终挂载宿主进程名保护
    let mut owner_owned: Vec<String> = metadata
        .get(META_OWNER_PROCESSES)
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    if ring == RingKind::AgentState && owner_owned.is_empty() {
        if let Some(adapter) = get_adapter(&t.provider_id) {
            for p in adapter.process_names() {
                owner_owned.push((*p).to_string());
            }
            if !owner_owned.is_empty() {
                metadata.insert(META_OWNER_PROCESSES.into(), owner_owned.join(","));
            }
        }
    }
    let owner_refs: Vec<&str> = owner_owned.iter().map(String::as_str).collect();
    let hint_owned: Vec<String> = metadata
        .get(META_HINT_PROCESSES)
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let parent_ws = metadata.get(META_PARENT_WORKSPACE).map(PathBuf::from);

    let mut node = GovernanceNode {
        id: format!("hist:{}:{}:{}", ring.code(), t.provider_id, t.path),
        ring,
        provider_id: t.provider_id.clone(),
        name: t.name.clone(),
        path: t.path.clone(),
        logical_bytes: agg.logical_bytes,
        disk_bytes: agg.disk_bytes,
        reclaimable_bytes: agg.disk_bytes,
        cluster_waste_bytes: agg.cluster_waste_bytes,
        file_count: agg.file_count,
        ntfs_compressed: agg.ntfs_compressed,
        deep_latest_mtime: eff_mtime,
        thermal: ThermalTier::from_age_hours(age_hours, rules.warm_hours, rules.stale_days),
        initial_tier: init_tier,
        effective_tier: init_tier,
        recommended_action: rec_action,
        available_actions: avail,
        clear_children_only: t.clear_children_only,
        retain_keep_n: t.retain_keep_n,
        retain_hash_dirs_only: t.retain_hash_dirs_only,
        min_age_hours: t.min_age_hours,
        keep_file_globs: t.keep_file_globs.clone(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: format!(
            "历史清理热点目录（已清 {} 次，累计释放 {}）",
            t.clean_count,
            crate::foundation::platform_fs::format_bytes(t.total_freed_bytes)
        ),
        warnings,
        children: Vec::new(),
        metadata,
    };

    let strict_l0 = init_tier == RestoreCostTier::L0;
    guard.evaluate_node_with_context(
        &mut node,
        &NodeGuardContext {
            check_git_worktree: t.provider_id == "git_worktree",
            run_rm_handles: strict_l0,
            probe_open_handles: strict_l0,
            owner_process_names: &owner_refs,
            hint_process_names: &hint_owned,
            parent_workspace_dir: parent_ws.as_deref(),
        },
    );
    Some(node)
}

/// 将历史快扫结果构造为完整治理报告（零全盘扫描）
pub fn build_report_from_history_probe(
    probe: &HistoryProbeResult,
    guardian_cfg: &GuardianConfig,
    scan_mode: &str,
) -> FullGovernanceReport {
    let drives: Vec<DriveWatermarkStatus> = list_disk_drives()
        .iter()
        .map(|d| {
            DriveWatermarkStatus::from_drive(
                d,
                guardian_cfg.warning_free_gb,
                guardian_cfg.critical_free_gb,
            )
        })
        .collect();
    let mut rep = FullGovernanceReport {
        scanned_at: Utc::now().to_rfc3339(),
        platform: format!("{} {}", env::consts::OS, env::consts::ARCH),
        hostname: env::var("COMPUTERNAME")
            .or_else(|_| env::var("HOSTNAME"))
            .unwrap_or_else(|_| "localhost".into()),
        duration_seconds: probe.duration_seconds,
        drives,
        ring_summaries: Vec::new(),
        total_disk_bytes: 0,
        total_reclaimable_bytes: 0,
        total_l0_reclaimable_bytes: 0,
        total_l2_reclaimable_bytes: 0,
        total_l3_protected_bytes: 0,
        discovered_workspace_roots: Vec::new(),
        nodes: probe.nodes.clone(),
        scan_mode: scan_mode.to_string(),
        history_targets_probed: probe.probed_count,
        full_scan_skipped: true,
    };
    recompute_report_summaries(&mut rep);
    rep
}

/// 将历史快扫探测出的最新节点合并进现有缓存快照（保留未探测到的其余五环节点，移除本次探测确认已清空的旧节点）
pub fn merge_history_probe_into_report(
    existing: &FullGovernanceReport,
    probe: &HistoryProbeResult,
    probed_targets: &[CleanupHistoryTarget],
    fresh_drives: Vec<DriveWatermarkStatus>,
) -> FullGovernanceReport {
    let mut merged = existing.clone();
    merged.scanned_at = Utc::now().to_rfc3339();
    merged.duration_seconds = probe.duration_seconds;
    merged.drives = fresh_drives;
    merged.scan_mode = "history_first".into();
    merged.history_targets_probed = probe.probed_count;
    merged.full_scan_skipped = true;

    // 收集本次探测覆盖的键：(provider_id, norm_path) 及规则级 provider_id（如 temp_rule / custom_rule）
    let mut probed_exact: HashSet<(String, String)> = HashSet::new();
    let mut probed_rule_only: HashSet<String> = HashSet::new();
    let mut partial_ids = HashSet::new();
    for t in probed_targets {
        if probe.unreadable_targets.contains(&t.target_key) { continue; }
        if matches!(t.target_kind.as_str(), "hf_incomplete" | "ollama_partial") {
            let hub = Path::new(&t.path);
            let id = if t.target_kind == "hf_incomplete" {
                format!("r4:hf:incomplete:{}", hub.display())
            } else {
                let base = if hub.file_name().is_some_and(|name| name.eq_ignore_ascii_case("blobs")) {
                    hub.parent().unwrap_or(hub)
                } else { hub };
                format!("r4:ollama:partial:{}", base.display())
            };
            partial_ids.insert(id);
            continue;
        }
        let np = normalize_path_key(Path::new(&t.path));
        probed_exact.insert((t.provider_id.to_ascii_lowercase(), np));
        if matches!(t.target_kind.as_str(), "temp_rule" | "custom_rule" | "playwright" | "cursor_zombie_ws") {
            probed_rule_only.insert(t.provider_id.to_ascii_lowercase());
        }
    }

    // 索引新探测到的节点，按 (provider_id, norm_path) 与 id 快速查找
    let mut fresh_by_key: HashMap<(String, String), GovernanceNode> = HashMap::new();
    let mut fresh_by_id: HashMap<String, GovernanceNode> = HashMap::new();
    for n in &probe.nodes {
        let key = (
            n.provider_id.to_ascii_lowercase(),
            normalize_path_key(Path::new(&n.path)),
        );
        fresh_by_key.insert(key, n.clone());
        fresh_by_id.insert(n.id.clone(), n.clone());
    }

    let mut consumed_ids: HashSet<String> = HashSet::new();

    // 更新或移除顶层、第一环客户端与第二环沙盒/Worktree 子节点中被本次历史快扫覆盖的节点
    let mut next_nodes = Vec::with_capacity(merged.nodes.len() + probe.nodes.len());
    for mut node in merged.nodes {
        if partial_ids.contains(&node.id) {
            if let Some(fresh) = fresh_by_id.get(&node.id) {
                consumed_ids.insert(fresh.id.clone());
                next_nodes.push(fresh.clone());
            }
            continue;
        }
        if matches!(node.ring, RingKind::AgentState | RingKind::AgentSprawl)
            && !node.children.is_empty()
        {
            let mut next_children = Vec::with_capacity(node.children.len());
            let before = child_totals(&node.children);
            for child in node.children {
                let ck = (
                    child.provider_id.to_ascii_lowercase(),
                    normalize_path_key(Path::new(&child.path)),
                );
                let covered = probed_exact.contains(&ck)
                    || (child.id == "r1:cursor:zombie_workspace_storage"
                        && probed_rule_only.contains("cursor"));
                if covered {
                    if let Some(fresh) = fresh_by_id
                        .get(&child.id)
                        .or_else(|| fresh_by_key.get(&ck))
                    {
                        consumed_ids.insert(fresh.id.clone());
                        let mut updated = fresh.clone();
                        updated.id = child.id;
                        for k in [META_SANDBOX_CACHE, META_SANDBOX_ROOT, META_SANDBOX_NAME] {
                            if let Some(v) = child.metadata.get(k) {
                                updated.metadata.entry(k.into()).or_insert_with(|| v.clone());
                            }
                        }
                        next_children.push(updated);
                    }
                    // 若本次探测确认已为空/不存在，则从子节点列表移除
                } else {
                    next_children.push(child);
                }
            }
            let after = child_totals(&next_children);
            node.disk_bytes = resized(node.disk_bytes, before.0, after.0);
            node.logical_bytes = resized(node.logical_bytes, before.1, after.1);
            node.children = next_children;
            if node.ring == RingKind::AgentState {
                node.reclaimable_bytes = node.children.iter().map(|c| c.reclaimable_bytes).sum();
                next_nodes.push(node);
            } else {
                let nk = (
                    node.provider_id.to_ascii_lowercase(),
                    normalize_path_key(Path::new(&node.path)),
                );
                if probed_exact.contains(&nk) {
                    if let Some(fresh) = fresh_by_id
                        .get(&node.id)
                        .or_else(|| fresh_by_key.get(&nk))
                    {
                        consumed_ids.insert(fresh.id.clone());
                        node.disk_bytes = fresh.disk_bytes;
                        node.logical_bytes = fresh.logical_bytes;
                        node.file_count = fresh.file_count;
                        node.lock_evidence = fresh.lock_evidence.clone();
                        recompute_sandbox_cache_rollup(&mut node);
                        next_nodes.push(node);
                    }
                    // 父沙盒本身确认已清空/不存在 -> 移除整个沙盒节点
                } else {
                    recompute_sandbox_cache_rollup(&mut node);
                    next_nodes.push(node);
                }
            }
            continue;
        }

        let nk = (
            node.provider_id.to_ascii_lowercase(),
            normalize_path_key(Path::new(&node.path)),
        );
        let covered = probed_exact.contains(&nk)
            || probed_rule_only.contains(&node.provider_id.to_ascii_lowercase());
        if covered {
            if let Some(fresh) = fresh_by_id
                .get(&node.id)
                .or_else(|| fresh_by_key.get(&nk))
            {
                consumed_ids.insert(fresh.id.clone());
                next_nodes.push(fresh.clone());
            }
        } else {
            next_nodes.push(node);
        }
    }

    // 追加本次历史快扫新冒出来（上次快照里没有，例如刚重新生成了新垃圾）的热点节点
    for n in &probe.nodes {
        if !consumed_ids.contains(&n.id) {
            next_nodes.push(n.clone());
        }
    }

    next_nodes.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.disk_bytes.cmp(&a.disk_bytes))
    });
    update_model_roots(&existing.nodes, &mut next_nodes);
    merged.nodes = next_nodes;
    recompute_report_summaries(&mut merged);
    merged
}

fn child_totals(nodes: &[GovernanceNode]) -> (u64, u64) {
    nodes.iter().fold((0u64, 0u64), |(d, l), n| {
        (d.saturating_add(n.disk_bytes), l.saturating_add(n.logical_bytes))
    })
}

fn resized(bytes: u64, before: u64, after: u64) -> u64 {
    bytes.saturating_sub(before.saturating_sub(after)).saturating_add(after.saturating_sub(before))
}

/// Model ownership is separate from the individual recommendations. A removed partial
/// shrinks its hub even when staging that partial did not release any volume space.
fn update_model_roots(before: &[GovernanceNode], after: &mut [GovernanceNode]) {
    use crate::domains::model_hub::accounting::{is_repo, retained_link_bytes};
    let totals = |nodes: &[GovernanceNode]| {
        let mut by_root = HashMap::new();
        let mut members = HashSet::new();
        for n in nodes.iter().filter(|n| n.ring == RingKind::ModelHub && !is_repo(n)
            && n.provider_id != "model_dedup") {
            let path = Path::new(&n.path);
            let root = if n.provider_id == "ollama" { path.parent().unwrap_or(path) } else { path };
            members.extend(n.member_paths.iter().map(|p| storage_path_key(Path::new(p))));
            let entry = by_root.entry(storage_path_key(root)).or_insert((0u64, 0u64));
            entry.0 = entry.0.saturating_add(n.disk_bytes);
            entry.1 = entry.1.saturating_add(n.logical_bytes);
        }
        (by_root, members)
    };
    let (old, mut removed) = totals(before);
    let (new, remaining) = totals(after);
    removed.retain(|path| !remaining.contains(path));
    for n in after.iter_mut().filter(|n| n.ring == RingKind::ModelHub && is_repo(n)) {
        let key = storage_path_key(Path::new(&n.path));
        let b = old.get(&key).copied().unwrap_or_default();
        let a = new.get(&key).copied().unwrap_or_default();
        let shared = retained_link_bytes(n, &removed);
        n.disk_bytes = resized(n.disk_bytes, b.0.saturating_sub(shared), a.0);
        n.logical_bytes = resized(n.logical_bytes, b.1, a.1);
    }
}

/// 增量更新缓存快照；旧日志无法唯一定位节点时，只核对受影响的成员。
pub fn apply_diff_report_to_cached_report(
    report: &mut FullGovernanceReport,
    diff: &DiffReport,
    fresh_drives: Vec<DriveWatermarkStatus>,
) {
    report.drives = fresh_drives;
    if diff.dry_run || diff.items.is_empty() {
        return;
    }

    let ok_items: Vec<&DiffItem> = diff
        .items
        .iter()
        .filter(|it| it.status == "success" || matches!(it.status.as_str(), "partial" | "partial_success"))
        .collect();
    if ok_items.is_empty() {
        return;
    }

    let model_before: Vec<_> = report.nodes.iter()
        .filter(|n| n.ring == RingKind::ModelHub).cloned().collect();
    let mut matched = HashMap::new();
    let mut ambiguous = HashSet::new();
    for item in ok_items {
        if let Some(id) = item.node_id.as_deref().filter(|s| !s.is_empty()) {
            matched.insert(id.to_owned(), item);
            continue;
        }
        let key = storage_path_key(Path::new(&item.path));
        let candidates: Vec<_> = report.nodes.iter()
            .flat_map(|n| std::iter::once(n).chain(n.children.iter()))
            .filter(|n| storage_path_key(Path::new(&n.path)) == key
                && (item.tool_id.eq_ignore_ascii_case(&n.provider_id)
                    || (item.tool_id.is_empty() && n.member_paths.is_empty())))
            .collect();
        if let [only] = candidates.as_slice() {
            matched.insert(only.id.clone(), item);
        } else {
            ambiguous.extend(candidates.iter().map(|n| n.id.clone()));
        }
    }
    let mut next_nodes = Vec::with_capacity(report.nodes.len());
    for mut node in std::mem::take(&mut report.nodes) {
        if ambiguous.contains(&node.id) && !matched.contains_key(&node.id)
            && !refresh_ambiguous_members(&mut node) { continue; }
        if matches!(node.ring, RingKind::AgentState | RingKind::AgentSprawl)
            && !node.children.is_empty()
        {
            // 若父沙盒本身被整体移走/删除，优先移除整个父节点及其所有子节点
            if node.ring == RingKind::AgentSprawl {
                if let Some(item) = matched.get(&node.id) {
                    if !apply_diff_item_to_node(&mut node, item) {
                        continue;
                    }
                }
            }
            let mut next_children = Vec::with_capacity(node.children.len());
            let before = child_totals(&node.children);
            for mut child in node.children {
                if let Some(item) = matched.get(&child.id) {
                    if apply_diff_item_to_node(&mut child, item) {
                        next_children.push(child);
                    }
                } else {
                    next_children.push(child);
                }
            }
            let after = child_totals(&next_children);
            node.children = next_children;
            node.disk_bytes = resized(node.disk_bytes, before.0, after.0);
            node.logical_bytes = resized(node.logical_bytes, before.1, after.1);
            if node.ring == RingKind::AgentState {
                node.reclaimable_bytes = node.children.iter().map(|c| c.reclaimable_bytes).sum();
                // 若父客户端目录本身也被执行了操作（如 NTFS 压缩 / Junction 迁移）
                if let Some(item) = matched.get(&node.id) {
                    if apply_diff_item_to_node(&mut node, item) {
                        next_nodes.push(node);
                    }
                } else {
                    next_nodes.push(node);
                }
            } else {
                recompute_sandbox_cache_rollup(&mut node);
                next_nodes.push(node);
            }
            continue;
        }

        if let Some(item) = matched.get(&node.id) {
            if apply_diff_item_to_node(&mut node, item) {
                next_nodes.push(node);
            }
        } else {
            next_nodes.push(node);
        }
    }

    update_model_roots(&model_before, &mut next_nodes);
    // Only apply changes still present in the cached group. Replaying the same report is harmless.
    for group in model_before.iter().filter(|n| n.provider_id == "model_dedup") {
        let Some(item) = matched.get(&group.id) else { continue };
        apply_model_copy_changes(&mut next_nodes, group, item);
    }
    report.nodes = next_nodes;
    if report.scan_mode.is_empty() || report.scan_mode == "full_scan" {
        report.scan_mode = "history_patched".into();
    }
    report.full_scan_skipped = true;
    recompute_report_summaries(report);
}

fn apply_model_copy_changes(nodes: &mut [GovernanceNode], group: &GovernanceNode, item: &DiffItem) {
    use crate::domains::model_hub::accounting::{is_repo, remember_link, retained_link_bytes};
    let primary = storage_path_key(Path::new(&group.path));
    let mut copies: HashSet<_> = group.member_paths.iter()
        .map(|p| storage_path_key(Path::new(p))).collect();
    copies.remove(&primary);
    for member in item.affected_paths.iter().filter(|m| {
        matches!(m.outcome.as_str(), "deduplicated" | "deleted" | "trashed" | "staged_pending")
    }) {
        let key = storage_path_key(Path::new(&member.path));
        if !copies.remove(&key) { continue; }
        let merged = member.outcome == "deduplicated";
        if let Some(root) = nodes.iter_mut().find(|n| is_repo(n)
            && Path::new(&key).starts_with(storage_path_key(Path::new(&n.path))))
        {
            let shared = retained_link_bytes(root, &HashSet::from([key.clone()]));
            root.disk_bytes = root.disk_bytes.saturating_sub(member.bytes.saturating_sub(shared));
            if merged {
                remember_link(root, &primary, &key, member.bytes);
            } else {
                root.logical_bytes = root.logical_bytes.saturating_sub(member.bytes);
            }
        }
        // A duplicate can also be part of an old snapshot. That suggestion can no longer
        // release this allocation, even if the path was kept as a hard link.
        for n in nodes.iter_mut().filter(|n| n.ring == RingKind::ModelHub
            && n.provider_id != "model_dedup" && !is_repo(n))
        {
            if n.member_paths.iter().any(|m| Path::new(&key).starts_with(storage_path_key(Path::new(m)))) {
                n.reclaimable_bytes = n.reclaimable_bytes.saturating_sub(member.bytes);
                if !merged {
                    n.disk_bytes = n.disk_bytes.saturating_sub(member.bytes);
                    n.logical_bytes = n.logical_bytes.saturating_sub(member.bytes);
                }
            }
        }
    }
}

fn refresh_ambiguous_members(node: &mut GovernanceNode) -> bool {
    if node.member_paths.is_empty() || node.provider_id == "model_dedup" { return true; }
    let mut live = Vec::new();
    let mut agg = crate::foundation::scanner::TreeAggregate::default();
    for member in &node.member_paths {
        let path = Path::new(member);
        match path.try_exists() {
            Ok(false) => continue,
            Err(_) => return true, // Unknown is not evidence of removal.
            Ok(true) if is_reparse_point(path) => return true,
            Ok(true) => {
                live.push(member.clone());
                agg.merge(scan_tree_aggregate(path));
            }
        }
    }
    node.member_paths = live;
    node.disk_bytes = agg.disk_bytes;
    node.logical_bytes = agg.logical_bytes;
    node.reclaimable_bytes = node.reclaimable_bytes.min(agg.disk_bytes);
    node.file_count = agg.file_count;
    !node.member_paths.is_empty()
}

/// 将单条 DiffItem 本地应用到节点；返回 `true` 表示节点保留，返回 `false` 表示节点已彻底清空应从列表移除
fn apply_diff_item_to_node(node: &mut GovernanceNode, item: &DiffItem) -> bool {
    let saved = item.before_disk_bytes.saturating_sub(item.after_disk_bytes);
    match item.strategy.as_str() {
        "fast_purge" | "direct_delete" | "same_volume_trash" | "safe_quarantine" => {
            if !node.member_paths.is_empty() {
                let kept: HashSet<_> = item.affected_paths.iter().filter(|p| p.outcome == "kept")
                    .map(|p| storage_path_key(Path::new(&p.path))).collect();
                let removed_keys: HashSet<_> = item.affected_paths.iter()
                    .filter(|ap| matches!(ap.outcome.as_str(), "deleted" | "trashed" | "staged_pending"))
                    .map(|ap| storage_path_key(Path::new(&ap.path)))
                    .collect();
                if !removed_keys.is_empty() {
                    node.member_paths.retain(|mp| {
                        let key = storage_path_key(Path::new(mp));
                        kept.contains(&key) || !removed_keys.contains(&key)
                    });
                } else if item.after_disk_bytes == 0 && kept.is_empty() {
                    node.member_paths.clear();
                }
                if node.provider_id == "model_dedup" {
                    let primary = storage_path_key(Path::new(&node.path));
                    if !node.member_paths.iter().any(|m| storage_path_key(Path::new(m)) != primary) {
                        return false;
                    }
                }
                if node.member_paths.is_empty() { return false; }
                // Partial batches keep the failed/skipped members even if the reported aggregate
                // omits them. This does not use saved_disk_bytes (zero for same-volume staging).
                let remaining: u64 = item.affected_paths.iter()
                    .filter(|m| matches!(m.outcome.as_str(), "skipped" | "failed"))
                    .map(|m| m.bytes).sum();
                let kept_bytes: u64 = item.affected_paths.iter().filter(|p| p.outcome == "kept")
                    .map(|p| p.bytes).sum();
                node.disk_bytes = item.after_disk_bytes.max(remaining.saturating_add(kept_bytes));
                node.logical_bytes = item.after_logical_bytes.max(remaining.saturating_add(kept_bytes));
                node.reclaimable_bytes = node.disk_bytes.saturating_sub(kept_bytes);
                true
            } else {
                if item.after_disk_bytes == 0 {
                    return false;
                }
                node.disk_bytes = item.after_disk_bytes;
                node.logical_bytes = item.after_logical_bytes;
                // 若有 keep_file_globs 保留了交付物或目录内仅清空子项，剩余部分不再计为待清理
                if !node.keep_file_globs.is_empty() && item.status == "success" {
                    node.reclaimable_bytes = 0;
                } else {
                    node.reclaimable_bytes = node.reclaimable_bytes.saturating_sub(saved);
                }
                true
            }
        }
        "retain_latest_n" => {
            node.disk_bytes = item.after_disk_bytes;
            node.logical_bytes = item.after_logical_bytes;
            if item.affected_paths.iter().any(|m| matches!(m.outcome.as_str(), "failed" | "skipped")) {
                node.reclaimable_bytes = node.reclaimable_bytes.saturating_sub(saved).min(node.disk_bytes);
                return node.disk_bytes > 0;
            }
            node.reclaimable_bytes = 0;
            node.effective_tier = RestoreCostTier::L3;
            node.recommended_action = GovernanceAction::ManualOnly;
            node.metadata.insert("evictable_count".into(), "0".into());
            node.warnings.clear();
            node.disk_bytes > 0
        }
        "hardlink_dedup" => {
            let changed: HashSet<_> = item.affected_paths.iter()
                .filter(|m| m.outcome == "deduplicated")
                .map(|m| storage_path_key(Path::new(&m.path)))
                .collect();
            node.member_paths.retain(|m| !changed.contains(&storage_path_key(Path::new(m))));
            node.disk_bytes = node.disk_bytes.saturating_sub(saved);
            node.reclaimable_bytes = node.reclaimable_bytes.saturating_sub(saved);
            node.member_paths.len() > 1
        }
        "git_worktree_prune" | "relocate_junction" => false,
        "ntfs_compress" => {
            node.disk_bytes = item.after_disk_bytes;
            node.logical_bytes = item.after_logical_bytes;
            node.ntfs_compressed = true;
            node.reclaimable_bytes = node.reclaimable_bytes.saturating_sub(saved);
            true
        }
        "ntfs_lzx_compress" => {
            node.disk_bytes = item.after_disk_bytes;
            node.logical_bytes = item.after_logical_bytes;
            node.ntfs_compressed = true;
            node.reclaimable_bytes = 0;
            node.effective_tier = RestoreCostTier::L3;
            node.recommended_action = GovernanceAction::ManualOnly;
            true
        }
        "sqlite_vacuum" | "vhdx_compact_elevated" | "cursor_kv_prune_rebuild" => {
            node.disk_bytes = item.after_disk_bytes;
            node.logical_bytes = item.after_logical_bytes;
            node.reclaimable_bytes = 0;
            if item.strategy == "cursor_kv_prune_rebuild" {
                node.effective_tier = RestoreCostTier::L3;
                node.recommended_action = GovernanceAction::ManualOnly;
            }
            true
        }
        _ => true,
    }
}

/// 将 SQLite 中记录的历史清理统计挂载到报告节点的 metadata 上（供 GUI 展示「历史 ×N」徽标，0 磁盘读取）
pub fn annotate_report_with_history(
    report: &mut FullGovernanceReport,
    targets: &[CleanupHistoryTarget],
) {
    if targets.is_empty() {
        return;
    }
    let mut by_provider_path: HashMap<(String, String), &CleanupHistoryTarget> = HashMap::new();
    let mut by_path: HashMap<String, &CleanupHistoryTarget> = HashMap::new();
    for t in targets {
        if t.clean_count == 0 {
            continue;
        }
        let np = normalize_path_key(Path::new(&t.path));
        by_provider_path.insert((t.provider_id.to_ascii_lowercase(), np.clone()), t);
        by_path
            .entry(np)
            .and_modify(|cur| {
                if t.total_freed_bytes > cur.total_freed_bytes {
                    *cur = t;
                }
            })
            .or_insert(t);
    }

    fn tag_node(
        node: &mut GovernanceNode,
        by_pp: &HashMap<(String, String), &CleanupHistoryTarget>,
        by_p: &HashMap<String, &CleanupHistoryTarget>,
    ) {
        let np = normalize_path_key(Path::new(&node.path));
        if let Some(t) = by_pp
            .get(&(node.provider_id.to_ascii_lowercase(), np.clone()))
            .or_else(|| if node.member_paths.is_empty() { by_p.get(&np) } else { None })
            .filter(|t| match t.target_kind.as_str() {
                "hf_incomplete" => node.id.starts_with("r4:hf:incomplete:"),
                "ollama_partial" => node.id.starts_with("r4:ollama:partial:"),
                _ => node.ring != RingKind::ModelHub || node.member_paths.is_empty(),
            })
        {
            attach_history_metadata(node, t);
        }
        for c in &mut node.children {
            tag_node(c, by_pp, by_p);
        }
    }

    for n in &mut report.nodes {
        tag_node(n, &by_provider_path, &by_path);
    }
}

/// 从目标路径尾部剥离相对子路径（例如从 `D:\proj\.dart_tool\flutter_build` 剥离 `.dart_tool/flutter_build` -> `D:\proj`）
fn derive_project_dir_from_suffix(target_path: &Path, rel_suffix: &str) -> Option<PathBuf> {
    let segs: Vec<&str> = rel_suffix
        .split(['/', '\\'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segs.is_empty() {
        return None;
    }
    let mut cur = target_path;
    for expected in segs.iter().rev() {
        let fname = cur.file_name()?.to_string_lossy();
        if !fname.eq_ignore_ascii_case(expected) {
            return None;
        }
        cur = cur.parent()?;
    }
    if cur.as_os_str().is_empty() {
        None
    } else {
        Some(cur.to_path_buf())
    }
}
