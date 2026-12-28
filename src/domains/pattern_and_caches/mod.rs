use crate::config::DiskWardenConfig;
use crate::domains::CleanupDomainProvider;
use crate::foundation::discovery::DiscoveredEnvironment;
use crate::foundation::executor::fast_purge::keep_plan;
use crate::foundation::executor::retain_trimmer::{
    encode_retain_entry_globs, plan_retain_latest_n_strict, plan_retain_latest_n_with_globs,
    META_RETAIN_ENTRY_GLOBS,
};
use crate::foundation::guard::{NodeGuardContext, SafetyGuard};
use crate::foundation::platform_fs::{format_bytes, is_reparse_point, normalize_path_key};
use crate::foundation::rule_manager::expand_rule_path;
use crate::foundation::scanner::{
    compile_globset, discover_workspace_targets, estimate_project_source_mtime, is_32_hex_hash, now_unix_secs,
    scan_glob_pattern_batch, scan_tree_aggregate, shallow_mtime, MatchedEntryStat,
};
use crate::foundation::types::{
    CustomRuleSpec, GovernanceAction, GovernanceNode, RestoreCostTier, RetainRuleSpec, RingKind,
    RulesConfig, TempRuleSpec, ThermalTier, WorkspaceArtifactRuleSpec,
};
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// 旧配置可直接来自 TOML。只允许批次处理已选成员，不能升级为对父目录的裁剪。
fn batch_policy(
    restore_cost: &str,
    raw_action: &str,
) -> (RestoreCostTier, GovernanceAction, Vec<GovernanceAction>) {
    use GovernanceAction::{FastPurge, ManualOnly, SameVolumeTrash};
    let mut tier = RestoreCostTier::from_str_loose(restore_cost);
    let action = match GovernanceAction::from_str_loose(raw_action) {
        FastPurge => FastPurge,
        SameVolumeTrash => SameVolumeTrash,
        _ => ManualOnly,
    };
    if tier == RestoreCostTier::L0 && action != FastPurge {
        tier = RestoreCostTier::L2;
    }
    let available = match action {
        FastPurge => vec![FastPurge, SameVolumeTrash],
        _ => vec![action],
    };
    (tier, action, available)
}

pub(crate) fn workspace_policy(
    rule: &WorkspaceArtifactRuleSpec,
) -> (RestoreCostTier, GovernanceAction, Vec<GovernanceAction>) {
    let (mut tier, action, available) = batch_policy(&rule.restore_cost, &rule.action);
    if rule.kind == "kondo_build_dir" && tier == RestoreCostTier::L0 {
        tier = RestoreCostTier::L2;
    }
    (tier, action, available)
}

/// 第三环：固定模式临时文件（%TEMP% 孤儿批次）、工程构建中间态（.dart_tool/flutter_build 裁剪 & Kondo 闲置产物）、全局包缓存
pub struct PatternAndCachesDomain {
    /// 可选：测试覆盖 %TEMP% 路径
    pub temp_dir_override: Option<PathBuf>,
    /// 可选：测试覆盖工程扫描根
    pub workspace_roots_override: Option<Vec<PathBuf>>,
    /// 是否包含全局包缓存扫描（默认 true）
    pub include_package_caches: bool,
}

impl Default for PatternAndCachesDomain {
    fn default() -> Self {
        Self {
            temp_dir_override: None,
            workspace_roots_override: None,
            include_package_caches: true,
        }
    }
}

impl CleanupDomainProvider for PatternAndCachesDomain {
    fn ring(&self) -> RingKind {
        RingKind::PatternAndCaches
    }

    fn scan(
        &self,
        _config: &DiskWardenConfig,
        rules: &RulesConfig,
        env: &DiscoveredEnvironment,
        guard: &SafetyGuard,
    ) -> Vec<GovernanceNode> {
        let mut nodes = Vec::new();
        let now = now_unix_secs();

        // 1. %TEMP% 孤儿批次聚合规则（单次 read_dir 复用于全部启用规则，避免重复枚举 %TEMP%）
        let temp_dir = self
            .temp_dir_override
            .as_deref()
            .unwrap_or(&env.temp_dir);
        let enabled_temp_rules: Vec<&TempRuleSpec> =
            rules.temp_rules.iter().filter(|r| r.enabled).collect();
        nodes.extend(scan_temp_rules_batch(
            temp_dir,
            &enabled_temp_rules,
            now,
            rules,
            guard,
        ));

        // 2. 工程工作区裁剪规则（.dart_tool/flutter_build retain_latest_n(1) + verify/log + Kondo 闲置构建目录）
        let ws_roots = self
            .workspace_roots_override
            .as_deref()
            .unwrap_or(&env.workspace_roots);
        if !ws_roots.is_empty() {
            let (retain_hits, artifact_hits) = discover_workspace_targets(
                ws_roots,
                &rules.retain_rules,
                &rules.workspace_artifact_rules,
                5,
            );
            let retain_target_dirs: Vec<PathBuf> =
                retain_hits.iter().map(|h| h.target_dir.clone()).collect();

            // 2a. retain_latest_n 节点（如 .dart_tool/flutter_build 多哈希裁剪）
            let retain_nodes: Vec<GovernanceNode> = retain_hits
                .into_par_iter()
                .filter_map(|hit| {
                    scan_single_retain_target(
                        &hit.target_dir,
                        &hit.project_dir,
                        &hit.rule,
                        now,
                        rules,
                        guard,
                    )
                })
                .collect();
            nodes.extend(retain_nodes);

            // 2b. 工程构建中间态与 Kondo 闲置构建目录
            let artifact_nodes: Vec<GovernanceNode> = artifact_hits
                .into_par_iter()
                .filter_map(|hit| {
                    // 若已有 retain_rules 精确纳管该目录或其子目录（例如 build/test_cache/build 仅保留最新 1 项），
                    // 则跳过对父目录（如 build/test_cache）的整目录清理，避免破坏最新保留项。
                    if retain_target_dirs.iter().any(|rd| {
                        crate::foundation::platform_fs::is_path_same_or_descendant(
                            rd,
                            &hit.target_path,
                        )
                    }) {
                        return None;
                    }
                    scan_single_workspace_artifact(
                        &hit.target_path,
                        &hit.project_dir,
                        hit.project_latest_mtime,
                        &hit.rule,
                        now,
                        rules,
                        guard,
                    )
                })
                .collect();
            nodes.extend(artifact_nodes);
        }

        // 3. 全局包管理器缓存（uv / pip / Cargo / Gradle / pnpm / npm / Yarn / NuGet -> 全部 L2）
        if self.include_package_caches {
            let pkg_nodes: Vec<GovernanceNode> = env
                .package_caches
                .par_iter()
                .filter(|c| c.path.exists() && !is_reparse_point(&c.path))
                .filter_map(|cache| {
                    let agg = scan_tree_aggregate(&cache.path);
                    if agg.disk_bytes == 0 {
                        return None;
                    }
                    let age_h = if agg.deep_latest_mtime > 0.0 {
                        (now - agg.deep_latest_mtime).max(0.0) / 3600.0
                    } else {
                        0.0
                    };
                    let mut node = GovernanceNode {
                        id: format!("r3:pkg:{}", cache.id),
                        ring: RingKind::PatternAndCaches,
                        provider_id: cache.id.clone(),
                        name: cache.name.clone(),
                        path: cache.path.to_string_lossy().into_owned(),
                        logical_bytes: agg.logical_bytes,
                        disk_bytes: agg.disk_bytes,
                        reclaimable_bytes: agg.disk_bytes,
                        cluster_waste_bytes: agg.cluster_waste_bytes,
                        file_count: agg.file_count,
                        ntfs_compressed: agg.ntfs_compressed,
                        deep_latest_mtime: agg.deep_latest_mtime,
                        thermal: ThermalTier::from_age_hours(
                            age_h,
                            rules.warm_hours,
                            rules.stale_days,
                        ),
                        initial_tier: RestoreCostTier::L2,
                        effective_tier: RestoreCostTier::L2,
                        recommended_action: GovernanceAction::FastPurge,
                        available_actions: vec![
                            GovernanceAction::FastPurge,
                            GovernanceAction::SafeQuarantine,
                            GovernanceAction::RelocateJunction,
                        ],
                        clear_children_only: true,
                        retain_keep_n: None,
                        retain_hash_dirs_only: false,
                        min_age_hours: 0,
                        keep_file_globs: Vec::new(),
                        member_paths: Vec::new(),
                        lock_evidence: Vec::new(),
                        notes: cache.description.clone(),
                        warnings: Vec::new(),
                        children: Vec::new(),
                        metadata: HashMap::new(),
                    };
                    guard.evaluate_node(&mut node, false, false);
                    Some(node)
                })
                .collect();
            nodes.extend(pkg_nodes);
        }

        // 4. 用户自定义规则 (rules.toml [[custom_rules]])
        let custom_nodes: Vec<GovernanceNode> = rules
            .custom_rules
            .par_iter()
            .filter(|r| r.enabled)
            .filter_map(|rule| scan_custom_rule(rule, now, rules, guard))
            .collect();
        nodes.extend(custom_nodes);

        nodes.sort_by(|a, b| b.reclaimable_bytes.cmp(&a.reclaimable_bytes).then_with(|| b.disk_bytes.cmp(&a.disk_bytes)));
        nodes
    }
}

/// 轻量 L0 专用探索扫描（供应用内守护仅在低水位回退时调用：完全跳过 L2 全局包缓存与 Kondo 巨型目录）
pub fn scan_pattern_and_caches_l0_only(
    rules: &RulesConfig,
    env: &DiscoveredEnvironment,
    guard: &SafetyGuard,
    temp_dir_override: Option<&Path>,
    workspace_roots_override: Option<&[PathBuf]>,
) -> Vec<GovernanceNode> {
    let mut nodes = Vec::new();
    let now = now_unix_secs();

    let temp_dir = temp_dir_override.unwrap_or(&env.temp_dir);
    let l0_temp_rules: Vec<&TempRuleSpec> = rules
        .temp_rules
        .iter()
        .filter(|r| r.enabled && RestoreCostTier::from_str_loose(&r.restore_cost) == RestoreCostTier::L0)
        .collect();
    nodes.extend(scan_temp_rules_batch(temp_dir, &l0_temp_rules, now, rules, guard));

    let ws_roots = workspace_roots_override.unwrap_or(&env.workspace_roots);
    let l0_retain: Vec<RetainRuleSpec> = rules
        .retain_rules
        .iter()
        .filter(|r| r.enabled && RestoreCostTier::from_str_loose(&r.restore_cost) == RestoreCostTier::L0)
        .cloned()
        .collect();
    let l0_artifacts: Vec<WorkspaceArtifactRuleSpec> = rules
        .workspace_artifact_rules
        .iter()
        .filter(|r| r.enabled && RestoreCostTier::from_str_loose(&r.restore_cost) == RestoreCostTier::L0)
        .cloned()
        .collect();
    if !ws_roots.is_empty() && (!l0_retain.is_empty() || !l0_artifacts.is_empty()) {
        let (retain_hits, artifact_hits) =
            discover_workspace_targets(ws_roots, &l0_retain, &l0_artifacts, 5);
        let retain_target_dirs: Vec<PathBuf> =
            retain_hits.iter().map(|h| h.target_dir.clone()).collect();
        nodes.extend(
            retain_hits
                .into_par_iter()
                .filter_map(|hit| {
                    scan_single_retain_target(
                        &hit.target_dir,
                        &hit.project_dir,
                        &hit.rule,
                        now,
                        rules,
                        guard,
                    )
                })
                .collect::<Vec<_>>(),
        );
        nodes.extend(
            artifact_hits
                .into_par_iter()
                .filter_map(|hit| {
                    if retain_target_dirs.iter().any(|rd| {
                        crate::foundation::platform_fs::is_path_same_or_descendant(
                            rd,
                            &hit.target_path,
                        )
                    }) {
                        return None;
                    }
                    scan_single_workspace_artifact(
                        &hit.target_path,
                        &hit.project_dir,
                        hit.project_latest_mtime,
                        &hit.rule,
                        now,
                        rules,
                        guard,
                    )
                })
                .collect::<Vec<_>>(),
        );
    }

    let l0_custom: Vec<GovernanceNode> = rules
        .custom_rules
        .par_iter()
        .filter(|r| r.enabled && RestoreCostTier::from_str_loose(&r.restore_cost) == RestoreCostTier::L0)
        .filter_map(|rule| scan_custom_rule(rule, now, rules, guard))
        .collect();
    nodes.extend(l0_custom);

    nodes.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.disk_bytes.cmp(&a.disk_bytes))
    });
    nodes
}

/// 单目录直击扫描一条 retain_latest_n 规则（无需遍历整个工程根目录）
pub fn scan_single_retain_target(
    target_dir: &Path,
    project_dir: &Path,
    rule: &RetainRuleSpec,
    now: f64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Option<GovernanceNode> {
    if rule.keep_latest_n == 0 || !target_dir.is_dir() || is_reparse_point(target_dir) {
        return None;
    }
    let rule_tier = RestoreCostTier::from_str_loose(&rule.restore_cost);
    let strict_l0 = rule_tier == RestoreCostTier::L0;
    let plan = plan_retain_latest_n_strict(
        target_dir,
        rule.keep_latest_n,
        rule.hash_dirs_only,
        &rule.keep_file_globs,
        rule.min_age_hours,
        Some(guard),
        strict_l0 || guard.enable_restart_manager,
    );
    if plan.total_disk_bytes == 0 {
        return None;
    }
    let evict_count = plan.evictable.len();
    let kept_count = plan.kept.len();
    let latest_mt = plan
        .kept
        .iter()
        .chain(plan.evictable.iter())
        .map(|c| c.agg.deep_latest_mtime)
        .fold(0.0f64, f64::max);
    let total_files: u64 = plan
        .kept
        .iter()
        .chain(plan.evictable.iter())
        .map(|c| c.agg.file_count)
        .sum();
    let total_logical: u64 = plan
        .kept
        .iter()
        .chain(plan.evictable.iter())
        .map(|c| c.agg.logical_bytes)
        .sum();
    let proj_name = project_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| project_dir.display().to_string());

    let tier = if evict_count > 0 {
        rule_tier
    } else {
        RestoreCostTier::L3
    };
    let rec_action = if evict_count > 0 {
        GovernanceAction::RetainLatestN
    } else {
        GovernanceAction::ManualOnly
    };
    let mut warnings = Vec::new();
    if evict_count > 0 {
        warnings.push(format!(
            "堆积 {} 个历史构建哈希，保留最新 {} 个后可回收 {}",
            evict_count,
            rule.keep_latest_n,
            format_bytes(plan.reclaimable_bytes)
        ));
    }

    let mut node = GovernanceNode {
        id: format!("r3:retain:{}:{}", rule.id, target_dir.display()),
        ring: RingKind::PatternAndCaches,
        provider_id: rule.id.clone(),
        name: format!("{} [{}]", rule.name, proj_name),
        path: target_dir.to_string_lossy().into_owned(),
        logical_bytes: total_logical,
        disk_bytes: plan.total_disk_bytes,
        reclaimable_bytes: plan.reclaimable_bytes,
        cluster_waste_bytes: 0,
        file_count: total_files,
        ntfs_compressed: false,
        deep_latest_mtime: latest_mt,
        thermal: ThermalTier::from_age_hours(
            (now - latest_mt).max(0.0) / 3600.0,
            rules.warm_hours,
            rules.stale_days,
        ),
        initial_tier: tier,
        effective_tier: tier,
        recommended_action: rec_action,
        available_actions: vec![GovernanceAction::RetainLatestN],
        clear_children_only: false,
        retain_keep_n: Some(rule.keep_latest_n),
        retain_hash_dirs_only: rule.hash_dirs_only,
        min_age_hours: rule.min_age_hours,
        keep_file_globs: rule.keep_file_globs.clone(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: format!(
            "保留 {} 项 / 可裁剪 {} 项 · {}",
            kept_count, evict_count, rule.description
        ),
        warnings,
        children: Vec::new(),
        metadata: HashMap::from([
            ("evictable_count".into(), evict_count.to_string()),
            ("kept_count".into(), kept_count.to_string()),
        ]),
    };
    guard.evaluate_node_with_context(
        &mut node,
        &NodeGuardContext {
            run_rm_handles: strict_l0,
            probe_open_handles: strict_l0,
            parent_workspace_dir: Some(project_dir),
            ..Default::default()
        },
    );
    Some(node)
}

/// 单路径直击扫描一条工程构建产物规则（无需全工作区递归探索）
pub fn scan_single_workspace_artifact(
    target_path: &Path,
    project_dir: &Path,
    project_latest_mtime: f64,
    rule: &WorkspaceArtifactRuleSpec,
    now: f64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Option<GovernanceNode> {
    if !rule.enabled || !target_path.exists() || is_reparse_point(target_path) {
        return None;
    }
    if !rule.marker_files.is_empty() && !rule.marker_files.iter().any(|m| project_dir.join(m).exists()) {
        return None;
    }
    let proj_mt = if project_latest_mtime > 0.0 {
        project_latest_mtime
    } else if project_dir.is_dir() {
        estimate_project_source_mtime(project_dir)
    } else {
        0.0
    };
    let age_hours = if proj_mt > 0.0 {
        (now - proj_mt).max(0.0) / 3600.0
    } else {
        0.0
    };
    // Kondo 闲置目录必须超过最小闲置小时数才展示，先浅层判定源码活跃度，避免白扫巨型 target/node_modules
    if rule.kind == "kondo_build_dir" && age_hours < rule.min_age_hours as f64 {
        return None;
    }
    let agg = scan_tree_aggregate(target_path);
    let min_size = if rule.kind == "kondo_build_dir" {
        5 * 1024 * 1024
    } else {
        64 * 1024
    };
    if agg.disk_bytes < min_size {
        return None;
    }
    let file_age_hours = if agg.deep_latest_mtime > 0.0 {
        (now - agg.deep_latest_mtime).max(0.0) / 3600.0
    } else {
        age_hours
    };
    if file_age_hours < rule.min_age_hours as f64 && rule.kind != "kondo_build_dir" {
        return None;
    }

    let proj_name = project_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| project_dir.display().to_string());
    let entry_name = target_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();

    let (tier, action, available_actions) = workspace_policy(rule);
    let mut node = GovernanceNode {
        id: format!("r3:ws:{}:{}", rule.id, target_path.display()),
        ring: RingKind::PatternAndCaches,
        provider_id: rule.id.clone(),
        name: format!("{} / {} ({})", proj_name, entry_name, rule.name),
        path: target_path.to_string_lossy().into_owned(),
        logical_bytes: agg.logical_bytes,
        disk_bytes: agg.disk_bytes,
        reclaimable_bytes: agg.disk_bytes,
        cluster_waste_bytes: agg.cluster_waste_bytes,
        file_count: agg.file_count,
        ntfs_compressed: agg.ntfs_compressed,
        deep_latest_mtime: agg.deep_latest_mtime,
        thermal: ThermalTier::from_age_hours(file_age_hours, rules.warm_hours, rules.stale_days),
        initial_tier: tier,
        effective_tier: tier,
        recommended_action: action,
        available_actions,
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: rule.min_age_hours,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: format!("项目已闲置 {:.0} 天 · {}", age_hours / 24.0, rule.description),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };
    let strict_l0 = tier == RestoreCostTier::L0;
    guard.evaluate_node_with_context(
        &mut node,
        &NodeGuardContext {
            run_rm_handles: strict_l0,
            probe_open_handles: strict_l0,
            parent_workspace_dir: if strict_l0 { Some(project_dir) } else { None },
            ..Default::default()
        },
    );
    Some(node)
}

/// 单父目录直击扫描一条 subdir_pattern 工程产物规则（如直接只读 `<project>/.dart_tool`）
pub fn scan_workspace_subdir_pattern_dir(
    parent_dir: &Path,
    project_dir: &Path,
    rule: &WorkspaceArtifactRuleSpec,
    now: f64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Vec<GovernanceNode> {
    if !parent_dir.is_dir() || is_reparse_point(parent_dir) {
        return Vec::new();
    }
    let Some(gs) = compile_globset(&rule.entry_globs) else {
        return Vec::new();
    };
    let Ok(rd) = fs::read_dir(parent_dir) else {
        return Vec::new();
    };
    let proj_mtime = if project_dir.is_dir() {
        estimate_project_source_mtime(project_dir)
    } else {
        0.0
    };
    let candidates: Vec<PathBuf> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if is_reparse_point(&p) {
                return None;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            gs.is_match(&name).then_some(p)
        })
        .collect();
    candidates
        .into_par_iter()
        .filter_map(|ep| {
            scan_single_workspace_artifact(&ep, project_dir, proj_mtime, rule, now, rules, guard)
        })
        .collect()
}

/// 批量扫描一组 %TEMP% 规则：仅执行一次 `fs::read_dir(temp_dir)` 复用于全部规则，大幅降低 I/O
pub fn scan_temp_rules_batch(
    temp_dir: &Path,
    target_rules: &[&TempRuleSpec],
    now: f64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Vec<GovernanceNode> {
    if target_rules.is_empty() || !temp_dir.is_dir() {
        return Vec::new();
    }
    let Ok(rd) = fs::read_dir(temp_dir) else {
        return Vec::new();
    };
    let entries: Vec<(PathBuf, String, bool)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if is_reparse_point(&p) {
                return None;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or_else(|_| p.is_dir());
            Some((p, name, is_dir))
        })
        .collect();

    target_rules
        .par_iter()
        .filter_map(|rule| {
            let gs = compile_globset(&rule.globs)?;
            let matched_raw: Vec<(PathBuf, String, bool)> = entries
                .iter()
                .filter(|(_, name, _)| gs.is_match(name))
                .cloned()
                .collect();
            if matched_raw.is_empty() {
                return None;
            }
            let mut matched: Vec<MatchedEntryStat> = matched_raw
                .into_par_iter()
                .map(|(path, name, is_dir)| {
                    let agg = scan_tree_aggregate(&path);
                    MatchedEntryStat {
                        path,
                        name,
                        is_dir,
                        agg,
                    }
                })
                .collect();
            matched.sort_by(|a, b| b.agg.disk_bytes.cmp(&a.agg.disk_bytes));
            build_temp_rule_node(temp_dir, rule, matched, now, rules, guard)
        })
        .collect()
}

fn build_temp_rule_node(
    temp_dir: &Path,
    rule: &TempRuleSpec,
    matched: Vec<MatchedEntryStat>,
    now: f64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Option<GovernanceNode> {
    if matched.is_empty() || rule.keep_latest_n == Some(0) {
        return None;
    }

    // 计算每项有效 mtime，并按最新优先排序（当配置 keep_latest_n 时保证最新 N 项原地保留）
    let mut ranked: Vec<(&crate::foundation::scanner::MatchedEntryStat, f64)> = matched
        .iter()
        .map(|m| {
            let mt = if m.agg.deep_latest_mtime > 0.0 {
                m.agg.deep_latest_mtime
            } else {
                shallow_mtime(&m.path)
            };
            (m, mt)
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.0.name.cmp(&a.0.name))
    });

    let keep_n = rule.keep_latest_n.unwrap_or(0);
    let min_age_secs = (rule.min_age_hours as f64) * 3600.0;
    let mut ready_members = Vec::new();
    let mut kept_latest_count = 0usize;
    let mut cooling_count = 0usize;
    let mut total_logical = 0u64;
    let mut total_disk = 0u64;
    let mut total_waste = 0u64;
    let mut total_files = 0u64;
    let mut latest_mt = 0.0f64;

    for (idx, (m, item_mt)) in ranked.into_iter().enumerate() {
        if keep_n > 0 && idx < keep_n {
            kept_latest_count += 1;
            continue;
        }
        let age = if item_mt > 0.0 {
            (now - item_mt).max(0.0)
        } else {
            0.0
        };
        if min_age_secs > 0.0 && age < min_age_secs {
            cooling_count += 1;
            continue;
        }
        total_logical += m.agg.logical_bytes;
        total_disk += m.agg.disk_bytes;
        total_waste += m.agg.cluster_waste_bytes;
        total_files += m.agg.file_count;
        if item_mt > latest_mt {
            latest_mt = item_mt;
        }
        ready_members.push(m.path.to_string_lossy().into_owned());
    }

    if ready_members.is_empty() {
        return None;
    }

    let (tier, action, available_actions) = batch_policy(&rule.restore_cost, &rule.action);
    let mut warnings = Vec::new();
    if kept_latest_count > 0 {
        warnings.push(format!(
            "已按规则保留最新 {kept_latest_count} 项，仅对更旧的 {} 项执行清理",
            ready_members.len()
        ));
    }
    if cooling_count > 0 {
        warnings.push(format!(
            "另有 {cooling_count} 项处于 {}h 冷却期内已自动跳过",
            rule.min_age_hours
        ));
    }

    let mut metadata = HashMap::new();
    if kept_latest_count > 0 {
        metadata.insert("kept_latest_count".into(), kept_latest_count.to_string());
    }

    let mut node = GovernanceNode {
        // The same rule can legitimately hit multiple TEMP roots.  Include
        // the normalized root in the identity so history probing cannot drop
        // one drive before preferred-drive ordering runs.
        id: format!("r3:temp:{}:{}", rule.id, normalize_path_key(temp_dir)),
        ring: RingKind::PatternAndCaches,
        provider_id: rule.id.clone(),
        name: format!("{} ({} 项)", rule.name, ready_members.len()),
        path: temp_dir.to_string_lossy().into_owned(),
        logical_bytes: total_logical,
        disk_bytes: total_disk,
        reclaimable_bytes: total_disk,
        cluster_waste_bytes: total_waste,
        file_count: total_files,
        ntfs_compressed: false,
        deep_latest_mtime: latest_mt,
        thermal: ThermalTier::from_age_hours(
            (now - latest_mt).max(0.0) / 3600.0,
            rules.warm_hours,
            rules.stale_days,
        ),
        initial_tier: tier,
        effective_tier: tier,
        recommended_action: action,
        available_actions,
        clear_children_only: false,
        retain_keep_n: rule.keep_latest_n,
        retain_hash_dirs_only: false,
        min_age_hours: rule.min_age_hours,
        keep_file_globs: Vec::new(),
        member_paths: ready_members,
        lock_evidence: Vec::new(),
        notes: format!(
            "匹配模式: {}{} · {}",
            rule.globs.join(", "),
            if keep_n > 0 {
                format!(" · 保留最新 {keep_n} 项")
            } else {
                String::new()
            },
            rule.description
        ),
        warnings,
        children: Vec::new(),
        metadata,
    };

    // 对 %TEMP% 批次开启严格运行引用防护（命令行/EXE/hsperfdata + RestartManager + 内核句柄探测 + lock_hints 存活期保护）
    let strict_l0 = tier == RestoreCostTier::L0;
    guard.evaluate_node_with_context(
        &mut node,
        &NodeGuardContext {
            run_rm_handles: strict_l0,
            probe_open_handles: strict_l0,
            hint_process_names: &rule.lock_hints,
            ..Default::default()
        },
    );
    Some(node)
}

pub fn scan_custom_rule(
    rule: &CustomRuleSpec,
    now: f64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Option<GovernanceNode> {
    let root_buf = expand_rule_path(&rule.root_dir);
    let root = root_buf.as_path();
    if !rule.enabled || !root.is_dir() || is_reparse_point(root) {
        return None;
    }

    if let Some(keep_n) = rule.keep_latest_n {
        if keep_n == 0 || GovernanceAction::from_str_loose(&rule.action) != GovernanceAction::RetainLatestN {
            return None;
        }
        let rule_tier = RestoreCostTier::from_str_loose(&rule.restore_cost);
        let strict_l0 = rule_tier == RestoreCostTier::L0;
        let hints = if strict_l0 {
            rule.lock_hints.as_slice()
        } else {
            &[]
        };
        let plan = plan_retain_latest_n_with_globs(
            root,
            keep_n,
            rule.hash_dirs_only,
            &rule.globs,
            &rule.keep_file_globs,
            rule.min_age_hours,
            Some(guard),
            strict_l0 || guard.enable_restart_manager,
            hints,
        );
        if plan.total_disk_bytes == 0 && plan.kept.is_empty() && plan.evictable.is_empty() {
            return None;
        }
        let evict_count = plan.evictable.len();
        let kept_count = plan.kept.len();
        let tier = if evict_count == 0 {
            RestoreCostTier::L3
        } else {
            rule_tier
        };
        let latest_mt = plan
            .kept
            .iter()
            .chain(plan.evictable.iter())
            .map(|c| c.agg.deep_latest_mtime)
            .fold(0.0f64, f64::max);
        let total_logical: u64 = plan
            .kept
            .iter()
            .chain(plan.evictable.iter())
            .map(|c| c.agg.logical_bytes)
            .sum();
        let total_files: u64 = plan
            .kept
            .iter()
            .chain(plan.evictable.iter())
            .map(|c| c.agg.file_count)
            .sum();
        let mut warnings = Vec::new();
        if evict_count > 0 {
            warnings.push(format!(
                "堆积 {} 个历史条目，保留最新 {} 个后可回收 {}",
                evict_count,
                keep_n,
                format_bytes(plan.reclaimable_bytes)
            ));
        }
        let mut metadata = HashMap::from([
            ("evictable_count".into(), evict_count.to_string()),
            ("kept_count".into(), kept_count.to_string()),
        ]);
        if let Some(encoded) = encode_retain_entry_globs(&rule.globs) {
            metadata.insert(META_RETAIN_ENTRY_GLOBS.into(), encoded);
        }
        let mut node = GovernanceNode {
            id: format!("r3:custom:{}", rule.id),
            ring: RingKind::PatternAndCaches,
            provider_id: rule.id.clone(),
            name: format!("{} (自定义保留最新 {})", rule.name, keep_n),
            path: root.to_string_lossy().into_owned(),
            logical_bytes: total_logical,
            disk_bytes: plan.total_disk_bytes,
            reclaimable_bytes: plan.reclaimable_bytes,
            cluster_waste_bytes: 0,
            file_count: total_files,
            ntfs_compressed: false,
            deep_latest_mtime: latest_mt,
            thermal: ThermalTier::from_age_hours(
                (now - latest_mt).max(0.0) / 3600.0,
                rules.warm_hours,
                rules.stale_days,
            ),
            initial_tier: tier,
            effective_tier: tier,
            recommended_action: if evict_count == 0 {
                GovernanceAction::ManualOnly
            } else {
                GovernanceAction::RetainLatestN
            },
            available_actions: vec![GovernanceAction::RetainLatestN],
            clear_children_only: false,
            retain_keep_n: Some(keep_n),
            retain_hash_dirs_only: rule.hash_dirs_only,
            min_age_hours: rule.min_age_hours,
            keep_file_globs: rule.keep_file_globs.clone(),
            member_paths: Vec::new(),
            lock_evidence: Vec::new(),
            notes: format!(
                "保留 {} 项 / 可裁剪 {} 项 · 匹配模式: {} · {}",
                kept_count,
                evict_count,
                rule.globs.join(", "),
                rule.description
            ),
            warnings,
            children: Vec::new(),
            metadata,
        };
        guard.evaluate_node_with_context(
            &mut node,
            &NodeGuardContext {
                run_rm_handles: strict_l0,
                probe_open_handles: strict_l0,
                hint_process_names: &rule.lock_hints,
                ..Default::default()
            },
        );
        return Some(node);
    }

    let keep = keep_plan::strict_globs(&rule.keep_file_globs).ok()?;
    let matched = scan_glob_pattern_batch(root, &rule.globs);
    let min_age_secs = (rule.min_age_hours as f64) * 3600.0;
    let mut members = Vec::new();
    let mut protected_bytes = HashMap::new();
    let mut tot_log = 0u64;
    let mut tot_disk = 0u64;
    let mut tot_files = 0u64;
    let mut latest = 0.0f64;

    for m in matched {
        if keep.is_match(&m.name) || (rule.hash_dirs_only && (!m.is_dir || !is_32_hex_hash(&m.name))) {
            continue;
        }
        let item_mt = if m.agg.deep_latest_mtime > 0.0 {
            m.agg.deep_latest_mtime
        } else {
            shallow_mtime(&m.path)
        };
        let age = if item_mt > 0.0 {
            (now - item_mt).max(0.0)
        } else {
            0.0
        };
        if min_age_secs > 0.0 && age < min_age_secs {
            continue;
        }
        let member = m.path.to_string_lossy().into_owned();
        if m.is_dir && !keep.is_empty() {
            let selection = keep_plan::select(root, &m.path, &rule.keep_file_globs).ok()?;
            if selection.removable.is_empty() {
                continue;
            }
            if !selection.kept.is_empty() {
                let retained = selection.kept.iter().fold(0u64, |total, p| {
                    total.saturating_add(scan_tree_aggregate(p).disk_bytes)
                });
                protected_bytes.insert(member.clone(), retained);
            }
        }
        tot_log += m.agg.logical_bytes;
        tot_disk += m.agg.disk_bytes;
        tot_files += m.agg.file_count;
        if item_mt > latest {
            latest = item_mt;
        }
        members.push(member);
    }
    if members.is_empty() {
        return None;
    }

    let (tier, action, available_actions) = batch_policy(&rule.restore_cost, &rule.action);
    let mut node = GovernanceNode {
        id: format!("r3:custom:{}", rule.id),
        ring: RingKind::PatternAndCaches,
        provider_id: rule.id.clone(),
        name: format!("{} ({} 项 · 自定义)", rule.name, members.len()),
        path: root.to_string_lossy().into_owned(),
        logical_bytes: tot_log,
        disk_bytes: tot_disk,
        reclaimable_bytes: tot_disk,
        cluster_waste_bytes: 0,
        file_count: tot_files,
        ntfs_compressed: false,
        deep_latest_mtime: latest,
        thermal: ThermalTier::from_age_hours(
            (now - latest).max(0.0) / 3600.0,
            rules.warm_hours,
            rules.stale_days,
        ),
        initial_tier: tier,
        effective_tier: tier,
        recommended_action: action,
        available_actions,
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: rule.min_age_hours,
        keep_file_globs: rule.keep_file_globs.clone(),
        member_paths: members,
        lock_evidence: Vec::new(),
        notes: rule.description.clone(),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };
    let strict_l0 = tier == RestoreCostTier::L0;
    guard.evaluate_node_with_context(
        &mut node,
        &NodeGuardContext {
            run_rm_handles: strict_l0,
            probe_open_handles: strict_l0,
            hint_process_names: &rule.lock_hints,
            ..Default::default()
        },
    );
    // 风控可能剔除锁定的成员并重算体积，仅从仍在批次中的目录扣除保留项。
    for member in &node.member_paths {
        if let Some(bytes) = protected_bytes.get(member) {
            node.reclaimable_bytes = node.reclaimable_bytes.saturating_sub(*bytes);
        }
    }
    Some(node)
}
