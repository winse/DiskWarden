use crate::config::AgentVaultConfig;
use crate::domains::CleanupDomainProvider;
use crate::foundation::discovery::DiscoveredEnvironment;
use crate::foundation::executor::retain_trimmer::plan_retain_latest_n;
use crate::foundation::guard::SafetyGuard;
use crate::foundation::platform_fs::{format_bytes, is_reparse_point};
use crate::foundation::scanner::{
    discover_workspace_targets, now_unix_secs, scan_glob_pattern_batch, scan_tree_aggregate,
};
use crate::foundation::types::{
    CustomRuleSpec, GovernanceAction, GovernanceNode, RestoreCostTier, RingKind, RulesConfig,
    TempRuleSpec, ThermalTier,
};
use rayon::prelude::*;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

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
        _config: &AgentVaultConfig,
        rules: &RulesConfig,
        env: &DiscoveredEnvironment,
        guard: &SafetyGuard,
    ) -> Vec<GovernanceNode> {
        let mut nodes = Vec::new();
        let now = now_unix_secs();

        // 1. %TEMP% 孤儿批次聚合规则
        let temp_dir = self
            .temp_dir_override
            .as_deref()
            .unwrap_or(&env.temp_dir);
        let temp_nodes: Vec<GovernanceNode> = rules
            .temp_rules
            .par_iter()
            .filter(|r| r.enabled)
            .filter_map(|rule| scan_temp_rule(temp_dir, rule, now, rules, guard))
            .collect();
        nodes.extend(temp_nodes);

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

            // 2a. retain_latest_n 节点（如 .dart_tool/flutter_build 多哈希裁剪）
            let retain_nodes: Vec<GovernanceNode> = retain_hits
                .into_par_iter()
                .filter_map(|hit| {
                    let plan = plan_retain_latest_n(
                        &hit.target_dir,
                        hit.rule.keep_latest_n,
                        hit.rule.hash_dirs_only,
                        &hit.rule.keep_file_globs,
                        hit.rule.min_age_hours,
                        Some(guard),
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
                    let proj_name = hit
                        .project_dir
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| hit.project_dir.display().to_string());

                    let tier = if evict_count > 0 {
                        RestoreCostTier::from_str_loose(&hit.rule.restore_cost)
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
                            hit.rule.keep_latest_n,
                            format_bytes(plan.reclaimable_bytes)
                        ));
                    }

                    let mut node = GovernanceNode {
                        id: format!("r3:retain:{}:{}", hit.rule.id, hit.target_dir.display()),
                        ring: RingKind::PatternAndCaches,
                        provider_id: hit.rule.id.clone(),
                        name: format!("{} [{}]", hit.rule.name, proj_name),
                        path: hit.target_dir.to_string_lossy().into_owned(),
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
                            rules.stale_days_l1,
                        ),
                        initial_tier: tier,
                        effective_tier: tier,
                        recommended_action: rec_action,
                        available_actions: vec![GovernanceAction::RetainLatestN],
                        clear_children_only: false,
                        retain_keep_n: Some(hit.rule.keep_latest_n),
                        retain_hash_dirs_only: hit.rule.hash_dirs_only,
                        min_age_hours: hit.rule.min_age_hours,
                        keep_file_globs: hit.rule.keep_file_globs.clone(),
                        member_paths: Vec::new(),
                        lock_evidence: Vec::new(),
                        notes: format!(
                            "保留 {} 项 / 可裁剪 {} 项 · {}",
                            kept_count, evict_count, hit.rule.description
                        ),
                        warnings,
                        children: Vec::new(),
                        metadata: HashMap::from([
                            ("evictable_count".into(), evict_count.to_string()),
                            ("kept_count".into(), kept_count.to_string()),
                        ]),
                    };
                    guard.evaluate_node(&mut node, false, false);
                    Some(node)
                })
                .collect();
            nodes.extend(retain_nodes);

            // 2b. 工程构建中间态与 Kondo 闲置构建目录
            let artifact_nodes: Vec<GovernanceNode> = artifact_hits
                .into_par_iter()
                .filter_map(|hit| {
                    let age_hours = if hit.project_latest_mtime > 0.0 {
                        (now - hit.project_latest_mtime).max(0.0) / 3600.0
                    } else {
                        0.0
                    };
                    // Kondo 闲置目录必须超过最小闲置小时数才展示，避免刷屏活跃工程
                    if hit.rule.kind == "kondo_build_dir" && age_hours < hit.rule.min_age_hours as f64 {
                        return None;
                    }
                    let agg = scan_tree_aggregate(&hit.target_path);
                    let min_size = if hit.rule.kind == "kondo_build_dir" {
                        5 * 1024 * 1024 // Kondo 忽略 <5 MB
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
                    if file_age_hours < hit.rule.min_age_hours as f64 && hit.rule.kind != "kondo_build_dir" {
                        return None;
                    }

                    let proj_name = hit
                        .project_dir
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| hit.project_dir.display().to_string());
                    let entry_name = hit
                        .target_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();

                    let tier = RestoreCostTier::from_str_loose(&hit.rule.restore_cost);
                    let action = GovernanceAction::from_str_loose(&hit.rule.action);
                    let mut node = GovernanceNode {
                        id: format!("r3:ws:{}:{}", hit.rule.id, hit.target_path.display()),
                        ring: RingKind::PatternAndCaches,
                        provider_id: hit.rule.id.clone(),
                        name: format!("{} / {} ({})", proj_name, entry_name, hit.rule.name),
                        path: hit.target_path.to_string_lossy().into_owned(),
                        logical_bytes: agg.logical_bytes,
                        disk_bytes: agg.disk_bytes,
                        reclaimable_bytes: agg.disk_bytes,
                        cluster_waste_bytes: agg.cluster_waste_bytes,
                        file_count: agg.file_count,
                        ntfs_compressed: agg.ntfs_compressed,
                        deep_latest_mtime: agg.deep_latest_mtime,
                        thermal: ThermalTier::from_age_hours(
                            file_age_hours,
                            rules.warm_hours,
                            rules.stale_days_l1,
                        ),
                        initial_tier: tier,
                        effective_tier: tier,
                        recommended_action: action,
                        available_actions: vec![
                            GovernanceAction::FastPurge,
                            GovernanceAction::SameVolumeTrash,
                        ],
                        clear_children_only: false,
                        retain_keep_n: None,
                        retain_hash_dirs_only: false,
                        min_age_hours: hit.rule.min_age_hours,
                        keep_file_globs: Vec::new(),
                        member_paths: Vec::new(),
                        lock_evidence: Vec::new(),
                        notes: format!(
                            "项目已闲置 {:.0} 天 · {}",
                            age_hours / 24.0,
                            hit.rule.description
                        ),
                        warnings: Vec::new(),
                        children: Vec::new(),
                        metadata: HashMap::new(),
                    };
                    guard.evaluate_node(&mut node, false, false);
                    Some(node)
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
                            rules.stale_days_l1,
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

fn scan_temp_rule(
    temp_dir: &Path,
    rule: &TempRuleSpec,
    now: f64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Option<GovernanceNode> {
    let matched = scan_glob_pattern_batch(temp_dir, &rule.globs);
    if matched.is_empty() {
        return None;
    }
    let min_age_secs = (rule.min_age_hours as f64) * 3600.0;
    let mut ready_members = Vec::new();
    let mut cooling_count = 0usize;
    let mut total_logical = 0u64;
    let mut total_disk = 0u64;
    let mut total_waste = 0u64;
    let mut total_files = 0u64;
    let mut latest_mt = 0.0f64;

    for m in &matched {
        let age = if m.agg.deep_latest_mtime > 0.0 {
            (now - m.agg.deep_latest_mtime).max(0.0)
        } else {
            min_age_secs + 1.0
        };
        if age < min_age_secs {
            cooling_count += 1;
            continue;
        }
        total_logical += m.agg.logical_bytes;
        total_disk += m.agg.disk_bytes;
        total_waste += m.agg.cluster_waste_bytes;
        total_files += m.agg.file_count;
        if m.agg.deep_latest_mtime > latest_mt {
            latest_mt = m.agg.deep_latest_mtime;
        }
        ready_members.push(m.path.to_string_lossy().into_owned());
    }

    if ready_members.is_empty() {
        return None;
    }

    let tier = RestoreCostTier::from_str_loose(&rule.restore_cost);
    let action = GovernanceAction::from_str_loose(&rule.action);
    let mut warnings = Vec::new();
    if cooling_count > 0 {
        warnings.push(format!(
            "另有 {cooling_count} 项处于 {}h 冷却期内已自动跳过",
            rule.min_age_hours
        ));
    }

    let mut node = GovernanceNode {
        id: format!("r3:temp:{}", rule.id),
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
            rules.stale_days_l1,
        ),
        initial_tier: tier,
        effective_tier: tier,
        recommended_action: action,
        available_actions: vec![
            GovernanceAction::FastPurge,
            GovernanceAction::SameVolumeTrash,
        ],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: rule.min_age_hours,
        keep_file_globs: Vec::new(),
        member_paths: ready_members,
        lock_evidence: Vec::new(),
        notes: format!(
            "匹配模式: {} · {}",
            rule.globs.join(", "),
            rule.description
        ),
        warnings,
        children: Vec::new(),
        metadata: HashMap::new(),
    };

    // 对 %TEMP% 批次开启路径锁 + 僵尸孤儿进程识别（不自动杀，仅标记）
    guard.evaluate_node(&mut node, false, false);
    Some(node)
}

fn scan_custom_rule(
    rule: &CustomRuleSpec,
    now: f64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Option<GovernanceNode> {
    let root = Path::new(rule.root_dir.trim());
    if !root.is_dir() {
        return None;
    }

    if let Some(keep_n) = rule.keep_latest_n {
        let plan = plan_retain_latest_n(root, keep_n, false, &[], rule.min_age_hours, Some(guard));
        if plan.total_disk_bytes == 0 {
            return None;
        }
        let tier = if plan.evictable.is_empty() {
            RestoreCostTier::L3
        } else {
            RestoreCostTier::from_str_loose(&rule.restore_cost)
        };
        let mut node = GovernanceNode {
            id: format!("r3:custom:{}", rule.id),
            ring: RingKind::PatternAndCaches,
            provider_id: rule.id.clone(),
            name: format!("{} (自定义保留最新 {})", rule.name, keep_n),
            path: root.to_string_lossy().into_owned(),
            logical_bytes: plan.total_disk_bytes,
            disk_bytes: plan.total_disk_bytes,
            reclaimable_bytes: plan.reclaimable_bytes,
            cluster_waste_bytes: 0,
            file_count: plan.kept.len() as u64 + plan.evictable.len() as u64,
            ntfs_compressed: false,
            deep_latest_mtime: now,
            thermal: ThermalTier::Unknown,
            initial_tier: tier,
            effective_tier: tier,
            recommended_action: if plan.evictable.is_empty() {
                GovernanceAction::ManualOnly
            } else {
                GovernanceAction::RetainLatestN
            },
            available_actions: vec![GovernanceAction::RetainLatestN],
            clear_children_only: false,
            retain_keep_n: Some(keep_n),
            retain_hash_dirs_only: false,
            min_age_hours: rule.min_age_hours,
            keep_file_globs: Vec::new(),
            member_paths: Vec::new(),
            lock_evidence: Vec::new(),
            notes: rule.description.clone(),
            warnings: Vec::new(),
            children: Vec::new(),
            metadata: HashMap::new(),
        };
        guard.evaluate_node(&mut node, false, false);
        return Some(node);
    }

    let matched = scan_glob_pattern_batch(root, &rule.globs);
    let min_age_secs = (rule.min_age_hours as f64) * 3600.0;
    let mut members = Vec::new();
    let mut tot_log = 0u64;
    let mut tot_disk = 0u64;
    let mut tot_files = 0u64;
    let mut latest = 0.0f64;

    for m in matched {
        let age = if m.agg.deep_latest_mtime > 0.0 {
            (now - m.agg.deep_latest_mtime).max(0.0)
        } else {
            min_age_secs + 1.0
        };
        if age < min_age_secs {
            continue;
        }
        tot_log += m.agg.logical_bytes;
        tot_disk += m.agg.disk_bytes;
        tot_files += m.agg.file_count;
        if m.agg.deep_latest_mtime > latest {
            latest = m.agg.deep_latest_mtime;
        }
        members.push(m.path.to_string_lossy().into_owned());
    }
    if members.is_empty() {
        return None;
    }

    let tier = RestoreCostTier::from_str_loose(&rule.restore_cost);
    let action = GovernanceAction::from_str_loose(&rule.action);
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
            rules.stale_days_l1,
        ),
        initial_tier: tier,
        effective_tier: tier,
        recommended_action: action,
        available_actions: vec![
            GovernanceAction::SameVolumeTrash,
            GovernanceAction::FastPurge,
        ],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: rule.min_age_hours,
        keep_file_globs: Vec::new(),
        member_paths: members,
        lock_evidence: Vec::new(),
        notes: rule.description.clone(),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };
    guard.evaluate_node(&mut node, false, false);
    Some(node)
}
