pub mod sandbox_caches;

use crate::adapters::home_dir;
use crate::config::DiskWardenConfig;
use crate::domains::agent_sprawl::sandbox_caches::{
    attach_sandbox_build_caches, discover_sandbox_build_caches, DEFAULT_SANDBOX_CACHE_MIN_BYTES,
};
use crate::domains::CleanupDomainProvider;
use crate::foundation::discovery::DiscoveredEnvironment;
use crate::foundation::guard::git_guard::{inspect_git_worktree_health, run_git_silent};
use crate::foundation::guard::ref_and_lease::CrossRefIndex;
use crate::foundation::guard::{NodeGuardContext, SafetyGuard};
use crate::foundation::platform_fs::{format_bytes, is_reparse_point, normalize_path_key, storage_path_key};
use crate::foundation::rule_manager::expand_rule_path;
use crate::foundation::scanner::{
    now_unix_secs, scan_shallow_buckets, scan_tree_aggregate, BucketScanItem,
};
use crate::foundation::types::{
    GovernanceAction, GovernanceNode, LockKind, RestoreCostTier, RingKind, RulesConfig, ThermalTier,
};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// 第二环：Agent 并行派生现场（多轮实验沙盒分桶 + 内部构建缓存发现 + 跨脚本引用图 + Git Worktree 孤儿剪枝 + Playwright 多版本内核）
pub struct AgentSprawlDomain {
    pub playwright_override: Option<PathBuf>,
    pub worktree_repos_override: Option<Vec<PathBuf>>,
    pub include_default_worktree_dirs: bool,
    /// 是否同步发现沙盒与 Git Worktree 内部的构建/临时缓存，支持「不删沙盒、仅清内部构建缓存」与「整沙盒处理」双模式
    pub scan_sandbox_build_caches: bool,
    /// 沙盒内 L2 构建缓存最小收录字节数（默认 1 MB）
    pub sandbox_cache_min_bytes: u64,
}

impl Default for AgentSprawlDomain {
    fn default() -> Self {
        Self {
            playwright_override: None,
            worktree_repos_override: None,
            include_default_worktree_dirs: true,
            scan_sandbox_build_caches: true,
            sandbox_cache_min_bytes: DEFAULT_SANDBOX_CACHE_MIN_BYTES,
        }
    }
}

impl CleanupDomainProvider for AgentSprawlDomain {
    fn ring(&self) -> RingKind {
        RingKind::AgentSprawl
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

        // 1. 多轮并行实验沙盒（H:\run / H:\CodexTemp / H:\rm-p0-* 等）+ 跨脚本硬编码引用图 + 内部构建缓存双模式发现
        nodes.extend(scan_sandbox_roots_with_options(
            rules,
            guard,
            now,
            self.scan_sandbox_build_caches,
            self.sandbox_cache_min_bytes,
        ));

        // 2. Git Worktree 孤儿工作树扫描（~/.codex/worktrees、~/.claude + 已发现 Git 主仓）+ 内部构建缓存发现
        let repos = self
            .worktree_repos_override
            .clone()
            .unwrap_or_else(|| discover_git_repos_under(&env.workspace_roots));
        nodes.extend(scan_git_worktrees_with_options(
            &repos,
            self.include_default_worktree_dirs,
            rules,
            guard,
            now,
            self.scan_sandbox_build_caches,
            self.sandbox_cache_min_bytes,
        ));

        // 3. Playwright 多版本浏览器内核裁剪 (%LOCALAPPDATA%\ms-playwright -> retain_latest_n(1), L2)
        let pw_dir = self
            .playwright_override
            .as_deref()
            .or(env.playwright_dir.as_deref());
        if let Some(pw) = pw_dir {
            if let Some(pw_node) = scan_playwright_browsers(pw, rules, guard, now) {
                nodes.push(pw_node);
            }
        }

        nodes.sort_by(|a, b| b.disk_bytes.cmp(&a.disk_bytes));
        nodes
    }
}

/// 扫描所有启用的多轮实验沙盒根，并基于活跃/保护沙盒构建跨脚本硬编码引用图（CrossRefIndex）与内部构建缓存树
pub fn scan_sandbox_roots(
    rules: &RulesConfig,
    base_guard: &SafetyGuard,
    now: f64,
) -> Vec<GovernanceNode> {
    scan_sandbox_roots_with_options(
        rules,
        base_guard,
        now,
        true,
        DEFAULT_SANDBOX_CACHE_MIN_BYTES,
    )
}

pub fn scan_sandbox_roots_with_options(
    rules: &RulesConfig,
    base_guard: &SafetyGuard,
    now: f64,
    scan_internal_caches: bool,
    min_cache_bytes: u64,
) -> Vec<GovernanceNode> {
    let mut all_buckets: Vec<(String, String, BucketScanItem)> = Vec::new();
    for spec in &rules.sandbox_roots {
        if !spec.enabled {
            continue;
        }
        let root_buf = expand_rule_path(&spec.path);
        let root = root_buf.as_path();
        if !root.is_dir() {
            continue;
        }
        let items = scan_shallow_buckets(root, spec.bucket_depth, spec.entry_glob.as_deref());
        for item in items {
            all_buckets.push((spec.id.clone(), spec.name.clone(), item));
        }
    }
    if all_buckets.is_empty() {
        return Vec::new();
    }

    // 第一遍快速识别“活跃/受保护/热”桶，作为跨脚本硬编码引用图的扫描源
    let mut active_or_protected_roots: Vec<PathBuf> = Vec::new();
    let mut candidate_paths: Vec<PathBuf> = Vec::new();
    let warm_secs = (rules.warm_hours as f64) * 3600.0;

    for (_, _, item) in &all_buckets {
        candidate_paths.push(item.bucket_path.clone());
        let age_secs = if item.agg.deep_latest_mtime > 0.0 {
            (now - item.agg.deep_latest_mtime).max(0.0)
        } else {
            f64::MAX
        };
        let (ev, _, _) = base_guard.inspect_path(&item.bucket_path, false, false);
        let is_locked_or_protected = ev.iter().any(|e| e.is_hard_blocker);
        if is_locked_or_protected || age_secs < warm_secs {
            active_or_protected_roots.push(item.bucket_path.clone());
        }
    }

    // 同时将沙盒父容器目录（如 H:\run、H:\run\dl11）纳入引用图源（扫描其顶层编排脚本对兄弟桶的引用）
    let mut parent_seen = HashSet::new();
    for (_, _, item) in &all_buckets {
        if let Some(par) = item.bucket_path.parent() {
            let pk = normalize_path_key(par);
            if pk.len() > 3 && parent_seen.insert(pk) {
                active_or_protected_roots.push(par.to_path_buf());
            }
        }
    }

    // 构建跨脚本引用图（如活跃目录或父编排脚本中硬编码引用了 ocr899 / oms2348 / round21）
    let cross_refs = CrossRefIndex::build(&active_or_protected_roots, &candidate_paths);
    let guard_with_refs = SafetyGuard {
        processes: base_guard.processes.clone(),
        docker: base_guard.docker.clone(),
        whitelist: base_guard.whitelist.clone(),
        cross_refs,
        enable_restart_manager: base_guard.enable_restart_manager,
    };

    let nodes: Vec<GovernanceNode> = all_buckets
        .into_par_iter()
        .map(|(spec_id, spec_name, item)| {
            let age_hours = if item.agg.deep_latest_mtime > 0.0 {
                (now - item.agg.deep_latest_mtime).max(0.0) / 3600.0
            } else {
                (rules.stale_days * 24 + 1) as f64
            };
            let thermal =
                ThermalTier::from_age_hours(age_hours, rules.warm_hours, rules.stale_days);

            let (init_tier, init_action) = match thermal {
                ThermalTier::Cold | ThermalTier::Warm => {
                    (RestoreCostTier::L2, GovernanceAction::SameVolumeTrash)
                }
                ThermalTier::Hot | ThermalTier::Unknown => {
                    (RestoreCostTier::L3, GovernanceAction::ManualOnly)
                }
            };

            let mut warnings = Vec::new();
            if item.agg.cluster_waste_bytes >= 256 * 1024 * 1024 {
                warnings.push(format!(
                    "小文件 NTFS 簇膨胀损耗约 {}（{} 文件）",
                    format_bytes(item.agg.cluster_waste_bytes),
                    item.agg.file_count
                ));
            }

            let mut node = GovernanceNode {
                id: format!("r2:sandbox:{}:{}", spec_id, item.bucket_path.display()),
                ring: RingKind::AgentSprawl,
                provider_id: spec_id,
                name: format!("{} ({})", item.display_name, spec_name),
                path: item.bucket_path.to_string_lossy().into_owned(),
                logical_bytes: item.agg.logical_bytes,
                disk_bytes: item.agg.disk_bytes,
                reclaimable_bytes: if thermal == ThermalTier::Cold {
                    item.agg.disk_bytes
                } else {
                    0
                },
                cluster_waste_bytes: item.agg.cluster_waste_bytes,
                file_count: item.agg.file_count,
                ntfs_compressed: item.agg.ntfs_compressed,
                deep_latest_mtime: item.agg.deep_latest_mtime,
                thermal,
                initial_tier: init_tier,
                effective_tier: init_tier,
                recommended_action: init_action,
                available_actions: vec![
                    GovernanceAction::SameVolumeTrash,
                    GovernanceAction::FastPurge,
                    GovernanceAction::NtfsCompress,
                ],
                clear_children_only: false,
                retain_keep_n: None,
                retain_hash_dirs_only: false,
                min_age_hours: rules.stale_days * 24,
                keep_file_globs: Vec::new(),
                member_paths: Vec::new(),
                lock_evidence: Vec::new(),
                notes: format!(
                    "深层末次改动 {:.1} 天前 | 文件数 {} | 簇损耗 {}{}",
                    age_hours / 24.0,
                    item.agg.file_count,
                    format_bytes(item.agg.cluster_waste_bytes),
                    if matches!(thermal, ThermalTier::Cold | ThermalTier::Warm) {
                        " · 手动处理（建议先同盘暂存作为备份）"
                    } else {
                        ""
                    }
                ),
                warnings,
                children: Vec::new(),
                metadata: HashMap::new(),
            };

            guard_with_refs.evaluate_node(&mut node, false, false);
            let has_expired_lease = node
                .lock_evidence
                .iter()
                .any(|e| e.kind == LockKind::ActiveLease && !e.is_hard_blocker);
            let has_active_lease = node
                .lock_evidence
                .iter()
                .any(|e| e.kind == LockKind::ActiveLease && e.is_hard_blocker);
            if node.effective_tier == RestoreCostTier::L3 {
                node.reclaimable_bytes = 0;
            } else if thermal == ThermalTier::Cold || has_expired_lease {
                node.reclaimable_bytes = node.disk_bytes;
            }

            // 发现沙盒内部构建与临时缓存，使「不删沙盒、仅清内部构建缓存」与「整沙盒处理」两种模式均可独立执行
            if scan_internal_caches && node.disk_bytes >= min_cache_bytes.min(64 * 1024) {
                let cache_children = discover_sandbox_build_caches(
                    &item.bucket_path,
                    &item.display_name,
                    has_active_lease,
                    rules,
                    base_guard,
                    now,
                    min_cache_bytes,
                );
                attach_sandbox_build_caches(&mut node, cache_children);
            }
            node
        })
        .collect();

    nodes
}

/// 在工作区根下快速定位包含 `.git` 的主仓目录（深度 <= 3）
fn discover_git_repos_under(workspace_roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut repos = Vec::new();
    let mut seen = HashSet::new();
    for root in workspace_roots {
        if !root.is_dir() {
            continue;
        }
        let mut stack = vec![(root.clone(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            if depth > 3 || is_reparse_point(&dir) {
                continue;
            }
            if dir.join(".git").is_dir() {
                let k = normalize_path_key(&dir);
                if seen.insert(k) {
                    repos.push(dir);
                }
                continue;
            }
            if depth == 3 {
                continue;
            }
            if let Ok(rd) = fs::read_dir(&dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() && !is_reparse_point(&p) {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if !matches!(
                            name.as_str(),
                            ".git" | "node_modules" | "target" | ".venv" | ".dart_tool" | "build"
                        ) {
                            stack.push((p, depth + 1));
                        }
                    }
                }
            }
        }
    }
    repos
}

#[derive(Debug, Clone)]
struct ParsedWorktree {
    path: PathBuf,
    branch: String,
    prunable: bool,
    main_repo: PathBuf,
}

fn parse_git_worktree_list(main_repo: &Path) -> Vec<ParsedWorktree> {
    let Some(raw) = run_git_silent(main_repo, &["worktree", "list", "--porcelain"]) else {
        return Vec::new();
    };
    let main_key = storage_path_key(main_repo);
    let mut out = Vec::new();
    let mut cur_path: Option<PathBuf> = None;
    let mut cur_branch = String::new();
    let mut cur_prunable = false;

    let flush = |out: &mut Vec<ParsedWorktree>,
                 cur_path: &mut Option<PathBuf>,
                 cur_branch: &mut String,
                 cur_prunable: &mut bool| {
        if let Some(p) = cur_path.take() {
            if storage_path_key(&p) != main_key {
                out.push(ParsedWorktree {
                    path: p,
                    branch: std::mem::take(cur_branch),
                    prunable: *cur_prunable,
                    main_repo: main_repo.to_path_buf(),
                });
            }
        }
        cur_branch.clear();
        *cur_prunable = false;
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush(&mut out, &mut cur_path, &mut cur_branch, &mut cur_prunable);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("worktree ") {
            cur_path = Some(PathBuf::from(rest.trim()));
        } else if let Some(rest) = trimmed.strip_prefix("branch ") {
            cur_branch = rest.trim().trim_start_matches("refs/heads/").to_string();
        } else if trimmed.starts_with("prunable") {
            cur_prunable = true;
        }
    }
    flush(&mut out, &mut cur_path, &mut cur_branch, &mut cur_prunable);
    out
}

/// 扫描 Git Worktree 孤儿工作树（区分损坏失联 Worktree / 干净已合并 Worktree / Dirty 保护 Worktree，并发现其内部构建缓存）
pub fn scan_git_worktrees(
    repos: &[PathBuf],
    include_default_agent_dirs: bool,
    rules: &RulesConfig,
    guard: &SafetyGuard,
    now: f64,
) -> Vec<GovernanceNode> {
    scan_git_worktrees_with_options(
        repos,
        include_default_agent_dirs,
        rules,
        guard,
        now,
        true,
        DEFAULT_SANDBOX_CACHE_MIN_BYTES,
    )
}

pub fn scan_git_worktrees_with_options(
    repos: &[PathBuf],
    include_default_agent_dirs: bool,
    rules: &RulesConfig,
    guard: &SafetyGuard,
    now: f64,
    scan_internal_caches: bool,
    min_cache_bytes: u64,
) -> Vec<GovernanceNode> {
    let mut nodes = Vec::new();
    let mut seen_wt = HashSet::new();

    // A. 来自已发现 Git 主仓的 `git worktree list --porcelain`
    for repo in repos {
        for wt in parse_git_worktree_list(repo) {
            let key = storage_path_key(&wt.path);
            if !seen_wt.insert(key) {
                continue;
            }
            if wt.prunable || !wt.path.exists() {
                let mut prune_node = GovernanceNode {
                    id: format!("r2:wt_prune:{}", wt.path.display()),
                    ring: RingKind::AgentSprawl,
                    provider_id: "git_worktree".into(),
                    name: format!(
                        "损坏/失联 Git Worktree ({})",
                        wt.path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| wt.path.display().to_string())
                    ),
                    path: wt.path.to_string_lossy().into_owned(),
                    logical_bytes: 0,
                    disk_bytes: 0,
                    reclaimable_bytes: 0,
                    cluster_waste_bytes: 0,
                    file_count: 0,
                    ntfs_compressed: false,
                    deep_latest_mtime: 0.0,
                    thermal: ThermalTier::Cold,
                    initial_tier: RestoreCostTier::L0,
                    effective_tier: RestoreCostTier::L0,
                    recommended_action: GovernanceAction::GitWorktreePrune,
                    available_actions: vec![GovernanceAction::GitWorktreePrune],
                    clear_children_only: false,
                    retain_keep_n: None,
                    retain_hash_dirs_only: false,
                    min_age_hours: 0,
                    keep_file_globs: Vec::new(),
                    member_paths: Vec::new(),
                    lock_evidence: Vec::new(),
                    notes: format!(
                        "主仓 {} 登记的 Worktree 目录已失联，可一键 git worktree prune",
                        wt.main_repo.display()
                    ),
                    warnings: vec!["失联 Git Worktree 元数据残留".into()],
                    children: Vec::new(),
                    metadata: HashMap::from([(
                        "main_repo".into(),
                        wt.main_repo.to_string_lossy().into_owned(),
                    )]),
                };
                guard.evaluate_node_with_context(
                    &mut prune_node,
                    &NodeGuardContext {
                        parent_workspace_dir: Some(&wt.main_repo),
                        ..Default::default()
                    },
                );
                nodes.push(prune_node);
                continue;
            }
            nodes.push(build_worktree_node(
                &wt.path,
                Some(&wt.main_repo),
                &wt.branch,
                rules,
                guard,
                now,
                scan_internal_caches,
                min_cache_bytes,
            ));
        }
    }

    // B. 扫描 ~/.codex/worktrees 与 ~/.claude/worktrees 常见 AI 派生工作树目录
    if include_default_agent_dirs {
        let home = home_dir();
        let wt_roots = [
            home.join(".codex").join("worktrees"),
            home.join(".claude").join("worktrees"),
        ];
        for wr in wt_roots {
            if !wr.is_dir() {
                continue;
            }
            if let Ok(rd) = fs::read_dir(&wr) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if !p.is_dir() || is_reparse_point(&p) {
                        continue;
                    }
                    let key = storage_path_key(&p);
                    if !seen_wt.insert(key) {
                        continue;
                    }
                    nodes.push(build_worktree_node(
                        &p,
                        None,
                        "",
                        rules,
                        guard,
                        now,
                        scan_internal_caches,
                        min_cache_bytes,
                    ));
                }
            }
        }
    }

    nodes
}

#[allow(clippy::too_many_arguments)]
fn build_worktree_node(
    wt_path: &Path,
    main_repo: Option<&Path>,
    branch_hint: &str,
    rules: &RulesConfig,
    guard: &SafetyGuard,
    now: f64,
    scan_internal_caches: bool,
    min_cache_bytes: u64,
) -> GovernanceNode {
    let agg = scan_tree_aggregate(wt_path);
    let age_h = if agg.deep_latest_mtime > 0.0 {
        (now - agg.deep_latest_mtime).max(0.0) / 3600.0
    } else {
        0.0
    };
    let thermal = ThermalTier::from_age_hours(age_h, rules.warm_hours, rules.stale_days);
    let gh = inspect_git_worktree_health(wt_path);
    let branch_display = if !gh.branch.is_empty() {
        gh.branch.clone()
    } else if !branch_hint.is_empty() {
        branch_hint.to_string()
    } else {
        "worktree".into()
    };

    let is_dirty_protected = gh.is_git_dir && !gh.is_safe_to_reclaim();
    let (init_tier, init_action) = if is_dirty_protected {
        (RestoreCostTier::L3, GovernanceAction::ManualOnly)
    } else {
        (RestoreCostTier::L2, GovernanceAction::SameVolumeTrash)
    };
    let reclaimable_clean = !is_dirty_protected && thermal != ThermalTier::Hot;

    let wt_name = wt_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| wt_path.display().to_string());

    let mut meta = HashMap::new();
    if let Some(mr) = main_repo {
        meta.insert("main_repo".into(), mr.to_string_lossy().into_owned());
    }

    let mut node = GovernanceNode {
        id: format!("r2:wt:{}", wt_path.display()),
        ring: RingKind::AgentSprawl,
        provider_id: "git_worktree".into(),
        name: format!("Git Worktree: {wt_name} ({branch_display})"),
        path: wt_path.to_string_lossy().into_owned(),
        logical_bytes: agg.logical_bytes,
        disk_bytes: agg.disk_bytes,
        reclaimable_bytes: if reclaimable_clean { agg.disk_bytes } else { 0 },
        cluster_waste_bytes: agg.cluster_waste_bytes,
        file_count: agg.file_count,
        ntfs_compressed: agg.ntfs_compressed,
        deep_latest_mtime: agg.deep_latest_mtime,
        thermal,
        initial_tier: init_tier,
        effective_tier: init_tier,
        recommended_action: init_action,
        available_actions: vec![
            GovernanceAction::SameVolumeTrash,
            GovernanceAction::FastPurge,
        ],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 24,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: if is_dirty_protected {
            gh.summary
        } else {
            format!("{} · 手动处理（建议先同盘暂存作为备份）", gh.summary)
        },
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: meta,
    };

    // 通过 SafetyGuard 再次检查进程锁、Docker 挂载与 Git 脏状态（check_git = true）
    guard.evaluate_node(&mut node, true, false);
    if node.effective_tier == RestoreCostTier::L3 {
        node.reclaimable_bytes = 0;
    }

    // 即使 Worktree 处于 Dirty 保护（L3 禁止删除工作树），仍可单独发现并清理其内部的构建缓存（target/build/.dart_tool/node_modules 等）
    if scan_internal_caches && node.disk_bytes >= min_cache_bytes.min(64 * 1024) {
        let has_active_lease = node
            .lock_evidence
            .iter()
            .any(|e| e.kind == LockKind::ActiveLease && e.is_hard_blocker);
        let cache_children = discover_sandbox_build_caches(
            wt_path,
            &wt_name,
            has_active_lease,
            rules,
            guard,
            now,
            min_cache_bytes,
        );
        attach_sandbox_build_caches(&mut node, cache_children);
    }
    node
}

/// 扫描 `%LOCALAPPDATA%\ms-playwright`：按浏览器族（chromium / chromium_headless_shell / firefox / webkit / ffmpeg）
/// 分组识别多套历史版本，保留每个浏览器族最新 1 套，其余归为 L2 可回收。
pub fn scan_playwright_browsers(
    pw_dir: &Path,
    rules: &RulesConfig,
    guard: &SafetyGuard,
    now: f64,
) -> Option<GovernanceNode> {
    if !pw_dir.is_dir() || is_reparse_point(pw_dir) {
        return None;
    }
    let Ok(rd) = fs::read_dir(pw_dir) else {
        return None;
    };

    // 按浏览器前缀分组（如 chromium-1140 / chromium-1155 -> family "chromium"）
    let mut families: HashMap<String, Vec<(PathBuf, String, u64, u64, u64, f64)>> = HashMap::new();
    let mut total_logical = 0u64;
    let mut total_disk = 0u64;
    let mut total_files = 0u64;
    let mut latest_mt = 0.0f64;

    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() || is_reparse_point(&p) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let agg = scan_tree_aggregate(&p);
        total_logical += agg.logical_bytes;
        total_disk += agg.disk_bytes;
        total_files += agg.file_count;
        if agg.deep_latest_mtime > latest_mt {
            latest_mt = agg.deep_latest_mtime;
        }
        if let Some((fam, ver)) = split_browser_family(&name) {
            let _ = ver;
            families.entry(fam).or_default().push((
                p,
                name,
                agg.logical_bytes,
                agg.disk_bytes,
                agg.file_count,
                agg.deep_latest_mtime,
            ));
        }
    }

    if total_disk == 0 {
        return None;
    }

    let mut old_members = Vec::new();
    let mut reclaimable = 0u64;
    let mut summary_parts = Vec::new();

    for (fam, mut items) in families {
        items.sort_by(|a, b| {
            // 优先按版本号降序，其次按 mtime 降序
            let va = extract_trailing_num(&a.1);
            let vb = extract_trailing_num(&b.1);
            vb.cmp(&va).then_with(|| {
                b.5.partial_cmp(&a.5).unwrap_or(std::cmp::Ordering::Equal)
            })
        });
        if items.len() > 1 {
            let old_cnt = items.len() - 1;
            let old_sz: u64 = items[1..].iter().map(|x| x.3).sum();
            summary_parts.push(format!("{fam} 旧版 x{old_cnt} ({})", format_bytes(old_sz)));
            reclaimable += old_sz;
            for old in &items[1..] {
                old_members.push(old.0.to_string_lossy().into_owned());
            }
        }
    }

    let has_old = !old_members.is_empty();
    let mut warnings = Vec::new();
    if has_old {
        warnings.push(format!(
            "检测到多套历史 Playwright 浏览器内核: {}（可保留各族最新 1 套并清理旧版）",
            summary_parts.join(", ")
        ));
    }

    let mut node = GovernanceNode {
        id: "r2:ms_playwright".into(),
        ring: RingKind::AgentSprawl,
        provider_id: "ms_playwright".into(),
        name: if has_old {
            format!("Playwright 浏览器内核（可裁剪 {} 套旧版）", old_members.len())
        } else {
            "Playwright 浏览器内核 (ms-playwright)".into()
        },
        path: pw_dir.to_string_lossy().into_owned(),
        logical_bytes: total_logical,
        disk_bytes: total_disk,
        reclaimable_bytes: if has_old { reclaimable } else { total_disk },
        cluster_waste_bytes: 0,
        file_count: total_files,
        ntfs_compressed: false,
        deep_latest_mtime: latest_mt,
        thermal: ThermalTier::from_age_hours(
            (now - latest_mt).max(0.0) / 3600.0,
            rules.warm_hours,
            rules.stale_days,
        ),
        initial_tier: RestoreCostTier::L2,
        effective_tier: RestoreCostTier::L2,
        recommended_action: if has_old {
            GovernanceAction::FastPurge
        } else {
            GovernanceAction::ManualOnly
        },
        available_actions: vec![
            GovernanceAction::FastPurge,
            GovernanceAction::SameVolumeTrash,
            GovernanceAction::RelocateJunction,
        ],
        clear_children_only: false,
        retain_keep_n: Some(1),
        retain_hash_dirs_only: false,
        min_age_hours: 0,
        keep_file_globs: Vec::new(),
        member_paths: old_members,
        lock_evidence: Vec::new(),
        notes: "L2 重下载缓存：仅勾选旧版内核清理即可保留当前最新浏览器不中断自动化测试。".into(),
        warnings,
        children: Vec::new(),
        metadata: HashMap::new(),
    };
    guard.evaluate_node(&mut node, false, false);
    Some(node)
}

fn split_browser_family(name: &str) -> Option<(String, u64)> {
    let idx = name.rfind('-')?;
    let suffix = &name[idx + 1..];
    let ver = suffix.parse::<u64>().ok()?;
    let fam = name[..idx].to_ascii_lowercase();
    if fam.is_empty() {
        None
    } else {
        Some((fam, ver))
    }
}

fn extract_trailing_num(name: &str) -> u64 {
    split_browser_family(name).map(|(_, v)| v).unwrap_or(0)
}
