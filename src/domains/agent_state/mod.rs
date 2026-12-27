pub mod client_bloat;

use crate::adapters::get_adapter;
use crate::config::DiskWardenConfig;
use crate::domains::agent_state::client_bloat::{
    scan_antigravity_brain_cleanup_nodes, scan_claude_old_local_versions,
    scan_codex_old_sandbox_runners, scan_codex_root_logs_and_leftovers,
    scan_cursor_extension_leftovers, scan_cursor_grok_migrated_sessions,
    scan_cursor_grok_old_versions, scan_cursor_legacy_agent_worker,
    scan_cursor_stale_project_caches, scan_cursor_state_vscdb_bloat,
    scan_cursor_workspace_sub_caches, DEFAULT_BLOAT_MIN_BYTES, DEFAULT_CURSOR_DB_MIN_BYTES,
    DEFAULT_CURSOR_DB_MIN_RECLAIM_BYTES, DEFAULT_CURSOR_PROJECT_STALE_DAYS,
    DEFAULT_GROK_MIGRATED_MIN_AGE_DAYS, DEFAULT_LEGACY_WORKER_STALE_DAYS,
    DEFAULT_VERSION_RETAIN_COOL_HOURS,
};
use crate::domains::CleanupDomainProvider;
use crate::foundation::discovery::DiscoveredEnvironment;
use crate::foundation::guard::{NodeGuardContext, SafetyGuard};
use crate::foundation::platform_fs::{format_bytes, is_reparse_point, normalize_path_key};
use crate::foundation::scanner::{now_unix_secs, scan_tree_aggregate, shallow_mtime};
use crate::foundation::types::{
    GovernanceAction, GovernanceNode, RestoreCostTier, RingKind, RulesConfig, ThermalTier,
};
use crate::models::AssetNode;
use crate::scanner::AssetScanner;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// 第一环客户端缓存列入第0档 (L0 自动直清) 所需的默认最小冷却小时数（防止刚写入或正在被宿主客户端引用的活跃缓存被自动清理）
pub const DEFAULT_RING1_L0_MIN_AGE_HOURS: u64 = 4;

/// 第一环：AI 编码客户端状态与记忆（Codex / Cursor / Antigravity / OpenCode / WorkBuddy / Claude Code + Windsurf / Cline）
pub struct AgentStateDomain {
    pub include_optional: bool,
    pub tool_filter: Option<Vec<String>>,
    /// 客户端纯缓存进入 L0 所需的最小未修改冷却小时数（默认 4h）
    pub min_l0_age_hours: u64,
}

impl Default for AgentStateDomain {
    fn default() -> Self {
        Self {
            include_optional: false,
            tool_filter: None,
            min_l0_age_hours: DEFAULT_RING1_L0_MIN_AGE_HOURS,
        }
    }
}

impl CleanupDomainProvider for AgentStateDomain {
    fn ring(&self) -> RingKind {
        RingKind::AgentState
    }

    fn scan(
        &self,
        config: &DiskWardenConfig,
        rules: &RulesConfig,
        _env: &DiscoveredEnvironment,
        guard: &SafetyGuard,
    ) -> Vec<GovernanceNode> {
        let scanner = AssetScanner::new(config.clone());
        let report = scanner.scan_all(self.tool_filter.as_deref(), self.include_optional, |_, _| {});
        let now = now_unix_secs();
        let mut nodes = Vec::new();

        for tool in report.tools {
            if !tool.exists {
                continue;
            }
            let adapter_procs: &'static [&'static str] = get_adapter(&tool.tool_id)
                .map(|a| a.process_names())
                .unwrap_or(&[]);
            let mut tool_node = convert_tool_asset(
                &tool,
                adapter_procs,
                self.min_l0_age_hours,
                now,
                rules,
                guard,
            );

            // 补齐各 AI 客户端细分可清理资产透视（全部经过 SafetyGuard，默认 L2 手动处理/48h 暂存备份）
            let mut extra_nodes: Vec<GovernanceNode> = Vec::new();
            match tool.tool_id.as_str() {
                "cursor" => {
                    let mut zombie_keys: HashSet<String> = HashSet::new();
                    if let Some(ws_dir) = find_cursor_workspace_storage(&tool) {
                        let zombies = scan_cursor_zombie_workspaces(&ws_dir, guard);
                        if !zombies.is_empty() {
                            let zombie_bytes: u64 =
                                zombies.iter().map(|z| z.reclaimable_bytes).sum();
                            if zombie_bytes > 0 {
                                tool_node.warnings.push(format!(
                                    "发现 {} 个僵尸/超期 Cursor 工作区缓存 ({})",
                                    zombies.len(),
                                    format_bytes(zombie_bytes)
                                ));
                            }
                            for z in &zombies {
                                for mp in &z.member_paths {
                                    zombie_keys.insert(normalize_path_key(Path::new(mp)));
                                }
                            }
                            extra_nodes.extend(zombies);
                        }
                        extra_nodes.extend(scan_cursor_workspace_sub_caches(
                            &ws_dir,
                            &zombie_keys,
                            adapter_procs,
                            rules,
                            guard,
                            DEFAULT_BLOAT_MIN_BYTES,
                        ));
                    }
                    let grok_daemon_dir = find_named_child_dir(&tool, ".grok")
                        .map(|p| p.join("agent-host-daemon"))
                        .filter(|p| p.is_dir());
                    if let Some(gs_dir) = find_cursor_global_storage(&tool) {
                        if let Some(vscdb_prune) = scan_cursor_state_vscdb_bloat(
                            &gs_dir,
                            adapter_procs,
                            DEFAULT_CURSOR_DB_MIN_BYTES,
                            DEFAULT_CURSOR_DB_MIN_RECLAIM_BYTES,
                            rules,
                            guard,
                        ) {
                            extra_nodes.push(vscdb_prune);
                        }
                        if let Some(worker) = scan_cursor_legacy_agent_worker(
                            &gs_dir,
                            grok_daemon_dir.as_deref(),
                            adapter_procs,
                            DEFAULT_LEGACY_WORKER_STALE_DAYS,
                            DEFAULT_BLOAT_MIN_BYTES,
                            rules,
                            guard,
                        ) {
                            extra_nodes.push(worker);
                        }
                    }
                    if let Some(dot_cursor) = find_named_child_dir(&tool, ".cursor") {
                        if let Some(ext_left) = scan_cursor_extension_leftovers(
                            &dot_cursor.join("extensions"),
                            adapter_procs,
                            DEFAULT_BLOAT_MIN_BYTES,
                            rules,
                            guard,
                        ) {
                            extra_nodes.push(ext_left);
                        }
                        if let Some(stale_proj) = scan_cursor_stale_project_caches(
                            &dot_cursor.join("projects"),
                            adapter_procs,
                            DEFAULT_CURSOR_PROJECT_STALE_DAYS,
                            5 * 1024 * 1024,
                            rules,
                            guard,
                        ) {
                            extra_nodes.push(stale_proj);
                        }
                    }
                    if let Some(daemon_dir) = grok_daemon_dir {
                        if let Some(old_ver) = scan_cursor_grok_old_versions(
                            &daemon_dir,
                            adapter_procs,
                            DEFAULT_BLOAT_MIN_BYTES,
                            rules,
                            guard,
                        ) {
                            extra_nodes.push(old_ver);
                        }
                        if let Some(migrated) = scan_cursor_grok_migrated_sessions(
                            &daemon_dir,
                            adapter_procs,
                            DEFAULT_GROK_MIGRATED_MIN_AGE_DAYS,
                            5 * 1024 * 1024,
                            rules,
                            guard,
                        ) {
                            tool_node.warnings.push(format!(
                                "Cursor Agent Host (~/.grok) 含超 {} 天未压冷会话 ({})，默认推荐无损 NTFS LZX 高压冷压缩（预计省约 {}，Agent Window 完整可读）",
                                DEFAULT_GROK_MIGRATED_MIN_AGE_DAYS,
                                format_bytes(migrated.disk_bytes),
                                format_bytes(migrated.reclaimable_bytes)
                            ));
                            extra_nodes.push(migrated);
                        }
                    }
                }
                "antigravity" => {
                    if let Some(brain_dir) = find_named_child_dir(&tool, "brain")
                        .or_else(|| {
                            let p = Path::new(&tool.path).join("brain");
                            p.is_dir().then_some(p)
                        })
                    {
                        extra_nodes.extend(scan_antigravity_brain_cleanup_nodes(
                            &brain_dir,
                            adapter_procs,
                            rules,
                            guard,
                        ));
                    }
                }
                "codex" => {
                    let codex_root = Path::new(&tool.path);
                    if let Some(runners) = scan_codex_old_sandbox_runners(
                        codex_root,
                        adapter_procs,
                        DEFAULT_VERSION_RETAIN_COOL_HOURS,
                        rules,
                        guard,
                    ) {
                        extra_nodes.push(runners);
                    }
                    if let Some(leftovers) = scan_codex_root_logs_and_leftovers(
                        codex_root,
                        adapter_procs,
                        self.min_l0_age_hours,
                        DEFAULT_BLOAT_MIN_BYTES,
                        rules,
                        guard,
                    ) {
                        extra_nodes.push(leftovers);
                    }
                }
                "claude_code" => {
                    if let Some(cl_local) = find_named_child_dir(&tool, "claude-local") {
                        let versions_dir = cl_local.join("versions");
                        if let Some(old_vers) = scan_claude_old_local_versions(
                            &versions_dir,
                            adapter_procs,
                            DEFAULT_VERSION_RETAIN_COOL_HOURS,
                            rules,
                            guard,
                        ) {
                            extra_nodes.push(old_vers);
                        }
                    }
                }
                _ => {}
            }

            if !extra_nodes.is_empty() {
                let extra_reclaim: u64 = extra_nodes.iter().map(|n| n.reclaimable_bytes).sum();
                tool_node.reclaimable_bytes = tool_node
                    .reclaimable_bytes
                    .saturating_add(extra_reclaim)
                    .min(tool_node.disk_bytes);
                tool_node.children.extend(extra_nodes);
                tool_node.children.sort_by(|a, b| {
                    b.reclaimable_bytes
                        .cmp(&a.reclaimable_bytes)
                        .then_with(|| b.disk_bytes.cmp(&a.disk_bytes))
                });
            }

            nodes.push(tool_node);
        }

        nodes.sort_by(|a, b| b.disk_bytes.cmp(&a.disk_bytes));
        nodes
    }
}

fn find_cursor_global_storage(tool: &AssetNode) -> Option<PathBuf> {
    for c in &tool.children {
        if c.name.eq_ignore_ascii_case("globalStorage") && c.exists {
            return Some(PathBuf::from(&c.path));
        }
    }
    let root = Path::new(&tool.path);
    let cand1 = root.join("User").join("globalStorage");
    if cand1.is_dir() {
        return Some(cand1);
    }
    let cand2 = root.join("globalStorage");
    if cand2.is_dir() {
        return Some(cand2);
    }
    None
}

fn find_named_child_dir(tool: &AssetNode, target_name: &str) -> Option<PathBuf> {
    for c in &tool.children {
        if c.name.eq_ignore_ascii_case(target_name) && c.exists {
            let p = PathBuf::from(&c.path);
            if p.is_dir() {
                return Some(p);
            }
        }
    }
    None
}

fn find_cursor_workspace_storage(tool: &AssetNode) -> Option<PathBuf> {
    for c in &tool.children {
        if c.name.eq_ignore_ascii_case("workspaceStorage") && c.exists {
            return Some(PathBuf::from(&c.path));
        }
    }
    let root = Path::new(&tool.path);
    let cand1 = root.join("User").join("workspaceStorage");
    if cand1.is_dir() {
        return Some(cand1);
    }
    let cand2 = root.join("workspaceStorage");
    if cand2.is_dir() {
        return Some(cand2);
    }
    None
}

/// 扫描 Cursor `User/workspaceStorage`：识别原项目路径已不存在的僵尸工作区或超过 60 天未打开的 `.pack`/缓存大户
pub fn scan_cursor_zombie_workspaces(
    ws_storage_dir: &Path,
    guard: &SafetyGuard,
) -> Vec<GovernanceNode> {
    if !ws_storage_dir.is_dir() || is_reparse_point(ws_storage_dir) {
        return Vec::new();
    }
    let now = now_unix_secs();
    let stale_60d_secs = 60.0 * 86400.0;
    let mut zombie_dirs: Vec<(PathBuf, String, u64, u64, u64, f64, String)> = Vec::new();

    let Ok(rd) = fs::read_dir(ws_storage_dir) else {
        return Vec::new();
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() || is_reparse_point(&p) {
            continue;
        }
        let ws_json = p.join("workspace.json");
        let target_folder = parse_cursor_workspace_folder(&ws_json);
        let folder_missing = target_folder
            .as_ref()
            .map(|fp| !fp.exists())
            .unwrap_or(false);

        let agg = scan_tree_aggregate(&p);
        if agg.disk_bytes < 512 * 1024 {
            // 忽略 <512 KB 的微小目录，减少噪音
            continue;
        }
        let age_secs = if agg.deep_latest_mtime > 0.0 {
            (now - agg.deep_latest_mtime).max(0.0)
        } else {
            0.0
        };
        let has_large_pack = dir_has_pack_files(&p);

        if folder_missing || (age_secs >= stale_60d_secs && (agg.disk_bytes >= 10 * 1024 * 1024 || has_large_pack)) {
            let hash_name = entry.file_name().to_string_lossy().into_owned();
            let reason = if folder_missing {
                format!(
                    "原工作区路径已不存在 ({})",
                    target_folder
                        .as_ref()
                        .map(|d| d.display().to_string())
                        .unwrap_or_default()
                )
            } else {
                format!(
                    "超过 {:.0} 天未打开{}",
                    age_secs / 86400.0,
                    if has_large_pack { "（含 .pack 历史包）" } else { "" }
                )
            };
            zombie_dirs.push((
                p,
                hash_name,
                agg.logical_bytes,
                agg.disk_bytes,
                agg.file_count,
                agg.deep_latest_mtime,
                reason,
            ));
        }
    }

    if zombie_dirs.is_empty() {
        return Vec::new();
    }
    zombie_dirs.sort_by(|a, b| b.3.cmp(&a.3));

    let total_logical: u64 = zombie_dirs.iter().map(|z| z.2).sum();
    let total_disk: u64 = zombie_dirs.iter().map(|z| z.3).sum();
    let total_files: u64 = zombie_dirs.iter().map(|z| z.4).sum();
    let latest_mt = zombie_dirs
        .iter()
        .map(|z| z.5)
        .fold(0.0f64, f64::max);
    let member_paths: Vec<String> = zombie_dirs
        .iter()
        .map(|z| z.0.to_string_lossy().into_owned())
        .collect();
    let preview: Vec<String> = zombie_dirs
        .iter()
        .take(3)
        .map(|z| format!("{} ({} · {})", &z.1[..z.1.len().min(8)], format_bytes(z.3), z.6))
        .collect();

    let mut batch_node = GovernanceNode {
        id: "r1:cursor:zombie_workspace_storage".into(),
        ring: RingKind::AgentState,
        provider_id: "cursor".into(),
        name: format!("Cursor 僵尸/超期工作区缓存 ({} 项)", zombie_dirs.len()),
        path: ws_storage_dir.to_string_lossy().into_owned(),
        logical_bytes: total_logical,
        disk_bytes: total_disk,
        reclaimable_bytes: total_disk,
        cluster_waste_bytes: 0,
        file_count: total_files,
        ntfs_compressed: false,
        deep_latest_mtime: latest_mt,
        thermal: ThermalTier::Cold,
        initial_tier: RestoreCostTier::L2,
        effective_tier: RestoreCostTier::L2,
        recommended_action: GovernanceAction::SameVolumeTrash,
        available_actions: vec![
            GovernanceAction::SameVolumeTrash,
            GovernanceAction::FastPurge,
            GovernanceAction::SafeQuarantine,
        ],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 24,
        keep_file_globs: Vec::new(),
        member_paths,
        lock_evidence: Vec::new(),
        notes: format!(
            "原项目已删除或超 60 天未打开的 workspaceStorage 缓存（手动处理，建议先同盘暂存作为备份）: {}",
            preview.join(" | ")
        ),
        warnings: vec![format!("发现 {} 个僵尸/超期工作区缓存目录", zombie_dirs.len())],
        children: Vec::new(),
        metadata: HashMap::new(),
    };
    let cursor_procs: &'static [&'static str] = get_adapter("cursor")
        .map(|a| a.process_names())
        .unwrap_or(&["Cursor.exe", "cursor", "cursor-agent.exe"]);
    guard.evaluate_node_with_context(
        &mut batch_node,
        &NodeGuardContext {
            owner_process_names: cursor_procs,
            ..Default::default()
        },
    );
    vec![batch_node]
}

fn parse_cursor_workspace_folder(ws_json: &Path) -> Option<PathBuf> {
    let raw = fs::read_to_string(ws_json).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let uri = val
        .get("folder")
        .or_else(|| val.get("workspace"))
        .and_then(|v| v.as_str())?;
    decode_file_uri(uri)
}

pub fn decode_file_uri(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file:///").or_else(|| uri.strip_prefix("file://"))?;
    let decoded = percent_decode(rest);
    if cfg!(windows) {
        let win_path = decoded.replace('/', "\\");
        Some(PathBuf::from(win_path))
    } else {
        Some(PathBuf::from(format!("/{decoded}")))
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h1), Some(h2)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h1 << 4) | h2);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn dir_has_pack_files(dir: &Path) -> bool {
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    while let Some((d, depth)) = stack.pop() {
        if depth > 3 {
            continue;
        }
        let Ok(rd) = fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten().take(100) {
            let p = e.path();
            if p.is_dir() {
                if depth < 3 {
                    stack.push((p, depth + 1));
                }
            } else if e
                .file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".pack")
            {
                return true;
            }
        }
    }
    false
}

fn convert_tool_asset(
    tool: &AssetNode,
    owner_procs: &[&str],
    min_l0_age_hours: u64,
    now: f64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> GovernanceNode {
    let mut children = Vec::new();
    let mut reclaimable_sum = 0u64;
    let mut warnings = tool.bloat_warnings.clone();

    for sub in &tool.children {
        if !sub.exists {
            continue;
        }
        let sub_node = convert_sub_asset(&tool.tool_id, sub, owner_procs, min_l0_age_hours, now, rules, guard);
        reclaimable_sum += sub_node.reclaimable_bytes;
        warnings.extend(sub_node.warnings.iter().cloned());
        children.push(sub_node);
    }

    let thermal = if tool.latest_mtime > 0.0 {
        ThermalTier::from_age_hours(
            (now - tool.latest_mtime).max(0.0) / 3600.0,
            rules.warm_hours,
            rules.stale_days,
        )
    } else {
        ThermalTier::Unknown
    };

    let mut root_node = GovernanceNode {
        id: format!("r1:{}", tool.id),
        ring: RingKind::AgentState,
        provider_id: tool.tool_id.clone(),
        name: tool.name.clone(),
        path: tool.path.clone(),
        logical_bytes: tool.logical_bytes,
        disk_bytes: tool.disk_bytes,
        reclaimable_bytes: reclaimable_sum,
        cluster_waste_bytes: 0,
        file_count: tool.file_count,
        ntfs_compressed: tool.ntfs_compressed,
        deep_latest_mtime: tool.latest_mtime,
        thermal,
        initial_tier: RestoreCostTier::L3,
        effective_tier: RestoreCostTier::L3,
        recommended_action: GovernanceAction::NtfsCompress,
        available_actions: vec![
            GovernanceAction::NtfsCompress,
            GovernanceAction::RelocateJunction,
        ],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 0,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: if tool.notes.is_empty() {
            "AI 客户端主数据目录（先增量归档对话再执行压缩或跨盘迁移）".into()
        } else {
            tool.notes.clone()
        },
        warnings,
        children,
        metadata: HashMap::new(),
    };
    guard.evaluate_node_with_context(
        &mut root_node,
        &NodeGuardContext {
            owner_process_names: owner_procs,
            ..Default::default()
        },
    );
    root_node
}

fn convert_sub_asset(
    tool_id: &str,
    node: &AssetNode,
    owner_procs: &[&str],
    min_l0_age_hours: u64,
    now: f64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> GovernanceNode {
    let lower = node.name.to_ascii_lowercase();
    let eff_mtime = if node.latest_mtime > 0.0 {
        node.latest_mtime
    } else {
        shallow_mtime(Path::new(&node.path))
    };
    let age_hours = if eff_mtime > 0.0 {
        Some((now - eff_mtime).max(0.0) / 3600.0)
    } else {
        None
    };
    let thermal = age_hours
        .map(|h| ThermalTier::from_age_hours(h, rules.warm_hours, rules.stale_days))
        .unwrap_or(ThermalTier::Unknown);

    let mut warnings = node.bloat_warnings.clone();
    let mut min_age_h = 0u64;

    let (tier, rec_action, avail, reclaim) = if node.is_sqlite {
        let sql_reclaim = node
            .sqlite_health
            .as_ref()
            .map(|h| h.reclaimable_bytes)
            .unwrap_or(0);
        let action = if sql_reclaim >= 1024 * 1024 {
            GovernanceAction::SqliteVacuum
        } else {
            GovernanceAction::NtfsCompress
        };
        (
            RestoreCostTier::L3,
            action,
            vec![
                GovernanceAction::SqliteVacuum,
                GovernanceAction::NtfsLzxCompress,
                GovernanceAction::NtfsCompress,
            ],
            sql_reclaim,
        )
    } else if node.cleanup_tier == "safe" {
        // 第0档严格准入：仅纯临时/字节码/插件/更新器缓存可作为 L0 候选；WebStorage（WebView 状态）与 CachedExtensionVSIXs（已下载扩展包）降级为 L2 手动处理
        let is_pure_l0_cache = lower.contains("tmp")
            || lower.contains("cache")
            || lower.contains("updater")
            || lower == "visualizations"
            || lower == "cacheddata";
        let excluded_from_l0 = lower == "webstorage" || lower == "cachedextensionvsixs";

        if is_pure_l0_cache && !excluded_from_l0 {
            min_age_h = min_l0_age_hours;
            let cooled_enough = if min_l0_age_hours == 0 {
                true
            } else {
                age_hours.map(|h| h >= min_l0_age_hours as f64).unwrap_or(false)
            };
            if cooled_enough {
                (
                    RestoreCostTier::L0,
                    GovernanceAction::FastPurge,
                    vec![
                        GovernanceAction::FastPurge,
                        GovernanceAction::SameVolumeTrash,
                        GovernanceAction::SafeQuarantine,
                    ],
                    node.disk_bytes,
                )
            } else {
                let age_note = age_hours
                    .map(|h| format!("近期 ({:.1}h 前) 仍有写入活动", h))
                    .unwrap_or_else(|| "无法确认末次修改时间".into());
                warnings.push(format!(
                    "{age_note}，未满第0档 {min_l0_age_hours}h 冷却期，已自动降级为手动处理（建议先暂存备份）"
                ));
                (
                    RestoreCostTier::L2,
                    GovernanceAction::SameVolumeTrash,
                    vec![
                        GovernanceAction::SameVolumeTrash,
                        GovernanceAction::FastPurge,
                        GovernanceAction::SafeQuarantine,
                    ],
                    node.disk_bytes,
                )
            }
        } else {
            (
                RestoreCostTier::L2,
                GovernanceAction::SameVolumeTrash,
                vec![
                    GovernanceAction::SameVolumeTrash,
                    GovernanceAction::SafeQuarantine,
                    GovernanceAction::FastPurge,
                ],
                node.disk_bytes,
            )
        }
    } else {
        let supports_lzx_cold = matches!(
            lower.as_str(),
            "sessions"
                | "archived_sessions"
                | "conversations"
                | "projects"
                | "history"
                | "brain"
                | ".grok"
                | "toolchains"
        );
        if supports_lzx_cold {
            min_age_h = 168;
        }
        let avail = if supports_lzx_cold {
            vec![
                GovernanceAction::NtfsLzxCompress,
                GovernanceAction::NtfsCompress,
                GovernanceAction::RelocateJunction,
            ]
        } else {
            vec![
                GovernanceAction::NtfsCompress,
                GovernanceAction::RelocateJunction,
            ]
        };
        (
            RestoreCostTier::L3,
            GovernanceAction::NtfsCompress,
            avail,
            0,
        )
    };

    let mut child_nodes = Vec::new();
    let mut sub_reclaim = reclaim;
    if let Some(h) = &node.sqlite_health {
        if !h.diagnosis_summary.is_empty() && !warnings.iter().any(|w| w == &h.diagnosis_summary) {
            warnings.push(h.diagnosis_summary.clone());
        }
    }

    for gc in &node.children {
        if !gc.exists {
            continue;
        }
        let g = convert_sub_asset(tool_id, gc, owner_procs, min_l0_age_hours, now, rules, guard);
        if reclaim == 0 {
            sub_reclaim += g.reclaimable_bytes;
        }
        child_nodes.push(g);
    }

    let mut gnode = GovernanceNode {
        id: format!("r1:{}", node.id),
        ring: RingKind::AgentState,
        provider_id: tool_id.to_string(),
        name: node.name.clone(),
        path: node.path.clone(),
        logical_bytes: node.logical_bytes,
        disk_bytes: node.disk_bytes,
        reclaimable_bytes: sub_reclaim,
        cluster_waste_bytes: 0,
        file_count: node.file_count,
        ntfs_compressed: node.ntfs_compressed,
        deep_latest_mtime: eff_mtime,
        thermal,
        initial_tier: tier,
        effective_tier: tier,
        recommended_action: rec_action,
        available_actions: avail,
        clear_children_only: node.clear_children_only,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: min_age_h,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: node.notes.clone(),
        warnings,
        children: child_nodes,
        metadata: HashMap::new(),
    };
    guard.evaluate_node_with_context(
        &mut gnode,
        &NodeGuardContext {
            owner_process_names: owner_procs,
            ..Default::default()
        },
    );
    gnode
}
