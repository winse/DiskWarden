use crate::config::DiskWardenConfig;
use crate::domains::CleanupDomainProvider;
use crate::foundation::discovery::{DiscoveredEnvironment, ModelHubLocation};
use crate::foundation::fingerprint::{are_already_hardlinked, compute_fast_fingerprint};
use crate::foundation::guard::SafetyGuard;
use crate::foundation::platform_fs::{
    format_bytes, is_reparse_point, normalize_path_key, same_volume, walk_tree_visit,
};
use crate::foundation::scanner::{now_unix_secs, scan_tree_aggregate, shallow_mtime};
use crate::foundation::types::{
    GovernanceAction, GovernanceNode, RestoreCostTier, RingKind, RulesConfig, ThermalTier,
};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// 默认参与跨工具三段指纹查重的最小大权重文件体积：256 MiB
pub const DEFAULT_DEDUP_MIN_BYTES: u64 = 256 * 1024 * 1024;

/// 第四环：本地大模型与多模态权重中心（Ollama / HuggingFace / LM Studio / PyTorch / Whisper / ONNX + 跨工具三段指纹硬链接去重）
pub struct ModelHubDomain {
    pub hubs_override: Option<Vec<ModelHubLocation>>,
    pub dedup_min_bytes: u64,
}

impl Default for ModelHubDomain {
    fn default() -> Self {
        Self {
            hubs_override: None,
            dedup_min_bytes: DEFAULT_DEDUP_MIN_BYTES,
        }
    }
}

impl CleanupDomainProvider for ModelHubDomain {
    fn ring(&self) -> RingKind {
        RingKind::ModelHub
    }

    fn scan(
        &self,
        _config: &DiskWardenConfig,
        rules: &RulesConfig,
        env: &DiscoveredEnvironment,
        guard: &SafetyGuard,
    ) -> Vec<GovernanceNode> {
        let hubs = self
            .hubs_override
            .as_deref()
            .unwrap_or(&env.model_hubs);
        let now = now_unix_secs();
        let mut nodes = Vec::new();
        let mut weight_candidates: Vec<(u64, PathBuf)> = Vec::new();

        for hub in hubs {
            if !hub.path.exists() || is_reparse_point(&hub.path) {
                continue;
            }
            match hub.kind.as_str() {
                "ollama" => {
                    nodes.extend(scan_ollama_hub(hub, rules, guard, now));
                }
                "huggingface" => {
                    nodes.extend(scan_huggingface_hub(hub, rules, guard, now));
                }
                _ => {
                    if let Some(n) = scan_generic_model_hub(hub, rules, guard, now) {
                        nodes.push(n);
                    }
                }
            }
            collect_large_weight_files(&hub.path, self.dedup_min_bytes, &mut weight_candidates);
        }

        // 跨工具大权重三段 BLAKE3 指纹查重（同盘提供 hardlink_dedup，跨盘提示冗余副本）
        nodes.extend(detect_duplicate_weights(
            weight_candidates,
            self.dedup_min_bytes,
            guard,
        ));

        nodes.sort_by(|a, b| b.disk_bytes.cmp(&a.disk_bytes));
        nodes
    }
}

/// 扫描 Ollama 仓库：交叉比对 `manifests/**` JSON 引用 digest 与 `blobs/sha256-*`
fn scan_ollama_hub(
    hub: &ModelHubLocation,
    rules: &RulesConfig,
    guard: &SafetyGuard,
    now: f64,
) -> Vec<GovernanceNode> {
    let mut out = Vec::new();
    let manifests_dir = hub.path.join("manifests");
    let blobs_dir = hub.path.join("blobs");

    // 1. 收集所有 manifest 引用的合法 digest 文件名（sha256-<hex>）
    let mut referenced_blobs: HashSet<String> = HashSet::new();
    let mut manifest_count = 0usize;
    if manifests_dir.is_dir() {
        walk_tree_visit(&manifests_dir, |entry| {
            manifest_count += 1;
            if entry.size <= 2 * 1024 * 1024 {
                if let Ok(raw) = fs::read_to_string(&entry.path) {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                        extract_ollama_digests(&val, &mut referenced_blobs);
                    }
                }
            }
        });
    }

    // 2. 扫描 blobs 目录区分正式模型 vs 孤儿/中断残片 blob
    let mut orphan_partial: Vec<(PathBuf, u64)> = Vec::new();
    let mut orphan_complete: Vec<(PathBuf, u64)> = Vec::new();
    let mut active_bytes = 0u64;
    let mut total_files = 0u64;
    let mut latest_mt = 0.0f64;

    if blobs_dir.is_dir() {
        if let Ok(rd) = fs::read_dir(&blobs_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if !p.is_file() || is_reparse_point(&p) {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().into_owned();
                let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                let mt = shallow_mtime(&p);
                if mt > latest_mt {
                    latest_mt = mt;
                }
                total_files += 1;

                if fname.contains("-partial") || fname.ends_with(".tmp") {
                    orphan_partial.push((p, sz));
                } else if manifest_count > 0 && !referenced_blobs.contains(&fname.to_ascii_lowercase()) {
                    orphan_complete.push((p, sz));
                } else {
                    active_bytes += sz;
                }
            }
        }
    }

    // 2a. 中断下载残片 -> L0
    if !orphan_partial.is_empty() {
        let sum: u64 = orphan_partial.iter().map(|(_, s)| *s).sum();
        let mut node = GovernanceNode {
            id: format!("r4:ollama:partial:{}", hub.path.display()),
            ring: RingKind::ModelHub,
            provider_id: "ollama".into(),
            name: format!("Ollama 下载中断残片 ({} 项)", orphan_partial.len()),
            path: blobs_dir.to_string_lossy().into_owned(),
            logical_bytes: sum,
            disk_bytes: sum,
            reclaimable_bytes: sum,
            cluster_waste_bytes: 0,
            file_count: orphan_partial.len() as u64,
            ntfs_compressed: false,
            deep_latest_mtime: latest_mt,
            thermal: ThermalTier::Cold,
            initial_tier: RestoreCostTier::L0,
            effective_tier: RestoreCostTier::L0,
            recommended_action: GovernanceAction::FastPurge,
            available_actions: vec![
                GovernanceAction::FastPurge,
                GovernanceAction::SameVolumeTrash,
            ],
            clear_children_only: false,
            retain_keep_n: None,
            retain_hash_dirs_only: false,
            min_age_hours: 2,
            keep_file_globs: Vec::new(),
            member_paths: orphan_partial
                .into_iter()
                .map(|(p, _)| p.to_string_lossy().into_owned())
                .collect(),
            lock_evidence: Vec::new(),
            notes: "Ollama 拉取模型中断产生的 -partial 残片，删除后零副作用。".into(),
            warnings: vec![format!("发现 {} 个未完成下载残片 ({})", total_files, format_bytes(sum))],
            children: Vec::new(),
            metadata: HashMap::new(),
        };
        guard.evaluate_node(&mut node, false, false);
        out.push(node);
    }

    // 2b. 无任何 manifest 引用的孤儿 blob -> 手动处理（建议先同盘暂存作为备份）
    if !orphan_complete.is_empty() {
        let sum: u64 = orphan_complete.iter().map(|(_, s)| *s).sum();
        let cnt = orphan_complete.len();
        let mut node = GovernanceNode {
            id: format!("r4:ollama:orphan_blobs:{}", hub.path.display()),
            ring: RingKind::ModelHub,
            provider_id: "ollama".into(),
            name: format!("Ollama 悬空孤儿权重 Blob ({cnt} 项)"),
            path: blobs_dir.to_string_lossy().into_owned(),
            logical_bytes: sum,
            disk_bytes: sum,
            reclaimable_bytes: sum,
            cluster_waste_bytes: 0,
            file_count: cnt as u64,
            ntfs_compressed: false,
            deep_latest_mtime: latest_mt,
            thermal: ThermalTier::Cold,
            initial_tier: RestoreCostTier::L2,
            effective_tier: RestoreCostTier::L2,
            recommended_action: GovernanceAction::SameVolumeTrash,
            available_actions: vec![
                GovernanceAction::SameVolumeTrash,
                GovernanceAction::FastPurge,
            ],
            clear_children_only: false,
            retain_keep_n: None,
            retain_hash_dirs_only: false,
            min_age_hours: 12,
            keep_file_globs: Vec::new(),
            member_paths: orphan_complete
                .into_iter()
                .map(|(p, _)| p.to_string_lossy().into_owned())
                .collect(),
            lock_evidence: Vec::new(),
            notes: format!(
                "交叉核对 {manifest_count} 个 Ollama manifest 后，这 {cnt} 个 sha256 blob 未被任何在册模型引用（建议先同盘暂存作为备份）。"
            ),
            warnings: vec![format!("检测到无 manifest 引用的孤儿 Ollama blob ({})", format_bytes(sum))],
            children: Vec::new(),
            metadata: HashMap::new(),
        };
        guard.evaluate_node(&mut node, false, false);
        out.push(node);
    }

    // 2c. 正式在册模型仓库总览 -> L3（支持跨盘透明 Junction 迁出 C 盘）
    if active_bytes > 0 || manifest_count > 0 {
        let mut node = GovernanceNode {
            id: format!("r4:ollama:repo:{}", hub.path.display()),
            ring: RingKind::ModelHub,
            provider_id: "ollama".into(),
            name: format!("Ollama 正式在册模型 ({manifest_count} 个)"),
            path: hub.path.to_string_lossy().into_owned(),
            logical_bytes: active_bytes,
            disk_bytes: active_bytes,
            reclaimable_bytes: 0,
            cluster_waste_bytes: 0,
            file_count: total_files,
            ntfs_compressed: false,
            deep_latest_mtime: latest_mt,
            thermal: ThermalTier::from_age_hours(
                (now - latest_mt).max(0.0) / 3600.0,
                rules.warm_hours,
                rules.stale_days,
            ),
            initial_tier: RestoreCostTier::L3,
            effective_tier: RestoreCostTier::L3,
            recommended_action: GovernanceAction::RelocateJunction,
            available_actions: vec![GovernanceAction::RelocateJunction],
            clear_children_only: false,
            retain_keep_n: None,
            retain_hash_dirs_only: false,
            min_age_hours: 0,
            keep_file_globs: Vec::new(),
            member_paths: Vec::new(),
            lock_evidence: Vec::new(),
            notes: "L3 正式大模型权重：绝不自动删除，可整目录跨盘透明 Junction 迁出 C 盘（或设置 OLLAMA_MODELS）。".into(),
            warnings: Vec::new(),
            children: Vec::new(),
            metadata: HashMap::new(),
        };
        guard.evaluate_node(&mut node, false, false);
        out.push(node);
    }

    out
}

fn extract_ollama_digests(val: &serde_json::Value, out: &mut HashSet<String>) {
    if let Some(d) = val.pointer("/config/digest").and_then(|v| v.as_str()) {
        out.insert(d.replace(':', "-").to_ascii_lowercase());
    }
    if let Some(layers) = val.get("layers").and_then(|v| v.as_array()) {
        for layer in layers {
            if let Some(d) = layer.get("digest").and_then(|v| v.as_str()) {
                out.insert(d.replace(':', "-").to_ascii_lowercase());
            }
        }
    }
}

/// 扫描 HuggingFace Hub：
/// 1. `blobs/*.incomplete` 下载中断残片 -> L0；
/// 2. 同一模型存在多个 `snapshots/<commit>` 历史版本 -> 保留 `refs/main`（或最新）指向版本，旧快照归入手动处理（建议暂存备份）；
/// 3. 正式仓库 -> L3 支持跨盘 Junction。
fn scan_huggingface_hub(
    hub: &ModelHubLocation,
    rules: &RulesConfig,
    guard: &SafetyGuard,
    now: f64,
) -> Vec<GovernanceNode> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(&hub.path) else {
        return out;
    };

    let mut incomplete_files: Vec<(PathBuf, u64)> = Vec::new();
    let mut old_snapshot_dirs: Vec<(PathBuf, String, u64)> = Vec::new();
    let mut repo_count = 0usize;

    for entry in rd.flatten() {
        let repo_dir = entry.path();
        if !repo_dir.is_dir() || is_reparse_point(&repo_dir) {
            continue;
        }
        let repo_name = entry.file_name().to_string_lossy().into_owned();
        if !repo_name.starts_with("models--")
            && !repo_name.starts_with("datasets--")
            && !repo_name.starts_with("spaces--")
        {
            continue;
        }
        repo_count += 1;

        // 1. blobs/*.incomplete 残片
        let blobs_dir = repo_dir.join("blobs");
        if blobs_dir.is_dir() {
            if let Ok(brd) = fs::read_dir(&blobs_dir) {
                for be in brd.flatten() {
                    let bp = be.path();
                    let bname = be.file_name().to_string_lossy().to_ascii_lowercase();
                    if bp.is_file() && bname.ends_with(".incomplete") {
                        let sz = be.metadata().map(|m| m.len()).unwrap_or(0);
                        incomplete_files.push((bp, sz));
                    }
                }
            }
        }

        // 2. snapshots/ 多 revision 检测（强制保留 refs/main 指向的 commit）
        let snaps_dir = repo_dir.join("snapshots");
        if snaps_dir.is_dir() {
            let main_rev = fs::read_to_string(repo_dir.join("refs").join("main"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            let mut revisions: Vec<(PathBuf, String, u64, f64)> = Vec::new();
            if let Ok(srd) = fs::read_dir(&snaps_dir) {
                for se in srd.flatten() {
                    let sp = se.path();
                    if !sp.is_dir() || is_reparse_point(&sp) {
                        continue;
                    }
                    let rev = se.file_name().to_string_lossy().into_owned();
                    let agg = scan_tree_aggregate(&sp);
                    revisions.push((sp, rev, agg.disk_bytes, agg.deep_latest_mtime));
                }
            }
            if revisions.len() > 1 {
                revisions.sort_by(|a, b| {
                    let a_main = main_rev.as_deref() == Some(a.1.as_str());
                    let b_main = main_rev.as_deref() == Some(b.1.as_str());
                    b_main.cmp(&a_main).then_with(|| {
                        b.3.partial_cmp(&a.3).unwrap_or(std::cmp::Ordering::Equal)
                    })
                });
                for old in revisions.into_iter().skip(1) {
                    old_snapshot_dirs.push((old.0, format!("{repo_name}/{}", old.1), old.2));
                }
            }
        }
    }

    if !incomplete_files.is_empty() {
        let sum: u64 = incomplete_files.iter().map(|(_, s)| *s).sum();
        let cnt = incomplete_files.len();
        let mut node = GovernanceNode {
            id: format!("r4:hf:incomplete:{}", hub.path.display()),
            ring: RingKind::ModelHub,
            provider_id: "huggingface".into(),
            name: format!("HuggingFace 下载失败残片 (*.incomplete · {cnt} 项)"),
            path: hub.path.to_string_lossy().into_owned(),
            logical_bytes: sum,
            disk_bytes: sum,
            reclaimable_bytes: sum,
            cluster_waste_bytes: 0,
            file_count: cnt as u64,
            ntfs_compressed: false,
            deep_latest_mtime: now,
            thermal: ThermalTier::Cold,
            initial_tier: RestoreCostTier::L0,
            effective_tier: RestoreCostTier::L0,
            recommended_action: GovernanceAction::FastPurge,
            available_actions: vec![
                GovernanceAction::FastPurge,
                GovernanceAction::SameVolumeTrash,
            ],
            clear_children_only: false,
            retain_keep_n: None,
            retain_hash_dirs_only: false,
            min_age_hours: 1,
            keep_file_globs: Vec::new(),
            member_paths: incomplete_files
                .into_iter()
                .map(|(p, _)| p.to_string_lossy().into_owned())
                .collect(),
            lock_evidence: Vec::new(),
            notes: "HuggingFace Hub 中断下载遗留的 .incomplete 残片，可零成本安全直删。".into(),
            warnings: vec![format!("发现 {cnt} 个 .incomplete 中断残片 ({})", format_bytes(sum))],
            children: Vec::new(),
            metadata: HashMap::new(),
        };
        guard.evaluate_node(&mut node, false, false);
        out.push(node);
    }

    if !old_snapshot_dirs.is_empty() {
        let sum: u64 = old_snapshot_dirs.iter().map(|(_, _, s)| *s).sum();
        let cnt = old_snapshot_dirs.len();
        let mut node = GovernanceNode {
            id: format!("r4:hf:old_snapshots:{}", hub.path.display()),
            ring: RingKind::ModelHub,
            provider_id: "huggingface".into(),
            name: format!("HuggingFace 历史旧版 Snapshot ({cnt} 个非 main 版本)"),
            path: hub.path.to_string_lossy().into_owned(),
            logical_bytes: sum,
            disk_bytes: sum,
            reclaimable_bytes: sum,
            cluster_waste_bytes: 0,
            file_count: cnt as u64,
            ntfs_compressed: false,
            deep_latest_mtime: now,
            thermal: ThermalTier::Cold,
            initial_tier: RestoreCostTier::L2,
            effective_tier: RestoreCostTier::L2,
            recommended_action: GovernanceAction::SameVolumeTrash,
            available_actions: vec![
                GovernanceAction::SameVolumeTrash,
                GovernanceAction::FastPurge,
            ],
            clear_children_only: false,
            retain_keep_n: Some(1),
            retain_hash_dirs_only: false,
            min_age_hours: 24,
            keep_file_globs: Vec::new(),
            member_paths: old_snapshot_dirs
                .into_iter()
                .map(|(p, _, _)| p.to_string_lossy().into_owned())
                .collect(),
            lock_evidence: Vec::new(),
            notes: "已自动保留各仓库 refs/main 指向的当前快照，其余历史 revision 归入手动处理（建议先同盘暂存作为备份）。".into(),
            warnings: vec![format!("检测到 {cnt} 个历史模型 revision 快照")],
            children: Vec::new(),
            metadata: HashMap::new(),
        };
        guard.evaluate_node(&mut node, false, false);
        out.push(node);
    }

    // 总体仓库节点 -> L3
    let total_agg = scan_tree_aggregate(&hub.path);
    if total_agg.disk_bytes > 0 {
        let mut node = GovernanceNode {
            id: format!("r4:hf:repo:{}", hub.path.display()),
            ring: RingKind::ModelHub,
            provider_id: "huggingface".into(),
            name: format!("HuggingFace Hub 本地模型库 ({repo_count} 个仓库)"),
            path: hub.path.to_string_lossy().into_owned(),
            logical_bytes: total_agg.logical_bytes,
            disk_bytes: total_agg.disk_bytes,
            reclaimable_bytes: 0,
            cluster_waste_bytes: total_agg.cluster_waste_bytes,
            file_count: total_agg.file_count,
            ntfs_compressed: total_agg.ntfs_compressed,
            deep_latest_mtime: total_agg.deep_latest_mtime,
            thermal: ThermalTier::from_age_hours(
                (now - total_agg.deep_latest_mtime).max(0.0) / 3600.0,
                rules.warm_hours,
                rules.stale_days,
            ),
            initial_tier: RestoreCostTier::L3,
            effective_tier: RestoreCostTier::L3,
            recommended_action: GovernanceAction::RelocateJunction,
            available_actions: vec![GovernanceAction::RelocateJunction],
            clear_children_only: false,
            retain_keep_n: None,
            retain_hash_dirs_only: false,
            min_age_hours: 0,
            keep_file_globs: Vec::new(),
            member_paths: Vec::new(),
            lock_evidence: Vec::new(),
            notes: "L3 正式权重缓存：建议冷模型通过跨盘透明 Junction 迁出系统盘，或设置 HF_HOME。".into(),
            warnings: Vec::new(),
            children: Vec::new(),
            metadata: HashMap::new(),
        };
        guard.evaluate_node(&mut node, false, false);
        out.push(node);
    }

    out
}

fn scan_generic_model_hub(
    hub: &ModelHubLocation,
    rules: &RulesConfig,
    guard: &SafetyGuard,
    now: f64,
) -> Option<GovernanceNode> {
    let agg = scan_tree_aggregate(&hub.path);
    if agg.disk_bytes == 0 {
        return None;
    }
    let mut node = GovernanceNode {
        id: format!("r4:{}:{}", hub.kind, hub.path.display()),
        ring: RingKind::ModelHub,
        provider_id: hub.kind.clone(),
        name: hub.name.clone(),
        path: hub.path.to_string_lossy().into_owned(),
        logical_bytes: agg.logical_bytes,
        disk_bytes: agg.disk_bytes,
        reclaimable_bytes: 0,
        cluster_waste_bytes: agg.cluster_waste_bytes,
        file_count: agg.file_count,
        ntfs_compressed: agg.ntfs_compressed,
        deep_latest_mtime: agg.deep_latest_mtime,
        thermal: ThermalTier::from_age_hours(
            (now - agg.deep_latest_mtime).max(0.0) / 3600.0,
            rules.warm_hours,
            rules.stale_days,
        ),
        initial_tier: RestoreCostTier::L3,
        effective_tier: RestoreCostTier::L3,
        recommended_action: GovernanceAction::RelocateJunction,
        available_actions: vec![GovernanceAction::RelocateJunction],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 0,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: format!("{}（L3 正式权重，支持跨盘透明 Junction 迁出 C 盘）", hub.description),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };
    guard.evaluate_node(&mut node, false, false);
    Some(node)
}

fn collect_large_weight_files(root: &Path, min_bytes: u64, out: &mut Vec<(u64, PathBuf)>) {
    walk_tree_visit(root, |entry| {
        if entry.size < min_bytes {
            return;
        }
        let low = entry.name.to_ascii_lowercase();
        let is_weight = low.ends_with(".gguf")
            || low.ends_with(".safetensors")
            || low.ends_with(".bin")
            || low.ends_with(".onnx")
            || low.ends_with(".pt")
            || low.ends_with(".pth")
            || low.starts_with("sha256-");
        if is_weight && !low.ends_with(".incomplete") && !low.contains("-partial") {
            out.push((entry.size, entry.path));
        }
    });
}

/// 跨工具大权重三段 BLAKE3 指纹查重：
/// 1. 先按精确字节大小分桶（无体积冲突的文件零磁盘读取）；
/// 2. 对同体积候选并行计算头/中/尾各 4 MiB 三段 BLAKE3 指纹；
/// 3. 过滤已硬链接的条目，输出同盘 `HardlinkDedup`（手动）或跨盘冗余副本提醒（手动）。
pub fn detect_duplicate_weights(
    candidates: Vec<(u64, PathBuf)>,
    _min_bytes: u64,
    guard: &SafetyGuard,
) -> Vec<GovernanceNode> {
    let mut by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    let mut seen_paths = HashSet::new();
    for (sz, path) in candidates {
        if seen_paths.insert(normalize_path_key(&path)) {
            by_size.entry(sz).or_default().push(path);
        }
    }

    let colliding: Vec<(u64, PathBuf)> = by_size
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .flat_map(|(sz, paths)| paths.into_iter().map(move |p| (sz, p)))
        .collect();

    if colliding.is_empty() {
        return Vec::new();
    }

    // 并行计算三段指纹
    let fingerprinted: Vec<(String, u64, PathBuf)> = colliding
        .into_par_iter()
        .filter_map(|(sz, path)| {
            compute_fast_fingerprint(&path)
                .ok()
                .map(|fp| (format!("{sz}:{}", fp.quick_hash), sz, path))
        })
        .collect();

    let mut groups: HashMap<String, (u64, Vec<PathBuf>)> = HashMap::new();
    for (fp_key, sz, path) in fingerprinted {
        groups
            .entry(fp_key)
            .or_insert_with(|| (sz, Vec::new()))
            .1
            .push(path);
    }

    let mut nodes = Vec::new();
    for (fp_key, (sz, mut paths)) in groups {
        if paths.len() < 2 {
            continue;
        }
        paths.sort();
        let primary = paths[0].clone();
        let mut same_vol_dups = Vec::new();
        let mut cross_vol_dups = Vec::new();

        for other in paths.into_iter().skip(1) {
            if are_already_hardlinked(&primary, &other) {
                continue;
            }
            if same_volume(&primary, &other) {
                same_vol_dups.push(other);
            } else {
                cross_vol_dups.push(other);
            }
        }

        if !same_vol_dups.is_empty() {
            let reclaim = sz * same_vol_dups.len() as u64;
            let pname = primary
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "model_weight".into());
            let mut members = vec![primary.to_string_lossy().into_owned()];
            members.extend(
                same_vol_dups
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned()),
            );

            let mut node = GovernanceNode {
                id: format!("r4:dedup:samevol:{fp_key}"),
                ring: RingKind::ModelHub,
                provider_id: "model_dedup".into(),
                name: format!(
                    "同盘重复大模型权重: {} (x{} 份)",
                    pname,
                    same_vol_dups.len() + 1
                ),
                path: primary.to_string_lossy().into_owned(),
                logical_bytes: sz * (same_vol_dups.len() as u64 + 1),
                disk_bytes: sz * (same_vol_dups.len() as u64 + 1),
                reclaimable_bytes: reclaim,
                cluster_waste_bytes: 0,
                file_count: same_vol_dups.len() as u64 + 1,
                ntfs_compressed: false,
                deep_latest_mtime: shallow_mtime(&primary),
                thermal: ThermalTier::Cold,
                initial_tier: RestoreCostTier::L2,
                effective_tier: RestoreCostTier::L2,
                recommended_action: GovernanceAction::HardlinkDedup,
                available_actions: vec![
                    GovernanceAction::HardlinkDedup,
                    GovernanceAction::SameVolumeTrash,
                ],
                clear_children_only: false,
                retain_keep_n: None,
                retain_hash_dirs_only: false,
                min_age_hours: 0,
                keep_file_globs: Vec::new(),
                member_paths: members,
                lock_evidence: Vec::new(),
                notes: format!(
                    "三段 BLAKE3 指纹一致（去重前会再做全量复核）。同盘硬链接合并后两处工具照常使用，立省 {}！",
                    format_bytes(reclaim)
                ),
                warnings: vec![format!("发现同盘重复大权重，可硬链接合并节省 {}", format_bytes(reclaim))],
                children: Vec::new(),
                metadata: HashMap::new(),
            };
            guard.evaluate_node(&mut node, false, false);
            nodes.push(node);
        }

        if !cross_vol_dups.is_empty() {
            let reclaim = sz * cross_vol_dups.len() as u64;
            let pname = primary
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "model_weight".into());
            let members: Vec<String> = cross_vol_dups
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            let mut node = GovernanceNode {
                id: format!("r4:dedup:crossvol:{fp_key}"),
                ring: RingKind::ModelHub,
                provider_id: "model_dedup".into(),
                name: format!(
                    "跨盘重复大模型权重: {} (额外 {} 份副本)",
                    pname,
                    cross_vol_dups.len()
                ),
                path: primary.to_string_lossy().into_owned(),
                logical_bytes: sz * (cross_vol_dups.len() as u64 + 1),
                disk_bytes: sz * (cross_vol_dups.len() as u64 + 1),
                reclaimable_bytes: reclaim,
                cluster_waste_bytes: 0,
                file_count: cross_vol_dups.len() as u64 + 1,
                ntfs_compressed: false,
                deep_latest_mtime: shallow_mtime(&primary),
                thermal: ThermalTier::Cold,
                initial_tier: RestoreCostTier::L2,
                effective_tier: RestoreCostTier::L2,
                recommended_action: GovernanceAction::ManualOnly,
                available_actions: vec![
                    GovernanceAction::SameVolumeTrash,
                    GovernanceAction::ManualOnly,
                ],
                clear_children_only: false,
                retain_keep_n: None,
                retain_hash_dirs_only: false,
                min_age_hours: 0,
                keep_file_globs: Vec::new(),
                member_paths: members,
                lock_evidence: Vec::new(),
                notes: format!(
                    "主副本: {} | 检测到跨盘完全相同的权重副本，手动核对后可回收 {}。",
                    primary.display(),
                    format_bytes(reclaim)
                ),
                warnings: vec![format!("发现跨盘重复大模型权重 ({})", format_bytes(reclaim))],
                children: Vec::new(),
                metadata: HashMap::new(),
            };
            guard.evaluate_node(&mut node, false, false);
            nodes.push(node);
        }
    }

    nodes
}
