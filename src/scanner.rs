use crate::adapters::{all_adapters, SubdirSpec, ToolAdapter};
use crate::config::DiskWardenConfig;
use crate::models::{AssetNode, ScanReport, SqliteHealth};
use crate::platform_fs::{
    format_bytes, get_file_size_info, is_ntfs_compressed, is_reparse_point, walk_tree_visit,
};
use crate::sqlite_diag::{diagnose_sqlite, is_sqlite_file, looks_like_sqlite_name};
use chrono::Utc;
use rayon::prelude::*;
use regex::Regex;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

const TRACKED_EXTS: &[&str] = &[
    ".jar", ".o", ".pdb", ".rlib", ".jpg", ".jpeg", ".png", ".webp", ".exe", ".pack", ".zst",
];

fn ext_ver_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(.+?)-\d+\.\d+").unwrap())
}

#[derive(Default, Clone)]
struct DirAgg {
    logical_bytes: u64,
    disk_bytes: u64,
    file_count: u64,
    compressed: bool,
    latest_mtime: f64,
    ext_bytes: HashMap<String, u64>,
    brain_media_bytes: u64,
    brain_scratch_bytes: u64,
    candidates: Vec<(u64, PathBuf)>,
}

impl DirAgg {
    fn merge(&mut self, other: DirAgg) {
        self.logical_bytes += other.logical_bytes;
        self.disk_bytes += other.disk_bytes;
        self.file_count += other.file_count;
        self.compressed |= other.compressed;
        if other.latest_mtime > self.latest_mtime {
            self.latest_mtime = other.latest_mtime;
        }
        for (k, v) in other.ext_bytes {
            *self.ext_bytes.entry(k).or_insert(0) += v;
        }
        self.brain_media_bytes += other.brain_media_bytes;
        self.brain_scratch_bytes += other.brain_scratch_bytes;
        self.candidates.extend(other.candidates);
    }

    fn record_features_fast(
        &mut self,
        name: &str,
        size: u64,
        mtime: f64,
        in_brain_media: bool,
        in_brain_scratch: bool,
    ) {
        if mtime > self.latest_mtime {
            self.latest_mtime = mtime;
        }
        if let Some(dot) = name.rfind('.') {
            let ext = name[dot..].to_ascii_lowercase();
            if TRACKED_EXTS.contains(&ext.as_str()) {
                *self.ext_bytes.entry(ext).or_insert(0) += size;
            }
        }
        if in_brain_media {
            self.brain_media_bytes += size;
        } else if in_brain_scratch {
            self.brain_scratch_bytes += size;
        }
    }
}

fn norm_key(path: &Path) -> String {
    let s = path.to_string_lossy().replace('/', "\\");
    let trimmed = s.trim_end_matches('\\');
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

fn detect_duplicate_extensions(ext_dir: &Path) -> Vec<String> {
    let Ok(rd) = fs::read_dir(ext_dir) else {
        return Vec::new();
    };
    let mut counts: HashMap<String, usize> = HashMap::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() || is_reparse_point(&p) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(cap) = ext_ver_re().captures(&name) {
            if let Some(m) = cap.get(1) {
                *counts.entry(m.as_str().to_string()).or_insert(0) += 1;
            }
        }
    }
    let mut dups: Vec<String> = counts
        .into_iter()
        .filter(|(_, c)| *c > 1)
        .map(|(n, c)| format!("{n} (x{c})"))
        .collect();
    dups.sort();
    dups
}

fn detect_hidden_temp_extension_dirs(ext_dir: &Path) -> usize {
    let Ok(rd) = fs::read_dir(ext_dir) else {
        return 0;
    };
    rd.flatten()
        .filter(|e| {
            let p = e.path();
            p.is_dir()
                && !is_reparse_point(&p)
                && e.file_name().to_string_lossy().starts_with('.')
        })
        .count()
}

fn evaluate_bloat_warnings(
    tool_id: &str,
    name: &str,
    sub_path: &Path,
    root_path: &Path,
    agg: &DirAgg,
    initial_tier: &str,
) -> (Vec<String>, String) {
    let mut warnings = Vec::new();
    let mut tier = initial_tier.to_string();
    let lower = name.to_ascii_lowercase();

    let get_ext = |e: &str| *agg.ext_bytes.get(e).unwrap_or(&0);
    let jar_bytes = get_ext(".jar");
    let build_obj = get_ext(".o") + get_ext(".pdb") + get_ext(".rlib");
    let img_bytes = get_ext(".jpg") + get_ext(".jpeg") + get_ext(".png") + get_ext(".webp");
    let exe_bytes = get_ext(".exe");
    let pack_bytes = get_ext(".pack");

    if jar_bytes >= 100 * 1024 * 1024
        && matches!(lower.as_str(), "visualizations" | "brain" | "sessions" | "workspaces")
    {
        warnings.push(format!("异常 JAR/Gradle 缓存堆积 ({})", format_bytes(jar_bytes)));
    }
    if build_obj >= 100 * 1024 * 1024
        && matches!(lower.as_str(), "visualizations" | "brain" | "sessions" | "workspaces")
    {
        warnings.push(format!("异常编译产物堆积 ({})", format_bytes(build_obj)));
    }
    if lower == "brain" {
        if agg.brain_media_bytes >= 100 * 1024 * 1024 || img_bytes >= 200 * 1024 * 1024 {
            warnings.push(format!(
                "海量截图/图片帧 ({})",
                format_bytes(agg.brain_media_bytes.max(img_bytes))
            ));
        }
        if agg.brain_scratch_bytes >= 100 * 1024 * 1024 {
            warnings.push(format!(
                "会话 scratch/ 编译临时产物 ({})",
                format_bytes(agg.brain_scratch_bytes)
            ));
        }
    }
    if lower.contains("updater") && exe_bytes >= 50 * 1024 * 1024 {
        warnings.push(format!("更新残留安装包 ({})", format_bytes(exe_bytes)));
    }
    if lower.contains("snapshot") && pack_bytes >= 100 * 1024 * 1024 {
        warnings.push(format!("大型 Git 快照包 ({})", format_bytes(pack_bytes)));
    }

    if tool_id == "opencode" && lower == "storage" {
        let oc_db = root_path.join("opencode.db");
        if let Ok(meta) = fs::metadata(&oc_db) {
            if let Ok(mod_t) = meta.modified() {
                let db_mtime = mod_t
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0);
                if agg.latest_mtime > 0.0 && (db_mtime - agg.latest_mtime) > 30.0 * 86400.0 {
                    tier = "safe".into();
                    warnings.push("opencode.db 已启用，本目录超过 30 天未更新（疑似迁移遗留副本）".into());
                }
            }
        }
    }

    if tool_id == "cursor" && lower == "extensions" {
        let dups = detect_duplicate_extensions(sub_path);
        if !dups.is_empty() {
            let preview = dups.into_iter().take(3).collect::<Vec<_>>().join(", ");
            warnings.push(format!("同扩展多版本共存: {preview}"));
        }
        let hidden_cnt = detect_hidden_temp_extension_dirs(sub_path);
        if hidden_cnt > 0 {
            warnings.push(format!("含 {hidden_cnt} 个安装/卸载遗留隐藏临时目录"));
        }
    }

    (warnings, tier)
}

pub fn summarize_tool_metrics(node: &AssetNode) -> (u64, usize) {
    let mut safe_bytes = 0u64;
    let mut alerts = usize::from(!node.bloat_warnings.is_empty());
    for child in &node.children {
        if child.node_type == "subdir" && child.exists && child.cleanup_tier == "safe" {
            safe_bytes += child.disk_bytes;
        }
        if !child.bloat_warnings.is_empty() {
            alerts += 1;
        }
        for grand in &child.children {
            if grand.node_type == "subdir"
                && grand.exists
                && grand.cleanup_tier == "safe"
                && child.cleanup_tier != "safe"
            {
                safe_bytes += grand.disk_bytes;
            }
            if !grand.bloat_warnings.is_empty() {
                alerts += 1;
            }
        }
    }
    (safe_bytes, alerts)
}

fn platform_label() -> String {
    format!("{} {}", env::consts::OS, env::consts::ARCH)
}

fn hostname_label() -> String {
    env::var("COMPUTERNAME")
        .or_else(|_| env::var("HOSTNAME"))
        .unwrap_or_else(|_| "localhost".into())
}

pub struct AssetScanner {
    pub config: DiskWardenConfig,
}

impl AssetScanner {
    pub fn new(config: DiskWardenConfig) -> Self {
        Self { config }
    }

    pub fn discover_skeleton(
        &self,
        tool_ids: Option<&[String]>,
        include_optional: bool,
    ) -> ScanReport {
        let adapters = self.filtered_adapters(tool_ids, include_optional);
        let mut tools = Vec::new();
        for adapter in adapters {
            let root = adapter.resolve_root_path(&self.config);
            let extra_specs = adapter.resolve_extra_roots(&self.config);
            let root_exists = root.exists();
            let any_extra = extra_specs.iter().any(|es| es.path.exists());
            let tool_exists = root_exists || any_extra;

            let mut children = Vec::new();
            if root_exists {
                for spec in adapter.core_subdirs_for(&root) {
                    let sub_path = root.join(&spec.rel_path);
                    let sub_exists = sub_path.exists();
                    children.push(AssetNode {
                        id: format!("subdir:{}:{}", adapter.tool_id(), spec.name),
                        tool_id: adapter.tool_id().into(),
                        name: spec.name,
                        path: sub_path.to_string_lossy().into_owned(),
                        node_type: "subdir".into(),
                        exists: sub_exists,
                        recommended_strategies: spec.recommended_strategies,
                        notes: spec.description,
                        cleanup_tier: spec.cleanup_tier,
                        clear_children_only: spec.clear_children_only,
                        scanning: sub_exists,
                        ..Default::default()
                    });
                }
            }
            for es in extra_specs {
                if !es.path.exists() {
                    continue;
                }
                children.push(AssetNode {
                    id: format!("subdir:{}:extra:{}", adapter.tool_id(), es.name),
                    tool_id: adapter.tool_id().into(),
                    name: es.name,
                    path: es.path.to_string_lossy().into_owned(),
                    node_type: "subdir".into(),
                    exists: true,
                    recommended_strategies: es.recommended_strategies,
                    notes: es.description,
                    cleanup_tier: es.cleanup_tier,
                    clear_children_only: es.clear_children_only,
                    scanning: true,
                    ..Default::default()
                });
            }

            tools.push(AssetNode {
                id: format!("tool:{}", adapter.tool_id()),
                tool_id: adapter.tool_id().into(),
                name: adapter.display_name().into(),
                path: root.to_string_lossy().into_owned(),
                node_type: "tool".into(),
                exists: tool_exists,
                recommended_strategies: if tool_exists {
                    vec!["ntfs_compress".into(), "relocate_junction".into()]
                } else {
                    Vec::new()
                },
                notes: if tool_exists {
                    String::new()
                } else {
                    "未检测到默认数据目录".into()
                },
                children,
                scanning: tool_exists,
                ..Default::default()
            });
        }

        ScanReport {
            scanned_at: Utc::now().to_rfc3339(),
            platform: platform_label(),
            hostname: hostname_label(),
            tools,
            ..Default::default()
        }
    }

    fn filtered_adapters(
        &self,
        tool_ids: Option<&[String]>,
        include_optional: bool,
    ) -> Vec<Box<dyn ToolAdapter>> {
        let mut adapters = all_adapters(include_optional);
        if let Some(ids) = tool_ids {
            if !ids.is_empty() {
                let wanted: Vec<String> = ids.iter().map(|s| s.to_lowercase()).collect();
                adapters.retain(|a| wanted.iter().any(|w| w == a.tool_id()));
            }
        }
        adapters
    }

    pub fn scan_all<F>(
        &self,
        tool_ids: Option<&[String]>,
        include_optional: bool,
        mut on_tool_done: F,
    ) -> ScanReport
    where
        F: FnMut(&AssetNode, u64),
    {
        let t0 = Instant::now();
        let adapters = self.filtered_adapters(tool_ids, include_optional);
        let mut tool_nodes = Vec::with_capacity(adapters.len());
        let mut total_logical = 0u64;
        let mut total_disk = 0u64;
        let mut total_reclaim = 0u64;
        let mut total_safe = 0u64;
        let mut total_alerts = 0usize;

        for adapter in adapters {
            let (node, reclaim) = self.scan_tool(adapter.as_ref());
            total_logical += node.logical_bytes;
            total_disk += node.disk_bytes;
            total_reclaim += reclaim;
            let (s_bytes, alerts) = summarize_tool_metrics(&node);
            total_safe += s_bytes;
            total_alerts += alerts;
            on_tool_done(&node, reclaim);
            tool_nodes.push(node);
        }

        ScanReport {
            scanned_at: Utc::now().to_rfc3339(),
            platform: platform_label(),
            hostname: hostname_label(),
            total_logical_bytes: total_logical,
            total_disk_bytes: total_disk,
            total_reclaimable_sqlite_bytes: total_reclaim,
            total_safe_cleanup_bytes: total_safe,
            bloat_alert_count: total_alerts,
            duration_seconds: (t0.elapsed().as_secs_f64() * 100.0).round() / 100.0,
            tools: tool_nodes,
        }
    }

    /// 并行遍历单个目录树（自动对 1-2 层子目录用 rayon 并发，同时跳过 Junction）。
    fn scan_subtree_parallel(&self, root: &Path, include_candidates: bool) -> DirAgg {
        let threshold = self.config.large_file_threshold_bytes;
        if !root.exists() || is_reparse_point(root) {
            return DirAgg::default();
        }
        if root.is_file() {
            let info = get_file_size_info(root);
            let mut agg = DirAgg {
                logical_bytes: info.logical_bytes,
                disk_bytes: info.disk_bytes,
                file_count: 1,
                compressed: info.ntfs_compressed,
                latest_mtime: fs::metadata(root)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0),
                ..Default::default()
            };
            if include_candidates
                && (info.logical_bytes >= threshold
                    || (looks_like_sqlite_name(
                        &root.file_name().unwrap_or_default().to_string_lossy(),
                        info.logical_bytes,
                    ) && is_sqlite_file(root)))
            {
                agg.candidates.push((info.logical_bytes, root.to_path_buf()));
            }
            return agg;
        }

        let mut base_agg = DirAgg::default();
        let mut subdirs: Vec<PathBuf> = Vec::new();
        if let Ok(rd) = fs::read_dir(root) {
            for entry in rd.flatten() {
                let p = entry.path();
                if is_reparse_point(&p) {
                    continue;
                }
                if p.is_dir() {
                    subdirs.push(p);
                } else {
                    let info = get_file_size_info(&p);
                    let mtime = fs::metadata(&p)
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs_f64())
                        .unwrap_or(0.0);
                    let name = entry.file_name().to_string_lossy().into_owned();
                    base_agg.logical_bytes += info.logical_bytes;
                    base_agg.disk_bytes += info.disk_bytes;
                    base_agg.file_count += 1;
                    base_agg.compressed |= info.ntfs_compressed;
                    base_agg.record_features_fast(&name, info.logical_bytes, mtime, false, false);
                    if include_candidates
                        && (info.logical_bytes >= threshold
                            || (looks_like_sqlite_name(&name, info.logical_bytes)
                                && is_sqlite_file(&p)))
                    {
                        base_agg.candidates.push((info.logical_bytes, p));
                    }
                }
            }
        }

        // 若顶层只有 1–3 个子目录（如 visualizations/2026），再向下展一层获得更好并发度
        if !subdirs.is_empty() && subdirs.len() <= 3 {
            let mut expanded = Vec::new();
            for sd in &subdirs {
                if let Ok(rd) = fs::read_dir(sd) {
                    for entry in rd.flatten() {
                        let p = entry.path();
                        if is_reparse_point(&p) {
                            continue;
                        }
                        if p.is_dir() {
                            expanded.push(p);
                        } else {
                            let info = get_file_size_info(&p);
                            let mtime = fs::metadata(&p)
                                .ok()
                                .and_then(|m| m.modified().ok())
                                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                .map(|d| d.as_secs_f64())
                                .unwrap_or(0.0);
                            let name = entry.file_name().to_string_lossy().into_owned();
                            base_agg.logical_bytes += info.logical_bytes;
                            base_agg.disk_bytes += info.disk_bytes;
                            base_agg.file_count += 1;
                            base_agg.compressed |= info.ntfs_compressed;
                            base_agg.record_features_fast(&name, info.logical_bytes, mtime, false, false);
                            if include_candidates
                                && (info.logical_bytes >= threshold
                                    || (looks_like_sqlite_name(&name, info.logical_bytes)
                                        && is_sqlite_file(&p)))
                            {
                                base_agg.candidates.push((info.logical_bytes, p));
                            }
                        }
                    }
                }
            }
            if !expanded.is_empty() {
                subdirs = expanded;
            }
        }

        let sub_aggs: Vec<DirAgg> = subdirs
            .par_iter()
            .map(|sd| {
                let mut local = DirAgg::default();
                walk_tree_visit(sd, |e| {
                    local.logical_bytes += e.size;
                    local.disk_bytes += e.disk_bytes;
                    local.file_count += 1;
                    local.compressed |= e.compressed;
                    local.record_features_fast(&e.name, e.size, e.mtime, e.in_brain_media, e.in_brain_scratch);
                    if include_candidates
                        && (e.size >= threshold
                            || (looks_like_sqlite_name(&e.name, e.size) && is_sqlite_file(&e.path)))
                    {
                        local.candidates.push((e.size, e.path));
                    }
                });
                local
            })
            .collect();

        for sub in sub_aggs {
            base_agg.merge(sub);
        }
        base_agg
    }

    fn scan_root_tree(
        &self,
        tool_id: &str,
        root: &Path,
        specs: &[SubdirSpec],
        id_prefix: &str,
    ) -> (DirAgg, Vec<AssetNode>, u64) {
        let threshold = self.config.large_file_threshold_bytes;
        let mut totals = DirAgg::default();
        let mut children = Vec::new();
        let mut reclaimable_sum = 0u64;

        // 预先构建每个 spec 的规范路径，便于把未归属的子目录也计入总盘点量
        let spec_keys: Vec<(String, &SubdirSpec)> = specs
            .iter()
            .map(|s| (norm_key(&root.join(&s.rel_path)), s))
            .collect();

        // 并行扫描每个已存在的 spec 子目录
        let spec_results: Vec<(&SubdirSpec, PathBuf, bool, DirAgg)> = specs
            .par_iter()
            .map(|spec| {
                let sp = root.join(&spec.rel_path);
                let exists = sp.exists() && !is_reparse_point(&sp);
                let agg = if exists {
                    self.scan_subtree_parallel(&sp, true)
                } else {
                    DirAgg::default()
                };
                (spec, sp, exists, agg)
            })
            .collect();

        let mut covered_keys: Vec<String> = Vec::new();
        for (spec, sp, exists, agg) in spec_results {
            let node_id = format!("subdir:{tool_id}:{id_prefix}{}", spec.name);
            if !exists {
                children.push(AssetNode {
                    id: node_id,
                    tool_id: tool_id.into(),
                    name: spec.name.clone(),
                    path: sp.to_string_lossy().into_owned(),
                    node_type: "subdir".into(),
                    exists: false,
                    recommended_strategies: spec.recommended_strategies.clone(),
                    notes: spec.description.clone(),
                    cleanup_tier: spec.cleanup_tier.clone(),
                    clear_children_only: spec.clear_children_only,
                    ..Default::default()
                });
                continue;
            }
            covered_keys.push(norm_key(&sp));
            let (large_files, sub_reclaim) =
                self.build_candidate_nodes(tool_id, agg.candidates.clone(), Some(self.config.max_large_files_per_subdir));
            reclaimable_sum += sub_reclaim;
            let (warnings, eff_tier) =
                evaluate_bloat_warnings(tool_id, &spec.name, &sp, root, &agg, &spec.cleanup_tier);
            let mut strategies = spec.recommended_strategies.clone();
            if eff_tier == "safe" && !strategies.iter().any(|s| s == "safe_quarantine") {
                strategies.insert(0, "safe_quarantine".into());
            }

            totals.logical_bytes += agg.logical_bytes;
            totals.disk_bytes += agg.disk_bytes;
            totals.file_count += agg.file_count;
            totals.compressed |= agg.compressed;
            if agg.latest_mtime > totals.latest_mtime {
                totals.latest_mtime = agg.latest_mtime;
            }
            for (k, v) in &agg.ext_bytes {
                *totals.ext_bytes.entry(k.clone()).or_insert(0) += v;
            }

            children.push(AssetNode {
                id: node_id,
                tool_id: tool_id.into(),
                name: spec.name.clone(),
                path: sp.to_string_lossy().into_owned(),
                node_type: "subdir".into(),
                exists: true,
                logical_bytes: agg.logical_bytes,
                disk_bytes: agg.disk_bytes,
                ntfs_compressed: agg.compressed || is_ntfs_compressed(&sp),
                file_count: agg.file_count,
                recommended_strategies: strategies,
                children: large_files,
                notes: spec.description.clone(),
                cleanup_tier: eff_tier,
                clear_children_only: spec.clear_children_only,
                bloat_warnings: warnings,
                latest_mtime: agg.latest_mtime,
                ..Default::default()
            });
        }

        // 统计根目录下未被 spec 覆盖的其余文件与子目录（确保工具总量 100% 精确 + 捕获根级 SQLite 如 thread_history_1.sqlite）
        let mut root_candidates: Vec<(u64, PathBuf)> = Vec::new();
        if specs.is_empty() {
            let agg = self.scan_subtree_parallel(root, true);
            totals.merge(agg);
            root_candidates = std::mem::take(&mut totals.candidates);
        } else {
            let is_covered = |p: &Path| -> bool {
                let nk = norm_key(p);
                covered_keys
                    .iter()
                    .any(|ck| nk == *ck || nk.starts_with(&format!("{ck}\\")))
            };
            let is_ancestor_of_spec = |p: &Path| -> bool {
                let nk = norm_key(p);
                let prefix = format!("{nk}\\");
                spec_keys.iter().any(|(sk, _)| sk.starts_with(&prefix))
            };

            let mut other_dirs: Vec<PathBuf> = Vec::new();
            let mut stack = vec![root.to_path_buf()];
            while let Some(dir) = stack.pop() {
                let Ok(rd) = fs::read_dir(&dir) else {
                    continue;
                };
                let is_root = dir == root;
                for entry in rd.flatten() {
                    let p = entry.path();
                    if is_reparse_point(&p) || is_covered(&p) {
                        continue;
                    }
                    if p.is_dir() {
                        if is_ancestor_of_spec(&p) {
                            stack.push(p);
                        } else {
                            other_dirs.push(p);
                        }
                    } else {
                        let info = get_file_size_info(&p);
                        let name = entry.file_name().to_string_lossy().into_owned();
                        totals.logical_bytes += info.logical_bytes;
                        totals.disk_bytes += info.disk_bytes;
                        totals.file_count += 1;
                        totals.compressed |= info.ntfs_compressed;
                        totals.record_features_fast(&name, info.logical_bytes, 0.0, false, false);
                        if is_root
                            && (info.logical_bytes >= threshold
                                || (looks_like_sqlite_name(&name, info.logical_bytes)
                                    && is_sqlite_file(&p)))
                        {
                            root_candidates.push((info.logical_bytes, p));
                        }
                    }
                }
            }

            let rest_aggs: Vec<DirAgg> = other_dirs
                .par_iter()
                .map(|d| self.scan_subtree_parallel(d, false))
                .collect();
            for ra in rest_aggs {
                totals.merge(ra);
            }
        }

        let limit = if specs.is_empty() {
            Some(self.config.max_large_files_per_subdir)
        } else {
            None
        };
        let (root_nodes, root_reclaim) = self.build_candidate_nodes(tool_id, root_candidates, limit);
        children.extend(root_nodes);
        reclaimable_sum += root_reclaim;

        (totals, children, reclaimable_sum)
    }

    pub fn scan_tool(&self, adapter: &dyn ToolAdapter) -> (AssetNode, u64) {
        let root = adapter.resolve_root_path(&self.config);
        let extra_specs = adapter.resolve_extra_roots(&self.config);
        let root_exists = root.exists();
        let existing_extras: Vec<_> = extra_specs
            .into_iter()
            .filter(|es| es.path.exists())
            .collect();

        if !root_exists && existing_extras.is_empty() {
            return (
                AssetNode {
                    id: format!("tool:{}", adapter.tool_id()),
                    tool_id: adapter.tool_id().into(),
                    name: adapter.display_name().into(),
                    path: root.to_string_lossy().into_owned(),
                    node_type: "tool".into(),
                    exists: false,
                    notes: "未检测到默认数据目录".into(),
                    ..Default::default()
                },
                0,
            );
        }

        let mut total_logical = 0u64;
        let mut total_disk = 0u64;
        let mut total_files = 0u64;
        let mut any_compressed = root_exists && is_ntfs_compressed(&root);
        let mut max_latest_mtime = 0.0f64;
        let mut reclaimable_sum = 0u64;
        let mut children = Vec::new();

        if root_exists {
            let specs = adapter.core_subdirs_for(&root);
            let (totals, main_children, main_reclaim) =
                self.scan_root_tree(adapter.tool_id(), &root, &specs, "");
            total_logical += totals.logical_bytes;
            total_disk += totals.disk_bytes;
            total_files += totals.file_count;
            any_compressed |= totals.compressed;
            if totals.latest_mtime > max_latest_mtime {
                max_latest_mtime = totals.latest_mtime;
            }
            reclaimable_sum += main_reclaim;
            children.extend(main_children);
        }

        for es in existing_extras {
            let prefix = format!("extra:{}:", es.name);
            let (es_totals, mut es_children, es_reclaim) =
                self.scan_root_tree(adapter.tool_id(), &es.path, &es.subdirs, &prefix);
            total_logical += es_totals.logical_bytes;
            total_disk += es_totals.disk_bytes;
            total_files += es_totals.file_count;
            any_compressed |= es_totals.compressed;
            if es_totals.latest_mtime > max_latest_mtime {
                max_latest_mtime = es_totals.latest_mtime;
            }
            reclaimable_sum += es_reclaim;

            let (es_warnings, es_tier) = evaluate_bloat_warnings(
                adapter.tool_id(),
                &es.name,
                &es.path,
                &es.path,
                &es_totals,
                &es.cleanup_tier,
            );
            es_children.sort_by(|a, b| b.disk_bytes.cmp(&a.disk_bytes));
            children.push(AssetNode {
                id: format!("subdir:{}:extra:{}", adapter.tool_id(), es.name),
                tool_id: adapter.tool_id().into(),
                name: es.name,
                path: es.path.to_string_lossy().into_owned(),
                node_type: "subdir".into(),
                exists: true,
                logical_bytes: es_totals.logical_bytes,
                disk_bytes: es_totals.disk_bytes,
                ntfs_compressed: es_totals.compressed || is_ntfs_compressed(&es.path),
                file_count: es_totals.file_count,
                recommended_strategies: es.recommended_strategies,
                children: es_children,
                notes: es.description,
                cleanup_tier: es_tier,
                clear_children_only: es.clear_children_only,
                bloat_warnings: es_warnings,
                latest_mtime: es_totals.latest_mtime,
                ..Default::default()
            });
        }

        children.sort_by(|a, b| b.disk_bytes.cmp(&a.disk_bytes));
        let tool_node = AssetNode {
            id: format!("tool:{}", adapter.tool_id()),
            tool_id: adapter.tool_id().into(),
            name: adapter.display_name().into(),
            path: root.to_string_lossy().into_owned(),
            node_type: "tool".into(),
            exists: true,
            logical_bytes: total_logical,
            disk_bytes: total_disk,
            ntfs_compressed: any_compressed,
            file_count: total_files,
            recommended_strategies: vec!["ntfs_compress".into(), "relocate_junction".into()],
            children,
            latest_mtime: max_latest_mtime,
            ..Default::default()
        };
        (tool_node, reclaimable_sum)
    }

    fn build_candidate_nodes(
        &self,
        tool_id: &str,
        mut candidates: Vec<(u64, PathBuf)>,
        limit: Option<usize>,
    ) -> (Vec<AssetNode>, u64) {
        candidates.sort_by(|a, b| b.0.cmp(&a.0));
        if let Some(lim) = limit {
            candidates.truncate(lim);
        }
        let mut nodes = Vec::with_capacity(candidates.len());
        let mut reclaim_sum = 0u64;
        for (_sz, path) in candidates {
            let (node, reclaim) = self.build_file_node(tool_id, &path);
            reclaim_sum += reclaim;
            nodes.push(node);
        }
        (nodes, reclaim_sum)
    }

    fn build_file_node(&self, tool_id: &str, fpath: &Path) -> (AssetNode, u64) {
        let info = get_file_size_info(fpath);
        let sqlite_flag = is_sqlite_file(fpath);
        let mut health: Option<SqliteHealth> = None;
        let mut reclaim = 0u64;
        let mut strategies = vec!["ntfs_compress".into()];
        let mut warnings = Vec::new();

        if sqlite_flag {
            let h = diagnose_sqlite(fpath);
            if h.error.is_none() {
                if h.reclaimable_bytes > 0 {
                    reclaim = h.reclaimable_bytes;
                    strategies = vec!["sqlite_vacuum".into(), "ntfs_compress".into()];
                }
                if !h.diagnosis_summary.is_empty() {
                    warnings.push(h.diagnosis_summary.clone());
                }
            }
            health = Some(h);
        }

        let fname = fpath
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let path_str = fpath.to_string_lossy().into_owned();
        let hash_val: u64 = path_str
            .bytes()
            .fold(1469598103934665603u64, |acc, b| acc.wrapping_mul(1099511628211) ^ b as u64);

        let file_mtime = fs::metadata(fpath)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);

        let node = AssetNode {
            id: format!("file:{tool_id}:{fname}:{}", hash_val % 1_000_000),
            tool_id: tool_id.into(),
            name: fname,
            path: path_str,
            node_type: "file".into(),
            exists: true,
            logical_bytes: info.logical_bytes,
            disk_bytes: info.disk_bytes,
            ntfs_compressed: info.ntfs_compressed,
            file_count: 1,
            is_sqlite: sqlite_flag,
            sqlite_health: health,
            recommended_strategies: strategies,
            bloat_warnings: warnings,
            latest_mtime: file_mtime,
            ..Default::default()
        };
        (node, reclaim)
    }
}
