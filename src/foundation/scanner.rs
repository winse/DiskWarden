use crate::foundation::platform_fs::{
    estimate_cluster_waste, get_file_size_info, is_ntfs_compressed, is_reparse_point,
};
use crate::platform_fs::WOF_WALK_PROBE_MIN_BYTES;
use crate::foundation::types::{RetainRuleSpec, WorkspaceArtifactRuleSpec};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// 目录树聚合统计结果（含深层 latest_mtime 与 NTFS 簇膨胀估算）
#[derive(Debug, Clone, Copy, Default)]
pub struct TreeAggregate {
    pub logical_bytes: u64,
    pub disk_bytes: u64,
    pub cluster_waste_bytes: u64,
    pub file_count: u64,
    pub deep_latest_mtime: f64,
    pub ntfs_compressed: bool,
}

impl TreeAggregate {
    pub fn merge(&mut self, other: TreeAggregate) {
        self.logical_bytes += other.logical_bytes;
        self.disk_bytes += other.disk_bytes;
        self.cluster_waste_bytes += other.cluster_waste_bytes;
        self.file_count += other.file_count;
        if other.deep_latest_mtime > self.deep_latest_mtime {
            self.deep_latest_mtime = other.deep_latest_mtime;
        }
        self.ntfs_compressed |= other.ntfs_compressed;
    }
}

/// 获取当前 Unix 时间戳（秒）
pub fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// 计算单文件/目录自身的 mtime（Unix 秒）
pub fn shallow_mtime(path: &Path) -> f64 {
    fs::symlink_metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// 零文件级堆分配的极速目录树聚合遍历（Windows 下复用 FindNextFileW 缓存的 Metadata，
/// 仅对子目录分配 PathBuf，对普通文件实现 0 堆分配、0 额外 syscall，轻松应对千万小文件目录）。
fn walk_tree_stats_fast(root: &Path) -> TreeAggregate {
    let mut agg = TreeAggregate {
        deep_latest_mtime: shallow_mtime(root),
        ntfs_compressed: is_ntfs_compressed(root),
        ..Default::default()
    };
    let mut stack = vec![root.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(rd) = fs::read_dir(&current) else {
            continue;
        };
        for entry_res in rd {
            let Ok(entry) = entry_res else {
                continue;
            };
            #[cfg(windows)]
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            #[cfg(not(windows))]
            let meta = match fs::symlink_metadata(entry.path()) {
                Ok(m) => m,
                Err(_) => continue,
            };

            #[cfg(windows)]
            let (is_reparse, compressed) = {
                use std::os::windows::fs::MetadataExt;
                let attrs = meta.file_attributes();
                ((attrs & 0x0400) != 0, (attrs & 0x0800) != 0)
            };
            #[cfg(not(windows))]
            let (is_reparse, compressed) = (meta.file_type().is_symlink(), false);

            if is_reparse {
                continue;
            }
            if let Ok(mt) = meta.modified().and_then(|t| {
                t.duration_since(UNIX_EPOCH)
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::Other, "epoch"))
            }) {
                let s = mt.as_secs_f64();
                if s > agg.deep_latest_mtime {
                    agg.deep_latest_mtime = s;
                }
            }
            if meta.is_dir() {
                stack.push(entry.path());
                continue;
            }
            let size = meta.len();
            let (disk, eff_compressed) = if compressed || size >= WOF_WALK_PROBE_MIN_BYTES {
                let info = get_file_size_info(&entry.path());
                (info.disk_bytes, compressed || info.ntfs_compressed)
            } else {
                (size, false)
            };
            agg.logical_bytes += size;
            agg.disk_bytes += disk;
            agg.cluster_waste_bytes += estimate_cluster_waste(size, disk, eff_compressed);
            agg.file_count += 1;
            agg.ntfs_compressed |= eff_compressed;
        }
    }
    agg
}

/// 并行聚合目录子树体积、文件数、簇膨胀与深层最新 mtime（安全跳过 Junction，零文件堆分配）
pub fn scan_tree_aggregate(root: &Path) -> TreeAggregate {
    if !root.exists() || is_reparse_point(root) {
        return TreeAggregate::default();
    }
    if root.is_file() {
        let info = get_file_size_info(root);
        let cw = estimate_cluster_waste(info.logical_bytes, info.disk_bytes, info.ntfs_compressed);
        return TreeAggregate {
            logical_bytes: info.logical_bytes,
            disk_bytes: info.disk_bytes,
            cluster_waste_bytes: cw,
            file_count: 1,
            deep_latest_mtime: shallow_mtime(root),
            ntfs_compressed: info.ntfs_compressed,
        };
    }

    let mut base = TreeAggregate {
        deep_latest_mtime: shallow_mtime(root),
        ntfs_compressed: is_ntfs_compressed(root),
        ..Default::default()
    };
    let mut subdirs = Vec::new();
    if let Ok(rd) = fs::read_dir(root) {
        for entry in rd.flatten() {
            #[cfg(windows)]
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            #[cfg(not(windows))]
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            #[cfg(windows)]
            let (is_reparse, compressed) = {
                use std::os::windows::fs::MetadataExt;
                let attrs = meta.file_attributes();
                ((attrs & 0x0400) != 0, (attrs & 0x0800) != 0)
            };
            #[cfg(not(windows))]
            let (is_reparse, compressed) = (meta.file_type().is_symlink(), false);

            if is_reparse {
                continue;
            }
            if let Ok(mt) = meta.modified() {
                if let Ok(d) = mt.duration_since(UNIX_EPOCH) {
                    let s = d.as_secs_f64();
                    if s > base.deep_latest_mtime {
                        base.deep_latest_mtime = s;
                    }
                }
            }
            if meta.is_dir() {
                subdirs.push(entry.path());
            } else {
                let size = meta.len();
                let (disk, eff_compressed) = if compressed || size >= WOF_WALK_PROBE_MIN_BYTES {
                    let info = get_file_size_info(&entry.path());
                    (info.disk_bytes, compressed || info.ntfs_compressed)
                } else {
                    (size, false)
                };
                base.logical_bytes += size;
                base.disk_bytes += disk;
                base.cluster_waste_bytes += estimate_cluster_waste(size, disk, eff_compressed);
                base.file_count += 1;
                base.ntfs_compressed |= eff_compressed;
            }
        }
    }

    let sub_aggs: Vec<TreeAggregate> = subdirs
        .par_iter()
        .map(|sd| walk_tree_stats_fast(sd))
        .collect();

    for sub in sub_aggs {
        base.merge(sub);
    }
    base
}

/// 将一组 glob 字符串编译为忽略大小写的单 DFA `GlobSet`
pub fn compile_globset(globs: &[String]) -> Option<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    let mut added = 0usize;
    for g in globs {
        let trimmed = g.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(glob) = GlobBuilder::new(trimmed).case_insensitive(true).build() {
            builder.add(glob);
            added += 1;
        }
    }
    if added == 0 {
        return None;
    }
    builder.build().ok()
}

/// 扫描单个目录下直接命中给定 GlobSet 的条目，并行统计每一项的 TreeAggregate
#[derive(Debug, Clone)]
pub struct MatchedEntryStat {
    pub path: PathBuf,
    pub name: String,
    pub is_dir: bool,
    pub agg: TreeAggregate,
}

pub fn scan_glob_pattern_batch(root: &Path, globs: &[String]) -> Vec<MatchedEntryStat> {
    if !root.is_dir() {
        return Vec::new();
    }
    let Some(gs) = compile_globset(globs) else {
        return Vec::new();
    };
    let Ok(rd) = fs::read_dir(root) else {
        return Vec::new();
    };
    let candidates: Vec<(PathBuf, String, bool)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if is_reparse_point(&p) {
                return None;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            if gs.is_match(&name) {
                let is_dir = p.is_dir();
                Some((p, name, is_dir))
            } else {
                None
            }
        })
        .collect();

    let mut out: Vec<MatchedEntryStat> = candidates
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
    out.sort_by(|a, b| b.agg.disk_bytes.cmp(&a.agg.disk_bytes));
    out
}

/// 扫描多轮实验沙盒分桶（支持 depth=1 直接子目录，或 depth=2 如 H:\run\dl11\<bucket> 当一级子目录含多个子任务时）
#[derive(Debug, Clone)]
pub struct BucketScanItem {
    pub bucket_path: PathBuf,
    pub display_name: String,
    pub agg: TreeAggregate,
}

pub fn scan_shallow_buckets(
    root: &Path,
    bucket_depth: usize,
    entry_glob: Option<&str>,
) -> Vec<BucketScanItem> {
    if !root.is_dir() {
        return Vec::new();
    }
    let matcher = entry_glob.and_then(|g| compile_globset(&[g.to_string()]));
    let Ok(rd) = fs::read_dir(root) else {
        return Vec::new();
    };

    let mut level1: Vec<(PathBuf, String)> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() || is_reparse_point(&p) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(".diskwarden") || name.eq_ignore_ascii_case("$RECYCLE.BIN") {
            continue;
        }
        if let Some(m) = &matcher {
            if !m.is_match(&name) {
                continue;
            }
        }
        level1.push((p, name));
    }

    let mut target_buckets: Vec<(PathBuf, String)> = Vec::new();
    if bucket_depth <= 1 {
        target_buckets = level1;
    } else {
        for (p1, name1) in level1 {
            // 如果一级目录本身就是独立工程/git 仓库或含 .diskwarden.toml/.diskwardenkeep，直接作为一个桶
            let is_self_project = p1.join(".git").exists()
                || p1.join(".diskwarden.toml").exists()
                || p1.join(".diskwardenkeep").exists();
            if is_self_project {
                target_buckets.push((p1, name1));
                continue;
            }
            let sub_dirs: Vec<(PathBuf, String)> = fs::read_dir(&p1)
                .ok()
                .map(|it| {
                    it.flatten()
                        .filter_map(|e| {
                            let sp = e.path();
                            if sp.is_dir() && !is_reparse_point(&sp) {
                                let sn = e.file_name().to_string_lossy().into_owned();
                                if !sn.starts_with('.') {
                                    return Some((sp, format!("{name1}\\{sn}")));
                                }
                            }
                            None
                        })
                        .collect()
                })
                .unwrap_or_default();

            if sub_dirs.len() >= 2 {
                target_buckets.extend(sub_dirs);
            } else {
                target_buckets.push((p1, name1));
            }
        }
    }

    let mut items: Vec<BucketScanItem> = target_buckets
        .into_par_iter()
        .map(|(bucket_path, display_name)| {
            let agg = scan_tree_aggregate(&bucket_path);
            BucketScanItem {
                bucket_path,
                display_name,
                agg,
            }
        })
        .collect();
    items.sort_by(|a, b| b.agg.disk_bytes.cmp(&a.agg.disk_bytes));
    items
}

/// 工程工作区剪枝扫描：高效定位 retain_rules（如 .dart_tool/flutter_build）与 artifact_rules（如 target/node_modules/.dart_tool 日志）
#[derive(Debug, Clone)]
pub struct DiscoveredRetainTarget {
    pub rule: RetainRuleSpec,
    pub target_dir: PathBuf,
    pub project_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct DiscoveredArtifactTarget {
    pub rule: WorkspaceArtifactRuleSpec,
    pub target_path: PathBuf,
    pub project_dir: PathBuf,
    pub project_latest_mtime: f64,
}

/// 递归扫描工程根（带深度上限与大目录自动剪枝，绝不钻入 .git/node_modules/target/.venv/flutter_build 内部）
pub fn discover_workspace_targets(
    roots: &[PathBuf],
    retain_rules: &[RetainRuleSpec],
    artifact_rules: &[WorkspaceArtifactRuleSpec],
    max_depth: usize,
) -> (Vec<DiscoveredRetainTarget>, Vec<DiscoveredArtifactTarget>) {
    let active_retain: Vec<&RetainRuleSpec> = retain_rules.iter().filter(|r| r.enabled).collect();
    let active_artifacts: Vec<&WorkspaceArtifactRuleSpec> =
        artifact_rules.iter().filter(|r| r.enabled).collect();

    let mut retain_hits = Vec::new();
    let mut artifact_hits = Vec::new();

    const PRUNE_DIR_NAMES: &[&str] = &[
        ".git",
        "node_modules",
        "target",
        ".venv",
        "venv",
        "__pycache__",
        ".gradle",
        "build",
        "Pods",
        "dist",
        "out",
        "vendor",
        ".pub-cache",
        ".idea",
        ".vs",
        ".vscode",
        ".next",
        ".nuxt",
        ".diskwarden-trash",
    ];

    for root in roots {
        if !root.is_dir() {
            continue;
        }
        let mut stack: Vec<(PathBuf, usize)> = vec![(root.clone(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            if depth > max_depth || is_reparse_point(&dir) {
                continue;
            }

            // 1. 检查当前目录是否命中 retain_rules（例如 <dir>/.dart_tool/flutter_build）
            for rr in &active_retain {
                let candidate = dir.join(rr.target_rel_suffix.replace('/', std::path::MAIN_SEPARATOR_STR));
                if candidate.is_dir() && !is_reparse_point(&candidate) {
                    retain_hits.push(DiscoveredRetainTarget {
                        rule: (*rr).clone(),
                        target_dir: candidate,
                        project_dir: dir.clone(),
                    });
                }
            }

            // 2. 检查当前目录是否命中 workspace_artifact_rules
            for ar in &active_artifacts {
                let marker_ok = ar.marker_files.is_empty()
                    || ar.marker_files.iter().any(|m| dir.join(m).exists());
                if !marker_ok {
                    continue;
                }
                match ar.kind.as_str() {
                    "rel_path" | "kondo_build_dir" => {
                        if let Some(rel) = &ar.rel_path {
                            let cand = dir.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
                            if cand.exists() && !is_reparse_point(&cand) {
                                let proj_mtime = estimate_project_source_mtime(&dir);
                                artifact_hits.push(DiscoveredArtifactTarget {
                                    rule: (*ar).clone(),
                                    target_path: cand,
                                    project_dir: dir.clone(),
                                    project_latest_mtime: proj_mtime,
                                });
                            }
                        }
                    }
                    "subdir_pattern" => {
                        if let Some(parent_rel) = &ar.parent_dir {
                            let parent = dir.join(parent_rel.replace('/', std::path::MAIN_SEPARATOR_STR));
                            if parent.is_dir() && !is_reparse_point(&parent) {
                                if let Some(gs) = compile_globset(&ar.entry_globs) {
                                    if let Ok(rd) = fs::read_dir(&parent) {
                                        for e in rd.flatten() {
                                            let ep = e.path();
                                            if is_reparse_point(&ep) {
                                                continue;
                                            }
                                            let ename = e.file_name().to_string_lossy().into_owned();
                                            if gs.is_match(&ename) {
                                                let proj_mtime = estimate_project_source_mtime(&dir);
                                                artifact_hits.push(DiscoveredArtifactTarget {
                                                    rule: (*ar).clone(),
                                                    target_path: ep,
                                                    project_dir: dir.clone(),
                                                    project_latest_mtime: proj_mtime,
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }

            if depth == max_depth {
                continue;
            }

            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let p = entry.path();
                if !p.is_dir() || is_reparse_point(&p) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.')
                    || PRUNE_DIR_NAMES
                        .iter()
                        .any(|pr| name.eq_ignore_ascii_case(pr))
                {
                    continue;
                }
                stack.push((p, depth + 1));
            }
        }
    }

    (retain_hits, artifact_hits)
}

/// 快速估算工程源码最新修改时间（只看项目顶层及 src/lib 目录浅层 mtime，避免遍历百万构建文件）
pub fn estimate_project_source_mtime(project_dir: &Path) -> f64 {
    let mut latest = shallow_mtime(project_dir);
    let probe_dirs = [
        project_dir.to_path_buf(),
        project_dir.join("src"),
        project_dir.join("lib"),
        project_dir.join("app"),
        project_dir.join("packages"),
    ];
    for pd in probe_dirs {
        if !pd.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(&pd) else {
            continue;
        };
        for entry in rd.flatten().take(200) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if matches!(
                name.as_str(),
                "target" | "node_modules" | ".venv" | ".gradle" | "build" | ".dart_tool" | ".git"
            ) {
                continue;
            }
            let mt = shallow_mtime(&entry.path());
            if mt > latest {
                latest = mt;
            }
        }
    }
    latest
}

/// 判断目录名是否为 32 位十六进制构建哈希（如 Flutter flutter_build 下的 8f1df863...）
pub fn is_32_hex_hash(name: &str) -> bool {
    name.len() == 32 && name.bytes().all(|b| b.is_ascii_hexdigit())
}
