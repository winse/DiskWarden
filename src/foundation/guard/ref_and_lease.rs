use crate::foundation::platform_fs::{
    is_path_same_or_descendant, is_reparse_point, normalize_path_key,
};
use crate::foundation::scanner::compile_globset;
use crate::foundation::types::SandboxLease;
use chrono::{DateTime, Utc};
use globset::GlobSet;
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const KEEP_MARKER_FILE: &str = ".diskwardenkeep";
pub const LEASE_FILE: &str = ".diskwarden.toml";

/// 检查目录（或其直接子级/祖先链内）是否存在 `.diskwardenkeep` 永久保护哨兵文件
pub fn find_keep_marker(target: &Path) -> Option<PathBuf> {
    let direct = target.join(KEEP_MARKER_FILE);
    if direct.exists() {
        return Some(direct);
    }
    // 向上检查 2 层祖先（避免父工作区挂了 .diskwardenkeep 时误删其子目录）
    let mut cur = target.parent();
    for _ in 0..2 {
        let Some(p) = cur else {
            break;
        };
        let marker = p.join(KEEP_MARKER_FILE);
        if marker.exists() {
            return Some(marker);
        }
        cur = p.parent();
    }
    None
}

#[derive(Debug, Clone)]
pub enum LeaseStatus {
    None,
    Active {
        lease: SandboxLease,
        remaining_hours: f64,
        file_path: PathBuf,
    },
    Expired {
        lease: SandboxLease,
        overdue_hours: f64,
        file_path: PathBuf,
    },
}

/// 读取并评估目录下的 `.diskwarden.toml` AI 沙盒租约
pub fn inspect_sandbox_lease(target: &Path) -> LeaseStatus {
    let lease_path = target.join(LEASE_FILE);
    if !lease_path.is_file() {
        return LeaseStatus::None;
    }
    let Ok(raw) = fs::read_to_string(&lease_path) else {
        return LeaseStatus::None;
    };
    let Ok(lease) = toml::from_str::<SandboxLease>(&raw) else {
        return LeaseStatus::None;
    };
    let Ok(exp) = DateTime::parse_from_rfc3339(lease.expires_at.trim()) else {
        // 无法解析过期时间的租约按保守原则视作未到期保护
        return LeaseStatus::Active {
            lease,
            remaining_hours: 999.0,
            file_path: lease_path,
        };
    };
    let now = Utc::now();
    let delta_secs = (exp.with_timezone(&Utc) - now).num_seconds();
    if delta_secs > 0 {
        LeaseStatus::Active {
            lease,
            remaining_hours: delta_secs as f64 / 3600.0,
            file_path: lease_path,
        }
    } else {
        LeaseStatus::Expired {
            lease,
            overdue_hours: (-delta_secs) as f64 / 3600.0,
            file_path: lease_path,
        }
    }
}

/// 在沙盒目录写入 `.diskwarden.toml` 租约文件（供 MCP `register_scratch_lease` 与 CLI `lease` 调用）
pub fn write_sandbox_lease(dir: &Path, lease: &SandboxLease) -> std::io::Result<PathBuf> {
    crate::foundation::executor::fast_purge::keep_plan::strict_globs(&lease.keep_globs)
        .map_err(|e|std::io::Error::new(std::io::ErrorKind::InvalidInput,e))?;
    fs::create_dir_all(dir)?;
    let lease_path = dir.join(LEASE_FILE);
    let body = toml::to_string_pretty(lease)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    fs::write(&lease_path, body)?;
    Ok(lease_path)
}

/// 永久保护白名单检查器（匹配路径、目录名以及目录顶层直属文件如 *-plan.md）
#[derive(Debug, Clone, Default)]
pub struct WhitelistGuard {
    globset: Option<GlobSet>,
}

#[cfg(test)]
mod tests {
    use super::WhitelistGuard;
    use std::fs;

    #[test]
    fn protected_glob_matches_nested_descendant() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested = dir.path().join("dist").join("model.safetensors");
        fs::create_dir_all(nested.parent().unwrap()).expect("mkdir");
        fs::write(&nested, b"protected").expect("write");
        let guard = WhitelistGuard::new(&["*.safetensors".into()]);
        assert!(guard.match_tree(dir.path()).is_some());
    }
}

impl WhitelistGuard {
    pub fn new(globs: &[String]) -> Self {
        Self {
            globset: compile_globset(globs),
        }
    }

    pub fn match_target(&self, target: &Path) -> Option<String> {
        let gs = self.globset.as_ref()?;
        let full = target.to_string_lossy();
        if gs.is_match(full.as_ref()) {
            return Some(format!("路径命中永久保护白名单: {}", target.display()));
        }
        if let Some(name) = target.file_name().and_then(|n| n.to_str()) {
            if gs.is_match(name) {
                return Some(format!("名称命中永久保护白名单: {name}"));
            }
        }
        // 检查目录顶层直属文件是否包含孤本交付物（如 *-plan.md）
        if target.is_dir() && !is_reparse_point(target) {
            if let Ok(rd) = fs::read_dir(target) {
                for entry in rd.flatten().take(120) {
                    let ename = entry.file_name().to_string_lossy().into_owned();
                    if ename.eq_ignore_ascii_case(KEEP_MARKER_FILE)
                        || ename.eq_ignore_ascii_case(LEASE_FILE)
                    {
                        continue;
                    }
                    if gs.is_match(&ename) {
                        return Some(format!("目录内含白名单保护文件: {ename}"));
                    }
                }
            }
        }
        None
    }

    /// Recursively inspect a destructive target. A protected child must block
    /// the whole operation because fast purge and staging can otherwise move
    /// or remove its parent in one filesystem operation.
    pub fn match_tree(&self, target: &Path) -> Option<String> {
        if self.globset.is_none() {
            return None;
        }
        let mut stack = vec![target.to_path_buf()];
        while let Some(path) = stack.pop() {
            let control_file = path.file_name().is_some_and(|n| {
                n.to_string_lossy().eq_ignore_ascii_case(KEEP_MARKER_FILE)
                    || n.to_string_lossy().eq_ignore_ascii_case(LEASE_FILE)
            });
            if !control_file {
                if let Some(reason) = self.match_target(&path) {
                    return Some(reason);
                }
            }
            if !path.is_dir() || is_reparse_point(&path) {
                continue;
            }
            let Ok(entries) = fs::read_dir(&path) else {
                return Some(format!("无法递归核验永久保护白名单: {}", path.display()));
            };
            for entry in entries {
                let Ok(entry) = entry else {
                    return Some(format!("无法递归核验永久保护白名单: {}", path.display()));
                };
                stack.push(entry.path());
            }
        }
        None
    }
}

/// 跨脚本硬编码引用图：发现活跃沙盒或保护区脚本对兄弟历史目录的硬编码引用（如 ocr899 / oms2348 / round21）
#[derive(Debug, Clone)]
pub struct CrossScriptReference {
    pub source_file: PathBuf,
    pub line_number: usize,
    pub snippet: String,
    pub referenced_bucket: String,
}

#[derive(Debug, Clone, Default)]
pub struct CrossRefIndex {
    /// target normalized path key -> references pointing to it from OTHER buckets
    refs_by_target: HashMap<String, Vec<CrossScriptReference>>,
}

const SCRIPT_EXTS: &[&str] = &[
    ".py", ".ps1", ".cmd", ".bat", ".sh", ".gradle", ".kts", ".json", ".toml", ".yaml", ".yml",
    ".md",
];

const MAX_SCRIPT_BYTES: u64 = 512 * 1024;

impl CrossRefIndex {
    /// 对给定的一批沙盒/保护目录构建跨目录脚本引用图：
    /// `active_roots`: 需要扫描其中脚本的活跃/保护源目录；
    /// `candidate_buckets`: 需要检查是否被其他目录引用的候选桶目录列表。
    pub fn build(active_roots: &[PathBuf], candidate_buckets: &[PathBuf]) -> Self {
        let mut bucket_tokens: Vec<(String, PathBuf, String, String)> = Vec::new();
        for b in candidate_buckets {
            let Some(name) = b.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            // 过滤过短或过于通用的目录名，减少误报
            if name.len() < 4 || matches!(name.to_ascii_lowercase().as_str(), "test" | "logs" | "temp" | "data" | "dist" | "build" | "docs") {
                continue;
            }
            let key = normalize_path_key(b);
            bucket_tokens.push((key, b.clone(), name.to_string(), name.to_ascii_lowercase()));
        }
        if bucket_tokens.is_empty() || active_roots.is_empty() {
            return Self::default();
        }

        let partial_maps: Vec<HashMap<String, Vec<CrossScriptReference>>> = active_roots
            .par_iter()
            .filter(|src_root| src_root.is_dir() && !is_reparse_point(src_root))
            .map(|src_root| {
                let mut local: HashMap<String, Vec<CrossScriptReference>> = HashMap::new();
                let script_files = collect_script_files(src_root, 2, 80);
                for sf in script_files {
                    let Ok(content) = fs::read_to_string(&sf) else {
                        continue;
                    };
                    let content_low = content.to_ascii_lowercase();
                    for (b_key, b_path, b_name, b_low) in &bucket_tokens {
                        // 忽略脚本自身位于目标桶内部的情况（杜绝自引用误报）
                        if is_path_same_or_descendant(&sf, b_path) {
                            continue;
                        }
                        if !content_low.contains(b_low.as_str()) {
                            continue;
                        }
                        for (idx, line) in content.lines().enumerate() {
                            let line_low = line.to_ascii_lowercase();
                            if contains_path_token(&line_low, b_low) {
                                let entry = local.entry(b_key.clone()).or_default();
                                if entry.len() < 3 {
                                    entry.push(CrossScriptReference {
                                        source_file: sf.clone(),
                                        line_number: idx + 1,
                                        snippet: line.trim().chars().take(140).collect(),
                                        referenced_bucket: b_name.clone(),
                                    });
                                }
                                break;
                            }
                        }
                    }
                }
                local
            })
            .collect();

        let mut refs_by_target: HashMap<String, Vec<CrossScriptReference>> = HashMap::new();
        for lm in partial_maps {
            for (k, v) in lm {
                let entry = refs_by_target.entry(k).or_default();
                for item in v {
                    if entry.len() < 5 {
                        entry.push(item);
                    }
                }
            }
        }

        Self { refs_by_target }
    }

    pub fn references_to(&self, bucket: &Path) -> &[CrossScriptReference] {
        let key = normalize_path_key(bucket);
        self.refs_by_target
            .get(&key)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

fn contains_path_token(line_low: &str, token_low: &str) -> bool {
    let bytes = line_low.as_bytes();
    let tlen = token_low.len();
    let mut start = 0usize;
    while let Some(pos) = line_low[start..].find(token_low) {
        let abs = start + pos;
        let left_ok = abs == 0
            || !bytes[abs - 1].is_ascii_alphanumeric() && bytes[abs - 1] != b'_';
        let right_idx = abs + tlen;
        let right_ok = right_idx >= bytes.len()
            || !bytes[right_idx].is_ascii_alphanumeric() && bytes[right_idx] != b'_';
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn collect_script_files(root: &Path, max_depth: usize, max_files: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > max_depth || out.len() >= max_files {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if out.len() >= max_files {
                break;
            }
            let p = entry.path();
            if is_reparse_point(&p) {
                continue;
            }
            if p.is_dir() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if matches!(
                    name.as_str(),
                    ".git" | "node_modules" | "target" | ".venv" | "venv" | "__pycache__" | "build"
                ) {
                    continue;
                }
                if depth < max_depth {
                    stack.push((p, depth + 1));
                }
            } else if let Ok(meta) = entry.metadata() {
                if meta.len() > MAX_SCRIPT_BYTES || meta.len() == 0 {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if SCRIPT_EXTS.iter().any(|ext| name.ends_with(ext)) {
                    out.push(p);
                }
            }
        }
    }
    out
}
