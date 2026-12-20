pub mod antigravity;
pub mod claude_code;
pub mod codex;
pub mod cursor;
pub mod extensible;
pub mod opencode;
pub mod workbuddy;

use crate::config::AgentVaultConfig;
use crate::models::SessionRecord;
use chrono::{DateTime, TimeZone, Utc};
use serde_json::Value;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct SubdirSpec {
    pub name: String,
    pub rel_path: String,
    pub description: String,
    pub recommended_strategies: Vec<String>,
    pub cleanup_tier: String, // "" | "safe" | "review"
    pub clear_children_only: bool,
}

impl SubdirSpec {
    pub fn new(
        name: &str,
        rel_path: &str,
        description: &str,
        strategies: &[&str],
        cleanup_tier: &str,
        clear_children_only: bool,
    ) -> Self {
        Self {
            name: name.to_string(),
            rel_path: rel_path.to_string(),
            description: description.to_string(),
            recommended_strategies: strategies.iter().map(|s| s.to_string()).collect(),
            cleanup_tier: cleanup_tier.to_string(),
            clear_children_only,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExtraRootSpec {
    pub name: String,
    pub path: PathBuf,
    pub description: String,
    pub recommended_strategies: Vec<String>,
    pub cleanup_tier: String,
    pub clear_children_only: bool,
    pub subdirs: Vec<SubdirSpec>,
}

pub trait ToolAdapter: Send + Sync {
    fn tool_id(&self) -> &'static str;
    fn display_name(&self) -> &'static str;
    fn process_names(&self) -> &'static [&'static str];
    fn enabled_by_default(&self) -> bool {
        true
    }
    fn default_root_path(&self) -> PathBuf;
    fn core_subdirs(&self) -> Vec<SubdirSpec>;
    fn core_subdirs_for(&self, _root: &Path) -> Vec<SubdirSpec> {
        self.core_subdirs()
    }
    fn default_extra_roots(&self) -> Vec<ExtraRootSpec> {
        Vec::new()
    }
    fn resolve_root_path(&self, config: &AgentVaultConfig) -> PathBuf {
        if let Some(p) = config.get_override(self.tool_id()) {
            return p.clone();
        }
        self.default_root_path()
    }
    fn resolve_extra_roots(&self, config: &AgentVaultConfig) -> Vec<ExtraRootSpec> {
        if let Some(paths) = config.get_extra_overrides(self.tool_id()) {
            return paths
                .iter()
                .map(|p| ExtraRootSpec {
                    name: p
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "extra".into()),
                    path: p.clone(),
                    description: "自定义附加目录".into(),
                    recommended_strategies: vec!["ntfs_compress".into()],
                    cleanup_tier: String::new(),
                    clear_children_only: false,
                    subdirs: Vec::new(),
                })
                .collect();
        }
        if config.get_override(self.tool_id()).is_some() {
            return Vec::new();
        }
        self.default_extra_roots()
    }
    fn discover_conversation_sources(&self, _root: &Path) -> Vec<PathBuf> {
        Vec::new()
    }
    fn parse_source_file(&self, _source_path: &Path, _root: &Path) -> Vec<SessionRecord> {
        Vec::new()
    }
}

pub fn home_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("."))
}

pub fn appdata_roaming() -> PathBuf {
    if cfg!(windows) {
        if let Ok(v) = env::var("APPDATA") {
            return PathBuf::from(v);
        }
        return home_dir().join("AppData").join("Roaming");
    }
    home_dir().join(".config")
}

pub fn appdata_local() -> PathBuf {
    if cfg!(windows) {
        if let Ok(v) = env::var("LOCALAPPDATA") {
            return PathBuf::from(v);
        }
        return home_dir().join("AppData").join("Local");
    }
    home_dir().join(".local").join("share")
}

pub fn local_share() -> PathBuf {
    if cfg!(windows) {
        return home_dir().join(".local").join("share");
    }
    env::var("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home_dir().join(".local").join("share"))
}

pub fn iso_from_mtime(path: &Path) -> String {
    if let Ok(meta) = fs::metadata(path) {
        if let Ok(mod_t) = meta.modified() {
            let dt: DateTime<Utc> = mod_t.into();
            return dt.to_rfc3339();
        }
    }
    Utc::now().to_rfc3339()
}

pub fn normalize_timestamp(val: Option<&Value>, fallback: &str) -> String {
    let Some(v) = val else {
        return fallback.to_string();
    };
    if let Some(n) = v.as_f64() {
        let secs = if n > 1e12 { n / 1000.0 } else { n };
        let whole = secs.floor() as i64;
        let nanos = ((secs - whole as f64).clamp(0.0, 0.999) * 1e9) as u32;
        if let Some(dt) = Utc.timestamp_opt(whole, nanos).single() {
            return dt.to_rfc3339();
        }
    }
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    fallback.to_string()
}

pub fn normalize_i64_timestamp(val: Option<i64>, fallback: &str) -> String {
    let Some(n) = val else {
        return fallback.to_string();
    };
    let (secs, nanos) = if n > 1_000_000_000_000 {
        (n / 1000, ((n % 1000).max(0) as u32) * 1_000_000)
    } else {
        (n, 0)
    };
    Utc.timestamp_opt(secs, nanos)
        .single()
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| fallback.to_string())
}

pub fn collect_files_with_suffixes(root: &Path, suffixes: &[&str]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !root.is_dir() {
        return out;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                let low = name.to_ascii_lowercase();
                if suffixes.iter().any(|s| low.ends_with(s)) {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out
}

pub fn all_adapters(include_optional: bool) -> Vec<Box<dyn ToolAdapter>> {
    let mut list: Vec<Box<dyn ToolAdapter>> = vec![
        Box::new(codex::CodexAdapter),
        Box::new(cursor::CursorAdapter),
        Box::new(antigravity::AntigravityAdapter),
        Box::new(opencode::OpenCodeAdapter),
        Box::new(workbuddy::WorkBuddyAdapter),
        Box::new(claude_code::ClaudeCodeAdapter),
    ];
    if include_optional {
        list.push(Box::new(extensible::WindsurfAdapter));
        list.push(Box::new(extensible::ClineAdapter));
    }
    list
}

pub fn get_adapter(tool_id: &str) -> Option<Box<dyn ToolAdapter>> {
    let target = tool_id.to_lowercase();
    all_adapters(true)
        .into_iter()
        .find(|a| a.tool_id() == target)
}
