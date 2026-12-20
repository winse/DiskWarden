use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::PathBuf;

pub fn default_data_dir() -> PathBuf {
    if let Ok(env_dir) = env::var("AGENTVAULT_DATA_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if cfg!(windows) {
        if let Ok(local) = env::var("LOCALAPPDATA") {
            return PathBuf::from(local).join("AgentVault");
        }
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".agentvault")
}

#[derive(Debug, Clone)]
pub struct AgentVaultConfig {
    pub data_dir: PathBuf,
    pub quarantine_dir: Option<PathBuf>,
    pub tool_path_overrides: HashMap<String, PathBuf>,
    pub extra_root_overrides: HashMap<String, Vec<PathBuf>>,
    pub large_file_threshold_bytes: u64,
    pub max_large_files_per_subdir: usize,
    pub vacuum_free_space_multiplier: f64,
}

impl Default for AgentVaultConfig {
    fn default() -> Self {
        let data_dir = default_data_dir();
        let _ = fs::create_dir_all(&data_dir);
        let quarantine_dir = env::var("AGENTVAULT_QUARANTINE_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        Self {
            data_dir,
            quarantine_dir,
            tool_path_overrides: HashMap::new(),
            extra_root_overrides: HashMap::new(),
            large_file_threshold_bytes: 10 * 1024 * 1024,
            max_large_files_per_subdir: 20,
            vacuum_free_space_multiplier: 1.2,
        }
    }
}

impl AgentVaultConfig {
    pub fn ensure_data_dir(&self) {
        let _ = fs::create_dir_all(&self.data_dir);
    }

    pub fn resolved_quarantine_dir(&self) -> PathBuf {
        self.quarantine_dir
            .clone()
            .unwrap_or_else(|| self.data_dir.join("quarantine"))
    }

    pub fn archive_db_path(&self) -> PathBuf {
        self.data_dir.join("archive.db")
    }

    pub fn history_db_path(&self) -> PathBuf {
        self.data_dir.join("operations.db")
    }

    pub fn scan_snapshot_path(&self) -> PathBuf {
        self.data_dir.join("scan_snapshot.json")
    }

    pub fn get_override(&self, tool_id: &str) -> Option<&PathBuf> {
        self.tool_path_overrides.get(&tool_id.to_lowercase())
    }

    pub fn get_extra_overrides(&self, tool_id: &str) -> Option<&Vec<PathBuf>> {
        self.extra_root_overrides.get(&tool_id.to_lowercase())
    }
}
