use crate::foundation::types::{GuardianConfig, RulesConfig};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::SystemTime;
use uuid::Uuid;

fn read_optional(path: &std::path::Path) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(raw) => Ok(Some(raw)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("读取 {} 失败: {e}", path.display())),
    }
}

// 保存失败须保留旧策略。后台只会看到完整的旧版或新版文件。
fn replace_config(path: &std::path::Path, body: &str) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("{}.tmp", Uuid::new_v4().simple()));
    let result = fs::write(&tmp, body).and_then(|_| {
        for _ in 0..3 {
            if fs::rename(&tmp, path).is_ok() {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        fs::rename(&tmp, path)
    });
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

pub fn default_data_dir() -> PathBuf {
    if let Ok(env_dir) = env::var("DISKWARDEN_DATA_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if cfg!(windows) {
        if let Ok(local) = env::var("LOCALAPPDATA") {
            return PathBuf::from(local).join("DiskWarden");
        }
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".diskwarden")
}

#[derive(Debug, Clone)]
pub struct DiskWardenConfig {
    pub data_dir: PathBuf,
    pub quarantine_dir: Option<PathBuf>,
    pub tool_path_overrides: HashMap<String, PathBuf>,
    pub extra_root_overrides: HashMap<String, Vec<PathBuf>>,
    pub large_file_threshold_bytes: u64,
    pub max_large_files_per_subdir: usize,
    pub vacuum_free_space_multiplier: f64,
}

impl Default for DiskWardenConfig {
    fn default() -> Self {
        Self::with_data_dir(default_data_dir())
    }
}

impl DiskWardenConfig {
    /// 用显式目录初始化，不创建默认用户数据目录。
    pub fn with_data_dir(data_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let quarantine_dir = env::var("DISKWARDEN_QUARANTINE_DIR")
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

    pub fn rules_path(&self) -> PathBuf {
        self.data_dir.join("rules.toml")
    }

    pub fn guardian_config_path(&self) -> PathBuf {
        self.data_dir.join("guardian.toml")
    }

    /// 读取持久化规则配置（不存在时回退内嵌官方规则库）
    pub fn load_rules(&self) -> RulesConfig {
        let p = self.rules_path();
        if p.is_file() {
            if let Ok(raw) = fs::read_to_string(&p) {
                if let Ok(cfg) = toml::from_str::<RulesConfig>(&raw) {
                    return cfg;
                }
            }
        }
        RulesConfig::builtin()
    }

    /// 严格读取持久化规则配置：文件不存在时回退内置默认规则；文件存在但解析失败时返回错误，防止覆盖用户手工编辑中的规则文件
    pub fn load_rules_strict(&self) -> Result<RulesConfig, String> {
        let p = self.rules_path();
        let Some(raw) = read_optional(&p)? else {
            return Ok(RulesConfig::builtin());
        };
        toml::from_str::<RulesConfig>(&raw)
            .map_err(|e| format!("解析规则文件 {} 失败（为防止覆盖已中止）: {e}", p.display()))
    }

    /// 查询 rules.toml 磁盘修改时间（供 GUI / 守护引擎检测外部 Agent 写入并热重载）
    pub fn rules_mtime(&self) -> Option<SystemTime> {
        fs::metadata(self.rules_path())
            .ok()
            .and_then(|m| m.modified().ok())
    }

    /// 原子持久化规则配置到 rules.toml（先写临时文件再替换，避免多 Agent 并发读写损坏）
    pub fn save_rules(&self, rules: &RulesConfig) -> std::io::Result<()> {
        self.save_rules_checked(rules, None)
    }

    /// 在排他锁和基线校验下保存规则，避免旧的 CLI/MCP 草稿覆盖并发写入。
    pub fn save_rules_checked(
        &self,
        rules: &RulesConfig,
        expected: Option<&RulesConfig>,
    ) -> std::io::Result<()> {
        self.ensure_data_dir();
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.rules_path().with_extension("lock"))?;
        lock.try_lock().map_err(|e| {
            std::io::Error::other(format!("其他实例正在保存规则，未覆盖：{e}"))
        })?;
        let disk = self.load_rules_strict().map_err(std::io::Error::other)?;
        let changed_since_snapshot = expected.is_some_and(|old| {
            serde_json::to_vec(old).ok() != serde_json::to_vec(&disk).ok()
        });
        if changed_since_snapshot {
            return Err(std::io::Error::other(
                "rules.toml 已在其他实例更改。请先重新加载，核对授权后再保存",
            ));
        }
        let body = toml::to_string_pretty(rules)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        replace_config(&self.rules_path(), &body)
    }

    /// 导出内置规则库到用户目录以便自定义编辑（若已存在且 force=false 则保留现有文件）
    pub fn export_builtin_rules(&self, force: bool) -> std::io::Result<PathBuf> {
        let p = self.rules_path();
        if !p.exists() || force {
            self.save_rules(&RulesConfig::builtin())?;
        }
        Ok(p)
    }

    /// 预览或导入已停用的旧环境示例。保留现有规则、未知配置字段和显式停用状态。
    pub fn import_legacy_examples(&self, apply: bool) -> Result<Vec<String>, String> {
        let p = self.rules_path();
        let previous = read_optional(&p)?;
        let mut merged = match &previous {
            Some(raw) => raw.parse::<toml::Table>()
                .map_err(|e| format!("解析 {} 失败，已保留原文件: {e}", p.display()))?,
            None => toml::Table::try_from(RulesConfig::builtin()).map_err(|e| e.to_string())?,
        };
        let examples: toml::Table = toml::from_str(include_str!("../rules/examples/legacy_sandboxes.toml"))
            .map_err(|e| e.to_string())?;
        let mut added = Vec::new();
        for (category, entries) in examples {
            for entry in entries.as_array().ok_or("示例应为规则数组")? {
                let id = entry.get("id").and_then(toml::Value::as_str).ok_or("示例缺少 ID")?;
                if entry.get("enabled").and_then(toml::Value::as_bool) != Some(false) {
                    return Err(format!("示例 {id} 必须默认停用"));
                }
                if merged.values().filter_map(toml::Value::as_array).flatten().any(|r| {
                    r.get("id").and_then(toml::Value::as_str).is_some_and(|old| old.eq_ignore_ascii_case(id))
                }) {
                    continue;
                }
                merged.entry(category.clone()).or_insert_with(|| toml::Value::Array(Vec::new()))
                    .as_array_mut().ok_or("规则分类应为数组")?.push(entry.clone());
                added.push(id.to_string());
            }
        }
        let body = toml::to_string_pretty(&merged).map_err(|e| e.to_string())?;
        toml::from_str::<RulesConfig>(&body).map_err(|e| format!("规则校验失败，已保留原文件: {e}"))?;
        if apply && !added.is_empty() {
            self.ensure_data_dir();
            if previous != read_optional(&p)? {
                return Err("导入期间规则已改变，请重新预览".into());
            }
            replace_config(&p, &body).map_err(|e| e.to_string())?;
        }
        Ok(added)
    }

    /// 读取应用内守护策略配置
    pub fn load_guardian_config(&self) -> GuardianConfig {
        self.load_guardian_config_strict().unwrap_or_default()
    }

    pub fn load_guardian_config_strict(&self) -> Result<GuardianConfig, String> {
        let p = self.guardian_config_path();
        let Some(raw) = read_optional(&p)? else {
            return Ok(GuardianConfig::default());
        };
        toml::from_str(&raw)
            .map_err(|e| format!("解析守护配置 {} 失败，请先修复原文件: {e}", p.display()))
    }

    pub fn save_guardian_config(&self, cfg: &GuardianConfig) -> std::io::Result<()> {
        self.save_guardian_config_checked(cfg, None)
    }

    /// GUI 保存时同时检查草稿的基础版本，防止另一个实例刚撤销的授权被旧草稿恢复。
    pub fn save_guardian_config_checked(
        &self, cfg: &GuardianConfig, expected: Option<&GuardianConfig>,
    ) -> std::io::Result<()> {
        self.ensure_data_dir();
        let lock = fs::OpenOptions::new().create(true).truncate(false).read(true).write(true)
            .open(self.guardian_config_path().with_extension("lock"))?;
        lock.try_lock().map_err(|e| std::io::Error::other(format!("其他实例正在保存守护策略，未覆盖：{e}")))?;
        let disk = self.load_guardian_config_strict().map_err(std::io::Error::other)?;
        if expected.is_some_and(|old| old != &disk) {
            return Err(std::io::Error::other("守护策略已在其他实例更改。请先重新加载，核对授权后再保存"));
        }
        if cfg.auto_purge_l0 {
            self.load_rules_strict().map_err(std::io::Error::other)?;
        }
        let body = toml::to_string_pretty(cfg)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        replace_config(&self.guardian_config_path(), &body)
    }

    pub fn get_override(&self, tool_id: &str) -> Option<&PathBuf> {
        self.tool_path_overrides.get(&tool_id.to_lowercase())
    }

    pub fn get_extra_overrides(&self, tool_id: &str) -> Option<&Vec<PathBuf>> {
        self.extra_root_overrides.get(&tool_id.to_lowercase())
    }
}
