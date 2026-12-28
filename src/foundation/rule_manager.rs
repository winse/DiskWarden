use crate::config::DiskWardenConfig;
use crate::domains::agent_sprawl::scan_sandbox_roots;
use crate::domains::pattern_and_caches::PatternAndCachesDomain;
use crate::domains::CleanupDomainProvider;
use crate::foundation::audit_store::AuditStore;
use crate::foundation::discovery::{AutoDiscovery, DiscoveredEnvironment};
use crate::foundation::executor::fast_purge::keep_plan::strict_globs;
use crate::foundation::guard::ref_and_lease::{find_keep_marker, WhitelistGuard};
use crate::foundation::guard::SafetyGuard;
use crate::foundation::platform_fs::{format_bytes, normalize_path_key};
use crate::foundation::scanner::now_unix_secs;
use crate::foundation::types::{
    CustomRuleSpec, GovernanceAction, RestoreCostTier, RetainRuleSpec, RulesConfig,
    SandboxRootSpec, TempRuleSpec, WorkspaceArtifactRuleSpec,
};
use chrono::Utc;
use globset::GlobBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::env;
use std::path::{Component, Path, PathBuf};

/// 规则分类枚举（覆盖 rules.toml 全部 7 类可配置规则）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    Custom,
    Temp,
    Retain,
    WorkspaceArtifact,
    SandboxRoot,
    ExtraWorkspaceRoot,
    ProtectedGlob,
}

impl RuleCategory {
    pub fn code(&self) -> &'static str {
        match self {
            RuleCategory::Custom => "custom",
            RuleCategory::Temp => "temp",
            RuleCategory::Retain => "retain",
            RuleCategory::WorkspaceArtifact => "workspace_artifact",
            RuleCategory::SandboxRoot => "sandbox_root",
            RuleCategory::ExtraWorkspaceRoot => "extra_workspace_root",
            RuleCategory::ProtectedGlob => "protected_glob",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            RuleCategory::Custom => "自定义目录/Glob 规则",
            RuleCategory::Temp => "%TEMP% 孤儿规则",
            RuleCategory::Retain => "工程保留最新 N 项规则",
            RuleCategory::WorkspaceArtifact => "工程构建产物/Kondo 规则",
            RuleCategory::SandboxRoot => "Agent 实验沙盒根",
            RuleCategory::ExtraWorkspaceRoot => "额外工程扫描根",
            RuleCategory::ProtectedGlob => "永久保护白名单 Glob",
        }
    }

    pub fn from_str_loose(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "custom" | "custom_rule" | "custom_rules" | "dir" | "directory" => {
                Some(RuleCategory::Custom)
            }
            "temp" | "temp_rule" | "temp_rules" => Some(RuleCategory::Temp),
            "retain" | "retain_rule" | "retain_rules" | "retain_latest_n" => {
                Some(RuleCategory::Retain)
            }
            "workspace_artifact"
            | "workspace_artifact_rule"
            | "workspace_artifact_rules"
            | "artifact"
            | "workspace"
            | "kondo" => Some(RuleCategory::WorkspaceArtifact),
            "sandbox_root" | "sandbox_roots" | "sandbox" => Some(RuleCategory::SandboxRoot),
            "extra_workspace_root" | "extra_workspace_roots" | "workspace_root" => {
                Some(RuleCategory::ExtraWorkspaceRoot)
            }
            "protected_glob" | "protected_globs" | "whitelist" | "protect" => {
                Some(RuleCategory::ProtectedGlob)
            }
            _ => None,
        }
    }
}

/// 统一新增/更新规则输入模型（兼容 MCP JSON 与 CLI 参数）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleUpsertInput {
    pub category: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub description: Option<String>,
    /// 创建/修改此规则的 Agent 或用户标识，如 codex / antigravity / opencode / claude_code / cursor
    #[serde(default)]
    pub owner_agent: Option<String>,
    /// 当同 ID 规则已存在时是否允许覆盖更新（默认 false 防止意外覆盖）
    #[serde(default)]
    pub overwrite: bool,
    /// 演练预览模式：仅校验并试扫描命中结果，不写入 rules.toml
    #[serde(default)]
    pub dry_run: bool,

    // custom / sandbox_root / extra_workspace_root
    #[serde(default)]
    pub root_dir: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub globs: Vec<String>,
    #[serde(default)]
    pub min_age_hours: Option<u64>,
    #[serde(default)]
    pub keep_latest_n: Option<usize>,
    #[serde(default)]
    pub restore_cost: Option<String>,
    #[serde(default)]
    pub action: Option<String>,

    // temp
    #[serde(default)]
    pub lock_hints: Vec<String>,

    // retain
    #[serde(default)]
    pub target_rel_suffix: Option<String>,
    #[serde(default)]
    pub hash_dirs_only: Option<bool>,
    #[serde(default)]
    pub keep_file_globs: Vec<String>,

    // workspace_artifact
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub parent_dir: Option<String>,
    #[serde(default)]
    pub entry_globs: Vec<String>,
    #[serde(default)]
    pub rel_path: Option<String>,
    #[serde(default)]
    pub marker_files: Vec<String>,

    // sandbox_root
    #[serde(default)]
    pub entry_glob: Option<String>,
    #[serde(default)]
    pub bucket_depth: Option<usize>,

    // extra_workspace_root / protected_glob
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub pattern: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulePreviewSample {
    pub name: String,
    pub path: String,
    pub tier: String,
    pub action: String,
    pub disk_bytes: u64,
    pub reclaimable_bytes: u64,
    pub reclaimable_human: String,
    pub locked: bool,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulePreviewResult {
    pub valid: bool,
    pub category: String,
    pub rule_id: String,
    pub normalized_rule: Value,
    pub matched_nodes: usize,
    pub matched_items: usize,
    pub total_disk_bytes: u64,
    pub reclaimable_bytes: u64,
    pub reclaimable_human: String,
    pub locked_count: usize,
    pub warnings: Vec<String>,
    pub sample_matches: Vec<RulePreviewSample>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMutationResult {
    pub saved: bool,
    pub dry_run: bool,
    pub action_taken: String,
    pub category: String,
    pub rule_id: String,
    pub rules_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    pub summary: String,
    pub normalized_rule: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<RulePreviewResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesListView {
    pub rules_path: String,
    pub rules_file_exists: bool,
    pub counts: Value,
    pub builtin_rule_ids: Vec<String>,
    pub rules: Value,
}

#[derive(Debug, Clone)]
enum ValidatedRule {
    Custom(CustomRuleSpec),
    Temp(TempRuleSpec),
    Retain(RetainRuleSpec),
    WorkspaceArtifact(WorkspaceArtifactRuleSpec),
    SandboxRoot(SandboxRootSpec),
    ExtraWorkspaceRoot(String),
    ProtectedGlob(String),
}

impl ValidatedRule {
    fn category(&self) -> RuleCategory {
        match self {
            ValidatedRule::Custom(_) => RuleCategory::Custom,
            ValidatedRule::Temp(_) => RuleCategory::Temp,
            ValidatedRule::Retain(_) => RuleCategory::Retain,
            ValidatedRule::WorkspaceArtifact(_) => RuleCategory::WorkspaceArtifact,
            ValidatedRule::SandboxRoot(_) => RuleCategory::SandboxRoot,
            ValidatedRule::ExtraWorkspaceRoot(_) => RuleCategory::ExtraWorkspaceRoot,
            ValidatedRule::ProtectedGlob(_) => RuleCategory::ProtectedGlob,
        }
    }

    fn rule_id(&self) -> String {
        match self {
            ValidatedRule::Custom(r) => r.id.clone(),
            ValidatedRule::Temp(r) => r.id.clone(),
            ValidatedRule::Retain(r) => r.id.clone(),
            ValidatedRule::WorkspaceArtifact(r) => r.id.clone(),
            ValidatedRule::SandboxRoot(r) => r.id.clone(),
            ValidatedRule::ExtraWorkspaceRoot(v) => v.clone(),
            ValidatedRule::ProtectedGlob(v) => v.clone(),
        }
    }

    fn to_json(&self) -> Value {
        match self {
            ValidatedRule::Custom(r) => serde_json::to_value(r).unwrap_or(Value::Null),
            ValidatedRule::Temp(r) => serde_json::to_value(r).unwrap_or(Value::Null),
            ValidatedRule::Retain(r) => serde_json::to_value(r).unwrap_or(Value::Null),
            ValidatedRule::WorkspaceArtifact(r) => serde_json::to_value(r).unwrap_or(Value::Null),
            ValidatedRule::SandboxRoot(r) => serde_json::to_value(r).unwrap_or(Value::Null),
            ValidatedRule::ExtraWorkspaceRoot(v) => json!({ "path": v }),
            ValidatedRule::ProtectedGlob(v) => json!({ "pattern": v }),
        }
    }
}

/// 展开规则路径中的 `~` 与 `%ENV_VAR%` 占位符，兼容跨机器与 Agent 常见写法
pub fn expand_rule_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return PathBuf::new();
    }

    // 1. 展开 Windows 风格 %VAR% 环境变量
    let mut expanded = String::with_capacity(trimmed.len());
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let Some(rel_end) = trimmed[i + 1..].find('%') {
                let end = i + 1 + rel_end;
                let var_name = &trimmed[i + 1..end];
                if !var_name.is_empty()
                    && var_name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'(' || b == b')')
                {
                    if let Ok(val) = env::var(var_name) {
                        expanded.push_str(&val);
                        i = end + 1;
                        continue;
                    }
                }
            }
        }
        let ch = trimmed[i..].chars().next().unwrap();
        expanded.push(ch);
        i += ch.len_utf8();
    }

    // 2. 展开开头 ~ / ~/ / ~\
    if expanded == "~" {
        if let Some(home) = dirs::home_dir() {
            return home;
        }
    } else if let Some(rest) = expanded.strip_prefix("~/").or_else(|| expanded.strip_prefix("~\\"))
    {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest.replace('/', std::path::MAIN_SEPARATOR_STR));
        }
    }

    PathBuf::from(expanded)
}

/// 检查路径是否属于系统关键目录、盘符根或敏感用户核心目录
pub fn is_forbidden_rule_target(target: &Path) -> Option<String> {
    if !target.is_absolute() {
        return Some(format!(
            "路径必须为绝对路径，禁止使用相对路径 ({})",
            target.display()
        ));
    }
    if target.components().any(|c| matches!(c, Component::ParentDir)) {
        return Some(format!("路径禁止包含 `..` 越级跳转 ({})", target.display()));
    }

    let key = normalize_path_key(target);
    if key.len() <= 3 {
        return Some(format!("禁止对盘符根目录建立清理规则 ({})", target.display()));
    }

    if let Some(home) = dirs::home_dir() {
        let hk = normalize_path_key(&home);
        if key == hk {
            return Some(format!("禁止对用户主目录建立清理规则 ({})", target.display()));
        }
        // 完全禁止操作敏感凭据目录及其子目录
        for secret_child in [".ssh", ".gnupg", ".aws", ".kube"] {
            let full = format!("{hk}\\{secret_child}");
            if key == full || key.starts_with(&format!("{full}\\")) {
                return Some(format!("禁止对凭据/密钥目录建立清理规则 ({})", target.display()));
            }
        }
        // 禁止对用户一级核心目录及裸 AppData 容器整目录操作
        for protected_root in [
            "desktop",
            "documents",
            "downloads",
            "pictures",
            "videos",
            "music",
            "onedrive",
            "appdata",
            "appdata\\local",
            "appdata\\roaming",
            "appdata\\locallow",
        ] {
            let full = format!("{hk}\\{protected_root}");
            if key == full {
                return Some(format!(
                    "禁止对用户核心根目录建立清理规则 ({})，请指定更具体的子目录",
                    target.display()
                ));
            }
        }
    }

    let forbidden_prefixes = [
        "c:\\windows",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\programdata",
        "c:\\$recycle.bin",
        "c:\\system volume information",
    ];
    if forbidden_prefixes
        .iter()
        .any(|p| key == *p || key.starts_with(&format!("{p}\\")))
    {
        return Some(format!("禁止对系统关键目录建立清理规则 ({})", target.display()));
    }

    if key.contains("\\$recycle.bin") || key.contains("\\system volume information") {
        return Some(format!("禁止对系统回收站或卷信息目录建立规则 ({})", target.display()));
    }

    None
}

fn is_forbidden_sandbox_root(target: &Path, entry_glob: Option<&str>) -> Option<String> {
    if !target.is_absolute() {
        return Some(format!(
            "沙盒根路径必须为绝对路径 ({})",
            target.display()
        ));
    }
    if target.components().any(|c| matches!(c, Component::ParentDir)) {
        return Some(format!("沙盒根路径禁止包含 `..` ({})", target.display()));
    }
    let key = normalize_path_key(target);
    if key.len() <= 3 {
        // 允许非 C 盘根目录配合具体前缀 entry_glob（如 H:\ + rm-p0-*），但严禁 C:\ 或通配全部
        if key.starts_with("c:") {
            return Some("禁止将系统盘 C:\\ 根目录设为沙盒扫描根".into());
        }
        let has_specific_glob = entry_glob
            .map(str::trim)
            .filter(|g| !g.is_empty() && !is_overbroad_glob(g))
            .is_some();
        if !has_specific_glob {
            return Some(format!(
                "盘符根目录 ({}) 作为沙盒根时必须提供具体的 entry_glob（如 rm-p0-*），禁止通配全盘",
                target.display()
            ));
        }
        return None;
    }
    is_forbidden_rule_target(target)
}

fn is_overbroad_glob(g: &str) -> bool {
    let t = g.trim();
    if t.is_empty() {
        return true;
    }
    matches!(t, "*" | "**" | "*.*" | "**/*" | "?" | "??" | ".*")
        || t.chars().all(|c| c == '*' || c == '?' || c == '.')
}

fn validate_single_glob(g: &str, allow_path_sep: bool) -> Result<String, String> {
    let t = g.trim();
    if t.is_empty() {
        return Err("Glob 模式不能为空".into());
    }
    if t.contains("..") {
        return Err(format!("Glob 模式禁止包含路径穿越 `..`: {t}"));
    }
    if !allow_path_sep && (t.contains('/') || t.contains('\\') || t.contains(':')) {
        return Err(format!("单层目录匹配 Glob 不应包含路径分隔符或盘符: {t}"));
    }
    GlobBuilder::new(t)
        .case_insensitive(true)
        .build()
        .map_err(|e| format!("无效的 Glob 语法 `{t}`: {e}"))?;
    Ok(t.to_string())
}

fn validate_relative_subpath(raw: &str, field_name: &str) -> Result<String, String> {
    let t = raw.trim().replace('\\', "/");
    let cleaned = t.trim_matches('/').to_string();
    if cleaned.is_empty() {
        return Err(format!("{field_name} 不能为空"));
    }
    if cleaned.contains(':') || raw.trim().starts_with('/') || raw.trim().starts_with('\\') {
        return Err(format!("{field_name} 必须是工程内相对路径，不能是绝对路径: {raw}"));
    }
    let p = Path::new(&cleaned);
    if p.components()
        .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_) | Component::RootDir))
    {
        return Err(format!("{field_name} 禁止包含 `..` 或绝对根前缀: {raw}"));
    }
    if p.components().count() == 1
        && p.components().next().is_some_and(|c| matches!(c, Component::CurDir))
    {
        return Err(format!("{field_name} 必须指向工程根目录下的具体子目录: {raw}"));
    }
    Ok(cleaned)
}

fn validate_or_generate_id(
    provided: Option<&str>,
    prefix: &str,
    name_hint: &str,
    same_category_ids: &HashSet<String>,
    all_existing_ids: &HashSet<String>,
    overwrite: bool,
) -> Result<String, String> {
    if let Some(raw) = provided.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.len() > 64 {
            return Err(format!("规则 id 过长（上限 64 字符）: {raw}"));
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(format!(
                "规则 id 仅允许 ASCII 字母、数字、下划线与连字符: {raw}"
            ));
        }
        if all_existing_ids.contains(raw) && !same_category_ids.contains(raw) {
            return Err(format!(
                "规则 id `{raw}` 已被其他类别的规则占用，请换用唯一 id"
            ));
        }
        if same_category_ids.contains(raw) && !overwrite {
            return Err(format!(
                "规则 id `{raw}` 已存在；如需覆盖更新请显式设置 overwrite=true，或换用新的 id"
            ));
        }
        return Ok(raw.to_string());
    }

    let slug: String = name_hint
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect::<String>()
        .split('_')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("_");
    let base = if slug.is_empty() {
        format!("{prefix}_rule")
    } else {
        let trunc: String = slug.chars().take(36).collect();
        format!("{prefix}_{trunc}")
    };
    if !all_existing_ids.contains(&base) {
        return Ok(base);
    }
    for n in 2..=999 {
        let cand = format!("{base}_{n}");
        if !all_existing_ids.contains(&cand) {
            return Ok(cand);
        }
    }
    Ok(format!(
        "{prefix}_{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    ))
}

fn collect_category_rule_ids(rules: &RulesConfig, cat: RuleCategory) -> HashSet<String> {
    match cat {
        RuleCategory::Custom => rules.custom_rules.iter().map(|r| r.id.clone()).collect(),
        RuleCategory::Temp => rules.temp_rules.iter().map(|r| r.id.clone()).collect(),
        RuleCategory::Retain => rules.retain_rules.iter().map(|r| r.id.clone()).collect(),
        RuleCategory::WorkspaceArtifact => rules
            .workspace_artifact_rules
            .iter()
            .map(|r| r.id.clone())
            .collect(),
        RuleCategory::SandboxRoot => rules.sandbox_roots.iter().map(|r| r.id.clone()).collect(),
        RuleCategory::ExtraWorkspaceRoot | RuleCategory::ProtectedGlob => HashSet::new(),
    }
}

fn collect_all_rule_ids(rules: &RulesConfig) -> HashSet<String> {
    let mut ids = HashSet::new();
    for r in &rules.temp_rules {
        ids.insert(r.id.clone());
    }
    for r in &rules.retain_rules {
        ids.insert(r.id.clone());
    }
    for r in &rules.workspace_artifact_rules {
        ids.insert(r.id.clone());
    }
    for r in &rules.sandbox_roots {
        ids.insert(r.id.clone());
    }
    for r in &rules.custom_rules {
        ids.insert(r.id.clone());
    }
    ids
}

fn normalize_tier(raw: Option<&str>, default_tier: &str) -> Result<String, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(default_tier.to_string());
    };
    match s.to_ascii_uppercase().as_str() {
        "L0" | "AUTO" => Ok("L0".into()),
        "L1" | "L2" | "MANUAL" => Ok("L2".into()),
        "L3" | "PROTECTED" => Ok("L3".into()),
        other => Err(format!(
            "不支持的 restore_cost 等级 `{other}`，仅支持 L0（自动直清）/ L2（手动处理）/ L3（核心保护）"
        )),
    }
}

fn normalize_action(raw: Option<&str>, default_action: &str) -> Result<String, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(default_action.to_string());
    };
    match s.to_ascii_lowercase().as_str() {
        "same_volume_trash" | "trash" => Ok("same_volume_trash".into()),
        "fast_purge" | "direct_delete" => Ok("fast_purge".into()),
        "retain_latest_n" | "retain" => Ok("retain_latest_n".into()),
        "manual_only" => Ok("manual_only".into()),
        other => Err(format!(
            "不支持的清理策略 action `{other}`，可选 same_volume_trash / fast_purge / retain_latest_n / manual_only"
        )),
    }
}

/// 只有独立裁剪目录能重新枚举其子项。批次规则只处理已筛选出的成员。
fn validate_rule_action(tier: &str, action: &str, retention: bool) -> Result<(), String> {
    if retention != (action == "retain_latest_n") {
        return Err("retain_latest_n 仅适用于 retain 或指定了 keep_latest_n 的 custom 规则，且这些规则必须使用该动作".into());
    }
    if tier == "L0" && !matches!(action, "fast_purge" | "retain_latest_n") {
        return Err("L0 自动处理不支持手动或暂存动作，请使用 L2 或明确指定自动清理策略".into());
    }
    Ok(())
}

fn clean_owner_agent(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(48).collect())
}

fn validate_and_build(
    input: &RuleUpsertInput,
    current_rules: &RulesConfig,
) -> Result<ValidatedRule, String> {
    let cat = RuleCategory::from_str_loose(&input.category).ok_or_else(|| {
        format!(
            "不支持的规则类别 `{}`；可选: custom, temp, retain, workspace_artifact, sandbox_root, extra_workspace_root, protected_glob",
            input.category
        )
    })?;

    if !input.keep_file_globs.is_empty() {
        if !matches!(cat, RuleCategory::Custom | RuleCategory::Retain) {
            return Err("keep_file_globs 只适用于 custom 和 retain 规则".into());
        }
        // 保留项相对规则根目录匹配，使用执行器相同的语法与路径校验。
        strict_globs(&input.keep_file_globs)?;
    }
    if input.hash_dirs_only == Some(true) && !matches!(cat, RuleCategory::Custom | RuleCategory::Retain) {
        return Err("hash_dirs_only 只适用于 custom 和 retain 规则".into());
    }
    if input.keep_latest_n.is_some() && !matches!(cat, RuleCategory::Custom | RuleCategory::Retain | RuleCategory::Temp) {
        return Err("keep_latest_n 只适用于 custom、retain 和 temp 规则".into());
    }
    if cat == RuleCategory::Retain && (!input.globs.is_empty() || !input.entry_globs.is_empty()) {
        return Err("retain 规则不支持按子项 glob 筛选，请使用指定 globs 和 keep_latest_n 的 custom 规则".into());
    }
    let existing_ids = collect_all_rule_ids(current_rules);
    let same_cat_ids = collect_category_rule_ids(current_rules, cat);
    let enabled = input.enabled.unwrap_or(true);
    let created_by = clean_owner_agent(input.owner_agent.as_deref());
    let updated_at = Some(Utc::now().to_rfc3339());
    let whitelist = WhitelistGuard::new(&current_rules.protected_globs);

    match cat {
        RuleCategory::Custom => {
            let name = input
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "custom 规则缺少必填字段 name".to_string())?
                .to_string();
            let raw_dir = input
                .root_dir
                .as_deref()
                .or(input.path.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "custom 规则缺少必填字段 root_dir（或 path）".to_string())?;
            let expanded = expand_rule_path(raw_dir);
            if let Some(reason) = is_forbidden_rule_target(&expanded) {
                return Err(format!("安全拒止：{reason}"));
            }
            if let Some(marker) = find_keep_marker(&expanded) {
                return Err(format!(
                    "安全拒止：目标目录受永久保护哨兵保护 ({})，禁止为其添加清理规则",
                    marker.display()
                ));
            }
            if let Some(wl_reason) = whitelist.match_target(&expanded) {
                return Err(format!(
                    "安全拒止：目标目录命中永久保护白名单 ({wl_reason})，禁止为其添加清理规则"
                ));
            }

            if let Some(0) = input.keep_latest_n {
                return Err("keep_latest_n 必须 >= 1（不允许设为 0 清空目录）".into());
            }

            let mut globs = Vec::new();
            for g in &input.globs {
                globs.push(validate_single_glob(g, false)?);
            }
            if globs.is_empty() {
                if input.keep_latest_n.is_some() {
                    globs.push("*".into());
                } else {
                    return Err(
                        "custom 规则必须指定至少一个 globs（如 [\"*.log\", \"tmp-*\"]），或设置 keep_latest_n >= 1"
                            .into(),
                    );
                }
            }

            let tier = normalize_tier(input.restore_cost.as_deref(), "L2")?;
            let min_age_hours = input.min_age_hours.unwrap_or(24);
            let default_action = if input.keep_latest_n.is_some() {
                "retain_latest_n"
            } else if tier == "L0" {
                "fast_purge"
            } else {
                "same_volume_trash"
            };
            let action = normalize_action(input.action.as_deref(), default_action)?;
            validate_rule_action(&tier, &action, input.keep_latest_n.is_some())?;

            // L0 自动直清安全契约校验：必须有冷却期，且禁止无 keep_latest_n 的裸全通配符 `*`
            if tier == "L0" {
                if min_age_hours < 1 {
                    return Err(
                        "安全拒止：L0 自动直清规则必须设置 min_age_hours >= 1 以保护正在写入的活跃文件"
                            .into(),
                    );
                }
                if input.keep_latest_n.is_none() && globs.iter().any(|g| is_overbroad_glob(g)) {
                    return Err(
                        "安全拒止：L0 自动直清自定义规则禁止使用 `*` / `*.*` 全通配符；请细化具体后缀/前缀 glob，或使用 L2（手动+同盘暂存备份）或配置 keep_latest_n"
                            .into(),
                    );
                }
            }

            let id = validate_or_generate_id(
                input.id.as_deref(),
                "agent_custom",
                &name,
                &same_cat_ids,
                &existing_ids,
                input.overwrite,
            )?;
            let description = input
                .description
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .unwrap_or_else(|| {
                    match &created_by {
                        Some(ag) => format!("由 AI Agent ({ag}) 新增的自定义目录清理规则"),
                        None => "自定义目录清理规则".into(),
                    }
                });

            let lock_hints: Vec<String> = input
                .lock_hints
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            Ok(ValidatedRule::Custom(CustomRuleSpec {
                id,
                name,
                enabled,
                root_dir: raw_dir.to_string(),
                globs,
                min_age_hours,
                keep_latest_n: input.keep_latest_n,
                hash_dirs_only: input.hash_dirs_only.unwrap_or(false),
                keep_file_globs: input.keep_file_globs.clone(),
                restore_cost: tier,
                action,
                description,
                lock_hints,
                created_by,
                updated_at,
            }))
        }

        RuleCategory::Temp => {
            let name = input
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "temp 规则缺少必填字段 name".to_string())?
                .to_string();
            if input.globs.is_empty() {
                return Err("temp 规则必须提供至少一个具体 globs（如 [\"mytool-tmp-*\"]）".into());
            }
            let mut globs = Vec::new();
            for g in &input.globs {
                let vg = validate_single_glob(g, false)?;
                if is_overbroad_glob(&vg) {
                    return Err(format!(
                        "安全拒止：%TEMP% 规则禁止使用宽泛全通配符 `{vg}`，必须限定明确前缀或扩展名"
                    ));
                }
                globs.push(vg);
            }
            let tier = normalize_tier(input.restore_cost.as_deref(), "L2")?;
            let min_age_hours = input.min_age_hours.unwrap_or(4);
            if let Some(0) = input.keep_latest_n {
                return Err("temp 规则 keep_latest_n 必须 >= 1（如不需要保留请留空）".into());
            }
            if tier == "L0" && min_age_hours < 1 {
                return Err(
                    "安全拒止：%TEMP% L0 自动直清规则必须设置 min_age_hours >= 1 冷却期".into(),
                );
            }
            let default_action = if tier == "L0" {
                "fast_purge"
            } else {
                "same_volume_trash"
            };
            let action = normalize_action(input.action.as_deref(), default_action)?;
            validate_rule_action(&tier, &action, false)?;
            let lock_hints: Vec<String> = input
                .lock_hints
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let id = validate_or_generate_id(
                input.id.as_deref(),
                "agent_temp",
                &name,
                &same_cat_ids,
                &existing_ids,
                input.overwrite,
            )?;
            let description = input
                .description
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .unwrap_or_else(|| match &created_by {
                    Some(ag) => format!("由 AI Agent ({ag}) 新增的 %TEMP% 孤儿清理规则"),
                    None => "%TEMP% 孤儿清理规则".into(),
                });

            Ok(ValidatedRule::Temp(TempRuleSpec {
                id,
                name,
                enabled,
                globs,
                min_age_hours,
                keep_latest_n: input.keep_latest_n,
                restore_cost: tier,
                action,
                lock_hints,
                description,
                created_by,
                updated_at,
            }))
        }

        RuleCategory::Retain => {
            let name = input
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "retain 规则缺少必填字段 name".to_string())?
                .to_string();
            let raw_suffix = input
                .target_rel_suffix
                .as_deref()
                .or(input.rel_path.as_deref())
                .ok_or_else(|| {
                    "retain 规则缺少必填字段 target_rel_suffix（如 .dart_tool/flutter_build）"
                        .to_string()
                })?;
            let target_rel_suffix = validate_relative_subpath(raw_suffix, "target_rel_suffix")?;
            let keep_latest_n = input.keep_latest_n.unwrap_or(1);
            if keep_latest_n < 1 {
                return Err("retain 规则 keep_latest_n 必须 >= 1".into());
            }
            let tier = normalize_tier(input.restore_cost.as_deref(), "L2")?;
            let action = normalize_action(input.action.as_deref(), "retain_latest_n")?;
            validate_rule_action(&tier, &action, true)?;
            let min_age_hours = input.min_age_hours.unwrap_or(12);
            if tier == "L0" && min_age_hours < 1 {
                return Err(
                    "安全拒止：L0 保留最新 N 项规则必须设置 min_age_hours >= 1 冷却期".into(),
                );
            }
            let id = validate_or_generate_id(
                input.id.as_deref(),
                "agent_retain",
                &name,
                &same_cat_ids,
                &existing_ids,
                input.overwrite,
            )?;
            let description = input
                .description
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .unwrap_or_else(|| match &created_by {
                    Some(ag) => format!(
                        "由 AI Agent ({ag}) 新增的工程裁剪规则：保留 {target_rel_suffix} 最新 {keep_latest_n} 项"
                    ),
                    None => format!("保留 {target_rel_suffix} 最新 {keep_latest_n} 项"),
                });

            Ok(ValidatedRule::Retain(RetainRuleSpec {
                id,
                name,
                enabled,
                target_rel_suffix,
                hash_dirs_only: input.hash_dirs_only.unwrap_or(false),
                keep_latest_n,
                keep_file_globs: input.keep_file_globs.clone(),
                min_age_hours,
                restore_cost: tier,
                description,
                created_by,
                updated_at,
            }))
        }

        RuleCategory::WorkspaceArtifact => {
            let name = input
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "workspace_artifact 规则缺少必填字段 name".to_string())?
                .to_string();
            let kind = input
                .kind
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("rel_path")
                .to_ascii_lowercase();
            if !matches!(
                kind.as_str(),
                "subdir_pattern" | "rel_path" | "kondo_build_dir"
            ) {
                return Err(format!(
                    "不支持的 workspace_artifact kind `{kind}`，可选 subdir_pattern / rel_path / kondo_build_dir"
                ));
            }

            let marker_files: Vec<String> = input
                .marker_files
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();

            let mut parent_dir = None;
            let mut entry_globs = Vec::new();
            let mut rel_path = None;

            match kind.as_str() {
                "subdir_pattern" => {
                    let raw_parent = input
                        .parent_dir
                        .as_deref()
                        .ok_or_else(|| "subdir_pattern 类型缺少 parent_dir".to_string())?;
                    parent_dir = Some(validate_relative_subpath(raw_parent, "parent_dir")?);
                    if input.entry_globs.is_empty() && input.globs.is_empty() {
                        return Err("subdir_pattern 类型必须提供 entry_globs（或 globs）".into());
                    }
                    let src_globs = if !input.entry_globs.is_empty() {
                        &input.entry_globs
                    } else {
                        &input.globs
                    };
                    for g in src_globs {
                        entry_globs.push(validate_single_glob(g, false)?);
                    }
                }
                "rel_path" => {
                    let raw_rel = input
                        .rel_path
                        .as_deref()
                        .ok_or_else(|| "rel_path 类型缺少 rel_path".to_string())?;
                    rel_path = Some(validate_relative_subpath(raw_rel, "rel_path")?);
                }
                "kondo_build_dir" => {
                    let raw_rel = input
                        .rel_path
                        .as_deref()
                        .ok_or_else(|| "kondo_build_dir 类型缺少 rel_path（如 target / build / .venv）".to_string())?;
                    rel_path = Some(validate_relative_subpath(raw_rel, "rel_path")?);
                    if marker_files.is_empty() {
                        return Err(
                            "安全拒止：kondo_build_dir 规则必须提供 marker_files（如 [\"Cargo.toml\"]）以精确识别工程类型"
                                .into(),
                        );
                    }
                }
                _ => unreachable!(),
            }

            let tier = normalize_tier(input.restore_cost.as_deref(), "L2")?;
            if kind == "kondo_build_dir" && tier == "L0" {
                return Err(
                    "安全拒止：kondo_build_dir 工程构建产物重建成本较高，禁止设为 L0 自动直清，请使用 L2"
                        .into(),
                );
            }
            let min_age_hours = input.min_age_hours.unwrap_or(if kind == "kondo_build_dir" {
                336
            } else {
                24
            });
            if tier == "L0" {
                if min_age_hours < 1 {
                    return Err("安全拒止：L0 工程产物规则必须设置 min_age_hours >= 1".into());
                }
                if kind == "subdir_pattern" && entry_globs.iter().any(|g| is_overbroad_glob(g)) {
                    return Err(
                        "安全拒止：L0 subdir_pattern 规则禁止使用宽泛通配符 `*`".into(),
                    );
                }
            }
            let default_action = if tier == "L0" {
                "fast_purge"
            } else {
                "same_volume_trash"
            };
            let action = normalize_action(input.action.as_deref(), default_action)?;
            validate_rule_action(&tier, &action, false)?;
            let id = validate_or_generate_id(
                input.id.as_deref(),
                "agent_ws",
                &name,
                &same_cat_ids,
                &existing_ids,
                input.overwrite,
            )?;
            let description = input
                .description
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .unwrap_or_else(|| match &created_by {
                    Some(ag) => format!("由 AI Agent ({ag}) 新增的工程构建产物规则"),
                    None => "工程构建产物清理规则".into(),
                });

            Ok(ValidatedRule::WorkspaceArtifact(WorkspaceArtifactRuleSpec {
                id,
                name,
                enabled,
                kind,
                parent_dir,
                entry_globs,
                rel_path,
                marker_files,
                min_age_hours,
                restore_cost: tier,
                action,
                description,
                created_by,
                updated_at,
            }))
        }

        RuleCategory::SandboxRoot => {
            let name = input
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "sandbox_root 规则缺少必填字段 name".to_string())?
                .to_string();
            let raw_path = input
                .path
                .as_deref()
                .or(input.root_dir.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "sandbox_root 规则缺少必填字段 path".to_string())?;
            let entry_glob = match input.entry_glob.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(g) => Some(validate_single_glob(g, false)?),
                None => None,
            };
            let expanded = expand_rule_path(raw_path);
            if let Some(reason) = is_forbidden_sandbox_root(&expanded, entry_glob.as_deref()) {
                return Err(format!("安全拒止：{reason}"));
            }
            let bucket_depth = input.bucket_depth.unwrap_or(1).clamp(1, 2);
            let id = validate_or_generate_id(
                input.id.as_deref(),
                "agent_sandbox",
                &name,
                &same_cat_ids,
                &existing_ids,
                input.overwrite,
            )?;
            let description = input
                .description
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .unwrap_or_else(|| match &created_by {
                    Some(ag) => format!("由 AI Agent ({ag}) 纳管的并行实验沙盒根目录"),
                    None => "并行实验沙盒根目录".into(),
                });

            Ok(ValidatedRule::SandboxRoot(SandboxRootSpec {
                id,
                name,
                path: raw_path.to_string(),
                entry_glob,
                bucket_depth,
                enabled,
                description,
                created_by,
                updated_at,
            }))
        }

        RuleCategory::ExtraWorkspaceRoot => {
            let raw_path = input
                .value
                .as_deref()
                .or(input.path.as_deref())
                .or(input.root_dir.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "extra_workspace_root 缺少必填字段 path（或 value）".to_string())?;
            let expanded = expand_rule_path(raw_path);
            if let Some(reason) = is_forbidden_rule_target(&expanded) {
                return Err(format!("安全拒止：{reason}"));
            }
            Ok(ValidatedRule::ExtraWorkspaceRoot(raw_path.to_string()))
        }

        RuleCategory::ProtectedGlob => {
            let raw_pat = input
                .value
                .as_deref()
                .or(input.pattern.as_deref())
                .or_else(|| input.globs.first().map(String::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "protected_glob 缺少必填字段 pattern（或 value），如 \"*MyDataset*\""
                        .to_string()
                })?;
            let pat = validate_single_glob(raw_pat, true)?;
            Ok(ValidatedRule::ProtectedGlob(pat))
        }
    }
}

/// 列出当前规则库（支持按类别与启用状态过滤）
pub fn list_rules_view(
    config: &DiskWardenConfig,
    category_filter: Option<&str>,
    enabled_only: bool,
) -> Result<RulesListView, String> {
    let rules = config.load_rules_strict()?;
    let builtin_ids: Vec<String> = {
        let mut v: Vec<String> = RulesConfig::builtin_rule_ids().into_iter().collect();
        v.sort();
        v
    };

    let filter_cat = match category_filter.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("all") | Some("ALL") => None,
        Some(raw) => Some(RuleCategory::from_str_loose(raw).ok_or_else(|| {
            format!(
                "不支持的规则类别过滤 `{raw}`；可选: all, custom, temp, retain, workspace_artifact, sandbox_root, extra_workspace_root, protected_glob"
            )
        })?),
    };

    let counts = json!({
        "custom": rules.custom_rules.len(),
        "temp": rules.temp_rules.len(),
        "retain": rules.retain_rules.len(),
        "workspace_artifact": rules.workspace_artifact_rules.len(),
        "sandbox_root": rules.sandbox_roots.len(),
        "extra_workspace_root": rules.extra_workspace_roots.len(),
        "protected_glob": rules.protected_globs.len(),
    });

    let filter_enabled = |e: bool| !enabled_only || e;
    let payload = match filter_cat {
        None => json!({
            "custom_rules": rules.custom_rules.iter().filter(|r| filter_enabled(r.enabled)).collect::<Vec<_>>(),
            "temp_rules": rules.temp_rules.iter().filter(|r| filter_enabled(r.enabled)).collect::<Vec<_>>(),
            "retain_rules": rules.retain_rules.iter().filter(|r| filter_enabled(r.enabled)).collect::<Vec<_>>(),
            "workspace_artifact_rules": rules.workspace_artifact_rules.iter().filter(|r| filter_enabled(r.enabled)).collect::<Vec<_>>(),
            "sandbox_roots": rules.sandbox_roots.iter().filter(|r| filter_enabled(r.enabled)).collect::<Vec<_>>(),
            "extra_workspace_roots": rules.extra_workspace_roots,
            "protected_globs": rules.protected_globs,
            "warm_hours": rules.warm_hours,
            "stale_days": rules.stale_days,
        }),
        Some(RuleCategory::Custom) => json!({
            "custom_rules": rules.custom_rules.iter().filter(|r| filter_enabled(r.enabled)).collect::<Vec<_>>()
        }),
        Some(RuleCategory::Temp) => json!({
            "temp_rules": rules.temp_rules.iter().filter(|r| filter_enabled(r.enabled)).collect::<Vec<_>>()
        }),
        Some(RuleCategory::Retain) => json!({
            "retain_rules": rules.retain_rules.iter().filter(|r| filter_enabled(r.enabled)).collect::<Vec<_>>()
        }),
        Some(RuleCategory::WorkspaceArtifact) => json!({
            "workspace_artifact_rules": rules.workspace_artifact_rules.iter().filter(|r| filter_enabled(r.enabled)).collect::<Vec<_>>()
        }),
        Some(RuleCategory::SandboxRoot) => json!({
            "sandbox_roots": rules.sandbox_roots.iter().filter(|r| filter_enabled(r.enabled)).collect::<Vec<_>>()
        }),
        Some(RuleCategory::ExtraWorkspaceRoot) => json!({
            "extra_workspace_roots": rules.extra_workspace_roots
        }),
        Some(RuleCategory::ProtectedGlob) => json!({
            "protected_globs": rules.protected_globs
        }),
    };

    Ok(RulesListView {
        rules_path: config.rules_path().to_string_lossy().into_owned(),
        rules_file_exists: config.rules_path().is_file(),
        counts,
        builtin_rule_ids: builtin_ids,
        rules: payload,
    })
}

/// 校验并只读预览一条规则当前在磁盘上的命中范围（绝不修改 rules.toml 或删除任何文件）
pub fn preview_rule(
    config: &DiskWardenConfig,
    input: &RuleUpsertInput,
    temp_dir_override: Option<PathBuf>,
    workspace_roots_override: Option<Vec<PathBuf>>,
) -> Result<RulePreviewResult, String> {
    let current_rules = config.load_rules_strict()?;
    let mut preview_input = input.clone();
    // 预览模式允许查看已有 ID 的更新效果
    preview_input.overwrite = true;
    let validated = validate_and_build(&preview_input, &current_rules)?;
    Ok(run_preview_for_validated(
        config,
        &current_rules,
        &validated,
        temp_dir_override,
        workspace_roots_override,
    ))
}

fn run_preview_for_validated(
    config: &DiskWardenConfig,
    base_rules: &RulesConfig,
    validated: &ValidatedRule,
    temp_dir_override: Option<PathBuf>,
    workspace_roots_override: Option<Vec<PathBuf>>,
) -> RulePreviewResult {
    let mut warnings = Vec::new();
    let mut isolated = RulesConfig {
        temp_rules: Vec::new(),
        retain_rules: Vec::new(),
        workspace_artifact_rules: Vec::new(),
        sandbox_roots: Vec::new(),
        custom_rules: Vec::new(),
        extra_workspace_roots: base_rules.extra_workspace_roots.clone(),
        protected_globs: base_rules.protected_globs.clone(),
        warm_hours: base_rules.warm_hours,
        stale_days: base_rules.stale_days,
        extra_fields: base_rules.extra_fields.clone(),
    };

    let guard = SafetyGuard::capture(&isolated, true);
    let mut nodes = Vec::new();

    match validated {
        ValidatedRule::Custom(spec) => {
            let expanded = expand_rule_path(&spec.root_dir);
            if !expanded.is_dir() {
                warnings.push(format!(
                    "目标目录当前不存在: {}（规则仍可预先保存，待目录出现后自动生效）",
                    expanded.display()
                ));
            } else {
                let mut active = spec.clone();
                active.enabled = true;
                isolated.custom_rules.push(active);
                let domain = PatternAndCachesDomain {
                    temp_dir_override,
                    workspace_roots_override: Some(Vec::new()),
                    include_package_caches: false,
                };
                nodes = domain.scan(config, &isolated, &DiscoveredEnvironment::default(), &guard);
            }
        }
        ValidatedRule::Temp(spec) => {
            let mut active = spec.clone();
            active.enabled = true;
            isolated.temp_rules.push(active);
            let env_disc = DiscoveredEnvironment {
                temp_dir: temp_dir_override
                    .clone()
                    .unwrap_or_else(std::env::temp_dir),
                ..Default::default()
            };
            let domain = PatternAndCachesDomain {
                temp_dir_override,
                workspace_roots_override: Some(Vec::new()),
                include_package_caches: false,
            };
            nodes = domain.scan(config, &isolated, &env_disc, &guard);
        }
        ValidatedRule::Retain(spec) => {
            let mut active = spec.clone();
            active.enabled = true;
            isolated.retain_rules.push(active);
            let ws_roots = workspace_roots_override
                .unwrap_or_else(|| AutoDiscovery::discover_workspace_roots(config, base_rules));
            let domain = PatternAndCachesDomain {
                temp_dir_override: Some(PathBuf::from("__unused_temp__")),
                workspace_roots_override: Some(ws_roots),
                include_package_caches: false,
            };
            nodes = domain.scan(config, &isolated, &DiscoveredEnvironment::default(), &guard);
        }
        ValidatedRule::WorkspaceArtifact(spec) => {
            let mut active = spec.clone();
            active.enabled = true;
            isolated.workspace_artifact_rules.push(active);
            let ws_roots = workspace_roots_override
                .unwrap_or_else(|| AutoDiscovery::discover_workspace_roots(config, base_rules));
            let domain = PatternAndCachesDomain {
                temp_dir_override: Some(PathBuf::from("__unused_temp__")),
                workspace_roots_override: Some(ws_roots),
                include_package_caches: false,
            };
            nodes = domain.scan(config, &isolated, &DiscoveredEnvironment::default(), &guard);
        }
        ValidatedRule::SandboxRoot(spec) => {
            let expanded = expand_rule_path(&spec.path);
            if !expanded.is_dir() {
                warnings.push(format!(
                    "沙盒根目录当前不存在: {}（规则仍可预先保存，待目录创建后自动纳管）",
                    expanded.display()
                ));
            } else {
                let mut active = spec.clone();
                active.enabled = true;
                isolated.sandbox_roots.push(active);
                nodes = scan_sandbox_roots(&isolated, &guard, now_unix_secs());
            }
        }
        ValidatedRule::ExtraWorkspaceRoot(raw_path) => {
            let expanded = expand_rule_path(raw_path);
            if !expanded.is_dir() {
                warnings.push(format!(
                    "工程根目录当前不存在: {}",
                    expanded.display()
                ));
            } else {
                let domain = PatternAndCachesDomain {
                    temp_dir_override: Some(PathBuf::from("__unused_temp__")),
                    workspace_roots_override: Some(vec![expanded]),
                    include_package_caches: false,
                };
                nodes = domain.scan(config, base_rules, &DiscoveredEnvironment::default(), &guard);
            }
        }
        ValidatedRule::ProtectedGlob(pat) => {
            warnings.push(format!(
                "白名单保护模式 `{pat}` 校验通过：任何路径或文件名命中该模式时均强制升级为 L3 核心保护禁删"
            ));
        }
    }

    let mut total_disk = 0u64;
    let mut total_reclaim = 0u64;
    let mut locked_count = 0usize;
    let mut matched_items = 0usize;
    let mut samples = Vec::new();

    for n in &nodes {
        total_disk += n.disk_bytes;
        total_reclaim += n.reclaimable_bytes;
        if n.has_hard_blocker() {
            locked_count += 1;
        }
        matched_items += if n.member_paths.is_empty() {
            1
        } else {
            n.member_paths.len()
        };
        if samples.len() < 20 {
            let sample_path = if n.member_paths.len() == 1 {
                n.member_paths[0].clone()
            } else {
                n.path.clone()
            };
            samples.push(RulePreviewSample {
                name: n.name.clone(),
                path: sample_path,
                tier: n.effective_tier.code().into(),
                action: n.recommended_action.as_str().into(),
                disk_bytes: n.disk_bytes,
                reclaimable_bytes: n.reclaimable_bytes,
                reclaimable_human: format_bytes(n.reclaimable_bytes),
                locked: n.has_hard_blocker(),
                notes: n.notes.clone(),
            });
        }
    }

    // 对批次聚合节点（member_paths > 1），把前若干具体子成员也展示在 warnings/notes 中便于 Agent 审查
    if nodes.len() == 1 && nodes[0].member_paths.len() > 1 {
        let preview_members: Vec<&str> = nodes[0]
            .member_paths
            .iter()
            .take(5)
            .map(String::as_str)
            .collect();
        warnings.push(format!(
            "聚合命中 {} 个条目，示例: {}",
            nodes[0].member_paths.len(),
            preview_members.join(" | ")
        ));
    }

    RulePreviewResult {
        valid: true,
        category: validated.category().code().into(),
        rule_id: validated.rule_id(),
        normalized_rule: validated.to_json(),
        matched_nodes: nodes.len(),
        matched_items,
        total_disk_bytes: total_disk,
        reclaimable_bytes: total_reclaim,
        reclaimable_human: format_bytes(total_reclaim),
        locked_count,
        warnings,
        sample_matches: samples,
    }
}

/// 新增或更新一条规则，并在真实写入时原子保存 `rules.toml` 且记录 `operations.db` 审计日志
pub fn upsert_rule(
    config: &DiskWardenConfig,
    input: &RuleUpsertInput,
    audit_source: &str,
    include_preview: bool,
) -> Result<RuleMutationResult, String> {
    let mut rules = config.load_rules_strict()?;
    let validated = validate_and_build(input, &rules)?;
    let rules_path = config.rules_path();
    let cat_code = validated.category().code().to_string();
    let rule_id = validated.rule_id();
    let normalized_json = validated.to_json();

    let preview = if input.dry_run || include_preview {
        Some(run_preview_for_validated(
            config,
            &rules,
            &validated,
            None,
            None,
        ))
    } else {
        None
    };

    if input.dry_run {
        let match_hint = preview
            .as_ref()
            .map(|p| {
                format!(
                    "当前命中 {} 项，预计可回收 {}",
                    p.matched_items, p.reclaimable_human
                )
            })
            .unwrap_or_default();
        return Ok(RuleMutationResult {
            saved: false,
            dry_run: true,
            action_taken: "dry_run".into(),
            category: cat_code,
            rule_id: rule_id.clone(),
            rules_path: rules_path.to_string_lossy().into_owned(),
            operation_id: None,
            summary: format!("演练通过（未写入 rules.toml）：规则 `{rule_id}` {match_hint}"),
            normalized_rule: normalized_json,
            preview,
        });
    }

    // The preview may scan a large tree.  Refuse to write an old snapshot if
    // another CLI/MCP writer changed rules.toml while that scan was running.
    // Revalidate against the fresh snapshot before applying the mutation.
    let refreshed_rules = config.load_rules_strict()?;
    if serde_json::to_vec(&refreshed_rules).map_err(|e| e.to_string())?
        != serde_json::to_vec(&rules).map_err(|e| e.to_string())?
    {
        return Err("rules.toml 在试扫期间已被修改，请重新读取后再提交".into());
    }
    rules = refreshed_rules;
    let validated = validate_and_build(input, &rules)?;
    let normalized_json = validated.to_json();
    let rule_id = validated.rule_id();
    let cat_code = validated.category().code().to_string();
    let expected_rules = rules.clone();
    let action_taken = apply_validated_rule(&mut rules, &validated)?;
    let agent_tag = clean_owner_agent(input.owner_agent.as_deref())
        .unwrap_or_else(|| audit_source.to_string());

    let audit = AuditStore::new(config.history_db_path());
    match config.save_rules_checked(&rules, Some(&expected_rules)) {
        Ok(()) => {
            let match_note = preview
                .as_ref()
                .map(|p| {
                    format!(
                        " · 当前试扫命中 {} 项 ({})",
                        p.matched_items, p.reclaimable_human
                    )
                })
                .unwrap_or_default();
            let verb = if action_taken == "updated" {
                "更新"
            } else {
                "新增"
            };
            let summary = format!(
                "Agent ({agent_tag}) 已{verb}{} `{rule_id}`{match_note}",
                validated.category().label()
            );
            let detail = format!(
                "agent={agent_tag}, category={cat_code}, id={rule_id}, action={action_taken}, spec={}",
                serde_json::to_string(&normalized_json).unwrap_or_default()
            );
            let rep = audit.record_config_save(
                audit_source,
                "agent_upsert_rule",
                &format!("AI Agent {verb}清理规则 · {rule_id}"),
                &rules_path,
                &summary,
                &detail,
                true,
            );
            Ok(RuleMutationResult {
                saved: true,
                dry_run: false,
                action_taken,
                category: cat_code,
                rule_id,
                rules_path: rules_path.to_string_lossy().into_owned(),
                operation_id: Some(rep.operation_id),
                summary,
                normalized_rule: normalized_json,
                preview,
            })
        }
        Err(e) => {
            let err_msg = format!("写入 rules.toml 失败: {e}");
            let _ = audit.record_config_save(
                audit_source,
                "agent_upsert_rule",
                &format!("AI Agent 写入规则失败 · {rule_id}"),
                &rules_path,
                &err_msg,
                &e.to_string(),
                false,
            );
            Err(err_msg)
        }
    }
}

fn apply_validated_rule(rules: &mut RulesConfig, validated: &ValidatedRule) -> Result<String, String> {
    match validated {
        ValidatedRule::Custom(spec) => {
            if let Some(pos) = rules.custom_rules.iter().position(|r| r.id == spec.id) {
                rules.custom_rules[pos] = spec.clone();
                Ok("updated".into())
            } else {
                rules.custom_rules.push(spec.clone());
                Ok("created".into())
            }
        }
        ValidatedRule::Temp(spec) => {
            if let Some(pos) = rules.temp_rules.iter().position(|r| r.id == spec.id) {
                rules.temp_rules[pos] = spec.clone();
                Ok("updated".into())
            } else {
                rules.temp_rules.push(spec.clone());
                Ok("created".into())
            }
        }
        ValidatedRule::Retain(spec) => {
            if let Some(pos) = rules.retain_rules.iter().position(|r| r.id == spec.id) {
                rules.retain_rules[pos] = spec.clone();
                Ok("updated".into())
            } else {
                rules.retain_rules.push(spec.clone());
                Ok("created".into())
            }
        }
        ValidatedRule::WorkspaceArtifact(spec) => {
            if let Some(pos) = rules
                .workspace_artifact_rules
                .iter()
                .position(|r| r.id == spec.id)
            {
                rules.workspace_artifact_rules[pos] = spec.clone();
                Ok("updated".into())
            } else {
                rules.workspace_artifact_rules.push(spec.clone());
                Ok("created".into())
            }
        }
        ValidatedRule::SandboxRoot(spec) => {
            if let Some(pos) = rules.sandbox_roots.iter().position(|r| r.id == spec.id) {
                rules.sandbox_roots[pos] = spec.clone();
                Ok("updated".into())
            } else {
                rules.sandbox_roots.push(spec.clone());
                Ok("created".into())
            }
        }
        ValidatedRule::ExtraWorkspaceRoot(path) => {
            let target_key = normalize_path_key(&expand_rule_path(path));
            if rules
                .extra_workspace_roots
                .iter()
                .any(|p| normalize_path_key(&expand_rule_path(p)) == target_key)
            {
                Ok("already_exists".into())
            } else {
                rules.extra_workspace_roots.push(path.clone());
                Ok("created".into())
            }
        }
        ValidatedRule::ProtectedGlob(pat) => {
            if rules
                .protected_globs
                .iter()
                .any(|p| p.eq_ignore_ascii_case(pat))
            {
                Ok("already_exists".into())
            } else {
                rules.protected_globs.push(pat.clone());
                Ok("created".into())
            }
        }
    }
}

/// 启用或停用任意带 ID 的规则（涵盖内置规则与自定义/Agent 规则）
pub fn set_rule_enabled(
    config: &DiskWardenConfig,
    id: &str,
    category_opt: Option<&str>,
    enabled: bool,
    owner_agent: Option<&str>,
    audit_source: &str,
) -> Result<RuleMutationResult, String> {
    let target_id = id.trim();
    if target_id.is_empty() {
        return Err("缺少必填参数 id".into());
    }
    let cat_filter = match category_opt.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("all") => None,
        Some(raw) => Some(RuleCategory::from_str_loose(raw).ok_or_else(|| {
            format!("不支持的规则类别 `{raw}`")
        })?),
    };

    let mut rules = config.load_rules_strict()?;
    let expected_rules = rules.clone();
    let now = Some(Utc::now().to_rfc3339());
    let mut matched: Option<(RuleCategory, Value)> = None;

    if matches!(cat_filter, None | Some(RuleCategory::Custom)) {
        if let Some(r) = rules.custom_rules.iter_mut().find(|r| r.id == target_id) {
            r.enabled = enabled;
            r.updated_at = now.clone();
            matched = Some((
                RuleCategory::Custom,
                serde_json::to_value(r).unwrap_or(Value::Null),
            ));
        }
    }
    if matched.is_none() && matches!(cat_filter, None | Some(RuleCategory::Temp)) {
        if let Some(r) = rules.temp_rules.iter_mut().find(|r| r.id == target_id) {
            r.enabled = enabled;
            r.updated_at = now.clone();
            matched = Some((
                RuleCategory::Temp,
                serde_json::to_value(r).unwrap_or(Value::Null),
            ));
        }
    }
    if matched.is_none() && matches!(cat_filter, None | Some(RuleCategory::Retain)) {
        if let Some(r) = rules.retain_rules.iter_mut().find(|r| r.id == target_id) {
            r.enabled = enabled;
            r.updated_at = now.clone();
            matched = Some((
                RuleCategory::Retain,
                serde_json::to_value(r).unwrap_or(Value::Null),
            ));
        }
    }
    if matched.is_none() && matches!(cat_filter, None | Some(RuleCategory::WorkspaceArtifact)) {
        if let Some(r) = rules
            .workspace_artifact_rules
            .iter_mut()
            .find(|r| r.id == target_id)
        {
            r.enabled = enabled;
            r.updated_at = now.clone();
            matched = Some((
                RuleCategory::WorkspaceArtifact,
                serde_json::to_value(r).unwrap_or(Value::Null),
            ));
        }
    }
    if matched.is_none() && matches!(cat_filter, None | Some(RuleCategory::SandboxRoot)) {
        if let Some(r) = rules.sandbox_roots.iter_mut().find(|r| r.id == target_id) {
            r.enabled = enabled;
            r.updated_at = now;
            matched = Some((
                RuleCategory::SandboxRoot,
                serde_json::to_value(r).unwrap_or(Value::Null),
            ));
        }
    }

    let Some((cat, val)) = matched else {
        return Err(format!("未找到规则 id `{target_id}`"));
    };

    let rules_path = config.rules_path();
    config
        .save_rules_checked(&rules, Some(&expected_rules))
        .map_err(|e| format!("保存 rules.toml 失败: {e}"))?;

    let agent_tag = clean_owner_agent(owner_agent).unwrap_or_else(|| audit_source.to_string());
    let state_word = if enabled { "启用" } else { "停用" };
    let summary = format!(
        "Agent ({agent_tag}) 已{state_word}{} `{target_id}`",
        cat.label()
    );
    let audit = AuditStore::new(config.history_db_path());
    let rep = audit.record_config_save(
        audit_source,
        "agent_toggle_rule",
        &format!("AI Agent {state_word}规则 · {target_id}"),
        &rules_path,
        &summary,
        &format!("agent={agent_tag}, category={}, id={target_id}, enabled={enabled}", cat.code()),
        true,
    );

    Ok(RuleMutationResult {
        saved: true,
        dry_run: false,
        action_taken: if enabled { "enabled" } else { "disabled" }.into(),
        category: cat.code().into(),
        rule_id: target_id.to_string(),
        rules_path: rules_path.to_string_lossy().into_owned(),
        operation_id: Some(rep.operation_id),
        summary,
        normalized_rule: val,
        preview: None,
    })
}

/// 删除规则（按 id，或对 extra_workspace_root / protected_glob 按值删除；默认保护内置规则避免误删）
pub fn remove_rule(
    config: &DiskWardenConfig,
    id_or_value: &str,
    category_opt: Option<&str>,
    allow_builtin: bool,
    owner_agent: Option<&str>,
    audit_source: &str,
) -> Result<RuleMutationResult, String> {
    let target = id_or_value.trim();
    if target.is_empty() {
        return Err("缺少必填参数 id（或 value）".into());
    }
    let cat_filter = match category_opt.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("all") => None,
        Some(raw) => Some(RuleCategory::from_str_loose(raw).ok_or_else(|| {
            format!("不支持的规则类别 `{raw}`")
        })?),
    };

    let builtin_ids = RulesConfig::builtin_rule_ids();
    if !allow_builtin && builtin_ids.contains(target) {
        return Err(format!(
            "安全保护：`{target}` 属于 DiskWarden 内置规则，默认禁止删除（推荐调用 set_cleanup_rule_enabled 将其设为 enabled=false；如确实要删除请显式传入 allow_builtin=true）"
        ));
    }

    let mut rules = config.load_rules_strict()?;
    let expected_rules = rules.clone();
    let mut removed: Option<(RuleCategory, Value)> = None;

    if matches!(cat_filter, None | Some(RuleCategory::Custom)) {
        if let Some(pos) = rules.custom_rules.iter().position(|r| r.id == target) {
            let r = rules.custom_rules.remove(pos);
            removed = Some((
                RuleCategory::Custom,
                serde_json::to_value(r).unwrap_or(Value::Null),
            ));
        }
    }
    if removed.is_none() && matches!(cat_filter, None | Some(RuleCategory::Temp)) {
        if let Some(pos) = rules.temp_rules.iter().position(|r| r.id == target) {
            let r = rules.temp_rules.remove(pos);
            removed = Some((
                RuleCategory::Temp,
                serde_json::to_value(r).unwrap_or(Value::Null),
            ));
        }
    }
    if removed.is_none() && matches!(cat_filter, None | Some(RuleCategory::Retain)) {
        if let Some(pos) = rules.retain_rules.iter().position(|r| r.id == target) {
            let r = rules.retain_rules.remove(pos);
            removed = Some((
                RuleCategory::Retain,
                serde_json::to_value(r).unwrap_or(Value::Null),
            ));
        }
    }
    if removed.is_none() && matches!(cat_filter, None | Some(RuleCategory::WorkspaceArtifact)) {
        if let Some(pos) = rules
            .workspace_artifact_rules
            .iter()
            .position(|r| r.id == target)
        {
            let r = rules.workspace_artifact_rules.remove(pos);
            removed = Some((
                RuleCategory::WorkspaceArtifact,
                serde_json::to_value(r).unwrap_or(Value::Null),
            ));
        }
    }
    if removed.is_none() && matches!(cat_filter, None | Some(RuleCategory::SandboxRoot)) {
        if let Some(pos) = rules.sandbox_roots.iter().position(|r| r.id == target) {
            let r = rules.sandbox_roots.remove(pos);
            removed = Some((
                RuleCategory::SandboxRoot,
                serde_json::to_value(r).unwrap_or(Value::Null),
            ));
        }
    }
    if removed.is_none() && matches!(cat_filter, None | Some(RuleCategory::ExtraWorkspaceRoot)) {
        let key = normalize_path_key(&expand_rule_path(target));
        if let Some(pos) = rules
            .extra_workspace_roots
            .iter()
            .position(|p| p == target || normalize_path_key(&expand_rule_path(p)) == key)
        {
            let v = rules.extra_workspace_roots.remove(pos);
            removed = Some((RuleCategory::ExtraWorkspaceRoot, json!({ "path": v })));
        }
    }
    if removed.is_none() && matches!(cat_filter, None | Some(RuleCategory::ProtectedGlob)) {
        let builtin_wl = RulesConfig::builtin().protected_globs;
        if !allow_builtin
            && builtin_wl
                .iter()
                .any(|g| g.eq_ignore_ascii_case(target))
        {
            return Err(format!(
                "安全保护：`{target}` 属于内置永久保护白名单，禁止默认删除；如需强制移除请显式传入 allow_builtin=true"
            ));
        }
        if let Some(pos) = rules
            .protected_globs
            .iter()
            .position(|g| g.eq_ignore_ascii_case(target))
        {
            let v = rules.protected_globs.remove(pos);
            removed = Some((RuleCategory::ProtectedGlob, json!({ "pattern": v })));
        }
    }

    let Some((cat, val)) = removed else {
        return Err(format!("未找到可删除的规则 `{target}`"));
    };

    let rules_path = config.rules_path();
    config
        .save_rules_checked(&rules, Some(&expected_rules))
        .map_err(|e| format!("保存 rules.toml 失败: {e}"))?;

    let agent_tag = clean_owner_agent(owner_agent).unwrap_or_else(|| audit_source.to_string());
    let summary = format!(
        "Agent ({agent_tag}) 已移除{} `{target}`",
        cat.label()
    );
    let audit = AuditStore::new(config.history_db_path());
    let rep = audit.record_config_save(
        audit_source,
        "agent_remove_rule",
        &format!("AI Agent 移除规则 · {target}"),
        &rules_path,
        &summary,
        &format!("agent={agent_tag}, category={}, target={target}", cat.code()),
        true,
    );

    Ok(RuleMutationResult {
        saved: true,
        dry_run: false,
        action_taken: "removed".into(),
        category: cat.code().into(),
        rule_id: target.to_string(),
        rules_path: rules_path.to_string_lossy().into_owned(),
        operation_id: Some(rep.operation_id),
        summary,
        normalized_rule: val,
        preview: None,
    })
}

/// 辅助：检查一个 tier 字符串与 action 字符串的兼容性提示
pub fn describe_rule_tier_summary(tier: &str, action: &str) -> String {
    let t = RestoreCostTier::from_str_loose(tier);
    let a = GovernanceAction::from_str_loose(action);
    format!("{} / {}", t.label(), a.label())
}

#[cfg(test)]
mod tests {
    use super::validate_relative_subpath;

    #[test]
    fn retain_suffix_must_be_a_real_child_path() {
        assert!(validate_relative_subpath(".", "target_rel_suffix").is_err());
        assert!(validate_relative_subpath("./", "target_rel_suffix").is_err());
        assert!(validate_relative_subpath(".\\.", "target_rel_suffix").is_err());
        assert_eq!(
            validate_relative_subpath(".dart_tool/flutter_build", "target_rel_suffix").unwrap(),
            ".dart_tool/flutter_build"
        );
    }
}
