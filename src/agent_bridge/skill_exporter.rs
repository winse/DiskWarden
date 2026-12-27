use crate::adapters::home_dir;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const SKILL_SLUG: &str = "diskwarden";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpConfigFormat {
    /// Standard MCP JSON: `{ "mcpServers": { "diskwarden": { "command": "...", "args": ["mcp"] } } }`
    /// Used by Antigravity, Claude Code, Cursor, WorkBuddy
    StandardMcpServersJson,
    /// Codex TOML: `[mcp_servers.diskwarden]\ncommand = "..."\nargs = ["mcp"]`
    CodexToml,
    /// OpenCode JSON/JSONC: `{ "mcp": { "diskwarden": { "type": "local", "command": ["...", "mcp"], "enabled": true } } }`
    OpenCodeJson,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSkillTarget {
    pub id: String,
    pub display_name: String,
    pub skill_dir: PathBuf,
    pub skill_file: PathBuf,
    pub installed: bool,
    pub mcp_config_path: Option<PathBuf>,
    pub mcp_format: Option<McpConfigFormat>,
    pub mcp_configured: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillInstallOutcome {
    pub target_id: String,
    pub display_name: String,
    pub skill_written: bool,
    pub skill_path: String,
    pub mcp_updated: bool,
    pub message: String,
}

/// 生成供 Codex / Antigravity / OpenCode / Claude Code / Cursor / WorkBuddy 通用的 DiskWarden Skill 文档
pub fn render_disk_guardian_skill_md(exe_path: &Path) -> String {
    let exe_str = exe_path.display();
    format!(
        r#"---
name: diskwarden
description: Inspect disk usage, preview cleanup, register scratch leases and manage DiskWarden rules.
---

# DiskWarden

Use the MCP tools below or the local executable at `{exe_str}`. In PowerShell, invoke a quoted executable path with `&`. Use the same data directory throughout the task so that the rules, audit records and recovery IDs match.

## Inspect and preview

- Call `disk_guardian_status` or run `& "{exe_str}" drives --json`. Check free bytes on the proposed destination before writing a large artifact.
- Call `inspect_reclaimable_bloat` to find candidates. The default `history_first` mode may scan more widely when no targets are known. Use `history_only` to stay within recorded targets.
- Use `& "{exe_str}" guard --once --history-only --dry-run --json` for a preview. A new installation monitors only. An existing installation may already have `auto_purge_l0` enabled in `guardian.toml`. An authorized run without `--dry-run` can permanently delete eligible L0 data and expired staged backups. A drive preference does not restrict the entire run to that drive.
- A daemon launched with `--dry-run` keeps that setting on every tick. For a single preview, use `--once`.

## Register and finish a scratch task

1. Use `register_scratch_lease` for a temporary work directory. Set a TTL and declare deliverables in `keep_globs` relative to the lease root. For example, use `& "{exe_str}" lease register --path "D:\scratch\job" --owner codex --purpose "build" --ttl-hours 24 --keep "report.md" --keep "dist/*.zip"`.
2. A live lease protects the directory during scheduled cleanup. Expiry allows review. To keep an entire directory protected, use a `.diskwardenkeep` marker. Do not remove a marker to make a cleanup succeed.
3. For a completed task, preview `reclaim_completed_scratch` with `dry_run=true` and `mode="same_volume_trash"`. Use `caches_only=true` if the project should remain. Verify the paths and the deliverables before making an authorized change. An explicit MCP request is independent of the background cleanup switch.
4. Read the per-item report and any errors. A dry run, a blocked request and a partially completed change require different responses. After a partial result or audit failure, inspect the original and staged paths before considering another attempt.
5. Report estimated reclaim, staged bytes and net disk change separately. Same-volume staging leaves the bytes on that volume. Retention defaults to 48 hours and is configurable. Check the recorded expiration with `& "{exe_str}" trash list --json`. Use `trash restore <trash_id>` to request recovery before disposal. Preserve both copies when paths conflict.

## Manage cleanup rules

- Start with `list_cleanup_rules` or `& "{exe_str}" rules list --json`. The supported categories are `custom`, `temp`, `retain`, `workspace_artifact`, `sandbox_root`, `extra_workspace_root` and `protected_glob`.
- Use `preview_cleanup_rule` or `& "{exe_str}" rules preview --category custom --name "Build Logs" --root-dir "D:\logs" --glob "*.log" --min-age-hours 24 --json`. Check the match list and exclusions.
- For an authorized change use `add_cleanup_rule`, `set_cleanup_rule_enabled` or `remove_cleanup_rule`. Supply `owner_agent` and select L2 for manual review unless the user authorized L0 for a specific reproducible cache. An example is `& "{exe_str}" rules add --category custom --name "Build Logs" --root-dir "D:\logs" --glob "*.log" --min-age-hours 24 --tier L2 --agent codex --json`.
- Existing `rules.toml` settings take precedence. The former H-drive sandbox layout and Foundry temp rules are optional. Preview `rules import-legacy-examples` before using `--apply`. Imported examples start disabled and matching IDs are left unchanged. Preserve a damaged configuration for repair.

## Cursor recovery

Close Cursor and its background writers before rebuilding or restoring its database. Preview `cursor-prune-db --db "<actual-file>" --dry-run --json`. History may disappear from the IDE, so verify the conversations needed in Agent Window first. The default backup is staged on the same volume. A backup in an explicit `--backup-dir` has no automatic expiration. Keep the recovery ID and the backup metadata. If a restore reports new writes, a lock or an identity mismatch, preserve the current database and the backup for review.
"#
    )
}

fn resolve_antigravity_mcp_path(home: &Path) -> PathBuf {
    let modern_dir = home.join(".gemini").join("config");
    let modern_cfg = modern_dir.join("mcp_config.json");
    let legacy_cfg = home
        .join(".gemini")
        .join("antigravity")
        .join("mcp_config.json");
    if modern_cfg.is_file() || modern_dir.is_dir() {
        modern_cfg
    } else if legacy_cfg.is_file() {
        legacy_cfg
    } else {
        modern_cfg
    }
}

fn resolve_opencode_mcp_path(home: &Path) -> PathBuf {
    let cfg_dir = home.join(".config").join("opencode");
    let json_path = cfg_dir.join("opencode.json");
    let jsonc_path = cfg_dir.join("opencode.jsonc");
    if json_path.is_file() {
        json_path
    } else if jsonc_path.is_file() {
        jsonc_path
    } else {
        json_path
    }
}

/// 列出本机支持一键赋能的 AI 客户端目标及其当前安装状态
pub fn list_skill_targets() -> Vec<AgentSkillTarget> {
    list_skill_targets_for_home(&home_dir())
}

pub fn list_skill_targets_for_home(home: &Path) -> Vec<AgentSkillTarget> {
    let specs: Vec<(&str, &str, PathBuf, Option<(PathBuf, McpConfigFormat)>)> = vec![
        (
            "codex",
            "Codex",
            home.join(".codex").join("skills").join(SKILL_SLUG),
            Some((home.join(".codex").join("config.toml"), McpConfigFormat::CodexToml)),
        ),
        (
            "antigravity",
            "Antigravity",
            home.join(".agents").join("skills").join(SKILL_SLUG),
            Some((
                resolve_antigravity_mcp_path(home),
                McpConfigFormat::StandardMcpServersJson,
            )),
        ),
        (
            "opencode",
            "OpenCode",
            home.join(".config")
                .join("opencode")
                .join("skills")
                .join(SKILL_SLUG),
            Some((
                resolve_opencode_mcp_path(home),
                McpConfigFormat::OpenCodeJson,
            )),
        ),
        (
            "claude_code",
            "Claude Code",
            home.join(".claude").join("skills").join(SKILL_SLUG),
            Some((
                home.join(".claude.json"),
                McpConfigFormat::StandardMcpServersJson,
            )),
        ),
        (
            "cursor",
            "Cursor",
            home.join(".cursor").join("skills").join(SKILL_SLUG),
            Some((
                home.join(".cursor").join("mcp.json"),
                McpConfigFormat::StandardMcpServersJson,
            )),
        ),
        (
            "workbuddy",
            "WorkBuddy",
            home.join(".workbuddy").join("skills").join(SKILL_SLUG),
            Some((
                home.join(".workbuddy").join("mcp.json"),
                McpConfigFormat::StandardMcpServersJson,
            )),
        ),
    ];

    specs
        .into_iter()
        .map(|(id, name, skill_dir, mcp_spec)| {
            let skill_file = skill_dir.join("SKILL.md");
            let installed = skill_file.is_file();
            let (mcp_config_path, mcp_format, mcp_configured) = match mcp_spec {
                Some((path, fmt)) => {
                    let configured = check_mcp_configured_with_format(&path, fmt);
                    (Some(path), Some(fmt), configured)
                }
                None => (None, None, false),
            };
            AgentSkillTarget {
                id: id.into(),
                display_name: name.into(),
                skill_dir,
                skill_file,
                installed,
                mcp_config_path,
                mcp_format,
                mcp_configured,
            }
        })
        .collect()
}

fn infer_mcp_format(cfg_path: &Path) -> McpConfigFormat {
    let ext = cfg_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "toml" {
        return McpConfigFormat::CodexToml;
    }
    let fname = cfg_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if fname == "opencode.json" || fname == "opencode.jsonc" {
        return McpConfigFormat::OpenCodeJson;
    }
    McpConfigFormat::StandardMcpServersJson
}

/// 剥离 JSONC 中的 `//` 与 `/* */` 注释（保留字符串字面量内的内容），便于兼容 opencode.jsonc
fn strip_jsonc_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    let mut in_str = false;
    let mut escaped = false;
    while i < chars.len() {
        let c = chars[i];
        if in_str {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_str = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn parse_json_or_jsonc(raw: &str) -> Result<serde_json::Value, String> {
    if raw.trim().is_empty() {
        return Ok(serde_json::json!({}));
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        return Ok(v);
    }
    let stripped = strip_jsonc_comments(raw);
    serde_json::from_str::<serde_json::Value>(&stripped)
        .map_err(|e| format!("现有 JSON 解析失败，为安全起见未修改: {e}"))
}

fn check_mcp_configured_with_format(cfg_path: &Path, fmt: McpConfigFormat) -> bool {
    let Ok(raw) = fs::read_to_string(cfg_path) else {
        return false;
    };
    match fmt {
        McpConfigFormat::CodexToml => raw.contains("[mcp_servers.diskwarden]"),
        McpConfigFormat::StandardMcpServersJson => parse_json_or_jsonc(&raw)
            .ok()
            .and_then(|v| v.get("mcpServers")?.get("diskwarden").cloned())
            .map(|v| v.is_object())
            .unwrap_or(false),
        McpConfigFormat::OpenCodeJson => parse_json_or_jsonc(&raw)
            .ok()
            .and_then(|v| v.get("mcp")?.get("diskwarden").cloned())
            .map(|v| v.is_object())
            .unwrap_or(false),
    }
}

/// 一键安装 Skill（可选同时非破坏性写入 MCP 配置）到指定或全部 AI 客户端
pub fn install_skills(
    target_ids: Option<&[String]>,
    configure_mcp: bool,
    exe_override: Option<&Path>,
) -> Vec<SkillInstallOutcome> {
    install_skills_for_home(&home_dir(), target_ids, configure_mcp, exe_override)
}

pub fn install_skills_for_home(
    home: &Path,
    target_ids: Option<&[String]>,
    configure_mcp: bool,
    exe_override: Option<&Path>,
) -> Vec<SkillInstallOutcome> {
    let exe_path = exe_override
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_exe().ok())
        .unwrap_or_else(|| PathBuf::from("diskwarden.exe"));
    let skill_md = render_disk_guardian_skill_md(&exe_path);

    let targets = list_skill_targets_for_home(home);
    let mut outcomes = Vec::new();

    for t in targets {
        if let Some(filter) = target_ids {
            if !filter.is_empty()
                && !filter
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(&t.id) || f.eq_ignore_ascii_case("all"))
            {
                continue;
            }
        }
        let mut skill_written = false;
        let mut mcp_updated = false;
        let mut msgs = Vec::new();

        if let Err(e) =
            fs::create_dir_all(&t.skill_dir).and_then(|_| fs::write(&t.skill_file, &skill_md))
        {
            msgs.push(format!("写入 SKILL.md 失败: {e}"));
        } else {
            skill_written = true;
            msgs.push(format!("已安装 Skill: {}", t.skill_file.display()));
        }

        if configure_mcp {
            if let Some(mcp_path) = &t.mcp_config_path {
                let fmt = t.mcp_format.unwrap_or_else(|| infer_mcp_format(mcp_path));
                match merge_mcp_config_with_format(mcp_path, &exe_path, fmt) {
                    Ok(msg) => {
                        mcp_updated = true;
                        msgs.push(msg);
                    }
                    Err(e) => msgs.push(format!("MCP 配置跳过: {e}")),
                }
            }
        }

        outcomes.push(SkillInstallOutcome {
            target_id: t.id,
            display_name: t.display_name,
            skill_written,
            skill_path: t.skill_file.to_string_lossy().into_owned(),
            mcp_updated,
            message: msgs.join(" | "),
        });
    }

    outcomes
}

/// 非破坏性向 JSON (`mcp.json` / `mcp_config.json` / `.claude.json` / `opencode.json`) 或 Codex `config.toml` 追加 `diskwarden` MCP server 条目
pub fn merge_mcp_config(cfg_path: &Path, exe_path: &Path) -> Result<String, String> {
    let fmt = infer_mcp_format(cfg_path);
    merge_mcp_config_with_format(cfg_path, exe_path, fmt)
}

pub fn merge_mcp_config_with_format(
    cfg_path: &Path,
    exe_path: &Path,
    fmt: McpConfigFormat,
) -> Result<String, String> {
    if let Some(parent) = cfg_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    match fmt {
        McpConfigFormat::CodexToml => {
            let existing = fs::read_to_string(cfg_path).unwrap_or_default();
            if existing.contains("[mcp_servers.diskwarden]") {
                return Ok(format!("{} 已配置 diskwarden MCP", cfg_path.display()));
            }
            let exe_escaped = exe_path.to_string_lossy().replace('\\', "\\\\");
            let snippet = format!(
                "\n[mcp_servers.diskwarden]\ncommand = \"{exe_escaped}\"\nargs = [\"mcp\"]\n"
            );
            let merged = if existing.is_empty() {
                snippet.trim_start().to_string()
            } else {
                format!("{}\n{}", existing.trim_end(), snippet)
            };
            fs::write(cfg_path, merged).map_err(|e| e.to_string())?;
            Ok(format!("已追加 Codex MCP 配置到 {}", cfg_path.display()))
        }
        McpConfigFormat::StandardMcpServersJson => {
            let mut root = if cfg_path.is_file() {
                let raw = fs::read_to_string(cfg_path).map_err(|e| e.to_string())?;
                parse_json_or_jsonc(&raw)?
            } else {
                serde_json::json!({})
            };
            let obj = root
                .as_object_mut()
                .ok_or_else(|| "配置根节点非 JSON Object".to_string())?;
            let servers = obj
                .entry("mcpServers")
                .or_insert_with(|| serde_json::json!({}));
            let servers_obj = servers
                .as_object_mut()
                .ok_or_else(|| "mcpServers 字段非 JSON Object".to_string())?;
            servers_obj.insert(
                "diskwarden".into(),
                serde_json::json!({
                    "command": exe_path.to_string_lossy(),
                    "args": ["mcp"]
                }),
            );
            let pretty = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
            fs::write(cfg_path, pretty).map_err(|e| e.to_string())?;
            Ok(format!("已安全写入 MCP 配置到 {}", cfg_path.display()))
        }
        McpConfigFormat::OpenCodeJson => {
            let mut root = if cfg_path.is_file() {
                let raw = fs::read_to_string(cfg_path).map_err(|e| e.to_string())?;
                parse_json_or_jsonc(&raw)?
            } else {
                serde_json::json!({
                    "$schema": "https://opencode.ai/config.json"
                })
            };
            let obj = root
                .as_object_mut()
                .ok_or_else(|| "OpenCode 配置根节点非 JSON Object".to_string())?;
            let mcp = obj.entry("mcp").or_insert_with(|| serde_json::json!({}));
            let mcp_obj = mcp
                .as_object_mut()
                .ok_or_else(|| "OpenCode 配置中 mcp 字段非 JSON Object".to_string())?;
            mcp_obj.insert(
                "diskwarden".into(),
                serde_json::json!({
                    "type": "local",
                    "command": [exe_path.to_string_lossy(), "mcp"],
                    "enabled": true
                }),
            );
            let pretty = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
            fs::write(cfg_path, pretty).map_err(|e| e.to_string())?;
            Ok(format!("已安全写入 OpenCode MCP 配置到 {}", cfg_path.display()))
        }
    }
}

/// 生成供用户手工复制的通用 MCP JSON 片段（适用于 Antigravity / Cursor / Claude Code / WorkBuddy）
pub fn render_mcp_json_snippet(exe_path: &Path) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "mcpServers": {
            "diskwarden": {
                "command": exe_path.to_string_lossy(),
                "args": ["mcp"]
            }
        }
    }))
    .unwrap_or_default()
}

/// 生成供 OpenCode (`~/.config/opencode/opencode.json`) 使用的 MCP JSON 片段
pub fn render_opencode_mcp_snippet(exe_path: &Path) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "mcp": {
            "diskwarden": {
                "type": "local",
                "command": [exe_path.to_string_lossy(), "mcp"],
                "enabled": true
            }
        }
    }))
    .unwrap_or_default()
}

/// 生成供 Codex (`~/.codex/config.toml`) 使用的 MCP TOML 片段
pub fn render_codex_mcp_toml_snippet(exe_path: &Path) -> String {
    let exe_escaped = exe_path.to_string_lossy().replace('\\', "\\\\");
    format!("[mcp_servers.diskwarden]\ncommand = \"{exe_escaped}\"\nargs = [\"mcp\"]\n")
}
