use crate::adapters::home_dir;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const SKILL_SLUG: &str = "agentvault-disk-guardian";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSkillTarget {
    pub id: String,
    pub display_name: String,
    pub skill_dir: PathBuf,
    pub skill_file: PathBuf,
    pub installed: bool,
    pub mcp_config_path: Option<PathBuf>,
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

/// 生成供 Codex / Claude Code / Antigravity / Cursor / WorkBuddy 通用的 Disk Guardian Skill 文档
pub fn render_disk_guardian_skill_md(exe_path: &Path) -> String {
    let exe_str = exe_path.display();
    format!(
        r#"---
name: agentvault-disk-guardian
description: Use AgentVault Disk Guardian before creating large scratch/build directories and after finishing experiments to prevent C:/H:/D: disk exhaustion, register .agentvault.toml TTL leases, and safely reclaim scratch dirs instead of raw rm -rf.
---

# AgentVault Disk Guardian Skill

When running multi-round builds, smoke tests, Git worktrees, browser automation, or model experiments on this machine:

## 1. Check Disk Watermark Before Writing Large Artifacts
- Call MCP tool `disk_guardian_status` (or run `"{exe_str}" drives --json`).
- Never dump large temporary builds, test caches, or sandboxes onto a drive in `Critical` watermark (e.g., `C:` with `< 10 GB` free). Prefer the `recommended_scratch_drive` returned by AgentVault.

## 2. Register a Scratch Lease (`.agentvault.toml`)
- Whenever creating a temporary experiment directory or Git worktree, call MCP tool `register_scratch_lease` (or run `"{exe_str}" lease register --path <dir> --owner <agent> --purpose "<desc>" --ttl-hours 24 --keep "report.md" --keep "dist/*.zip"`).
- Active leases are strictly protected as **L3** until expiry; after expiry they automatically downgrade to **L1** (same-volume trash with 48h undo window) while preserving every `keep_globs` deliverable.
- To permanently protect an irreplaceable directory, create a `.agentvaultkeep` marker (or run `"{exe_str}" lease keep --path <dir>`).

## 3. Reclaim Completed Scratch Safely (Never Blind `rm -rf`)
- On task completion, call MCP tool `reclaim_completed_scratch` with `mode: "same_volume_trash"` (default) instead of running `rm -rf` / `Remove-Item -Recurse -Force`.
- AgentVault enforces process/handle locks, Docker Bind-Mount protection, Git dirty-worktree checks, cross-script references, and writes full audit logs to `operations.db`.

## 4. Diagnose Bloat On Demand
- Call MCP tool `inspect_reclaimable_bloat` (or run `"{exe_str}" scan --rings all --json`) to inspect five-ring storage usage (`agent_state`, `agent_sprawl`, `pattern_and_caches`, `model_hub`, `container_vhdx`) broken down by Restore-Cost Tier (`L0` / `L1` / `L2` / `L3`).
"#
    )
}

/// 列出本机支持一键赋能的 AI 客户端目标及其当前安装状态
pub fn list_skill_targets() -> Vec<AgentSkillTarget> {
    let home = home_dir();
    let specs: Vec<(&str, &str, PathBuf, Option<PathBuf>)> = vec![
        (
            "codex",
            "Codex",
            home.join(".codex").join("skills").join(SKILL_SLUG),
            Some(home.join(".codex").join("config.toml")),
        ),
        (
            "claude_code",
            "Claude Code",
            home.join(".claude").join("skills").join(SKILL_SLUG),
            Some(home.join(".claude.json")),
        ),
        (
            "antigravity",
            "Antigravity",
            home.join(".agents").join("skills").join(SKILL_SLUG),
            None,
        ),
        (
            "cursor",
            "Cursor",
            home.join(".cursor").join("skills").join(SKILL_SLUG),
            Some(home.join(".cursor").join("mcp.json")),
        ),
        (
            "workbuddy",
            "WorkBuddy",
            home.join(".workbuddy").join("skills").join(SKILL_SLUG),
            None,
        ),
    ];

    specs
        .into_iter()
        .map(|(id, name, skill_dir, mcp_cfg)| {
            let skill_file = skill_dir.join("SKILL.md");
            let installed = skill_file.is_file();
            let mcp_configured = mcp_cfg
                .as_deref()
                .map(check_mcp_configured)
                .unwrap_or(false);
            AgentSkillTarget {
                id: id.into(),
                display_name: name.into(),
                skill_dir,
                skill_file,
                installed,
                mcp_config_path: mcp_cfg,
                mcp_configured,
            }
        })
        .collect()
}

fn check_mcp_configured(cfg_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(cfg_path) else {
        return false;
    };
    raw.contains("agentvault") && raw.contains("\"mcp\"") || raw.contains("[mcp_servers.agentvault]")
}

/// 一键安装 Skill（可选同时非破坏性写入 MCP 配置）到指定或全部 AI 客户端
pub fn install_skills(
    target_ids: Option<&[String]>,
    configure_mcp: bool,
    exe_override: Option<&Path>,
) -> Vec<SkillInstallOutcome> {
    let exe_path = exe_override
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_exe().ok())
        .unwrap_or_else(|| PathBuf::from("agentvault.exe"));
    let skill_md = render_disk_guardian_skill_md(&exe_path);

    let targets = list_skill_targets();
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

        if let Err(e) = fs::create_dir_all(&t.skill_dir).and_then(|_| fs::write(&t.skill_file, &skill_md)) {
            msgs.push(format!("写入 SKILL.md 失败: {e}"));
        } else {
            skill_written = true;
            msgs.push(format!("已安装 Skill: {}", t.skill_file.display()));
        }

        if configure_mcp {
            if let Some(mcp_path) = &t.mcp_config_path {
                match merge_mcp_config(mcp_path, &exe_path) {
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

/// 非破坏性向 JSON (`mcp.json` / `.claude.json`) 或 Codex `config.toml` 追加 `agentvault` MCP server 条目
pub fn merge_mcp_config(cfg_path: &Path, exe_path: &Path) -> Result<String, String> {
    if let Some(parent) = cfg_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let ext = cfg_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if ext == "toml" {
        let existing = fs::read_to_string(cfg_path).unwrap_or_default();
        if existing.contains("[mcp_servers.agentvault]") {
            return Ok(format!("{} 已配置 agentvault MCP", cfg_path.display()));
        }
        let exe_escaped = exe_path.to_string_lossy().replace('\\', "\\\\");
        let snippet = format!(
            "\n[mcp_servers.agentvault]\ncommand = \"{exe_escaped}\"\nargs = [\"mcp\"]\n"
        );
        let merged = if existing.is_empty() {
            snippet.trim_start().to_string()
        } else {
            format!("{}\n{}", existing.trim_end(), snippet)
        };
        fs::write(cfg_path, merged).map_err(|e| e.to_string())?;
        return Ok(format!("已追加 MCP 配置到 {}", cfg_path.display()));
    }

    // JSON 格式（Cursor ~/.cursor/mcp.json 或 Claude Code ~/.claude.json）
    let mut root: serde_json::Value = if cfg_path.is_file() {
        let raw = fs::read_to_string(cfg_path).map_err(|e| e.to_string())?;
        if raw.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(&raw).map_err(|e| format!("现有 JSON 解析失败，为安全起见未修改: {e}"))?
        }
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
        "agentvault".into(),
        serde_json::json!({
            "command": exe_path.to_string_lossy(),
            "args": ["mcp"]
        }),
    );

    let pretty = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
    fs::write(cfg_path, pretty).map_err(|e| e.to_string())?;
    Ok(format!("已安全写入 MCP 配置到 {}", cfg_path.display()))
}

/// 生成供用户手工复制的通用 MCP JSON 片段
pub fn render_mcp_json_snippet(exe_path: &Path) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "mcpServers": {
            "agentvault": {
                "command": exe_path.to_string_lossy(),
                "args": ["mcp"]
            }
        }
    }))
    .unwrap_or_default()
}
