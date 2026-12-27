use crate::agent_bridge::skill_exporter::{
    install_skills, list_skill_targets, render_codex_mcp_toml_snippet,
    render_disk_guardian_skill_md, render_mcp_json_snippet, render_opencode_mcp_snippet,
};
use crate::config::DiskWardenConfig;
use crate::foundation::audit_store::AuditStore;
use std::path::PathBuf;
use super::SkillCommands;

pub(super) fn run(cfg: DiskWardenConfig, cmd: SkillCommands) -> i32 {
    match cmd {
        SkillCommands::List { json } => {
            let list = list_skill_targets();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into())
                );
            } else {
                println!("=== 本机 AI 客户端 Disk Guardian Skill / MCP 状态 ===");
                for t in list {
                    println!(
                        "  {:<12} Skill: {:<6} | MCP: {:<6} | {}",
                        t.display_name,
                        if t.installed { "已安装" } else { "未安装" },
                        if t.mcp_configured { "已配置" } else { "未配置" },
                        t.skill_file.display()
                    );
                }
            }
            0
        }
        SkillCommands::Install {
            targets,
            with_mcp,
            json,
        } => {
            let res = install_skills(targets.as_deref(), with_mcp, None);
            let audit = AuditStore::new(cfg.history_db_path());
            let _ = audit.record_skill_install("config_change", with_mcp, &res);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).unwrap_or_else(|_| "[]".into())
                );
            } else {
                for r in res {
                    println!("  [{}] {}", r.display_name, r.message);
                }
            }
            0
        }
        SkillCommands::Print => {
            let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("diskwarden.exe"));
            println!("{}", render_disk_guardian_skill_md(&exe));
            println!(
                "\n=== 通用 MCP JSON 配置片段 (Antigravity / Cursor / Claude Code / WorkBuddy) ===\n{}",
                render_mcp_json_snippet(&exe)
            );
            println!(
                "\n=== OpenCode MCP JSON 配置片段 (~/.config/opencode/opencode.json) ===\n{}",
                render_opencode_mcp_snippet(&exe)
            );
            println!(
                "\n=== Codex MCP TOML 配置片段 (~/.codex/config.toml) ===\n{}",
                render_codex_mcp_toml_snippet(&exe)
            );
            0
        }
    }
}
