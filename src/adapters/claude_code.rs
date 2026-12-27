use crate::adapters::{
    collect_files_with_suffixes, home_dir, iso_from_mtime, local_share, normalize_timestamp,
    ExtraRootSpec, SubdirSpec, ToolAdapter,
};
use crate::models::{MessageRecord, SessionRecord};
use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

pub struct ClaudeCodeAdapter;

impl ToolAdapter for ClaudeCodeAdapter {
    fn tool_id(&self) -> &'static str {
        "claude_code"
    }
    fn display_name(&self) -> &'static str {
        "Claude Code"
    }
    fn process_names(&self) -> &'static [&'static str] {
        &["claude.exe", "claude"]
    }

    fn default_root_path(&self) -> PathBuf {
        home_dir().join(".claude")
    }

    fn core_subdirs(&self) -> Vec<SubdirSpec> {
        vec![
            SubdirSpec::new(
                "projects",
                "projects",
                "项目级 JSONL 对话历史与工具输出（NTFS 压缩收益高）",
                &["ntfs_compress", "relocate_junction"],
                "review",
                false,
            ),
            SubdirSpec::new(
                "debug",
                "debug",
                "调试日志（可安全隔离清理）",
                &["safe_quarantine", "ntfs_compress"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "file-history",
                "file-history",
                "编辑回滚文件快照",
                &["ntfs_compress"],
                "review",
                false,
            ),
            SubdirSpec::new(
                "todos",
                "todos",
                "任务清单记录",
                &["ntfs_compress"],
                "",
                false,
            ),
        ]
    }

    fn default_extra_roots(&self) -> Vec<ExtraRootSpec> {
        vec![ExtraRootSpec {
            name: "claude-local".into(),
            path: local_share().join("claude"),
            description: "Claude Code 本地版本二进制目录 (~/.local/share/claude，可裁剪旧版本仅保留最新 1 份)".into(),
            recommended_strategies: vec!["ntfs_compress".into()],
            cleanup_tier: "review".into(),
            clear_children_only: false,
            subdirs: vec![SubdirSpec::new(
                "versions",
                "versions",
                "Claude Code 历史安装版本二进制（保留最新 1 份即可回收旧版）",
                &["ntfs_compress"],
                "review",
                false,
            )],
        }]
    }

    fn discover_conversation_sources(&self, root: &Path) -> Vec<PathBuf> {
        collect_files_with_suffixes(&root.join("projects"), &[".jsonl"])
    }

    fn parse_source_file(&self, source_path: &Path, _root: &Path) -> Vec<SessionRecord> {
        let Ok(file) = File::open(source_path) else {
            return Vec::new();
        };
        let fallback_ts = iso_from_mtime(source_path);
        let raw_bytes = fs::metadata(source_path).map(|m| m.len()).unwrap_or(0);
        let mut session_id = source_path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "cl".into());
        let mut project_path = source_path
            .parent()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown".into());
        let mut title = String::new();
        let mut created_at = fallback_ts.clone();
        let mut updated_at = fallback_ts.clone();
        let mut messages = Vec::new();

        for (idx, line_res) in BufReader::new(file).lines().enumerate() {
            let Ok(line) = line_res else {
                break;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(obj) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            if let Some(sid) = obj.get("sessionId").and_then(Value::as_str) {
                session_id = sid.to_string();
            }
            if let Some(cwd) = obj.get("cwd").and_then(Value::as_str) {
                if !cwd.is_empty() {
                    project_path = cwd.to_string();
                }
            }
            let ts = normalize_timestamp(obj.get("timestamp"), &fallback_ts);
            if idx == 0 {
                created_at = ts.clone();
            }
            updated_at = ts.clone();

            let msg_obj = obj.get("message").filter(|v| v.is_object()).unwrap_or(&obj);
            let raw_role = msg_obj
                .get("role")
                .or_else(|| obj.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let role = match raw_role {
                "user" | "human" => "user",
                "assistant" | "ai" => "assistant",
                "tool" | "tool_result" => "tool",
                "system" => "system",
                _ => continue,
            };

            let text = match msg_obj.get("content") {
                Some(Value::String(s)) => s.trim().to_string(),
                Some(Value::Array(arr)) => {
                    let mut parts = Vec::new();
                    for chunk in arr {
                        if let Some(s) = chunk.as_str() {
                            if !s.trim().is_empty() {
                                parts.push(s.trim().to_string());
                            }
                        } else if let Some(s) = chunk
                            .get("text")
                            .or_else(|| chunk.get("content"))
                            .and_then(Value::as_str)
                        {
                            if !s.trim().is_empty() {
                                parts.push(s.trim().to_string());
                            }
                        }
                    }
                    parts.join("\n")
                }
                _ => String::new(),
            };
            if !text.is_empty() {
                if title.is_empty() && role == "user" {
                    title = text.lines().next().unwrap_or("").chars().take(80).collect();
                }
                messages.push(MessageRecord {
                    role: role.into(),
                    content: text,
                    timestamp: Some(ts),
                    seq: messages.len(),
                    ..Default::default()
                });
            }
        }

        if messages.is_empty() {
            return Vec::new();
        }
        vec![SessionRecord {
            tool_id: "claude_code".into(),
            session_id: format!("claude_code:{session_id}"),
            title: if title.is_empty() {
                format!(
                    "Claude Code {}",
                    session_id.chars().take(12).collect::<String>()
                )
            } else {
                title
            },
            project_path,
            source_path: source_path.to_string_lossy().into_owned(),
            created_at,
            updated_at,
            raw_bytes,
            messages,
            ..Default::default()
        }]
    }
}
