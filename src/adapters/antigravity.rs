use crate::adapters::{
    appdata_roaming, home_dir, iso_from_mtime, normalize_timestamp, ExtraRootSpec, SubdirSpec,
    ToolAdapter,
};
use crate::models::{MessageRecord, SessionRecord};
use regex::Regex;
use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub struct AntigravityAdapter;

fn user_req_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>").unwrap())
}

impl ToolAdapter for AntigravityAdapter {
    fn tool_id(&self) -> &'static str {
        "antigravity"
    }
    fn display_name(&self) -> &'static str {
        "Antigravity"
    }
    fn process_names(&self) -> &'static [&'static str] {
        &["Antigravity.exe", "antigravity", "language_server_windows_x64.exe"]
    }

    fn default_root_path(&self) -> PathBuf {
        home_dir().join(".gemini").join("antigravity")
    }

    fn core_subdirs(&self) -> Vec<SubdirSpec> {
        vec![
            SubdirSpec::new(
                "brain",
                "brain",
                "会话工作目录（含 .system_generated 日志/截图、browser_sandbox 与 scratch 草稿）",
                &["ntfs_compress", "relocate_junction"],
                "review",
                false,
            ),
            SubdirSpec::new(
                "conversations",
                "conversations",
                "会话数据目录 (*.pb / *.db，开启 NTFS 压缩收益极高)",
                &["ntfs_compress", "relocate_junction"],
                "review",
                false,
            ),
            SubdirSpec::new(
                "implicit",
                "implicit",
                "隐式后台上下文轨迹记录（非主对话，可压缩或按需隔离）",
                &["ntfs_compress", "safe_quarantine"],
                "review",
                false,
            ),
            SubdirSpec::new(
                "scratch",
                "scratch",
                "根目录工作草稿区（确认无留存项目后再清理）",
                &["ntfs_compress", "safe_quarantine"],
                "review",
                false,
            ),
            SubdirSpec::new(
                "browser_recordings",
                "browser_recordings",
                "浏览器操作录制缓存（可安全隔离清理）",
                &["safe_quarantine"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "crashes",
                "crashes",
                "崩溃转储与诊断日志",
                &["safe_quarantine"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "cache",
                "cache",
                "本地临时缓存",
                &["safe_quarantine"],
                "safe",
                true,
            ),
        ]
    }

    fn default_extra_roots(&self) -> Vec<ExtraRootSpec> {
        vec![
            ExtraRootSpec {
                name: "antigravity-backup".into(),
                path: home_dir().join(".gemini").join("antigravity-backup"),
                description: "旧版目录备份 (~/.gemini/antigravity-backup，确认无需回滚可隔离)".into(),
                recommended_strategies: vec!["safe_quarantine".into()],
                cleanup_tier: "safe".into(),
                clear_children_only: false,
                subdirs: Vec::new(),
            },
            ExtraRootSpec {
                name: "antigravity-roaming".into(),
                path: appdata_roaming().join("Antigravity"),
                description: "Electron 桌面客户端缓存与配置 (AppData/Roaming/Antigravity)".into(),
                recommended_strategies: vec!["ntfs_compress".into()],
                cleanup_tier: "review".into(),
                clear_children_only: false,
                subdirs: Vec::new(),
            },
            ExtraRootSpec {
                name: "antigravity-browser-profile".into(),
                path: home_dir().join(".gemini").join("antigravity-browser-profile"),
                description: "内置浏览器 Profile 缓存".into(),
                recommended_strategies: vec!["ntfs_compress".into()],
                cleanup_tier: "review".into(),
                clear_children_only: false,
                subdirs: Vec::new(),
            },
        ]
    }

    fn discover_conversation_sources(&self, root: &Path) -> Vec<PathBuf> {
        let brain = root.join("brain");
        let Ok(rd) = fs::read_dir(&brain) else {
            return Vec::new();
        };
        let mut sources: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path().join(".system_generated").join("logs").join("transcript.jsonl"))
            .filter(|p| p.is_file())
            .collect();
        sources.sort();
        sources
    }

    fn parse_source_file(&self, source_path: &Path, _root: &Path) -> Vec<SessionRecord> {
        let Ok(file) = File::open(source_path) else {
            return Vec::new();
        };
        let fallback_ts = iso_from_mtime(source_path);
        let raw_bytes = fs::metadata(source_path).map(|m| m.len()).unwrap_or(0);
        let conv_id = source_path
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown".into());

        let mut messages = Vec::new();
        let mut title = String::new();
        let mut created_at = fallback_ts.clone();
        let mut updated_at = fallback_ts.clone();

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
            let ts = normalize_timestamp(obj.get("created_at"), &fallback_ts);
            if idx == 0 {
                created_at = ts.clone();
            }
            updated_at = ts.clone();

            let step_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
            let source = obj.get("source").and_then(Value::as_str).unwrap_or("");
            if step_type == "USER_INPUT" || source == "USER_EXPLICIT" {
                let raw_c = obj.get("content").and_then(Value::as_str).unwrap_or("").trim();
                let text = user_req_re()
                    .captures(raw_c)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().trim().to_string())
                    .unwrap_or_else(|| raw_c.to_string());
                if !text.is_empty() {
                    if title.is_empty() {
                        title = text.lines().next().unwrap_or("").chars().take(80).collect();
                    }
                    messages.push(MessageRecord {
                        role: "user".into(),
                        content: text,
                        timestamp: Some(ts),
                        seq: messages.len(),
                        ..Default::default()
                    });
                }
            } else if step_type == "PLANNER_RESPONSE" {
                let text = obj
                    .get("response")
                    .or_else(|| obj.get("content"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !text.is_empty() {
                    messages.push(MessageRecord {
                        role: "assistant".into(),
                        content: text,
                        timestamp: Some(ts),
                        seq: messages.len(),
                        ..Default::default()
                    });
                }
            } else if step_type == "GENERIC" {
                let text = obj.get("content").and_then(Value::as_str).unwrap_or("").trim();
                if !text.is_empty() {
                    messages.push(MessageRecord {
                        role: "tool".into(),
                        content: text.chars().take(4000).collect(),
                        timestamp: Some(ts),
                        seq: messages.len(),
                        ..Default::default()
                    });
                }
            }
        }

        if messages.is_empty() {
            return Vec::new();
        }
        vec![SessionRecord {
            tool_id: "antigravity".into(),
            session_id: format!("antigravity:{conv_id}"),
            title: if title.is_empty() {
                format!("Antigravity {}", conv_id.chars().take(12).collect::<String>())
            } else {
                title
            },
            project_path: "antigravity".into(),
            source_path: source_path.to_string_lossy().into_owned(),
            created_at,
            updated_at,
            raw_bytes,
            messages,
            ..Default::default()
        }]
    }
}
