use crate::adapters::{
    appdata_local, appdata_roaming, collect_files_with_suffixes, home_dir, iso_from_mtime,
    normalize_timestamp, ExtraRootSpec, SubdirSpec, ToolAdapter,
};
use crate::models::{MessageRecord, SessionRecord};
use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

pub struct WorkBuddyAdapter;

impl ToolAdapter for WorkBuddyAdapter {
    fn tool_id(&self) -> &'static str {
        "workbuddy"
    }
    fn display_name(&self) -> &'static str {
        "WorkBuddy"
    }
    fn process_names(&self) -> &'static [&'static str] {
        &["WorkBuddy.exe", "workbuddy"]
    }

    fn default_root_path(&self) -> PathBuf {
        home_dir().join(".workbuddy")
    }

    fn core_subdirs(&self) -> Vec<SubdirSpec> {
        vec![
            SubdirSpec::new(
                "binaries",
                "binaries",
                "内置 Node/Python 运行时（切勿删除）",
                &["ntfs_compress"],
                "",
                false,
            ),
            SubdirSpec::new(
                "workspace_sessions",
                "workspace/sessions",
                "会话文件修改快照 (modify_backup_v2)",
                &["ntfs_compress"],
                "review",
                false,
            ),
            SubdirSpec::new(
                "app_session",
                "app/session",
                "应用会话状态数据",
                &["ntfs_compress"],
                "review",
                false,
            ),
            SubdirSpec::new(
                "logs",
                "logs",
                "历史运行日志（可安全隔离清理）",
                &["safe_quarantine", "ntfs_compress"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "plugins_cache",
                "plugins/cache",
                "插件下载缓存",
                &["safe_quarantine"],
                "safe",
                true,
            ),
        ]
    }

    fn default_extra_roots(&self) -> Vec<ExtraRootSpec> {
        vec![
            ExtraRootSpec {
                name: "workbuddy-updater".into(),
                path: appdata_local().join("@genieworkbuddy-desktop-updater"),
                description: "更新安装包残留 (installer.exe，安装后无需保留)".into(),
                recommended_strategies: vec!["safe_quarantine".into()],
                cleanup_tier: "safe".into(),
                clear_children_only: true,
                subdirs: Vec::new(),
            },
            ExtraRootSpec {
                name: "workbuddy-roaming".into(),
                path: appdata_roaming().join("WorkBuddy"),
                description: "Electron WebStorage 与 CachedData 缓存（可安全重建）".into(),
                recommended_strategies: vec!["safe_quarantine".into(), "ntfs_compress".into()],
                cleanup_tier: "safe".into(),
                clear_children_only: true,
                subdirs: Vec::new(),
            },
        ]
    }

    fn discover_conversation_sources(&self, root: &Path) -> Vec<PathBuf> {
        let mut sources = collect_files_with_suffixes(&root.join("app").join("session"), &[".jsonl"]);
        sources.extend(collect_files_with_suffixes(
            &root.join("workspace").join("sessions"),
            &[".jsonl"],
        ));
        sources.sort();
        sources
    }

    fn parse_source_file(&self, source_path: &Path, _root: &Path) -> Vec<SessionRecord> {
        let Ok(file) = File::open(source_path) else {
            return Vec::new();
        };
        let fallback_ts = iso_from_mtime(source_path);
        let raw_bytes = fs::metadata(source_path).map(|m| m.len()).unwrap_or(0);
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
            let ts = normalize_timestamp(
                obj.get("timestamp").or_else(|| obj.get("created_at")),
                &fallback_ts,
            );
            if idx == 0 {
                created_at = ts.clone();
            }
            updated_at = ts.clone();
            let mut role = obj
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("assistant")
                .to_ascii_lowercase();
            if !matches!(role.as_str(), "user" | "assistant" | "tool" | "system") {
                role = "assistant".into();
            }
            let text = obj
                .get("content")
                .or_else(|| obj.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if !text.is_empty() {
                if title.is_empty() && role == "user" {
                    title = text.lines().next().unwrap_or("").chars().take(80).collect();
                }
                messages.push(MessageRecord {
                    role,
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
        let sid = source_path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "wb".into());
        vec![SessionRecord {
            tool_id: "workbuddy".into(),
            session_id: format!("workbuddy:{sid}"),
            title: if title.is_empty() {
                format!("WorkBuddy {}", sid.chars().take(12).collect::<String>())
            } else {
                title
            },
            project_path: "workbuddy".into(),
            source_path: source_path.to_string_lossy().into_owned(),
            created_at,
            updated_at,
            raw_bytes,
            messages,
            ..Default::default()
        }]
    }
}
