use crate::adapters::{
    appdata_local, appdata_roaming, home_dir, iso_from_mtime, normalize_timestamp, ExtraRootSpec,
    SubdirSpec, ToolAdapter,
};
use crate::models::{MessageRecord, SessionRecord};
use crate::sqlite_diag::open_readonly;
use rusqlite::Connection;
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

pub struct CursorAdapter;

impl ToolAdapter for CursorAdapter {
    fn tool_id(&self) -> &'static str {
        "cursor"
    }
    fn display_name(&self) -> &'static str {
        "Cursor"
    }
    fn process_names(&self) -> &'static [&'static str] {
        &["Cursor.exe", "cursor", "cursor-agent.exe", "grok-agents", "grok-agents.exe"]
    }

    fn default_root_path(&self) -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            return home_dir()
                .join("Library")
                .join("Application Support")
                .join("Cursor");
        }
        appdata_roaming().join("Cursor")
    }

    fn core_subdirs(&self) -> Vec<SubdirSpec> {
        vec![
            SubdirSpec::new(
                "globalStorage",
                "User/globalStorage",
                "全局状态库（核心大头 state.vscdb，含 agentKv/bubbleId）",
                &["sqlite_vacuum", "ntfs_compress"],
                "review",
                false,
            ),
            SubdirSpec::new(
                "snapshots",
                "snapshots",
                "代码库与 Agent 检查点快照（含大型 Git pack 与残留 .tmp，关闭后可安全隔离）",
                &["safe_quarantine", "ntfs_compress"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "workspaceStorage",
                "User/workspaceStorage",
                "各工作区独立状态与上下文缓存",
                &["ntfs_compress", "sqlite_vacuum"],
                "review",
                false,
            ),
            SubdirSpec::new(
                "CachedData",
                "CachedData",
                "V8 字节码编译缓存（可自动重建）",
                &["safe_quarantine"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "History",
                "User/History",
                "本地文件编辑历史快照",
                &["ntfs_compress"],
                "review",
                false,
            ),
            SubdirSpec::new(
                "WebStorage",
                "WebStorage",
                "Electron WebView 缓存",
                &["safe_quarantine"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "Partitions",
                "Partitions",
                "Electron WebView 分区缓存（可安全清空重建）",
                &["safe_quarantine"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "logs",
                "logs",
                "客户端运行诊断日志（可安全清空）",
                &["safe_quarantine"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "GPUCache",
                "GPUCache",
                "Electron GPU 着色器缓存（可自动重建）",
                &["safe_quarantine"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "Cache",
                "Cache",
                "Electron HTTP/资源缓存（可自动重建）",
                &["safe_quarantine"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "CachedExtensionVSIXs",
                "CachedExtensionVSIXs",
                "已安装扩展缓存包",
                &["safe_quarantine"],
                "safe",
                true,
            ),
        ]
    }

    fn core_subdirs_for(&self, root: &Path) -> Vec<SubdirSpec> {
        if root.join("globalStorage").exists() && !root.join("User").join("globalStorage").exists() {
            return vec![
                SubdirSpec::new(
                    "globalStorage",
                    "globalStorage",
                    "全局状态库（核心大头 state.vscdb）",
                    &["sqlite_vacuum", "ntfs_compress"],
                    "review",
                    false,
                ),
                SubdirSpec::new(
                    "workspaceStorage",
                    "workspaceStorage",
                    "各工作区独立状态与上下文缓存",
                    &["ntfs_compress", "sqlite_vacuum"],
                    "review",
                    false,
                ),
                SubdirSpec::new(
                    "History",
                    "History",
                    "本地文件编辑历史快照",
                    &["ntfs_compress"],
                    "review",
                    false,
                ),
            ];
        }
        self.core_subdirs()
    }

    fn default_extra_roots(&self) -> Vec<ExtraRootSpec> {
        vec![
            ExtraRootSpec {
                name: ".cursor".into(),
                path: home_dir().join(".cursor"),
                description: "扩展、项目 Agent Transcript 与 AI 追踪目录 (~/.cursor)".into(),
                recommended_strategies: vec!["ntfs_compress".into()],
                cleanup_tier: "review".into(),
                clear_children_only: false,
                subdirs: vec![
                    SubdirSpec::new(
                        "extensions",
                        "extensions",
                        "已安装扩展（注意排查同扩展多版本并存与隐藏临时目录）",
                        &["ntfs_compress"],
                        "",
                        false,
                    ),
                    SubdirSpec::new(
                        "projects",
                        "projects",
                        "项目级 Agent Transcript (.jsonl) 与 assets 图片缓存",
                        &["ntfs_compress"],
                        "review",
                        false,
                    ),
                    SubdirSpec::new(
                        "ai-tracking",
                        "ai-tracking",
                        "AI 代码生成追踪库（ai-code-tracking.db 易出现高空洞率，建议 VACUUM）",
                        &["sqlite_vacuum", "ntfs_compress"],
                        "",
                        false,
                    ),
                    SubdirSpec::new(
                        "browser-logs",
                        "browser-logs",
                        "内置浏览器日志",
                        &["safe_quarantine"],
                        "safe",
                        true,
                    ),
                ],
            },
            ExtraRootSpec {
                name: ".grok".into(),
                path: home_dir().join(".grok"),
                description: "Cursor 3.x Agent Host Daemon 数据目录 (~/.grok，进程名 grok-agents，含从 state.vscdb 迁移的历史会话)".into(),
                recommended_strategies: vec!["ntfs_compress".into(), "relocate_junction".into()],
                cleanup_tier: "review".into(),
                clear_children_only: false,
                subdirs: vec![
                    SubdirSpec::new(
                        "sessions",
                        "agent-host-daemon/sessions",
                        "Cursor 3.x Agent Host 会话库（含 migrated-from-renderer-cas 历史迁移副本，可按保留天数清理旧会话）",
                        &["ntfs_compress", "relocate_junction"],
                        "review",
                        false,
                    ),
                    SubdirSpec::new(
                        "versions",
                        "agent-host-daemon/versions",
                        "Agent Host Daemon 运行版本目录（可裁剪非 current 的旧版本）",
                        &["ntfs_compress"],
                        "review",
                        false,
                    ),
                    SubdirSpec::new(
                        "node-compile-cache",
                        "agent-host-daemon/node-compile-cache",
                        "Agent Host Node.js 编译缓存（可安全清空重建）",
                        &["safe_quarantine"],
                        "safe",
                        true,
                    ),
                ],
            },
            ExtraRootSpec {
                name: "cursor-agent".into(),
                path: appdata_local().join("cursor-agent"),
                description: "Cursor Agent 本地版本缓存".into(),
                recommended_strategies: vec!["ntfs_compress".into()],
                cleanup_tier: "review".into(),
                clear_children_only: false,
                subdirs: Vec::new(),
            },
        ]
    }

    fn discover_conversation_sources(&self, root: &Path) -> Vec<PathBuf> {
        let mut sources = Vec::new();
        let user_dir = if root.join("User").join("globalStorage").exists() {
            root.join("User")
        } else {
            root.to_path_buf()
        };
        let global_db = user_dir.join("globalStorage").join("state.vscdb");
        if global_db.is_file() {
            sources.push(global_db);
        }
        let ws_dir = user_dir.join("workspaceStorage");
        if let Ok(rd) = fs::read_dir(&ws_dir) {
            let mut ws_dbs: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path().join("state.vscdb"))
                .filter(|p| p.is_file())
                .collect();
            ws_dbs.sort();
            sources.extend(ws_dbs);
        }
        sources
    }

    fn parse_source_file(&self, source_path: &Path, _root: &Path) -> Vec<SessionRecord> {
        if !source_path.is_file() {
            return Vec::new();
        }
        let fallback_ts = iso_from_mtime(source_path);
        let project_path = infer_workspace_project(source_path);
        let Ok(con) = open_readonly(source_path) else {
            return Vec::new();
        };
        let tables: HashSet<String> = con
            .prepare("SELECT name FROM sqlite_master WHERE type='table';")
            .ok()
            .and_then(|mut s| {
                s.query_map([], |r| r.get::<_, String>(0))
                    .ok()
                    .map(|rows| rows.flatten().collect())
            })
            .unwrap_or_default();

        let mut out = Vec::new();
        if tables.contains("cursorDiskKV") {
            out.extend(parse_cursor_disk_kv(&con, source_path, &project_path, &fallback_ts));
        }
        if tables.contains("ItemTable") {
            out.extend(parse_item_table(&con, source_path, &project_path, &fallback_ts));
        }
        out
    }
}

fn infer_workspace_project(db_path: &Path) -> String {
    if let Some(parent) = db_path.parent() {
        let ws_json = parent.join("workspace.json");
        if let Ok(txt) = fs::read_to_string(&ws_json) {
            if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                if let Some(s) = v
                    .get("folder")
                    .or_else(|| v.get("workspace"))
                    .and_then(Value::as_str)
                {
                    if !s.is_empty() {
                        return s.to_string();
                    }
                }
            }
        }
        let pname = parent.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if pname == "globalStorage" {
            return "global".into();
        }
        if !pname.is_empty() {
            return pname;
        }
    }
    "global".into()
}

fn map_cursor_role(raw: Option<&Value>) -> String {
    match raw {
        Some(Value::Number(n)) => match n.as_i64() {
            Some(1) => "user".into(),
            Some(2) => "assistant".into(),
            Some(3) => "tool".into(),
            _ => "assistant".into(),
        },
        Some(Value::String(s)) => match s.as_str() {
            "user" | "human" => "user".into(),
            "ai" | "assistant" | "bot" => "assistant".into(),
            "tool" | "tool_result" | "function" => "tool".into(),
            "system" => "system".into(),
            _ => "assistant".into(),
        },
        _ => "assistant".into(),
    }
}

fn extract_text(item: &Value) -> String {
    for field in ["text", "rawText", "content", "message", "code"] {
        match item.get(field) {
            Some(Value::String(s)) if !s.trim().is_empty() => return s.trim().to_string(),
            Some(Value::Array(arr)) => {
                let mut parts = Vec::new();
                for chunk in arr {
                    if let Some(s) = chunk.as_str() {
                        if !s.trim().is_empty() {
                            parts.push(s.trim().to_string());
                        }
                    } else if let Some(s) = chunk.get("text").and_then(Value::as_str) {
                        if !s.trim().is_empty() {
                            parts.push(s.trim().to_string());
                        }
                    }
                }
                if !parts.is_empty() {
                    return parts.join("\n");
                }
            }
            _ => {}
        }
    }
    String::new()
}

fn value_as_string(val: rusqlite::types::Value) -> String {
    match val {
        rusqlite::types::Value::Text(s) => s,
        rusqlite::types::Value::Blob(b) => String::from_utf8_lossy(&b).into_owned(),
        _ => String::new(),
    }
}

fn parse_cursor_disk_kv(
    con: &Connection,
    source_path: &Path,
    project_path: &str,
    fallback_ts: &str,
) -> Vec<SessionRecord> {
    let mut out = Vec::new();
    let Ok(mut comp_stmt) = con.prepare(
        "SELECT key, value FROM cursorDiskKV WHERE key >= 'composerData:' AND key < 'composerData;';",
    ) else {
        return out;
    };
    let Ok(mut bubble_stmt) =
        con.prepare("SELECT value FROM cursorDiskKV WHERE key >= ?1 AND key < ?2;")
    else {
        return out;
    };

    let Ok(rows) = comp_stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, rusqlite::types::Value>(1)?))
    }) else {
        return out;
    };

    for row in rows.flatten() {
        let (key, raw_val) = row;
        let composer_id = key.split_once(':').map(|(_, id)| id).unwrap_or(&key);
        let val_str = value_as_string(raw_val);
        let mut raw_bytes = val_str.len() as u64;
        let Ok(data) = serde_json::from_str::<Value>(&val_str) else {
            continue;
        };
        if !data.is_object() {
            continue;
        }
        let title = data
            .get("name")
            .or_else(|| data.get("title"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                format!(
                    "Cursor Composer {}",
                    composer_id.chars().take(8).collect::<String>()
                )
            });
        let created_at = normalize_timestamp(data.get("createdAt"), fallback_ts);
        let updated_at = normalize_timestamp(
            data.get("lastUpdatedAt").or_else(|| data.get("updatedAt")),
            &created_at,
        );

        let mut messages = Vec::new();
        let inline_msgs = data
            .get("conversation")
            .or_else(|| data.get("messages"))
            .and_then(Value::as_array);

        if let Some(arr) = inline_msgs.filter(|a| !a.is_empty()) {
            for (idx, item) in arr.iter().enumerate() {
                if !item.is_object() {
                    continue;
                }
                let role = map_cursor_role(item.get("type").or_else(|| item.get("role")));
                let text = extract_text(item);
                if text.is_empty() {
                    continue;
                }
                let ts = normalize_timestamp(
                    item.get("timestamp").or_else(|| item.get("createdAt")),
                    &updated_at,
                );
                messages.push(MessageRecord {
                    role,
                    content: text,
                    timestamp: Some(ts),
                    seq: idx,
                    ..Default::default()
                });
            }
        } else {
            let prefix = format!("bubbleId:{composer_id}:");
            let upper = format!("bubbleId:{composer_id};");
            if let Ok(brows) = bubble_stmt.query_map([&prefix, &upper], |r| {
                r.get::<_, rusqlite::types::Value>(0)
            }) {
                for bval in brows.flatten() {
                    let bstr = value_as_string(bval);
                    raw_bytes += bstr.len() as u64;
                    let Ok(bobj) = serde_json::from_str::<Value>(&bstr) else {
                        continue;
                    };
                    if !bobj.is_object() {
                        continue;
                    }
                    let role = map_cursor_role(bobj.get("type").or_else(|| bobj.get("role")));
                    let text = extract_text(&bobj);
                    if text.is_empty() {
                        continue;
                    }
                    let ts = normalize_timestamp(
                        bobj.get("timestamp").or_else(|| bobj.get("createdAt")),
                        &updated_at,
                    );
                    messages.push(MessageRecord {
                        role,
                        content: text,
                        timestamp: Some(ts),
                        seq: messages.len(),
                        ..Default::default()
                    });
                }
            }
        }

        if !messages.is_empty() {
            let ws_path = data
                .get("workspacePath")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(project_path)
                .to_string();
            out.push(SessionRecord {
                tool_id: "cursor".into(),
                session_id: format!("cursor:{composer_id}"),
                title,
                project_path: ws_path,
                source_path: source_path.to_string_lossy().into_owned(),
                created_at,
                updated_at,
                raw_bytes,
                messages,
                ..Default::default()
            });
        }
    }
    out
}

fn parse_item_table(
    con: &Connection,
    source_path: &Path,
    project_path: &str,
    fallback_ts: &str,
) -> Vec<SessionRecord> {
    let mut out = Vec::new();
    let Ok(mut stmt) = con.prepare(
        "SELECT key, value FROM ItemTable WHERE key IN ('workbench.panel.aichat.view.aichat.chatdata');",
    ) else {
        return out;
    };
    let Ok(rows) = stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, rusqlite::types::Value>(1)?))
    }) else {
        return out;
    };

    let parent_name = source_path
        .parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "global".into());

    for row in rows.flatten() {
        let (_key, raw_val) = row;
        let val_str = value_as_string(raw_val);
        let Ok(data) = serde_json::from_str::<Value>(&val_str) else {
            continue;
        };
        let Some(tabs) = data.get("tabs").and_then(Value::as_array) else {
            continue;
        };
        for tab in tabs {
            let tab_id = tab
                .get("tabId")
                .or_else(|| tab.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("tab");
            let title = tab
                .get("chatTitle")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("Cursor Chat {}", tab_id.chars().take(8).collect::<String>()));
            let created_at = normalize_timestamp(tab.get("timestamp"), fallback_ts);
            let mut messages = Vec::new();
            if let Some(bubbles) = tab.get("bubbles").and_then(Value::as_array) {
                for (idx, bubble) in bubbles.iter().enumerate() {
                    let role = map_cursor_role(bubble.get("type").or_else(|| bubble.get("role")));
                    let text = extract_text(bubble);
                    if !text.is_empty() {
                        messages.push(MessageRecord {
                            role,
                            content: text,
                            timestamp: Some(created_at.clone()),
                            seq: idx,
                            ..Default::default()
                        });
                    }
                }
            }
            if !messages.is_empty() {
                let raw_bytes = serde_json::to_string(tab).map(|s| s.len() as u64).unwrap_or(0);
                out.push(SessionRecord {
                    tool_id: "cursor".into(),
                    session_id: format!("cursor:chat:{parent_name}:{tab_id}"),
                    title,
                    project_path: project_path.to_string(),
                    source_path: source_path.to_string_lossy().into_owned(),
                    created_at: created_at.clone(),
                    updated_at: created_at,
                    raw_bytes,
                    messages,
                    ..Default::default()
                });
            }
        }
    }
    out
}
