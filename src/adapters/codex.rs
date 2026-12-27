use crate::adapters::{
    collect_files_with_suffixes, home_dir, iso_from_mtime, normalize_i64_timestamp,
    normalize_timestamp, ExtraRootSpec, SubdirSpec, ToolAdapter,
};
use crate::models::{MessageRecord, SessionRecord};
use crate::sqlite_diag::open_readonly;
use serde_json::Value;
use std::collections::HashSet;
use std::env;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

pub struct CodexAdapter;

impl ToolAdapter for CodexAdapter {
    fn tool_id(&self) -> &'static str {
        "codex"
    }
    fn display_name(&self) -> &'static str {
        "Codex"
    }
    fn process_names(&self) -> &'static [&'static str] {
        &["codex.exe", "codex", "codex-computer-use.exe"]
    }

    fn default_root_path(&self) -> PathBuf {
        if let Ok(v) = env::var("CODEX_HOME") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        home_dir().join(".codex")
    }

    fn core_subdirs(&self) -> Vec<SubdirSpec> {
        vec![
            SubdirSpec::new(
                "visualizations",
                "visualizations",
                "数据可视化与临时构建缓存（易堆积异常 Gradle/JAR 产物，清理不影响对话文字）",
                &["safe_quarantine", "ntfs_compress"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "sessions",
                "sessions",
                "历史会话记录（.jsonl / .jsonl.zst，建议压缩或跨盘迁移）",
                &["ntfs_compress", "relocate_junction"],
                "review",
                false,
            ),
            SubdirSpec::new(
                "workspaces",
                "workspaces",
                "沙盒工作区与项目快照",
                &["ntfs_compress"],
                "",
                false,
            ),
            SubdirSpec::new(
                "worktrees",
                "worktrees",
                "Git 隔离工作树缓存",
                &["ntfs_compress", "safe_quarantine"],
                "review",
                false,
            ),
            SubdirSpec::new(
                ".tmp",
                ".tmp",
                "临时文件与插件解包缓存",
                &["safe_quarantine"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "cache",
                "cache",
                "远程插件目录与元数据缓存",
                &["safe_quarantine", "ntfs_compress"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "plugins-cache",
                "plugins/cache",
                "Codex 插件元数据与本地缓存（可安全清空重建）",
                &["safe_quarantine", "ntfs_compress"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "turn-diff-snapshots",
                "turn-diff-snapshots",
                "单轮对话 Diff 快照缓存（用于回看改动，清理不影响会话主记录）",
                &["safe_quarantine", "ntfs_compress"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "toolchains",
                "toolchains",
                "Codex 内置下载工具链（如 Dart SDK 等，不再使用时可隔离或迁移）",
                &["ntfs_compress", "relocate_junction", "safe_quarantine"],
                "review",
                false,
            ),
            SubdirSpec::new(
                ".sandbox-bin",
                ".sandbox-bin",
                "沙盒运行时与历史版本 command-runner（可仅保留最新 1 份裁剪旧版 runner）",
                &["ntfs_compress"],
                "review",
                false,
            ),
            SubdirSpec::new(
                "archived_sessions",
                "archived_sessions",
                "已归档历史会话目录",
                &["ntfs_compress", "safe_quarantine"],
                "review",
                false,
            ),
        ]
    }

    fn default_extra_roots(&self) -> Vec<ExtraRootSpec> {
        vec![ExtraRootSpec {
            name: "codex-runtimes".into(),
            path: home_dir().join(".cache").join("codex-runtimes"),
            description: "Codex 运行时与内置插件缓存 (~/.cache/codex-runtimes)".into(),
            recommended_strategies: vec!["ntfs_compress".into(), "safe_quarantine".into()],
            cleanup_tier: "review".into(),
            clear_children_only: false,
            subdirs: Vec::new(),
        }]
    }

    fn discover_conversation_sources(&self, root: &Path) -> Vec<PathBuf> {
        let mut sources = collect_files_with_suffixes(&root.join("sessions"), &[".jsonl", ".jsonl.zst"]);
        if let Ok(rd) = fs::read_dir(root) {
            let mut dbs: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .map(|n| {
                                let low = n.to_ascii_lowercase();
                                low.starts_with("thread_history")
                                    && (low.ends_with(".sqlite")
                                        || low.ends_with(".sqlite3")
                                        || low.ends_with(".db"))
                            })
                            .unwrap_or(false)
                })
                .collect();
            dbs.sort();
            sources.extend(dbs);
        }
        sources
    }

    fn parse_source_file(&self, source_path: &Path, _root: &Path) -> Vec<SessionRecord> {
        let lower = source_path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if lower.ends_with(".jsonl") || lower.ends_with(".jsonl.zst") {
            parse_jsonl(source_path).into_iter().collect()
        } else if lower.ends_with(".sqlite") || lower.ends_with(".sqlite3") || lower.ends_with(".db")
        {
            parse_thread_history_sqlite(source_path)
        } else {
            Vec::new()
        }
    }
}

fn extract_codex_message(obj: &Value, payload: &Value) -> (String, String) {
    let raw_role = payload
        .get("role")
        .or_else(|| obj.get("role"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let p_type = payload
        .get("type")
        .or_else(|| obj.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("");

    if matches!(p_type, "function_call_output" | "tool_output" | "tool_result") {
        let out = payload
            .get("output")
            .or_else(|| payload.get("content"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        return ("tool".into(), out);
    }

    let role = if matches!(raw_role, "user" | "human") || matches!(p_type, "userMessage" | "user_message") {
        "user"
    } else if matches!(raw_role, "tool" | "function") {
        "tool"
    } else if raw_role == "system" {
        "system"
    } else {
        "assistant"
    };

    let content = payload.get("content").or_else(|| payload.get("text"));
    let text = match content {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Array(arr)) => {
            let mut parts = Vec::new();
            for part in arr {
                if let Some(s) = part.as_str() {
                    if !s.trim().is_empty() {
                        parts.push(s.trim().to_string());
                    }
                } else if let Some(map) = part.as_object() {
                    let txt = map
                        .get("text")
                        .or_else(|| map.get("input_text"))
                        .or_else(|| map.get("output_text"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if !txt.trim().is_empty() {
                        parts.push(txt.trim().to_string());
                    }
                }
            }
            parts.join("\n")
        }
        _ => String::new(),
    };
    (role.to_string(), text)
}

fn parse_jsonl(source_path: &Path) -> Option<SessionRecord> {
    let fallback_ts = iso_from_mtime(source_path);
    let raw_bytes = fs::metadata(source_path).map(|m| m.len()).unwrap_or(0);
    let file = File::open(source_path).ok()?;
    let lower = source_path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    let reader: Box<dyn BufRead> = if lower.ends_with(".jsonl.zst") {
        let dec = zstd::stream::read::Decoder::new(file).ok()?;
        Box::new(BufReader::new(dec))
    } else {
        Box::new(BufReader::new(file))
    };

    let mut session_id = source_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    for suffix in [".jsonl.zst", ".jsonl"] {
        if session_id.to_ascii_lowercase().ends_with(suffix) {
            let new_len = session_id.len() - suffix.len();
            session_id.truncate(new_len);
            break;
        }
    }

    let mut project_path = String::new();
    let mut title = String::new();
    let mut created_at = fallback_ts.clone();
    let mut updated_at = fallback_ts.clone();
    let mut messages = Vec::new();

    for (idx, line_res) in reader.lines().enumerate() {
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
        if !obj.is_object() {
            continue;
        }

        let ts = normalize_timestamp(
            obj.get("timestamp").or_else(|| obj.get("created_at")),
            &fallback_ts,
        );
        if idx == 0 {
            created_at = ts.clone();
        }
        updated_at = ts.clone();

        let obj_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
        let payload = obj.get("payload").filter(|v| v.is_object()).unwrap_or(&obj);
        if obj_type == "session_meta" {
            if let Some(id) = payload.get("id").and_then(Value::as_str) {
                session_id = id.to_string();
            }
            if let Some(cwd) = payload
                .get("cwd")
                .or_else(|| payload.get("project_path"))
                .and_then(Value::as_str)
            {
                project_path = cwd.to_string();
            }
            continue;
        }

        let (role, text) = extract_codex_message(&obj, payload);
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
        return None;
    }

    Some(SessionRecord {
        tool_id: "codex".into(),
        session_id: format!("codex:{session_id}"),
        title: if title.is_empty() {
            format!("Codex Session {}", &session_id.chars().take(12).collect::<String>())
        } else {
            title
        },
        project_path: if project_path.is_empty() {
            "unknown".into()
        } else {
            project_path
        },
        source_path: source_path.to_string_lossy().into_owned(),
        created_at,
        updated_at,
        raw_bytes,
        messages,
        ..Default::default()
    })
}

fn parse_thread_history_sqlite(db_path: &Path) -> Vec<SessionRecord> {
    let fallback_ts = iso_from_mtime(db_path);
    let Ok(con) = open_readonly(db_path) else {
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
    if tables.contains("threads") && tables.contains("messages") {
        if let Ok(mut stmt) =
            con.prepare("SELECT id, title, cwd, created_at, updated_at FROM threads;")
        {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<i64>>(3).ok().flatten(),
                    r.get::<_, Option<i64>>(4).ok().flatten(),
                ))
            }) {
                for row in rows.flatten() {
                    let (tid, title, cwd, created, updated) = row;
                    let mut msgs = Vec::new();
                    if let Ok(mut ms) = con.prepare(
                        "SELECT role, content, created_at FROM messages WHERE thread_id = ?1 ORDER BY rowid ASC;",
                    ) {
                        if let Ok(mrows) = ms.query_map([&tid], |mr| {
                            Ok((
                                mr.get::<_, Option<String>>(0)?,
                                mr.get::<_, Option<String>>(1)?,
                                mr.get::<_, Option<i64>>(2).ok().flatten(),
                            ))
                        }) {
                            for (i, mr) in mrows.flatten().enumerate() {
                                let content = mr.1.unwrap_or_default().trim().to_string();
                                if !content.is_empty() {
                                    msgs.push(MessageRecord {
                                        role: mr.0.unwrap_or_else(|| "assistant".into()),
                                        content,
                                        timestamp: Some(normalize_i64_timestamp(mr.2, &fallback_ts)),
                                        seq: i,
                                        ..Default::default()
                                    });
                                }
                            }
                        }
                    }
                    if !msgs.is_empty() {
                        let raw_bytes: u64 = msgs.iter().map(|m| m.content.len() as u64).sum();
                        out.push(SessionRecord {
                            tool_id: "codex".into(),
                            session_id: format!("codex:thread:{tid}"),
                            title: title.unwrap_or_else(|| {
                                format!("Codex Thread {}", tid.chars().take(10).collect::<String>())
                            }),
                            project_path: cwd.unwrap_or_else(|| "unknown".into()),
                            source_path: db_path.to_string_lossy().into_owned(),
                            created_at: normalize_i64_timestamp(created, &fallback_ts),
                            updated_at: normalize_i64_timestamp(updated, &fallback_ts),
                            raw_bytes,
                            messages: msgs,
                            ..Default::default()
                        });
                    }
                }
            }
        }
    } else if tables.contains("thread_items") {
        let tids: Vec<String> = con
            .prepare("SELECT DISTINCT thread_id FROM thread_items;")
            .ok()
            .and_then(|mut s| {
                s.query_map([], |r| r.get::<_, String>(0))
                    .ok()
                    .map(|rows| rows.flatten().collect())
            })
            .unwrap_or_default();

        for tid in tids {
            let mut msgs = Vec::new();
            let mut title = String::new();
            let mut created_at = fallback_ts.clone();
            let mut updated_at = fallback_ts.clone();

            if let Ok(mut stmt) = con.prepare(
                "SELECT item_type, item_json, created_at_ms FROM thread_items \
                 WHERE thread_id = ?1 AND item_type IN ('userMessage', 'agentMessage', 'assistantMessage') \
                 ORDER BY rollout_ordinal ASC;",
            ) {
                if let Ok(rows) = stmt.query_map([&tid], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                    ))
                }) {
                    for row in rows.flatten() {
                        let (item_type, raw_json, ts_ms) = row;
                        let Some(json_str) = raw_json else {
                            continue;
                        };
                        let Ok(item) = serde_json::from_str::<Value>(&json_str) else {
                            continue;
                        };
                        let (mut role, text) = extract_codex_message(&item, &item);
                        if item_type == "userMessage" {
                            role = "user".into();
                        } else if matches!(item_type.as_str(), "agentMessage" | "assistantMessage") {
                            role = "assistant".into();
                        }
                        if text.is_empty() {
                            continue;
                        }
                        let ts = normalize_i64_timestamp(ts_ms, &fallback_ts);
                        if msgs.is_empty() {
                            created_at = ts.clone();
                        }
                        updated_at = ts.clone();
                        if title.is_empty() && role == "user" {
                            title = text.lines().next().unwrap_or("").chars().take(80).collect();
                        }
                        msgs.push(MessageRecord {
                            role,
                            content: text,
                            timestamp: Some(ts),
                            seq: msgs.len(),
                            ..Default::default()
                        });
                    }
                }
            }
            if !msgs.is_empty() {
                let raw_bytes: u64 = msgs.iter().map(|m| m.content.len() as u64).sum();
                out.push(SessionRecord {
                    tool_id: "codex".into(),
                    session_id: format!("codex:thread:{tid}"),
                    title: if title.is_empty() {
                        format!("Codex Thread {}", tid.chars().take(12).collect::<String>())
                    } else {
                        title
                    },
                    project_path: "unknown".into(),
                    source_path: db_path.to_string_lossy().into_owned(),
                    created_at,
                    updated_at,
                    raw_bytes,
                    messages: msgs,
                    ..Default::default()
                });
            }
        }
    }
    out
}
