use crate::adapters::{
    appdata_local, appdata_roaming, collect_files_with_suffixes, home_dir, iso_from_mtime,
    local_share, normalize_i64_timestamp, normalize_timestamp, ExtraRootSpec, SubdirSpec,
    ToolAdapter,
};
use crate::models::{MessageRecord, SessionRecord};
use crate::sqlite_diag::open_readonly;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

pub struct OpenCodeAdapter;

impl ToolAdapter for OpenCodeAdapter {
    fn tool_id(&self) -> &'static str {
        "opencode"
    }
    fn display_name(&self) -> &'static str {
        "OpenCode"
    }
    fn process_names(&self) -> &'static [&'static str] {
        &["opencode.exe", "opencode", "opencode-cli.exe", "ai.opencode.desktop.exe"]
    }

    fn default_root_path(&self) -> PathBuf {
        local_share().join("opencode")
    }

    fn core_subdirs(&self) -> Vec<SubdirSpec> {
        vec![
            SubdirSpec::new(
                "storage",
                "storage",
                "JSON 会话与消息块存储目录（若 opencode.db 已启用，通常为迁移前遗留副本）",
                &["safe_quarantine", "ntfs_compress"],
                "review",
                false,
            ),
            SubdirSpec::new(
                "snapshot",
                "snapshot",
                "内部 Git 影子回滚快照（清空仅影响旧会话 /undo，可在 opencode.jsonc 设 snapshots:false）",
                &["safe_quarantine", "ntfs_compress"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "log",
                "log",
                "本地运行日志",
                &["safe_quarantine", "ntfs_compress"],
                "safe",
                true,
            ),
            SubdirSpec::new(
                "bin",
                "bin",
                "LSP 语言服务缓存 (eslint / jdtls 等)",
                &["ntfs_compress"],
                "",
                false,
            ),
        ]
    }

    fn default_extra_roots(&self) -> Vec<ExtraRootSpec> {
        vec![
            ExtraRootSpec {
                name: "opencode-cache".into(),
                path: home_dir().join(".cache").join("opencode"),
                description: "插件与依赖缓存 (~/.cache/opencode，易出现多份重复插件，可安全清空重建)".into(),
                recommended_strategies: vec!["safe_quarantine".into(), "ntfs_compress".into()],
                cleanup_tier: "safe".into(),
                clear_children_only: true,
                subdirs: Vec::new(),
            },
            ExtraRootSpec {
                name: "opencodedesktop-updater".into(),
                path: appdata_local().join("@opencodedesktop-updater"),
                description: "桌面端更新安装包残留 (installer.exe)".into(),
                recommended_strategies: vec!["safe_quarantine".into()],
                cleanup_tier: "safe".into(),
                clear_children_only: true,
                subdirs: Vec::new(),
            },
            ExtraRootSpec {
                name: "opencode-aidesktop-updater".into(),
                path: appdata_local().join("@opencode-aidesktop-updater"),
                description: "AI 桌面端更新安装包残留 (installer.exe / pending)".into(),
                recommended_strategies: vec!["safe_quarantine".into()],
                cleanup_tier: "safe".into(),
                clear_children_only: true,
                subdirs: Vec::new(),
            },
            ExtraRootSpec {
                name: "ai.opencode.desktop".into(),
                path: appdata_roaming().join("ai.opencode.desktop"),
                description: "桌面端 CLI 缓存与浏览器缓存".into(),
                recommended_strategies: vec!["ntfs_compress".into()],
                cleanup_tier: "review".into(),
                clear_children_only: false,
                subdirs: Vec::new(),
            },
        ]
    }

    fn discover_conversation_sources(&self, root: &Path) -> Vec<PathBuf> {
        let mut sources = Vec::new();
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
                                low.ends_with(".db") || low.ends_with(".sqlite") || low.ends_with(".sqlite3")
                            })
                            .unwrap_or(false)
                })
                .collect();
            dbs.sort();
            sources.extend(dbs);
        }
        sources.extend(collect_files_with_suffixes(&root.join("storage"), &[".json"]));
        sources
    }

    fn parse_source_file(&self, source_path: &Path, _root: &Path) -> Vec<SessionRecord> {
        let lower = source_path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if lower.ends_with(".json") {
            parse_json_session(source_path).into_iter().collect()
        } else if lower.ends_with(".db") || lower.ends_with(".sqlite") || lower.ends_with(".sqlite3")
        {
            parse_sqlite(source_path)
        } else {
            Vec::new()
        }
    }
}

fn extract_text(item: &Value) -> String {
    for key in ["content", "text"] {
        match item.get(key) {
            Some(Value::String(s)) if !s.trim().is_empty() => return s.trim().to_string(),
            Some(Value::Array(arr)) => {
                let mut parts = Vec::new();
                for p in arr {
                    if let Some(s) = p.as_str() {
                        if !s.trim().is_empty() {
                            parts.push(s.trim().to_string());
                        }
                    } else if let Some(s) = p.get("text").and_then(Value::as_str) {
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
    if let Some(arr) = item.get("parts").and_then(Value::as_array) {
        let parts: Vec<String> = arr
            .iter()
            .filter_map(|p| p.get("text").and_then(Value::as_str))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !parts.is_empty() {
            return parts.join("\n");
        }
    }
    String::new()
}

fn parse_json_session(source_path: &Path) -> Option<SessionRecord> {
    let fallback_ts = iso_from_mtime(source_path);
    let raw_text = fs::read_to_string(source_path).ok()?;
    let data = serde_json::from_str::<Value>(&raw_text).ok()?;
    let raw_msgs = data.get("messages").and_then(Value::as_array)?;
    if raw_msgs.is_empty() {
        return None;
    }

    let session_id = data
        .get("id")
        .and_then(Value::as_str)
        .map(String::from)
        .unwrap_or_else(|| {
            source_path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "oc".into())
        });
    let title = data
        .get("title")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("OpenCode {}", session_id.chars().take(12).collect::<String>()));
    let project_path = data
        .get("directory")
        .or_else(|| data.get("project_path"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let time_obj = data.get("time");
    let created_at = normalize_timestamp(
        data.get("created_at").or_else(|| time_obj.and_then(|t| t.get("created"))),
        &fallback_ts,
    );
    let updated_at = normalize_timestamp(
        data.get("updated_at").or_else(|| time_obj.and_then(|t| t.get("updated"))),
        &created_at,
    );

    let mut messages = Vec::new();
    for (idx, item) in raw_msgs.iter().enumerate() {
        let mut role = item
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("assistant")
            .to_ascii_lowercase();
        if !matches!(role.as_str(), "user" | "assistant" | "tool" | "system") {
            role = "assistant".into();
        }
        let content = extract_text(item);
        if content.is_empty() {
            continue;
        }
        let ts = normalize_timestamp(
            item.get("timestamp").or_else(|| item.get("created_at")),
            &updated_at,
        );
        messages.push(MessageRecord {
            role,
            content,
            timestamp: Some(ts),
            seq: idx,
            ..Default::default()
        });
    }

    if messages.is_empty() {
        return None;
    }
    Some(SessionRecord {
        tool_id: "opencode".into(),
        session_id: format!("opencode:{session_id}"),
        title,
        project_path,
        source_path: source_path.to_string_lossy().into_owned(),
        created_at,
        updated_at,
        raw_bytes: raw_text.len() as u64,
        messages,
        ..Default::default()
    })
}

fn parse_sqlite(db_path: &Path) -> Vec<SessionRecord> {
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

    // 1) V2: session_v2 + session_message
    if tables.contains("session_v2") && tables.contains("session_message") {
        if let Ok(mut stmt) = con.prepare(
            "SELECT id, title, directory, time_created, time_updated FROM session_v2;",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                ))
            }) {
                for (sid, title, directory, t_created, t_updated) in rows.flatten() {
                    let mut msgs = Vec::new();
                    if let Ok(mut ms) = con.prepare(
                        "SELECT type, data, time_created FROM session_message WHERE session_id = ?1 ORDER BY seq ASC;",
                    ) {
                        if let Ok(mrows) = ms.query_map([&sid], |mr| {
                            Ok((
                                mr.get::<_, Option<String>>(0)?,
                                mr.get::<_, Option<String>>(1)?,
                                mr.get::<_, Option<i64>>(2)?,
                            ))
                        }) {
                            for (mtype, raw_data, m_created) in mrows.flatten() {
                                let Some(raw) = raw_data else {
                                    continue;
                                };
                                let Ok(obj) = serde_json::from_str::<Value>(&raw) else {
                                    continue;
                                };
                                let mut role = mtype
                                    .or_else(|| obj.get("role").and_then(Value::as_str).map(String::from))
                                    .unwrap_or_else(|| "assistant".into())
                                    .to_ascii_lowercase();
                                if !matches!(role.as_str(), "user" | "assistant" | "tool" | "system") {
                                    role = "assistant".into();
                                }
                                let text = extract_text(&obj);
                                if !text.is_empty() {
                                    msgs.push(MessageRecord {
                                        role,
                                        content: text,
                                        timestamp: Some(normalize_i64_timestamp(m_created, &fallback_ts)),
                                        seq: msgs.len(),
                                        ..Default::default()
                                    });
                                }
                            }
                        }
                    }
                    if !msgs.is_empty() {
                        let raw_bytes: u64 = msgs.iter().map(|m| m.content.len() as u64).sum();
                        out.push(SessionRecord {
                            tool_id: "opencode".into(),
                            session_id: format!("opencode:v2:{sid}"),
                            title: title
                                .filter(|s| !s.trim().is_empty())
                                .unwrap_or_else(|| format!("OpenCode {}", sid.chars().take(12).collect::<String>())),
                            project_path: directory.unwrap_or_else(|| "unknown".into()),
                            source_path: db_path.to_string_lossy().into_owned(),
                            created_at: normalize_i64_timestamp(t_created, &fallback_ts),
                            updated_at: normalize_i64_timestamp(t_updated, &fallback_ts),
                            raw_bytes,
                            messages: msgs,
                            ..Default::default()
                        });
                    }
                }
            }
        }
    }

    // 2) V1: session + message + part
    if tables.contains("session") && tables.contains("part") {
        let has_msg = tables.contains("message");
        if let Ok(mut stmt) =
            con.prepare("SELECT id, title, directory, time_created, time_updated FROM session;")
        {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                ))
            }) {
                for (sid, title, directory, t_created, t_updated) in rows.flatten() {
                    let mut role_by_msg: HashMap<String, String> = HashMap::new();
                    if has_msg {
                        if let Ok(mut ms) =
                            con.prepare("SELECT id, data FROM message WHERE session_id = ?1;")
                        {
                            if let Ok(mrows) = ms.query_map([&sid], |mr| {
                                Ok((mr.get::<_, String>(0)?, mr.get::<_, Option<String>>(1)?))
                            }) {
                                for (mid, raw_m) in mrows.flatten() {
                                    if let Some(rm) = raw_m {
                                        if let Ok(v) = serde_json::from_str::<Value>(&rm) {
                                            if let Some(r) = v.get("role").and_then(Value::as_str) {
                                                let rl = r.to_ascii_lowercase();
                                                if matches!(rl.as_str(), "user" | "assistant" | "tool" | "system") {
                                                    role_by_msg.insert(mid, rl);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    let mut msgs = Vec::new();
                    if let Ok(mut ps) = con.prepare(
                        "SELECT message_id, data, time_created FROM part WHERE session_id = ?1 ORDER BY time_created ASC, rowid ASC;",
                    ) {
                        if let Ok(prows) = ps.query_map([&sid], |pr| {
                            Ok((
                                pr.get::<_, String>(0)?,
                                pr.get::<_, Option<String>>(1)?,
                                pr.get::<_, Option<i64>>(2)?,
                            ))
                        }) {
                            for (mid, raw_p, p_created) in prows.flatten() {
                                let Some(rp) = raw_p else {
                                    continue;
                                };
                                let Ok(pobj) = serde_json::from_str::<Value>(&rp) else {
                                    continue;
                                };
                                let ptype = pobj.get("type").and_then(Value::as_str).unwrap_or("");
                                if ptype == "text" {
                                    if let Some(txt) = pobj.get("text").and_then(Value::as_str) {
                                        if !txt.trim().is_empty() {
                                            let role = role_by_msg
                                                .get(&mid)
                                                .cloned()
                                                .unwrap_or_else(|| "assistant".into());
                                            msgs.push(MessageRecord {
                                                role,
                                                content: txt.trim().to_string(),
                                                timestamp: Some(normalize_i64_timestamp(p_created, &fallback_ts)),
                                                seq: msgs.len(),
                                                ..Default::default()
                                            });
                                        }
                                    }
                                } else if ptype == "tool" {
                                    if let Some(out_s) = pobj
                                        .get("state")
                                        .and_then(|st| st.get("output"))
                                        .and_then(Value::as_str)
                                    {
                                        if !out_s.trim().is_empty() {
                                            msgs.push(MessageRecord {
                                                role: "tool".into(),
                                                content: out_s.trim().chars().take(4000).collect(),
                                                timestamp: Some(normalize_i64_timestamp(p_created, &fallback_ts)),
                                                seq: msgs.len(),
                                                ..Default::default()
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if !msgs.is_empty() {
                        let raw_bytes: u64 = msgs.iter().map(|m| m.content.len() as u64).sum();
                        out.push(SessionRecord {
                            tool_id: "opencode".into(),
                            session_id: format!("opencode:v1:{sid}"),
                            title: title
                                .filter(|s| !s.trim().is_empty())
                                .unwrap_or_else(|| format!("OpenCode {}", sid.chars().take(12).collect::<String>())),
                            project_path: directory.unwrap_or_else(|| "unknown".into()),
                            source_path: db_path.to_string_lossy().into_owned(),
                            created_at: normalize_i64_timestamp(t_created, &fallback_ts),
                            updated_at: normalize_i64_timestamp(t_updated, &fallback_ts),
                            raw_bytes,
                            messages: msgs,
                            ..Default::default()
                        });
                    }
                }
            }
        }
    }

    // 3) Legacy plural tables: sessions + messages
    if tables.contains("sessions") && tables.contains("messages") {
        if let Ok(mut stmt) =
            con.prepare("SELECT id, title, directory, created_at, updated_at FROM sessions;")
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
                for (sid, title, directory, created, updated) in rows.flatten() {
                    let mut msgs = Vec::new();
                    if let Ok(mut ms) = con.prepare(
                        "SELECT role, content, created_at FROM messages WHERE session_id = ?1 ORDER BY rowid ASC;",
                    ) {
                        if let Ok(mrows) = ms.query_map([&sid], |mr| {
                            Ok((
                                mr.get::<_, Option<String>>(0)?,
                                mr.get::<_, Option<String>>(1)?,
                                mr.get::<_, Option<i64>>(2).ok().flatten(),
                            ))
                        }) {
                            for (i, (r, c, ts)) in mrows.flatten().enumerate() {
                                let content = c.unwrap_or_default().trim().to_string();
                                if !content.is_empty() {
                                    msgs.push(MessageRecord {
                                        role: r.unwrap_or_else(|| "assistant".into()).to_ascii_lowercase(),
                                        content,
                                        timestamp: Some(normalize_i64_timestamp(ts, &fallback_ts)),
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
                            tool_id: "opencode".into(),
                            session_id: format!("opencode:db:{sid}"),
                            title: title.unwrap_or_else(|| format!("OpenCode {}", sid.chars().take(10).collect::<String>())),
                            project_path: directory.unwrap_or_else(|| "unknown".into()),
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
    }

    out
}
