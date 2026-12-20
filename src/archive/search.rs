use crate::archive::store::ArchiveStore;
use crate::models::{SearchHit, SessionDetail, SessionSummary};
use regex::Regex;
use rusqlite::types::Value as SqlVal;

pub struct ArchiveSearchEngine {
    pub store: ArchiveStore,
}

impl ArchiveSearchEngine {
    pub fn new(store: ArchiveStore) -> Self {
        Self { store }
    }

    pub fn browse_sessions(
        &self,
        tool_id: Option<&str>,
        project_query: Option<&str>,
        sort_by: &str,
        limit: usize,
        offset: usize,
    ) -> (usize, Vec<SessionSummary>) {
        let Ok(con) = self.store.connect() else {
            return (0, Vec::new());
        };
        let mut where_parts: Vec<String> = Vec::new();
        let mut params_vec: Vec<SqlVal> = Vec::new();

        if let Some(tid) = tool_id.filter(|s| !s.trim().is_empty()) {
            where_parts.push(format!("tool_id = ?{}", params_vec.len() + 1));
            params_vec.push(SqlVal::Text(tid.to_string()));
        }
        if let Some(pq) = project_query.filter(|s| !s.trim().is_empty()) {
            where_parts.push(format!("project_path LIKE ?{}", params_vec.len() + 1));
            params_vec.push(SqlVal::Text(format!("%{pq}%")));
        }

        let where_sql = if where_parts.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", where_parts.join(" AND "))
        };

        let order_col = match sort_by {
            "created_at" => "created_at",
            "raw_bytes" => "raw_bytes",
            "message_count" => "message_count",
            _ => "updated_at",
        };

        let count_sql = format!("SELECT COUNT(*) FROM sessions {where_sql};");
        let total: i64 = con
            .query_row(
                &count_sql,
                rusqlite::params_from_iter(params_vec.iter()),
                |r| r.get(0),
            )
            .unwrap_or(0);

        let mut list_params = params_vec;
        let lim_idx = list_params.len() + 1;
        list_params.push(SqlVal::Integer(limit as i64));
        let off_idx = list_params.len() + 1;
        list_params.push(SqlVal::Integer(offset as i64));

        let list_sql = format!(
            "SELECT session_id, tool_id, title, project_path, source_path,
                    created_at, updated_at, raw_bytes, compressed_bytes, message_count
             FROM sessions {where_sql}
             ORDER BY {order_col} DESC
             LIMIT ?{lim_idx} OFFSET ?{off_idx};"
        );
        let items = con
            .prepare(&list_sql)
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map(rusqlite::params_from_iter(list_params.iter()), |r| {
                    Ok(SessionSummary {
                        session_id: r.get(0)?,
                        tool_id: r.get(1)?,
                        title: r.get(2)?,
                        project_path: r.get(3)?,
                        source_path: r.get(4)?,
                        created_at: r.get(5)?,
                        updated_at: r.get(6)?,
                        raw_bytes: r.get::<_, i64>(7)?.max(0) as u64,
                        compressed_bytes: r.get::<_, i64>(8)?.max(0) as u64,
                        message_count: r.get::<_, i64>(9)?.max(0) as u64,
                    })
                })
                .ok()
                .map(|rows| rows.flatten().collect())
            })
            .unwrap_or_default();

        (total.max(0) as usize, items)
    }

    pub fn search_messages(
        &self,
        query: &str,
        tool_id: Option<&str>,
        role: Option<&str>,
        use_regex: bool,
        limit: usize,
    ) -> Result<(usize, Vec<SearchHit>), String> {
        let q = query.trim();
        if q.is_empty() {
            return Ok((0, Vec::new()));
        }
        let con = self.store.connect().map_err(|e| e.to_string())?;

        if use_regex {
            let rx = Regex::new(q).map_err(|e| format!("正则表达式无效: {e}"))?;
            let mut where_parts = Vec::new();
            let mut params_vec: Vec<SqlVal> = Vec::new();
            if let Some(tid) = tool_id.filter(|s| !s.trim().is_empty()) {
                where_parts.push(format!("m.tool_id = ?{}", params_vec.len() + 1));
                params_vec.push(SqlVal::Text(tid.to_string()));
            }
            if let Some(rl) = role.filter(|s| !s.trim().is_empty()) {
                where_parts.push(format!("m.role = ?{}", params_vec.len() + 1));
                params_vec.push(SqlVal::Text(rl.to_string()));
            }
            let where_sql = if where_parts.is_empty() {
                String::new()
            } else {
                format!("WHERE {}", where_parts.join(" AND "))
            };
            let sql = format!(
                "SELECT m.session_id, s.title, m.tool_id, s.project_path, m.role, m.timestamp, f.content
                 FROM messages m
                 JOIN sessions s ON s.session_id = m.session_id
                 JOIN messages_fts f ON f.rowid = m.id
                 {where_sql}
                 ORDER BY m.id DESC;"
            );
            let mut stmt = con.prepare(&sql).map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(params_vec.iter()), |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, String>(6)?,
                    ))
                })
                .map_err(|e| e.to_string())?;

            let mut hits = Vec::new();
            for row in rows.flatten() {
                let (sid, title, tid, proj, rl, ts, content) = row;
                if let Some(m) = rx.find(&content) {
                    let snippet = extract_snippet(&content, m.start(), m.end());
                    hits.push(SearchHit {
                        session_id: sid,
                        session_title: title,
                        tool_id: tid,
                        project_path: proj,
                        role: rl,
                        timestamp: ts,
                        snippet,
                    });
                    if hits.len() >= limit {
                        break;
                    }
                }
            }
            return Ok((hits.len(), hits));
        }

        // FTS5 trigram 要求 >=3 字符；较短查询自动回退 LIKE 匹配
        let char_len = q.chars().count();
        if char_len >= 3 {
            let escaped = q.replace('"', "\"\"");
            let match_expr = format!("\"{escaped}\"");
            let mut where_parts = vec!["messages_fts MATCH ?1".to_string()];
            let mut params_vec: Vec<SqlVal> = vec![SqlVal::Text(match_expr)];
            if let Some(tid) = tool_id.filter(|s| !s.trim().is_empty()) {
                where_parts.push(format!("m.tool_id = ?{}", params_vec.len() + 1));
                params_vec.push(SqlVal::Text(tid.to_string()));
            }
            if let Some(rl) = role.filter(|s| !s.trim().is_empty()) {
                where_parts.push(format!("m.role = ?{}", params_vec.len() + 1));
                params_vec.push(SqlVal::Text(rl.to_string()));
            }
            let lim_idx = params_vec.len() + 1;
            params_vec.push(SqlVal::Integer(limit as i64));

            let sql = format!(
                "SELECT m.session_id, s.title, m.tool_id, s.project_path, m.role, m.timestamp,
                        snippet(messages_fts, 0, '【', '】', '...', 24)
                 FROM messages_fts
                 JOIN messages m ON m.id = messages_fts.rowid
                 JOIN sessions s ON s.session_id = m.session_id
                 WHERE {}
                 LIMIT ?{lim_idx};",
                where_parts.join(" AND ")
            );
            if let Ok(mut stmt) = con.prepare(&sql) {
                if let Ok(rows) =
                    stmt.query_map(rusqlite::params_from_iter(params_vec.iter()), |r| {
                        Ok(SearchHit {
                            session_id: r.get(0)?,
                            session_title: r.get(1)?,
                            tool_id: r.get(2)?,
                            project_path: r.get(3)?,
                            role: r.get(4)?,
                            timestamp: r.get(5)?,
                            snippet: r.get(6)?,
                        })
                    })
                {
                    let hits: Vec<SearchHit> = rows.flatten().collect();
                    return Ok((hits.len(), hits));
                }
            }
        }

        // 短关键词（<3 字符）或 FTS 回退：直接 LIKE 查询
        let like_pat = format!("%{q}%");
        let mut where_parts = vec!["f.content LIKE ?1".to_string()];
        let mut params_vec: Vec<SqlVal> = vec![SqlVal::Text(like_pat)];
        if let Some(tid) = tool_id.filter(|s| !s.trim().is_empty()) {
            where_parts.push(format!("m.tool_id = ?{}", params_vec.len() + 1));
            params_vec.push(SqlVal::Text(tid.to_string()));
        }
        if let Some(rl) = role.filter(|s| !s.trim().is_empty()) {
            where_parts.push(format!("m.role = ?{}", params_vec.len() + 1));
            params_vec.push(SqlVal::Text(rl.to_string()));
        }
        let lim_idx = params_vec.len() + 1;
        params_vec.push(SqlVal::Integer(limit as i64));

        let sql = format!(
            "SELECT m.session_id, s.title, m.tool_id, s.project_path, m.role, m.timestamp, f.content
             FROM messages_fts f
             JOIN messages m ON m.id = f.rowid
             JOIN sessions s ON s.session_id = m.session_id
             WHERE {}
             LIMIT ?{lim_idx};",
            where_parts.join(" AND ")
        );
        let mut stmt = con.prepare(&sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params_vec.iter()), |r| {
                let content: String = r.get(6)?;
                let snippet = content
                    .find(q)
                    .map(|idx| extract_snippet(&content, idx, idx + q.len()))
                    .unwrap_or_else(|| content.chars().take(120).collect());
                Ok(SearchHit {
                    session_id: r.get(0)?,
                    session_title: r.get(1)?,
                    tool_id: r.get(2)?,
                    project_path: r.get(3)?,
                    role: r.get(4)?,
                    timestamp: r.get(5)?,
                    snippet,
                })
            })
            .map_err(|e| e.to_string())?;
        let hits: Vec<SearchHit> = rows.flatten().collect();
        Ok((hits.len(), hits))
    }

    pub fn get_session_detail(&self, session_id: &str) -> Option<SessionDetail> {
        let con = self.store.connect().ok()?;
        let row = con
            .query_row(
                "SELECT session_id, tool_id, title, project_path, source_path,
                        created_at, updated_at, raw_bytes, message_count
                 FROM sessions WHERE session_id = ?1;",
                [session_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, i64>(7)?.max(0) as u64,
                        r.get::<_, i64>(8)?.max(0) as u64,
                    ))
                },
            )
            .ok()?;
        let messages = self.store.read_session_messages(session_id);
        Some(SessionDetail {
            session_id: row.0,
            tool_id: row.1,
            title: row.2,
            project_path: row.3,
            source_path: row.4,
            created_at: row.5,
            updated_at: row.6,
            raw_bytes: row.7,
            message_count: row.8,
            messages,
        })
    }

    pub fn export_session_markdown(&self, session_id: &str) -> Option<String> {
        let detail = self.get_session_detail(session_id)?;
        let mut md = String::new();
        md.push_str(&format!("# {}\n\n", detail.title));
        md.push_str(&format!("- **Tool**: `{}`\n", detail.tool_id));
        md.push_str(&format!("- **Session ID**: `{}`\n", detail.session_id));
        md.push_str(&format!("- **Project**: `{}`\n", detail.project_path));
        md.push_str(&format!("- **Updated**: `{}`\n\n---\n\n", detail.updated_at));

        for msg in &detail.messages {
            let role_title = match msg.role.as_str() {
                "user" => "User",
                "assistant" => "Assistant",
                "tool" => "Tool Output",
                "system" => "System",
                other => other,
            };
            let ts = msg
                .timestamp
                .as_deref()
                .map(|t| format!(" ({})", &t[..t.len().min(19)]))
                .unwrap_or_default();
            md.push_str(&format!("## {role_title}{ts}\n\n{}\n\n", msg.content));
        }
        Some(md)
    }
}

fn extract_snippet(content: &str, start: usize, end: usize) -> String {
    // 沿 UTF-8 字符边界截取前后各约 50 字节上下文
    let mut s = start.saturating_sub(50);
    while s > 0 && !content.is_char_boundary(s) {
        s -= 1;
    }
    let mut e = (end + 50).min(content.len());
    while e < content.len() && !content.is_char_boundary(e) {
        e += 1;
    }
    let prefix = if s > 0 { "..." } else { "" };
    let suffix = if e < content.len() { "..." } else { "" };
    format!(
        "{prefix}{}【{}】{}{suffix}",
        &content[s..start],
        &content[start..end],
        &content[end..e]
    )
}
