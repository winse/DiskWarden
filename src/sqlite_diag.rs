use crate::models::{SqliteHealth, TableHotspot};
use crate::platform_fs::format_bytes;
use rusqlite::{Connection, OpenFlags};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

pub const SQLITE_EXTENSIONS: &[&str] = &[".sqlite", ".sqlite3", ".db", ".vscdb"];
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

pub fn looks_like_sqlite_name(name: &str, size: u64) -> bool {
    if size == 0 {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    SQLITE_EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
}

pub fn is_sqlite_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let name = match path.file_name().and_then(|n| n.to_str()) {
        Some(n) => n,
        None => return false,
    };
    if !looks_like_sqlite_name(name, 1) {
        return false;
    }
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut header = [0u8; 16];
    match f.read_exact(&mut header) {
        Ok(_) => &header == SQLITE_MAGIC,
        Err(_) => false,
    }
}

fn encode_uri_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw).replace('\\', "/");
    let mut out = String::with_capacity(clean.len() + 16);
    for b in clean.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b':' | b'-' | b'_' | b'.' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{:02X}", b));
            }
        }
    }
    out
}

pub fn open_readonly(path: &Path) -> rusqlite::Result<Connection> {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let uri_path = encode_uri_path(&resolved);
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;

    let try_open = |immutable: bool| -> rusqlite::Result<Connection> {
        let query = if immutable {
            "mode=ro&immutable=1"
        } else {
            "mode=ro"
        };
        let uri = format!("file:{uri_path}?{query}");
        let con = Connection::open_with_flags(&uri, flags)?;
        con.busy_timeout(Duration::from_millis(1500))?;
        con.execute_batch("PRAGMA query_only = ON;")?;
        Ok(con)
    };

    try_open(false).or_else(|_| try_open(true))
}

fn inspect_hotspots(
    db_path: &Path,
    con: &Connection,
    logical_bytes: u64,
    reclaimable_bytes: u64,
    reclaimable_ratio: f64,
) -> (Vec<TableHotspot>, String) {
    let mut breakdown = Vec::new();
    let mut summary = String::new();

    let tables: HashSet<String> = match con.prepare("SELECT name FROM sqlite_master WHERE type='table';") {
        Ok(mut stmt) => stmt
            .query_map([], |row| row.get::<_, String>(0))
            .ok()
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default(),
        Err(_) => return (breakdown, summary),
    };

    // 1) Cursor state.vscdb (cursorDiskKV indexed prefix range scan)
    if tables.contains("cursorDiskKV") {
        let prefixes = [
            ("agentKv:", "agentKv;", "Agent KV 上下文缓存"),
            ("bubbleId:", "bubbleId;", "对话气泡与工具输出"),
            ("composerData:", "composerData;", "Composer 会话元数据"),
            ("checkpointId:", "checkpointId;", "代码检查点快照"),
        ];
        let mut top_parts = Vec::new();
        for (pf, hi, label) in prefixes {
            let cnt: i64 = con
                .query_row(
                    "SELECT COUNT(*) FROM cursorDiskKV WHERE key >= ?1 AND key < ?2;",
                    [pf, hi],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if cnt <= 0 {
                continue;
            }
            let avg_len: f64 = con
                .query_row(
                    "SELECT COALESCE(AVG(LENGTH(value)), 0.0) FROM (SELECT value FROM cursorDiskKV WHERE key >= ?1 AND key < ?2 LIMIT 100);",
                    [pf, hi],
                    |r| r.get(0),
                )
                .unwrap_or(0.0);
            let est_bytes = (cnt as f64 * avg_len) as u64;
            breakdown.push(TableHotspot {
                name: pf.to_string(),
                label: label.to_string(),
                rows: cnt as u64,
                estimated_bytes: est_bytes,
            });
            if est_bytes >= 50 * 1024 * 1024 || cnt >= 10_000 {
                top_parts.push(format!("{pf} {cnt}条 (~{})", format_bytes(est_bytes)));
            }
        }
        if !breakdown.is_empty() && reclaimable_ratio < 0.02 && logical_bytes >= 100 * 1024 * 1024 {
            let detail = if top_parts.is_empty() {
                "cursorDiskKV 活跃记录".to_string()
            } else {
                top_parts.into_iter().take(2).collect::<Vec<_>>().join(" / ")
            };
            let migrated_note =
                crate::foundation::executor::cursor_db_prune::is_cursor_agent_host_migration_completed(
                    db_path,
                );
            if migrated_note {
                summary = format!(
                    "空闲页仅 {}，主因为 {}；检测到 Cursor 3.x 已将历史迁移至 ~/.grok/agent-host-daemon（形成双份占用），切勿整文件删除以免丢失 ItemTable 登录与设置；⚠️ 注意：使用瘦身重建剥离 cursorDiskKV 后，传统 IDE 侧边栏将看不到旧对话（提示 Chat could not be loaded），全部已迁移内容需在 Cursor Agent Window 中查看",
                    format_bytes(reclaimable_bytes),
                    detail
                );
            } else {
                summary = format!(
                    "空闲页仅 {}，主因为 {}；直接 VACUUM 无效，切勿整文件删除以免丢失 ItemTable 设置，建议先在 Cursor 执行 GC Agent KV Blobs 或删除旧会话后再压缩",
                    format_bytes(reclaimable_bytes),
                    detail
                );
            }
        }
        return (breakdown, summary);
    }

    // 2) Codex thread_history_*.sqlite (sessions/ projection)
    if tables.contains("thread_items") && tables.contains("thread_turns") {
        let proj_threads: i64 = if tables.contains("thread_history_projection_state") {
            con.query_row("SELECT COUNT(*) FROM thread_history_projection_state;", [], |r| r.get(0))
                .unwrap_or(0)
        } else {
            0
        };
        breakdown.push(TableHotspot {
            name: "thread_items".into(),
            label: "sessions/ 投影历史表（未压缩重复存储）".into(),
            rows: proj_threads.max(0) as u64,
            estimated_bytes: logical_bytes,
        });
        if reclaimable_ratio < 0.02 && logical_bytes >= 100 * 1024 * 1024 {
            let hint = if proj_threads > 0 {
                format!("（已投影 {proj_threads} 个线程）")
            } else {
                String::new()
            };
            summary = format!(
                "sessions/ 的 SQLite 投影副本{hint}，空闲页几乎为 0，直接 VACUUM 无效；建议清理旧 sessions 后备份并移走本文件让 Codex 重建"
            );
        }
        return (breakdown, summary);
    }

    // 3) OpenCode opencode.db (V1 part + V2 session_message dual-table detection)
    if tables.contains("part") && tables.contains("session_message") {
        let (v1_rows, v1_bytes): (i64, i64) = if logical_bytes <= 4 * 1024 * 1024 * 1024 {
            con.query_row(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(data)), 0) FROM part;",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or((0, 0))
        } else {
            (
                con.query_row("SELECT COUNT(*) FROM session;", [], |r| r.get(0))
                    .unwrap_or(0),
                0,
            )
        };
        let (v2_rows, v2_bytes): (i64, i64) = if logical_bytes <= 4 * 1024 * 1024 * 1024 {
            con.query_row(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(data)), 0) FROM session_message;",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or((0, 0))
        } else {
            (
                con.query_row("SELECT COUNT(*) FROM session_v2;", [], |r| r.get(0))
                    .unwrap_or(0),
                0,
            )
        };

        if v1_rows > 0 {
            breakdown.push(TableHotspot {
                name: "part (V1)".into(),
                label: "V1 旧结构消息块".into(),
                rows: v1_rows as u64,
                estimated_bytes: v1_bytes.max(0) as u64,
            });
        }
        if v2_rows > 0 {
            breakdown.push(TableHotspot {
                name: "session_message (V2)".into(),
                label: "V2 新结构消息表".into(),
                rows: v2_rows as u64,
                estimated_bytes: v2_bytes.max(0) as u64,
            });
        }
        let has_sensitive_tables = tables.contains("credential")
            || tables.contains("env_secret")
            || tables.contains("account");
        let cred_guard = if has_sensitive_tables {
            "（⚠️ 含 account/credential/env_secret 表，严禁整文件删除，仅可清理旧会话表后 VACUUM）"
        } else {
            ""
        };
        if v1_rows > 0 && v2_rows > 0 {
            if v1_bytes > 0 && v2_bytes > 0 {
                summary = format!(
                    "检测到 V1 (part: {}) 与 V2 (session_message: {}) 双表并存，确认不再回退旧版后可清理 V1 表再 VACUUM{cred_guard}",
                    format_bytes(v1_bytes as u64),
                    format_bytes(v2_bytes as u64)
                );
            } else {
                summary = format!(
                    "检测到 V1 (session/part) 与 V2 (session_v2/session_message) 双表并存{cred_guard}"
                );
            }
        } else if has_sensitive_tables && logical_bytes >= 50 * 1024 * 1024 {
            summary = format!(
                "OpenCode 核心数据库（{}）{cred_guard}",
                format_bytes(logical_bytes)
            );
        }
        return (breakdown, summary);
    }

    // 4) 通用高空洞率 SQLite 提示（如 Cursor ai-code-tracking.db 99.8% freelist）
    if summary.is_empty() && reclaimable_ratio >= 0.5 && reclaimable_bytes >= 10 * 1024 * 1024 {
        summary = format!(
            "空闲页空洞率高达 {:.1}%（可回收 {}），执行 SQLite 原地 VACUUM 可立即大幅瘦身",
            reclaimable_ratio * 100.0,
            format_bytes(reclaimable_bytes)
        );
    }

    (breakdown, summary)
}

pub fn diagnose_sqlite(path: &Path) -> SqliteHealth {
    let logical_bytes = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let wal_path = Path::new(&format!("{}-wal", path.display())).to_path_buf();
    let wal_bytes = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);

    if !path.is_file() {
        return SqliteHealth {
            path: path.to_string_lossy().into_owned(),
            error: Some("文件不存在".into()),
            ..Default::default()
        };
    }

    let con = match open_readonly(path) {
        Ok(c) => c,
        Err(e) => {
            return SqliteHealth {
                path: path.to_string_lossy().into_owned(),
                logical_bytes,
                wal_bytes,
                error: Some(format!("只读诊断失败: {e}")),
                ..Default::default()
            };
        }
    };

    let page_size: u64 = con
        .query_row("PRAGMA page_size;", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0)
        .max(0) as u64;
    let page_count: u64 = con
        .query_row("PRAGMA page_count;", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0)
        .max(0) as u64;
    let freelist_count: u64 = con
        .query_row("PRAGMA freelist_count;", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0)
        .max(0) as u64;
    let journal_mode: String = con
        .query_row("PRAGMA journal_mode;", [], |r| r.get::<_, String>(0))
        .unwrap_or_else(|_| "unknown".into());
    let auto_vacuum: i64 = con
        .query_row("PRAGMA auto_vacuum;", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0);

    let total_from_pages = page_size.saturating_mul(page_count);
    let reclaimable_bytes = page_size.saturating_mul(freelist_count);
    let denom = total_from_pages.max(logical_bytes).max(1);
    let reclaimable_ratio = ((reclaimable_bytes as f64 / denom as f64) * 10000.0).round() / 10000.0;

    let (table_breakdown, diagnosis_summary) =
        inspect_hotspots(path, &con, logical_bytes, reclaimable_bytes, reclaimable_ratio);

    SqliteHealth {
        path: path.to_string_lossy().into_owned(),
        page_size,
        page_count,
        freelist_count,
        journal_mode,
        logical_bytes,
        reclaimable_bytes,
        reclaimable_ratio,
        wal_bytes,
        auto_vacuum,
        table_breakdown,
        diagnosis_summary,
        error: None,
    }
}
