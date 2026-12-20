use crate::models::{ArchiveStats, MessageRecord, SessionRecord};
use rusqlite::{params, Connection};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct SyncStateRow {
    pub mtime_ns: i64,
    pub file_size: i64,
}

pub struct ArchiveStore {
    pub db_path: PathBuf,
}

impl ArchiveStore {
    pub fn new(db_path: PathBuf) -> Self {
        if let Some(parent) = db_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let store = Self { db_path };
        let _ = store.init_schema();
        store
    }

    pub(crate) fn connect(&self) -> rusqlite::Result<Connection> {
        let con = Connection::open(&self.db_path)?;
        con.busy_timeout(Duration::from_secs(10))?;
        con.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")?;
        Ok(con)
    }

    fn init_schema(&self) -> rusqlite::Result<()> {
        let con = self.connect()?;
        con.execute_batch(
            "CREATE TABLE IF NOT EXISTS zstd_dicts (
                dict_id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                sample_count INTEGER NOT NULL,
                dict_blob BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                tool_id TEXT NOT NULL,
                title TEXT NOT NULL,
                project_path TEXT NOT NULL,
                source_path TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                raw_bytes INTEGER NOT NULL DEFAULT 0,
                compressed_bytes INTEGER NOT NULL DEFAULT 0,
                message_count INTEGER NOT NULL DEFAULT 0,
                metadata_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_tool ON sessions(tool_id);
            CREATE INDEX IF NOT EXISTS idx_sessions_updated ON sessions(updated_at DESC);
            CREATE INDEX IF NOT EXISTS idx_sessions_raw_bytes ON sessions(raw_bytes DESC);

            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
                tool_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                role TEXT NOT NULL,
                timestamp TEXT,
                raw_bytes INTEGER NOT NULL,
                compressed_bytes INTEGER NOT NULL,
                codec TEXT NOT NULL,
                dict_id INTEGER,
                content_blob BLOB NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id, seq);

            CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
                content,
                session_id UNINDEXED,
                tool_id UNINDEXED,
                role UNINDEXED,
                tokenize='trigram'
            );

            CREATE TABLE IF NOT EXISTS sync_state (
                source_path TEXT PRIMARY KEY,
                tool_id TEXT NOT NULL,
                mtime_ns INTEGER NOT NULL,
                file_size INTEGER NOT NULL,
                last_synced_at TEXT NOT NULL,
                session_count INTEGER NOT NULL DEFAULT 0
            );",
        )
    }

    pub fn compress_text(text: &str) -> (Vec<u8>, &'static str) {
        match zstd::bulk::compress(text.as_bytes(), 3) {
            Ok(blob) => (blob, "zstd"),
            Err(_) => (text.as_bytes().to_vec(), "raw"),
        }
    }

    pub fn decompress_blob(blob: &[u8], codec: &str) -> Option<String> {
        match codec {
            "zstd" => {
                // 使用流式解码，支持任意长度文本（无固定上限）
                let mut dec = zstd::stream::read::Decoder::new(blob).ok()?;
                let mut out = String::new();
                use std::io::Read;
                dec.read_to_string(&mut out).ok()?;
                Some(out)
            }
            "raw" => Some(String::from_utf8_lossy(blob).into_owned()),
            _ => None,
        }
    }

    pub fn get_sync_state(&self, source_path: &str) -> Option<SyncStateRow> {
        let con = self.connect().ok()?;
        con.query_row(
            "SELECT mtime_ns, file_size FROM sync_state WHERE source_path = ?1;",
            [source_path],
            |r| {
                Ok(SyncStateRow {
                    mtime_ns: r.get(0)?,
                    file_size: r.get(1)?,
                })
            },
        )
        .ok()
    }

    pub fn save_sync_state(
        &self,
        source_path: &str,
        tool_id: &str,
        mtime_ns: i64,
        file_size: i64,
        last_synced_at: &str,
        session_count: usize,
    ) -> rusqlite::Result<()> {
        let con = self.connect()?;
        con.execute(
            "INSERT OR REPLACE INTO sync_state (
                source_path, tool_id, mtime_ns, file_size, last_synced_at, session_count
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6);",
            params![
                source_path,
                tool_id,
                mtime_ns,
                file_size,
                last_synced_at,
                session_count as i64
            ],
        )?;
        Ok(())
    }

    pub fn upsert_session(&self, session: &SessionRecord) -> rusqlite::Result<(u64, u64)> {
        let mut con = self.connect()?;
        let tx = con.transaction()?;

        // 清除旧消息与 FTS 索引行
        tx.execute(
            "DELETE FROM messages_fts WHERE rowid IN (SELECT id FROM messages WHERE session_id = ?1);",
            [&session.session_id],
        )?;
        tx.execute("DELETE FROM messages WHERE session_id = ?1;", [&session.session_id])?;

        let meta_json =
            serde_json::to_string(&session.metadata).unwrap_or_else(|_| "{}".into());
        tx.execute(
            "INSERT OR REPLACE INTO sessions (
                session_id, tool_id, title, project_path, source_path,
                created_at, updated_at, raw_bytes, compressed_bytes, message_count, metadata_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, ?10);",
            params![
                session.session_id,
                session.tool_id,
                session.title,
                session.project_path,
                session.source_path,
                session.created_at,
                session.updated_at,
                session.raw_bytes as i64,
                session.messages.len() as i64,
                meta_json
            ],
        )?;

        let mut total_raw = 0u64;
        let mut total_comp = 0u64;
        {
            let mut ins_msg = tx.prepare(
                "INSERT INTO messages (
                    session_id, tool_id, seq, role, timestamp,
                    raw_bytes, compressed_bytes, codec, dict_id, content_blob
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9);",
            )?;
            let mut ins_fts = tx.prepare(
                "INSERT INTO messages_fts (rowid, content, session_id, tool_id, role)
                 VALUES (?1, ?2, ?3, ?4, ?5);",
            )?;

            for (i, msg) in session.messages.iter().enumerate() {
                let raw_b = msg.content.len() as u64;
                let (blob, codec) = Self::compress_text(&msg.content);
                let comp_b = blob.len() as u64;
                total_raw += raw_b;
                total_comp += comp_b;

                ins_msg.execute(params![
                    session.session_id,
                    session.tool_id,
                    i as i64,
                    msg.role,
                    msg.timestamp,
                    raw_b as i64,
                    comp_b as i64,
                    codec,
                    blob
                ])?;
                let rowid = tx.last_insert_rowid();
                ins_fts.execute(params![
                    rowid,
                    msg.content,
                    session.session_id,
                    session.tool_id,
                    msg.role
                ])?;
            }
        }

        let effective_raw = total_raw.max(session.raw_bytes);
        tx.execute(
            "UPDATE sessions SET raw_bytes = ?1, compressed_bytes = ?2, message_count = ?3 WHERE session_id = ?4;",
            params![
                effective_raw as i64,
                total_comp as i64,
                session.messages.len() as i64,
                session.session_id
            ],
        )?;
        tx.commit()?;
        Ok((effective_raw, total_comp))
    }

    pub fn read_session_messages(&self, session_id: &str) -> Vec<MessageRecord> {
        let Ok(con) = self.connect() else {
            return Vec::new();
        };
        let Ok(mut stmt) = con.prepare(
            "SELECT m.id, m.seq, m.role, m.timestamp, m.codec, m.content_blob, f.content
             FROM messages m
             LEFT JOIN messages_fts f ON f.rowid = m.id
             WHERE m.session_id = ?1
             ORDER BY m.seq ASC;",
        ) else {
            return Vec::new();
        };

        stmt.query_map([session_id], |r| {
            let seq: i64 = r.get(1)?;
            let role: String = r.get(2)?;
            let ts: Option<String> = r.get(3)?;
            let codec: String = r.get(4)?;
            let blob: Vec<u8> = r.get(5)?;
            let fts_fallback: Option<String> = r.get(6)?;
            let content = Self::decompress_blob(&blob, &codec)
                .or(fts_fallback)
                .unwrap_or_else(|| "[无法解压该消息内容]".into());
            Ok(MessageRecord {
                role,
                content,
                timestamp: ts,
                seq: seq.max(0) as usize,
                ..Default::default()
            })
        })
        .ok()
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    pub fn get_stats(&self) -> ArchiveStats {
        let Ok(con) = self.connect() else {
            return ArchiveStats {
                codec: "zstd".into(),
                ..Default::default()
            };
        };
        let (s_cnt, raw_b, comp_b): (i64, i64, i64) = con
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(raw_bytes), 0), COALESCE(SUM(compressed_bytes), 0) FROM sessions;",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap_or((0, 0, 0));
        let m_cnt: i64 = con
            .query_row("SELECT COUNT(*) FROM messages;", [], |r| r.get(0))
            .unwrap_or(0);
        let ratio = if comp_b > 0 {
            ((raw_b as f64 / comp_b as f64) * 100.0).round() / 100.0
        } else {
            1.0
        };
        ArchiveStats {
            session_count: s_cnt.max(0) as u64,
            message_count: m_cnt.max(0) as u64,
            total_raw_bytes: raw_b.max(0) as u64,
            total_compressed_bytes: comp_b.max(0) as u64,
            content_compression_ratio: ratio,
            codec: "zstd".into(),
        }
    }
}
