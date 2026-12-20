use crate::diff_store::DiffStore;
use crate::models::DiffReport;
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrashEntryRecord {
    pub id: String,
    pub operation_id: String,
    pub original_path: String,
    pub trash_path: String,
    pub volume_root: String,
    pub ring: String,
    pub name: String,
    pub disk_bytes: u64,
    pub created_at: String,
    pub expires_at: String,
    /// "staged" | "restored" | "purged"
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardianRunRecord {
    pub run_id: String,
    pub started_at: String,
    pub trigger_reason: String, // "scheduled" | "low_watermark" | "manual"
    pub dry_run: bool,
    pub l0_purged_items: usize,
    pub l0_freed_bytes: u64,
    pub l1_trashed_items: usize,
    pub l1_trashed_bytes: u64,
    pub expired_trash_purged_bytes: u64,
    pub l2_alert_bytes: u64,
    pub summary: String,
}

/// 统一审计库（兼容 v2 `operations` 表，新增 `trash_entries` 与 `guardian_runs` 表）
pub struct AuditStore {
    pub db_path: PathBuf,
    pub diff_store: DiffStore,
}

impl AuditStore {
    pub fn new(db_path: PathBuf) -> Self {
        if let Some(parent) = db_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let diff_store = DiffStore::new(db_path.clone());
        let store = Self {
            db_path,
            diff_store,
        };
        let _ = store.init_v3_schema();
        store
    }

    fn connect(&self) -> rusqlite::Result<Connection> {
        let con = Connection::open(&self.db_path)?;
        con.busy_timeout(Duration::from_secs(5))?;
        Ok(con)
    }

    fn init_v3_schema(&self) -> rusqlite::Result<()> {
        let con = self.connect()?;
        con.execute_batch(
            "CREATE TABLE IF NOT EXISTS trash_entries (
                id TEXT PRIMARY KEY,
                operation_id TEXT NOT NULL,
                original_path TEXT NOT NULL,
                trash_path TEXT NOT NULL,
                volume_root TEXT NOT NULL,
                ring TEXT NOT NULL,
                name TEXT NOT NULL,
                disk_bytes INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'staged'
            );
            CREATE INDEX IF NOT EXISTS idx_trash_status ON trash_entries(status, expires_at);

            CREATE TABLE IF NOT EXISTS guardian_runs (
                run_id TEXT PRIMARY KEY,
                started_at TEXT NOT NULL,
                trigger_reason TEXT NOT NULL,
                dry_run INTEGER NOT NULL,
                l0_purged_items INTEGER NOT NULL,
                l0_freed_bytes INTEGER NOT NULL,
                l1_trashed_items INTEGER NOT NULL,
                l1_trashed_bytes INTEGER NOT NULL,
                expired_trash_purged_bytes INTEGER NOT NULL,
                l2_alert_bytes INTEGER NOT NULL,
                summary TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_guardian_started ON guardian_runs(started_at DESC);",
        )
    }

    pub fn save_diff_report(&self, report: &DiffReport) -> rusqlite::Result<()> {
        self.diff_store.save_report(report)
    }

    pub fn list_diff_reports(&self, limit: usize) -> Vec<DiffReport> {
        self.diff_store.list_reports(limit)
    }

    pub fn insert_trash_entry(&self, entry: &TrashEntryRecord) -> rusqlite::Result<()> {
        let con = self.connect()?;
        con.execute(
            "INSERT OR REPLACE INTO trash_entries (
                id, operation_id, original_path, trash_path, volume_root,
                ring, name, disk_bytes, created_at, expires_at, status
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11);",
            params![
                entry.id,
                entry.operation_id,
                entry.original_path,
                entry.trash_path,
                entry.volume_root,
                entry.ring,
                entry.name,
                entry.disk_bytes as i64,
                entry.created_at,
                entry.expires_at,
                entry.status
            ],
        )?;
        Ok(())
    }

    pub fn list_trash_entries(&self, only_staged: bool, limit: usize) -> Vec<TrashEntryRecord> {
        let Ok(con) = self.connect() else {
            return Vec::new();
        };
        let sql = if only_staged {
            "SELECT id, operation_id, original_path, trash_path, volume_root, ring, name, disk_bytes, created_at, expires_at, status
             FROM trash_entries WHERE status = 'staged' ORDER BY created_at DESC LIMIT ?1;"
        } else {
            "SELECT id, operation_id, original_path, trash_path, volume_root, ring, name, disk_bytes, created_at, expires_at, status
             FROM trash_entries ORDER BY created_at DESC LIMIT ?1;"
        };
        let Ok(mut stmt) = con.prepare(sql) else {
            return Vec::new();
        };
        stmt.query_map([limit as i64], |r| {
            Ok(TrashEntryRecord {
                id: r.get(0)?,
                operation_id: r.get(1)?,
                original_path: r.get(2)?,
                trash_path: r.get(3)?,
                volume_root: r.get(4)?,
                ring: r.get(5)?,
                name: r.get(6)?,
                disk_bytes: r.get::<_, i64>(7)?.max(0) as u64,
                created_at: r.get(8)?,
                expires_at: r.get(9)?,
                status: r.get(10)?,
            })
        })
        .ok()
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    pub fn get_trash_entry(&self, id: &str) -> Option<TrashEntryRecord> {
        let con = self.connect().ok()?;
        con.query_row(
            "SELECT id, operation_id, original_path, trash_path, volume_root, ring, name, disk_bytes, created_at, expires_at, status
             FROM trash_entries WHERE id = ?1;",
            [id],
            |r| {
                Ok(TrashEntryRecord {
                    id: r.get(0)?,
                    operation_id: r.get(1)?,
                    original_path: r.get(2)?,
                    trash_path: r.get(3)?,
                    volume_root: r.get(4)?,
                    ring: r.get(5)?,
                    name: r.get(6)?,
                    disk_bytes: r.get::<_, i64>(7)?.max(0) as u64,
                    created_at: r.get(8)?,
                    expires_at: r.get(9)?,
                    status: r.get(10)?,
                })
            },
        )
        .ok()
    }

    pub fn update_trash_status(&self, id: &str, status: &str) -> rusqlite::Result<()> {
        let con = self.connect()?;
        con.execute(
            "UPDATE trash_entries SET status = ?2 WHERE id = ?1;",
            params![id, status],
        )?;
        Ok(())
    }

    pub fn list_expired_staged_trash(&self, now: DateTime<Utc>) -> Vec<TrashEntryRecord> {
        self.list_trash_entries(true, 500)
            .into_iter()
            .filter(|e| {
                DateTime::parse_from_rfc3339(&e.expires_at)
                    .map(|dt| dt.with_timezone(&Utc) <= now)
                    .unwrap_or(false)
            })
            .collect()
    }

    pub fn save_guardian_run(&self, run: &GuardianRunRecord) -> rusqlite::Result<()> {
        let con = self.connect()?;
        con.execute(
            "INSERT OR REPLACE INTO guardian_runs (
                run_id, started_at, trigger_reason, dry_run,
                l0_purged_items, l0_freed_bytes,
                l1_trashed_items, l1_trashed_bytes,
                expired_trash_purged_bytes, l2_alert_bytes, summary
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11);",
            params![
                run.run_id,
                run.started_at,
                run.trigger_reason,
                if run.dry_run { 1i64 } else { 0i64 },
                run.l0_purged_items as i64,
                run.l0_freed_bytes as i64,
                run.l1_trashed_items as i64,
                run.l1_trashed_bytes as i64,
                run.expired_trash_purged_bytes as i64,
                run.l2_alert_bytes as i64,
                run.summary,
            ],
        )?;
        Ok(())
    }

    pub fn list_guardian_runs(&self, limit: usize) -> Vec<GuardianRunRecord> {
        let Ok(con) = self.connect() else {
            return Vec::new();
        };
        let Ok(mut stmt) = con.prepare(
            "SELECT run_id, started_at, trigger_reason, dry_run,
                    l0_purged_items, l0_freed_bytes,
                    l1_trashed_items, l1_trashed_bytes,
                    expired_trash_purged_bytes, l2_alert_bytes, summary
             FROM guardian_runs ORDER BY started_at DESC LIMIT ?1;",
        ) else {
            return Vec::new();
        };
        stmt.query_map([limit as i64], |r| {
            Ok(GuardianRunRecord {
                run_id: r.get(0)?,
                started_at: r.get(1)?,
                trigger_reason: r.get(2)?,
                dry_run: r.get::<_, i64>(3)? != 0,
                l0_purged_items: r.get::<_, i64>(4)?.max(0) as usize,
                l0_freed_bytes: r.get::<_, i64>(5)?.max(0) as u64,
                l1_trashed_items: r.get::<_, i64>(6)?.max(0) as usize,
                l1_trashed_bytes: r.get::<_, i64>(7)?.max(0) as u64,
                expired_trash_purged_bytes: r.get::<_, i64>(8)?.max(0) as u64,
                l2_alert_bytes: r.get::<_, i64>(9)?.max(0) as u64,
                summary: r.get(10)?,
            })
        })
        .ok()
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    pub fn total_guardian_freed_bytes(&self) -> u64 {
        let Ok(con) = self.connect() else {
            return 0;
        };
        con.query_row(
            "SELECT COALESCE(SUM(l0_freed_bytes + expired_trash_purged_bytes), 0) FROM guardian_runs WHERE dry_run = 0;",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        .max(0) as u64
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }
}
