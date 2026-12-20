use crate::models::DiffReport;
use rusqlite::{params, Connection};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const UNDOABLE_STRATEGIES: &[&str] = &["ntfs_compress", "safe_quarantine", "relocate_junction"];

pub struct DiffStore {
    pub db_path: PathBuf,
}

impl DiffStore {
    pub fn new(db_path: PathBuf) -> Self {
        if let Some(parent) = db_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let store = Self { db_path };
        let _ = store.init_schema();
        store
    }

    fn connect(&self) -> rusqlite::Result<Connection> {
        let con = Connection::open(&self.db_path)?;
        con.busy_timeout(Duration::from_secs(5))?;
        Ok(con)
    }

    fn init_schema(&self) -> rusqlite::Result<()> {
        let con = self.connect()?;
        con.execute_batch(
            "CREATE TABLE IF NOT EXISTS operations (
                operation_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                dry_run INTEGER NOT NULL,
                total_before_logical_bytes INTEGER NOT NULL,
                total_before_disk_bytes INTEGER NOT NULL,
                total_after_logical_bytes INTEGER NOT NULL,
                total_after_disk_bytes INTEGER NOT NULL,
                total_saved_disk_bytes INTEGER NOT NULL,
                total_saved_percent REAL NOT NULL,
                total_duration_seconds REAL NOT NULL,
                report_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_operations_created
                ON operations(created_at DESC);",
        )
    }

    pub fn save_report(&self, report: &DiffReport) -> rusqlite::Result<()> {
        let con = self.connect()?;
        let json = serde_json::to_string(report).unwrap_or_else(|_| "{}".into());
        con.execute(
            "INSERT OR REPLACE INTO operations (
                operation_id, created_at, dry_run,
                total_before_logical_bytes, total_before_disk_bytes,
                total_after_logical_bytes, total_after_disk_bytes,
                total_saved_disk_bytes, total_saved_percent,
                total_duration_seconds, report_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11);",
            params![
                report.operation_id,
                report.created_at,
                if report.dry_run { 1i64 } else { 0i64 },
                report.total_before_logical_bytes as i64,
                report.total_before_disk_bytes as i64,
                report.total_after_logical_bytes as i64,
                report.total_after_disk_bytes as i64,
                report.total_saved_disk_bytes,
                report.total_saved_percent,
                report.total_duration_seconds,
                json
            ],
        )?;
        Ok(())
    }

    pub fn get_report(&self, operation_id: &str) -> Option<DiffReport> {
        let con = self.connect().ok()?;
        let raw: String = con
            .query_row(
                "SELECT report_json FROM operations WHERE operation_id = ?1;",
                [operation_id],
                |r| r.get(0),
            )
            .ok()?;
        serde_json::from_str::<DiffReport>(&raw).ok()
    }

    pub fn list_reports(&self, limit: usize) -> Vec<DiffReport> {
        let Ok(con) = self.connect() else {
            return Vec::new();
        };
        let Ok(mut stmt) = con.prepare(
            "SELECT report_json FROM operations ORDER BY created_at DESC LIMIT ?1;",
        ) else {
            return Vec::new();
        };
        stmt.query_map([limit as i64], |r| r.get::<_, String>(0))
            .ok()
            .map(|rows| {
                rows.flatten()
                    .filter_map(|raw| serde_json::from_str::<DiffReport>(&raw).ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn count_reports(&self) -> usize {
        let Ok(con) = self.connect() else {
            return 0;
        };
        con.query_row("SELECT COUNT(*) FROM operations;", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0)
            .max(0) as usize
    }

    pub fn mark_undone(&self, operation_id: &str) -> bool {
        let Some(mut report) = self.get_report(operation_id) else {
            return false;
        };
        let mut changed = false;
        for item in &mut report.items {
            if UNDOABLE_STRATEGIES.contains(&item.strategy.as_str()) && item.status == "success" {
                item.undone = true;
                changed = true;
            }
        }
        if changed {
            let _ = self.save_report(&report);
        }
        changed
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }
}
