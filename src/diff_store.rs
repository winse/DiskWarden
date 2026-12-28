use crate::models::DiffReport;
use rusqlite::{params, Connection};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const UNDOABLE_STRATEGIES: &[&str] = &[
    "ntfs_compress",
    "ntfs_lzx_compress",
    "safe_quarantine",
    "relocate_junction",
];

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
        let mut rep = serde_json::from_str::<DiffReport>(&raw).ok()?;
        sanitize_legacy_mojibake_report(&mut rep);
        Some(rep)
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
                    .filter_map(|raw| {
                        let mut rep = serde_json::from_str::<DiffReport>(&raw).ok()?;
                        sanitize_legacy_mojibake_report(&mut rep);
                        Some(rep)
                    })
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
            if UNDOABLE_STRATEGIES.contains(&item.strategy.as_str())
                && item.status == "success"
                && !item.undone
            {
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

/// 净化旧版历史审计记录中因 `String::from_utf8_lossy` 导致的 Windows OEM 乱码（仅对含 `\u{fffd}` 的旧版记录生效）
pub fn sanitize_legacy_mojibake_text(text: &str) -> Option<String> {
    if !text.contains('\u{fffd}') {
        return None;
    }
    if text.starts_with("NTFS 压缩完成:") || text.starts_with("NTFS 压缩完成：") {
        return Some("NTFS 压缩完成（历史记录中的旧版控制台原文因编码缺失已净化）".into());
    }
    if text.starts_with("NTFS 解压还原完成:") || text.starts_with("NTFS 解压还原完成：") {
        return Some("NTFS 解压还原完成（历史记录中的旧版控制台原文因编码缺失已净化）".into());
    }
    if text.starts_with("compact 返回错误码") {
        let head = text.split(':').next().unwrap_or("compact 返回错误码").trim();
        return Some(format!(
            "{head}（历史记录中的旧版错误输出因编码缺失已净化）"
        ));
    }
    if let Some((prefix, _)) = text.split_once("mklink /J 失败:") {
        return Some(format!(
            "{prefix}mklink /J 失败（历史记录中的旧版错误输出因编码缺失已净化）"
        ));
    }
    if let Some((prefix, _)) = text.split_once("diskpart 紧缩失败:") {
        return Some(format!(
            "{prefix}diskpart 紧缩失败（历史记录中的旧版错误输出因编码缺失已净化）"
        ));
    }
    None
}

pub fn sanitize_legacy_mojibake_report(report: &mut DiffReport) {
    for item in &mut report.items {
        if let Some(clean) = sanitize_legacy_mojibake_text(&item.message) {
            item.message = clean;
        }
        for ap in &mut item.affected_paths {
            if let Some(clean) = sanitize_legacy_mojibake_text(&ap.note) {
                ap.note = clean;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AffectedPathDetail, DiffItem};

    #[test]
    fn test_sanitize_legacy_mojibake_report_and_roundtrip() {
        let garbled = "NTFS 压缩完成: \u{fffd}\u{fffd}\u{fffd}\u{fffd}Ŀ¼ C:\\Users\\P16\\.local\\share\\opencode\\ \u{fffd}\u{fffd}ѹ\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}ļ\u{fffd}";
        let clean_msg = "NTFS 压缩完成: 已压缩 3 个目录中的 4 个文件。 总共 12,004 字节的数据保存在 8,192 字节中。 压缩率为 1.5 到 1。";

        assert!(sanitize_legacy_mojibake_text(clean_msg).is_none());
        let fixed = sanitize_legacy_mojibake_text(garbled).expect("should sanitize legacy mojibake");
        assert!(!fixed.contains('\u{fffd}'));
        assert!(!fixed.contains("Ŀ¼"));
        assert!(fixed.starts_with("NTFS 压缩完成"));

        let td = tempfile::tempdir().expect("tempdir");
        let store = DiffStore::new(td.path().join("operations.db"));
        let report = DiffReport {
            operation_id: "test_mojibake_op".into(),
            created_at: "2026-12-21T13:47:15Z".into(),
            dry_run: false,
            total_before_logical_bytes: 100,
            total_before_disk_bytes: 100,
            total_after_logical_bytes: 100,
            total_after_disk_bytes: 50,
            total_saved_disk_bytes: 50,
            total_saved_percent: 50.0,
            total_duration_seconds: 1.0,
            items: vec![DiffItem {
                path: r"C:\Users\P16\.local\share\opencode".into(),
                tool_id: "opencode".into(),
                strategy: "ntfs_compress".into(),
                reversible: true,
                status: "success".into(),
                before_logical_bytes: 100,
                before_disk_bytes: 100,
                after_logical_bytes: 100,
                after_disk_bytes: 50,
                saved_disk_bytes: 50,
                saved_percent: 50.0,
                compression_ratio: 2.0,
                duration_seconds: 1.0,
                message: garbled.into(),
                undone: false,
                quarantine_path: None,
                relocate_target: None,
                clear_children_only: false,
                item_name: "OpenCode".into(),
                ring: "R1".into(),
                affected_paths: vec![AffectedPathDetail {
                    path: r"C:\Users\P16\.local\share\opencode".into(),
                    outcome: "updated".into(),
                    bytes: 100,
                    target_path: None,
                    note: garbled.into(),
                }],
                ..Default::default()
            }],
            source: "gui_manual".into(),
            trigger_reason: "manual".into(),
            title: "test".into(),
            summary: "test".into(),
            guardian_run_id: None,
            related_operation_id: None,
            ..Default::default()
        };
        store.save_report(&report).expect("save");

        let loaded = store.get_report("test_mojibake_op").expect("load");
        assert!(!loaded.items[0].message.contains('\u{fffd}'));
        assert!(!loaded.items[0].affected_paths[0].note.contains('\u{fffd}'));

        let listed = store.list_reports(10);
        assert_eq!(listed.len(), 1);
        assert!(!listed[0].items[0].message.contains('\u{fffd}'));
    }
}
