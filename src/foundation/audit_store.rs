use crate::diff_store::DiffStore;
use crate::foundation::history_index::{
    rank_history_targets, upsert_from_diff_item, CleanupHistorySummary, CleanupHistoryTarget,
    CleanupHistoryUpsert,
};
use crate::foundation::types::{RingKind, RulesConfig};
use crate::models::{DiffItem, DiffReport};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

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
    /// staging → staged → restoring/purging → restored/purged，异常转 needs_recovery。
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
    /// 关联的完整操作审计记录 ID（指向 operations 表，用于点击「查看详情」直接展开具体路径与状态）
    #[serde(default)]
    pub operation_id: Option<String>,
    /// 本次巡检扫描策略："history_first" | "history_only" | "history_plus_fallback" | "full_scan" | "injected_nodes"
    #[serde(default)]
    pub scan_mode: String,
    /// 历史目录快扫阶段探测的已知清理热点数量
    #[serde(default)]
    pub history_targets_probed: usize,
    /// 是否跳过了全盘探索扫描
    #[serde(default)]
    pub full_scan_skipped: bool,
}

/// 统一审计库（兼容 v2 `operations` 表，新增 `trash_entries` 与 `guardian_runs` 表）
pub struct AuditStore {
    pub db_path: PathBuf,
    pub diff_store: DiffStore,
}

// 待决范围只用于展示和统计。到期销毁仍须单独核对 staged 状态及到期时间。
const PENDING_TRASH_FILTER: &str =
    "status IN ('staged', 'needs_recovery', 'legacy_review', 'restore_conflict')";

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
            CREATE INDEX IF NOT EXISTS idx_trash_due
                ON trash_entries(status, julianday(expires_at), id);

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
                summary TEXT NOT NULL,
                operation_id TEXT,
                scan_mode TEXT NOT NULL DEFAULT '',
                history_targets_probed INTEGER NOT NULL DEFAULT 0,
                full_scan_skipped INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_guardian_started ON guardian_runs(started_at DESC);

            CREATE TABLE IF NOT EXISTS cleanup_history_targets (
                target_key TEXT PRIMARY KEY,
                target_kind TEXT NOT NULL,
                ring TEXT NOT NULL,
                provider_id TEXT NOT NULL,
                name TEXT NOT NULL,
                path TEXT NOT NULL,
                drive TEXT NOT NULL,
                tier TEXT NOT NULL,
                action TEXT NOT NULL,
                clear_children_only INTEGER NOT NULL DEFAULT 0,
                retain_keep_n INTEGER,
                retain_hash_dirs_only INTEGER NOT NULL DEFAULT 0,
                min_age_hours INTEGER NOT NULL DEFAULT 0,
                keep_file_globs_json TEXT NOT NULL DEFAULT '[]',
                retain_entry_globs_json TEXT NOT NULL DEFAULT '[]',
                metadata_json TEXT NOT NULL DEFAULT '{}',
                clean_count INTEGER NOT NULL DEFAULT 0,
                total_freed_bytes INTEGER NOT NULL DEFAULT 0,
                last_freed_bytes INTEGER NOT NULL DEFAULT 0,
                last_cleaned_at TEXT,
                last_seen_bytes INTEGER NOT NULL DEFAULT 0,
                last_seen_at TEXT NOT NULL,
                last_probed_at TEXT,
                consecutive_misses INTEGER NOT NULL DEFAULT 0,
                source TEXT NOT NULL DEFAULT 'cleanup'
            );
            -- v1 的体积包含暂存等估值，只作为热点排名依据。净收益保留符号并单独累计。
            CREATE TABLE IF NOT EXISTS cleanup_history_net (
                target_key TEXT PRIMARY KEY,
                net_bytes INTEGER NOT NULL,
                last_net_bytes INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_cht_drive_tier
                ON cleanup_history_targets(drive, tier, clean_count DESC, total_freed_bytes DESC);
            CREATE INDEX IF NOT EXISTS idx_cht_priority
                ON cleanup_history_targets(clean_count DESC, total_freed_bytes DESC, last_seen_at DESC);

            CREATE TABLE IF NOT EXISTS guardian_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );",
        )?;
        // 兼容存量旧表：平滑补加 guardian_runs 新增列
        let existing_cols: HashSet<String> = con
            .prepare("PRAGMA table_info(guardian_runs);")
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map([], |r| r.get::<_, String>(1))
                    .ok()
                    .map(|rows| rows.flatten().collect())
            })
            .unwrap_or_default();
        if !existing_cols.contains("operation_id") {
            let _ = con.execute("ALTER TABLE guardian_runs ADD COLUMN operation_id TEXT;", []);
        }
        if !existing_cols.contains("scan_mode") {
            let _ = con.execute(
                "ALTER TABLE guardian_runs ADD COLUMN scan_mode TEXT NOT NULL DEFAULT '';",
                [],
            );
        }
        if !existing_cols.contains("history_targets_probed") {
            let _ = con.execute(
                "ALTER TABLE guardian_runs ADD COLUMN history_targets_probed INTEGER NOT NULL DEFAULT 0;",
                [],
            );
        }
        if !existing_cols.contains("full_scan_skipped") {
            let _ = con.execute(
                "ALTER TABLE guardian_runs ADD COLUMN full_scan_skipped INTEGER NOT NULL DEFAULT 0;",
                [],
            );
        }
        Ok(())
    }

    pub fn save_diff_report(&self, report: &DiffReport) -> rusqlite::Result<()> {
        self.diff_store.save_report(report)
    }

    pub fn get_diff_report(&self, operation_id: &str) -> Option<DiffReport> {
        self.diff_store.get_report(operation_id)
    }

    pub fn list_diff_reports(&self, limit: usize) -> Vec<DiffReport> {
        self.diff_store.list_reports(limit)
    }

    pub fn count_diff_reports(&self) -> usize {
        self.diff_store.count_reports()
    }

    /// 通用持久化操作记录写入（用于暂存还原/销毁、僵尸进程解锁、配置变更、Skill/MCP 安装、归档同步等每次操作均留痕）
    #[allow(clippy::too_many_arguments)]
    pub fn record_event(
        &self,
        source: &str,
        trigger_reason: &str,
        title: &str,
        summary: &str,
        dry_run: bool,
        duration_seconds: f64,
        items: Vec<DiffItem>,
        guardian_run_id: Option<String>,
        related_operation_id: Option<String>,
    ) -> DiffReport {
        let op_id = format!(
            "v3_{}_{}",
            Utc::now().format("%Y%m%d_%H%M%S"),
            &Uuid::new_v4().simple().to_string()[..6]
        );
        let tot_b_log: u64 = items.iter().map(|i| i.before_logical_bytes).sum();
        let tot_b_disk: u64 = items.iter().map(|i| i.before_disk_bytes).sum();
        let tot_a_log: u64 = items.iter().map(|i| i.after_logical_bytes).sum();
        let tot_a_disk: u64 = items.iter().map(|i| i.after_disk_bytes).sum();
        let mut report = DiffReport {
            operation_id: op_id,
            created_at: Utc::now().to_rfc3339(),
            dry_run,
            total_before_logical_bytes: tot_b_log,
            total_before_disk_bytes: tot_b_disk,
            total_after_logical_bytes: tot_a_log,
            total_after_disk_bytes: tot_a_disk,
            total_duration_seconds: (duration_seconds * 1000.0).round() / 1000.0,
            items,
            source: source.to_string(),
            trigger_reason: trigger_reason.to_string(),
            title: title.to_string(),
            summary: summary.to_string(),
            guardian_run_id,
            related_operation_id,
            ..Default::default()
        };
        report.account_space();
        if let Err(e) = self.save_diff_report(&report) {
            report.audit_error = Some(e.to_string());
            report.summary.push_str(&format!(" · 审计写入失败：{e}，请核对已执行项"));
        }
        report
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

    pub(crate) fn insert_missing_trash_entry(
        &self, entry: &TrashEntryRecord,
    ) -> rusqlite::Result<usize> {
        self.connect()?.execute(
            "INSERT OR IGNORE INTO trash_entries (
                 id, operation_id, original_path, trash_path, volume_root,
                 ring, name, disk_bytes, created_at, expires_at, status
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11);",
            params![entry.id, entry.operation_id, entry.original_path, entry.trash_path,
                entry.volume_root, entry.ring, entry.name, entry.disk_bytes as i64,
                entry.created_at, entry.expires_at, entry.status],
        )
    }

    pub(crate) fn needs_legacy_trash_review(&self) -> rusqlite::Result<bool> {
        self.connect()?.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM guardian_meta WHERE key = 'trash_legacy_review_v32');",
            [], |r| r.get(0),
        )
    }

    pub(crate) fn mark_legacy_trash_reviewed(&self) -> rusqlite::Result<usize> {
        let con = self.connect()?;
        // v3.1 的暂存 ID 使用 tr_ 前缀，无完整清单。升级后只允许用户手动无覆盖取回。
        let count = con.execute(
            "UPDATE trash_entries SET status='legacy_review'
             WHERE status='staged' AND id GLOB 'tr_*' AND expires_at <> 'never';", [],
        )?;
        con.execute(
            "INSERT OR IGNORE INTO guardian_meta (key, value, updated_at)
             VALUES ('trash_legacy_review_v32', '1', ?1);", [Utc::now().to_rfc3339()],
        )?;
        Ok(count)
    }

    pub fn list_trash_entries(&self, only_pending: bool, limit: usize) -> Vec<TrashEntryRecord> {
        let Ok(con) = self.connect() else {
            return Vec::new();
        };
        let ordering = if only_pending {
            format!("WHERE {PENDING_TRASH_FILTER} ORDER BY CASE status WHEN 'needs_recovery' THEN 0 ELSE 1 END, created_at DESC")
        } else {
            "ORDER BY created_at DESC".to_owned()
        };
        let sql = format!(
            "SELECT id, operation_id, original_path, trash_path, volume_root, ring, name,
                    disk_bytes, created_at, expires_at, status
             FROM trash_entries {ordering} LIMIT ?1;"
        );
        let Ok(mut stmt) = con.prepare(&sql) else {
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
        if self.connect()?.execute(
            "UPDATE trash_entries SET status = ?2 WHERE id = ?1;",
            params![id, status],
        )? != 1 {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        Ok(())
    }

    /// 进程间抢占：必须精确命中原状态。文件操作不能重放已被其他实例处理的记录。
    pub(crate) fn transition_trash_status(
        &self, id: &str, from: &str, to: &str,
    ) -> rusqlite::Result<()> {
        if self.connect()?.execute(
            "UPDATE trash_entries SET status = ?3 WHERE id = ?1 AND status = ?2;",
            params![id, from, to],
        )? != 1 {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        Ok(())
    }

    pub(crate) fn interrupted_trash_ids(&self) -> rusqlite::Result<Vec<String>> {
        let con = self.connect()?;
        let mut stmt = con.prepare(
            "SELECT id FROM trash_entries WHERE status IN ('staging', 'restoring', 'purging');",
        )?;
        let ids = stmt.query_map([], |row| row.get(0))?.collect();
        ids
    }

    pub fn count_staged_trash(&self) -> (usize, u64) {
        self.count_trash("status = 'staged'")
    }

    /// 待处理的记录数和登记字节数，不表示当前可释放的空间。
    pub fn count_pending_trash(&self) -> (usize, u64) {
        self.count_trash(PENDING_TRASH_FILTER)
    }

    fn count_trash(&self, filter: &'static str) -> (usize, u64) {
        let Ok(con) = self.connect() else {
            return (0, 0);
        };
        con.query_row(
            &format!("SELECT COUNT(*), COALESCE(SUM(MAX(disk_bytes, 0)), 0) FROM trash_entries WHERE {filter};"),
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?.max(0) as usize,
                    r.get::<_, i64>(1)?.max(0) as u64,
                ))
            },
        )
        .unwrap_or((0, 0))
    }

    pub fn list_expired_staged_trash(&self, now: DateTime<Utc>) -> Vec<TrashEntryRecord> {
        self.try_expired_staged_trash(now).unwrap_or_default()
    }

    pub(crate) fn try_expired_staged_trash(
        &self, now: DateTime<Utc>,
    ) -> rusqlite::Result<Vec<TrashEntryRecord>> {
        // 先过滤已到期项，再按稳定的 (到期时间, ID) 游标分页。GUI 的页长不限制守护处理量。
        let con = self.connect()?;
        let mut stmt = con.prepare(
            "SELECT id, operation_id, original_path, trash_path, volume_root, ring, name,
                    disk_bytes, created_at, expires_at, status FROM trash_entries
             WHERE status = 'staged' AND julianday(expires_at) <= julianday(?1)
               AND (julianday(expires_at), id) > (julianday(?2), ?3)
             ORDER BY julianday(expires_at), id LIMIT 256;",
        )?;
        let now = now.to_rfc3339();
        let mut due: Vec<TrashEntryRecord> = vec![];
        loop {
            let (expires, id) = due.last().map(|r| (r.expires_at.as_str(), r.id.as_str()))
                .unwrap_or(("0001-01-01", ""));
            let rows = stmt.query_map(params![now, expires, id], |r| {
                Ok(TrashEntryRecord {
                    id: r.get(0)?, operation_id: r.get(1)?, original_path: r.get(2)?,
                    trash_path: r.get(3)?, volume_root: r.get(4)?, ring: r.get(5)?,
                    name: r.get(6)?, disk_bytes: r.get::<_, i64>(7)?.max(0) as u64,
                    created_at: r.get(8)?, expires_at: r.get(9)?, status: r.get(10)?,
                })
            })?;
            let start = due.len();
            for row in rows {
                due.push(row?);
            }
            if due.len() - start < 256 {
                return Ok(due);
            }
        }
    }

    pub fn save_guardian_run(&self, run: &GuardianRunRecord) -> rusqlite::Result<()> {
        let con = self.connect()?;
        con.execute(
            "INSERT OR REPLACE INTO guardian_runs (
                run_id, started_at, trigger_reason, dry_run,
                l0_purged_items, l0_freed_bytes,
                l1_trashed_items, l1_trashed_bytes,
                expired_trash_purged_bytes, l2_alert_bytes, summary, operation_id,
                scan_mode, history_targets_probed, full_scan_skipped
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15);",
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
                run.operation_id,
                run.scan_mode,
                run.history_targets_probed as i64,
                if run.full_scan_skipped { 1i64 } else { 0i64 },
            ],
        )?;
        Ok(())
    }

    pub fn get_guardian_run(&self, run_id: &str) -> Option<GuardianRunRecord> {
        let con = self.connect().ok()?;
        con.query_row(
            "SELECT run_id, started_at, trigger_reason, dry_run,
                    l0_purged_items, l0_freed_bytes,
                    l1_trashed_items, l1_trashed_bytes,
                    expired_trash_purged_bytes, l2_alert_bytes, summary, operation_id,
                    scan_mode, history_targets_probed, full_scan_skipped
             FROM guardian_runs WHERE run_id = ?1;",
            [run_id],
            |r| {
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
                    operation_id: r.get(11).ok().flatten(),
                    scan_mode: r.get::<_, Option<String>>(12).ok().flatten().unwrap_or_default(),
                    history_targets_probed: r
                        .get::<_, Option<i64>>(13)
                        .ok()
                        .flatten()
                        .unwrap_or(0)
                        .max(0) as usize,
                    full_scan_skipped: r.get::<_, Option<i64>>(14).ok().flatten().unwrap_or(0) != 0,
                })
            },
        )
        .ok()
    }

    pub fn list_guardian_runs(&self, limit: usize) -> Vec<GuardianRunRecord> {
        let Ok(con) = self.connect() else {
            return Vec::new();
        };
        let Ok(mut stmt) = con.prepare(
            "SELECT run_id, started_at, trigger_reason, dry_run,
                    l0_purged_items, l0_freed_bytes,
                    l1_trashed_items, l1_trashed_bytes,
                    expired_trash_purged_bytes, l2_alert_bytes, summary, operation_id,
                    scan_mode, history_targets_probed, full_scan_skipped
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
                operation_id: r.get(11).ok().flatten(),
                scan_mode: r.get::<_, Option<String>>(12).ok().flatten().unwrap_or_default(),
                history_targets_probed: r
                    .get::<_, Option<i64>>(13)
                    .ok()
                    .flatten()
                    .unwrap_or(0)
                    .max(0) as usize,
                full_scan_skipped: r.get::<_, Option<i64>>(14).ok().flatten().unwrap_or(0) != 0,
            })
        })
        .ok()
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    /// 查找指定守护巡检对应的完整操作审计记录（优先直接通过 operation_id 关联；兼容旧版未写 operation_id 的历史记录按时间戳邻近匹配）
    pub fn find_operation_for_guardian_run(&self, run: &GuardianRunRecord) -> Option<DiffReport> {
        if let Some(op_id) = run.operation_id.as_deref().filter(|s| !s.is_empty()) {
            if let Some(rep) = self.get_diff_report(op_id) {
                return Some(rep);
            }
        }
        let target_ts = DateTime::parse_from_rfc3339(&run.started_at)
            .ok()?
            .with_timezone(&Utc);
        let candidates = self.list_diff_reports(500);
        candidates
            .into_iter()
            .filter_map(|rep| {
                if rep.guardian_run_id.as_deref() == Some(run.run_id.as_str()) {
                    return Some((0i64, 0i64, rep));
                }
                if rep.dry_run != run.dry_run {
                    return None;
                }
                let rep_ts = DateTime::parse_from_rfc3339(&rep.created_at)
                    .ok()?
                    .with_timezone(&Utc);
                let delta_ms = (target_ts - rep_ts).num_milliseconds().abs();
                if delta_ms <= 15_000 {
                    let expected = (run.l0_freed_bytes + run.expired_trash_purged_bytes) as i64;
                    let byte_diff = (rep.total_saved_disk_bytes - expected).abs();
                    Some((if byte_diff == 0 { 0 } else { 1 }, delta_ms, rep))
                } else {
                    None
                }
            })
            .min_by_key(|(rank, delta_ms, _)| (*rank, *delta_ms))
            .map(|(_, _, rep)| rep)
    }

    pub fn total_guardian_freed_bytes(&self) -> u64 {
        let Ok(con) = self.connect() else {
            return 0;
        };
        con.query_row(
            // 旧巡检没有可靠的净收益口径，保留日志但只累计能对应到新版实清报告的记录。
            "SELECT COALESCE(SUM(o.total_saved_disk_bytes), 0)
             FROM operations o
             WHERE o.dry_run = 0 AND o.operation_id IN (
                 SELECT operation_id FROM guardian_runs WHERE dry_run = 0 AND operation_id IS NOT NULL
             ) AND CASE WHEN json_valid(o.report_json)
                        THEN json_extract(o.report_json, '$.accounting_version') = 2
                        ELSE 0 END;",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        .max(0) as u64
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    // ========================================================================
    // 守护元信息 (guardian_meta) & 历史清理目录热点索引 (cleanup_history_targets)
    // ========================================================================

    pub fn get_meta(&self, key: &str) -> Option<String> {
        let con = self.connect().ok()?;
        con.query_row(
            "SELECT value FROM guardian_meta WHERE key = ?1;",
            [key],
            |r| r.get::<_, String>(0),
        )
        .ok()
    }

    pub fn set_meta(&self, key: &str, value: &str) -> rusqlite::Result<()> {
        let con = self.connect()?;
        let now = Utc::now().to_rfc3339();
        con.execute(
            "INSERT OR REPLACE INTO guardian_meta (key, value, updated_at) VALUES (?1, ?2, ?3);",
            params![key, value, now],
        )?;
        Ok(())
    }

    /// 记录一次真实清理命中的目录/规则到历史热点表（clean_count + 1，累计释放字节累加，优先级最高）
    pub fn record_cleaned_history_target(&self, rec: &CleanupHistoryUpsert) -> rusqlite::Result<()> {
        let mut con = self.connect()?;
        let tx = con.transaction()?;
        Self::upsert_cleaned(&tx, rec)?;
        tx.execute(
            "INSERT INTO cleanup_history_net (target_key, net_bytes, last_net_bytes)
             VALUES (?1, ?2, ?2)
             ON CONFLICT(target_key) DO UPDATE SET
             net_bytes = cleanup_history_net.net_bytes + excluded.last_net_bytes,
             last_net_bytes = excluded.last_net_bytes;",
            params![rec.target_key, rec.freed_bytes],
        )?;
        tx.commit()
    }

    fn upsert_cleaned(con: &Connection, rec: &CleanupHistoryUpsert) -> rusqlite::Result<()> {
        let now = rec
            .observed_at
            .clone()
            .unwrap_or_else(|| Utc::now().to_rfc3339());
        let keep_json = serde_json::to_string(&rec.keep_file_globs).unwrap_or_else(|_| "[]".into());
        let retain_globs_json =
            serde_json::to_string(&rec.retain_entry_globs).unwrap_or_else(|_| "[]".into());
        let meta_json = serde_json::to_string(&rec.metadata).unwrap_or_else(|_| "{}".into());
        let freed = rec.freed_bytes.max(0) as i64;
        let seen = rec.seen_bytes.max(rec.freed_bytes.max(0) as u64) as i64;
        con.execute(
            "INSERT INTO cleanup_history_targets (
                target_key, target_kind, ring, provider_id, name, path, drive, tier, action,
                clear_children_only, retain_keep_n, retain_hash_dirs_only, min_age_hours,
                keep_file_globs_json, retain_entry_globs_json, metadata_json,
                clean_count, total_freed_bytes, last_freed_bytes, last_cleaned_at,
                last_seen_bytes, last_seen_at, last_probed_at, consecutive_misses, source
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                ?10, ?11, ?12, ?13,
                ?14, ?15, ?16,
                1, ?17, ?17, ?18,
                ?19, ?18, ?18, 0, 'cleanup'
            )
            ON CONFLICT(target_key) DO UPDATE SET
                name = excluded.name,
                path = excluded.path,
                drive = CASE WHEN excluded.drive != '' THEN excluded.drive ELSE cleanup_history_targets.drive END,
                tier = excluded.tier,
                action = excluded.action,
                clear_children_only = excluded.clear_children_only,
                retain_keep_n = COALESCE(excluded.retain_keep_n, cleanup_history_targets.retain_keep_n),
                retain_hash_dirs_only = excluded.retain_hash_dirs_only,
                min_age_hours = excluded.min_age_hours,
                keep_file_globs_json = CASE WHEN excluded.keep_file_globs_json != '[]' THEN excluded.keep_file_globs_json ELSE cleanup_history_targets.keep_file_globs_json END,
                retain_entry_globs_json = CASE WHEN excluded.retain_entry_globs_json != '[]' THEN excluded.retain_entry_globs_json ELSE cleanup_history_targets.retain_entry_globs_json END,
                metadata_json = CASE WHEN excluded.metadata_json != '{}' THEN excluded.metadata_json ELSE cleanup_history_targets.metadata_json END,
                clean_count = cleanup_history_targets.clean_count + 1,
                total_freed_bytes = cleanup_history_targets.total_freed_bytes + excluded.last_freed_bytes,
                last_freed_bytes = excluded.last_freed_bytes,
                last_cleaned_at = CASE
                    WHEN cleanup_history_targets.last_cleaned_at IS NULL OR excluded.last_cleaned_at > cleanup_history_targets.last_cleaned_at
                    THEN excluded.last_cleaned_at
                    ELSE cleanup_history_targets.last_cleaned_at
                END,
                last_seen_bytes = excluded.last_seen_bytes,
                last_seen_at = excluded.last_seen_at,
                last_probed_at = excluded.last_probed_at,
                consecutive_misses = 0,
                source = 'cleanup';",
            params![
                rec.target_key,
                rec.target_kind,
                rec.ring,
                rec.provider_id,
                rec.name,
                rec.path,
                rec.drive,
                rec.tier,
                rec.action,
                if rec.clear_children_only { 1i64 } else { 0i64 },
                rec.retain_keep_n.map(|v| v as i64),
                if rec.retain_hash_dirs_only { 1i64 } else { 0i64 },
                rec.min_age_hours as i64,
                keep_json,
                retain_globs_json,
                meta_json,
                freed,
                now,
                seen,
            ],
        )?;
        Ok(())
    }

    /// 记录全盘扫描发现的可回收热点目录（保留已有 cleanup 历史计数与优先级，绝不降级已清理目录）
    pub fn record_scan_hotspot_target(&self, rec: &CleanupHistoryUpsert) -> rusqlite::Result<()> {
        let con = self.connect()?;
        let now = rec
            .observed_at
            .clone()
            .unwrap_or_else(|| Utc::now().to_rfc3339());
        let keep_json = serde_json::to_string(&rec.keep_file_globs).unwrap_or_else(|_| "[]".into());
        let retain_globs_json =
            serde_json::to_string(&rec.retain_entry_globs).unwrap_or_else(|_| "[]".into());
        let meta_json = serde_json::to_string(&rec.metadata).unwrap_or_else(|_| "{}".into());
        let seen = rec.seen_bytes as i64;
        con.execute(
            "INSERT INTO cleanup_history_targets (
                target_key, target_kind, ring, provider_id, name, path, drive, tier, action,
                clear_children_only, retain_keep_n, retain_hash_dirs_only, min_age_hours,
                keep_file_globs_json, retain_entry_globs_json, metadata_json,
                clean_count, total_freed_bytes, last_freed_bytes, last_cleaned_at,
                last_seen_bytes, last_seen_at, last_probed_at, consecutive_misses, source
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                ?10, ?11, ?12, ?13,
                ?14, ?15, ?16,
                0, 0, 0, NULL,
                ?17, ?18, ?18, 0, 'scan_hotspot'
            )
            ON CONFLICT(target_key) DO UPDATE SET
                name = excluded.name,
                path = excluded.path,
                drive = CASE WHEN excluded.drive != '' THEN excluded.drive ELSE cleanup_history_targets.drive END,
                tier = excluded.tier,
                action = excluded.action,
                clear_children_only = excluded.clear_children_only,
                retain_keep_n = COALESCE(excluded.retain_keep_n, cleanup_history_targets.retain_keep_n),
                retain_hash_dirs_only = excluded.retain_hash_dirs_only,
                min_age_hours = excluded.min_age_hours,
                keep_file_globs_json = excluded.keep_file_globs_json,
                retain_entry_globs_json = excluded.retain_entry_globs_json,
                metadata_json = CASE WHEN excluded.metadata_json != '{}' THEN excluded.metadata_json ELSE cleanup_history_targets.metadata_json END,
                last_seen_bytes = excluded.last_seen_bytes,
                last_seen_at = excluded.last_seen_at,
                last_probed_at = excluded.last_probed_at,
                consecutive_misses = 0;",
            params![
                rec.target_key,
                rec.target_kind,
                rec.ring,
                rec.provider_id,
                rec.name,
                rec.path,
                rec.drive,
                rec.tier,
                rec.action,
                if rec.clear_children_only { 1i64 } else { 0i64 },
                rec.retain_keep_n.map(|v| v as i64),
                if rec.retain_hash_dirs_only { 1i64 } else { 0i64 },
                rec.min_age_hours as i64,
                keep_json,
                retain_globs_json,
                meta_json,
                seen,
                now,
            ],
        )?;
        Ok(())
    }

    /// 更新历史热点的一次探测结果（命中则归零 consecutive_misses 并刷新 last_seen_bytes；未命中则累加 consecutive_misses）
    pub fn record_history_probe_outcome(
        &self,
        target_key: &str,
        hit_bytes: Option<u64>,
    ) -> rusqlite::Result<()> {
        let con = self.connect()?;
        let now = Utc::now().to_rfc3339();
        if let Some(bytes) = hit_bytes {
            con.execute(
                "UPDATE cleanup_history_targets
                 SET last_seen_bytes = ?2, last_seen_at = ?3, last_probed_at = ?3, consecutive_misses = 0
                 WHERE target_key = ?1;",
                params![target_key, bytes as i64, now],
            )?;
        } else {
            con.execute(
                "UPDATE cleanup_history_targets
                 SET last_seen_bytes = 0, last_probed_at = ?2, consecutive_misses = consecutive_misses + 1
                 WHERE target_key = ?1;",
                params![target_key, now],
            )?;
        }
        Ok(())
    }

    pub fn list_all_history_targets(&self, limit: usize) -> Vec<CleanupHistoryTarget> {
        self.connect().and_then(|con| Self::read_history_targets(&con, limit)).unwrap_or_default()
    }

    fn read_history_targets(
        con: &Connection,
        limit: usize,
    ) -> rusqlite::Result<Vec<CleanupHistoryTarget>> {
        let mut stmt = con.prepare(
            "SELECT target_key, target_kind, ring, provider_id, name, path, drive, tier, action,
                    clear_children_only, retain_keep_n, retain_hash_dirs_only, min_age_hours,
                    keep_file_globs_json, retain_entry_globs_json, metadata_json,
                    clean_count, COALESCE(net_bytes, 0), COALESCE(last_net_bytes, 0), last_cleaned_at,
                    last_seen_bytes, last_seen_at, last_probed_at, consecutive_misses, source
             FROM cleanup_history_targets LEFT JOIN cleanup_history_net USING(target_key)
             ORDER BY clean_count DESC, total_freed_bytes DESC, last_seen_bytes DESC
             LIMIT ?1;",
        )?;
        let rows = stmt.query_map([limit as i64], |r| {
            let keep_raw: String = r.get(13)?;
            let retain_raw: String = r.get(14)?;
            let meta_raw: String = r.get(15)?;
            Ok(CleanupHistoryTarget {
                target_key: r.get(0)?,
                target_kind: r.get(1)?,
                ring: r.get(2)?,
                provider_id: r.get(3)?,
                name: r.get(4)?,
                path: r.get(5)?,
                drive: r.get(6)?,
                tier: r.get(7)?,
                action: r.get(8)?,
                clear_children_only: r.get::<_, i64>(9)? != 0,
                retain_keep_n: r.get::<_, Option<i64>>(10)?.map(|v| v.max(0) as usize),
                retain_hash_dirs_only: r.get::<_, i64>(11)? != 0,
                min_age_hours: r.get::<_, i64>(12)?.max(0) as u64,
                keep_file_globs: serde_json::from_str(&keep_raw).unwrap_or_default(),
                retain_entry_globs: serde_json::from_str(&retain_raw).unwrap_or_default(),
                metadata: serde_json::from_str::<HashMap<String, String>>(&meta_raw)
                    .unwrap_or_default(),
                clean_count: r.get::<_, i64>(16)?.max(0) as u64,
                total_freed_bytes: r.get::<_, i64>(17)?.max(0) as u64,
                last_freed_bytes: r.get::<_, i64>(18)?.max(0) as u64,
                last_cleaned_at: r.get(19)?,
                last_seen_bytes: r.get::<_, i64>(20)?.max(0) as u64,
                last_seen_at: r.get(21)?,
                last_probed_at: r.get(22)?,
                consecutive_misses: r.get::<_, i64>(23)?.max(0) as u64,
                source: r.get(24)?,
            })
        })?;
        rows.collect()
    }

    /// 演练也需要考虑首次升级会回填的热点。只读打开原库，在连接私有的内存表上
    /// 复用相同的回放和合并逻辑，不改变升级标记与原始计数。
    pub(crate) fn guardian_history_targets(
        &self,
        rules: &RulesConfig,
        dry_run: bool,
    ) -> rusqlite::Result<Vec<CleanupHistoryTarget>> {
        if !dry_run {
            if self.get_meta("history_backfilled_v2").as_deref() != Some("1") {
                self.backfill_history(rules)?;
            }
            return Self::read_history_targets(&self.connect()?, i64::MAX as usize);
        }
        let mut con = Connection::open_with_flags(&self.db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        con.busy_timeout(Duration::from_secs(5))?;
        con.execute_batch("PRAGMA temp_store = MEMORY;")?;
        let tx = con.transaction()?;
        if !Self::history_migrated(&tx)? {
            // 不带库名前缀的 SQL 优先查找 TEMP。即使将来回放逻辑改动，main 仍为只读。
            tx.execute_batch(
                "CREATE TEMP TABLE cleanup_history_targets AS SELECT * FROM main.cleanup_history_targets;
                 CREATE UNIQUE INDEX temp.idx_projection_key ON cleanup_history_targets(target_key);"
            )?;
            Self::replay_history(&tx, rules)?;
        }
        Self::read_history_targets(&tx, i64::MAX as usize)
    }

    /// 按「优先目标盘 -> 真实清理过的高产热点 -> 近期扫描热点 -> 连续未命中惩罚」排序获取历史清理目录
    pub fn list_history_targets_prioritized(
        &self,
        preferred_drives: &[String],
        ring_filter: Option<&[RingKind]>,
        l0_only: bool,
        limit: usize,
    ) -> Vec<CleanupHistoryTarget> {
        let all = self.list_all_history_targets(i64::MAX as usize);
        rank_history_targets(all, preferred_drives, ring_filter, l0_only, limit)
    }

    /// 零磁盘遍历读取历史清理目录统计摘要（仅查 SQLite，< 1ms）
    pub fn history_target_summary(&self, top_n: usize) -> CleanupHistorySummary {
        let mut summary = self.connect().and_then(|con| con.query_row(
            "SELECT COUNT(*), COALESCE(SUM(clean_count > 0), 0),
                    COALESCE(SUM(tier = 'L0'), 0), COALESCE(SUM(tier = 'L2'), 0),
                    COALESCE(SUM(net_bytes), 0),
                    COALESCE(SUM(CASE WHEN tier = 'L2' THEN last_seen_bytes ELSE 0 END), 0)
             FROM cleanup_history_targets LEFT JOIN cleanup_history_net USING(target_key);",
            [],
            |row| Ok(CleanupHistorySummary {
                total_targets: row.get(0)?,
                cleaned_targets: row.get(1)?,
                l0_targets: row.get(2)?,
                l2_targets: row.get(3)?,
                cumulative_freed_bytes: row.get(4)?,
                cached_l2_alert_bytes: row.get(5)?,
                top_targets: Vec::new(),
            }),
        )).unwrap_or_default();
        if top_n > 0 {
            summary.top_targets = self.list_history_targets_prioritized(&[], None, false, top_n);
        }
        summary
    }

    /// v1 只回放最近 500 条且不记录明细来源。保留已有计数，按完整日志补全缺失的热点。
    /// 所有写入与升级标记同一事务，失败可重试，不将旧估值写入新净收益表。
    pub fn ensure_history_backfilled(&self, rules: &RulesConfig) -> usize {
        if self.get_meta("history_backfilled_v2").as_deref() == Some("1") {
            return 0;
        }
        self.backfill_history(rules).unwrap_or(0)
    }

    fn history_migrated(con: &Connection) -> rusqlite::Result<bool> {
        con.query_row(
            "SELECT EXISTS(SELECT 1 FROM guardian_meta WHERE key = 'history_backfilled_v2' AND value = '1');",
            [], |r| r.get::<_, bool>(0),
        )
    }

    fn replay_history(tx: &Connection, rules: &RulesConfig) -> rusqlite::Result<usize> {
        let mut replay = HashMap::<String, (CleanupHistoryUpsert, i64)>::new();
        {
            let mut stmt = tx.prepare(
                "SELECT report_json FROM operations WHERE dry_run = 0 ORDER BY created_at, operation_id;"
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let raw: String = row.get(0)?;
                let Ok(rep) = serde_json::from_str::<DiffReport>(&raw) else { continue };
                if rep.dry_run { continue; }
                for item in &rep.items {
                    if item.status != "success" { continue; }
                    if let Some(mut up) = upsert_from_diff_item(item, rules, &rep.created_at) {
                        // v2 由执行器逐项入账，无法可靠判断旧日志是否已处理，绝不二次累加。
                        up.freed_bytes = 0;
                        let count = replay.get(&up.target_key).map_or(1, |(_, n)| n + 1);
                        replay.insert(up.target_key.clone(), (up, count));
                    }
                }
            }
        }
        let mut inserted = 0;
        for (key, (up, count)) in replay {
            let changed = tx.execute(
                "UPDATE cleanup_history_targets SET clean_count = MAX(clean_count, ?2)
                 WHERE target_key = ?1 AND clean_count > 0;", params![key, count],
            )?;
            if changed == 0 {
                Self::upsert_cleaned(tx, &up)?;
                tx.execute("UPDATE cleanup_history_targets SET clean_count = ?2 WHERE target_key = ?1;",
                    params![key, count])?;
                inserted += count as usize;
            }
        }
        Ok(inserted)
    }

    fn backfill_history(&self, rules: &RulesConfig) -> rusqlite::Result<usize> {
        let mut con = self.connect()?;
        let tx = con.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if Self::history_migrated(&tx)? {
            return Ok(0);
        }
        let inserted = Self::replay_history(&tx, rules)?;
        tx.execute(
            "INSERT OR REPLACE INTO guardian_meta (key, value, updated_at)
             VALUES ('history_backfilled_v2', '1', ?1), ('history_backfilled_v1', '1', ?1);",
            [Utc::now().to_rfc3339()],
        )?;
        tx.commit()?;
        Ok(inserted)
    }

    /// 记录手动终止僵尸孤儿进程操作（成功/失败均留痕）
    pub fn record_orphan_reap(
        &self,
        source: &str,
        pid: u32,
        process_name: &str,
        target_path: &str,
        result: &Result<String, String>,
    ) -> DiffReport {
        let (status, outcome, msg) = match result {
            Ok(m) => ("success", "updated", m.clone()),
            Err(e) => ("failed", "failed", e.clone()),
        };
        let item = DiffItem {
            path: target_path.to_string(),
            tool_id: "orphan_reaper".into(),
            strategy: "reap_orphan_process".into(),
            reversible: false,
            status: status.into(),
            duration_seconds: 0.0,
            message: msg.clone(),
            item_name: format!("僵尸孤儿进程 {process_name} (PID {pid})"),
            affected_paths: vec![crate::models::AffectedPathDetail {
                path: target_path.to_string(),
                outcome: outcome.into(),
                bytes: 0,
                target_path: None,
                note: format!("PID {pid} ({process_name}) · {msg}"),
            }],
            ..Default::default()
        };
        self.record_event(
            source,
            "reap_orphan_process",
            &format!("结束僵尸孤儿进程 {process_name} (PID {pid})"),
            &msg,
            false,
            0.0,
            vec![item],
            None,
            None,
        )
    }

    /// 记录开启 WSL .wslconfig sparseVhd=true 操作
    pub fn record_wsl_sparse_enable(
        &self,
        source: &str,
        cfg_path: &Path,
        result: &Result<String, String>,
    ) -> DiffReport {
        let (status, outcome, msg) = match result {
            Ok(m) => ("success", "updated", m.clone()),
            Err(e) => ("failed", "failed", e.clone()),
        };
        let path_str = cfg_path.to_string_lossy().into_owned();
        let item = DiffItem {
            path: path_str.clone(),
            tool_id: "wsl_vhdx".into(),
            strategy: "enable_wsl_sparse_vhd".into(),
            reversible: true,
            status: status.into(),
            message: msg.clone(),
            item_name: "WSL .wslconfig (sparseVhd=true)".into(),
            ring: "container_vhdx".into(),
            affected_paths: vec![crate::models::AffectedPathDetail {
                path: path_str,
                outcome: outcome.into(),
                bytes: 0,
                target_path: None,
                note: msg.clone(),
            }],
            ..Default::default()
        };
        self.record_event(
            source,
            "enable_wsl_sparse_vhd",
            "开启 WSL2 sparseVhd=true 稀疏虚拟盘",
            &msg,
            false,
            0.0,
            vec![item],
            None,
            None,
        )
    }

    /// 记录安装 Disk Guardian Skill / 配置 MCP 操作
    pub fn record_skill_install(
        &self,
        source: &str,
        with_mcp: bool,
        results: &[crate::agent_bridge::skill_exporter::SkillInstallOutcome],
    ) -> DiffReport {
        let ok_cnt = results.iter().filter(|r| r.skill_written).count();
        let mcp_cnt = results.iter().filter(|r| r.mcp_updated).count();
        let mut affected = Vec::new();
        for r in results {
            affected.push(crate::models::AffectedPathDetail {
                path: r.skill_path.clone(),
                outcome: if r.skill_written { "updated" } else { "failed" }.into(),
                bytes: 0,
                target_path: None,
                note: format!("{} · {}", r.display_name, r.message),
            });
        }
        let summary = if with_mcp {
            format!("已为 {ok_cnt} 个本机 AI 客户端安装 Disk Guardian Skill，并配置 {mcp_cnt} 个 MCP 接入")
        } else {
            format!("已为 {ok_cnt} 个本机 AI 客户端安装 Disk Guardian Skill")
        };
        let status = if ok_cnt > 0 || results.is_empty() {
            "success"
        } else {
            "failed"
        };
        let item = DiffItem {
            path: results
                .first()
                .map(|r| r.skill_path.clone())
                .unwrap_or_else(|| "AI Clients".into()),
            tool_id: "skill_exporter".into(),
            strategy: "install_ai_skill".into(),
            reversible: true,
            status: status.into(),
            message: summary.clone(),
            item_name: if with_mcp {
                "安装 AI Skill + 配置 stdio MCP".into()
            } else {
                "安装 Disk Guardian Skill".into()
            },
            affected_paths: affected,
            ..Default::default()
        };
        self.record_event(
            source,
            if with_mcp { "install_skill_mcp" } else { "install_skill" },
            if with_mcp {
                "一键安装 Disk Guardian Skill 与 MCP"
            } else {
                "安装 Disk Guardian Skill"
            },
            &summary,
            false,
            0.0,
            vec![item],
            None,
            None,
        )
    }

    /// 记录守护策略 / 规则配置保存与导出操作
    #[allow(clippy::too_many_arguments)]
    pub fn record_config_save(
        &self,
        source: &str,
        strategy: &str,
        title: &str,
        config_path: &Path,
        summary: &str,
        detail_note: &str,
        ok: bool,
    ) -> DiffReport {
        let p = config_path.to_string_lossy().into_owned();
        let item = DiffItem {
            path: p.clone(),
            tool_id: "config".into(),
            strategy: strategy.into(),
            reversible: false,
            status: if ok { "success" } else { "failed" }.into(),
            message: detail_note.to_string(),
            item_name: title.to_string(),
            affected_paths: vec![crate::models::AffectedPathDetail {
                path: p,
                outcome: if ok { "updated" } else { "failed" }.into(),
                bytes: 0,
                target_path: None,
                note: detail_note.to_string(),
            }],
            ..Default::default()
        };
        self.record_event(
            source,
            strategy,
            title,
            summary,
            false,
            0.0,
            vec![item],
            None,
            None,
        )
    }

    /// 记录沙盒租约登记或永久保护哨兵写入操作
    #[allow(clippy::too_many_arguments)]
    pub fn record_lease_action(
        &self,
        source: &str,
        strategy: &str,
        title: &str,
        target_dir: &Path,
        marker_file: &Path,
        summary: &str,
        detail_note: &str,
        ok: bool,
    ) -> DiffReport {
        let dir_str = target_dir.to_string_lossy().into_owned();
        let file_str = marker_file.to_string_lossy().into_owned();
        let item = DiffItem {
            path: dir_str.clone(),
            tool_id: "sandbox_lease".into(),
            strategy: strategy.into(),
            reversible: true,
            status: if ok { "success" } else { "failed" }.into(),
            message: detail_note.to_string(),
            item_name: title.to_string(),
            ring: "agent_sprawl".into(),
            affected_paths: vec![crate::models::AffectedPathDetail {
                path: file_str,
                outcome: if ok { "updated" } else { "failed" }.into(),
                bytes: 0,
                target_path: Some(dir_str),
                note: detail_note.to_string(),
            }],
            ..Default::default()
        };
        self.record_event(
            source,
            strategy,
            title,
            summary,
            false,
            0.0,
            vec![item],
            None,
            None,
        )
    }

    /// 记录会话归档增量同步操作
    pub fn record_archive_sync(
        &self,
        source: &str,
        archive_db_path: &Path,
        sum: &crate::models::SyncSummary,
    ) -> DiffReport {
        let msg = format!(
            "解析 {} 源 / 跳过未变更 {} / 更新 {} 会话 ({} 条消息)，原始 {} -> 压缩存储 {}",
            sum.sources_parsed,
            sum.sources_skipped_unchanged,
            sum.sessions_upserted,
            sum.messages_upserted,
            crate::platform_fs::format_bytes(sum.raw_bytes_indexed),
            crate::platform_fs::format_bytes(sum.compressed_bytes_stored),
        );
        let mut affected = Vec::new();
        for tool in &sum.tools_scanned {
            affected.push(crate::models::AffectedPathDetail {
                path: format!("archive://{tool}"),
                outcome: "updated".into(),
                bytes: 0,
                target_path: Some(archive_db_path.to_string_lossy().into_owned()),
                note: format!("已纳入同步扫描 ({tool})"),
            });
        }
        for err in &sum.errors {
            affected.push(crate::models::AffectedPathDetail {
                path: archive_db_path.to_string_lossy().into_owned(),
                outcome: "failed".into(),
                bytes: 0,
                target_path: None,
                note: err.clone(),
            });
        }
        let status = if !sum.errors.is_empty() && sum.sessions_upserted == 0 && sum.sources_parsed == 0 {
            "failed"
        } else {
            "success"
        };
        let item = DiffItem {
            path: archive_db_path.to_string_lossy().into_owned(),
            tool_id: "archive_sync".into(),
            strategy: "archive_sync".into(),
            reversible: false,
            status: status.into(),
            before_logical_bytes: sum.raw_bytes_indexed,
            before_disk_bytes: sum.raw_bytes_indexed,
            after_logical_bytes: sum.raw_bytes_indexed,
            after_disk_bytes: sum.compressed_bytes_stored,
            saved_disk_bytes: 0,
            saved_percent: 0.0,
            compression_ratio: if sum.compressed_bytes_stored > 0 {
                ((sum.raw_bytes_indexed as f64 / sum.compressed_bytes_stored as f64) * 100.0).round()
                    / 100.0
            } else {
                1.0
            },
            duration_seconds: (sum.duration_seconds * 1000.0).round() / 1000.0,
            message: msg.clone(),
            item_name: format!("AI 会话 Zstd FTS5 归档同步（{} 工具）", sum.tools_scanned.len()),
            ring: "agent_state".into(),
            affected_paths: affected,
            ..Default::default()
        };
        self.record_event(
            source,
            "archive_sync",
            "增量同步 AI 会话归档",
            &format!("同步完成 ({:.2}s)：{msg}", sum.duration_seconds),
            false,
            sum.duration_seconds,
            vec![item],
            None,
            None,
        )
    }

    /// 记录会话导出 Markdown 操作
    pub fn record_archive_export(
        &self,
        source: &str,
        session_id: &str,
        session_title: &str,
        output_path: &Path,
        bytes: u64,
        ok: bool,
        err_msg: Option<&str>,
    ) -> DiffReport {
        let out_str = output_path.to_string_lossy().into_owned();
        let summary = if ok {
            format!("已导出会话「{session_title}」到 {out_str}")
        } else {
            format!(
                "导出会话「{session_title}」失败：{}",
                err_msg.unwrap_or("未知错误")
            )
        };
        let item = DiffItem {
            path: out_str.clone(),
            tool_id: "archive_export".into(),
            strategy: "archive_export".into(),
            reversible: false,
            status: if ok { "success" } else { "failed" }.into(),
            before_logical_bytes: bytes,
            before_disk_bytes: bytes,
            after_logical_bytes: bytes,
            after_disk_bytes: bytes,
            saved_disk_bytes: 0,
            message: summary.clone(),
            item_name: format!("导出会话 Markdown · {session_title}"),
            ring: "agent_state".into(),
            affected_paths: vec![crate::models::AffectedPathDetail {
                path: out_str,
                outcome: if ok { "updated" } else { "failed" }.into(),
                bytes,
                target_path: None,
                note: format!("会话 ID: {session_id}"),
            }],
            ..Default::default()
        };
        self.record_event(
            source,
            "archive_export",
            &format!("导出 AI 会话 Markdown · {session_title}"),
            &summary,
            false,
            0.0,
            vec![item],
            None,
            None,
        )
    }
}
