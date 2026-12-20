use crate::diff_store::DiffStore;
use crate::models::{DiffItem, DiffReport};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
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
    /// 关联的完整操作审计记录 ID（指向 operations 表，用于点击「查看详情」直接展开具体路径与状态）
    #[serde(default)]
    pub operation_id: Option<String>,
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
                summary TEXT NOT NULL,
                operation_id TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_guardian_started ON guardian_runs(started_at DESC);",
        )?;
        // 兼容存量旧表：若 guardian_runs 尚未包含 operation_id 列，则平滑补加
        let has_op_col = con
            .prepare("PRAGMA table_info(guardian_runs);")
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map([], |r| r.get::<_, String>(1))
                    .ok()
                    .map(|rows| rows.flatten().any(|name| name == "operation_id"))
            })
            .unwrap_or(false);
        if !has_op_col {
            let _ = con.execute("ALTER TABLE guardian_runs ADD COLUMN operation_id TEXT;", []);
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
        let tot_saved = tot_b_disk as i64 - tot_a_disk as i64;
        let tot_pct = if tot_b_disk > 0 {
            ((tot_saved as f64 / tot_b_disk as f64) * 10000.0).round() / 100.0
        } else {
            0.0
        };
        let report = DiffReport {
            operation_id: op_id,
            created_at: Utc::now().to_rfc3339(),
            dry_run,
            total_before_logical_bytes: tot_b_log,
            total_before_disk_bytes: tot_b_disk,
            total_after_logical_bytes: tot_a_log,
            total_after_disk_bytes: tot_a_disk,
            total_saved_disk_bytes: tot_saved,
            total_saved_percent: tot_pct,
            total_duration_seconds: (duration_seconds * 1000.0).round() / 1000.0,
            items,
            source: source.to_string(),
            trigger_reason: trigger_reason.to_string(),
            title: title.to_string(),
            summary: summary.to_string(),
            guardian_run_id,
            related_operation_id,
        };
        let _ = self.save_diff_report(&report);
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

    pub fn count_staged_trash(&self) -> (usize, u64) {
        let Ok(con) = self.connect() else {
            return (0, 0);
        };
        con.query_row(
            "SELECT COUNT(*), COALESCE(SUM(disk_bytes), 0) FROM trash_entries WHERE status = 'staged';",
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
                expired_trash_purged_bytes, l2_alert_bytes, summary, operation_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12);",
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
                    expired_trash_purged_bytes, l2_alert_bytes, summary, operation_id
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
                    expired_trash_purged_bytes, l2_alert_bytes, summary, operation_id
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
