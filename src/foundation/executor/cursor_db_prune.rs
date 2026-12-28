use crate::foundation::audit_store::AuditStore;
use crate::foundation::platform_fs::format_bytes;
use crate::sqlite_diag::open_readonly;
use rusqlite::{params_from_iter, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::Instant;
use uuid::Uuid;

/// Cursor `cursorDiskKV` 中可安全剥离的历史对话与 Diff 膨胀键前缀区间（严格按 ASCII 字典序排列，用于 O(log N) B-tree 补集区间查询）。
///
/// 绝不包含：
/// - `ItemTable`（登录态、设置、插件、UI 布局，100% 原样保留）
/// - `composerHeaders` / `remoteAgentHeaders`（表结构与数据 100% 原样保留）
/// - `agentHostImportMeta:*`（Cursor 3.x Agent Host 迁移同步标记）
/// - `composerConvHeaders:*` / `composerDraft:*` / `composer.composerHeaders.migratedToTable` / `slashMenuItems/*` / `composer.autoAccept.*` 等非膨胀元数据
pub const CURSOR_KV_BLOAT_RANGES: &[(&str, &str)] = &[
    ("agentKv:", "agentKv;"),
    ("bubbleId:", "bubbleId;"),
    ("checkpointId:", "checkpointId;"),
    ("codeBlockDiff:", "codeBlockDiff;"),
    ("codeBlockPartialInlineDiffFates:", "codeBlockPartialInlineDiffFates;"),
    ("composer.content.", "composer.content/"),
    ("composerData:", "composerData;"),
    ("inlineDiff:", "inlineDiff;"),
    ("messageRequestContext:", "messageRequestContext;"),
    ("ofsContent:", "ofsContent;"),
];

/// 构建 `CURSOR_KV_BLOAT_RANGES` 的补集区间（利用 PRIMARY KEY B-tree 索引瞬时定位全部需保留的非膨胀行，避免全表扫描数十 GB）
fn complement_ranges() -> Vec<(Option<&'static str>, Option<&'static str>)> {
    let mut gaps = Vec::with_capacity(CURSOR_KV_BLOAT_RANGES.len() + 1);
    let mut prev: Option<&'static str> = None;
    for &(lo, hi) in CURSOR_KV_BLOAT_RANGES {
        gaps.push((prev, Some(lo)));
        prev = Some(hi);
    }
    gaps.push((prev, None));
    gaps
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CursorDbBloatEstimate {
    pub db_path: String,
    pub before_bytes: u64,
    pub estimated_after_bytes: u64,
    pub estimated_reclaimable_bytes: u64,
    pub bloat_row_count: u64,
    pub kept_kv_row_count: u64,
    pub kept_kv_bytes: u64,
    pub item_table_rows: u64,
    pub item_table_bytes: u64,
    pub composer_headers_rows: u64,
    pub agent_host_migration_completed: bool,
    pub prefix_counts: Vec<(String, u64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CursorDbPruneResult {
    pub db_path: String,
    pub dry_run: bool,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub saved_bytes: u64,
    pub duration_seconds: f64,
    pub pruned_kv_rows: u64,
    pub kept_kv_rows: u64,
    pub item_table_rows: u64,
    pub composer_headers_rows: u64,
    pub backup_path: Option<String>,
    pub trash_id: Option<String>,
    pub integrity_ok: bool,
    pub message: String,
}

/// 检查同目录 `agent-host-import-ledger.json` 是否完整标记 Cursor 3.x 历史迁移完成。
/// 只要存在未完成或无法解析的目标，就保守地返回 false。
pub fn is_cursor_agent_host_migration_completed(db_path: &Path) -> bool {
    let Some(parent) = db_path.parent() else {
        return false;
    };
    let ledger = parent.join("agent-host-import-ledger.json");
    let Ok(raw) = fs::read_to_string(&ledger) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<JsonValue>(&raw) else {
        return false;
    };
    let Some(targets) = val.get("targets").and_then(JsonValue::as_object) else {
        return false;
    };
    !targets.is_empty()
        && targets
            .values()
            .all(|tv| tv.get("completed").and_then(JsonValue::as_bool) == Some(true))
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// 表结构从源库复刻，复制所有可写列。只对 cursorDiskKV 限制键范围，不裁掉新版本的列。
fn copy_table(src: &Connection, dst: &Connection, name: &str) -> rusqlite::Result<u64> {
    let table = quote_ident(name);
    // table_info 自动排除生成列，目标表会按原 DDL 重算它们。
    let columns = src.prepare(&format!("PRAGMA table_info({table})"))?
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let names = columns.iter().map(|c| quote_ident(c)).collect::<Vec<_>>().join(", ");
    let params = vec!["?"; columns.len()].join(", ");
    let mut insert = dst.prepare(&format!("INSERT INTO {table} ({names}) VALUES ({params})"))?;
    let ranges = if name == "cursorDiskKV" { complement_ranges() } else { vec![(None, None)] };
    let mut copied = 0;
    for (lo, hi) in ranges {
        let (filter, bounds) = match (lo, hi) {
            (None, None) => ("", vec![]),
            (None, Some(h)) => ("WHERE key IS NULL OR key < ?1", vec![h]),
            (Some(l), None) => ("WHERE key >= ?1", vec![l]),
            (Some(l), Some(h)) => ("WHERE key >= ?1 AND key < ?2", vec![l, h]),
        };
        let mut select = src.prepare(&format!("SELECT {names} FROM {table} {filter}"))?;
        let mut rows = select.query(params_from_iter(bounds))?;
        while let Some(row) = rows.next()? {
            for i in 0..columns.len() {
                insert.raw_bind_parameter(i + 1, row.get::<_, rusqlite::types::Value>(i)?)?;
            }
            copied += insert.raw_execute()? as u64;
        }
    }
    Ok(copied)
}

fn query_tables_set(con: &Connection) -> HashSet<String> {
    con.prepare("SELECT name FROM sqlite_master WHERE type='table';")
        .ok()
        .and_then(|mut s| {
            s.query_map([], |r| r.get::<_, String>(0))
                .ok()
                .map(|rows| rows.flatten().collect())
        })
        .unwrap_or_default()
}

/// 极速只读评估 Cursor `state.vscdb` 中可安全剥离的 `cursorDiskKV` 膨胀量（B-tree 索引范围查询）
pub fn estimate_cursor_state_db_bloat(db_path: &Path) -> Result<CursorDbBloatEstimate, String> {
    if !db_path.is_file() {
        return Err(format!("目标数据库不存在: {}", db_path.display()));
    }
    let before_bytes = fs::metadata(db_path)
        .map(|m| m.len())
        .map_err(|e| format!("读取数据库元数据失败: {e}"))?;
    let con = open_readonly(db_path).map_err(|e| format!("只读打开数据库失败: {e}"))?;
    let tables = query_tables_set(&con);
    if !tables.contains("ItemTable") || !tables.contains("cursorDiskKV") {
        return Err("目标库缺少 ItemTable 或 cursorDiskKV 表，非标准 Cursor state.vscdb".into());
    }

    let (item_table_rows, item_table_bytes): (u64, u64) = con
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(value)), 0) FROM ItemTable;",
            [],
            |r| Ok((r.get::<_, i64>(0)?.max(0) as u64, r.get::<_, i64>(1)?.max(0) as u64)),
        )
        .unwrap_or((0, 0));

    let (composer_headers_rows, composer_headers_bytes): (u64, u64) =
        if tables.contains("composerHeaders") {
            con.query_row(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(value)), 0) FROM composerHeaders;",
                [],
                |r| Ok((r.get::<_, i64>(0)?.max(0) as u64, r.get::<_, i64>(1)?.max(0) as u64)),
            )
            .unwrap_or((0, 0))
        } else {
            (0, 0)
        };

    // 1. 统计各膨胀前缀行数（纯索引范围计数）
    let mut bloat_row_count = 0u64;
    let mut prefix_counts = Vec::new();
    for &(lo, hi) in CURSOR_KV_BLOAT_RANGES {
        let cnt: u64 = con
            .query_row(
                "SELECT COUNT(*) FROM cursorDiskKV WHERE key >= ?1 AND key < ?2;",
                [lo, hi],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as u64;
        if cnt > 0 {
            bloat_row_count = bloat_row_count.saturating_add(cnt);
            prefix_counts.push((lo.to_string(), cnt));
        }
    }

    // 2. 通过补集区间精确统计全部将被保留的非膨胀 cursorDiskKV 行数与体积
    let mut kept_kv_row_count = 0u64;
    let mut kept_kv_bytes = 0u64;
    for (lo, hi) in complement_ranges() {
        let (cnt, bytes): (i64, i64) = match (lo, hi) {
            (None, Some(h)) => con
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(LENGTH(value)), 0) FROM cursorDiskKV WHERE key IS NULL OR key < ?1;",
                    [h],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap_or((0, 0)),
            (Some(l), None) => con
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(LENGTH(value)), 0) FROM cursorDiskKV WHERE key >= ?1;",
                    [l],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap_or((0, 0)),
            (Some(l), Some(h)) => con
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(LENGTH(value)), 0) FROM cursorDiskKV WHERE key >= ?1 AND key < ?2;",
                    [l, h],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap_or((0, 0)),
            (None, None) => (0, 0),
        };
        kept_kv_row_count = kept_kv_row_count.saturating_add(cnt.max(0) as u64);
        kept_kv_bytes = kept_kv_bytes.saturating_add(bytes.max(0) as u64);
    }

    // 重建后物理体积估算：保留表负载 × 1.25（含 B-tree 页头与二级索引开销）+ 2 MB 缓冲
    let payload_sum = item_table_bytes
        .saturating_add(composer_headers_bytes)
        .saturating_add(kept_kv_bytes);
    let estimated_after_bytes = ((payload_sum as f64 * 1.25) as u64)
        .saturating_add(2 * 1024 * 1024)
        .min(before_bytes);
    let estimated_reclaimable_bytes = if bloat_row_count > 0 {
        before_bytes.saturating_sub(estimated_after_bytes)
    } else {
        0
    };

    Ok(CursorDbBloatEstimate {
        db_path: db_path.to_string_lossy().into_owned(),
        before_bytes,
        estimated_after_bytes,
        estimated_reclaimable_bytes,
        bloat_row_count,
        kept_kv_row_count,
        kept_kv_bytes,
        item_table_rows,
        item_table_bytes,
        composer_headers_rows,
        agent_host_migration_completed: is_cursor_agent_host_migration_completed(db_path),
        prefix_counts,
    })
}

/// 安全剥离 Cursor `state.vscdb` 的 `cursorDiskKV` 历史膨胀键并重建干净 SQLite 库：
/// 1. 完整保留 `ItemTable`（登录/配置/插件）、`composerHeaders`、`remoteAgentHeaders`、全部其他表及 `cursorDiskKV` 非膨胀元数据键；
/// 2. 完整保留原有 Schema、索引、触发器、视图及 PRAGMA（`page_size` / `auto_vacuum` / `user_version` / `journal_mode`）；
/// 3. 在同目录新建 `.tmp` 重建库并执行 `PRAGMA integrity_check` 与全表行数核验，全部通过后才备份原库并原子替换；
/// 4. 若提供 `backup_dir`（推荐大空间数据盘如 `H:\DiskWarden-Backups`），先完整复制原库并校验字节数一致再移走原库，立刻释放系统盘空间；
///    否则通过同盘 `.diskwarden-trash` 毫秒级暂存原库（保留期内可核验后还原）。
#[allow(clippy::too_many_arguments)]
pub fn prune_and_rebuild_cursor_state_db(
    db_path: &Path,
    backup_dir: Option<&Path>,
    audit: Option<&AuditStore>,
    op_id: &str,
    trash_retention_hours: u64,
    dry_run: bool,
) -> Result<CursorDbPruneResult, String> {
    let t0 = Instant::now();
    let absolute = std::path::absolute(db_path).map_err(|e| e.to_string())?;
    let db_path = absolute.as_path();
    let mut est = estimate_cursor_state_db_bloat(db_path)?;

    if est.bloat_row_count == 0 {
        return Ok(CursorDbPruneResult {
            db_path: est.db_path,
            dry_run,
            before_bytes: est.before_bytes,
            after_bytes: est.before_bytes,
            saved_bytes: 0,
            duration_seconds: t0.elapsed().as_secs_f64(),
            pruned_kv_rows: 0,
            kept_kv_rows: est.kept_kv_row_count,
            item_table_rows: est.item_table_rows,
            composer_headers_rows: est.composer_headers_rows,
            backup_path: None,
            trash_id: None,
            integrity_ok: true,
            message: "state.vscdb 中未检测到可剥离的历史 cursorDiskKV 膨胀键，无需重建".into(),
        });
    }

    if dry_run {
        let backup_hint = backup_dir
            .map(|d| format!("原库将备份至 {}", d.display()))
            .unwrap_or_else(|| "原库将移入同盘 .diskwarden-trash (按设置保留)".into());
        return Ok(CursorDbPruneResult {
            db_path: est.db_path,
            dry_run: true,
            before_bytes: est.before_bytes,
            after_bytes: est.estimated_after_bytes,
            saved_bytes: 0,
            duration_seconds: t0.elapsed().as_secs_f64(),
            pruned_kv_rows: est.bloat_row_count,
            kept_kv_rows: est.kept_kv_row_count,
            item_table_rows: est.item_table_rows,
            composer_headers_rows: est.composer_headers_rows,
            backup_path: backup_dir.map(|p| p.to_string_lossy().into_owned()),
            trash_id: None,
            integrity_ok: true,
            message: format!(
                "演练模式：将剥离 {} 条历史 cursorDiskKV 膨胀键，完整保留 ItemTable ({} 条)、composerHeaders ({} 条) 与 {} 条非膨胀元数据键；预计 {} -> {}（原路径缩小 {}，需另计备份占用）；{}。【告警：瘦身后在 Cursor 传统 IDE 侧边栏将看不到旧对话，请先在 Cursor Agent Window 中核对历史是否可用】",
                est.bloat_row_count,
                est.item_table_rows,
                est.composer_headers_rows,
                est.kept_kv_row_count,
                format_bytes(est.before_bytes),
                format_bytes(est.estimated_after_bytes),
                format_bytes(est.estimated_reclaimable_bytes),
                backup_hint
            ),
        });
    }

    let parent_dir = db_path
        .parent()
        .ok_or_else(|| format!("无法解析数据库父目录: {}", db_path.display()))?;
    let original_hash = restore::checkpoint_and_verify(db_path)?;
    // Checkpointing may materialize committed WAL pages and change both counts and size.
    est = estimate_cursor_state_db_bloat(db_path)?;
    restore::check_space(parent_dir, est.estimated_after_bytes)?;
    if let Some(dir) = backup_dir {
        restore::check_space(dir, est.before_bytes.saturating_add(
            if crate::platform_fs::same_volume(dir, db_path) { est.estimated_after_bytes } else { 0 }
        ))?;
    }
    let tmp_name = format!(
        "state.vscdb.dw_rebuild.{}.tmp",
        &Uuid::new_v4().simple().to_string()[..8]
    );
    let tmp_db_path = parent_dir.join(&tmp_name);

    // 执行重建；若中途任何步骤出错，确保清理临时文件且原库丝毫未动
    let rebuild_res = (|| -> Result<(u64, u64, u64), String> {
        let src = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("只读打开源库失败: {e}"))?;
        src.execute_batch("BEGIN;").map_err(|e| e.to_string())?;

        let page_size: i64 = src
            .query_row("PRAGMA page_size;", [], |r| r.get(0))
            .unwrap_or(4096);
        let auto_vacuum: i64 = src
            .query_row("PRAGMA auto_vacuum;", [], |r| r.get(0))
            .unwrap_or(2);
        let user_version: i64 = src
            .query_row("PRAGMA user_version;", [], |r| r.get(0))
            .unwrap_or(0);
        let application_id: i64 = src
            .query_row("PRAGMA application_id;", [], |r| r.get(0))
            .unwrap_or(0);
        let journal_mode: String = src
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
            .unwrap_or_else(|_| "wal".into());

        // 读取完整 sqlite_master（表 -> 索引/触发器/视图）
        let mut table_ddls: Vec<(String, String)> = Vec::new();
        let mut other_ddls: Vec<String> = Vec::new();
        {
            let mut stmt = src
                .prepare(
                    "SELECT type, name, sql FROM sqlite_master \
                     WHERE sql IS NOT NULL AND lower(substr(name, 1, 7)) <> 'sqlite_' \
                     ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 WHEN 'trigger' THEN 2 ELSE 3 END, rowid ASC;",
                )
                .map_err(|e| format!("读取 sqlite_master 失败: {e}"))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| format!("遍历 sqlite_master 失败: {e}"))?;
            for row in rows {
                let row = row.map_err(|e|format!("读取表定义失败: {e}"))?;
                if row.0 == "table" {
                    table_ddls.push((row.1, row.2));
                } else {
                    other_ddls.push(row.2);
                }
            }
        }

        let mut dst = Connection::open_with_flags(
            &tmp_db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )
        .map_err(|e| format!("创建临时重建库失败: {e}"))?;

        dst.execute_batch(&format!(
            "PRAGMA page_size = {page_size};
             PRAGMA auto_vacuum = {auto_vacuum};
             PRAGMA user_version = {user_version};
             PRAGMA application_id = {application_id};
             PRAGMA synchronous = NORMAL;
             PRAGMA journal_mode = MEMORY;"
        ))
        .map_err(|e| format!("初始化新库 PRAGMA 失败: {e}"))?;

        // 只限制本测试的候选库，让 SQLite 自己触发 SQLITE_FULL，不填满宿主磁盘。
        #[cfg(test)]
        if LIMIT_REBUILD_PAGES.with(|limit| limit.replace(false)) {
            dst.pragma_update(None, "max_page_count", 2).map_err(|e| e.to_string())?;
        }

        // 创建所有表
        for (_tname, ddl) in &table_ddls {
            dst.execute_batch(ddl)
                .map_err(|e| format!("重建表结构失败 ({ddl}): {e}"))?;
        }

        let mut copied_item_rows = 0u64;
        let mut copied_header_rows = 0u64;
        let mut copied_kv_rows = 0u64;

        {
            let tx = dst
                .transaction()
                .map_err(|e| format!("开启写入事务失败: {e}"))?;

            for (name, _) in &table_ddls {
                let count = copy_table(&src, &tx, name)
                    .map_err(|e| format!("复制表 {name} 失败: {e}"))?;
                match name.as_str() {
                    "ItemTable" => copied_item_rows = count,
                    "composerHeaders" => copied_header_rows = count,
                    "cursorDiskKV" => copied_kv_rows = count,
                    _ => {}
                }
            }

            tx.commit().map_err(|e| format!("提交新库事务失败: {e}"))?;
        }

        // 重建全部二级索引 / 触发器 / 视图
        for ddl in &other_ddls {
            dst.execute_batch(ddl)
                .map_err(|e| format!("重建索引/触发器失败 ({ddl}): {e}"))?;
        }

        // 恢复与源库一致的 journal_mode，并执行一次 checkpoint + 完整性校验
        let jm_clean = match journal_mode.to_ascii_lowercase().as_str() {
            "wal" => "WAL",
            "delete" => "DELETE",
            "truncate" => "TRUNCATE",
            "persist" => "PERSIST",
            _ => "WAL",
        };
        dst.execute_batch(&format!(
            "PRAGMA synchronous = FULL;
             PRAGMA journal_mode = {jm_clean};
             PRAGMA wal_checkpoint(TRUNCATE);"
        ))
        .map_err(|e| format!("恢复新库 journal_mode 失败: {e}"))?;

        let integrity: String = dst
            .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
            .map_err(|e| format!("执行 PRAGMA integrity_check 失败: {e}"))?;
        if !integrity.eq_ignore_ascii_case("ok") {
            return Err(format!("新库完整性校验未通过: {integrity}"));
        }

        // 严格核验核心表行数 100% 一致
        if copied_item_rows != est.item_table_rows {
            return Err(format!(
                "ItemTable 行数校验不一致: 源={} 新={}",
                est.item_table_rows, copied_item_rows
            ));
        }
        if copied_header_rows != est.composer_headers_rows {
            return Err(format!(
                "composerHeaders 行数校验不一致: 源={} 新={}",
                est.composer_headers_rows, copied_header_rows
            ));
        }
        if copied_kv_rows != est.kept_kv_row_count {
            return Err(format!(
                "cursorDiskKV 保留行数校验不一致: 预期={} 实际={}",
                est.kept_kv_row_count, copied_kv_rows
            ));
        }

        // 关闭连接前清空临时 WAL/SHM（保留主文件即可，Cursor 启动后按 options.json 自动建 WAL）
        drop(dst);
        drop(src);
        restore::require_clean_journal(&tmp_db_path)?;

        Ok((copied_item_rows, copied_header_rows, copied_kv_rows))
    })();

    let (copied_item_rows, copied_header_rows, copied_kv_rows) = match rebuild_res {
        Ok(counts) => counts,
        Err(err) => {
            let _ = fs::remove_file(&tmp_db_path);
            let _ = fs::remove_file(format!("{}-wal", tmp_db_path.display()));
            let _ = fs::remove_file(format!("{}-shm", tmp_db_path.display()));
            return Err(err);
        }
    };

    let rebuilt_hash = restore::verify_file(&tmp_db_path)?;
    let record = match restore::replace_db(
        db_path, &tmp_db_path, backup_dir, audit, op_id, trash_retention_hours,
        &original_hash, &rebuilt_hash,
    ) {
        Ok(record) => record,
        Err(e) => {
            if e.starts_with("needs_recovery:") {
                // 暂存已经移动但尚未完成登记时，保留两个版本并明确给出临时库的位置。
                if tmp_db_path.exists() {
                    return Err(format!("{e}；重建候选库仍在 {}，请核对后手动处理", tmp_db_path.display()));
                }
            } else {
                let _ = fs::remove_file(&tmp_db_path);
            }
            return Err(e);
        }
    };
    let backup_path_out = Some(record.trash_path.clone());
    let trash_id_out = Some(record.id.clone());
    let after_bytes = fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    let saved_bytes = 0; // 原库仍在备份位置，不能按路径缩小量计入净释放
    let bak_note = backup_path_out
        .as_deref()
        .map(|p| format!("，原库已备份至 {p}，恢复 ID {}", record.id))
        .unwrap_or_default();

    Ok(CursorDbPruneResult {
        db_path: est.db_path,
        dry_run: false,
        before_bytes: est.before_bytes,
        after_bytes,
        saved_bytes,
        duration_seconds: t0.elapsed().as_secs_f64(),
        pruned_kv_rows: est.bloat_row_count,
        kept_kv_rows: copied_kv_rows,
        item_table_rows: copied_item_rows,
        composer_headers_rows: copied_header_rows,
        backup_path: backup_path_out,
        trash_id: trash_id_out,
        integrity_ok: true,
        message: format!(
            "state.vscdb 瘦身重建完成：{} -> {}（保留原库，新增 {}，已剥离 {} 条历史 KV，完整保留 ItemTable {} 条 / composerHeaders {} 条 / 元数据 {} 条，integrity_check=ok{}）【提示：传统 IDE 侧边栏将无法加载旧聊天，请在 Cursor Agent Window 中核对已迁移内容，确认前请保留备份】",
            format_bytes(est.before_bytes),
            format_bytes(after_bytes),
            format_bytes(after_bytes),
            est.bloat_row_count,
            copied_item_rows,
            copied_header_rows,
            copied_kv_rows,
            bak_note
        ),
    })
}

#[cfg(test)]
thread_local! {
    static LIMIT_REBUILD_PAGES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[path = "cursor_restore.rs"]
mod restore;
pub(crate) use restore::{recovery_paths, verify_cursor_for_expiry};
pub use restore::{copy_cursor_backup_to, try_restore_cursor_backup};
