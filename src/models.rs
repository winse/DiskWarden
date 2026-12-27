use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TableHotspot {
    pub name: String,
    pub label: String,
    pub rows: u64,
    pub estimated_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SqliteHealth {
    pub path: String,
    pub page_size: u64,
    pub page_count: u64,
    pub freelist_count: u64,
    #[serde(default)]
    pub journal_mode: String,
    #[serde(default)]
    pub logical_bytes: u64,
    #[serde(default)]
    pub reclaimable_bytes: u64,
    #[serde(default)]
    pub reclaimable_ratio: f64,
    #[serde(default)]
    pub wal_bytes: u64,
    #[serde(default)]
    pub auto_vacuum: i64,
    #[serde(default)]
    pub table_breakdown: Vec<TableHotspot>,
    #[serde(default)]
    pub diagnosis_summary: String,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AssetNode {
    pub id: String,
    pub tool_id: String,
    pub name: String,
    pub path: String,
    pub node_type: String, // "tool" | "subdir" | "file"
    pub exists: bool,
    #[serde(default)]
    pub logical_bytes: u64,
    #[serde(default)]
    pub disk_bytes: u64,
    #[serde(default)]
    pub ntfs_compressed: bool,
    #[serde(default)]
    pub file_count: u64,
    #[serde(default)]
    pub is_sqlite: bool,
    #[serde(default)]
    pub sqlite_health: Option<SqliteHealth>,
    #[serde(default)]
    pub recommended_strategies: Vec<String>,
    #[serde(default)]
    pub children: Vec<AssetNode>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub cleanup_tier: String, // "" | "safe" | "review"
    #[serde(default)]
    pub clear_children_only: bool,
    #[serde(default)]
    pub bloat_warnings: Vec<String>,
    #[serde(default)]
    pub latest_mtime: f64,
    #[serde(default)]
    pub scanning: bool,
}

impl AssetNode {
    pub fn saved_by_compression_bytes(&self) -> u64 {
        self.logical_bytes.saturating_sub(self.disk_bytes)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanReport {
    pub scanned_at: String,
    pub platform: String,
    pub hostname: String,
    pub total_logical_bytes: u64,
    pub total_disk_bytes: u64,
    pub total_reclaimable_sqlite_bytes: u64,
    #[serde(default)]
    pub total_safe_cleanup_bytes: u64,
    #[serde(default)]
    pub bloat_alert_count: usize,
    #[serde(default)]
    pub duration_seconds: f64,
    #[serde(default)]
    pub tools: Vec<AssetNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskDriveInfo {
    pub drive: String,
    pub root: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptimizationTarget {
    pub path: String,
    pub tool_id: String,
    pub strategy: String, // "ntfs_compress" | "ntfs_decompress" | "sqlite_vacuum" | "safe_quarantine" | "restore_quarantine" | "relocate_junction" | "restore_junction"
    #[serde(default)]
    pub destination: Option<String>,
    #[serde(default)]
    pub clear_children_only: bool,
    #[serde(default)]
    pub estimated_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightCheckItem {
    pub code: String,
    pub category: String, // "process" | "disk_space" | "permission" | "target" | "platform"
    pub severity: String, // "blocker" | "warning" | "ok"
    pub passed: bool,
    pub title: String,
    pub detail: String,
    #[serde(default)]
    pub target_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SideEffectNotice {
    pub strategy: String,
    pub reversible: bool,
    pub reversibility_label: String,
    pub summary: String,
    #[serde(default)]
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub checked_at: String,
    pub can_execute: bool,
    pub blocker_count: usize,
    pub warning_count: usize,
    pub checks: Vec<PreflightCheckItem>,
    pub side_effects: Vec<SideEffectNotice>,
    pub targets: Vec<OptimizationTarget>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AffectedPathDetail {
    pub path: String,
    /// "deleted" | "trashed" | "staged_pending" | "restored" | "restored_pending" | "needs_recovery" | "purged" | "kept" | "deduplicated" | "skipped" | "failed" | "updated" | "dry_run"
    #[serde(default)]
    pub outcome: String,
    #[serde(default)]
    pub bytes: u64,
    #[serde(default)]
    pub target_path: Option<String>,
    #[serde(default)]
    pub note: String,
}

impl AffectedPathDetail {
    pub fn needs_attention(&self) -> bool {
        matches!(self.outcome.as_str(), "partial" | "failed" | "skipped" | "blocked"
            | "staged_pending" | "restored_pending" | "needs_recovery")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiffItem {
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub estimated_reclaim_bytes: Option<u64>,
    #[serde(default)]
    pub staged_bytes: u64,
    /// Measured or estimated change per volume. Positive means space released.
    #[serde(default)]
    pub volume_delta_bytes: std::collections::BTreeMap<String, i64>,
    #[serde(default)]
    pub space_basis: String,
    pub path: String,
    pub tool_id: String,
    pub strategy: String,
    pub reversible: bool,
    pub status: String, // "success" | "partial" | "skipped" | "failed" | "dry_run"
    pub before_logical_bytes: u64,
    pub before_disk_bytes: u64,
    pub after_logical_bytes: u64,
    pub after_disk_bytes: u64,
    pub saved_disk_bytes: i64,
    pub saved_percent: f64,
    pub compression_ratio: f64,
    pub duration_seconds: f64,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub undone: bool,
    #[serde(default)]
    pub quarantine_path: Option<String>,
    #[serde(default)]
    pub relocate_target: Option<String>,
    #[serde(default)]
    pub clear_children_only: bool,
    /// 人类可读的资产/操作对象名称（如 "Flutter/Dart 临时目录"、"Gradle 全局依赖缓存"）
    #[serde(default)]
    pub item_name: String,
    /// 所属五环编码（agent_state / agent_sprawl / pattern_and_caches / model_hub / container_vhdx，空表示系统/通用）
    #[serde(default)]
    pub ring: String,
    /// 涉及的具体子路径、文件、保留项或目标映射明细（确保每次批量/裁剪/暂存操作可追溯到具体路径）
    #[serde(default)]
    pub affected_paths: Vec<AffectedPathDetail>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiffReport {
    #[serde(default)]
    pub accounting_version: u8,
    #[serde(default)]
    pub estimated_reclaim_bytes: u64,
    #[serde(default)]
    pub total_staged_bytes: u64,
    #[serde(default)]
    pub volume_delta_bytes: std::collections::BTreeMap<String, i64>,
    #[serde(default)]
    pub unknown_items: usize,
    #[serde(default)]
    pub audit_error: Option<String>,
    pub operation_id: String,
    pub created_at: String,
    pub dry_run: bool,
    pub total_before_logical_bytes: u64,
    pub total_before_disk_bytes: u64,
    pub total_after_logical_bytes: u64,
    pub total_after_disk_bytes: u64,
    pub total_saved_disk_bytes: i64,
    pub total_saved_percent: f64,
    pub total_duration_seconds: f64,
    #[serde(default)]
    pub items: Vec<DiffItem>,
    /// 操作来源标识（gui_manual / guardian_auto_low_watermark / guardian_auto_scheduled / guardian_manual / trash_restore / trash_purge / trash_purge_expired / undo_operation / purge_quarantine / orphan_reap / mcp / cli / config_change / archive）
    #[serde(default)]
    pub source: String,
    /// 触发原因或调用入口（如 low_watermark / scheduled / manual / mcp:reclaim_completed_scratch）
    #[serde(default)]
    pub trigger_reason: String,
    /// 人类可读的操作标题
    #[serde(default)]
    pub title: String,
    /// 完整操作摘要（与底部状态横幅 / 守护审计日志保持一致）
    #[serde(default)]
    pub summary: String,
    /// 关联的守护巡检记录 ID（若本次操作由应用内守护发起）
    #[serde(default)]
    pub guardian_run_id: Option<String>,
    /// 关联的前置操作 ID（如撤销回滚、清空隔离副本、同盘暂存还原/销毁时指向源操作批次）
    #[serde(default)]
    pub related_operation_id: Option<String>,
}

impl DiffReport {
    /// 推断兼容历史旧记录的操作来源代码
    pub fn effective_source(&self) -> &str {
        if !self.source.is_empty() {
            return &self.source;
        }
        if self.guardian_run_id.is_some() {
            return match self.trigger_reason.as_str() {
                "low_watermark" => "guardian_auto_low_watermark",
                "scheduled" => "guardian_auto_scheduled",
                _ => "guardian_manual",
            };
        }
        if let Some(first) = self.items.first() {
            match first.strategy.as_str() {
                "restore_same_volume_trash" => return "trash_restore",
                "purge_same_volume_trash" => return "trash_purge",
                "purge_expired_trash" => return "trash_purge_expired",
                "ntfs_decompress" | "restore_quarantine" | "restore_junction" => {
                    return "undo_operation"
                }
                "purge_quarantine" => return "purge_quarantine",
                "reap_orphan_process" => return "orphan_reap",
                "enable_wsl_sparse_vhd"
                | "install_ai_skill"
                | "save_guardian_config"
                | "save_rules_config"
                | "export_builtin_rules" => return "config_change",
                "archive_sync" | "archive_export" => return "archive",
                _ => {}
            }
            if first.tool_id == "mcp_reclaim" {
                return "mcp";
            }
        }
        if self.operation_id.starts_with("v3_") {
            "gui_manual"
        } else {
            "governance_batch"
        }
    }

    pub fn effective_source_label(&self) -> &'static str {
        match self.effective_source() {
            "guardian_auto_low_watermark" => "低水位自动守护",
            "guardian_auto_scheduled" => "定时自动守护",
            "guardian_manual" => "手动守护巡检",
            "gui_manual" => "五环手动治理",
            "trash_restore" => "暂存还原",
            "trash_purge" => "暂存永久销毁",
            "trash_purge_expired" => "到期暂存清理",
            "undo_operation" => "一键撤销回滚",
            "purge_quarantine" => "清空隔离副本",
            "orphan_reap" => "解锁僵尸进程",
            "mcp" => "MCP AI 协同",
            "cli" => "CLI 命令执行",
            "config_change" => "配置与规则变更",
            "archive" => "会话归档操作",
            _ => "磁盘治理执行",
        }
    }

    /// 历史记录大类（用于审计页快捷筛选）
    /// 返回: "governance" | "guardian" | "trash_undo" | "system"
    pub fn effective_category(&self) -> &'static str {
        match self.effective_source() {
            "guardian_auto_low_watermark" | "guardian_auto_scheduled" | "guardian_manual" => {
                "guardian"
            }
            "trash_restore"
            | "trash_purge"
            | "trash_purge_expired"
            | "undo_operation"
            | "purge_quarantine" => "trash_undo",
            "orphan_reap" | "config_change" | "archive" => "system",
            _ => "governance",
        }
    }

    pub fn effective_title(&self) -> String {
        if !self.title.is_empty() {
            return self.title.clone();
        }
        let base = self.effective_source_label();
        if self.dry_run {
            format!("{base} (Dry-Run 演练)")
        } else {
            base.to_string()
        }
    }

    pub fn counts(&self) -> (usize, usize, usize, usize) {
        let mut ok = 0usize;
        let mut skipped = 0usize;
        let mut failed = 0usize;
        let mut dry = 0usize;
        for it in &self.items {
            match it.status.as_str() {
                "success" => ok += 1,
                "skipped" => skipped += 1,
                "failed" | "partial" => failed += 1,
                "dry_run" => dry += 1,
                _ => {}
            }
        }
        (ok, skipped, failed, dry)
    }

    /// counts() retains the combined error count for CLI exit codes.
    pub fn partial_count(&self) -> usize {
        self.items.iter().filter(|i| i.status == "partial").count()
    }

    pub fn effective_summary(&self) -> String {
        if !self.summary.is_empty() {
            return self.summary.clone();
        }
        let (ok, skipped, failed, dry) = self.counts();
        let saved = self.space_label();
        if self.dry_run {
            format!(
                "演练 {} 项（{}，耗时 {:.2}s）",
                dry.max(self.items.len()),
                saved,
                self.total_duration_seconds
            )
        } else if self.items.is_empty() {
            format!("已完成（无目标项变更，耗时 {:.2}s）", self.total_duration_seconds)
        } else {
            let mut parts = vec![format!("成功 {ok} 项")];
            if skipped > 0 {
                parts.push(format!("跳过 {skipped} 项"));
            }
            let partial = self.partial_count();
            if partial > 0 {
                parts.push(format!("部分完成 {partial} 项"));
            }
            if failed > partial {
                parts.push(format!("失败 {} 项", failed - partial));
            }
            format!(
                "{} · {} · 耗时 {:.2}s",
                parts.join(" / "),
                saved,
                self.total_duration_seconds
            )
        }
    }

    pub fn render_markdown(&self) -> String {
        use crate::platform_fs::format_bytes;
        let mut md = String::new();
        md.push_str(&format!("# DiskWarden 操作审计详情：{}\n\n", self.effective_title()));
        md.push_str(&format!("- **操作 ID**: `{}`\n", self.operation_id));
        md.push_str(&format!("- **时间 (UTC)**: `{}`\n", self.created_at));
        md.push_str(&format!("- **来源**: `{}` ({})\n", self.effective_source(), self.effective_source_label()));
        if !self.trigger_reason.is_empty() {
            md.push_str(&format!("- **触发原因**: `{}`\n", self.trigger_reason));
        }
        md.push_str(&format!("- **模式**: {}\n", if self.dry_run { "Dry-Run 演练（未修改真实磁盘）" } else { "正式执行" }));
        if let Some(gid) = &self.guardian_run_id {
            md.push_str(&format!("- **关联守护巡检 ID**: `{gid}`\n"));
        }
        if let Some(rid) = &self.related_operation_id {
            md.push_str(&format!("- **关联原操作 ID**: `{rid}`\n"));
        }
        md.push_str(&format!(
            "- **空间变化**: {} -> {}（{}，耗时 {:.2}s）\n",
            format_bytes(self.total_before_disk_bytes),
            format_bytes(self.total_after_disk_bytes),
            self.space_label(),
            self.total_duration_seconds
        ));
        md.push_str(&format!("- **摘要**: {}\n\n", self.effective_summary()));

        if self.items.is_empty() {
            md.push_str("_本次操作无单项磁盘路径变更明细。_\n");
            return md;
        }

        md.push_str(&format!("## 操作明细（共 {} 项）\n\n", self.items.len()));
        for (i, it) in self.items.iter().enumerate() {
            let name = if !it.item_name.is_empty() {
                it.item_name.as_str()
            } else if !it.tool_id.is_empty() {
                it.tool_id.as_str()
            } else {
                it.path.as_str()
            };
            md.push_str(&format!(
                "### {}. {} [{} · {}]\n",
                i + 1,
                name,
                it.strategy,
                if it.undone { "已撤销" } else { it.status.as_str() }
            ));
            md.push_str(&format!("- **路径**: `{}`\n", it.path));
            if !it.ring.is_empty() {
                md.push_str(&format!("- **所属环**: `{}`\n", it.ring));
            }
            if !it.tool_id.is_empty() {
                md.push_str(&format!("- **规则/提供器**: `{}`\n", it.tool_id));
            }
            md.push_str(&format!(
                "- **体积变化**: {} -> {}（{}，耗时 {:.3}s）\n",
                format_bytes(it.before_disk_bytes),
                format_bytes(it.after_disk_bytes),
                it.space_label(),
                it.duration_seconds
            ));
            if let Some(q) = &it.quarantine_path {
                md.push_str(&format!("- **暂存/隔离位置**: `{q}`\n"));
            }
            if let Some(r) = &it.relocate_target {
                md.push_str(&format!("- **迁移目标位置**: `{r}`\n"));
            }
            if !it.message.is_empty() {
                md.push_str(&format!("- **执行说明**: {}\n", it.message));
            }
            if !it.affected_paths.is_empty() {
                md.push_str(&format!("- **具体路径明细（{} 项）**:\n", it.affected_paths.len()));
                for ap in &it.affected_paths {
                    let sz = if ap.bytes > 0 {
                        format!(" ({})", format_bytes(ap.bytes))
                    } else {
                        String::new()
                    };
                    let tgt = ap
                        .target_path
                        .as_deref()
                        .map(|t| format!(" -> `{t}`"))
                        .unwrap_or_default();
                    let note = if ap.note.is_empty() {
                        String::new()
                    } else {
                        format!(" — {}", ap.note)
                    };
                    md.push_str(&format!(
                        "  - `[{}]` `{}`{}{}{}\n",
                        ap.outcome, ap.path, sz, tgt, note
                    ));
                }
            }
            md.push('\n');
        }
        md
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MessageRecord {
    pub role: String, // "user" | "assistant" | "tool" | "system"
    pub content: String,
    #[serde(default)]
    pub timestamp: Option<String>,
    #[serde(default)]
    pub seq: usize,
    #[serde(default)]
    pub metadata: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionRecord {
    pub tool_id: String,
    pub session_id: String,
    pub title: String,
    pub project_path: String,
    pub source_path: String,
    pub created_at: String,
    pub updated_at: String,
    pub raw_bytes: u64,
    #[serde(default)]
    pub messages: Vec<MessageRecord>,
    #[serde(default)]
    pub metadata: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SyncSummary {
    pub started_at: String,
    pub duration_seconds: f64,
    pub tools_scanned: Vec<String>,
    pub sources_checked: usize,
    pub sources_skipped_unchanged: usize,
    pub sources_parsed: usize,
    pub sessions_upserted: usize,
    pub messages_upserted: usize,
    pub raw_bytes_indexed: u64,
    pub compressed_bytes_stored: u64,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ArchiveStats {
    pub session_count: u64,
    pub message_count: u64,
    pub total_raw_bytes: u64,
    pub total_compressed_bytes: u64,
    pub content_compression_ratio: f64,
    pub codec: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionSummary {
    pub session_id: String,
    pub tool_id: String,
    pub title: String,
    pub project_path: String,
    pub source_path: String,
    pub created_at: String,
    pub updated_at: String,
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
    pub message_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SearchHit {
    pub session_id: String,
    pub session_title: String,
    pub tool_id: String,
    pub project_path: String,
    pub role: String,
    pub timestamp: Option<String>,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionDetail {
    pub session_id: String,
    pub tool_id: String,
    pub title: String,
    pub project_path: String,
    pub source_path: String,
    pub created_at: String,
    pub updated_at: String,
    pub raw_bytes: u64,
    pub message_count: u64,
    pub messages: Vec<MessageRecord>,
}
