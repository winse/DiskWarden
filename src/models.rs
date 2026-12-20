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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiffItem {
    pub path: String,
    pub tool_id: String,
    pub strategy: String,
    pub reversible: bool,
    pub status: String, // "success" | "skipped" | "failed" | "dry_run"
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
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiffReport {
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
