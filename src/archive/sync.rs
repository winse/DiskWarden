use crate::adapters::all_adapters;
use crate::archive::store::ArchiveStore;
use crate::config::AgentVaultConfig;
use crate::models::SyncSummary;
use chrono::Utc;
use std::fs;
use std::time::{Instant, UNIX_EPOCH};

pub struct ArchiveSyncEngine {
    pub config: AgentVaultConfig,
    pub store: ArchiveStore,
}

impl ArchiveSyncEngine {
    pub fn new(config: AgentVaultConfig) -> Self {
        let store = ArchiveStore::new(config.archive_db_path());
        Self { config, store }
    }

    pub fn sync(&self, tool_ids: Option<&[String]>, force_full: bool) -> SyncSummary {
        let t0 = Instant::now();
        let started_at = Utc::now().to_rfc3339();
        let mut adapters = all_adapters(false);
        if let Some(ids) = tool_ids {
            if !ids.is_empty() {
                let wanted: Vec<String> = ids.iter().map(|s| s.to_lowercase()).collect();
                adapters.retain(|a| wanted.iter().any(|w| w == a.tool_id()));
            }
        }

        let mut summary = SyncSummary {
            started_at,
            tools_scanned: adapters.iter().map(|a| a.tool_id().to_string()).collect(),
            ..Default::default()
        };

        for adapter in adapters {
            let root = adapter.resolve_root_path(&self.config);
            if !root.exists() {
                continue;
            }
            let sources = adapter.discover_conversation_sources(&root);
            for src in sources {
                summary.sources_checked += 1;
                let meta = match fs::metadata(&src) {
                    Ok(m) => m,
                    Err(e) => {
                        summary
                            .errors
                            .push(format!("无法读取文件状态 {}: {e}", src.display()));
                        continue;
                    }
                };
                let mtime_ns = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos() as i64)
                    .unwrap_or(0);
                let file_size = meta.len() as i64;
                let src_str = src.to_string_lossy().into_owned();

                if !force_full {
                    if let Some(prev) = self.store.get_sync_state(&src_str) {
                        if prev.mtime_ns == mtime_ns && prev.file_size == file_size {
                            summary.sources_skipped_unchanged += 1;
                            continue;
                        }
                    }
                }

                summary.sources_parsed += 1;
                let sessions = adapter.parse_source_file(&src, &root);
                let mut parsed_count = 0usize;
                for session in sessions {
                    match self.store.upsert_session(&session) {
                        Ok((raw_b, comp_b)) => {
                            parsed_count += 1;
                            summary.sessions_upserted += 1;
                            summary.messages_upserted += session.messages.len();
                            summary.raw_bytes_indexed += raw_b;
                            summary.compressed_bytes_stored += comp_b;
                        }
                        Err(e) => {
                            summary.errors.push(format!(
                                "写入归档失败 ({}) {}: {e}",
                                adapter.tool_id(),
                                src.display()
                            ));
                        }
                    }
                }
                let _ = self.store.save_sync_state(
                    &src_str,
                    adapter.tool_id(),
                    mtime_ns,
                    file_size,
                    &Utc::now().to_rfc3339(),
                    parsed_count,
                );
            }
        }

        summary.duration_seconds = (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
        summary
    }
}
