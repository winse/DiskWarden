use crate::archive::{ArchiveSearchEngine, ArchiveStore, ArchiveSyncEngine};
use crate::config::DiskWardenConfig;
use crate::foundation::audit_store::AuditStore;
use std::fs;
use super::ArchiveCommands;

pub(super) fn run(cfg: DiskWardenConfig, cmd: ArchiveCommands) -> i32 {
    match cmd {
        ArchiveCommands::Sync { tools, full } => {
            let audit = AuditStore::new(cfg.history_db_path());
            let archive_db = cfg.archive_db_path();
            let engine = ArchiveSyncEngine::new(cfg);
            let summary = engine.sync(tools.as_deref(), full);
            let _ = audit.record_archive_sync("archive", &archive_db, &summary);
            println!(
                "{}",
                serde_json::to_string_pretty(&summary).unwrap_or_else(|_| "{}".into())
            );
            0
        }
        ArchiveCommands::Stats => {
            let store = ArchiveStore::new(cfg.archive_db_path());
            let stats = store.get_stats();
            println!(
                "{}",
                serde_json::to_string_pretty(&stats).unwrap_or_else(|_| "{}".into())
            );
            0
        }
        ArchiveCommands::List {
            tool,
            project,
            sort,
            limit,
        } => {
            let engine = ArchiveSearchEngine::new(ArchiveStore::new(cfg.archive_db_path()));
            let (total, items) = engine.browse_sessions(
                tool.as_deref(),
                project.as_deref(),
                &sort,
                limit,
                0,
            );
            let payload = serde_json::json!({ "total": total, "items": items });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into())
            );
            0
        }
        ArchiveCommands::Search {
            query,
            tool,
            role,
            regex,
            limit,
        } => {
            let engine = ArchiveSearchEngine::new(ArchiveStore::new(cfg.archive_db_path()));
            match engine.search_messages(&query, tool.as_deref(), role.as_deref(), regex, limit)
            {
                Ok((total, items)) => {
                    let payload = serde_json::json!({ "total": total, "items": items });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into())
                    );
                    0
                }
                Err(e) => {
                    eprintln!("检索失败: {e}");
                    1
                }
            }
        }
        ArchiveCommands::Export { session_id, output } => {
            let audit = AuditStore::new(cfg.history_db_path());
            let engine = ArchiveSearchEngine::new(ArchiveStore::new(cfg.archive_db_path()));
            let Some(md) = engine.export_session_markdown(&session_id) else {
                eprintln!("未找到会话: {session_id}");
                return 1;
            };
            if let Some(out_path) = output {
                if let Err(e) = fs::write(&out_path, &md) {
                    let _ = audit.record_archive_export(
                        "archive",
                        &session_id,
                        &session_id,
                        &out_path,
                        md.len() as u64,
                        false,
                        Some(&e.to_string()),
                    );
                    eprintln!("写入文件失败: {e}");
                    return 1;
                }
                let _ = audit.record_archive_export(
                    "archive",
                    &session_id,
                    &session_id,
                    &out_path,
                    md.len() as u64,
                    true,
                    None,
                );
                println!("已导出到 {}", out_path.display());
            } else {
                println!("{md}");
            }
            0
        }
    }
}
