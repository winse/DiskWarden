use crate::config::DiskWardenConfig;
use crate::foundation::audit_store::AuditStore;
use crate::foundation::executor::same_vol_trash::{
    purge_expired_trash, purge_same_volume_trash_entry, restore_from_same_volume_trash_audited,
};
use crate::foundation::platform_fs::format_bytes;
use super::{legacy_restore, TrashCommands};

pub(super) fn run(cfg: DiskWardenConfig, cmd: TrashCommands) -> i32 {
    let audit = AuditStore::new(cfg.history_db_path());
    if !matches!(&cmd, TrashCommands::PurgeExpired { dry_run: true }) {
        use crate::foundation::executor::same_vol_trash::{reconcile_trash, rediscover_trash};
        let reconcile = if matches!(&cmd, TrashCommands::List { rediscover: true, .. }) {
            rediscover_trash
        } else {
            reconcile_trash
        };
        if let Err(e) = reconcile(&audit) {
            eprintln!("暂存核对失败：{e}");
            return 1;
        }
    }
    match cmd {
        TrashCommands::List { all, json, .. } => {
            use crate::foundation::executor::cursor_db_prune::recovery_paths;
            let entries = audit.list_trash_entries(!all, i32::MAX as usize);
            if json {
                let rows: Vec<_> = entries.iter().map(|entry| {
                    let mut row = serde_json::json!(entry);
                    let paths = recovery_paths(&audit, entry);
                    if !paths.is_empty() {
                        row["recovery_paths"] = serde_json::json!(paths);
                    }
                    row
                }).collect();
                println!("{}", serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".into()));
            } else if entries.is_empty() {
                println!("同盘 .diskwarden-trash 暂存备份区为空。");
            } else {
                println!("=== 同盘暂存备份站 (.diskwarden-trash) ===");
                for e in entries {
                    println!(
                        "  [{}] {} | {} | {} | 到期 {} | 原路径 {} | 备份 {}",
                        e.status,
                        e.id,
                        e.name,
                        format_bytes(e.disk_bytes),
                        e.expires_at,
                        e.original_path,
                        e.trash_path
                    );
                    for path in recovery_paths(&audit, &e) {
                        println!("    中断候选位置（需核对） {}", path.display());
                    }
                }
            }
            0
        }
        TrashCommands::Restore { trash_id, to } => {
            if let Some(dst) = to {
                let result = if trash_id.starts_with("tr_") {
                    legacy_restore::copy_to(&trash_id, &audit, &dst)
                } else {
                    crate::foundation::executor::cursor_db_prune::copy_cursor_backup_to(&trash_id, &audit, &dst)
                };
                return match result {
                    Ok(msg) => { println!("{msg}"); 0 }
                    Err(e) => { eprintln!("另存未正常完成：{e}"); 1 }
                };
            }
            let (res, report) = restore_from_same_volume_trash_audited(&trash_id, &audit,"trash_restore");
            match res {
                Ok(_) => {
                    println!("{}", report.effective_summary());
                    i32::from(report.audit_error.is_some())
                }
                Err(e) => {
                    if report.partial_count() > 0 {
                        eprintln!("{e}");
                    } else {
                        eprintln!("还原失败: {e}");
                    }
                    1
                }
            }
        }
        TrashCommands::Purge { trash_id } => {
            match purge_same_volume_trash_entry(&trash_id, &audit) {
                Ok((rec, bytes)) => {
                    println!(
                        "已永久销毁暂存项 {} ({} · 释放 {})",
                        rec.id,
                        rec.name,
                        format_bytes(bytes)
                    );
                    0
                }
                Err(e) => {
                    eprintln!("销毁失败: {e}");
                    1
                }
            }
        }
        TrashCommands::PurgeExpired { dry_run } => {
            let (cnt, freed, errs) = purge_expired_trash(&audit, dry_run);
            println!(
                "{}清理到期暂存项 {} 条，{} {}",
                if dry_run { "[演练] " } else { "" },
                cnt,
                if dry_run { "预计释放" } else { "估计净释放" },
                format_bytes(freed)
            );
            for err in &errs {
                eprintln!("  警告: {err}");
            }
            i32::from(!errs.is_empty())
        }
    }
}
