use crate::config::DiskWardenConfig;
use crate::diff_store::DiffStore;
use crate::foundation::audit_store::AuditStore;
use crate::foundation::platform_fs::extract_drive_key;

pub(super) fn run(
    cfg: DiskWardenConfig,
    limit: usize,
    id: Option<String>,
    hotspots: bool,
    drive: Option<String>,
) -> i32 {
    if hotspots {
        let rules = cfg.load_rules();
        let audit = AuditStore::new(cfg.history_db_path());
        audit.ensure_history_backfilled(&rules);
        let pref: Vec<String> = drive
            .as_deref()
            .and_then(extract_drive_key)
            .into_iter()
            .collect();
        let list = audit.list_history_targets_prioritized(&pref, None, false, limit);
        println!(
            "{}",
            serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into())
        );
        return 0;
    }
    let store = DiffStore::new(cfg.history_db_path());
    if let Some(op_id) = id {
        match store.get_report(&op_id) {
            Some(rep) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())
                );
                0
            }
            None => {
                eprintln!("未找到操作审计记录: {op_id}");
                1
            }
        }
    } else {
        let list = store.list_reports(limit);
        println!(
            "{}",
            serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into())
        );
        0
    }
}
