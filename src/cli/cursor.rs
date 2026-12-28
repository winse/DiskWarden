use crate::adapters::get_adapter;
use crate::config::DiskWardenConfig;
use crate::domains::agent_state::client_bloat::scan_cursor_db_path;
use crate::foundation::executor::{CleanupExecutor, ExecAuditContext, GovernanceExecRequest};
use crate::foundation::guard::SafetyGuard;
use crate::foundation::platform_fs::format_bytes;
use crate::foundation::types::GovernanceAction;
use std::path::PathBuf;

pub(super) fn run(
    cfg: DiskWardenConfig,
    db: Option<PathBuf>,
    backup_dir: Option<PathBuf>,
    dry_run: bool,
    json: bool,
) -> i32 {
    let db_path = db.unwrap_or_else(|| {
        let cursor_root = get_adapter("cursor")
            .map(|a| a.resolve_root_path(&cfg))
            .unwrap_or_else(|| {
                crate::adapters::appdata_roaming().join("Cursor")
            });
        cursor_root
            .join("User")
            .join("globalStorage")
            .join("state.vscdb")
    });
    // 预检、风控和执行必须使用同一个绝对路径，否则从子目录传入相对
    // `--db` 时可能漏掉父目录的 .diskwardenkeep 或租约保护。
    let db_path = match std::path::absolute(&db_path) {
        Ok(path) => path,
        Err(e) => {
            let message = format!("无法解析数据库绝对路径 {}: {e}", db_path.display());
            if json {
                println!("{}", serde_json::json!({"status":"failed", "message":message}));
            } else {
                eprintln!("{message}");
            }
            return 1;
        }
    };
    let (rules, gcfg) = match cfg.load_rules_strict().and_then(|r|cfg.load_guardian_config_strict().map(|g|(r,g))) {
        Ok(v) => v,
        Err(e) => { eprintln!("{e}"); return 2; }
    };
    if let Err(e)=crate::foundation::executor::cursor_db_prune::estimate_cursor_state_db_bloat(&db_path) {
        if json { println!("{}", serde_json::json!({"status":"failed","message":e})); }
        else { eprintln!("{e}"); }
        return 1;
    }
    let guard = SafetyGuard::capture(&rules, true);
    let cursor_procs: &'static [&'static str] = get_adapter("cursor")
        .map(|a| a.process_names())
        .unwrap_or(&["Cursor.exe", "cursor", "cursor-agent.exe", "grok-agents"]);
    let Some(node) =
        scan_cursor_db_path(&db_path, cursor_procs, 0, 0, &rules, &guard)
    else {
        let msg = format!("未在 {} 检测到可剥离的历史 cursorDiskKV 膨胀键", db_path.display());
        if json {
            println!("{}", serde_json::json!({ "status": "skipped", "message": msg }));
        } else {
            println!("{msg}");
        }
        return 0;
    };
    if node.has_hard_blocker() && !dry_run {
        let reasons: Vec<String> = node
            .lock_evidence
            .iter()
            .filter(|e| e.is_hard_blocker)
            .map(|e| format!("{} ({})", e.summary, e.detail))
            .collect();
        let msg = format!("检测到实时风控锁，已中止执行: {}", reasons.join("; "));
        if json {
            println!("{}", serde_json::json!({ "status": "blocked", "message": msg, "locks": node.lock_evidence }));
        } else {
            eprintln!("{msg}");
        }
        return 2;
    }
    let exec = CleanupExecutor::new(cfg.clone(), gcfg);
    let rep = exec.execute_batch_with_context(
        &[GovernanceExecRequest {
            node,
            action: GovernanceAction::CursorKvPruneRebuild,
            destination: backup_dir.map(|p| p.to_string_lossy().into_owned()),
        }],
        Some(&guard),
        dry_run,
        ExecAuditContext {
            source: "cli_manual".into(),
            trigger_reason: "cursor_prune_db".into(),
            title: if dry_run {
                "CLI 演练：Cursor state.vscdb 瘦身重建".into()
            } else {
                "CLI 执行：Cursor state.vscdb 瘦身重建".into()
            },
            ..Default::default()
        },
    );
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())
        );
    } else if let Some(item) = rep.items.first() {
        println!(
            "[{}] {} | {} -> {} | {} | 耗时 {:.2}s",
            item.status,
            item.message,
            format_bytes(item.before_disk_bytes),
            format_bytes(item.after_disk_bytes),
            item.space_label(),
            item.duration_seconds
        );
    }
    if rep.audit_error.is_none() && rep.items.iter().all(|i| matches!(i.status.as_str(), "success" | "dry_run")) {
        0
    } else {
        1
    }
}
