use crate::config::DiskWardenConfig;
use crate::foundation::audit_store::AuditStore;
use crate::foundation::executor::lzx_compress::{
    execute_ntfs_lzx_compress, execute_ntfs_lzx_decompress,
};
use crate::foundation::platform_fs::format_bytes;
use crate::models::{AffectedPathDetail, DiffItem};
use chrono::Utc;
use std::path::PathBuf;

pub(super) fn run(
    cfg: DiskWardenConfig,
    path: Option<PathBuf>,
    min_age_days: u64,
    compress_active: bool,
    undo: bool,
    dry_run: bool,
    json: bool,
) -> i32 {
    let target = path.unwrap_or_else(|| {
        crate::adapters::home_dir()
            .join(".grok")
            .join("agent-host-daemon")
            .join("sessions")
    });
    if !target.exists() {
        eprintln!("目标路径不存在: {}", target.display());
        return 1;
    }
    let res = if undo {
        execute_ntfs_lzx_decompress(&target, &[], dry_run)
    } else {
        execute_ntfs_lzx_compress(
            &target,
            &[],
            min_age_days.saturating_mul(24),
            compress_active,
            dry_run,
        )
    };
    match res {
        Ok(r) => {
            if !dry_run {
                let audit = AuditStore::new(cfg.history_db_path());
                let strat = if undo {
                    "ntfs_lzx_decompress"
                } else {
                    "ntfs_lzx_compress"
                };
                let saved_signed = r.before_disk_bytes as i64 - r.after_disk_bytes as i64;
                let pct = if r.before_disk_bytes > 0 {
                    ((saved_signed as f64 / r.before_disk_bytes as f64) * 10000.0).round()
                        / 100.0
                } else {
                    0.0
                };
                let ratio = if r.after_disk_bytes > 0 {
                    ((r.after_logical_bytes as f64 / r.after_disk_bytes as f64) * 1000.0)
                        .round()
                        / 1000.0
                } else {
                    1.0
                };
                let op_id = format!(
                    "v3_{}_{}",
                    Utc::now().format("%Y%m%d_%H%M%S"),
                    &uuid::Uuid::new_v4().simple().to_string()[..6]
                );
                let item = DiffItem {
                    path: target.to_string_lossy().into_owned(),
                    tool_id: "cursor".into(),
                    strategy: strat.into(),
                    reversible: true,
                    status: if r.failed_batches > 0 && r.saved_bytes == 0 && !undo {
                        "failed"
                    } else {
                        "success"
                    }
                    .into(),
                    before_logical_bytes: r.before_logical_bytes,
                    before_disk_bytes: r.before_disk_bytes,
                    after_logical_bytes: r.after_logical_bytes,
                    after_disk_bytes: r.after_disk_bytes,
                    saved_disk_bytes: saved_signed,
                    saved_percent: pct,
                    compression_ratio: ratio,
                    duration_seconds: (r.duration_seconds * 1000.0).round() / 1000.0,
                    message: r.message.clone(),
                    item_name: target
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| target.display().to_string()),
                    ring: "agent_state".into(),
                    affected_paths: vec![AffectedPathDetail {
                        path: target.to_string_lossy().into_owned(),
                        outcome: if undo { "restored" } else { "updated" }.into(),
                        bytes: r.saved_bytes.max(r.before_disk_bytes),
                        target_path: None,
                        note: r.message.clone(),
                    }],
                    ..Default::default()
                };
                let mut rep = crate::models::DiffReport {
                    operation_id: op_id,
                    created_at: Utc::now().to_rfc3339(),
                    dry_run: false,
                    total_before_logical_bytes: r.before_logical_bytes,
                    total_before_disk_bytes: r.before_disk_bytes,
                    total_after_logical_bytes: r.after_logical_bytes,
                    total_after_disk_bytes: r.after_disk_bytes,
                    total_saved_disk_bytes: saved_signed,
                    total_saved_percent: pct,
                    total_duration_seconds: (r.duration_seconds * 1000.0).round() / 1000.0,
                    items: vec![item],
                    source: "cli_manual".into(),
                    trigger_reason: if undo {
                        "lzx_decompress"
                    } else {
                        "lzx_compress"
                    }
                    .into(),
                    title: if undo {
                        "CLI 执行：NTFS LZX 解压还原".into()
                    } else {
                        "CLI 执行：NTFS LZX 高压冷压缩".into()
                    },
                    summary: r.message.clone(),
                    guardian_run_id: None,
                    related_operation_id: None,
                    ..Default::default()
                };
                rep.account_space();
                if let Err(e) = audit.save_diff_report(&rep) {
                    if json {
                        println!("{}", serde_json::json!({"result": r, "audit_error":e.to_string(), "operation_id":rep.operation_id}));
                    } else {
                        eprintln!("{} · 审计写入失败，核对实际结果后再操作：{e}", r.message);
                    }
                    return 1;
                }
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&r).unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!(
                    "{} | {} -> {} | 释放 {} | 耗时 {:.2}s",
                    r.message,
                    format_bytes(r.before_disk_bytes),
                    format_bytes(r.after_disk_bytes),
                    format_bytes(r.saved_bytes),
                    r.duration_seconds
                );
            }
            0
        }
        Err(e) => {
            if json {
                println!("{}", serde_json::json!({ "status": "failed", "error": e }));
            } else {
                eprintln!("执行失败: {e}");
            }
            1
        }
    }
}
