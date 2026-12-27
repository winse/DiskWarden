use crate::config::DiskWardenConfig;
use crate::domains::RingRegistry;
use crate::foundation::audit_store::AuditStore;
use crate::foundation::executor::vhdx_compact::{
    enable_wsl_sparse_vhd, is_wsl_sparse_vhd_enabled, request_elevated_vhdx_compact,
    run_internal_compact_vhdx,
};
use crate::foundation::platform_fs::format_bytes;
use crate::foundation::types::RingKind;
use crate::models::{AffectedPathDetail, DiffItem};
use std::path::PathBuf;
use super::VhdxCommands;

pub(super) fn run(cfg: DiskWardenConfig, cmd: VhdxCommands) -> i32 {
    match cmd {
        VhdxCommands::List { json } => {
            let rules = cfg.load_rules();
            let gcfg = cfg.load_guardian_config();
            let registry = RingRegistry::default_all(false);
            let report = registry.scan_rings(
                &cfg,
                &rules,
                &gcfg,
                Some(&[RingKind::ContainerVhdx]),
                false,
            );
            let (sparse_on, wslcfg) = is_wsl_sparse_vhd_enabled();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "sparse_vhd_enabled": sparse_on,
                        "wslconfig_path": wslcfg,
                        "nodes": report.nodes,
                    }))
                    .unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!(
                    "=== WSL2 / Docker 容器与 .vhdx 虚拟磁盘诊断 (.wslconfig sparseVhd={}) ===",
                    sparse_on
                );
                for n in &report.nodes {
                    println!(
                        "  - {} | 物理 {} | 可回收 {} | {}",
                        n.name,
                        format_bytes(n.disk_bytes),
                        format_bytes(n.reclaimable_bytes),
                        n.path
                    );
                    println!("      {}", n.notes);
                }
            }
            0
        }
        VhdxCommands::Compact { vhdx, dry_run } => {
            let audit = AuditStore::new(cfg.history_db_path());
            match request_elevated_vhdx_compact(&vhdx, dry_run) {
                Ok(res) => {
                    let status = if dry_run {
                        "dry_run"
                    } else if res.success {
                        "success"
                    } else {
                        "failed"
                    };
                    let item = DiffItem {
                        path: res.vhdx_path.clone(),
                        tool_id: "wsl_vhdx".into(),
                        strategy: "vhdx_compact_elevated".into(),
                        reversible: false,
                        status: status.into(),
                        before_logical_bytes: res.before_bytes,
                        before_disk_bytes: res.before_bytes,
                        after_logical_bytes: res.after_bytes,
                        after_disk_bytes: res.after_bytes,
                        saved_disk_bytes: res.saved_bytes,
                        saved_percent: if res.before_bytes > 0 {
                            ((res.saved_bytes as f64 / res.before_bytes as f64) * 10000.0)
                                .round()
                                / 100.0
                        } else {
                            0.0
                        },
                        compression_ratio: 1.0,
                        duration_seconds: res.duration_seconds,
                        message: res.message.clone(),
                        item_name: vhdx
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| res.vhdx_path.clone()),
                        ring: RingKind::ContainerVhdx.code().into(),
                        affected_paths: vec![AffectedPathDetail {
                            path: res.vhdx_path.clone(),
                            outcome: if dry_run {
                                "dry_run"
                            } else if res.success {
                                "updated"
                            } else {
                                "failed"
                            }
                            .into(),
                            bytes: res.before_bytes,
                            target_path: None,
                            note: format!("方式: {} · {}", res.method, res.message),
                        }],
                        ..Default::default()
                    };
                    let _ = audit.record_event(
                        "cli",
                        "cli:vhdx_compact",
                        if dry_run {
                            "CLI VHDX 紧缩 (演练)"
                        } else {
                            "CLI VHDX 按需 UAC 紧缩"
                        },
                        &res.message,
                        dry_run,
                        res.duration_seconds,
                        vec![item],
                        None,
                        None,
                    );
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".into())
                    );
                    if res.success { 0 } else { 1 }
                }
                Err(e) => {
                    let item = DiffItem {
                        path: vhdx.to_string_lossy().into_owned(),
                        tool_id: "wsl_vhdx".into(),
                        strategy: "vhdx_compact_elevated".into(),
                        reversible: false,
                        status: "failed".into(),
                        message: e.clone(),
                        item_name: vhdx
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| vhdx.display().to_string()),
                        ring: RingKind::ContainerVhdx.code().into(),
                        affected_paths: vec![AffectedPathDetail {
                            path: vhdx.to_string_lossy().into_owned(),
                            outcome: "failed".into(),
                            bytes: 0,
                            target_path: None,
                            note: e.clone(),
                        }],
                        ..Default::default()
                    };
                    let _ = audit.record_event(
                        "cli",
                        "cli:vhdx_compact",
                        "CLI VHDX 按需 UAC 紧缩（失败）",
                        &e,
                        dry_run,
                        0.0,
                        vec![item],
                        None,
                        None,
                    );
                    eprintln!("VHDX 紧缩失败: {e}");
                    1
                }
            }
        }
        VhdxCommands::EnableSparse => {
            let audit = AuditStore::new(cfg.history_db_path());
            let (_, cfg_path) = is_wsl_sparse_vhd_enabled();
            let res = enable_wsl_sparse_vhd();
            let _ = audit.record_wsl_sparse_enable("config_change", &cfg_path, &res);
            match res {
                Ok(msg) => {
                    println!("{msg}");
                    0
                }
                Err(e) => {
                    eprintln!("开启 sparseVhd 失败: {e}");
                    1
                }
            }
        }
    }
}

pub(super) fn internal_compact(
    vhdx: PathBuf,
    result_file: Option<PathBuf>,
) -> i32 {
    let res = run_internal_compact_vhdx(&vhdx, result_file.as_deref());
    if res.success { 0 } else { 1 }
}
