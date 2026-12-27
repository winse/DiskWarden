use crate::config::DiskWardenConfig;
use crate::foundation::audit_store::AuditStore;
use crate::foundation::guard::ref_and_lease::{
    inspect_sandbox_lease, write_sandbox_lease, LeaseStatus, KEEP_MARKER_FILE,
};
use crate::foundation::types::SandboxLease;
use chrono::{Duration, Utc};
use std::fs;
use super::LeaseCommands;

pub(super) fn run(cfg: DiskWardenConfig, cmd: LeaseCommands) -> i32 {
    match cmd {
        LeaseCommands::Register {
            path,
            owner,
            purpose,
            ttl_hours,
            keep_globs,
            on_expire,
        } => {
            let now = Utc::now();
            let lease = SandboxLease {
                schema_version: 1,
                owner,
                purpose,
                created_at: now.to_rfc3339(),
                expires_at: (now + Duration::hours(ttl_hours.clamp(1, 720))).to_rfc3339(),
                on_expire,
                keep_globs,
            };
            let audit = AuditStore::new(cfg.history_db_path());
            match write_sandbox_lease(&path, &lease) {
                Ok(fp) => {
                    let detail = format!(
                        "owner={}, purpose={}, ttl={}h, expires={}, keep={:?}",
                        lease.owner, lease.purpose, ttl_hours, lease.expires_at, lease.keep_globs
                    );
                    let _ = audit.record_lease_action(
                        "cli",
                        "register_sandbox_lease",
                        "CLI 登记沙盒租约 (.diskwarden.toml)",
                        &path,
                        &fp,
                        &format!("已登记沙盒租约：{}", fp.display()),
                        &detail,
                        true,
                    );
                    println!("已登记沙盒租约: {}", fp.display());
                    println!("{}", serde_json::to_string_pretty(&lease).unwrap_or_default());
                    0
                }
                Err(e) => {
                    let _ = audit.record_lease_action(
                        "cli",
                        "register_sandbox_lease",
                        "CLI 登记沙盒租约（失败）",
                        &path,
                        &path.join(".diskwarden.toml"),
                        &format!("登记沙盒租约失败: {e}"),
                        &e.to_string(),
                        false,
                    );
                    eprintln!("登记沙盒租约失败: {e}");
                    1
                }
            }
        }
        LeaseCommands::Inspect { path } => {
            let keep = path.join(KEEP_MARKER_FILE).exists();
            match inspect_sandbox_lease(&path) {
                LeaseStatus::None => {
                    println!(
                        "路径 {} 无 .diskwarden.toml 租约 (永久保护标记 .diskwardenkeep: {})",
                        path.display(),
                        if keep { "存在" } else { "无" }
                    );
                }
                LeaseStatus::Active {
                    lease,
                    remaining_hours,
                    file_path,
                } => {
                    println!(
                        "有效租约 ({})：owner={}, purpose={}, 剩余 {:.1}h, keep_globs={:?}",
                        file_path.display(),
                        lease.owner,
                        lease.purpose,
                        remaining_hours,
                        lease.keep_globs
                    );
                }
                LeaseStatus::Expired {
                    lease,
                    overdue_hours,
                    file_path,
                } => {
                    println!(
                        "已过期租约 ({})：owner={}, purpose={}, 已过期 {:.1}h (已转入手动处理，建议暂存备份，保留 {:?})",
                        file_path.display(),
                        lease.owner,
                        lease.purpose,
                        overdue_hours,
                        lease.keep_globs
                    );
                }
            }
            0
        }
        LeaseCommands::Keep { path } => {
            let audit = AuditStore::new(cfg.history_db_path());
            let marker = path.join(KEEP_MARKER_FILE);
            if let Err(e) = fs::create_dir_all(&path).and_then(|_| {
                fs::write(
                    &marker,
                    format!("# Protected by DiskWarden on {}\n", Utc::now().to_rfc3339()),
                )
            }) {
                let _ = audit.record_lease_action(
                    "cli",
                    "mark_keep_protected",
                    "CLI 写入永久保护哨兵（失败）",
                    &path,
                    &marker,
                    &format!("写入保护标记失败: {e}"),
                    &e.to_string(),
                    false,
                );
                eprintln!("写入保护标记失败: {e}");
                return 1;
            }
            let _ = audit.record_lease_action(
                "cli",
                "mark_keep_protected",
                "CLI 写入永久保护哨兵 (.diskwardenkeep)",
                &path,
                &marker,
                &format!("已写入永久保护哨兵: {}", marker.display()),
                "目录将永久视为 L3 核心保护，拒绝自动清理",
                true,
            );
            println!("已写入永久保护哨兵: {}", marker.display());
            0
        }
    }
}
