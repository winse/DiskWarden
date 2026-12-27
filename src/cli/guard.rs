//! CLI dispatch for one-shot, background and status requests.
use crate::config::DiskWardenConfig;
use crate::foundation::audit_store::{AuditStore, GuardianRunRecord};
use crate::foundation::guardian::{GuardianRunOptions, InAppGuardian};
use crate::foundation::platform_fs::{format_bytes, format_rfc3339_local};
use crate::foundation::types::{GuardianConfig, RingKind};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

pub(super) fn parse_ring(raw: &str) -> Result<String, String> {
    if raw.eq_ignore_ascii_case("all") {
        return Ok("all".into());
    }
    match RingKind::from_code(raw) {
        Some(RingKind::ContainerVhdx) | None => Err(format!("守护不支持 {raw}，请使用 all 或 c1 至 c4")),
        Some(_) => Ok(raw.to_owned()),
    }
}

pub(super) fn ring_filter(raw: Option<&[String]>) -> Result<Vec<RingKind>, String> {
    let Some(codes) = raw else { return Ok(Vec::new()) };
    if codes.len() == 1 && codes[0].eq_ignore_ascii_case("all") {
        return Ok(Vec::new());
    }
    if codes.is_empty() || codes.iter().any(|s| s.eq_ignore_ascii_case("all")) {
        return Err("请单独指定 all 或列出一个以上治理环".into());
    }
    codes.iter().map(|s| {
        RingKind::from_code(s)
            .filter(|r| *r != RingKind::ContainerVhdx)
            .ok_or_else(|| format!("无效守护环：{s}"))
    }).collect()
}

/// 保留原有扁平 JSON，额外提供审计状态、演练预计值和逐项结果。
fn guardian_output(
    audit: &AuditStore,
    run: &GuardianRunRecord,
) -> (serde_json::Value, i32) {
    let mut payload = serde_json::json!(run);
    let detail = run.operation_id.as_deref().and_then(|id| audit.get_diff_report(id));
    let (status, code) = if run.scan_mode == "monitor_only" {
        ("skipped", 0)
    } else if let Some(report) = &detail {
        let (done, _, failed, _) = report.counts();
        if audit.get_guardian_run(&run.run_id).is_none() {
            ("audit_error", 1)
        } else if failed > 0 {
            let partial = done > 0 || report.items.iter().any(|i| i.status == "partial");
            (if partial { "partial" } else { "failed" }, 1)
        } else if run.dry_run {
            ("dry_run", 0)
        } else if done == 0 {
            ("skipped", 0)
        } else {
            ("success", 0)
        }
    } else {
        ("audit_error", 1)
    };
    payload["status"] = serde_json::json!(status);
    if let Some(report) = detail {
        payload["estimated_reclaim_bytes"] = serde_json::json!(report.estimated_reclaim_bytes);
        payload["items"] = serde_json::json!(report.items);
    }
    (payload, code)
}

pub(super) fn run(
    cfg: DiskWardenConfig,
    options: GuardianRunOptions,
    daemon: bool,
    status: bool,
    json: bool,
) -> i32 {
    let dry_run = options.dry_run;
    let rules = cfg.load_rules_strict();
    let gcfg = cfg.load_guardian_config_strict();
    let warning = rules.as_ref().err().or_else(|| gcfg.as_ref().err()).cloned();
    if let Some(e) = &warning {
        if !daemon && !status {
            if json {
                println!("{}", serde_json::json!({"status": "blocked", "reason": e}));
            } else {
                eprintln!("配置异常，已暂停清理：{e}");
            }
            return 2;
        }
    }
    let guardian = InAppGuardian::new(cfg.clone(), rules.unwrap_or_default(), gcfg.unwrap_or_default());
    let mode_label = |g: &GuardianConfig, preview: bool, invalid: bool| {
        if invalid { "仅监测（配置异常）" }
        else if preview { "演练" }
        else if !g.enabled { "后台已暂停" }
        else if g.auto_purge_l0 { "自动清理 L0 和到期暂存" }
        else { "仅监测" }
    };
    let audit = AuditStore::new(cfg.history_db_path());

    if status {
        let mode = mode_label(&guardian.guardian_cfg, false, warning.is_some());
        let drives = guardian.poll_drive_watermarks();
        let runs = audit.list_guardian_runs(10);
        let total_freed = audit.total_guardian_freed_bytes();
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "drives": drives,
                    "mode": mode,
                    "warning": warning,
                    "total_freed_bytes": total_freed,
                    "recent_runs": runs,
                }))
                .unwrap_or_else(|_| "{}".into())
            );
        } else {
            println!(
                "=== DiskWarden 应用内守护状态 · {mode} (累计静默释放 {}) ===",
                format_bytes(total_freed)
            );
            if let Some(msg) = warning { eprintln!("{msg}"); }
            for d in drives {
                println!(
                    "  {} 可用 {} ({:.1}% 已用) [{}]",
                    d.drive,
                    format_bytes(d.free_bytes),
                    d.used_percent,
                    d.level.label()
                );
            }
            println!("\n近期守护巡检记录:");
            for r in runs {
                let op_tag = r
                    .operation_id
                    .as_deref()
                    .map(|id| format!(" [op: {id}]"))
                    .unwrap_or_default();
                println!(
                    "  - {} | {}{}",
                    format_rfc3339_local(&r.started_at),
                    r.summary,
                    op_tag
                );
            }
        }
        return 0;
    }

    if daemon {
        let stop = Arc::new(AtomicBool::new(false));
        let mut last_mode = None;
        let handle = guardian.spawn_background_with_options(stop, options, move |ev| {
            let mode = mode_label(&ev.effective_config, dry_run, ev.warning.is_some());
            if json {
                let run = ev.run_record.as_ref().map(|rec| guardian_output(&audit, rec).0);
                println!("{}", serde_json::json!({
                    "mode": mode, "dry_run": dry_run, "warning": ev.warning,
                    "drives": ev.drives, "run": run,
                }));
                return;
            }
            if last_mode != Some(mode) {
                println!("DiskWarden 运行模式：{mode}（Ctrl+C 停止）");
                last_mode = Some(mode);
            }
            if let Some(msg) = ev.warning {
                eprintln!("{msg}");
            }
            if !ev.low_watermark_drives.is_empty() {
                println!("[低水位告警] {}", ev.low_watermark_drives.join(", "));
            }
            if let Some(rec) = ev.run_record {
                println!("[守护巡检] {}", rec.summary);
            }
        });
        return if handle.join().is_ok() { 0 } else { 1 };
    }

    let rec = guardian.run_request("manual", &options);
    let (payload, code) = guardian_output(&audit, &rec);
    if json {
        println!("{payload:#}");
    } else {
        println!("{}", rec.summary);
        if dry_run {
            for item in payload["items"].as_array().into_iter().flatten() {
                println!("  {} · {}", item["path"].as_str().unwrap_or(""), item["message"].as_str().unwrap_or(""));
            }
        }
    }
    code
}
