use super::{critical, isolated};
use diskwarden::domains::agent_sprawl::scan_git_worktrees;
use diskwarden::domains::pattern_and_caches::scan_custom_rule;
use diskwarden::foundation::audit_store::{AuditStore, TrashEntryRecord};
use diskwarden::foundation::executor::same_vol_trash::move_to_same_volume_trash;
use diskwarden::foundation::guard::git_guard::run_git_silent;
use diskwarden::foundation::guard::SafetyGuard;
use diskwarden::foundation::guardian::{
    GuardianRunOptions, GuardianScanMode, GuardianSchedule, InAppGuardian,
};
use diskwarden::foundation::history_index::history_upsert_from_node;
use diskwarden::foundation::scanner::now_unix_secs;
use diskwarden::foundation::types::{
    CustomRuleSpec, GovernanceAction, GuardianConfig, RingKind, RulesConfig,
};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

fn stage_expired(base: &Path, audit: &AuditStore) -> TrashEntryRecord {
    let old = base.join("expired");
    fs::create_dir(&old).unwrap();
    fs::write(old.join("old.bin"), [5u8; 8192]).unwrap();
    let mut entry = move_to_same_volume_trash(&old, "seed", 0, "agent_sprawl", 1, &[], audit).unwrap();
    entry.expires_at = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
    audit.insert_trash_entry(&entry).unwrap();
    entry
}

#[cfg(debug_assertions)]
#[test]
fn guardian_cli_partial_expiry_reports_only_committed_removals() {
    use rusqlite::Connection;
    use serde_json::Value;
    use std::process::Command;

    let (tmp, cfg) = isolated();
    let audit = AuditStore::new(cfg.history_db_path());
    let first = stage_expired(tmp.path(), &audit);
    let second = stage_expired(tmp.path(), &audit);
    let retained = Path::new(&first.trash_path).join("old.bin");
    let removed = Path::new(&second.trash_path).join("old.bin");
    // 拒绝其中一条从 staged 进入 purging。另一条仍需清理并按实际字节入账。
    let db = Connection::open(&audit.db_path).unwrap();
    db.execute_batch(
        "CREATE TABLE failed_entry (id TEXT PRIMARY KEY);
         CREATE TRIGGER refuse_one BEFORE UPDATE OF status ON trash_entries
         WHEN NEW.status = 'purging' AND NEW.id IN (SELECT id FROM failed_entry)
         BEGIN SELECT RAISE(ABORT, 'fixture transition failure'); END;",
    )
    .unwrap();
    db.execute("INSERT INTO failed_entry VALUES (?1)", [&first.id])
        .unwrap();

    let run = |status: &str, code: i32, freed: u64| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_diskwarden"));
        command
            .current_dir(tmp.path())
            .env("DISKWARDEN_TEST_TRASH_ROOT", tmp.path())
            .env(
                "DISKWARDEN_QUARANTINE_DIR",
                cfg.quarantine_dir.as_ref().unwrap(),
            )
            .arg("--data-dir")
            .arg(&cfg.data_dir)
            .args([
                "guard",
                "--once",
                "--history-only",
                "--rings",
                "c4",
                "--json",
            ]);
        if status == "dry_run" {
            command.arg("--dry-run");
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        let data: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(data["status"], status, "{data}");
        assert_eq!(data["expired_trash_purged_bytes"], freed);
        if let Some(id) = data["operation_id"].as_str() {
            let report = audit.get_diff_report(id).unwrap();
            assert_eq!(data["full_scan_skipped"], true);
            assert_eq!(data["items"], serde_json::to_value(report.items).unwrap());
            assert_eq!(report.total_saved_disk_bytes, freed as i64);
        } else {
            assert_eq!(status, "skipped");
        }
        data
    };

    run("skipped", 0, 0);
    let preview = run("dry_run", 0, 0);
    assert_eq!(
        preview["estimated_reclaim_bytes"],
        first.disk_bytes + second.disk_bytes
    );
    assert!(retained.exists() && removed.exists());
    cfg.save_guardian_config(&GuardianConfig {
        auto_purge_l0: true,
        ..Default::default()
    })
    .unwrap();
    run("partial", 1, second.disk_bytes);
    assert!(!removed.exists());
    run("failed", 1, 0);
    assert_eq!(fs::read(&retained).unwrap(), [5u8; 8192]);
    assert_eq!(audit.count_staged_trash(), (1, first.disk_bytes));
    db.execute("DELETE FROM failed_entry", []).unwrap();
    run("success", 0, first.disk_bytes);
    assert!(!retained.exists());
    run("skipped", 0, 0);
    assert_eq!(audit.count_pending_trash(), (0, 0));
}

#[test]
fn guardian_dry_run_empty_history_preserves_immediate_authorized_triggers() {
    // 在没有热点的独立数据库中，只处理测试暂存，不允许回退到机器上的真实扫描。
    let run = |low: bool, preview: bool| {
        let (tmp, cfg) = isolated();
        let policy = GuardianConfig {
            auto_purge_l0: true,
            sweep_interval_minutes: 15,
            ..Default::default()
        };
        cfg.save_guardian_config(&policy).unwrap();
        let audit = AuditStore::new(cfg.history_db_path());
        let entry = stage_expired(tmp.path(), &audit);
        let staged = Path::new(&entry.trash_path).join("old.bin");
        let full_at = "2000-01-01T00:00:00Z";
        audit.set_meta("guardian_last_full_scan_at", full_at).unwrap();
        assert_eq!(audit.history_target_summary(0).total_targets, 0);
        let mut runner = InAppGuardian::new(cfg.clone(), RulesConfig::builtin(), policy);
        let mut schedule = GuardianSchedule::new(&cfg);
        let mut opts = GuardianRunOptions {
            mode: GuardianScanMode::HistoryOnly,
            dry_run: preview,
            ..Default::default()
        };
        let sample = |g: &InAppGuardian| if low { critical(g) } else { Vec::new() };
        let start = Instant::now();
        let due = start + Duration::from_secs(if low { 1 } else { 15 * 60 });
        let reason = if low { "low_watermark" } else { "scheduled" };
        assert!(runner.background_tick(&mut schedule, &opts, start, sample).run_record.is_none());
        if preview {
            let dry = runner.background_tick(&mut schedule, &opts, due, sample).run_record.unwrap();
            assert!(dry.dry_run && dry.full_scan_skipped);
            assert_eq!(dry.trigger_reason, reason);
            assert_eq!(dry.history_targets_probed, 0);
            let report = audit.get_diff_report(dry.operation_id.as_deref().unwrap()).unwrap();
            assert_eq!(report.items.len(), 1);
            assert_eq!(report.items[0].strategy, "purge_expired_trash");
            assert_eq!(report.items[0].affected_paths[0].path, entry.trash_path);
            assert_eq!(report.estimated_reclaim_bytes, entry.disk_bytes);
            assert_eq!(report.total_saved_disk_bytes, 0);
            assert_eq!(audit.total_guardian_freed_bytes(), 0);
            assert_eq!(audit.get_trash_entry(&entry.id).unwrap().status, "staged");
            assert_eq!(fs::read(&staged).unwrap(), [5u8; 8192]);
            assert_eq!(audit.history_target_summary(0).total_targets, 0);
            assert_eq!(audit.get_meta("guardian_last_low_trigger_at"), None);
            assert_eq!(audit.get_meta("guardian_last_full_scan_at").as_deref(), Some(full_at));
            assert!(runner.background_tick(&mut schedule, &opts, due, sample).run_record.is_none());
            opts.dry_run = false;
        }
        let real = runner.background_tick(&mut schedule, &opts, due, sample).run_record.unwrap();
        assert!(!real.dry_run && real.full_scan_skipped);
        assert_eq!(real.trigger_reason, reason);
        assert_eq!(real.history_targets_probed, 0);
        let report = audit.get_diff_report(real.operation_id.as_deref().unwrap()).unwrap();
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].affected_paths[0].path, entry.trash_path);
        assert_eq!(audit.get_trash_entry(&entry.id).unwrap().status, "purged");
        assert!(!staged.exists());
        assert_eq!(audit.history_target_summary(0).total_targets, 0);
        assert_eq!(audit.get_meta("guardian_last_low_trigger_at").is_some(), low);
        assert_eq!(audit.get_meta("guardian_last_full_scan_at").as_deref(), Some(full_at));
        assert_eq!(audit.total_guardian_freed_bytes(), real.expired_trash_purged_bytes);
        assert!(runner.background_tick(&mut schedule, &opts, due, sample).run_record.is_none());
        (real.expired_trash_purged_bytes, report.items[0].strategy.clone())
    };

    for low in [false, true] {
        assert_eq!(run(low, false), run(low, true));
    }
}

#[test]
fn guardian_dry_run_tick_keeps_l0_expired_trash_and_history_until_authorized() {
    let (tmp, cfg) = isolated();
    let logs = tmp.path().join("logs");
    fs::create_dir(&logs).unwrap();
    let target = logs.join("cache.log");
    fs::write(&target, [7u8; 32768]).unwrap();
    let mut rules = RulesConfig::builtin();
    rules.custom_rules.push(CustomRuleSpec {
        id: "isolated_logs".into(), name: "test".into(), enabled: true,
        root_dir: logs.to_string_lossy().into_owned(),
        globs: vec!["*.log".into()], min_age_hours: 0,
        keep_latest_n: None, hash_dirs_only: false, keep_file_globs: Vec::new(),
        restore_cost: "L0".into(), action: "fast_purge".into(), lock_hints: Vec::new(),
        description: String::new(), created_by: None, updated_at: None,
    });
    cfg.save_rules(&rules).unwrap();
    let audit = AuditStore::new(cfg.history_db_path());
    let guard = SafetyGuard::capture(&rules, false);
    let node = scan_custom_rule(&rules.custom_rules[0], now_unix_secs(), &rules, &guard).unwrap();
    let seed = history_upsert_from_node(&node, node.recommended_action, &rules, 0).unwrap();
    audit.record_scan_hotspot_target(&seed).unwrap();

    let entry = stage_expired(tmp.path(), &audit);

    let prior = serde_json::to_value(audit.list_all_history_targets(100)).unwrap();
    let mut runner = InAppGuardian::new(cfg.clone(), rules, GuardianConfig::default());
    let mut schedule = GuardianSchedule::new(&cfg);
    let mut opts = GuardianRunOptions {
        dry_run: true, mode: GuardianScanMode::HistoryOnly,
        rings: vec![RingKind::PatternAndCaches], preferred_drives: vec!["T:".into()],
    };
    let t = Instant::now();
    assert!(runner.background_tick(&mut schedule, &opts, t, critical).run_record.is_none());
    let once = runner.run_request("manual", &opts);
    let low = runner.background_tick(&mut schedule, &opts, t + Duration::from_secs(1), critical)
        .run_record.unwrap();
    assert_eq!(low.trigger_reason, "low_watermark");
    assert_eq!(runner.run_once("manual", false).scan_mode, "monitor_only");
    assert!(audit.get_trash_entry(&entry.id).unwrap().status == "staged" && target.is_file());

    // 在演练进程运行中打开清理授权，且配置要求全量扫描，命令行演练及 history_only 仍优先。
    let live = GuardianConfig { auto_purge_l0: true, history_first: false, ..Default::default() };
    cfg.save_guardian_config(&live).unwrap();
    let sched = runner.background_tick(&mut schedule, &opts, t + Duration::from_secs(7 * 3600), |_| vec![])
        .run_record.unwrap();
    assert_eq!(sched.trigger_reason, "scheduled");
    for run in [once, low, sched] {
        assert!(run.dry_run && run.full_scan_skipped);
        assert_eq!(run.scan_mode, "history_only");
        assert_eq!(run.history_targets_probed, 1);
        assert_eq!(run.l0_freed_bytes + run.expired_trash_purged_bytes, 0);
        let rep = audit.get_diff_report(run.operation_id.as_deref().unwrap()).unwrap();
        assert!(rep.dry_run);
        assert_eq!(rep.total_saved_disk_bytes, 0);
        assert!(rep.estimated_reclaim_bytes > 0);
        assert!(rep.items.iter().any(|i| i.tool_id == "isolated_logs"));
        assert!(rep.items.iter().any(|i| i.strategy == "purge_expired_trash"));
    }
    assert_eq!(fs::read(&target).unwrap(), [7u8; 32768]);
    assert_eq!(audit.get_trash_entry(&entry.id).unwrap().status, "staged");
    assert_eq!(audit.total_guardian_freed_bytes(), 0);
    assert_eq!(serde_json::to_value(audit.list_all_history_targets(100)).unwrap(), prior);
    assert_eq!(audit.get_meta("guardian_last_low_trigger_at"), None);
    assert_eq!(audit.get_meta("guardian_last_full_scan_at"), None);

    opts.dry_run = false;
    let real = runner.background_tick(&mut schedule, &opts, t + Duration::from_secs(8 * 3600), critical)
        .run_record.unwrap();
    assert!(!real.dry_run && real.full_scan_skipped);
    assert_eq!(real.l0_purged_items, 1);
    assert!(!target.exists());
    assert_eq!(audit.get_trash_entry(&entry.id).unwrap().status, "purged");
    assert!(audit.get_meta("guardian_last_low_trigger_at").is_some());
}

#[test]
fn guardian_dry_run_preserves_git_worktree_metadata() {
    let (tmp, cfg) = isolated();
    let repo = tmp.path().join("repo");
    let child = tmp.path().join("child");
    fs::create_dir(&repo).unwrap();
    let git = |args: &[&str]| run_git_silent(&repo, args).expect("required local git operation");
    git(&["init", "-b", "main"]);
    git(&["-c", "user.name=test", "-c", "user.email=t@example.invalid", "commit", "--allow-empty", "-m", "seed"]);
    git(&["worktree", "add", "--detach", child.to_str().unwrap()]);
    fs::rename(&child, tmp.path().join("offline")).unwrap();
    let meta = repo.join(".git/worktrees/child/gitdir");
    let original = fs::read(&meta).unwrap();
    let rules = RulesConfig::builtin();
    let guard = SafetyGuard::capture(&rules, false);
    let nodes = scan_git_worktrees(&[repo], false, &rules, &guard, now_unix_secs());
    let candidate = nodes.into_iter().find(|n| n.recommended_action == GovernanceAction::GitWorktreePrune).unwrap();
    let runner = InAppGuardian::new(cfg.clone(), rules, GuardianConfig::default());
    let run = runner.run_once_on_nodes(&[candidate], "scheduled", true);
    let audit = AuditStore::new(cfg.history_db_path());
    let rep = audit.get_diff_report(run.operation_id.as_deref().unwrap()).unwrap();
    assert!(rep.items.iter().any(|i| i.strategy == GovernanceAction::GitWorktreePrune.as_str()));
    assert_eq!(fs::read(meta).unwrap(), original);
}
