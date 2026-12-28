use super::isolated;
use diskwarden::domains::agent_sprawl::sandbox_caches::discover_sandbox_build_caches;
use diskwarden::domains::pattern_and_caches::{scan_custom_rule, scan_single_retain_target};
use diskwarden::foundation::{
    audit_store::AuditStore,
    guard::SafetyGuard,
    guardian::{GuardianRunOptions, GuardianScanMode, InAppGuardian},
    history_index::{history_upsert_from_node, probe_history_targets},
    rule_manager::{upsert_rule, RuleUpsertInput},
    scanner::now_unix_secs,
    types::{CustomRuleSpec, GovernanceAction, GuardianConfig, RestoreCostTier, RetainRuleSpec, RulesConfig},
};
use diskwarden::foundation::platform_fs::{create_directory_junction, remove_directory_junction};
use diskwarden::models::{DiffItem, DiffReport};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

fn old_file(path: &Path, size: usize, hours: u64) {
    fs::write(path, vec![5u8; size]).unwrap();
    fs::OpenOptions::new().write(true).open(path).unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(hours * 3600)).unwrap();
}

fn logs(root: &Path, id: &str, action: &str) -> CustomRuleSpec {
    fs::create_dir_all(root).unwrap();
    old_file(&root.join("cache.log"), 8192, 4);
    old_file(&root.join("keep.log"), 8192, 2);
    old_file(&root.join("report.md"), 8192, 6);
    serde_json::from_value(json!({
        "id": id, "name": id, "root_dir": root, "globs": ["*.log"],
        "min_age_hours": 1, "restore_cost": "L0", "action": action
    })).unwrap()
}

fn authorized() -> GuardianConfig {
    GuardianConfig { auto_purge_l0: true, ..Default::default() }
}

fn history(dry_run: bool) -> GuardianRunOptions {
    GuardianRunOptions { dry_run, mode: GuardianScanMode::HistoryOnly, ..Default::default() }
}

#[test]
fn guardian_dry_run_before_history_upgrade_matches_first_live_request() {
    let (tmp, cfg) = isolated();
    let root = tmp.path().join("logs");
    let mut rules = RulesConfig::builtin();
    rules.custom_rules.push(logs(&root, "old_logs", "fast_purge"));
    cfg.save_rules(&rules).unwrap();
    let audit = AuditStore::new(cfg.history_db_path());
    audit.save_diff_report(&DiffReport {
        operation_id: "old".into(),
        created_at: "2023-01-01T00:00:00Z".into(),
        items: vec![DiffItem {
            path: root.display().to_string(), tool_id: "old_logs".into(),
            strategy: "fast_purge".into(), status: "success".into(),
            before_disk_bytes: 8192, saved_disk_bytes: 8192, ..Default::default()
        }],
        ..Default::default()
    }).unwrap();
    let runner = InAppGuardian::new(cfg, rules, authorized());
    let dry = runner.run_request("manual", &history(true));
    assert!(audit.list_all_history_targets(10).is_empty());
    assert!(audit.get_meta("history_backfilled_v2").is_none());
    assert!(root.join("cache.log").exists());
    assert_eq!(audit.total_guardian_freed_bytes(), 0);
    let live = runner.run_request("manual", &history(false));
    assert_eq!(live.history_targets_probed, 1);
    assert!(!root.join("cache.log").exists());
    assert_eq!(dry.history_targets_probed, live.history_targets_probed);
    let paths = |id: &str| {
        let report = audit.get_diff_report(id).unwrap();
        let mut paths: Vec<_> = report.items.iter().flat_map(|i| &i.affected_paths)
            .map(|p| p.path.clone()).collect();
        paths.sort();
        paths
    };
    assert_eq!(paths(dry.operation_id.as_deref().unwrap()), paths(live.operation_id.as_deref().unwrap()));
}

#[test]
fn guardian_dry_run_prefers_requested_drive_before_spending_item_budget() {
    let (tmp, cfg) = isolated();
    let audit = AuditStore::new(cfg.history_db_path());
    let mut rules = RulesConfig::builtin();
    let guard = SafetyGuard::capture(&rules, false);
    // Synthetic drive labels avoid touching another real volume.
    for (id, drive, size) in [("large", "X:", 131072), ("preferred", "Y:", 8192)] {
        let root = tmp.path().join(id);
        let spec = logs(&root, id, "fast_purge");
        old_file(&root.join("cache.log"), size, 4);
        let node = scan_custom_rule(&spec, now_unix_secs(), &rules, &guard).unwrap();
        let mut hot = history_upsert_from_node(&node, node.recommended_action, &rules, 0).unwrap();
        hot.drive = drive.into();
        audit.record_scan_hotspot_target(&hot).unwrap();
        rules.custom_rules.push(spec);
    }
    cfg.save_rules(&rules).unwrap();
    let runner = InAppGuardian::new(cfg, rules, GuardianConfig {
        max_auto_items_per_run: 1, ..authorized()
    });
    for dry in [true, false] {
        let opts = GuardianRunOptions { preferred_drives: vec!["Y:".into()], ..history(dry) };
        let run = runner.run_request("manual", &opts);
        let report = audit.get_diff_report(run.operation_id.as_deref().unwrap()).unwrap();
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].tool_id, "preferred");
        assert_eq!(tmp.path().join("preferred/cache.log").exists(), dry);
        assert!(tmp.path().join("large/cache.log").exists());
    }
}

#[test]
fn guardian_policy_never_promotes_manual_or_staging_to_fast_purge() {
    let (tmp, cfg) = isolated();
    let mut rules = RulesConfig::builtin();
    let mut nodes = Vec::new();
    let guard = SafetyGuard::capture(&rules, false);
    for action in ["manual_only", "same_volume_trash", "unknown_action"] {
        let spec = logs(&tmp.path().join(action), action, action);
        nodes.push(scan_custom_rule(&spec, now_unix_secs(), &rules, &guard).unwrap());
        rules.custom_rules.push(spec);
    }
    cfg.save_rules(&rules).unwrap();
    let audit = AuditStore::new(cfg.history_db_path());
    let runner = InAppGuardian::new(cfg, rules, authorized());
    let run = runner.run_once_on_nodes(&nodes, "manual", false);
    assert_eq!(run.l0_purged_items, 0);
    assert_eq!(audit.count_pending_trash().0, 0);
    for node in nodes {
        assert!(Path::new(&node.path).join("cache.log").is_file());
    }
}

#[test]
fn guardian_policy_custom_keep_globs_survive_preview_and_live_cleanup() {
    let (tmp, cfg) = isolated();
    let root = tmp.path().join("logs");
    let mut spec = logs(&root, "keep_logs", "fast_purge");
    spec.keep_file_globs.push("keep.log".into());
    let mut rules = RulesConfig::builtin();
    rules.custom_rules.push(spec.clone());
    cfg.save_rules(&rules).unwrap();
    let guard = SafetyGuard::capture(&rules, false);
    let node = scan_custom_rule(&spec, now_unix_secs(), &rules, &guard).unwrap();
    let audit = AuditStore::new(cfg.history_db_path());
    let runner = InAppGuardian::new(cfg, rules, authorized());
    let dry = runner.run_once_on_nodes(std::slice::from_ref(&node), "manual", true);
    let report = audit.get_diff_report(dry.operation_id.as_deref().unwrap()).unwrap();
    let live = runner.run_once_on_nodes(&[node], "manual", false);
    assert_eq!(live.l0_purged_items, 1);
    assert!(!root.join("cache.log").exists());
    assert_eq!(fs::read(root.join("keep.log")).unwrap(), [5u8; 8192]);
    assert!(root.join("report.md").is_file());
    assert!(!report.items.iter().flat_map(|i| &i.affected_paths)
        .any(|p| p.outcome == "dry_run" && p.path.ends_with("keep.log")));
}

#[test]
fn guardian_policy_legacy_member_batch_cannot_trim_parent_directory() {
    let (tmp, cfg) = isolated();
    let root = tmp.path().join("logs");
    let mut rules = RulesConfig::builtin();
    let spec = logs(&root, "bad_trim", "retain_latest_n");
    rules.custom_rules.push(spec.clone());
    let guard = SafetyGuard::capture(&rules, false);
    let node = scan_custom_rule(&spec, now_unix_secs(), &rules, &guard).unwrap();
    let audit = AuditStore::new(cfg.history_db_path());
    let runner = InAppGuardian::new(cfg, rules, authorized());
    let dry = runner.run_once_on_nodes(&[node], "manual", true);
    let report = audit.get_diff_report(dry.operation_id.as_deref().unwrap()).unwrap();
    assert!(!report.items.iter().flat_map(|i| &i.affected_paths).any(|p| p.path.ends_with("report.md")));
    assert!(report.items.is_empty());
}

#[test]
fn guardian_policy_refuses_inconsistent_new_rule_actions() {
    let (tmp, cfg) = isolated();
    for (category, action) in [
        ("custom", "manual_only"), ("custom", "same_volume_trash"),
        ("custom", "retain_latest_n"), ("temp", "retain_latest_n"),
    ] {
        let input: RuleUpsertInput = serde_json::from_value(json!({
            "category":category, "action":action, "name":"test", "globs":["cache-*.log"],
            "root_dir":tmp.path().join("logs"), "restore_cost":"L0", "min_age_hours":1
        })).unwrap();
        assert!(upsert_rule(&cfg, &input, "test", false).is_err(), "{category} {action}");
        assert!(!cfg.rules_path().exists());
    }
    for extra in [
        json!({"category":"retain", "action":"manual_only", "target_rel_suffix":"build"}),
        json!({"category":"retain", "globs":["*.log"], "target_rel_suffix":"build"}),
        json!({"category":"workspace_artifact", "rel_path":"build", "keep_latest_n":1}),
        json!({"category":"temp", "globs":["cache-*.log"], "hash_dirs_only":true}),
    ] {
        let mut value = extra;
        value["name"] = json!("test");
        let input: RuleUpsertInput = serde_json::from_value(value).unwrap();
        assert!(upsert_rule(&cfg, &input, "test", false).is_err(), "{input:?}");
        assert!(!cfg.rules_path().exists());
    }
}

#[test]
fn guardian_policy_hash_only_custom_batches_exclude_non_hash_directories_and_files() {
    let (tmp, _cfg) = isolated();
    let root = tmp.path().join("logs");
    let mut spec = logs(&root, "hash_runs", "fast_purge");
    spec.globs = vec!["*".into()];
    spec.restore_cost = "L2".into();
    spec.min_age_hours = 0;
    spec.hash_dirs_only = true;
    let hash = root.join("a".repeat(32));
    fs::create_dir(&hash).unwrap();
    old_file(&hash.join("run.log"), 8192, 2);
    old_file(&root.join("b".repeat(32)), 8192, 2);
    fs::create_dir(root.join("unrelated")).unwrap();
    let rules = RulesConfig::builtin();
    let guard = SafetyGuard::capture(&rules, false);
    let node = scan_custom_rule(&spec, now_unix_secs(), &rules, &guard).unwrap();
    assert_eq!(node.member_paths, [hash.display().to_string()]);
}

#[test]
fn guardian_policy_deleted_retention_rule_does_not_return_via_history() {
    let (tmp, cfg) = isolated();
    let audit = AuditStore::new(cfg.history_db_path());
    let root = tmp.path().join("output");
    fs::create_dir(&root).unwrap();
    old_file(&root.join("older.bin"), 8192, 6);
    old_file(&root.join("newer.bin"), 8192, 3);
    let mut rules = RulesConfig::builtin();
    let spec: RetainRuleSpec = serde_json::from_value(json!({
        "id":"old_retention", "name":"old", "target_rel_suffix":"output",
        "min_age_hours":1, "keep_latest_n":1, "restore_cost":"L0"
    })).unwrap();
    rules.retain_rules.push(spec.clone());
    let guard = SafetyGuard::capture(&rules, false);
    let node = scan_single_retain_target(&root, tmp.path(), &spec, now_unix_secs(), &rules, &guard).unwrap();
    let hot = history_upsert_from_node(&node, node.recommended_action, &rules, 0).unwrap();
    audit.record_scan_hotspot_target(&hot).unwrap();
    rules.retain_rules.pop();
    cfg.save_rules(&rules).unwrap();
    let runner = InAppGuardian::new(cfg, rules, authorized());
    let live = runner.run_request("manual", &history(false));
    assert_eq!(live.history_targets_probed, 1);
    assert_eq!(live.l0_purged_items, 0);
    assert!(root.join("older.bin").is_file());
}

#[test]
fn guardian_policy_sandbox_preserves_kondo_action_and_manual_tier() {
    let (tmp, _cfg) = isolated();
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(sandbox.join("artifact")).unwrap();
    old_file(&sandbox.join("build.marker"), 1024, 4);
    old_file(&sandbox.join("artifact/object.bin"), 131072, 4);
    let mut rules = RulesConfig::builtin();
    rules.workspace_artifact_rules.push(serde_json::from_value(json!({
        "id":"legacy_kondo", "name":"legacy", "kind":"kondo_build_dir",
        "rel_path":"artifact", "marker_files":["build.marker"], "min_age_hours":1,
        "restore_cost":"L0", "action":"same_volume_trash"
    })).unwrap());
    let guard = SafetyGuard::capture(&rules, false);
    let nodes = discover_sandbox_build_caches(
        &sandbox, "sandbox", false, &rules, &guard, now_unix_secs(), 1,
    );
    let node = nodes.iter().find(|n| n.provider_id == "legacy_kondo").unwrap();
    assert_eq!(node.recommended_action, GovernanceAction::SameVolumeTrash);
    assert_eq!(node.effective_tier, RestoreCostTier::L2);
    assert!(!node.available_actions.contains(&GovernanceAction::FastPurge));
}

#[test]
fn guardian_policy_old_sandbox_target_requires_live_rule_and_markers() {
    let (tmp, cfg) = isolated();
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(&sandbox).unwrap();
    old_file(&sandbox.join("build.marker"), 1024, 4);
    old_file(&sandbox.join("artifact"), 131072, 4);
    let mut rules = RulesConfig::builtin();
    rules.workspace_artifact_rules.push(serde_json::from_value(json!({
        "id":"sandbox_logs", "name":"sandbox", "kind":"rel_path",
        "rel_path":"artifact", "marker_files":["build.marker"], "min_age_hours":1,
        "restore_cost":"L0", "action":"fast_purge"
    })).unwrap());
    let guard = SafetyGuard::capture(&rules, false);
    let nodes = discover_sandbox_build_caches(
        &sandbox, "sandbox", false, &rules, &guard, now_unix_secs(), 1,
    );
    let node = nodes.iter().find(|n| n.provider_id == "sandbox_logs").unwrap();
    let mut hot = history_upsert_from_node(node, node.recommended_action, &rules, 0).unwrap();
    let new_kind = hot.target_kind.clone();
    hot.target_kind = "exact_dir".into(); // 升级前的沙盒构建缓存只记住了绝对路径
    let audit = AuditStore::new(cfg.history_db_path());
    audit.record_scan_hotspot_target(&hot).unwrap();
    let old = audit.list_all_history_targets(10);
    let hits = |rules: &RulesConfig| probe_history_targets(&old, rules, &guard, None).nodes.len();
    assert_eq!(hits(&rules), 1);
    fs::remove_file(sandbox.join("build.marker")).unwrap();
    assert_eq!(hits(&rules), 0);
    old_file(&sandbox.join("build.marker"), 1024, 4);
    rules.workspace_artifact_rules.pop();
    assert_eq!(hits(&rules), 0);
    assert_eq!(new_kind, "workspace_artifact_dir");
    assert!(sandbox.join("artifact").is_file());
}

#[test]
fn guardian_policy_sandbox_rejects_reparse_ancestor_but_keeps_plain_target() {
    let (tmp, _cfg) = isolated();
    let sandbox = tmp.path().join("sandbox");
    let outside = tmp.path().join("outside");
    let linked = sandbox.join("linked");
    let plain = sandbox.join("plain/cache");
    fs::create_dir_all(&plain).unwrap();
    old_file(&plain.join("old.bin"), 8192, 4);
    fs::create_dir_all(outside.join("cache")).unwrap();
    old_file(&outside.join("cache/secret.bin"), 8192, 4);
    create_directory_junction(&linked, &outside).unwrap();

    let mut rules = RulesConfig::builtin();
    rules.retain_rules.extend([
        serde_json::from_value(json!({
            "id":"linked_cache", "name":"linked cache",
            "target_rel_suffix":"linked/cache", "min_age_hours":1,
            "keep_latest_n":1, "restore_cost":"L2", "action":"same_volume_trash"
        })).unwrap(),
        serde_json::from_value(json!({
            "id":"plain_cache", "name":"plain cache",
            "target_rel_suffix":"cache", "min_age_hours":1,
            "keep_latest_n":1, "restore_cost":"L2", "action":"same_volume_trash"
        })).unwrap(),
    ]);
    let guard = SafetyGuard::capture(&rules, false);
    let nodes = discover_sandbox_build_caches(
        &sandbox, "sandbox", false, &rules, &guard, now_unix_secs(), 1,
    );

    assert!(nodes.iter().any(|n| n.provider_id == "plain_cache"));
    assert!(!nodes.iter().any(|n| {
        n.provider_id == "linked_cache"
            || n.path.to_ascii_lowercase().contains("\\linked\\")
            || n.path.to_ascii_lowercase().contains("/linked/")
    }));
    remove_directory_junction(&linked).unwrap();
}

#[test]
fn guardian_policy_keep_globs_use_the_rule_root_during_validation_and_preview() {
    let (tmp, cfg) = isolated();
    let root = tmp.path().join("archives");
    let dist = root.join("dist");
    fs::create_dir_all(&dist).unwrap();
    old_file(&dist.join("keep.ZIP"), 16384, 5);
    old_file(&dist.join("old.log"), 8192, 4);
    for category in ["custom", "retain"] {
        let mut input: RuleUpsertInput = serde_json::from_value(json!({
            "category":category, "name":"archives", "id":format!("test_{category}"),
            "root_dir":root, "target_rel_suffix":"archives",
            "restore_cost":"L2", "min_age_hours":0
        })).unwrap();
        if category == "custom" {
            input.globs = vec!["dist".into()];
        }
        for invalid in ["../outside", r"X:\outside", "/", "dist/[bad"] {
            input.keep_file_globs = vec![invalid.into()];
            assert!(upsert_rule(&cfg, &input, "test", false).is_err(), "{invalid}");
        }
        input.keep_file_globs = vec![r"dist\*.zip".into()];
        // 仅自定义目录做预览。工程裁剪规则只校验保存，避免发现本机工作区。
        let saved = upsert_rule(&cfg, &input, "test", category == "custom").unwrap();
        assert!(saved.saved);
        if category == "custom" {
            let preview = saved.preview.unwrap();
            assert_eq!(preview.matched_items, 1);
            assert_eq!(preview.reclaimable_bytes, 8192);
        }
        assert!(dist.join("old.log").exists());
        assert!(dist.join("keep.ZIP").exists());
    }
}
