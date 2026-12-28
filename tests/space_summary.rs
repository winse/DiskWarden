mod common;
use diskwarden::domains::{model_hub::ModelHubDomain, recompute_report_summaries, CleanupDomainProvider};
use diskwarden::foundation::{
    audit_store::AuditStore,
    discovery::{DiscoveredEnvironment, ModelHubLocation},
    executor::{CleanupExecutor, GovernanceExecRequest},
    guard::{
        docker_mount::DockerMountSnapshot, process_lock::ProcessSnapshot,
        ref_and_lease::CrossRefIndex, SafetyGuard,
    },
    history_index::{
        apply_diff_report_to_cached_report, build_target_key, history_upsert_from_node,
        merge_history_probe_into_report, probe_history_targets, CleanupHistoryUpsert,
    },
    scanner::scan_tree_aggregate,
    types::{FullGovernanceReport, GovernanceAction, GovernanceNode, RestoreCostTier, RingKind, RulesConfig, TempRuleSpec},
};
use diskwarden::gui::tab_rings::summarize_report_for_drive;
use diskwarden::models::{DiffItem, DiffReport};
use serde_json::json;
use std::{collections::HashMap, fs, path::Path};

fn guard() -> SafetyGuard {
    SafetyGuard::for_testing(ProcessSnapshot::from_records(Vec::new()), DockerMountSnapshot::default(),
        &[], CrossRefIndex::default())
}

fn scan(base: &Path, kind: &str) -> FullGovernanceReport {
    let domain = ModelHubDomain {
        hubs_override: Some(vec![ModelHubLocation {
            id: kind.into(), kind: kind.into(), name: kind.into(),
            path: base.join("hub"), description: String::new(),
        }]),
        dedup_min_bytes: 1024,
        min_partial_age_hours: 0,
    };
    let cfg = common::test_config(base);
    let nodes = domain.scan(&cfg, &RulesConfig::builtin(), &DiscoveredEnvironment::default(), &guard());
    let mut report = FullGovernanceReport { nodes, ..Default::default() };
    recompute_report_summaries(&mut report);
    report
}

fn hf_fixture(base: &Path) -> std::path::PathBuf {
    let root = base.join("hub").join("models--org--demo");
    for d in ["refs", "snapshots/rev_old", "snapshots/rev_new", "blobs"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    fs::write(root.join("refs/main"), "rev_new\n").unwrap();
    fs::write(root.join("snapshots/rev_old/m.bin"), vec![1; 8192]).unwrap();
    fs::write(root.join("snapshots/rev_new/m.bin"), vec![2; 8192]).unwrap();
    let partial = root.join("blobs/aaa.incomplete");
    fs::write(&partial, vec![3; 8192]).unwrap();
    partial
}

#[test]
fn model_space_summary_and_history_consistency() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let partial = hf_fixture(base);
    let report = scan(base, "huggingface");
    let expected = scan_tree_aggregate(&base.join("hub")).disk_bytes;
    assert_eq!(report.total_disk_bytes, expected);
    assert_eq!(report.total_reclaimable_bytes, 2 * 8192);
    assert_eq!(report.total_l3_protected_bytes, expected - 2 * 8192);
    let n = report.nodes.iter().find(|n| n.id.starts_with("r4:hf:incomplete:")).unwrap();
    let rules = RulesConfig::builtin();
    let audit = AuditStore::new(base.join("audit.db"));
    let target = history_upsert_from_node(n, GovernanceAction::FastPurge, &rules, 0).unwrap();
    audit.record_scan_hotspot_target(&target).unwrap();
    let hot = audit.list_all_history_targets(10);
    let probe = probe_history_targets(&hot, &rules, &guard(), None);
    let merged = merge_history_probe_into_report(&report, &probe, &hot, vec![]);
    assert_eq!(merged.total_disk_bytes, expected);
    assert_eq!(merged.nodes.len(), 3);
    assert!(merged.nodes.iter().any(|n| n.id.contains("old_snapshots")));

    // An unreadable hub is not proof that the previous members vanished.
    fs::rename(base.join("hub"), base.join("aside")).unwrap();
    fs::write(base.join("hub"), "blocked").unwrap();
    let failed = probe_history_targets(&hot, &rules, &guard(), None);
    let preserved = merge_history_probe_into_report(&report, &failed, &hot, vec![]);
    assert_eq!(preserved.nodes.len(), 3);
    fs::remove_file(base.join("hub")).unwrap();
    fs::rename(base.join("aside"), base.join("hub")).unwrap();

    fs::rename(&partial, base.join("staged")).unwrap();
    let after = scan(base, "huggingface");
    let empty = probe_history_targets(&hot, &rules, &guard(), None);
    let refreshed = merge_history_probe_into_report(&report, &empty, &hot, vec![]);
    assert_eq!(refreshed.total_disk_bytes, after.total_disk_bytes);
    assert_eq!(refreshed.nodes.len(), 2);
    for id in [Some(n.id.clone()), None] {
        let diff = DiffReport {
            items: vec![DiffItem {
                node_id: id, tool_id: n.provider_id.clone(), path: n.path.clone(),
                strategy: "same_volume_trash".into(), status: "success".into(),
                before_disk_bytes: n.disk_bytes, before_logical_bytes: n.logical_bytes,
                saved_disk_bytes: 0, ..Default::default()
            }],
            ..Default::default()
        };
        let mut patched = report.clone();
        apply_diff_report_to_cached_report(&mut patched, &diff, vec![]);
        assert_eq!(patched.total_disk_bytes, after.total_disk_bytes);
        assert_eq!(patched.total_reclaimable_bytes, after.total_reclaimable_bytes);
        assert_eq!(patched.nodes.len(), 2);
        assert!(patched.nodes.iter().any(|n| n.id.contains("old_snapshots")));
    }
}

#[test]
fn history_probe_keeps_same_temp_rule_on_two_roots() {
    let tmp = tempfile::tempdir().unwrap();
    let a = tmp.path().join("temp-a");
    let b = tmp.path().join("temp-b");
    fs::create_dir_all(&a).unwrap();
    fs::create_dir_all(&b).unwrap();
    fs::write(a.join("old.log"), vec![1; 8192]).unwrap();
    fs::write(b.join("old.log"), vec![2; 8192]).unwrap();

    let mut rules = RulesConfig::default();
    rules.temp_rules.push(TempRuleSpec {
        id: "same_temp_rule".into(),
        name: "same temp rule".into(),
        enabled: true,
        globs: vec!["old.log".into()],
        min_age_hours: 0,
        keep_latest_n: None,
        restore_cost: "L0".into(),
        action: "fast_purge".into(),
        lock_hints: Vec::new(),
        description: String::new(),
        created_by: None,
        updated_at: None,
    });
    let make = |path: &Path| CleanupHistoryUpsert {
        target_key: build_target_key("temp_rule", "same_temp_rule", &path.to_string_lossy()),
        target_kind: "temp_rule".into(),
        ring: RingKind::PatternAndCaches.code().into(),
        provider_id: "same_temp_rule".into(),
        name: "same temp rule".into(),
        path: path.to_string_lossy().into(),
        drive: "C:".into(),
        tier: "L0".into(),
        action: "fast_purge".into(),
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 0,
        keep_file_globs: Vec::new(),
        retain_entry_globs: Vec::new(),
        metadata: HashMap::new(),
        freed_bytes: 0,
        seen_bytes: 8192,
        observed_at: None,
    };
    let audit = AuditStore::new(tmp.path().join("history.db"));
    audit.record_scan_hotspot_target(&make(&a)).unwrap();
    audit.record_scan_hotspot_target(&make(&b)).unwrap();
    let targets = audit.list_all_history_targets(10);
    let probe = probe_history_targets(&targets, &rules, &guard(), Some(&audit));
    assert_eq!(probe.hit_count, 2);
    assert_eq!(probe.nodes.len(), 2);
    assert_ne!(probe.nodes[0].id, probe.nodes[1].id);
    assert!(probe.nodes.iter().all(|n| n.id.contains("same_temp_rule:")));
}

#[test]
fn model_space_summary_link_and_snapshot_overlap() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let _partial = hf_fixture(base);
    let snapshots = base.join("hub/models--org--demo/snapshots");
    let old = snapshots.join("rev_old/m.bin");
    let new = snapshots.join("rev_new/m.bin");
    fs::copy(&new, &old).unwrap();
    let overlap = scan(base, "huggingface");
    assert!(overlap.nodes.iter().any(|n| n.provider_id == "model_dedup"));
    assert_eq!(overlap.total_disk_bytes, scan_tree_aggregate(&base.join("hub")).disk_bytes);
    assert_eq!(overlap.total_reclaimable_bytes, 2 * 8192);
    fs::remove_file(&old).unwrap();
    fs::hard_link(&new, &old).unwrap();
    let linked = scan(base, "huggingface");
    assert_eq!(linked.total_disk_bytes, overlap.total_disk_bytes - 8192);
    assert_eq!(linked.total_reclaimable_bytes, 8192);
    assert_eq!(linked.total_l2_reclaimable_bytes, 0);
}

fn node(id: &str, ring: RingKind, path: &str, disk: u64, reclaim: u64) -> GovernanceNode {
    serde_json::from_value(json!({
        "id":id, "name":id, "ring":ring, "provider_id":"test", "path":path,
        "disk_bytes":disk, "logical_bytes":disk, "reclaimable_bytes":reclaim,
        "initial_tier":RestoreCostTier::L2, "effective_tier":RestoreCostTier::L2,
        "recommended_action":GovernanceAction::SameVolumeTrash,
    })).unwrap()
}

#[test]
fn model_space_summary_per_drive_and_shared_cache() {
    let gib = 1 << 30;
    let mut dup = node("r4:dedup:crossvol:abc", RingKind::ModelHub, r"C:\models\m.bin", 16*gib, 8*gib);
    dup.provider_id = "model_dedup".into();
    dup.member_paths = vec![r"D:\models\m.bin".into()];
    let mut sandbox = node("sandbox", RingKind::AgentSprawl, r"H:\exp", 12*gib, 4*gib);
    let cache = node("cache", RingKind::PatternAndCaches, r"H:\exp\target", 4*gib, 4*gib);
    sandbox.children.push(cache.clone());
    let mut nodes = vec![dup, sandbox, cache];
    for _ in 0..2 {
        nodes.reverse();
        let mut report = FullGovernanceReport { nodes: nodes.clone(), ..Default::default() };
        recompute_report_summaries(&mut report);
        assert_eq!(report.nodes.len(), 2);
        assert_eq!(report.total_disk_bytes, 28*gib);
        assert_eq!(report.total_reclaimable_bytes, 12*gib);
        for (drive, rec) in [("C:", 0), ("D:", 8*gib)] {
            let part = summarize_report_for_drive(&report, Some(drive));
            assert_eq!(part.total_disk_bytes, 8*gib);
            assert_eq!(part.total_reclaimable_bytes, rec);
        }
    }
}

#[test]
fn history_consistency_v1_over_1000_and_transaction_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("audit.db");
    let audit = AuditStore::new(db.clone());
    let rules = RulesConfig::builtin();
    let mut con = rusqlite::Connection::open(&db).unwrap();
    let tx = con.transaction().unwrap();
    for i in 0..1002 {
        let mut raw = serde_json::to_value(DiffReport {
            operation_id: format!("legacy-{i:04}"),
            created_at: "2026-01-01T00:00:00Z".into(),
            dry_run: i == 1001,
            items: vec![DiffItem {
                path: format!(r"{}:\hub\{i}", if i == 1000 { "D" } else { "C" }),
                tool_id: "huggingface".into(), item_name: "incomplete".into(),
                strategy: "same_volume_trash".into(), status: "success".into(),
                saved_disk_bytes: 1000, before_disk_bytes: 1000, ..Default::default()
            }], ..Default::default()
        }).unwrap();
        raw.as_object_mut().unwrap().remove("accounting_version");
        raw["items"][0].as_object_mut().unwrap().remove("node_id");
        tx.execute("INSERT INTO operations VALUES (?, ?, ?, 1000, 1000, 0, 0, 1000, 100, 0.01, ?)",
            rusqlite::params![format!("legacy-{i:04}"), "2026-01-01T00:00:00Z", i == 1001, raw.to_string()]).unwrap();
    }
    tx.commit().unwrap();
    let rep = audit.get_diff_report("legacy-0000").unwrap();
    assert_eq!(rep.accounting_version, 0);
    assert_eq!(rep.items[0].node_id, None);
    let mut rec = diskwarden::foundation::history_index::upsert_from_diff_item(
        &rep.items[0], &rules, &rep.created_at).unwrap();
    audit.record_scan_hotspot_target(&rec).unwrap();
    con.execute("UPDATE cleanup_history_targets SET clean_count=1, total_freed_bytes=1000", []).unwrap();
    audit.set_meta("history_backfilled_v1", "1").unwrap();
    con.execute_batch("CREATE TRIGGER interrupt_upgrade BEFORE INSERT ON cleanup_history_targets
        WHEN (SELECT COUNT(*) FROM cleanup_history_targets) > 10
        BEGIN SELECT RAISE(ABORT, 'interrupted'); END;").unwrap();
    assert_eq!(audit.ensure_history_backfilled(&rules), 0);
    assert_eq!(audit.history_target_summary(0).total_targets, 1);
    assert_eq!(audit.get_meta("history_backfilled_v2"), None);
    con.execute_batch("DROP TRIGGER interrupt_upgrade;").unwrap();

    assert_eq!(audit.ensure_history_backfilled(&rules), 1000);
    let reopened = AuditStore::new(db);
    assert_eq!(reopened.ensure_history_backfilled(&rules), 0);
    let summary = reopened.history_target_summary(1);
    assert_eq!(summary.total_targets, 1001);
    assert_eq!(summary.cleaned_targets, 1001);
    assert_eq!(summary.cumulative_freed_bytes, 0);
    let chosen = reopened.list_history_targets_prioritized(&["D:".into()], None, false, 1);
    assert_eq!(chosen[0].drive, "D:");
    assert_eq!(chosen[0].clean_count, 1);
    rec.freed_bytes = 100;
    reopened.record_cleaned_history_target(&rec).unwrap();
    rec.freed_bytes = -44;
    reopened.record_cleaned_history_target(&rec).unwrap();
    assert_eq!(reopened.history_target_summary(0).cumulative_freed_bytes, 56);
    assert_eq!(reopened.list_all_history_targets(1)[0].clean_count, 3);
}

#[test]
fn history_consistency_staging_partial_batch_updates_parent_without_claiming_space() {
    use diskwarden::models::AffectedPathDetail;
    let mut root = node("parent", RingKind::AgentState, r"C:\workspace", 110, 100);
    root.effective_tier = RestoreCostTier::L3;
    let mut batch = node("files", RingKind::AgentState, r"C:\workspace\cache", 100, 100);
    batch.member_paths = vec![r"C:\workspace\cache\a".into(), r"C:\workspace\cache\b".into()];
    let diff = DiffReport {
        accounting_version: 2,
        items: vec![DiffItem {
            node_id: Some(batch.id.clone()), path: batch.path.clone(),
            status: "partial".into(), strategy: "same_volume_trash".into(),
            before_disk_bytes: 100, before_logical_bytes: 100, after_disk_bytes: 35,
            after_logical_bytes: 35, saved_disk_bytes: 0,
            affected_paths: vec![
                AffectedPathDetail { path: batch.member_paths[0].clone(), outcome: "trashed".into(),
                    bytes: 65, ..Default::default() },
                AffectedPathDetail { path: batch.member_paths[1].clone(), outcome: "failed".into(),
                    bytes: 35, ..Default::default() },
            ], ..Default::default()
        }], ..Default::default()
    };
    root.children.push(batch);
    let original = FullGovernanceReport { nodes: vec![root], ..Default::default() };
    let mut report = original.clone();
    for _ in 0..2 {
        apply_diff_report_to_cached_report(&mut report, &diff, vec![]);
        assert_eq!(report.total_disk_bytes, 45);
        assert_eq!(report.total_reclaimable_bytes, 35);
        assert_eq!(report.nodes[0].children[0].member_paths, [r"C:\workspace\cache\b"]);
    }
    let mut pending = diff.clone();
    pending.items[0].affected_paths[0].outcome = "staged_pending".into();
    let mut report = original.clone();
    apply_diff_report_to_cached_report(&mut report, &pending, vec![]);
    assert_eq!(report.nodes[0].children[0].member_paths, [r"C:\workspace\cache\b"]);
    pending.items[0].affected_paths.push(AffectedPathDetail {
        path: r"C:\workspace\cache\a".into(), outcome: "kept".into(), bytes: 5,
        ..Default::default()
    });
    pending.items[0].before_disk_bytes = 105;
    pending.items[0].after_disk_bytes = 40;
    let mut report = original.clone();
    apply_diff_report_to_cached_report(&mut report, &pending, vec![]);
    assert_eq!(report.nodes[0].children[0].member_paths.len(), 2);
    assert_eq!(report.nodes[0].children[0].reclaimable_bytes, 35);

    let dry = DiffReport { dry_run: true, ..diff };
    let mut untouched = original;
    apply_diff_report_to_cached_report(&mut untouched, &dry, vec![]);
    assert_eq!(untouched.nodes[0].disk_bytes, 110);
}

#[test]
fn model_space_summary_duplicate_staging_contributes_only_to_removed_volume() {
    use diskwarden::models::AffectedPathDetail;
    let mut c = node("r4:hf:repo:c", RingKind::ModelHub, r"C:\models", 1024, 0);
    let mut d = node("r4:hf:repo:d", RingKind::ModelHub, r"D:\models", 1024, 0);
    c.effective_tier = RestoreCostTier::L3;
    d.effective_tier = RestoreCostTier::L3;
    let mut dup = node("cross", RingKind::ModelHub, r"C:\models\x", 2048, 1024);
    dup.provider_id = "model_dedup".into();
    dup.member_paths = vec![r"D:\models\x".into()];
    let diff = DiffReport {
        accounting_version: 2,
        items: vec![DiffItem {
            node_id: Some(dup.id.clone()), tool_id: dup.provider_id.clone(), path: dup.path.clone(),
            status: "success".into(), strategy: "same_volume_trash".into(),
            before_disk_bytes: 1024, before_logical_bytes: 1024, saved_disk_bytes: 0,
            affected_paths: vec![AffectedPathDetail {
                path: dup.member_paths[0].clone(), outcome: "trashed".into(), bytes: 1024, ..Default::default()
            }], ..Default::default()
        }], ..Default::default()
    };
    let mut report = FullGovernanceReport { nodes: vec![c, d, dup], ..Default::default() };
    recompute_report_summaries(&mut report);
    assert_eq!(report.total_disk_bytes, 2048);
    assert_eq!(report.total_reclaimable_bytes, 1024);
    apply_diff_report_to_cached_report(&mut report, &diff, vec![]);
    assert_eq!(report.total_disk_bytes, 1024);
    assert_eq!(report.total_reclaimable_bytes, 0);
    assert_eq!(summarize_report_for_drive(&report, Some("C:")).total_disk_bytes, 1024);
    assert_eq!(summarize_report_for_drive(&report, Some("D:")).total_disk_bytes, 0);
}

fn execute(
    exec: &CleanupExecutor,
    node: &GovernanceNode,
    action: GovernanceAction,
    dry_run: bool,
) -> DiffReport {
    let req = GovernanceExecRequest { node: node.clone(), action, destination: None };
    exec.execute_batch(&[req], Some(&guard()), dry_run)
}

#[test]
fn space_accounting_dedup_waits_for_last_link() {
    use diskwarden::foundation::executor::dedup_hardlink::execute_hardlink_dedup;
    use diskwarden::foundation::fingerprint::are_already_hardlinked;
    let tmp = tempfile::tempdir().unwrap();
    let a = tmp.path().join("primary.bin");
    let b = tmp.path().join("copy.bin");
    let c = tmp.path().join("other.bin");
    fs::write(&a, vec![1; 65536]).unwrap();
    fs::copy(&a, &b).unwrap();
    fs::hard_link(&b, &c).unwrap();
    let size = scan_tree_aggregate(&b).disk_bytes;
    assert_eq!(execute_hardlink_dedup(&a, &[&b], true).unwrap().saved_bytes, 0);
    assert_eq!(execute_hardlink_dedup(&a, &[&b, &c], true).unwrap().saved_bytes, size);
    assert_eq!(execute_hardlink_dedup(&a, &[&b], false).unwrap().saved_bytes, 0);
    assert!(are_already_hardlinked(&a, &b));
    assert!(!are_already_hardlinked(&a, &c));
    assert_eq!(execute_hardlink_dedup(&a, &[&c], false).unwrap().saved_bytes, size);
    assert!(are_already_hardlinked(&a, &c));
}

#[test]
fn space_accounting_purge_preview_excludes_surviving_hardlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("cache");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("linked"), vec![1; 65536]).unwrap();
    fs::hard_link(dir.join("linked"), tmp.path().join("other")).unwrap();
    fs::write(dir.join("single"), vec![2; 8192]).unwrap();
    let n = node("cache", RingKind::AgentSprawl, dir.to_str().unwrap(), 73728, 73728);
    let exec = CleanupExecutor::new(common::test_config(tmp.path()), Default::default());
    let preview = execute(&exec, &n, GovernanceAction::FastPurge, true);
    assert_eq!(preview.estimated_reclaim_bytes, 8192);
    assert_eq!(preview.total_saved_disk_bytes, 0);
    let actual = execute(&exec, &n, GovernanceAction::FastPurge, false);
    assert_eq!(actual.total_saved_disk_bytes, 8192);
    assert!(tmp.path().join("other").exists());
}

#[test]
fn space_accounting_stage_remeasures_stale_size() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("file.bin");
    fs::write(&path, vec![1; 65536]).unwrap();
    let n = node("stale", RingKind::AgentSprawl, path.to_str().unwrap(), 65536, 65536);
    fs::write(&path, vec![2; 4096]).unwrap();
    let exec = CleanupExecutor::new(common::test_config(tmp.path()), Default::default());
    let preview = execute(&exec, &n, GovernanceAction::SameVolumeTrash, true);
    assert_eq!(preview.total_before_disk_bytes, 4096);
    assert_eq!(preview.total_staged_bytes, 0);
    let actual = execute(&exec, &n, GovernanceAction::SameVolumeTrash, false);
    let rec = exec.audit.list_trash_entries(true, 1).pop().unwrap();
    let live = scan_tree_aggregate(Path::new(&rec.trash_path)).disk_bytes;
    assert_eq!(live, 4096);
    assert_eq!(rec.disk_bytes, live);
    assert_eq!(actual.total_before_disk_bytes, live);
    assert_eq!(actual.total_staged_bytes, live);
    assert_eq!(actual.total_saved_disk_bytes, 0);
    assert_eq!(exec.audit.get_diff_report(&actual.operation_id).unwrap().total_staged_bytes, live);
}

#[test]
fn model_space_summary_staging_duplicates_keeps_primary() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    hf_fixture(base);
    let snapshots = base.join("hub/models--org--demo/snapshots");
    let old = snapshots.join("rev_old/m.bin");
    let new = snapshots.join("rev_new/m.bin");
    fs::copy(&new, &old).unwrap();
    let mut report = scan(base, "huggingface");
    let n = report.nodes.iter().find(|n| n.provider_id == "model_dedup").unwrap().clone();
    assert_eq!(Path::new(&n.path), new);
    assert!(n.available_actions.contains(&GovernanceAction::SameVolumeTrash));
    let exec = CleanupExecutor::new(common::test_config(base), Default::default());
    let preview = execute(&exec, &n, GovernanceAction::SameVolumeTrash, true);
    assert_eq!(preview.total_before_disk_bytes - preview.total_after_disk_bytes, 8192);
    assert!(preview.items[0].affected_paths.iter().all(|p| p.path != n.path || p.outcome == "kept"));
    let actual = execute(&exec, &n, GovernanceAction::SameVolumeTrash, false);
    assert_eq!(actual.items[0].status, "success");
    assert_eq!(actual.total_staged_bytes, 8192);
    assert_eq!(exec.audit.count_staged_trash(), (1, 8192));
    assert_eq!(fs::read(&new).unwrap(), vec![2; 8192]);
    assert!(!old.exists());
    let fresh = scan(base, "huggingface");
    for _ in 0..2 {
        apply_diff_report_to_cached_report(&mut report, &actual, vec![]);
        assert_eq!(report.total_disk_bytes, fresh.total_disk_bytes);
        assert_eq!(report.total_reclaimable_bytes, fresh.total_reclaimable_bytes);
        assert!(!report.nodes.iter().any(|n| n.provider_id == "model_dedup"));
    }
}

#[test]
fn history_consistency_snapshot_shared_link_survives_local_patch() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    hf_fixture(base);
    let snapshots = base.join("hub/models--org--demo/snapshots");
    let old = snapshots.join("rev_old/m.bin");
    fs::remove_file(&old).unwrap();
    fs::hard_link(snapshots.join("rev_new/m.bin"), &old).unwrap();
    let mut report = scan(base, "huggingface");
    let n = report.nodes.iter().find(|n| n.id.contains("old_snapshots")).unwrap();
    let exec = CleanupExecutor::new(common::test_config(base), Default::default());
    let actual = execute(&exec, n, GovernanceAction::SameVolumeTrash, false);
    assert_eq!(actual.items[0].status, "success");
    let fresh = scan(base, "huggingface");
    assert_eq!(fresh.total_disk_bytes, report.total_disk_bytes);
    apply_diff_report_to_cached_report(&mut report, &actual, vec![]);
    assert_eq!(report.total_disk_bytes, fresh.total_disk_bytes);
    assert_eq!(report.total_reclaimable_bytes, fresh.total_reclaimable_bytes);
}

#[test]
fn history_consistency_guardian_totals_require_current_non_preview_report() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = AuditStore::new(tmp.path().join("audit.db"));
    let db = rusqlite::Connection::open(&audit.db_path).unwrap();
    for (id, version, dry) in [("missing", 0, false), ("legacy", 0, false),
                               ("preview", 2, true), ("current", 2, false)] {
        if id != "missing" {
            audit.save_diff_report(&DiffReport {
                operation_id: id.into(), accounting_version: version,
                source: "guardian_manual".into(), guardian_run_id: Some(id.into()),
                total_saved_disk_bytes: 12288, dry_run: dry, ..Default::default()
            }).unwrap();
        }
        db.execute(
            "INSERT INTO guardian_runs (run_id,started_at,trigger_reason,dry_run,l0_purged_items,
                l0_freed_bytes,l1_trashed_items,l1_trashed_bytes,expired_trash_purged_bytes,
                l2_alert_bytes,summary,operation_id)
             VALUES (?1,'2026-01-01T00:00:00Z','manual',?2,1,8192,0,0,4096,0,'test',?3)",
            rusqlite::params![id, dry, (id != "missing").then_some(id)]
        ).unwrap();
    }
    assert_eq!(audit.total_guardian_freed_bytes(), 12288);
    assert!(audit.get_guardian_run("missing").unwrap().operation_id.is_none());
    assert_eq!(audit.get_diff_report("legacy").unwrap().accounting_version, 0);
}
