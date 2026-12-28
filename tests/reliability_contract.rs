mod common;

use common::test_config;
use diskwarden::agent_bridge::mcp_stdio::handle_jsonrpc_line;
use diskwarden::config::DiskWardenConfig;
use diskwarden::foundation::audit_store::AuditStore;
use diskwarden::foundation::executor::same_vol_trash::restore_from_same_volume_trash_audited;
use diskwarden::models::{DiffItem, DiffReport};
use serde_json::{json, Value};
use std::{fs, path::Path};
use tempfile::tempdir;

fn call(config: &DiskWardenConfig, name: &str, args: Value) -> Value {
    let rpc = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}});
    handle_jsonrpc_line(&rpc.to_string(), config).unwrap()["result"].take()
}

#[test]
fn rules_checked_save_rejects_stale_agent_snapshot() {
    let tmp = tempdir().unwrap();
    let cfg = test_config(tmp.path());
    let baseline = cfg.load_rules();
    cfg.save_rules(&baseline).unwrap();

    let mut concurrent = baseline.clone();
    concurrent.warm_hours += 1;
    cfg.save_rules(&concurrent).unwrap();

    let mut stale_draft = baseline.clone();
    stale_draft.stale_days += 1;
    let err = cfg
        .save_rules_checked(&stale_draft, Some(&baseline))
        .expect_err("a stale writer must not overwrite a concurrent rules update");
    assert!(err.to_string().contains("rules.toml 已在其他实例更改"));
    assert_eq!(cfg.load_rules().warm_hours, concurrent.warm_hours);
    assert_eq!(cfg.load_rules().stale_days, baseline.stale_days);
}

#[test]
fn rules_checked_save_preserves_forward_compatible_fields() {
    let tmp = tempdir().unwrap();
    let cfg = test_config(tmp.path());
    fs::write(
        cfg.rules_path(),
        "warm_hours = 12\nfuture_agent_setting = \"keep-me\"\n",
    )
    .unwrap();
    let baseline = cfg.load_rules_strict().unwrap();
    assert_eq!(
        baseline.extra_fields["future_agent_setting"].as_str(),
        Some("keep-me")
    );
    let mut changed = baseline.clone();
    changed.warm_hours = 24;
    cfg.save_rules_checked(&changed, Some(&baseline)).unwrap();
    let saved: toml::Table = fs::read_to_string(cfg.rules_path())
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(saved["warm_hours"].as_integer(), Some(24));
    assert_eq!(saved["future_agent_setting"].as_str(), Some("keep-me"));
}

fn reclaim(config: &DiskWardenConfig, path: &Path, mode: &str, caches: bool, dry: bool) -> Value {
    let response = call(
        config,
        "reclaim_completed_scratch",
        json!({
            "path":path, "mode":mode, "dry_run":dry, "caches_only":caches
        }),
    );
    assert_eq!(response["isError"], false, "{response}");
    let body: Value =
        serde_json::from_str(response["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["operation_id"], body["report"]["operation_id"]);
    assert!(body["operation_id"].is_string());
    body
}

#[test]
fn keep_deliverables_mcp_stage_restore_delete_and_preview() {
    let tmp = tempdir().unwrap();
    let cfg = test_config(tmp.path());
    let audit = AuditStore::new(cfg.history_db_path());
    let root = tmp.path().join("sandbox");
    for dir in ["dist", "nested/out"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    let protected = ["report.md", "dist/app.ZIP", "nested/out/result.json"];
    for path in protected {
        fs::write(root.join(path), b"keep").unwrap();
    }
    let junk = root.join("dist/debug.log");
    fs::write(&junk, vec![4; 65536]).unwrap();
    let register = call(
        &cfg,
        "register_scratch_lease",
        json!({"path":root, "owner_agent":"test","ttl_hours":24,
        "keep_deliverables":["report.md", "dist\\*.zip", "nested/**/result.json"]}),
    );
    assert_eq!(register["isError"], false, "{register}");
    let check = || {
        for path in protected {
            assert_eq!(fs::read(root.join(path)).unwrap(), b"keep");
        }
        assert!(root.join(".diskwarden.toml").exists());
    };
    let preview = reclaim(&cfg, &root, "fast_purge", false, true);
    assert_eq!(preview["reclaimed"], false);
    assert_eq!(preview["report"]["total_saved_disk_bytes"], 0);
    assert_eq!(preview["report"]["estimated_reclaim_bytes"], 65536);
    assert!(junk.exists());
    check();
    let stage = reclaim(&cfg, &root, "same_volume_trash", false, false);
    assert_eq!(stage["reclaimed"], true);
    assert_eq!(stage["report"]["total_staged_bytes"], 65536);
    assert_eq!(stage["report"]["total_saved_disk_bytes"], 0);
    assert!(!junk.exists());
    check();
    let rec = audit.list_trash_entries(true, 10).remove(0);
    let (res, rep) = restore_from_same_volume_trash_audited(&rec.id, &audit, "test");
    res.unwrap();
    assert_eq!(rep.total_saved_disk_bytes, 0);
    assert_eq!(audit.count_staged_trash(), (0, 0));
    assert!(junk.exists());
    check();
    let fast = reclaim(&cfg, &root, "fast_purge", false, false);
    assert_eq!(fast["report"]["total_saved_disk_bytes"], 65536);
    assert!(!junk.exists());
    check();
}

#[test]
fn nested_global_protected_glob_blocks_mcp_purge() {
    let tmp = tempdir().unwrap();
    let cfg = test_config(tmp.path());
    let mut rules = cfg.load_rules();
    rules.protected_globs.push("*.safetensors".into());
    cfg.save_rules(&rules).unwrap();
    let root = tmp.path().join("sandbox");
    let protected = root.join("dist/model.safetensors");
    fs::create_dir_all(protected.parent().unwrap()).unwrap();
    fs::write(&protected, vec![1; 65536]).unwrap();
    fs::write(root.join("junk.bin"), vec![2; 65536]).unwrap();

    let response = call(&cfg, "reclaim_completed_scratch", json!({
        "path": root, "mode": "fast_purge", "dry_run": false
    }));
    assert_eq!(response["isError"], true, "{response}");
    assert!(protected.exists(), "{response}");
    assert!(root.join("junk.bin").exists(), "the whole operation must be blocked");
}

#[test]
fn nested_protected_glob_blocks_relocation_and_hardlink_mutations() {
    use diskwarden::foundation::guard::{
        docker_mount::DockerMountSnapshot, process_lock::ProcessSnapshot,
        ref_and_lease::CrossRefIndex, SafetyGuard,
    };
    use diskwarden::foundation::{executor::{CleanupExecutor, GovernanceExecRequest}, types::{GovernanceAction, GovernanceNode, RingKind}};

    let tmp = tempdir().unwrap();
    let root = tmp.path().join("workspace");
    let protected = root.join("nested/model.safetensors");
    fs::create_dir_all(protected.parent().unwrap()).unwrap();
    fs::write(&protected, vec![7; 4096]).unwrap();
    let mut rules = test_config(tmp.path()).load_rules();
    rules.protected_globs.push("*.safetensors".into());
    let guard = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(Vec::new()),
        DockerMountSnapshot::default(),
        &rules.protected_globs,
        CrossRefIndex::default(),
    );
    let exec = CleanupExecutor::new(test_config(tmp.path()), Default::default());
    for action in [GovernanceAction::RelocateJunction, GovernanceAction::HardlinkDedup] {
        let node: GovernanceNode = serde_json::from_value(json!({
            "id":"protected-mutation", "provider_id":"test", "path":root,
            "name":"protected workspace", "ring":RingKind::AgentSprawl,
            "recommended_action":action, "disk_bytes":4096
        })).unwrap();
        let report = exec.execute_batch(
            &[GovernanceExecRequest { node, action, destination: None }],
            Some(&guard),
            false,
        );
        assert_eq!(report.items[0].status, "skipped", "{action:?}: {report:?}");
        assert!(protected.exists(), "{action:?} removed protected content");
    }
}

#[test]
fn legacy_lease_glob_still_protects_nested_delivery() {
    let tmp = tempdir().unwrap();
    let cfg = test_config(tmp.path());
    let root = tmp.path().join("sandbox");
    let nested = root.join("dist/win/app.zip");
    fs::create_dir_all(nested.parent().unwrap()).unwrap();
    fs::write(&nested, vec![1; 65536]).unwrap();
    fs::write(root.join("dist/old.log"), vec![2; 65536]).unwrap();
    let register = call(&cfg, "register_scratch_lease", json!({
        "path": root, "owner_agent": "test", "ttl_hours": 24,
        "keep_deliverables": ["dist/*.zip"]
    }));
    assert_eq!(register["isError"], false, "{register}");
    let body = reclaim(&cfg, &root, "fast_purge", false, false);
    assert!(nested.exists(), "{body}");
    assert!(!root.join("dist/old.log").exists(), "{body}");
}

#[test]
fn keep_deliverables_mcp_parent_lease_protects_cache_on_second_pass() {
    let tmp = tempdir().unwrap();
    let cfg = test_config(tmp.path());
    let root = tmp.path().join("sandbox");
    fs::create_dir_all(root.join("target/release")).unwrap();
    let zip = root.join("target/release/app.zip");
    fs::write(&zip, vec![3; 4096]).unwrap();
    let reg = call(
        &cfg,
        "register_scratch_lease",
        json!({"path":root,"owner_agent":"test","ttl_hours":24,
        "keep_deliverables":["target/release/*.zip"]}),
    );
    assert_eq!(reg["isError"], false);
    for mode in ["same_volume_trash", "fast_purge"] {
        fs::write(root.join("target/.rustc_info.json"), "{}").unwrap();
        let junk = root.join("target/junk.bin");
        fs::write(&junk, vec![1; 65536]).unwrap();
        let result = reclaim(&cfg, &root, mode, true, false);
        assert_eq!(result["reclaimed"], true, "{result}");
        assert!(!junk.exists());
        assert_eq!(fs::read(&zip).unwrap(), vec![3; 4096]);
        assert!(root.join(".diskwarden.toml").exists());
    }
    fs::write(root.join(".diskwarden.toml"), "bad=[").unwrap();
    let err = call(
        &cfg,
        "reclaim_completed_scratch",
        json!({"path":root,"mode":"fast_purge"}),
    );
    assert_eq!(err["isError"], true);
    assert!(zip.exists());
}

#[test]
fn keep_deliverables_parent_reclaim_respects_nested_boundaries_without_globs() {
    use diskwarden::foundation::executor::same_vol_trash::purge_expired_trash;
    for mode in ["same_volume_trash", "fast_purge"] {
        let tmp = tempdir().unwrap();
        let cfg = test_config(tmp.path());
        let audit = AuditStore::new(cfg.history_db_path());
        let root = tmp.path().join("sandbox");
        let nested = root.join("build/active");
        let pinned = root.join("build/pinned");
        let unreadable = root.join("other/broken");
        for dir in [&nested, &pinned, &unreadable] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join("app.zip"), b"keep").unwrap();
        }
        let reg = call(&cfg, "register_scratch_lease", json!({
            "path":nested, "owner_agent":"test", "ttl_hours":24, "keep_deliverables":["app.zip"]
        }));
        assert_eq!(reg["isError"], false, "{reg}");
        fs::write(nested.join("in-progress.tmp"), b"working").unwrap();
        fs::write(pinned.join(".diskwardenkeep"), b"pin").unwrap();
        fs::write(unreadable.join(".diskwarden.toml"), b"broken=[").unwrap();
        let junk = root.join("build/old.log");
        fs::write(&junk, [1u8; 8192]).unwrap();
        let preview = reclaim(&cfg, &root, mode, false, true);
        let paths = preview["report"]["items"][0]["affected_paths"].as_array().unwrap();
        assert_eq!(paths.len(), 1, "{preview}");
        assert_eq!(Path::new(paths[0]["path"].as_str().unwrap()), junk);
        assert!(junk.exists());
        let result = reclaim(&cfg, &root, mode, false, false);
        assert_eq!(result["reclaimed"], true, "{result}");
        assert!(!junk.exists());
        if mode == "same_volume_trash" {
            let mut rec = audit.list_trash_entries(true, 1).remove(0);
            rec.expires_at = "2000-01-01T00:00:00Z".into();
            audit.insert_trash_entry(&rec).unwrap();
            assert_eq!(purge_expired_trash(&audit, false).0, 1);
        }
        for dir in [&nested, &pinned, &unreadable] {
            assert_eq!(fs::read(dir.join("app.zip")).unwrap(), b"keep");
        }
        assert_eq!(fs::read(nested.join("in-progress.tmp")).unwrap(), b"working");
        assert!(nested.join(".diskwarden.toml").is_file());
        assert!(pinned.join(".diskwardenkeep").is_file());
        assert!(unreadable.join(".diskwarden.toml").is_file());
    }
}

#[test]
fn keep_deliverables_retain_and_expiry_recheck_nested_protection() {
    use diskwarden::foundation::executor::{
        retain_trimmer::{execute_retain_latest_n, plan_retain_latest_n},
        same_vol_trash::{move_to_same_volume_trash, purge_expired_trash, purge_same_volume_trash_entry},
    };
    let tmp = tempdir().unwrap();
    let audit = AuditStore::new(tmp.path().join("operations.db"));
    let root = tmp.path().join("cache");
    let pinned = root.join("old/pinned");
    fs::create_dir_all(&pinned).unwrap();
    fs::write(pinned.join(".diskwardenkeep"), b"pin").unwrap();
    fs::write(pinned.join("app.zip"), b"keep").unwrap();
    let junk = root.join("old/debug.log");
    fs::write(&junk, b"remove").unwrap();
    let plan = plan_retain_latest_n(&root, 0, false, &[], 0, None);
    assert_eq!(plan.evictable.len(), 1);
    assert_eq!(plan.evictable[0].path, junk);
    assert_eq!(execute_retain_latest_n(&plan, false).0, 1);
    assert!(!junk.exists());
    assert_eq!(fs::read(pinned.join("app.zip")).unwrap(), b"keep");

    let other = tmp.path().join("other");
    fs::create_dir_all(other.join("child")).unwrap();
    fs::write(other.join("child/app.zip"), b"saved").unwrap();
    fs::write(other.join("junk"), b"unchanged").unwrap();
    let mut rec = move_to_same_volume_trash(&other, "test", 0, "agent_sprawl", 1, &[], &audit).unwrap();
    rec.expires_at = "2000-01-01T00:00:00Z".into();
    audit.insert_trash_entry(&rec).unwrap();
    let staged = Path::new(&rec.trash_path);
    fs::write(staged.join("child/.diskwardenkeep"), b"pin").unwrap();
    for dry in [true, false] {
        assert_eq!(purge_expired_trash(&audit, dry).0, 0);
    }
    assert!(purge_same_volume_trash_entry(&rec.id, &audit).is_err());
    assert_eq!(fs::read(staged.join("child/app.zip")).unwrap(), b"saved");
    assert_eq!(fs::read(staged.join("junk")).unwrap(), b"unchanged");
}

#[test]
fn keep_deliverables_empty_lease_can_still_finish_its_own_tree() {
    use diskwarden::foundation::executor::same_vol_trash::purge_same_volume_trash_entry;
    let tmp = tempdir().unwrap();
    let cfg = test_config(tmp.path());
    let audit = AuditStore::new(cfg.history_db_path());
    for mode in ["same_volume_trash", "fast_purge"] {
        let root = tmp.path().join(mode);
        fs::create_dir(&root).unwrap();
        fs::write(root.join("junk"), b"remove").unwrap();
        let reg = call(&cfg, "register_scratch_lease", json!({"path":root, "owner_agent":"test"}));
        assert_eq!(reg["isError"], false, "{reg}");
        assert_eq!(reclaim(&cfg, &root, mode, false, false)["reclaimed"], true);
        assert!(!root.exists());
        if mode == "same_volume_trash" {
            let rec = audit.list_trash_entries(true, 1).remove(0);
            purge_same_volume_trash_entry(&rec.id, &audit).unwrap();
        }
    }
}

#[test]
fn keep_deliverables_invalid_arguments_and_empty_cache_never_claim_success() {
    let tmp = tempdir().unwrap();
    let cfg = test_config(tmp.path());
    let root = tmp.path().join("scratch");
    fs::create_dir(&root).unwrap();
    for globs in [json!(["report.md", false]), json!(["["])] {
        let err = call(
            &cfg,
            "register_scratch_lease",
            json!({"path":root,"keep_deliverables":globs}),
        );
        assert_eq!(err["isError"], true, "{err}");
        assert!(!root.join(".diskwarden.toml").exists());
    }
    let err = call(
        &cfg,
        "reclaim_completed_scratch",
        json!({"path":root,"dry_run":"true"}),
    );
    assert_eq!(err["isError"], true);
    let result = reclaim(&cfg, &root, "fast_purge", true, false);
    assert_eq!(result["reclaimed"], false);
    assert_eq!(result["status"], "skipped");
    assert!(root.exists());
}

#[test]
fn space_accounting_distinguishes_net_stage_unknown_and_migration() {
    let item = |path: &str, action: &str, delta: i64| DiffItem {
        path: path.into(),
        strategy: action.into(),
        status: "success".into(),
        saved_disk_bytes: delta,
        ..Default::default()
    };
    let mut report = DiffReport {
        items: vec![
            item(r"C:\cache", "fast_purge", 100),
            DiffItem {
                before_disk_bytes: 948,
                after_disk_bytes: 44,
                quarantine_path: Some(r"C:\backup".into()),
                ..item(r"C:\db", "cursor_kv_prune_rebuild", 904)
            },
            DiffItem {
                relocate_target: Some(r"D:\other".into()),
                ..item(r"C:\other", "relocate_junction", 1000)
            },
            DiffItem {
                status: "failed".into(),
                ..item(r"C:\failed", "fast_purge", 4000)
            },
        ],
        ..Default::default()
    };
    for _ in 0..2 {
        report.account_space();
        assert_eq!(report.total_saved_disk_bytes, 56);
        assert_eq!(report.unknown_items, 1);
        assert_eq!(report.total_staged_bytes, 948);
        let mut deltas: Vec<_> = report.volume_delta_bytes.values().copied().collect();
        deltas.sort();
        assert_eq!(deltas, [-1000, 1056]);
    }
    let roundtrip: DiffReport =
        serde_json::from_value(serde_json::to_value(report).unwrap()).unwrap();
    assert_eq!(roundtrip.total_saved_disk_bytes, 56);
    assert!(roundtrip.space_label().contains("1 项待核实"));
}

fn request(path: &Path) -> diskwarden::foundation::executor::GovernanceExecRequest {
    use diskwarden::foundation::types::{GovernanceAction, RingKind};
    diskwarden::foundation::executor::GovernanceExecRequest {
        node:serde_json::from_value(json!({"id":"scratch","path":path,"provider_id":"test","name":"scratch",
            "ring":RingKind::AgentSprawl,"recommended_action":GovernanceAction::FastPurge,"disk_bytes":65536
        })).unwrap(),
        action:GovernanceAction::FastPurge,
        destination:None,
    }
}

#[test]
fn keep_deliverables_changed_removed_or_corrupt_after_preview_blocks_execution() {
    use diskwarden::foundation::{
        executor::CleanupExecutor,
        guard::{
            docker_mount::DockerMountSnapshot, process_lock::ProcessSnapshot,
            ref_and_lease::CrossRefIndex, SafetyGuard,
        },
    };
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("workspace");
    fs::create_dir(&dir).unwrap();
    let data = dir.join("report.md");
    fs::write(&data, "work").unwrap();
    let license = dir.join(".diskwarden.toml");
    let original="owner='test'\npurpose='test'\ncreated_at='2020-01-01T00:00:00Z'\nexpires_at='2020-01-02T00:00:00Z'\nkeep_globs=['report.md']\n";
    fs::write(&license, original).unwrap();
    let guard = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(vec![]),
        DockerMountSnapshot::default(),
        &[],
        CrossRefIndex::default(),
    );
    let executor = CleanupExecutor::new(test_config(tmp.path()), Default::default());
    let mut req = request(&dir);
    guard.evaluate_node(&mut req.node, false, false);
    let preview = executor.execute_batch(&[req.clone()], Some(&guard), true);
    assert_eq!(preview.items[0].status, "dry_run");
    for v in [
        Some(original.replace("report.md", "other.md")),
        Some("broken=[".to_string()),
        None,
    ] {
        if let Some(v) = v {
            fs::write(&license, v).unwrap();
        } else {
            fs::remove_file(&license).unwrap();
        }
        let result = executor.execute_batch(&[req.clone()], Some(&guard), false);
        assert_eq!(result.items[0].status, "skipped");
        assert_eq!(fs::read_to_string(&data).unwrap(), "work");
    }
}

#[test]
fn space_accounting_parallel_purge_counts_only_the_last_link() {
    use diskwarden::foundation::executor::fast_purge::fast_purge_path;
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("cache");
    fs::create_dir(&root).unwrap();
    for n in 0..24 {
        let file = root.join(format!("{n}.bin"));
        fs::write(&file, [1u8; 8192]).unwrap();
        fs::hard_link(&file, root.join(format!("{n}.alias"))).unwrap();
        if n % 2 == 0 {
            fs::hard_link(&file, tmp.path().join(format!("{n}.external"))).unwrap();
        }
    }
    let result = fast_purge_path(&root, false, &[]);
    assert!(result.errors.is_empty(), "{result:?}");
    assert_eq!(result.files_removed, 48);
    assert_eq!(result.bytes_removed, 12 * 8192);
    assert!(tmp.path().join("0.external").exists());
}

#[test]
fn space_accounting_live_hardlink_beats_cached_node_size() {
    use diskwarden::foundation::executor::CleanupExecutor;
    let tmp = tempdir().unwrap();
    let first = tmp.path().join("a.bin");
    let second = tmp.path().join("b.bin");
    fs::write(&first, vec![5; 65536]).unwrap();
    fs::hard_link(&first, &second).unwrap();
    let exec = CleanupExecutor::new(test_config(tmp.path()), Default::default());
    let report = exec.execute_batch(&[request(&first)], None, false);
    assert_eq!(report.total_saved_disk_bytes, 0);
    assert!(!first.exists() && second.exists());
    assert_eq!(
        exec.execute_batch(&[request(&second)], None, false)
            .total_saved_disk_bytes,
        65536
    );
}

#[test]
fn batch_fast_purge_preview_accounts_hardlinks_across_requests() {
    use diskwarden::foundation::executor::CleanupExecutor;
    let tmp = tempdir().unwrap();
    let first = tmp.path().join("a.bin");
    let second = tmp.path().join("b.bin");
    fs::write(&first, vec![5; 65536]).unwrap();
    fs::hard_link(&first, &second).unwrap();
    let exec = CleanupExecutor::new(test_config(tmp.path()), Default::default());
    let report = exec.execute_batch(&[request(&first), request(&second)], None, true);
    assert_eq!(report.items[0].estimated_reclaim_bytes, Some(0));
    assert_eq!(report.items[1].estimated_reclaim_bytes, Some(65536));
    assert_eq!(report.estimated_reclaim_bytes, 65536);
    assert_eq!(report.total_saved_disk_bytes, 0);
    assert!(first.exists() && second.exists());
}

#[test]
fn v6_cache_mcp_accounts_for_locked_siblings() {
    let tmp = tempdir().unwrap();
    let cfg = test_config(tmp.path());
    let root = tmp.path().join("sand");
    let safe = root.join("a/target");
    let protected = root.join("b/target");
    for p in [&safe, &protected] {
        fs::create_dir_all(p).unwrap();
        fs::write(p.join(".rustc_info.json"), "{}").unwrap();
        fs::write(p.join("cache"), [1u8; 65536]).unwrap();
    }
    fs::write(protected.join(".diskwardenkeep"), "keep").unwrap();
    let rpc = call(&cfg, "reclaim_completed_scratch", json!({
        "path":root, "caches_only":true, "mode":"same_volume_trash", "dry_run":false
    }));
    let result: Value = serde_json::from_str(rpc["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(protected.join("cache").exists());
    assert!(!safe.exists(), "{rpc}");
    assert_eq!(rpc["isError"], true);
    assert_eq!(result["status"], "partial");
    assert_eq!(result["reclaimed"], true);
    let items = result["report"]["items"].as_array().unwrap();
    assert!(items.iter().any(|i| i["status"]=="skipped" &&
        Path::new(i["path"].as_str().unwrap()) == protected));
    let report = AuditStore::new(cfg.history_db_path())
        .get_diff_report(result["operation_id"].as_str().unwrap()).unwrap();
    assert_eq!(items.len(), report.items.len());
}

#[test]
fn member_scope_custom_rule_resolves_keep_globs_from_rule_root() {
    use diskwarden::foundation::{executor::{CleanupExecutor,GovernanceExecRequest},types::{GovernanceAction,GovernanceNode,RingKind}};
    for action in [GovernanceAction::SameVolumeTrash, GovernanceAction::FastPurge] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("logs");
        let dist = root.join("dist");
        fs::create_dir_all(&dist).unwrap();
        let keep = dist.join("delivery.ZIP");
        let junk = dist.join("old.log");
        fs::write(&keep, [7u8; 4096]).unwrap();
        fs::write(&junk, [6u8; 8192]).unwrap();
        let node: GovernanceNode = serde_json::from_value(json!({
            "id":"r3:custom:archives", "provider_id":"archives", "path":root,
            "name":"archives", "ring":RingKind::PatternAndCaches,
            "recommended_action":action, "member_paths":[dist], "keep_file_globs":[r"dist\*.zip"],
            "disk_bytes":12288
        })).unwrap();
        let requests = [GovernanceExecRequest { node, action, destination:None }];
        let exec = CleanupExecutor::new(common::test_config(tmp.path()), Default::default());
        let dry = exec.execute_batch(&requests,None,true);
        assert_eq!(dry.items[0].affected_paths.len(), 1);
        assert_eq!(std::path::Path::new(&dry.items[0].affected_paths[0].path), junk);
        assert!(junk.exists());
        let run = exec.execute_batch(&requests,None,false);
        assert_eq!(run.items[0].status, "success");
        assert_eq!(fs::read(&keep).unwrap(), [7u8; 4096]);
        assert!(!junk.exists());
        if action == GovernanceAction::SameVolumeTrash {
            assert_eq!(run.total_staged_bytes,8192);
            assert_eq!(run.total_saved_disk_bytes,0);
        } else {
            assert_eq!(run.total_saved_disk_bytes,8192);
        }
    }
}

#[test]
fn partial_move_has_distinct_summary_and_badge() {
    use diskwarden::gui::theme_icons::status_badge_style;
    let report = DiffReport { items: vec![
        DiffItem { status: "partial".into(), ..Default::default() },
        DiffItem { status: "failed".into(), ..Default::default() },
    ], ..Default::default() };
    let summary = report.effective_summary();
    assert!(summary.contains("部分完成 1 项") && summary.contains("失败 1 项"), "{summary}");
    assert_eq!(report.counts().2, 2, "两者都应令调用方以非零退出码报告异常");
    assert_eq!(status_badge_style("partial", false).2, "部分完成");
}
