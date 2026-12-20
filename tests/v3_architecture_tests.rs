use diskwarden::agent_bridge::mcp_stdio::handle_jsonrpc_line;
use diskwarden::agent_bridge::skill_exporter::{merge_mcp_config, render_disk_guardian_skill_md};
use diskwarden::config::DiskWardenConfig;
use diskwarden::domains::agent_sprawl::scan_git_worktrees;
use diskwarden::domains::agent_state::scan_cursor_zombie_workspaces;
use diskwarden::domains::model_hub::ModelHubDomain;
use diskwarden::domains::pattern_and_caches::PatternAndCachesDomain;
use diskwarden::domains::CleanupDomainProvider;
use diskwarden::foundation::action_guide::build_action_playbook;
use diskwarden::foundation::audit_store::AuditStore;
use diskwarden::foundation::discovery::{DiscoveredEnvironment, ModelHubLocation};
use diskwarden::foundation::executor::same_vol_trash::{
    move_to_same_volume_trash, purge_expired_trash, restore_from_same_volume_trash,
};
use diskwarden::foundation::executor::{CleanupExecutor, GovernanceExecRequest};
use diskwarden::foundation::fingerprint::are_already_hardlinked;
use diskwarden::foundation::guard::docker_mount::{
    normalize_docker_host_path, parse_docker_inspect_mounts, DockerMountSnapshot,
};
use diskwarden::foundation::guard::orphan_reaper::is_zombie_orphan_process;
use diskwarden::foundation::guard::process_lock::{ProcessRecord, ProcessSnapshot};
use diskwarden::foundation::guard::ref_and_lease::{
    write_sandbox_lease, CrossRefIndex, KEEP_MARKER_FILE,
};
use diskwarden::foundation::guard::SafetyGuard;
use diskwarden::foundation::guardian::InAppGuardian;
use diskwarden::foundation::scanner::now_unix_secs;
use diskwarden::foundation::types::{
    GovernanceAction, GovernanceNode, GuardianConfig, LockKind, RestoreCostTier, RingKind,
    RulesConfig, SandboxLease, ThermalTier,
};
use chrono::{Duration, Utc};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration as StdDuration;
use tempfile::TempDir;

fn test_config(base: &Path) -> DiskWardenConfig {
    let data_dir = base.join("av_data");
    fs::create_dir_all(&data_dir).unwrap();
    DiskWardenConfig {
        data_dir,
        quarantine_dir: Some(base.join("av_quarantine")),
        ..Default::default()
    }
}

#[test]
fn test_v3_temp_batch_and_flutter_retain_latest_n() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());

    // 1. 模拟 %TEMP% 孤儿文件与目录
    let fake_temp = tmp.path().join("fake_temp");
    fs::create_dir_all(fake_temp.join("flutter_tools.deadbeef")).unwrap();
    fs::write(
        fake_temp.join("flutter_tools.deadbeef").join("cache.dill"),
        vec![b'F'; 32 * 1024],
    )
    .unwrap();
    fs::write(fake_temp.join("mockitoboot9911.jar"), vec![b'J'; 16 * 1024]).unwrap();
    fs::create_dir_all(fake_temp.join("foundry-rm-smoke-01")).unwrap();
    fs::write(
        fake_temp.join("foundry-rm-smoke-01").join("out.log"),
        "smoke log\n".repeat(100),
    )
    .unwrap();

    // 2. 模拟 Flutter 工程 .dart_tool/flutter_build 下 3 个 32 位哈希目录 + 非哈希保护文件
    let ws_root = tmp.path().join("ws_root");
    let fb_dir = ws_root
        .join("foundry_app")
        .join(".dart_tool")
        .join("flutter_build");
    fs::create_dir_all(&fb_dir).unwrap();
    fs::write(ws_root.join("foundry_app").join("pubspec.yaml"), "name: foundry_app\n").unwrap();

    let h_old1 = fb_dir.join("11111111111111111111111111111111");
    let h_old2 = fb_dir.join("22222222222222222222222222222222");
    let h_new = fb_dir.join("33333333333333333333333333333333");
    fs::create_dir_all(&h_old1).unwrap();
    fs::write(h_old1.join("app.dill"), vec![b'1'; 64 * 1024]).unwrap();
    thread::sleep(StdDuration::from_millis(30));
    fs::create_dir_all(&h_old2).unwrap();
    fs::write(h_old2.join("app.dill"), vec![b'2'; 64 * 1024]).unwrap();
    thread::sleep(StdDuration::from_millis(30));
    fs::create_dir_all(&h_new).unwrap();
    fs::write(h_new.join("app.dill"), vec![b'3'; 64 * 1024]).unwrap();
    // 必须保留的非哈希注册文件
    let registrant = fb_dir.join("dart_plugin_registrant.dart");
    fs::write(&registrant, "// generated plugin registrant").unwrap();

    // 冷却时间归零以便在单测中立刻触发
    let mut rules = RulesConfig::builtin();
    for r in &mut rules.temp_rules {
        r.min_age_hours = 0;
    }
    for r in &mut rules.retain_rules {
        r.min_age_hours = 0;
    }

    let domain = PatternAndCachesDomain {
        temp_dir_override: Some(fake_temp.clone()),
        workspace_roots_override: Some(vec![ws_root]),
        include_package_caches: false,
    };
    let guard = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(Vec::new()),
        DockerMountSnapshot::default(),
        &rules.protected_globs,
        CrossRefIndex::default(),
    );
    let nodes = domain.scan(&cfg, &rules, &DiscoveredEnvironment::default(), &guard);

    let temp_flutter = nodes
        .iter()
        .find(|n| n.provider_id == "temp_flutter_tools")
        .expect("应识别 flutter_tools* 孤儿目录");
    assert_eq!(temp_flutter.effective_tier, RestoreCostTier::L0);

    let fb_node = nodes
        .iter()
        .find(|n| n.provider_id == "workspace_flutter_build_hashes")
        .expect("应识别 .dart_tool/flutter_build 哈希裁剪节点");
    assert_eq!(fb_node.effective_tier, RestoreCostTier::L0);
    assert_eq!(fb_node.recommended_action, GovernanceAction::RetainLatestN);
    assert_eq!(fb_node.metadata.get("evictable_count").map(String::as_str), Some("2"));

    // 执行裁剪 + TEMP 极速直删
    let exec = CleanupExecutor::new(cfg, GuardianConfig::default());
    let rep = exec.execute_batch(
        &[
            GovernanceExecRequest {
                node: fb_node.clone(),
                action: GovernanceAction::RetainLatestN,
                destination: None,
            },
            GovernanceExecRequest {
                node: temp_flutter.clone(),
                action: GovernanceAction::FastPurge,
                destination: None,
            },
        ],
        Some(&guard),
        false,
    );
    assert!(rep.items.iter().all(|i| i.status == "success"));
    assert!(!h_old1.exists());
    assert!(!h_old2.exists());
    assert!(h_new.is_dir(), "最新 1 个构建哈希必须原样保留");
    assert!(registrant.is_file(), "dart_plugin_registrant.dart 必须原样保留");
    assert!(!fake_temp.join("flutter_tools.deadbeef").exists());
}

#[test]
fn test_v3_safety_guard_path_lock_orphan_docker_cross_ref_and_lease() {
    let tmp = TempDir::new().unwrap();
    let sandbox = tmp.path().join("run");
    let active_dir = sandbox.join("sds-e15-active");
    let idle_dir = sandbox.join("old-idle");
    let ref_dir = sandbox.join("ocr899");
    let keep_dir = sandbox.join("Foundry-Demos");
    let temp_orphan_dir = tmp.path().join("Temp").join("flutter_tools.8f1df863");
    let leased_active = sandbox.join("exp-leased-active");
    let leased_expired = sandbox.join("exp-leased-expired");

    for d in [
        &active_dir,
        &idle_dir,
        &ref_dir,
        &keep_dir,
        &temp_orphan_dir,
        &leased_active,
        &leased_expired,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    // 活跃脚本跨目录硬编码引用兄弟目录 ocr899
    fs::write(
        active_dir.join("pipeline.py"),
        "import os\nBASELINE = r'H:\\run\\ocr899\\weights.bin'\n",
    )
    .unwrap();
    fs::write(keep_dir.join(KEEP_MARKER_FILE), "protected").unwrap();

    // 有效租约 vs 已过期租约
    let now = Utc::now();
    write_sandbox_lease(
        &leased_active,
        &SandboxLease {
            schema_version: 1,
            owner: "codex".into(),
            purpose: "live-test".into(),
            created_at: now.to_rfc3339(),
            expires_at: (now + Duration::hours(12)).to_rfc3339(),
            on_expire: "same_volume_trash".into(),
            keep_globs: vec!["report.md".into()],
        },
    )
    .unwrap();
    write_sandbox_lease(
        &leased_expired,
        &SandboxLease {
            schema_version: 1,
            owner: "codex".into(),
            purpose: "done-test".into(),
            created_at: (now - Duration::hours(48)).to_rfc3339(),
            expires_at: (now - Duration::hours(2)).to_rfc3339(),
            on_expire: "same_volume_trash".into(),
            keep_globs: vec!["final-report.md".into()],
        },
    )
    .unwrap();

    // 模拟进程快照：活跃 python 占用 active_dir；父进程已退出的 dartaotruntime 占用 temp_orphan_dir；cursor.exe 即使父进程不在也绝不可收割
    let procs = ProcessSnapshot::from_records(vec![
        ProcessRecord {
            pid: 1001,
            parent_pid: Some(1000),
            name: "python.exe".into(),
            exe: None,
            cwd: Some(active_dir.clone()),
            cmd_args: vec!["python.exe".into(), active_dir.join("pipeline.py").display().to_string()],
            command_line: format!("python.exe {}", active_dir.join("pipeline.py").display()),
            start_time: 100,
            referenced_paths: vec![active_dir.clone()],
        },
        ProcessRecord {
            pid: 1000,
            parent_pid: Some(4),
            name: "pwsh.exe".into(),
            exe: None,
            cwd: None,
            cmd_args: vec!["pwsh.exe".into()],
            command_line: "pwsh.exe".into(),
            start_time: 50,
            referenced_paths: Vec::new(),
        },
        ProcessRecord {
            pid: 47776,
            parent_pid: Some(99999), // 父终端已销毁
            name: "dartaotruntime.exe".into(),
            exe: None,
            cwd: None,
            cmd_args: vec![
                "dartaotruntime.exe".into(),
                temp_orphan_dir.join("tool.dill").display().to_string(),
            ],
            command_line: format!(
                "dartaotruntime.exe {}",
                temp_orphan_dir.join("tool.dill").display()
            ),
            start_time: 200,
            referenced_paths: vec![temp_orphan_dir.clone()],
        },
        ProcessRecord {
            pid: 55555,
            parent_pid: Some(88888), // 即使父进程已退，IDE 主进程绝不可标为孤儿收割
            name: "Cursor.exe".into(),
            exe: None,
            cwd: None,
            cmd_args: vec!["Cursor.exe".into()],
            command_line: "Cursor.exe".into(),
            start_time: 200,
            referenced_paths: Vec::new(),
        },
    ]);

    assert!(
        is_zombie_orphan_process(procs.processes.get(&47776).unwrap(), &procs, &temp_orphan_dir)
            .is_some(),
        "父进程已退出的 dartaotruntime 必须被甄别为可手动收割的僵尸孤儿进程"
    );
    assert!(
        is_zombie_orphan_process(procs.processes.get(&55555).unwrap(), &procs, &temp_orphan_dir)
            .is_none(),
        "Cursor.exe 等核心 IDE 进程绝不能被标记为可收割孤儿"
    );

    // 模拟 Docker inspect JSON：校验路径规范化与 running vs exited 分级
    assert_eq!(
        normalize_docker_host_path("/host_mnt/h/run/round23"),
        Some(PathBuf::from(r"H:\run\round23"))
    );
    let docker_json = serde_json::json!([
        {
            "Id": "abcdef1234567890",
            "Name": "/foundry-worker-1",
            "State": { "Status": "running" },
            "Mounts": [{ "Type": "bind", "Source": idle_dir.display().to_string(), "Destination": "/work" }]
        }
    ])
    .to_string();
    let mounts = parse_docker_inspect_mounts(&docker_json);
    assert_eq!(mounts.len(), 1);
    assert!(mounts[0].is_running);

    let xref = CrossRefIndex::build(
        &[active_dir.clone()],
        &[active_dir.clone(), ref_dir.clone(), idle_dir.clone()],
    );
    let guard = SafetyGuard::for_testing(
        procs,
        DockerMountSnapshot::from_mounts(mounts),
        &["*Foundry-Demos*".into()],
        xref,
    );

    // 活跃目录命中进程锁
    let (ev_active, _, _) = guard.inspect_path(&active_dir, false, false);
    assert!(ev_active.iter().any(|e| e.kind == LockKind::ProcessCmdline && e.is_hard_blocker));

    // ocr899 命中跨脚本引用锁且给出精确代码行
    let (ev_ref, _, _) = guard.inspect_path(&ref_dir, false, false);
    let xr = ev_ref
        .iter()
        .find(|e| e.kind == LockKind::CrossScriptRef)
        .expect("ocr899 必须命中跨脚本引用保护");
    assert_eq!(xr.ref_line, Some(2));

    // idle_dir 命中 Docker running 容器 Bind-Mount 硬阻断
    let (ev_docker, _, _) = guard.inspect_path(&idle_dir, false, false);
    assert!(ev_docker
        .iter()
        .any(|e| e.kind == LockKind::DockerBindMount && e.is_hard_blocker && e.container_running));

    // 僵尸孤儿进程锁定 temp_orphan_dir 且 is_orphan_reapable == true
    let (ev_orphan, _, _) = guard.inspect_path(&temp_orphan_dir, false, false);
    assert!(ev_orphan
        .iter()
        .any(|e| e.kind == LockKind::OrphanProcess && e.is_orphan_reapable && e.pid == Some(47776)));

    // .diskwardenkeep 与白名单均硬阻断
    let (ev_keep, _, _) = guard.inspect_path(&keep_dir, false, false);
    assert!(ev_keep.iter().any(|e| e.kind == LockKind::KeepMarker && e.is_hard_blocker));

    // 有效租约硬阻断，过期租约转入手动处理 (L2) 并带出 keep_globs
    let (ev_la, _, _) = guard.inspect_path(&leased_active, false, false);
    assert!(ev_la.iter().any(|e| e.kind == LockKind::ActiveLease && e.is_hard_blocker));

    let (ev_le, keep_le, tier_override) = guard.inspect_path(&leased_expired, false, false);
    assert!(!ev_le.iter().any(|e| e.is_hard_blocker));
    assert_eq!(tier_override, Some(RestoreCostTier::L2));
    assert_eq!(keep_le, vec!["final-report.md".to_string()]);
}

#[test]
fn test_v3_same_volume_trash_restore_keep_deliverables_and_expiry_purge() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());
    let audit = AuditStore::new(cfg.history_db_path());

    let exp = tmp.path().join("exp_001");
    fs::create_dir_all(exp.join("build_cache")).unwrap();
    fs::write(exp.join("build_cache").join("junk.bin"), vec![b'X'; 4096]).unwrap();
    fs::write(exp.join("report.md"), "# Final Deliverable\n").unwrap();

    // 同盘瞬移暂存（自动保留 report.md 交付物）
    let rec = move_to_same_volume_trash(
        &exp,
        "op_test_trash",
        0,
        "agent_sprawl",
        48,
        &["report.md".into()],
        &audit,
    )
    .unwrap();
    assert!(exp.join("report.md").is_file(), "keep_globs 交付物必须留在原处");
    assert!(!exp.join("build_cache").exists(), "临时缓存目录应已被同盘瞬移");
    assert!(Path::new(&rec.trash_path).join("build_cache").is_dir());

    // 1 秒原路撤销还原
    let restored = restore_from_same_volume_trash(&rec.id, &audit).unwrap();
    assert_eq!(restored.status, "restored");
    assert!(exp.join("build_cache").join("junk.bin").is_file());

    // 再次移入暂存区并写入已过期时间戳，验证后台到期自动销毁
    let mut rec2 = move_to_same_volume_trash(
        &exp,
        "op_test_expire",
        1,
        "agent_sprawl",
        1,
        &[],
        &audit,
    )
    .unwrap();
    rec2.expires_at = (Utc::now() - Duration::hours(2)).to_rfc3339();
    audit.insert_trash_entry(&rec2).unwrap();

    let (cnt, freed, errs) = purge_expired_trash(&audit, false);
    assert_eq!(cnt, 1);
    assert!(freed >= 4096);
    assert!(errs.is_empty());
    assert!(!Path::new(&rec2.trash_path).exists());
}

#[test]
fn test_v3_git_worktree_dirty_protection_and_cursor_zombie_workspace() {
    let tmp = TempDir::new().unwrap();

    // 1. 构造真实 Git 仓库 + 干净 Worktree + 脏 Worktree
    let main_repo = tmp.path().join("main_repo");
    fs::create_dir_all(&main_repo).unwrap();
    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git").arg("-C").arg(cwd).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&main_repo, &["init", "-b", "main"]);
    run_git(&main_repo, &["config", "user.email", "test@diskwarden.dev"]);
    run_git(&main_repo, &["config", "user.name", "DiskWarden Test"]);
    fs::write(main_repo.join("README.md"), "hello\n").unwrap();
    run_git(&main_repo, &["add", "."]);
    run_git(&main_repo, &["commit", "-m", "init"]);

    let wt_clean = tmp.path().join("wt_clean");
    let wt_dirty = tmp.path().join("wt_dirty");
    run_git(&main_repo, &["worktree", "add", "-b", "br-clean", wt_clean.to_str().unwrap()]);
    run_git(&main_repo, &["worktree", "add", "-b", "br-dirty", wt_dirty.to_str().unwrap()]);
    // 在 wt_dirty 制造未提交代码
    fs::write(wt_dirty.join("uncommitted.rs"), "fn important() {}\n").unwrap();

    let mut rules = RulesConfig::builtin();
    rules.warm_hours = 0; // 让新创建的干净 worktree 可在单测中立刻具备可回收体积（归入手动处理并建议暂存备份）
    let guard = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(Vec::new()),
        DockerMountSnapshot::default(),
        &[],
        CrossRefIndex::default(),
    );
    let wt_nodes = scan_git_worktrees(&[main_repo], false, &rules, &guard, now_unix_secs() + 10.0);

    let dirty_node = wt_nodes
        .iter()
        .find(|n| n.path.contains("wt_dirty"))
        .expect("应扫描到 wt_dirty");
    assert_eq!(dirty_node.effective_tier, RestoreCostTier::L3);
    assert!(dirty_node
        .lock_evidence
        .iter()
        .any(|e| e.kind == LockKind::GitDirtyWorktree && e.is_hard_blocker));

    let clean_node = wt_nodes
        .iter()
        .find(|n| n.path.contains("wt_clean"))
        .expect("应扫描到 wt_clean");
    assert_eq!(clean_node.effective_tier, RestoreCostTier::L2);
    assert_eq!(clean_node.recommended_action, GovernanceAction::SameVolumeTrash);
    assert!(clean_node.reclaimable_bytes > 0);

    // 2. Cursor 僵尸 workspaceStorage 检测（归入手动处理并建议先暂存作为备份）
    let ws_storage = tmp.path().join("workspaceStorage");
    let zombie_dir = ws_storage.join("deadbeef998877");
    fs::create_dir_all(&zombie_dir).unwrap();
    let missing_proj = tmp.path().join("deleted_project_xyz");
    let uri = format!(
        "file:///{}",
        missing_proj.display().to_string().replace('\\', "/").replace(':', "%3A")
    );
    fs::write(
        zombie_dir.join("workspace.json"),
        json!({ "folder": uri }).to_string(),
    )
    .unwrap();
    fs::write(zombie_dir.join("state.vscdb"), vec![b'Z'; 1024 * 1024]).unwrap();

    let zombies = scan_cursor_zombie_workspaces(&ws_storage, &guard);
    assert_eq!(zombies.len(), 1);
    assert_eq!(zombies[0].effective_tier, RestoreCostTier::L2);
    assert_eq!(zombies[0].recommended_action, GovernanceAction::SameVolumeTrash);
    assert!(zombies[0].reclaimable_bytes >= 1024 * 1024);
}

#[test]
fn test_v3_model_hub_ollama_orphans_hf_incomplete_and_hardlink_dedup() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());

    // 1. Ollama: 1 个合法引用 blob + 1 个无 manifest 孤儿 blob + 1 个 -partial 残片
    let ollama = tmp.path().join("ollama_models");
    let manifests = ollama.join("manifests").join("registry.ollama.ai").join("library").join("qwen");
    let blobs = ollama.join("blobs");
    fs::create_dir_all(&manifests).unwrap();
    fs::create_dir_all(&blobs).unwrap();
    fs::write(
        manifests.join("latest"),
        json!({
            "config": { "digest": "sha256:aaa111" },
            "layers": [{ "digest": "sha256:bbb222" }]
        })
        .to_string(),
    )
    .unwrap();
    let weight_payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
    fs::write(blobs.join("sha256-aaa111"), b"{}").unwrap();
    fs::write(blobs.join("sha256-bbb222"), &weight_payload).unwrap();
    fs::write(blobs.join("sha256-orphan999"), vec![b'O'; 32 * 1024]).unwrap();
    fs::write(blobs.join("sha256-broken-partial"), vec![b'P'; 16 * 1024]).unwrap();

    // 2. HuggingFace: .incomplete 残片 + 2 个 snapshots revision (refs/main 指向 rev_new)
    let hf = tmp.path().join("hf_hub");
    let repo = hf.join("models--org--demo");
    fs::create_dir_all(repo.join("blobs")).unwrap();
    fs::create_dir_all(repo.join("refs")).unwrap();
    fs::create_dir_all(repo.join("snapshots").join("rev_old")).unwrap();
    fs::create_dir_all(repo.join("snapshots").join("rev_new")).unwrap();
    fs::write(repo.join("blobs").join("abc.incomplete"), vec![b'I'; 8192]).unwrap();
    fs::write(repo.join("refs").join("main"), "rev_new\n").unwrap();
    fs::write(repo.join("snapshots").join("rev_old").join("m.bin"), vec![b'1'; 8192]).unwrap();
    fs::write(repo.join("snapshots").join("rev_new").join("m.bin"), vec![b'2'; 8192]).unwrap();

    // 3. LM Studio 存了一份和 Ollama sha256-bbb222 完全相同的 GGUF 权重
    let lms = tmp.path().join("lmstudio_models");
    fs::create_dir_all(&lms).unwrap();
    let dup_gguf = lms.join("qwen-7b.gguf");
    fs::write(&dup_gguf, &weight_payload).unwrap();

    let domain = ModelHubDomain {
        hubs_override: Some(vec![
            ModelHubLocation {
                id: "ollama".into(),
                kind: "ollama".into(),
                name: "Ollama".into(),
                path: ollama.clone(),
                description: String::new(),
            },
            ModelHubLocation {
                id: "hf".into(),
                kind: "huggingface".into(),
                name: "HF".into(),
                path: hf.clone(),
                description: String::new(),
            },
            ModelHubLocation {
                id: "lms".into(),
                kind: "lmstudio".into(),
                name: "LMStudio".into(),
                path: lms.clone(),
                description: String::new(),
            },
        ]),
        dedup_min_bytes: 64 * 1024,
    };

    let guard = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(Vec::new()),
        DockerMountSnapshot::default(),
        &[],
        CrossRefIndex::default(),
    );
    let nodes = domain.scan(&cfg, &RulesConfig::builtin(), &DiscoveredEnvironment::default(), &guard);

    assert!(nodes.iter().any(|n| n.id.contains("ollama:partial") && n.effective_tier == RestoreCostTier::L0));
    assert!(nodes.iter().any(|n| n.id.contains("ollama:orphan_blobs")
        && n.effective_tier == RestoreCostTier::L2
        && n.recommended_action == GovernanceAction::SameVolumeTrash));
    assert!(nodes.iter().any(|n| n.id.contains("hf:incomplete") && n.effective_tier == RestoreCostTier::L0));
    assert!(nodes.iter().any(|n| n.id.contains("hf:old_snapshots")
        && n.effective_tier == RestoreCostTier::L2
        && n.recommended_action == GovernanceAction::SameVolumeTrash));

    let dedup_node = nodes
        .iter()
        .find(|n| n.recommended_action == GovernanceAction::HardlinkDedup)
        .expect("应通过三段 BLAKE3 指纹发现 Ollama 与 LM Studio 同盘重复权重");
    assert_eq!(dedup_node.reclaimable_bytes, weight_payload.len() as u64);

    // 执行同盘硬链接去重，并校验两处文件均完好且已指向同一底层物理 inode
    let exec = CleanupExecutor::new(cfg, GuardianConfig::default());
    let rep = exec.execute_batch(
        &[GovernanceExecRequest {
            node: dedup_node.clone(),
            action: GovernanceAction::HardlinkDedup,
            destination: None,
        }],
        Some(&guard),
        false,
    );
    assert_eq!(rep.items[0].status, "success");
    assert_eq!(fs::read(&dup_gguf).unwrap(), weight_payload);
    assert_eq!(fs::read(blobs.join("sha256-bbb222")).unwrap(), weight_payload);
    #[cfg(windows)]
    assert!(are_already_hardlinked(&dup_gguf, &blobs.join("sha256-bbb222")));
}

#[test]
fn test_v3_in_app_guardian_tier_contract_and_mcp_stdio_and_skill_merge() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());

    // 1. 构造 L0 自动直清 / 手动(建议暂存备份) / 手动(缓存直删) / L3 核心保护四个目录，验证 InAppGuardian 严格遵循三级自治契约（绝不自动暂存或清理手动项）
    let l0_dir = tmp.path().join("l0_junk");
    let manual_backup_dir = tmp.path().join("manual_sandbox");
    let l2_dir = tmp.path().join("l2_pkg_cache");
    let l3_dir = tmp.path().join("l3_memory");
    for (d, sz) in [(&l0_dir, 4096), (&manual_backup_dir, 8192), (&l2_dir, 16384), (&l3_dir, 32768)] {
        fs::create_dir_all(d).unwrap();
        fs::write(d.join("data.bin"), vec![b'D'; sz]).unwrap();
    }

    let mk = |id: &str, path: &Path, tier: RestoreCostTier, action: GovernanceAction, sz: u64| GovernanceNode {
        id: id.into(),
        ring: RingKind::PatternAndCaches,
        provider_id: "test".into(),
        name: id.into(),
        path: path.to_string_lossy().into_owned(),
        logical_bytes: sz,
        disk_bytes: sz,
        reclaimable_bytes: sz,
        cluster_waste_bytes: 0,
        file_count: 1,
        ntfs_compressed: false,
        deep_latest_mtime: 0.0,
        thermal: ThermalTier::Cold,
        initial_tier: tier,
        effective_tier: tier,
        recommended_action: action,
        available_actions: vec![action],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 0,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: String::new(),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };

    let nodes = vec![
        mk("n_l0", &l0_dir, RestoreCostTier::L0, GovernanceAction::FastPurge, 4096),
        mk("n_manual_backup", &manual_backup_dir, RestoreCostTier::L2, GovernanceAction::SameVolumeTrash, 8192),
        mk("n_l2", &l2_dir, RestoreCostTier::L2, GovernanceAction::FastPurge, 16384),
        mk("n_l3", &l3_dir, RestoreCostTier::L3, GovernanceAction::ManualOnly, 32768),
    ];

    let guardian = InAppGuardian::new(cfg.clone(), RulesConfig::builtin(), GuardianConfig::default());
    let run = guardian.run_once_on_nodes(&nodes, "unit_test", false);
    assert_eq!(run.l0_purged_items, 1);
    assert_eq!(run.l1_trashed_items, 0, "不再存在自动暂存 L1 类别，手动建议暂存项绝不被自动移走");
    assert_eq!(run.l2_alert_bytes, 8192 + 16384);
    assert!(!l0_dir.exists(), "L0 应被自动直清");
    assert!(manual_backup_dir.exists(), "归入手动处理的原暂存类绝不允许被自动守护移走");
    assert!(l2_dir.exists(), "手动重建缓存绝不允许被自动守护删除");
    assert!(l3_dir.exists(), "L3 核心保护绝不允许被自动守护删除");

    // 验证用户手动选择「同盘暂存备份」后可在暂存备份站 1 秒原路还原
    let exec = CleanupExecutor::new(cfg.clone(), GuardianConfig::default());
    let manual_rep = exec.execute_batch(
        &[GovernanceExecRequest {
            node: nodes[1].clone(),
            action: GovernanceAction::SameVolumeTrash,
            destination: None,
        }],
        None,
        false,
    );
    assert_eq!(manual_rep.items[0].status, "success");
    assert!(!manual_backup_dir.exists());
    let audit = AuditStore::new(cfg.history_db_path());
    let staged = audit.list_trash_entries(true, 10);
    assert_eq!(staged.len(), 1);
    restore_from_same_volume_trash(&staged[0].id, &audit).unwrap();
    assert!(manual_backup_dir.join("data.bin").is_file());

    // 验证旧版配置与快照中的 "L1" 与 auto_trash_l1/stale_days_l1 可平滑兼容解析
    assert_eq!(RestoreCostTier::from_str_loose("L1"), RestoreCostTier::L2);
    let legacy_tier: RestoreCostTier = serde_json::from_str("\"L1\"").unwrap();
    assert_eq!(legacy_tier, RestoreCostTier::L2);
    let legacy_gcfg: GuardianConfig = toml::from_str("enabled = true\nauto_trash_l1 = true\n").unwrap();
    assert!(legacy_gcfg.enabled);
    let legacy_rcfg: RulesConfig = toml::from_str("stale_days_l1 = 7\n").unwrap();
    assert_eq!(legacy_rcfg.stale_days, 7);

    // 2. 验证内置 JSON-RPC 2.0 stdio MCP Server 全生命周期
    let init_resp = handle_jsonrpc_line(
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "diskwarden");

    let list_resp = handle_jsonrpc_line(
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(list_resp["result"]["tools"].as_array().unwrap().len(), 4);

    let status_resp = handle_jsonrpc_line(
        &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"disk_guardian_status","arguments":{}}}).to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(status_resp["result"]["isError"], false);

    // 通过 MCP 登记沙盒租约并保留交付物
    let mcp_scratch = tmp.path().join("mcp_exp_dir");
    fs::create_dir_all(&mcp_scratch).unwrap();
    fs::write(mcp_scratch.join("report.md"), "# Keep Me\n").unwrap();
    fs::write(mcp_scratch.join("temp_dump.bin"), vec![b'T'; 4096]).unwrap();

    let lease_resp = handle_jsonrpc_line(
        &json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{
                "name":"register_scratch_lease",
                "arguments":{
                    "path": mcp_scratch.display().to_string(),
                    "owner_agent":"codex",
                    "purpose":"mcp-unit-test",
                    "ttl_hours":24,
                    "keep_deliverables":["report.md"]
                }
            }
        })
        .to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(lease_resp["result"]["isError"], false);
    assert!(mcp_scratch.join(".diskwarden.toml").is_file());

    // 通过 MCP 安全回收：应保留 report.md 并把 temp_dump.bin 移入同盘暂存区
    let reclaim_resp = handle_jsonrpc_line(
        &json!({
            "jsonrpc":"2.0","id":5,"method":"tools/call",
            "params":{
                "name":"reclaim_completed_scratch",
                "arguments":{
                    "path": mcp_scratch.display().to_string(),
                    "mode":"same_volume_trash"
                }
            }
        })
        .to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(reclaim_resp["result"]["isError"], false);
    assert!(mcp_scratch.join("report.md").is_file(), "MCP 回收必须保留 keep_deliverables");
    assert!(!mcp_scratch.join("temp_dump.bin").exists());

    // 验证 MCP 严格拒止系统目录与 .diskwardenkeep 目录
    let sys_block = handle_jsonrpc_line(
        &json!({
            "jsonrpc":"2.0","id":6,"method":"tools/call",
            "params":{"name":"reclaim_completed_scratch","arguments":{"path":"C:\\Windows"}}
        })
        .to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(sys_block["result"]["isError"], true);

    // 3. 验证 Skill 渲染与非破坏性 JSON/TOML MCP 配置合并
    let md = render_disk_guardian_skill_md(Path::new(r"E:\tools\diskwarden.exe"));
    assert!(md.contains("register_scratch_lease"));
    assert!(md.contains("reclaim_completed_scratch"));

    let mock_mcp_json = tmp.path().join("mcp.json");
    fs::write(&mock_mcp_json, r#"{"mcpServers":{"existing":{"command":"foo"}}}"#).unwrap();
    merge_mcp_config(&mock_mcp_json, Path::new(r"E:\tools\diskwarden.exe")).unwrap();
    let merged: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&mock_mcp_json).unwrap()).unwrap();
    assert!(merged["mcpServers"]["existing"].is_object());
    assert_eq!(merged["mcpServers"]["diskwarden"]["args"][0], "mcp");
}

#[test]
fn test_v3_action_playbook_for_manual_l2_docker_vhdx_and_locked_nodes() {
    let mk_node = |id: &str,
                   ring: RingKind,
                   provider_id: &str,
                   name: &str,
                   path: &str,
                   tier: RestoreCostTier,
                   action: GovernanceAction| GovernanceNode {
        id: id.into(),
        ring,
        provider_id: provider_id.into(),
        name: name.into(),
        path: path.into(),
        logical_bytes: 80 * 1024 * 1024 * 1024,
        disk_bytes: 80 * 1024 * 1024 * 1024,
        reclaimable_bytes: 40 * 1024 * 1024 * 1024,
        cluster_waste_bytes: 0,
        file_count: 174,
        ntfs_compressed: false,
        deep_latest_mtime: 0.0,
        thermal: ThermalTier::Unknown,
        initial_tier: tier,
        effective_tier: tier,
        recommended_action: action,
        available_actions: vec![action],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 0,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: "诊断测试说明".into(),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };

    // 1. Docker Images (即使没有新 metadata，仅凭 docker://Images 也要能生成完整步骤)
    let docker_img = mk_node(
        "r5:docker:images",
        RingKind::ContainerVhdx,
        "docker_engine",
        "Docker 镜像层 (悬空与未用镜像) (总 174 / 活跃 29)",
        "docker://Images",
        RestoreCostTier::L2,
        GovernanceAction::ManualOnly,
    );
    let pb_img = build_action_playbook(&docker_img, GovernanceAction::ManualOnly);
    assert!(pb_img.steps.len() >= 4);
    assert!(pb_img.suggest_vhdx_followup);
    assert!(pb_img
        .steps
        .iter()
        .any(|s| s.commands.iter().any(|c| c.contains("docker image prune"))));
    let md = pb_img.render_markdown(&docker_img, GovernanceAction::ManualOnly);
    assert!(md.contains("建议实施步骤"));
    assert!(md.contains("docker image prune"));

    // 2. Docker Local Volumes 必须带高危 caution 且推荐逐个检查
    let docker_vol = mk_node(
        "r5:docker:local_volumes",
        RingKind::ContainerVhdx,
        "docker_engine",
        "Docker 本地数据卷 (Local Volumes)",
        "docker://Local Volumes",
        RestoreCostTier::L2,
        GovernanceAction::ManualOnly,
    );
    let pb_vol = build_action_playbook(&docker_vol, GovernanceAction::ManualOnly);
    assert!(pb_vol.steps.iter().any(|s| s.caution.is_some()));
    assert!(pb_vol
        .steps
        .iter()
        .any(|s| s.commands.iter().any(|c| c.contains("docker volume inspect"))));

    // 3. Docker Build Cache
    let docker_bc = mk_node(
        "r5:docker:build_cache",
        RingKind::ContainerVhdx,
        "docker_engine",
        "Docker BuildKit 构建缓存",
        "docker://Build Cache",
        RestoreCostTier::L2,
        GovernanceAction::ManualOnly,
    );
    let pb_bc = build_action_playbook(&docker_bc, GovernanceAction::ManualOnly);
    assert!(pb_bc
        .steps
        .iter()
        .any(|s| s.commands.iter().any(|c| c.contains("docker builder prune"))));

    // 4. VHDX 虚拟磁盘应同时提供 DiskWarden UAC 紧缩路径与手动 Optimize-VHD / diskpart 命令
    let mut vhdx = mk_node(
        "r5:vhdx:docker_data",
        RingKind::ContainerVhdx,
        "wsl_vhdx",
        "Docker Desktop 虚拟磁盘 (docker_data.vhdx)",
        r"G:\Docker\DockerDesktopWSL\disk\docker_data.vhdx",
        RestoreCostTier::L2,
        GovernanceAction::VhdxCompactElevated,
    );
    vhdx.metadata.insert("sparse_vhd_enabled".into(), "false".into());
    let pb_vhdx = build_action_playbook(&vhdx, GovernanceAction::VhdxCompactElevated);
    assert!(pb_vhdx.suggest_enable_sparse_vhd);
    assert!(pb_vhdx
        .steps
        .iter()
        .any(|s| s.commands.iter().any(|c| c.contains("Optimize-VHD"))));
    assert!(pb_vhdx
        .steps
        .iter()
        .any(|s| s.commands.iter().any(|c| c.contains("diskpart"))));

    // 5. 第三环全局包缓存 (pnpm) 应给出原生 store prune 命令
    let pnpm = mk_node(
        "r3:pkg:pnpm",
        RingKind::PatternAndCaches,
        "pnpm",
        "pnpm 全局包存储",
        r"C:\Users\P16\AppData\Local\pnpm\store",
        RestoreCostTier::L2,
        GovernanceAction::FastPurge,
    );
    let pb_pnpm = build_action_playbook(&pnpm, GovernanceAction::FastPurge);
    assert!(pb_pnpm
        .steps
        .iter()
        .any(|s| s.commands.iter().any(|c| c == "pnpm store prune")));

    // 6. 存在硬性风控阻断锁（Docker Bind-Mount + 僵尸孤儿进程）应优先输出解锁步骤
    let mut locked = mk_node(
        "r2:sandbox:locked",
        RingKind::AgentSprawl,
        "run",
        "round23",
        r"H:\run\round23",
        RestoreCostTier::L3,
        GovernanceAction::ManualOnly,
    );
    locked.lock_evidence.push(diskwarden::foundation::types::LockEvidence {
        kind: LockKind::DockerBindMount,
        is_hard_blocker: true,
        summary: "Docker: 2 个运行中容器挂载".into(),
        detail: "活跃容器挂载此路径".into(),
        pid: None,
        parent_pid: None,
        process_name: None,
        command_line: None,
        is_orphan_reapable: false,
        container_name: Some("foundry-worker-1".into()),
        container_running: true,
        ref_file: None,
        ref_line: None,
        ref_snippet: None,
    });
    let pb_locked = build_action_playbook(&locked, GovernanceAction::ManualOnly);
    assert!(pb_locked.headline.contains("风控锁解除"));
    assert!(pb_locked
        .steps
        .iter()
        .any(|s| s.commands.iter().any(|c| c.contains("docker stop foundry-worker-1"))));

    // 7. 原暂存类资产归入手动后，步骤指南必须明确建议“暂存作为备份”
    let cursor_zombie = mk_node(
        "r1:cursor:zombie_workspace_storage",
        RingKind::AgentState,
        "cursor",
        "Cursor 僵尸/超期工作区缓存 (3 项)",
        r"C:\Users\P16\AppData\Roaming\Cursor\User\workspaceStorage",
        RestoreCostTier::L2,
        GovernanceAction::SameVolumeTrash,
    );
    let pb_zombie = build_action_playbook(&cursor_zombie, GovernanceAction::SameVolumeTrash);
    assert!(pb_zombie.risk_summary.contains("暂存") && pb_zombie.risk_summary.contains("备份"));

    let ollama_orphan = mk_node(
        "r4:ollama:orphan_blobs:H:\\ollama",
        RingKind::ModelHub,
        "ollama",
        "Ollama 悬空孤儿权重 Blob (2 项)",
        r"H:\ollama\blobs",
        RestoreCostTier::L2,
        GovernanceAction::SameVolumeTrash,
    );
    let pb_ollama = build_action_playbook(&ollama_orphan, GovernanceAction::SameVolumeTrash);
    assert!(pb_ollama.risk_summary.contains("暂存") && pb_ollama.risk_summary.contains("备份"));

    let hf_old = mk_node(
        "r4:hf:old_snapshots:H:\\hf",
        RingKind::ModelHub,
        "huggingface",
        "HuggingFace 历史旧版 Snapshot (2 个非 main 版本)",
        r"H:\hf",
        RestoreCostTier::L2,
        GovernanceAction::SameVolumeTrash,
    );
    let pb_hf = build_action_playbook(&hf_old, GovernanceAction::SameVolumeTrash);
    assert!(pb_hf.risk_summary.contains("暂存") && pb_hf.risk_summary.contains("备份"));
}

#[test]
fn test_system_path_detection_and_explorer_reveal_args() {
    use diskwarden::domains::container_vhdx::serialize_docker_bind_mounts;
    use diskwarden::foundation::guard::docker_mount::DockerMountRecord;
    use diskwarden::foundation::platform_fs::{
        build_explorer_raw_arg, is_system_path, normalize_windows_explorer_path, reveal_in_explorer,
    };

    // 1. 合法系统路径 vs 虚拟路径识别
    assert!(is_system_path(r"C:\Users\P16\.gradle\caches"));
    assert!(is_system_path("D:/work/project with spaces/a,b"));
    assert!(is_system_path(r"C:\"));
    assert!(is_system_path("C:"));
    assert!(is_system_path(r"\\?\C:\Users\P16\AppData\Roaming\Cursor"));
    assert!(is_system_path(r"\\server\share\models"));

    assert!(!is_system_path("docker://Containers"));
    assert!(!is_system_path("docker://Images"));
    assert!(!is_system_path("docker://Build Cache"));
    assert!(!is_system_path("docker://Local Volumes"));
    assert!(!is_system_path("https://example.com/foo"));
    assert!(!is_system_path(""));
    assert!(!is_system_path("   "));
    assert!(!is_system_path("relative/path/only"));

    // 2. 路径规范化与 explorer.exe 原生参数构造
    assert_eq!(
        normalize_windows_explorer_path(r"C:/Users/P16/.gradle/caches/"),
        r"C:\Users\P16\.gradle\caches"
    );
    assert_eq!(
        normalize_windows_explorer_path(r"\\?\C:\Program Files\Docker\"),
        r"C:\Program Files\Docker"
    );
    assert_eq!(
        normalize_windows_explorer_path(r"\\?\UNC\nas\models\qwen\"),
        r"\\nas\models\qwen"
    );
    assert_eq!(normalize_windows_explorer_path("c:"), r"C:\");
    assert_eq!(normalize_windows_explorer_path(r"C:\"), r"C:\");

    assert_eq!(
        build_explorer_raw_arg(r"C:\Users\P16\.gradle\caches", true),
        r#"/select,"C:\Users\P16\.gradle\caches""#
    );
    assert_eq!(
        build_explorer_raw_arg(r"C:\Program Files\测试,目录\docker_data.vhdx", true),
        r#"/select,"C:\Program Files\测试,目录\docker_data.vhdx""#
    );
    assert_eq!(build_explorer_raw_arg(r"C:\", true), r#""C:\""#);
    assert_eq!(
        build_explorer_raw_arg(r"\\nas\share", true),
        r#""\\nas\share""#
    );
    assert_eq!(
        build_explorer_raw_arg(r"C:\Users\P16", false),
        r#""C:\Users\P16""#
    );

    // 3. 虚拟路径不可用 Explorer 打开，应优雅返回错误
    assert!(reveal_in_explorer("docker://Containers").is_err());

    // 4. Docker Bind-Mount 序列化：运行中容器优先且自动去重
    let mounts = vec![
        DockerMountRecord {
            container_id: "c2".into(),
            container_name: "stopped-job".into(),
            state: "exited".into(),
            is_running: false,
            host_source: PathBuf::from(r"H:\run\old_round"),
            destination: "/data".into(),
        },
        DockerMountRecord {
            container_id: "c1".into(),
            container_name: "active-worker".into(),
            state: "running".into(),
            is_running: true,
            host_source: PathBuf::from(r"H:\run\round23"),
            destination: "/workspace".into(),
        },
        DockerMountRecord {
            container_id: "c1".into(),
            container_name: "active-worker".into(),
            state: "running".into(),
            is_running: true,
            host_source: PathBuf::from(r"h:\run\round23\"),
            destination: "/workspace".into(),
        },
    ];
    let serialized = serialize_docker_bind_mounts(&mounts);
    let parsed: Vec<serde_json::Value> = serde_json::from_str(&serialized).unwrap();
    assert_eq!(parsed.len(), 2, "重复的宿主机挂载条目应去重");
    assert_eq!(parsed[0]["container"], "active-worker");
    assert_eq!(parsed[0]["running"], true);
    assert!(is_system_path(parsed[0]["host"].as_str().unwrap()));
    assert_eq!(parsed[1]["container"], "stopped-job");
}

#[test]
fn test_nonexistent_path_exists_cache_and_reveal_refusal() {
    use diskwarden::foundation::platform_fs::{
        invalidate_path_exists_cache, invalidate_path_exists_entry, reveal_in_explorer,
        system_path_exists, system_path_exists_cached,
    };

    let tmp = TempDir::new().unwrap();
    let orig_dir = tmp.path().join("workspaceStorage").join("deadbeef01");
    let trash_dir = tmp.path().join(".diskwarden-trash").join("01_deadbeef01");
    fs::create_dir_all(&orig_dir).unwrap();
    fs::create_dir_all(trash_dir.parent().unwrap()).unwrap();

    let orig_str = orig_dir.to_string_lossy().into_owned();
    let trash_str = trash_dir.to_string_lossy().into_owned();

    // 1. 虚拟路径永不视为存在
    assert!(!system_path_exists("docker://Containers"));
    assert!(!system_path_exists_cached("docker://Containers"));

    // 2. 移入暂存前：原目录存在，暂存目标尚不存在
    invalidate_path_exists_cache();
    assert!(system_path_exists(&orig_str));
    assert!(system_path_exists_cached(&orig_str));
    assert!(!system_path_exists(&trash_str));
    assert!(!system_path_exists_cached(&trash_str));

    // 3. 模拟同盘瞬移进 .diskwarden-trash 后：原目录已不存在，暂存目录存在
    fs::rename(&orig_dir, &trash_dir).unwrap();
    assert!(!system_path_exists(&orig_str));
    assert!(system_path_exists(&trash_str));

    // 精确失效单条缓存后，缓存视图立即反映真实磁盘状态
    invalidate_path_exists_entry(&orig_str);
    invalidate_path_exists_entry(&trash_str);
    assert!(!system_path_exists_cached(&orig_str));
    assert!(system_path_exists_cached(&trash_str));

    // 4. 原目录已不存在时，reveal_in_explorer 必须拒绝打开（不再回退打开上级目录）
    let err = reveal_in_explorer(&orig_str).expect_err("已不存在的原目录不应被 Explorer 打开");
    assert!(
        err.contains("已不存在"),
        "错误信息应明确提示路径已不存在，实际: {err}"
    );

    // 5. 模拟撤销还原 + 全量缓存失效：原目录恢复为可点击，暂存路径转为不存在
    fs::rename(&trash_dir, &orig_dir).unwrap();
    invalidate_path_exists_cache();
    assert!(system_path_exists_cached(&orig_str));
    assert!(!system_path_exists_cached(&trash_str));
}

#[test]
fn test_v3_drive_and_tier_ring_filtering() {
    use diskwarden::gui::tab_rings::{
        extract_drive_key, node_belongs_to_drive, node_matches_filters,
    };
    use diskwarden::gui::TierFilter;

    // 1. 盘符提取与规范化
    assert_eq!(extract_drive_key(r"C:\Users\P16\.codex").as_deref(), Some("C:"));
    assert_eq!(extract_drive_key("d:/dh-stage143-f16/src").as_deref(), Some("D:"));
    assert_eq!(extract_drive_key(r"\\?\e:\models\qwen.gguf").as_deref(), Some("E:"));
    assert_eq!(extract_drive_key("f:").as_deref(), Some("F:"));
    assert_eq!(extract_drive_key(r"G:\").as_deref(), Some("G:"));
    assert_eq!(extract_drive_key("/var/tmp/cache").as_deref(), Some("/"));
    assert_eq!(extract_drive_key("docker://Containers"), None);
    assert_eq!(extract_drive_key(r"\\nas\share\models"), None);
    assert_eq!(extract_drive_key(r"\\?\UNC\nas\share\models"), None);
    assert_eq!(extract_drive_key(""), None);
    assert_eq!(extract_drive_key("a:relative"), None);

    let make_node = |id: &str, ring: RingKind, path: &str, tier: RestoreCostTier| GovernanceNode {
        id: id.into(),
        ring,
        provider_id: "test".into(),
        name: id.into(),
        path: path.into(),
        logical_bytes: 1024,
        disk_bytes: 1024,
        reclaimable_bytes: 1024,
        cluster_waste_bytes: 0,
        file_count: 1,
        ntfs_compressed: false,
        deep_latest_mtime: 0.0,
        thermal: ThermalTier::Cold,
        initial_tier: tier,
        effective_tier: tier,
        recommended_action: GovernanceAction::FastPurge,
        available_actions: vec![GovernanceAction::FastPurge],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 0,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: String::new(),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };

    // 2. 普通节点 + 跨盘 member_paths + Docker 虚拟节点关联 docker_vhdx_path
    let c_temp = make_node("c_temp", RingKind::PatternAndCaches, r"C:\Users\P16\AppData\Local\Temp", RestoreCostTier::L0);
    assert!(node_belongs_to_drive(&c_temp, "c:"));
    assert!(node_belongs_to_drive(&c_temp, r"C:\"));
    assert!(!node_belongs_to_drive(&c_temp, "D:"));

    let mut cross_dup = make_node("dup_model", RingKind::ModelHub, r"C:\models\a.gguf", RestoreCostTier::L2);
    cross_dup.member_paths = vec![r"C:\models\a.gguf".into(), r"E:\models\a.gguf".into()];
    assert!(node_belongs_to_drive(&cross_dup, "C:"));
    assert!(node_belongs_to_drive(&cross_dup, "E:"));
    assert!(!node_belongs_to_drive(&cross_dup, "D:"));

    let mut docker_node = make_node("docker_cache", RingKind::ContainerVhdx, "docker://Build Cache", RestoreCostTier::L2);
    docker_node.metadata.insert(
        "docker_vhdx_path".into(),
        r"H:\Docker\wsl\disk\docker_data.vhdx".into(),
    );
    assert!(node_belongs_to_drive(&docker_node, "H:"));
    assert!(!node_belongs_to_drive(&docker_node, "C:"));

    // 3. 父子节点联动 + 多维组合过滤（磁盘 × 五环 × 等级 × 关键词）
    let mut cursor_parent = make_node(
        "cursor",
        RingKind::AgentState,
        r"C:\Users\P16\AppData\Roaming\Cursor",
        RestoreCostTier::L3,
    );
    let cursor_c_l0 = make_node(
        "cursor_logs",
        RingKind::AgentState,
        r"C:\Users\P16\AppData\Roaming\Cursor\logs",
        RestoreCostTier::L0,
    );
    let cursor_d_relocated = make_node(
        "cursor_cache_d",
        RingKind::AgentState,
        r"D:\DiskWarden-Storage\Cursor_Cache",
        RestoreCostTier::L2,
    );
    cursor_parent.children = vec![cursor_c_l0, cursor_d_relocated];

    // 过滤 C: + L0：父节点为 L3，但存在 C: 盘 L0 子节点，父节点应保留以便展开查看
    assert!(node_matches_filters(
        &cursor_parent,
        None,
        TierFilter::L0,
        Some("C:"),
        ""
    ));
    // 过滤 D: + L0：D: 盘子节点为 L2，不存在 D: 盘 L0 子节点，应隐藏
    assert!(!node_matches_filters(
        &cursor_parent,
        None,
        TierFilter::L0,
        Some("D:"),
        ""
    ));
    // 过滤 D: + L2：D: 盘存在跨盘迁移子节点，应保留父节点以便展开查看该 D: 子节点
    assert!(node_matches_filters(
        &cursor_parent,
        Some(RingKind::AgentState),
        TierFilter::L2,
        Some("D:"),
        ""
    ));
    // 过滤 F:（无任何匹配节点/子节点）：应隐藏
    assert!(!node_matches_filters(
        &cursor_parent,
        None,
        TierFilter::All,
        Some("F:"),
        ""
    ));
}

#[test]
fn test_v3_quick_select_toggle_and_solid_filter_styles() {
    use diskwarden::foundation::types::LockEvidence;
    use diskwarden::gui::tab_rings::{
        collect_quick_select_targets, is_quick_select_active, toggle_quick_select,
    };
    use diskwarden::gui::theme_icons::{
        ring_solid_style, tier_filter_solid_style, SOLID_AMBER, SOLID_BLUE, SOLID_CYAN,
        SOLID_EMERALD, SOLID_ROSE, SOLID_VIOLET,
    };
    use diskwarden::gui::TierFilter;
    use eframe::egui::Color32;

    let make_node = |id: &str,
                     ring: RingKind,
                     path: &str,
                     tier: RestoreCostTier,
                     action: GovernanceAction| GovernanceNode {
        id: id.into(),
        ring,
        provider_id: "test".into(),
        name: id.into(),
        path: path.into(),
        logical_bytes: 4096,
        disk_bytes: 4096,
        reclaimable_bytes: 4096,
        cluster_waste_bytes: 0,
        file_count: 1,
        ntfs_compressed: false,
        deep_latest_mtime: 0.0,
        thermal: ThermalTier::Cold,
        initial_tier: tier,
        effective_tier: tier,
        recommended_action: action,
        available_actions: vec![action],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 0,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: String::new(),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };

    // 1. 构造多环、多盘、含硬阻断与第一环父子节点的测试集
    let mut cursor_parent = make_node(
        "r1_cursor",
        RingKind::AgentState,
        r"C:\Users\P16\AppData\Roaming\Cursor",
        RestoreCostTier::L3,
        GovernanceAction::NtfsCompress,
    );
    let cursor_l0 = make_node(
        "r1_cursor_logs",
        RingKind::AgentState,
        r"C:\Users\P16\AppData\Roaming\Cursor\logs",
        RestoreCostTier::L0,
        GovernanceAction::FastPurge,
    );
    cursor_parent.children = vec![cursor_l0];

    let temp_l0 = make_node(
        "r3_temp_c",
        RingKind::PatternAndCaches,
        r"C:\Users\P16\AppData\Local\Temp\flutter_tools.1",
        RestoreCostTier::L0,
        GovernanceAction::FastPurge,
    );
    let retain_d = make_node(
        "r3_retain_d",
        RingKind::PatternAndCaches,
        r"D:\ws\app\.dart_tool\flutter_build",
        RestoreCostTier::L0,
        GovernanceAction::RetainLatestN,
    );
    let mut locked_l0 = make_node(
        "r3_locked_l0",
        RingKind::PatternAndCaches,
        r"C:\Users\P16\AppData\Local\Temp\locked_dir",
        RestoreCostTier::L0,
        GovernanceAction::FastPurge,
    );
    locked_l0.lock_evidence.push(LockEvidence {
        kind: LockKind::ProcessCmdline,
        is_hard_blocker: true,
        summary: "PID 1234 正在使用".into(),
        detail: String::new(),
        pid: Some(1234),
        parent_pid: None,
        process_name: Some("tool.exe".into()),
        command_line: None,
        is_orphan_reapable: false,
        container_name: None,
        container_running: false,
        ref_file: None,
        ref_line: None,
        ref_snippet: None,
    });
    let manual_l2 = make_node(
        "r2_manual_d",
        RingKind::AgentSprawl,
        r"D:\sandbox\old",
        RestoreCostTier::L2,
        GovernanceAction::SameVolumeTrash,
    );

    let nodes = vec![cursor_parent, temp_l0, retain_d, locked_l0, manual_l2.clone()];

    // 2. 收集目标应展开 AgentState 子节点并排除硬阻断项
    let l0_all = collect_quick_select_targets(&nodes, None, Some(RestoreCostTier::L0), None);
    assert_eq!(l0_all.len(), 3);
    assert!(l0_all.iter().any(|n| n.id == "r1_cursor_logs"));
    assert!(l0_all.iter().any(|n| n.id == "r3_temp_c"));
    assert!(l0_all.iter().any(|n| n.id == "r3_retain_d"));
    assert!(!l0_all.iter().any(|n| n.id == "r3_locked_l0"));

    // 按盘符过滤仅命中对应磁盘
    let l0_c = collect_quick_select_targets(&nodes, Some("C:"), Some(RestoreCostTier::L0), None);
    assert_eq!(l0_c.len(), 2);
    let l0_f = collect_quick_select_targets(&nodes, Some("F:"), Some(RestoreCostTier::L0), None);
    assert!(l0_f.is_empty());

    let retain_all =
        collect_quick_select_targets(&nodes, None, None, Some(GovernanceAction::RetainLatestN));
    assert_eq!(retain_all.len(), 1);
    assert_eq!(retain_all[0].id, "r3_retain_d");

    // 3. Toggle 开关行为：首次点击全选，再次点击仅取消该批次并保留其它手动勾选
    let mut selected = HashMap::new();
    let mut overrides = HashMap::new();
    selected.insert(
        manual_l2.id.clone(),
        (manual_l2.clone(), GovernanceAction::SameVolumeTrash),
    );

    assert!(!is_quick_select_active(&l0_all, &selected));
    assert!(!is_quick_select_active(&l0_f, &selected), "空目标集永不激活");

    // 首次点击 L0 -> 激活，选中全部 3 项 L0（同时保留原手动 L2 项）
    assert!(toggle_quick_select(&l0_all, &mut selected, &mut overrides));
    assert!(is_quick_select_active(&l0_all, &selected));
    assert!(is_quick_select_active(&retain_all, &selected));
    assert_eq!(selected.len(), 4);

    // 手动取消其中 1 项 -> L0 立即退回未激活态
    selected.remove("r3_temp_c");
    assert!(!is_quick_select_active(&l0_all, &selected));
    assert!(is_quick_select_active(&retain_all, &selected));

    // 点击保留最新 N 项裁剪 -> 因已选中，应反选该项
    assert!(!toggle_quick_select(&retain_all, &mut selected, &mut overrides));
    assert!(!is_quick_select_active(&retain_all, &selected));
    assert!(!selected.contains_key("r3_retain_d"));

    // 再次点击 L0 -> 补齐全部 3 项 L0
    assert!(toggle_quick_select(&l0_all, &mut selected, &mut overrides));
    assert!(is_quick_select_active(&l0_all, &selected));

    // 再次点击 L0 -> 仅取消 3 项 L0，手动 L2 项保持勾选
    assert!(!toggle_quick_select(&l0_all, &mut selected, &mut overrides));
    assert!(!is_quick_select_active(&l0_all, &selected));
    assert_eq!(selected.len(), 1);
    assert!(selected.contains_key("r2_manual_d"));

    // 4. 校验五环与恢复等级实色表均采用高对比实色背景 + 白色文字
    assert_eq!(ring_solid_style(RingKind::AgentState).0, SOLID_BLUE);
    assert_eq!(ring_solid_style(RingKind::AgentSprawl).0, SOLID_EMERALD);
    assert_eq!(ring_solid_style(RingKind::PatternAndCaches).0, SOLID_CYAN);
    assert_eq!(ring_solid_style(RingKind::ModelHub).0, SOLID_VIOLET);
    assert_eq!(ring_solid_style(RingKind::ContainerVhdx).0, SOLID_AMBER);
    for rk in RingKind::ALL {
        assert_eq!(ring_solid_style(rk).2, Color32::WHITE);
    }

    assert_eq!(tier_filter_solid_style(TierFilter::All).0, SOLID_BLUE);
    assert_eq!(tier_filter_solid_style(TierFilter::L0).0, SOLID_CYAN);
    assert_eq!(tier_filter_solid_style(TierFilter::L2).0, SOLID_AMBER);
    assert_eq!(tier_filter_solid_style(TierFilter::L3).0, SOLID_VIOLET);
    assert_eq!(tier_filter_solid_style(TierFilter::LockedOnly).0, SOLID_ROSE);
    for tf in [
        TierFilter::All,
        TierFilter::L0,
        TierFilter::L2,
        TierFilter::L3,
        TierFilter::LockedOnly,
    ] {
        assert_eq!(tier_filter_solid_style(tf).2, Color32::WHITE);
    }
}

#[test]
fn test_v3_modal_header_and_footer_layout_geometry() {
    use diskwarden::gui::theme_icons::{
        modal_footer_bar, modal_header_bar, styled_btn, ACCENT_BLUE, ACCENT_BLUE_TEXT, BG_CARD,
        BG_CONTROL, BORDER_CONTROL, TEXT_PRIMARY,
    };
    use eframe::egui::{
        self, Align2, Color32, CornerRadius, Frame, Margin, Pos2, RawInput, Rect, Stroke, Vec2,
    };

    let ctx = egui::Context::default();
    let mut win_rect = Rect::NOTHING;
    let mut copy_rect = Rect::NOTHING;
    let mut close_rect = Rect::NOTHING;
    let mut footer_btn_rect = Rect::NOTHING;
    let mut header_title_rect = Rect::NOTHING;
    let mut close_triggered = false;

    // 前 2 帧让居中 Window 完成尺寸与锚点收敛，第 3 帧悬停、第 4 帧按下、第 5 帧释放模拟真实点击关闭按钮
    for frame_idx in 0..5 {
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1380.0, 880.0))),
            ..Default::default()
        };
        if frame_idx == 2 {
            let click_pos = close_rect.center();
            input.events.push(egui::Event::PointerMoved(click_pos));
        } else if frame_idx == 3 {
            let click_pos = close_rect.center();
            input.events.push(egui::Event::PointerMoved(click_pos));
            input.events.push(egui::Event::PointerButton {
                pos: click_pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            });
        } else if frame_idx == 4 {
            let click_pos = close_rect.center();
            input.events.push(egui::Event::PointerMoved(click_pos));
            input.events.push(egui::Event::PointerButton {
                pos: click_pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            });
        }

        let _ = ctx.run(input, |ctx| {
            let resp = egui::Window::new("建议实施步骤 · Governance Action Playbook")
                .title_bar(false)
                .collapsible(false)
                .resizable(true)
                .default_width(820.0)
                .min_width(640.0)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .frame(
                    Frame::new()
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0, BORDER_CONTROL))
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::same(16)),
                )
                .show(ctx, |ui| {
                    let header_start = ui.cursor().min;
                    let closed = modal_header_bar(
                        ui,
                        "建议实施步骤 · Governance Action Playbook",
                        |ui| {
                            let r = ui.add(styled_btn(
                                "复制全部步骤 (Markdown)",
                                BG_CONTROL,
                                BORDER_CONTROL,
                                TEXT_PRIMARY,
                            ));
                            copy_rect = r.rect;
                            // 估算最右侧关闭按钮位置（紧邻 copy_rect 右侧）
                            close_rect = Rect::from_min_max(
                                Pos2::new(copy_rect.right() + 7.0, copy_rect.top()),
                                Pos2::new(ui.max_rect().right(), copy_rect.bottom()),
                            );
                        },
                    );
                    header_title_rect = Rect::from_min_size(header_start, Vec2::new(300.0, 28.0));
                    if closed {
                        close_triggered = true;
                    }

                    ui.allocate_space(Vec2::new(788.0, 260.0));

                    modal_footer_bar(ui, |ui| {
                        let r = ui.add(styled_btn(
                            "进入预检：极速直删 (fast_purge)",
                            ACCENT_BLUE,
                            ACCENT_BLUE_TEXT,
                            Color32::WHITE,
                        ));
                        footer_btn_rect = r.rect;
                    });
                });
            if let Some(ir) = resp {
                win_rect = ir.response.rect;
            }
        });
    }

    assert!(win_rect.width() >= 640.0, "win_rect={win_rect:?}");
    // 1. 非内容操作（复制 Markdown + 关闭）应位于弹窗右上角，且与标题不重叠、位于同一顶栏水平带
    assert!(
        copy_rect.left() > header_title_rect.right(),
        "copy_rect={copy_rect:?} 应位于标题右侧，避免重叠 (header_title_rect={header_title_rect:?})"
    );
    assert!(
        close_rect.left() > copy_rect.right(),
        "关闭按钮应在复制按钮最右侧: copy={copy_rect:?}, close={close_rect:?}"
    );
    assert!(
        (win_rect.right() - 16.0 - close_rect.right()).abs() <= 4.0,
        "关闭按钮应贴合弹窗右上角内边距: win={win_rect:?}, close={close_rect:?}"
    );
    assert!(
        copy_rect.center().y < win_rect.top() + 60.0,
        "复制按钮应位于顶栏而非底部: copy={copy_rect:?}, win={win_rect:?}"
    );
    // 2. 内容操作（进入预检）保留在底部右侧
    assert!(
        footer_btn_rect.center().y > win_rect.bottom() - 60.0,
        "内容操作按钮应留在底部栏: footer={footer_btn_rect:?}, win={win_rect:?}"
    );
    assert!(
        (win_rect.right() - 16.0 - footer_btn_rect.right()).abs() <= 4.0,
        "底部内容操作应右对齐: footer={footer_btn_rect:?}, win={win_rect:?}"
    );
    // 3. 点击右上角关闭按钮应触发关闭返回 true
    assert!(close_triggered, "点击右上角关闭按钮应触发 modal_header_bar 返回 true");
}

#[test]
fn test_v3_button_tooltips_coverage_and_disabled_hover() {
    use diskwarden::foundation::types::{DriveWatermarkStatus, RingSummary, WatermarkLevel};
    use diskwarden::gui::theme_icons::{
        setup_theme, styled_btn, ActiveTab, ACCENT_BLUE, ACCENT_BLUE_TEXT, BG_CONTROL,
        BORDER_CONTROL, TEXT_MUTED,
    };
    use diskwarden::gui::tooltips::{
        active_tab_guide, btn_tip, btn_tip_disabled, drive_capsule_guide, governance_action_guide,
        ring_filter_guide, tier_badge_button_guide, tier_filter_guide,
    };
    use diskwarden::gui::TierFilter;
    use eframe::egui::{self, Color32, Pos2, RawInput, Rect, Vec2};

    // 1. 十一大治理策略均具备完整的标题、作用与用法说明
    let all_actions = [
        GovernanceAction::FastPurge,
        GovernanceAction::SameVolumeTrash,
        GovernanceAction::RetainLatestN,
        GovernanceAction::SafeQuarantine,
        GovernanceAction::RelocateJunction,
        GovernanceAction::HardlinkDedup,
        GovernanceAction::NtfsCompress,
        GovernanceAction::SqliteVacuum,
        GovernanceAction::VhdxCompactElevated,
        GovernanceAction::GitWorktreePrune,
        GovernanceAction::ManualOnly,
    ];
    for act in all_actions {
        let g = governance_action_guide(act);
        assert!(!g.title.is_empty(), "{act:?} 缺少标题");
        assert!(!g.effect.is_empty(), "{act:?} 缺少作用说明");
        assert!(!g.usage.is_empty(), "{act:?} 缺少用法说明");
    }

    // 2. 五环、恢复等级、分区胶囊与主导航页均具备完整引导文案
    let sample_summary = RingSummary {
        ring: "pattern_and_caches".into(),
        label: "临时与构建缓存".into(),
        node_count: 12,
        total_disk_bytes: 32 * 1024 * 1024 * 1024,
        total_reclaimable_bytes: 16 * 1024 * 1024 * 1024,
        l0_bytes: 8 * 1024 * 1024 * 1024,
        l2_bytes: 8 * 1024 * 1024 * 1024,
        l3_bytes: 0,
        locked_count: 1,
    };
    for rk in RingKind::ALL {
        for active in [false, true] {
            let g = ring_filter_guide(rk, active, Some(&sample_summary));
            assert!(!g.title.is_empty() && !g.effect.is_empty() && !g.usage.is_empty());
        }
    }
    for tf in [
        TierFilter::All,
        TierFilter::L0,
        TierFilter::L2,
        TierFilter::L3,
        TierFilter::LockedOnly,
    ] {
        for active in [false, true] {
            let g = tier_filter_guide(tf, active, Some(1024 * 1024 * 1024));
            assert!(!g.title.is_empty() && !g.effect.is_empty() && !g.usage.is_empty());
        }
    }
    for tier in [RestoreCostTier::L0, RestoreCostTier::L2, RestoreCostTier::L3] {
        let g = tier_badge_button_guide(tier, GovernanceAction::SameVolumeTrash);
        assert!(!g.title.is_empty() && !g.effect.is_empty() && !g.usage.is_empty());
    }
    let drive = DriveWatermarkStatus {
        drive: "C:".into(),
        root: r"C:\".into(),
        total_bytes: 500 * 1024 * 1024 * 1024,
        free_bytes: 19 * 1024 * 1024 * 1024,
        used_percent: 96.2,
        level: WatermarkLevel::Warning,
        warning_threshold_gb: 20,
        critical_threshold_gb: 10,
    };
    let dg_inactive = drive_capsule_guide(&drive, false);
    let dg_active = drive_capsule_guide(&drive, true);
    assert!(dg_inactive.title.contains("C:") && dg_inactive.effect.contains("96.2%"));
    assert!(dg_active.usage.contains("取消"));

    for tab in [
        ActiveTab::Rings,
        ActiveTab::AuditHistory,
        ActiveTab::TrashBackup,
        ActiveTab::GuardianRules,
        ActiveTab::Archive,
    ] {
        let g = active_tab_guide(tab);
        assert!(!g.title.is_empty() && !g.effect.is_empty() && !g.usage.is_empty());
    }

    // 3. 无头 egui 交互验证：启用态与禁用态按钮在悬停后均可真实弹出 Tooltip
    let ctx = egui::Context::default();
    setup_theme(&ctx);
    let mut enabled_rect = Rect::NOTHING;
    let mut disabled_rect = Rect::NOTHING;
    let mut enabled_tip_opened = false;
    let mut disabled_tip_opened = false;

    let run_frame = |ctx: &egui::Context,
                     time: f64,
                     hover_pos: Option<Pos2>,
                     e_rect: &mut Rect,
                     d_rect: &mut Rect,
                     e_open: &mut bool,
                     d_open: &mut bool| {
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1200.0, 800.0))),
            time: Some(time),
            ..Default::default()
        };
        if let Some(p) = hover_pos {
            input.events.push(egui::Event::PointerMoved(p));
        }
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let r1 = btn_tip(
                    ui.add(styled_btn("测试启用按钮", ACCENT_BLUE, ACCENT_BLUE_TEXT, Color32::WHITE)),
                    "测试启用按钮",
                    "执行某项治理动作。",
                    "直接点击即可触发。",
                );
                *e_rect = r1.rect;
                if r1.is_tooltip_open() {
                    *e_open = true;
                }
                ui.add_space(20.0);
                let r2 = btn_tip_disabled(
                    ui.add_enabled(
                        false,
                        styled_btn("测试禁用按钮", BG_CONTROL, BORDER_CONTROL, TEXT_MUTED),
                    ),
                    "测试禁用按钮",
                    "对已勾选项发起预检。",
                    "先勾选至少 1 项再点击。",
                    "当前未勾选任何治理项。",
                );
                *d_rect = r2.rect;
                if r2.is_tooltip_open() {
                    *d_open = true;
                }
            });
        });
    };

    // 第 1 帧完成布局
    run_frame(&ctx, 0.0, None, &mut enabled_rect, &mut disabled_rect, &mut enabled_tip_opened, &mut disabled_tip_opened);
    // 悬停启用按钮并超过 tooltip_delay (0.25s)
    run_frame(&ctx, 1.0, Some(enabled_rect.center()), &mut enabled_rect, &mut disabled_rect, &mut enabled_tip_opened, &mut disabled_tip_opened);
    run_frame(&ctx, 1.5, None, &mut enabled_rect, &mut disabled_rect, &mut enabled_tip_opened, &mut disabled_tip_opened);
    run_frame(&ctx, 1.6, None, &mut enabled_rect, &mut disabled_rect, &mut enabled_tip_opened, &mut disabled_tip_opened);
    assert!(enabled_tip_opened, "启用态按钮悬停应弹出 Tooltip");

    // 悬停禁用按钮并超过 tooltip_delay
    run_frame(&ctx, 3.0, Some(disabled_rect.center()), &mut enabled_rect, &mut disabled_rect, &mut enabled_tip_opened, &mut disabled_tip_opened);
    run_frame(&ctx, 3.6, None, &mut enabled_rect, &mut disabled_rect, &mut enabled_tip_opened, &mut disabled_tip_opened);
    run_frame(&ctx, 3.7, None, &mut enabled_rect, &mut disabled_rect, &mut enabled_tip_opened, &mut disabled_tip_opened);
    assert!(disabled_tip_opened, "禁用态按钮悬停也必须弹出 Tooltip（含禁用原因）");
}

#[test]
fn test_v3_batch_strategy_modification_and_visible_rows() {
    use diskwarden::gui::tab_rings::{
        apply_batch_strategy, collect_batch_strategy_candidates, collect_visible_rows,
        effective_node_action, node_allows_action, reset_batch_strategy, BatchStrategyOutcome,
    };
    use diskwarden::gui::TierFilter;
    use std::collections::{HashMap, HashSet};

    let make_node = |id: &str,
                     ring: RingKind,
                     path: &str,
                     disk: u64,
                     rec: GovernanceAction,
                     avail: Vec<GovernanceAction>|
     -> GovernanceNode {
        GovernanceNode {
            id: id.into(),
            ring,
            provider_id: "test_provider".into(),
            name: id.into(),
            path: path.into(),
            logical_bytes: disk,
            disk_bytes: disk,
            reclaimable_bytes: disk,
            cluster_waste_bytes: 0,
            file_count: 10,
            ntfs_compressed: false,
            deep_latest_mtime: 0.0,
            thermal: ThermalTier::Cold,
            initial_tier: RestoreCostTier::L2,
            effective_tier: RestoreCostTier::L2,
            recommended_action: rec,
            available_actions: avail,
            clear_children_only: false,
            retain_keep_n: None,
            retain_hash_dirs_only: false,
            min_age_hours: 0,
            keep_file_globs: Vec::new(),
            member_paths: Vec::new(),
            lock_evidence: Vec::new(),
            notes: String::new(),
            warnings: Vec::new(),
            children: Vec::new(),
            metadata: HashMap::new(),
        }
    };

    let sb1 = make_node(
        "sb1",
        RingKind::AgentSprawl,
        r"H:\run\dl11\w1339",
        4_000,
        GovernanceAction::SameVolumeTrash,
        vec![
            GovernanceAction::SameVolumeTrash,
            GovernanceAction::FastPurge,
            GovernanceAction::NtfsCompress,
        ],
    );
    let sb2 = make_node(
        "sb2",
        RingKind::AgentSprawl,
        r"H:\run\dl11\lease1301",
        2_000,
        GovernanceAction::SameVolumeTrash,
        vec![
            GovernanceAction::SameVolumeTrash,
            GovernanceAction::FastPurge,
            GovernanceAction::NtfsCompress,
        ],
    );
    let mut pw = make_node(
        "playwright",
        RingKind::AgentSprawl,
        r"C:\Users\P16\AppData\Local\ms-playwright",
        600,
        GovernanceAction::ManualOnly,
        vec![GovernanceAction::ManualOnly],
    );
    pw.children.push(make_node(
        "pw_old_chromium",
        RingKind::AgentSprawl,
        r"C:\Users\P16\AppData\Local\ms-playwright\chromium-1000",
        500,
        GovernanceAction::SameVolumeTrash,
        vec![
            GovernanceAction::SameVolumeTrash,
            GovernanceAction::FastPurge,
        ],
    ));

    let all_nodes = vec![sb1.clone(), sb2.clone(), pw.clone()];

    // 1. 可见行收集遵循排序与展开层级
    let mut expanded = HashSet::new();
    let vis_collapsed = collect_visible_rows(
        &all_nodes,
        Some(RingKind::AgentSprawl),
        TierFilter::All,
        None,
        "",
        &expanded,
    );
    assert_eq!(vis_collapsed.len(), 3);
    assert_eq!(vis_collapsed[0].id, "sb1");
    assert_eq!(vis_collapsed[1].id, "sb2");
    assert_eq!(vis_collapsed[2].id, "playwright");

    expanded.insert("playwright".to_string());
    let vis_expanded = collect_visible_rows(
        &all_nodes,
        Some(RingKind::AgentSprawl),
        TierFilter::All,
        None,
        "",
        &expanded,
    );
    assert_eq!(vis_expanded.len(), 4);
    assert_eq!(vis_expanded[3].id, "pw_old_chromium");

    // 2. 候选批量策略统计准确性
    let cands = collect_batch_strategy_candidates(&vis_collapsed);
    assert!(cands.contains(&(GovernanceAction::SameVolumeTrash, 2)));
    assert!(cands.contains(&(GovernanceAction::FastPurge, 2)));
    assert!(cands.contains(&(GovernanceAction::NtfsCompress, 2)));
    assert!(cands.contains(&(GovernanceAction::ManualOnly, 1)));
    assert!(!node_allows_action(&pw, GovernanceAction::FastPurge));

    // 3. 批量修改策略严格尊重 available_actions 安全约束，并同步更新 selected_nodes
    let mut overrides = HashMap::new();
    let mut selected = HashMap::new();
    selected.insert(
        sb1.id.clone(),
        (sb1.clone(), GovernanceAction::SameVolumeTrash),
    );
    selected.insert(pw.id.clone(), (pw.clone(), GovernanceAction::ManualOnly));

    let out = apply_batch_strategy(
        &vis_collapsed,
        GovernanceAction::FastPurge,
        &mut overrides,
        &mut selected,
    );
    assert_eq!(
        out,
        BatchStrategyOutcome {
            updated: 2,
            unchanged: 0,
            skipped_unsupported: 1,
        }
    );
    assert_eq!(
        effective_node_action(&sb1, &overrides),
        GovernanceAction::FastPurge
    );
    assert_eq!(
        effective_node_action(&sb2, &overrides),
        GovernanceAction::FastPurge
    );
    // ManualOnly 节点绝不可被强制覆盖为 FastPurge
    assert_eq!(
        effective_node_action(&pw, &overrides),
        GovernanceAction::ManualOnly
    );
    assert_eq!(selected["sb1"].1, GovernanceAction::FastPurge);
    assert_eq!(selected["playwright"].1, GovernanceAction::ManualOnly);

    // 4. 重复套用同策略应计为 unchanged
    let out_repeat = apply_batch_strategy(
        &vis_collapsed,
        GovernanceAction::FastPurge,
        &mut overrides,
        &mut selected,
    );
    assert_eq!(
        out_repeat,
        BatchStrategyOutcome {
            updated: 0,
            unchanged: 2,
            skipped_unsupported: 1,
        }
    );

    // 5. 批量恢复默认推荐策略并同步 selected_nodes
    let reset_cnt = reset_batch_strategy(&vis_collapsed, &mut overrides, &mut selected);
    assert_eq!(reset_cnt, 2);
    assert!(overrides.is_empty());
    assert_eq!(selected["sb1"].1, GovernanceAction::SameVolumeTrash);
}

#[test]
fn test_v3_hover_reveal_combo_popup_persistence_and_sidebar_geometry() {
    use diskwarden::gui::theme_icons::{
        paint_sidebar_toggle_icon, setup_theme, sleek_tristate_checkbox, TriCheckState,
    };
    use diskwarden::gui::{SIDEBAR_COLLAPSED_WIDTH, SIDEBAR_EXPANDED_WIDTH};
    use eframe::egui::{self, Pos2, RawInput, Rect, Vec2};

    assert!(SIDEBAR_EXPANDED_WIDTH > SIDEBAR_COLLAPSED_WIDTH);
    assert!(SIDEBAR_COLLAPSED_WIDTH >= 52.0 && SIDEBAR_COLLAPSED_WIDTH <= 72.0);

    let ctx = egui::Context::default();
    setup_theme(&ctx);

    let mut chosen = GovernanceAction::SameVolumeTrash;
    let mut row_rect = Rect::NOTHING;
    let mut combo_rect = Rect::NOTHING;
    let mut popup_option_rect = Rect::NOTHING;
    let mut controls_shown = false;
    let mut combo_reported_open = false;

    let run_frame = |ctx: &egui::Context,
                     time: f64,
                     pointer_pos: Option<Pos2>,
                     click: Option<bool>,
                     chosen: &mut GovernanceAction,
                     row_rect: &mut Rect,
                     combo_rect: &mut Rect,
                     popup_option_rect: &mut Rect,
                     controls_shown: &mut bool,
                     combo_reported_open: &mut bool| {
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
            time: Some(time),
            ..Default::default()
        };
        if let Some(p) = pointer_pos {
            input.events.push(egui::Event::PointerMoved(p));
            if let Some(pressed) = click {
                input.events.push(egui::Event::PointerButton {
                    pos: p,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                });
            }
        }
        let _ = ctx.run(input, |ctx| {
            egui::SidePanel::left("test_nav")
                .exact_width(SIDEBAR_COLLAPSED_WIDTH)
                .show(ctx, |ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(28.0), egui::Sense::hover());
                    paint_sidebar_toggle_icon(ui.painter(), r, true, egui::Color32::WHITE);
                    let _ = sleek_tristate_checkbox(ui, TriCheckState::Indeterminate);
                });
            egui::CentralPanel::default().show(ctx, |ui| {
                let est = Rect::from_min_size(ui.cursor().min, Vec2::new(ui.available_width(), 44.0));
                let row_hovered = ui.rect_contains_pointer(est.intersect(ui.clip_rect()));
                let r = egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(8, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label("dl11\\w1339");
                            let (cell_rect, _) =
                                ui.allocate_exact_size(Vec2::new(230.0, 32.0), egui::Sense::hover());
                            let mut child = ui.new_child(egui::UiBuilder::new().max_rect(cell_rect));
                            let combo_id =
                                child.make_persistent_id(egui::Id::new(("act_sel", "row_1")));
                            let combo_open = egui::ComboBox::is_open(ctx, combo_id);
                            let show = row_hovered || combo_open;
                            *controls_shown = show;
                            *combo_reported_open = combo_open;
                            if show {
                                let resp = egui::ComboBox::from_id_salt(("act_sel", "row_1"))
                                    .width(170.0)
                                    .selected_text(chosen.label())
                                    .show_ui(&mut child, |ui| {
                                        let _ = ui.selectable_value(
                                            chosen,
                                            GovernanceAction::SameVolumeTrash,
                                            GovernanceAction::SameVolumeTrash.label(),
                                        );
                                        let opt_resp = ui.selectable_value(
                                            chosen,
                                            GovernanceAction::FastPurge,
                                            GovernanceAction::FastPurge.label(),
                                        );
                                        *popup_option_rect = opt_resp.rect;
                                    });
                                *combo_rect = resp.response.rect;
                                *combo_reported_open = egui::ComboBox::is_open(ctx, combo_id);
                            } else {
                                child.label(chosen.label());
                            }
                        });
                    });
                *row_rect = r.response.rect;
            });
        });
    };

    // 1. 指针不在行内：静默模式，不显示操作控件
    run_frame(
        &ctx,
        0.0,
        Some(Pos2::new(10.0, 700.0)),
        None,
        &mut chosen,
        &mut row_rect,
        &mut combo_rect,
        &mut popup_option_rect,
        &mut controls_shown,
        &mut combo_reported_open,
    );
    assert!(!controls_shown, "非悬停状态不应显示治理下拉框与步骤按钮");

    // 2. 鼠标移入该行：显示交互控件
    run_frame(
        &ctx,
        0.1,
        Some(row_rect.center()),
        None,
        &mut chosen,
        &mut row_rect,
        &mut combo_rect,
        &mut popup_option_rect,
        &mut controls_shown,
        &mut combo_reported_open,
    );
    assert!(controls_shown, "悬停行时应立即显示策略下拉框");
    assert!(combo_rect.is_positive());

    // 3. 点击 ComboBox 打开下拉菜单
    run_frame(
        &ctx,
        0.2,
        Some(combo_rect.center()),
        Some(true),
        &mut chosen,
        &mut row_rect,
        &mut combo_rect,
        &mut popup_option_rect,
        &mut controls_shown,
        &mut combo_reported_open,
    );
    run_frame(
        &ctx,
        0.25,
        Some(combo_rect.center()),
        Some(false),
        &mut chosen,
        &mut row_rect,
        &mut combo_rect,
        &mut popup_option_rect,
        &mut controls_shown,
        &mut combo_reported_open,
    );
    assert!(combo_reported_open, "点击后 ComboBox::is_open 必须精准识别为打开状态");

    // 4. 渲染弹出选项并把鼠标移出原行、落到弹出菜单的「极速直删」选项上
    run_frame(
        &ctx,
        0.3,
        Some(combo_rect.center()),
        None,
        &mut chosen,
        &mut row_rect,
        &mut combo_rect,
        &mut popup_option_rect,
        &mut controls_shown,
        &mut combo_reported_open,
    );
    assert!(popup_option_rect.is_positive(), "下拉弹出选项应完成布局");
    assert!(
        !row_rect.contains(popup_option_rect.center()),
        "测试场景应确保弹出选项位于原行之外，以验证不因移出原行而闪退"
    );

    // 指针移到原行外的弹出选项并点击选择 FastPurge
    run_frame(
        &ctx,
        0.35,
        Some(popup_option_rect.center()),
        None,
        &mut chosen,
        &mut row_rect,
        &mut combo_rect,
        &mut popup_option_rect,
        &mut controls_shown,
        &mut combo_reported_open,
    );
    assert!(controls_shown, "指针移入行外下拉菜单时控件必须保持显示不消失");
    run_frame(
        &ctx,
        0.4,
        Some(popup_option_rect.center()),
        Some(true),
        &mut chosen,
        &mut row_rect,
        &mut combo_rect,
        &mut popup_option_rect,
        &mut controls_shown,
        &mut combo_reported_open,
    );
    run_frame(
        &ctx,
        0.45,
        Some(popup_option_rect.center()),
        Some(false),
        &mut chosen,
        &mut row_rect,
        &mut combo_rect,
        &mut popup_option_rect,
        &mut controls_shown,
        &mut combo_reported_open,
    );
    assert_eq!(
        chosen,
        GovernanceAction::FastPurge,
        "点击行外下拉菜单选项后必须成功更新策略"
    );
}

#[test]
fn test_v3_drive_scoped_five_ring_and_tier_stats_sync() {
    use diskwarden::foundation::types::{FullGovernanceReport, LockEvidence, RingSummary};
    use diskwarden::gui::tab_rings::summarize_report_for_drive;

    let gb = 1024u64 * 1024 * 1024;
    let mb = 1024u64 * 1024;

    let mk = |id: &str,
              ring: RingKind,
              path: &str,
              disk: u64,
              reclaim: u64,
              tier: RestoreCostTier|
     -> GovernanceNode {
        GovernanceNode {
            id: id.into(),
            ring,
            provider_id: "test".into(),
            name: id.into(),
            path: path.into(),
            logical_bytes: disk,
            disk_bytes: disk,
            reclaimable_bytes: reclaim,
            cluster_waste_bytes: 0,
            file_count: 1,
            ntfs_compressed: false,
            deep_latest_mtime: 0.0,
            thermal: ThermalTier::Cold,
            initial_tier: tier,
            effective_tier: tier,
            recommended_action: GovernanceAction::SameVolumeTrash,
            available_actions: vec![GovernanceAction::SameVolumeTrash, GovernanceAction::FastPurge],
            clear_children_only: false,
            retain_keep_n: None,
            retain_hash_dirs_only: false,
            min_age_hours: 0,
            keep_file_globs: Vec::new(),
            member_paths: Vec::new(),
            lock_evidence: Vec::new(),
            notes: String::new(),
            warnings: Vec::new(),
            children: Vec::new(),
            metadata: HashMap::new(),
        }
    };

    // R1: Cursor 主目录在 C: (40 GB, 总可回收 6 GB)，其中 1 GB L0 与 3 GB L2 在 C:，另有 2 GB L2 跨盘迁移到 D:
    let mut cursor = mk(
        "r1_cursor",
        RingKind::AgentState,
        r"C:\Users\P16\AppData\Roaming\Cursor",
        40 * gb,
        6 * gb,
        RestoreCostTier::L3,
    );
    cursor.children = vec![
        mk(
            "r1_cursor_logs",
            RingKind::AgentState,
            r"C:\Users\P16\AppData\Roaming\Cursor\logs",
            gb,
            gb,
            RestoreCostTier::L0,
        ),
        mk(
            "r1_cursor_ws",
            RingKind::AgentState,
            r"C:\Users\P16\AppData\Roaming\Cursor\User\workspaceStorage",
            3 * gb,
            3 * gb,
            RestoreCostTier::L2,
        ),
        mk(
            "r1_cursor_d_cache",
            RingKind::AgentState,
            r"D:\DiskWarden-Storage\Cursor_Cache",
            2 * gb,
            2 * gb,
            RestoreCostTier::L2,
        ),
    ];

    // R2: H: 盘两个沙盒（1 个 L2 可回收 5 GB，1 个 L3 活锁保护 10 GB）
    let h_sandbox = mk(
        "r2_h_old",
        RingKind::AgentSprawl,
        r"H:\run\dl11\w1339",
        20 * gb,
        5 * gb,
        RestoreCostTier::L2,
    );
    let mut h_locked = mk(
        "r2_h_hot",
        RingKind::AgentSprawl,
        r"H:\run\active",
        10 * gb,
        0,
        RestoreCostTier::L3,
    );
    h_locked.lock_evidence.push(LockEvidence {
        kind: LockKind::ProcessCmdline,
        is_hard_blocker: true,
        summary: "PID 999 正在使用".into(),
        detail: String::new(),
        pid: Some(999),
        parent_pid: None,
        process_name: Some("python.exe".into()),
        command_line: None,
        is_orphan_reapable: false,
        container_name: None,
        container_running: false,
        ref_file: None,
        ref_line: None,
        ref_snippet: None,
    });

    // R3: C: 盘 L0 缓存 500 MB + E: 盘 L2 构建产物 8 GB
    let c_temp = mk(
        "r3_c_temp",
        RingKind::PatternAndCaches,
        r"C:\Users\P16\AppData\Local\Temp\flutter_tools.1",
        500 * mb,
        500 * mb,
        RestoreCostTier::L0,
    );
    let e_target = mk(
        "r3_e_target",
        RingKind::PatternAndCaches,
        r"E:\work\proj\target",
        8 * gb,
        8 * gb,
        RestoreCostTier::L2,
    );

    // R4: 跨盘重复权重（主副本在 C:，副本在 E:）
    let mut cross_dup = mk(
        "r4_dup",
        RingKind::ModelHub,
        r"C:\models\qwen.gguf",
        4 * gb,
        2 * gb,
        RestoreCostTier::L2,
    );
    cross_dup.member_paths = vec![r"E:\models\qwen.gguf".into()];

    // R5: Docker 虚拟节点通过 docker_vhdx_path 归属 G: + G: 盘 VHDX 文件
    let mut docker_img = mk(
        "r5_docker_img",
        RingKind::ContainerVhdx,
        "docker://Images",
        80 * gb,
        40 * gb,
        RestoreCostTier::L2,
    );
    docker_img.metadata.insert(
        "docker_vhdx_path".into(),
        r"G:\Docker\DockerDesktopWSL\disk\docker_data.vhdx".into(),
    );
    let g_vhdx = mk(
        "r5_vhdx",
        RingKind::ContainerVhdx,
        r"G:\Docker\DockerDesktopWSL\disk\docker_data.vhdx",
        100 * gb,
        10 * gb,
        RestoreCostTier::L2,
    );

    let report = FullGovernanceReport {
        ring_summaries: vec![
            RingSummary {
                ring: RingKind::AgentState.code().into(),
                label: RingKind::AgentState.label().into(),
                node_count: 1,
                total_disk_bytes: 40 * gb,
                total_reclaimable_bytes: 6 * gb,
                l0_bytes: gb,
                l2_bytes: 5 * gb,
                l3_bytes: 34 * gb,
                locked_count: 0,
            },
            RingSummary {
                ring: RingKind::AgentSprawl.code().into(),
                label: RingKind::AgentSprawl.label().into(),
                node_count: 2,
                total_disk_bytes: 30 * gb,
                total_reclaimable_bytes: 5 * gb,
                l0_bytes: 0,
                l2_bytes: 5 * gb,
                l3_bytes: 10 * gb,
                locked_count: 1,
            },
            RingSummary {
                ring: RingKind::PatternAndCaches.code().into(),
                label: RingKind::PatternAndCaches.label().into(),
                node_count: 2,
                total_disk_bytes: 8 * gb + 500 * mb,
                total_reclaimable_bytes: 8 * gb + 500 * mb,
                l0_bytes: 500 * mb,
                l2_bytes: 8 * gb,
                l3_bytes: 0,
                locked_count: 0,
            },
            RingSummary {
                ring: RingKind::ModelHub.code().into(),
                label: RingKind::ModelHub.label().into(),
                node_count: 1,
                total_disk_bytes: 4 * gb,
                total_reclaimable_bytes: 2 * gb,
                l0_bytes: 0,
                l2_bytes: 2 * gb,
                l3_bytes: 0,
                locked_count: 0,
            },
            RingSummary {
                ring: RingKind::ContainerVhdx.code().into(),
                label: RingKind::ContainerVhdx.label().into(),
                node_count: 2,
                total_disk_bytes: 180 * gb,
                total_reclaimable_bytes: 50 * gb,
                l0_bytes: 0,
                l2_bytes: 50 * gb,
                l3_bytes: 0,
                locked_count: 0,
            },
        ],
        total_disk_bytes: 262 * gb + 500 * mb,
        total_reclaimable_bytes: 71 * gb + 500 * mb,
        total_l0_reclaimable_bytes: gb + 500 * mb,
        total_l2_reclaimable_bytes: 70 * gb,
        total_l3_protected_bytes: 44 * gb,
        nodes: vec![
            cursor, h_sandbox, h_locked, c_temp, e_target, cross_dup, docker_img, g_vhdx,
        ],
        ..Default::default()
    };

    // 1. 未选磁盘时与全景报告完全一致
    let all = summarize_report_for_drive(&report, None);
    assert_eq!(all.total_disk_bytes, report.total_disk_bytes);
    assert_eq!(all.total_reclaimable_bytes, report.total_reclaimable_bytes);
    assert_eq!(all.total_l0_reclaimable_bytes, gb + 500 * mb);
    assert_eq!(all.total_l2_reclaimable_bytes, 70 * gb);
    assert_eq!(all.locked_count, 1);

    // 2. 选择 C: 盘：仅统计 C: 的五环与清理数据（剔除 D: 子节点、H: 沙盒、E: 产物、G: 容器）
    let c_stats = summarize_report_for_drive(&report, Some("C:"));
    assert_eq!(c_stats.ring_summary(RingKind::AgentState).unwrap().total_disk_bytes, 40 * gb);
    assert_eq!(c_stats.ring_summary(RingKind::AgentState).unwrap().total_reclaimable_bytes, 4 * gb);
    assert_eq!(c_stats.ring_summary(RingKind::AgentState).unwrap().l0_bytes, gb);
    assert_eq!(c_stats.ring_summary(RingKind::AgentState).unwrap().l2_bytes, 3 * gb);
    assert_eq!(c_stats.ring_summary(RingKind::AgentSprawl).unwrap().total_disk_bytes, 0);
    assert_eq!(c_stats.ring_summary(RingKind::PatternAndCaches).unwrap().total_disk_bytes, 500 * mb);
    assert_eq!(c_stats.ring_summary(RingKind::ModelHub).unwrap().total_disk_bytes, 4 * gb);
    assert_eq!(c_stats.ring_summary(RingKind::ContainerVhdx).unwrap().total_disk_bytes, 0);
    assert_eq!(c_stats.total_disk_bytes, 44 * gb + 500 * mb);
    assert_eq!(c_stats.total_reclaimable_bytes, 6 * gb + 500 * mb);
    assert_eq!(c_stats.total_l0_reclaimable_bytes, gb + 500 * mb);
    assert_eq!(c_stats.total_l2_reclaimable_bytes, 5 * gb);
    assert_eq!(c_stats.tier_breakdown(Some(RingKind::PatternAndCaches)), (500 * mb, 0, 0, 0));

    // 3. 选择 D: 盘：自动下钻命中迁移到 D: 的 Cursor 子节点（不含 C: 盘父节点 40 GB）
    let d_stats = summarize_report_for_drive(&report, Some("D:"));
    assert_eq!(d_stats.total_disk_bytes, 2 * gb);
    assert_eq!(d_stats.total_reclaimable_bytes, 2 * gb);
    assert_eq!(d_stats.total_l0_reclaimable_bytes, 0);
    assert_eq!(d_stats.total_l2_reclaimable_bytes, 2 * gb);
    assert_eq!(d_stats.ring_summary(RingKind::AgentState).unwrap().node_count, 1);

    // 4. 选择 H: 盘：仅统计 H: 盘沙盒及活锁数
    let h_stats = summarize_report_for_drive(&report, Some("H:"));
    assert_eq!(h_stats.total_disk_bytes, 30 * gb);
    assert_eq!(h_stats.total_reclaimable_bytes, 5 * gb);
    assert_eq!(h_stats.total_l0_reclaimable_bytes, 0);
    assert_eq!(h_stats.total_l2_reclaimable_bytes, 5 * gb);
    assert_eq!(h_stats.total_l3_protected_bytes, 10 * gb);
    assert_eq!(h_stats.locked_count, 1);
    assert_eq!(h_stats.ring_summary(RingKind::AgentSprawl).unwrap().total_disk_bytes, 30 * gb);
    assert_eq!(h_stats.ring_summary(RingKind::ContainerVhdx).unwrap().total_disk_bytes, 0);

    // 5. 选择 G: 盘：命中 docker_vhdx_path 关联的 Docker 镜像层与 VHDX 虚拟磁盘
    let g_stats = summarize_report_for_drive(&report, Some("G:"));
    assert_eq!(g_stats.total_disk_bytes, 180 * gb);
    assert_eq!(g_stats.total_reclaimable_bytes, 50 * gb);
    assert_eq!(g_stats.total_l0_reclaimable_bytes, 0);
    assert_eq!(g_stats.total_l2_reclaimable_bytes, 50 * gb);
    assert_eq!(g_stats.ring_summary(RingKind::ContainerVhdx).unwrap().node_count, 2);

    // 6. 选择无资产的 F: 盘：全部五环与清理数据均归零
    let f_stats = summarize_report_for_drive(&report, Some("F:"));
    assert_eq!(f_stats.total_disk_bytes, 0);
    assert_eq!(f_stats.total_reclaimable_bytes, 0);
    assert_eq!(f_stats.total_l0_reclaimable_bytes, 0);
    assert_eq!(f_stats.total_l2_reclaimable_bytes, 0);
    assert_eq!(f_stats.tier_breakdown(None), (0, 0, 0, 0));

    // 7. 无头 GUI 联动验证：点击「分区水位」中的 H: 盘胶囊后，顶部汇总、五环胶囊与清理等级按钮文案同步刷新为 H: 盘数据
    let tmp = TempDir::new().unwrap();
    let ctx = eframe::egui::Context::default();
    let mut ui_report = report.clone();
    ui_report.drives = vec![
        diskwarden::foundation::types::DriveWatermarkStatus {
            drive: "C:".into(),
            root: r"C:\".into(),
            total_bytes: 500 * gb,
            free_bytes: 18 * gb,
            used_percent: 96.4,
            level: diskwarden::foundation::types::WatermarkLevel::Warning,
            warning_threshold_gb: 20,
            critical_threshold_gb: 10,
        },
        diskwarden::foundation::types::DriveWatermarkStatus {
            drive: "H:".into(),
            root: r"H:\".into(),
            total_bytes: 1000 * gb,
            free_bytes: 715 * gb,
            used_percent: 28.5,
            level: diskwarden::foundation::types::WatermarkLevel::Healthy,
            warning_threshold_gb: 20,
            critical_threshold_gb: 10,
        },
    ];
    let mut app = make_headless_test_app(&ctx, tmp.path(), ui_report);

    let collect_texts = |shapes: &[eframe::egui::epaint::ClippedShape]| -> Vec<(String, eframe::egui::Rect)> {
        let mut out = Vec::new();
        fn walk(s: &eframe::egui::Shape, dst: &mut Vec<(String, eframe::egui::Rect)>) {
            match s {
                eframe::egui::Shape::Vec(v) => {
                    for x in v {
                        walk(x, dst);
                    }
                }
                eframe::egui::Shape::Text(t) => {
                    let r = t.galley.rect.translate(t.pos.to_vec2());
                    dst.push((t.galley.text().to_string(), r));
                }
                _ => {}
            }
        }
        for cs in shapes {
            walk(&cs.shape, &mut out);
        }
        out
    };

    let run_panel = |ctx: &eframe::egui::Context,
                     app: &mut diskwarden::gui::DiskWardenApp,
                     time: f64,
                     click: Option<(eframe::egui::Pos2, Option<bool>)>| {
        let mut input = eframe::egui::RawInput {
            screen_rect: Some(eframe::egui::Rect::from_min_size(
                eframe::egui::Pos2::ZERO,
                eframe::egui::Vec2::new(1380.0, 880.0),
            )),
            time: Some(time),
            ..Default::default()
        };
        if let Some((pos, btn)) = click {
            input.events.push(eframe::egui::Event::PointerMoved(pos));
            if let Some(pressed) = btn {
                input.events.push(eframe::egui::Event::PointerButton {
                    pos,
                    button: eframe::egui::PointerButton::Primary,
                    pressed,
                    modifiers: eframe::egui::Modifiers::NONE,
                });
            }
        }
        ctx.run(input, |ctx| {
            eframe::egui::CentralPanel::default().show(ctx, |ui| {
                app.render_rings_tab(ui, ctx);
            });
        })
    };

    let out0 = run_panel(&ctx, &mut app, 0.0, None);
    let texts0 = collect_texts(&out0.shapes);
    assert!(texts0.iter().any(|(t, _)| t.contains("全部五环 262.49 GB")));
    assert!(texts0.iter().any(|(t, _)| t.contains("手动处理 70.00 GB")));
    let h_pill_rect = texts0
        .iter()
        .find(|(t, _)| t.starts_with("H: 剩"))
        .map(|(_, r)| *r)
        .expect("应渲染 H: 分区水位胶囊");

    // 点击 H: 分区水位胶囊
    let hp = h_pill_rect.center();
    let _ = run_panel(&ctx, &mut app, 0.1, Some((hp, None)));
    let _ = run_panel(&ctx, &mut app, 0.2, Some((hp, Some(true))));
    let _ = run_panel(&ctx, &mut app, 0.25, Some((hp, Some(false))));
    let out1 = run_panel(&ctx, &mut app, 0.3, None);
    let texts1 = collect_texts(&out1.shapes);
    assert_eq!(app.drive_filter.as_deref(), Some("H:"));
    assert!(
        texts1.iter().any(|(t, _)| t == "H: 总占用 30.00 GB"),
        "顶部总占用应同步更新为 H: 盘"
    );
    assert!(
        texts1.iter().any(|(t, _)| t == "可回收 5.00 GB"),
        "顶部可回收应同步更新为 H: 盘"
    );
    assert!(
        texts1.iter().any(|(t, _)| t == "全部五环 30.00 GB"),
        "全部五环胶囊应同步更新为 H: 盘"
    );
    assert!(
        texts1
            .iter()
            .any(|(t, _)| t == "Agent 沙盒/Worktree 30.00 GB (省 5.00 GB)"),
        "第二环胶囊应同步更新为 H: 盘"
    );
    assert!(
        texts1.iter().any(|(t, _)| t == "容器与 VHDX 0 B"),
        "无容器数据的 H: 盘第五环应归零"
    );
    assert!(
        texts1.iter().any(|(t, _)| t == "自动直清 0 B"),
        "自动直清清理数据应同步更新为 H: 盘"
    );
    assert!(
        texts1.iter().any(|(t, _)| t == "手动处理 5.00 GB"),
        "手动处理清理数据应同步更新为 H: 盘"
    );
}

fn make_headless_test_app(
    ctx: &eframe::egui::Context,
    base: &Path,
    report: diskwarden::foundation::types::FullGovernanceReport,
) -> diskwarden::gui::DiskWardenApp {
    use diskwarden::gui::theme_icons::{build_app_icon, setup_theme, ActiveTab};
    use diskwarden::gui::{DiskWardenApp, HistoryCategoryFilter, TierFilter};
    use diskwarden::models::ArchiveStats;
    use eframe::egui;
    use std::collections::HashSet;
    use std::sync::atomic::AtomicBool;
    use std::sync::{mpsc, Arc};

    setup_theme(ctx);
    let icon = build_app_icon();
    let img = egui::ColorImage::from_rgba_unmultiplied(
        [icon.width as usize, icon.height as usize],
        &icon.rgba,
    );
    let logo_tex = ctx.load_texture("dw_logo_test", img, egui::TextureOptions::LINEAR);
    let (tx, rx) = mpsc::channel();

    DiskWardenApp {
        config: test_config(base),
        rules_cfg: RulesConfig::builtin(),
        guardian_cfg: GuardianConfig::default(),
        tx,
        rx,
        guardian_stop: Arc::new(AtomicBool::new(true)),
        logo_tex,
        titlebar_styled: true,
        active_tab: ActiveTab::Rings,
        sidebar_collapsed: false,
        scanning: false,
        busy_label: None,
        status_toast: None,
        drives: report.drives.clone(),
        gov_report: Some(report),
        drive_filter: None,
        ring_filter: None,
        tier_filter: TierFilter::All,
        ring_search: String::new(),
        expanded_nodes: HashSet::new(),
        expanded_detail_lists: HashSet::new(),
        node_action_overrides: HashMap::new(),
        selected_nodes: HashMap::new(),
        custom_destination: String::new(),
        open_action_combo_node: None,
        preflight_modal: None,
        action_guide_modal: None,
        operation_detail_modal: None,
        guardian_runs: Vec::new(),
        guardian_total_freed: 0,
        skill_targets: Vec::new(),
        new_rule_name: String::new(),
        new_rule_dir: String::new(),
        new_rule_glob: String::new(),
        new_rule_age_h: 24,
        new_rule_tier: "L2".into(),
        history_items: Vec::new(),
        history_total_count: 0,
        history_limit: 200,
        history_category: HistoryCategoryFilter::All,
        history_search: String::new(),
        trash_entries: Vec::new(),
        staged_trash_count: 0,
        staged_trash_bytes: 0,
        show_all_trash_entries: false,
        trash_volume_filter: None,
        trash_search: String::new(),
        archive_stats: ArchiveStats::default(),
        archive_sessions: Vec::new(),
        archive_total: 0,
        search_hits: Vec::new(),
        search_error: None,
        search_query: String::new(),
        filter_tool: String::new(),
        filter_role: String::new(),
        sort_by: "updated_at".into(),
        use_regex: false,
        active_session_id: None,
        active_session_detail: None,
        sync_status_text: String::new(),
    }
}

#[test]
fn test_v3_collapsed_sidebar_logo_expands_and_active_item_has_no_outer_border() {
    use diskwarden::foundation::types::FullGovernanceReport;
    use diskwarden::gui::theme_icons::ACCENT_BLUE;
    use diskwarden::gui::SIDEBAR_COLLAPSED_WIDTH;
    use eframe::egui::{self, Color32, Pos2, RawInput, Rect, Vec2};

    let tmp = TempDir::new().unwrap();
    let ctx = egui::Context::default();
    let mut app = make_headless_test_app(&ctx, tmp.path(), FullGovernanceReport::default());
    app.sidebar_collapsed = true;

    let run_sidebar = |ctx: &egui::Context,
                       app: &mut diskwarden::gui::DiskWardenApp,
                       time: f64,
                       click_pos: Option<(Pos2, Option<bool>)>| {
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
            time: Some(time),
            ..Default::default()
        };
        if let Some((pos, btn)) = click_pos {
            input.events.push(egui::Event::PointerMoved(pos));
            if let Some(pressed) = btn {
                input.events.push(egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                });
            }
        }
        ctx.run(input, |ctx| {
            app.render_left_sidebar(ctx);
            egui::CentralPanel::default().show(ctx, |_| {});
        })
    };

    // 1. 折叠态首帧渲染并检查绘制形状
    let out = run_sidebar(&ctx, &mut app, 0.0, None);
    let mut logo_rect: Option<Rect> = None;
    let mut has_left_indicator = false;
    let mut active_nav_outer_border_found = false;
    let mut extra_expand_btn_found = false;

    let mut all_shapes = Vec::new();
    for cs in &out.shapes {
        fn collect(s: &egui::Shape, dst: &mut Vec<egui::Shape>) {
            match s {
                egui::Shape::Vec(v) => {
                    for inner in v {
                        collect(inner, dst);
                    }
                }
                other => dst.push(other.clone()),
            }
        }
        collect(&cs.shape, &mut all_shapes);
    }

    for shape in &all_shapes {
        match shape {
            egui::Shape::Mesh(m) if m.texture_id == app.logo_tex.id() => {
                logo_rect = Some(m.calc_bounds());
            }
            egui::Shape::Rect(r) if r.rect.right() <= SIDEBAR_COLLAPSED_WIDTH + 1.0 => {
                // 左侧竖向激活指示条（宽度 ~3.2px，高度 ~18px，ACCENT_BLUE）
                if r.fill == ACCENT_BLUE
                    && r.rect.width() <= 5.0
                    && r.rect.height() >= 14.0
                {
                    has_left_indicator = true;
                }
                // 激活导航项（高度 38px）不应再绘制外框描边
                if (r.rect.height() - 38.0).abs() <= 1.0
                    && r.stroke.width > 0.0
                    && r.stroke.color != Color32::TRANSPARENT
                {
                    active_nav_outer_border_found = true;
                }
                // 折叠态顶部不再绘制 38x28 的独立展开按钮
                if (r.rect.width() - 38.0).abs() <= 1.0
                    && (r.rect.height() - 28.0).abs() <= 1.0
                    && r.rect.top() < 120.0
                {
                    extra_expand_btn_found = true;
                }
            }
            _ => {}
        }
    }

    let logo_rect = logo_rect.expect("折叠态侧栏应渲染品牌 Logo");
    assert!(has_left_indicator, "激活导航项必须保留左侧竖向指示条");
    assert!(
        !active_nav_outer_border_found,
        "有左侧激活指示条时不应再绘制导航项外边框"
    );
    assert!(
        !extra_expand_btn_found,
        "折叠态不应在 Logo 下方再显示独立的展开按钮"
    );

    // 2. 点击 Logo 即可展开侧边栏
    let pos = logo_rect.center();
    let _ = run_sidebar(&ctx, &mut app, 0.1, Some((pos, None)));
    let _ = run_sidebar(&ctx, &mut app, 0.2, Some((pos, Some(true))));
    let _ = run_sidebar(&ctx, &mut app, 0.25, Some((pos, Some(false))));
    assert!(
        !app.sidebar_collapsed,
        "折叠态下点击 Logo 应将左侧导航栏展开"
    );
}

#[test]
fn test_v3_table_row_blank_click_expands_without_interfering_with_controls() {
    use diskwarden::foundation::types::{FullGovernanceReport, RingSummary};
    use eframe::egui::{self, Pos2, RawInput, Rect, Vec2};

    let tmp = TempDir::new().unwrap();
    let real_dir = tmp.path().join("gradle_cache");
    fs::create_dir_all(&real_dir).unwrap();

    let node = GovernanceNode {
        id: "r3:test_row".into(),
        ring: RingKind::PatternAndCaches,
        provider_id: "gradle".into(),
        name: "Gradle 全局依赖缓存".into(),
        path: real_dir.to_string_lossy().into_owned(),
        logical_bytes: 10 * 1024 * 1024 * 1024,
        disk_bytes: 10 * 1024 * 1024 * 1024,
        reclaimable_bytes: 10 * 1024 * 1024 * 1024,
        cluster_waste_bytes: 0,
        file_count: 100,
        ntfs_compressed: false,
        deep_latest_mtime: 0.0,
        thermal: ThermalTier::Cold,
        initial_tier: RestoreCostTier::L2,
        effective_tier: RestoreCostTier::L2,
        recommended_action: GovernanceAction::FastPurge,
        available_actions: vec![
            GovernanceAction::FastPurge,
            GovernanceAction::SameVolumeTrash,
        ],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 0,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: "测试说明".into(),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };
    let report = FullGovernanceReport {
        ring_summaries: vec![RingSummary {
            ring: RingKind::PatternAndCaches.code().into(),
            label: RingKind::PatternAndCaches.label().into(),
            node_count: 1,
            total_disk_bytes: node.disk_bytes,
            total_reclaimable_bytes: node.reclaimable_bytes,
            l0_bytes: 0,
            l2_bytes: node.reclaimable_bytes,
            l3_bytes: 0,
            locked_count: 0,
        }],
        total_disk_bytes: node.disk_bytes,
        total_reclaimable_bytes: node.reclaimable_bytes,
        total_l2_reclaimable_bytes: node.reclaimable_bytes,
        nodes: vec![node.clone()],
        ..Default::default()
    };

    let ctx = egui::Context::default();
    let mut app = make_headless_test_app(&ctx, tmp.path(), report);

    let run_tab = |ctx: &egui::Context,
                   app: &mut diskwarden::gui::DiskWardenApp,
                   time: f64,
                   pointer: Option<(Pos2, Option<bool>)>| {
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
            time: Some(time),
            ..Default::default()
        };
        if let Some((pos, btn)) = pointer {
            input.events.push(egui::Event::PointerMoved(pos));
            if let Some(pressed) = btn {
                input.events.push(egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                });
            }
        }
        ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                app.render_rings_tab(ui, ctx);
            });
        })
    };

    // 首帧完成布局，并从绘制输出找到行背景矩形（BG_ROW_TOOL = rgb(22, 33, 56)）
    let out = run_tab(&ctx, &mut app, 0.0, None);
    let mut row_rect = None;
    for cs in &out.shapes {
        fn find_row(s: &egui::Shape, out: &mut Option<Rect>) {
            match s {
                egui::Shape::Vec(v) => {
                    for x in v {
                        find_row(x, out);
                    }
                }
                egui::Shape::Rect(r) => {
                    if r.fill == diskwarden::gui::theme_icons::BG_ROW_TOOL
                        && r.rect.width() > 600.0
                        && r.rect.height() >= 36.0
                        && r.rect.height() <= 64.0
                    {
                        *out = Some(r.rect);
                    }
                }
                _ => {}
            }
        }
        find_row(&cs.shape, &mut row_rect);
    }
    let row_rect = row_rect.expect("应定位到五环治理表格数据行矩形");

    // 1. 点击行中部空白/体积列区域 -> 应展开行
    let blank_mid = Pos2::new(row_rect.left() + row_rect.width() * 0.42, row_rect.center().y);
    let _ = run_tab(&ctx, &mut app, 0.1, Some((blank_mid, None)));
    let _ = run_tab(&ctx, &mut app, 0.2, Some((blank_mid, Some(true))));
    let _ = run_tab(&ctx, &mut app, 0.25, Some((blank_mid, Some(false))));
    assert!(
        app.expanded_nodes.contains(&node.id),
        "点击整行空白处应展开当前行 (row_rect={row_rect:?}, click={blank_mid:?})"
    );

    // 2. 点击行顶部空白边缘区域 -> 应收起行
    let blank_edge = Pos2::new(row_rect.left() + row_rect.width() * 0.68, row_rect.top() + 3.0);
    let _ = run_tab(&ctx, &mut app, 0.3, Some((blank_edge, None)));
    let _ = run_tab(&ctx, &mut app, 0.4, Some((blank_edge, Some(true))));
    let _ = run_tab(&ctx, &mut app, 0.45, Some((blank_edge, Some(false))));
    assert!(
        !app.expanded_nodes.contains(&node.id),
        "再次点击行空白处应切换收起当前行"
    );

    // 3. 点击首列复选框 -> 仅勾选，不应误触展开行
    let check_pos = Pos2::new(row_rect.left() + 12.0 + 8.0, row_rect.center().y);
    let _ = run_tab(&ctx, &mut app, 0.5, Some((check_pos, None)));
    let _ = run_tab(&ctx, &mut app, 0.6, Some((check_pos, Some(true))));
    let _ = run_tab(&ctx, &mut app, 0.65, Some((check_pos, Some(false))));
    assert!(
        app.selected_nodes.contains_key(&node.id),
        "点击首列复选框应正常勾选该行"
    );
    assert!(
        !app.expanded_nodes.contains(&node.id),
        "点击复选框不应误触展开行"
    );

    // 4. 点击「手动」等级徽章按钮 -> 仅打开实施步骤弹窗，不应误触展开行
    let out_labels = run_tab(&ctx, &mut app, 0.7, None);
    let mut tier_btn_pos = None;
    let mut thermal_pill_pos = None;
    let mut size_text_pos = None;
    for cs in &out_labels.shapes {
        fn find_texts(
            s: &egui::Shape,
            row_rect: Rect,
            tier_btn: &mut Option<Pos2>,
            thermal: &mut Option<Pos2>,
            size_txt: &mut Option<Pos2>,
        ) {
            match s {
                egui::Shape::Vec(v) => {
                    for x in v {
                        find_texts(x, row_rect, tier_btn, thermal, size_txt);
                    }
                }
                egui::Shape::Text(t) => {
                    let r = t.galley.rect.translate(t.pos.to_vec2());
                    if row_rect.contains(r.center()) {
                        match t.galley.text() {
                            "手动" => *tier_btn = Some(r.center()),
                            "Cold >4d" => *thermal = Some(r.center()),
                            "10.00 GB" => *size_txt = Some(r.center()),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        find_texts(
            &cs.shape,
            row_rect,
            &mut tier_btn_pos,
            &mut thermal_pill_pos,
            &mut size_text_pos,
        );
    }

    let tier_pos = tier_btn_pos.expect("应定位到行内「手动」等级徽章");
    let _ = run_tab(&ctx, &mut app, 0.8, Some((tier_pos, None)));
    let _ = run_tab(&ctx, &mut app, 0.9, Some((tier_pos, Some(true))));
    let _ = run_tab(&ctx, &mut app, 0.95, Some((tier_pos, Some(false))));
    assert!(
        app.action_guide_modal.is_some(),
        "点击「手动」等级徽章应正常打开建议实施步骤弹窗"
    );
    assert!(
        !app.expanded_nodes.contains(&node.id),
        "点击「手动」等级徽章不应误触展开行"
    );
    app.action_guide_modal = None;

    // 5. 点击体积数字（非交互标签）与冷热标签（Cold >4d）也应切换展开/收起
    let sz_pos = size_text_pos.expect("应定位到行内体积文字 10.00 GB");
    let _ = run_tab(&ctx, &mut app, 1.0, Some((sz_pos, None)));
    let _ = run_tab(&ctx, &mut app, 1.1, Some((sz_pos, Some(true))));
    let _ = run_tab(&ctx, &mut app, 1.15, Some((sz_pos, Some(false))));
    assert!(
        app.expanded_nodes.contains(&node.id),
        "点击占用体积列文字区域也应展开行"
    );

    let th_pos = thermal_pill_pos.expect("应定位到行内冷热胶囊 Cold >4d");
    let _ = run_tab(&ctx, &mut app, 1.2, Some((th_pos, None)));
    let _ = run_tab(&ctx, &mut app, 1.3, Some((th_pos, Some(true))));
    let _ = run_tab(&ctx, &mut app, 1.35, Some((th_pos, Some(false))));
    assert!(
        !app.expanded_nodes.contains(&node.id),
        "点击冷热胶囊非交互区域也应切换收起行"
    );
}

#[test]
fn test_v3_every_operation_records_audit_with_affected_paths_and_guardian_linking() {
    use diskwarden::foundation::executor::same_vol_trash::purge_same_volume_trash_entry;
    use diskwarden::optimizer::InPlaceOptimizer;

    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());
    let audit = AuditStore::new(cfg.history_db_path());

    // 1. 构造批量 %TEMP% L0 节点（含 2 个 member_paths）+ 1 条已到期暂存项，验证 InAppGuardian 合并记录所有具体路径
    let temp_root = tmp.path().join("fake_temp");
    let m1 = temp_root.join("flutter_tools.1111aaaa");
    let m2 = temp_root.join("flutter_tools.2222bbbb");
    fs::create_dir_all(&m1).unwrap();
    fs::create_dir_all(&m2).unwrap();
    fs::write(m1.join("a.dill"), vec![b'A'; 12 * 1024]).unwrap();
    fs::write(m2.join("b.dill"), vec![b'B'; 20 * 1024]).unwrap();

    // 先手动制造一条已到期同盘暂存记录
    let exp_old = tmp.path().join("expired_sandbox");
    fs::create_dir_all(&exp_old).unwrap();
    fs::write(exp_old.join("tmp.bin"), vec![b'E'; 8 * 1024]).unwrap();
    let mut tr_exp = move_to_same_volume_trash(
        &exp_old,
        "op_seed_exp",
        0,
        "agent_sprawl",
        1,
        &[],
        &audit,
    )
    .unwrap();
    tr_exp.expires_at = (Utc::now() - Duration::hours(3)).to_rfc3339();
    audit.insert_trash_entry(&tr_exp).unwrap();

    let batch_node = GovernanceNode {
        id: "r3:temp:flutter_tools".into(),
        ring: RingKind::PatternAndCaches,
        provider_id: "temp_flutter_tools".into(),
        name: "Flutter/Dart 临时目录 (flutter_tools.*)".into(),
        path: temp_root.to_string_lossy().into_owned(),
        logical_bytes: 32 * 1024,
        disk_bytes: 32 * 1024,
        reclaimable_bytes: 32 * 1024,
        cluster_waste_bytes: 0,
        file_count: 2,
        ntfs_compressed: false,
        deep_latest_mtime: 0.0,
        thermal: ThermalTier::Cold,
        initial_tier: RestoreCostTier::L0,
        effective_tier: RestoreCostTier::L0,
        recommended_action: GovernanceAction::FastPurge,
        available_actions: vec![GovernanceAction::FastPurge],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 0,
        keep_file_globs: Vec::new(),
        member_paths: vec![
            m1.to_string_lossy().into_owned(),
            m2.to_string_lossy().into_owned(),
        ],
        lock_evidence: Vec::new(),
        notes: "批次测试".into(),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };

    let guardian = InAppGuardian::new(cfg.clone(), RulesConfig::builtin(), GuardianConfig::default());
    let run1 = guardian.run_once_on_nodes(&[batch_node], "low_watermark", false);
    assert_eq!(run1.l0_purged_items, 1);
    assert!(run1.expired_trash_purged_bytes >= 8 * 1024);
    let op_id1 = run1
        .operation_id
        .clone()
        .expect("每次守护巡检必须关联 operation_id");
    let rep1 = audit
        .get_diff_report(&op_id1)
        .expect("应能按 operation_id 查到完整守护审计记录");
    assert_eq!(rep1.source, "guardian_auto_low_watermark");
    assert_eq!(rep1.guardian_run_id.as_deref(), Some(run1.run_id.as_str()));
    assert_eq!(rep1.items.len(), 2, "应合并 L0 批次直清项 + 到期暂存销毁项");
    let temp_item = rep1
        .items
        .iter()
        .find(|i| i.tool_id == "temp_flutter_tools")
        .unwrap();
    assert_eq!(temp_item.item_name, "Flutter/Dart 临时目录 (flutter_tools.*)");
    assert_eq!(temp_item.affected_paths.len(), 2);
    assert!(temp_item
        .affected_paths
        .iter()
        .any(|p| p.path.contains("flutter_tools.1111aaaa") && p.outcome == "deleted" && p.bytes > 0));
    assert!(temp_item
        .affected_paths
        .iter()
        .any(|p| p.path.contains("flutter_tools.2222bbbb") && p.outcome == "deleted" && p.bytes > 0));
    let exp_item = rep1
        .items
        .iter()
        .find(|i| i.strategy == "purge_expired_trash")
        .unwrap();
    assert_eq!(exp_item.affected_paths.len(), 1);
    assert_eq!(exp_item.affected_paths[0].outcome, "purged");
    let md = rep1.render_markdown();
    assert!(md.contains("flutter_tools.1111aaaa"));
    assert!(md.contains("flutter_tools.2222bbbb"));

    // 2. 验证 0 变更守护巡检也必须有持久化记录与 operation_id
    let run_empty = guardian.run_once_on_nodes(&[], "scheduled", false);
    let empty_op_id = run_empty
        .operation_id
        .clone()
        .expect("0 变更定时守护巡检也必须落库记录");
    let empty_rep = audit.get_diff_report(&empty_op_id).unwrap();
    assert_eq!(empty_rep.source, "guardian_auto_scheduled");
    assert!(empty_rep.items.is_empty());

    // 3. 验证 RetainLatestN 同时记录「已裁剪旧目录」和「已保留最新目录」
    let retain_dir = tmp.path().join("flutter_build");
    let h_old = retain_dir.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let h_new = retain_dir.join("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    fs::create_dir_all(&h_old).unwrap();
    fs::write(h_old.join("old.dill"), vec![b'1'; 16 * 1024]).unwrap();
    thread::sleep(StdDuration::from_millis(30));
    fs::create_dir_all(&h_new).unwrap();
    fs::write(h_new.join("new.dill"), vec![b'2'; 16 * 1024]).unwrap();
    let retain_node = GovernanceNode {
        id: "r3:retain:fb".into(),
        ring: RingKind::PatternAndCaches,
        provider_id: "workspace_flutter_build_hashes".into(),
        name: "Flutter 构建哈希裁剪".into(),
        path: retain_dir.to_string_lossy().into_owned(),
        logical_bytes: 32 * 1024,
        disk_bytes: 32 * 1024,
        reclaimable_bytes: 16 * 1024,
        cluster_waste_bytes: 0,
        file_count: 2,
        ntfs_compressed: false,
        deep_latest_mtime: 0.0,
        thermal: ThermalTier::Cold,
        initial_tier: RestoreCostTier::L0,
        effective_tier: RestoreCostTier::L0,
        recommended_action: GovernanceAction::RetainLatestN,
        available_actions: vec![GovernanceAction::RetainLatestN],
        clear_children_only: false,
        retain_keep_n: Some(1),
        retain_hash_dirs_only: true,
        min_age_hours: 0,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: String::new(),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };
    let exec = CleanupExecutor::new(cfg.clone(), GuardianConfig::default());
    let retain_rep = exec.execute_batch(
        &[GovernanceExecRequest {
            node: retain_node,
            action: GovernanceAction::RetainLatestN,
            destination: None,
        }],
        None,
        false,
    );
    let r_paths = &retain_rep.items[0].affected_paths;
    assert!(r_paths
        .iter()
        .any(|p| p.path.contains("aaaaaaaa") && p.outcome == "deleted"));
    assert!(r_paths
        .iter()
        .any(|p| p.path.contains("bbbbbbbb") && p.outcome == "kept"));

    // 4. 验证暂存还原、单条销毁、到期清理(0项)全部留痕，且 SafeQuarantine 经 CleanupExecutor 不再重复写双份记录
    let t_dir = tmp.path().join("trash_audit_case");
    fs::create_dir_all(&t_dir).unwrap();
    fs::write(t_dir.join("x.bin"), vec![b'X'; 4096]).unwrap();
    let tr1 = move_to_same_volume_trash(&t_dir, "op_origin_1", 0, "agent_sprawl", 48, &[], &audit)
        .unwrap();
    let before_cnt = audit.count_diff_reports();
    restore_from_same_volume_trash(&tr1.id, &audit).unwrap();
    assert_eq!(audit.count_diff_reports(), before_cnt + 1);
    let latest_restore = audit.list_diff_reports(1).remove(0);
    assert_eq!(latest_restore.source, "trash_restore");
    assert_eq!(latest_restore.related_operation_id.as_deref(), Some("op_origin_1"));

    let tr2 = move_to_same_volume_trash(&t_dir, "op_origin_2", 0, "agent_sprawl", 48, &[], &audit)
        .unwrap();
    purge_same_volume_trash_entry(&tr2.id, &audit).unwrap();
    let latest_purge = audit.list_diff_reports(1).remove(0);
    assert_eq!(latest_purge.source, "trash_purge");
    assert_eq!(latest_purge.related_operation_id.as_deref(), Some("op_origin_2"));

    let _ = purge_expired_trash(&audit, false);
    let latest_exp = audit.list_diff_reports(1).remove(0);
    assert_eq!(latest_exp.source, "trash_purge_expired");

    // SafeQuarantine via CleanupExecutor -> 只写 1 条 v3_ 记录，并能直接一键撤销
    let q_dir = tmp.path().join("quarantine_single_record");
    fs::create_dir_all(&q_dir).unwrap();
    fs::write(q_dir.join("q.txt"), "hello quarantine").unwrap();
    let q_node = GovernanceNode {
        id: "r2:q_single".into(),
        ring: RingKind::AgentSprawl,
        provider_id: "sandbox".into(),
        name: "单条隔离测试".into(),
        path: q_dir.to_string_lossy().into_owned(),
        logical_bytes: 16,
        disk_bytes: 16,
        reclaimable_bytes: 16,
        cluster_waste_bytes: 0,
        file_count: 1,
        ntfs_compressed: false,
        deep_latest_mtime: 0.0,
        thermal: ThermalTier::Cold,
        initial_tier: RestoreCostTier::L2,
        effective_tier: RestoreCostTier::L2,
        recommended_action: GovernanceAction::SafeQuarantine,
        available_actions: vec![GovernanceAction::SafeQuarantine],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 0,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: String::new(),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };
    let cnt_before_q = audit.count_diff_reports();
    let q_rep = exec.execute_batch(
        &[GovernanceExecRequest {
            node: q_node,
            action: GovernanceAction::SafeQuarantine,
            destination: None,
        }],
        None,
        false,
    );
    assert_eq!(
        audit.count_diff_reports(),
        cnt_before_q + 1,
        "CleanupExecutor 执行 SafeQuarantine 应仅写入 1 条统一记录，不得重复双写"
    );
    assert_eq!(q_rep.items[0].item_name, "单条隔离测试");
    let opt = InPlaceOptimizer::new(cfg.clone());
    let undo_rep = opt.undo_operation(&q_rep.operation_id, false).unwrap();
    assert_eq!(undo_rep.source, "undo_operation");
    assert_eq!(
        undo_rep.related_operation_id.as_deref(),
        Some(q_rep.operation_id.as_str())
    );
    assert!(q_dir.join("q.txt").is_file());

    // 5. 验证 MCP 登记租约 + 风控拦截回收均写入审计库
    let protected_dir = tmp.path().join("mcp_protected_dir");
    fs::create_dir_all(&protected_dir).unwrap();
    fs::write(protected_dir.join(KEEP_MARKER_FILE), "keep").unwrap();
    let cnt_before_mcp = audit.count_diff_reports();
    let _ = handle_jsonrpc_line(
        &json!({
            "jsonrpc":"2.0","id":10,"method":"tools/call",
            "params":{
                "name":"register_scratch_lease",
                "arguments":{"path": protected_dir.display().to_string(), "owner_agent":"codex", "purpose":"audit-test"}
            }
        })
        .to_string(),
        &cfg,
    );
    let _ = handle_jsonrpc_line(
        &json!({
            "jsonrpc":"2.0","id":11,"method":"tools/call",
            "params":{
                "name":"reclaim_completed_scratch",
                "arguments":{"path": protected_dir.display().to_string()}
            }
        })
        .to_string(),
        &cfg,
    );
    assert_eq!(
        audit.count_diff_reports(),
        cnt_before_mcp + 2,
        "MCP 登记租约与风控阻断回收均必须记录到 operations.db"
    );

    // 6. 验证系统辅助操作（僵尸进程解锁、WSL sparseVhd、配置保存）均留痕
    let orp = audit.record_orphan_reap("orphan_reap", 9999, "dart.exe", r"C:\Temp\x", &Ok("ok".into()));
    assert_eq!(orp.source, "orphan_reap");
    let wsl = audit.record_wsl_sparse_enable("config_change", Path::new(r"C:\Users\u\.wslconfig"), &Ok("ok".into()));
    assert_eq!(wsl.source, "config_change");
}

#[test]
fn test_v3_legacy_guardian_db_migration_and_fallback_detail_matching() {
    use diskwarden::foundation::types::FullGovernanceReport;
    use eframe::egui;
    use rusqlite::{params, Connection};

    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());
    let db_path = cfg.history_db_path();

    // 1. 构造旧版无 operation_id 列的 guardian_runs 表与旧版无 source/affected_paths 的 operations 记录
    {
        let con = Connection::open(&db_path).unwrap();
        con.execute_batch(
            "CREATE TABLE operations (
                operation_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                dry_run INTEGER NOT NULL,
                total_before_logical_bytes INTEGER NOT NULL,
                total_before_disk_bytes INTEGER NOT NULL,
                total_after_logical_bytes INTEGER NOT NULL,
                total_after_disk_bytes INTEGER NOT NULL,
                total_saved_disk_bytes INTEGER NOT NULL,
                total_saved_percent REAL NOT NULL,
                total_duration_seconds REAL NOT NULL,
                report_json TEXT NOT NULL
            );
            CREATE TABLE guardian_runs (
                run_id TEXT PRIMARY KEY,
                started_at TEXT NOT NULL,
                trigger_reason TEXT NOT NULL,
                dry_run INTEGER NOT NULL,
                l0_purged_items INTEGER NOT NULL,
                l0_freed_bytes INTEGER NOT NULL,
                l1_trashed_items INTEGER NOT NULL,
                l1_trashed_bytes INTEGER NOT NULL,
                expired_trash_purged_bytes INTEGER NOT NULL,
                l2_alert_bytes INTEGER NOT NULL,
                summary TEXT NOT NULL
            );",
        )
        .unwrap();

        let legacy_json = json!({
            "operation_id": "v3_20261220_123258_fb9bcf",
            "created_at": "2026-12-20T12:32:59.694615800+00:00",
            "dry_run": false,
            "total_before_logical_bytes": 778161218u64,
            "total_before_disk_bytes": 778161218u64,
            "total_after_logical_bytes": 0u64,
            "total_after_disk_bytes": 0u64,
            "total_saved_disk_bytes": 778161218i64,
            "total_saved_percent": 100.0,
            "total_duration_seconds": 0.72,
            "items": [{
                "path": "C:\\Users\\P16\\AppData\\Local\\temp\\",
                "tool_id": "temp_flutter_tools",
                "strategy": "fast_purge",
                "reversible": false,
                "status": "success",
                "before_logical_bytes": 778161218u64,
                "before_disk_bytes": 778161218u64,
                "after_logical_bytes": 0u64,
                "after_disk_bytes": 0u64,
                "saved_disk_bytes": 778161218i64,
                "saved_percent": 100.0,
                "compression_ratio": 1.0,
                "duration_seconds": 0.027,
                "message": "已批量极速直删 5 项（6 文件 / 20 目录）",
                "undone": false,
                "quarantine_path": null,
                "relocate_target": null,
                "clear_children_only": false
            }]
        })
        .to_string();

        con.execute(
            "INSERT INTO operations VALUES (?1,?2,0,778161218,778161218,0,0,778161218,100.0,0.72,?3);",
            params![
                "v3_20261220_123258_fb9bcf",
                "2026-12-20T12:32:59.694615800+00:00",
                legacy_json
            ],
        )
        .unwrap();
        con.execute(
            "INSERT INTO guardian_runs VALUES (?1,?2,'low_watermark',0,1,778161218,0,0,0,36454899996,?3);",
            params![
                "grd_20261220_123259_c9e6b4",
                "2026-12-20T12:32:59.704981700+00:00",
                "[low_watermark] 自动直清 1 项 (742.11 MB) | 到期暂存备份清理 0 项 (0 B) | 待手动处理提醒 33.95 GB"
            ],
        )
        .unwrap();
    }

    // 2. 用新版 AuditStore 打开，自动迁移并能回溯关联到旧版操作明细
    let audit = AuditStore::new(db_path);
    let runs = audit.list_guardian_runs(10);
    assert_eq!(runs.len(), 1);
    assert!(runs[0].operation_id.is_none());
    let matched = audit
        .find_operation_for_guardian_run(&runs[0])
        .expect("旧版无 operation_id 的守护记录应能按时间戳与字节数回溯匹配到 operations 记录");
    assert_eq!(matched.operation_id, "v3_20261220_123258_fb9bcf");

    // 3. 验证 GUI open_guardian_run_detail 能正确补全来源并打开详情弹窗
    let ctx = egui::Context::default();
    let mut app = make_headless_test_app(&ctx, tmp.path(), FullGovernanceReport::default());
    app.open_guardian_run_detail(runs[0].clone());
    let modal = app
        .operation_detail_modal
        .as_ref()
        .expect("应成功打开旧版守护记录详情弹窗");
    assert_eq!(modal.report.operation_id, "v3_20261220_123258_fb9bcf");
    assert_eq!(modal.report.source, "guardian_auto_low_watermark");
    assert_eq!(modal.report.items.len(), 1);
}

#[test]
fn test_v3_gui_toast_and_history_and_guardian_detail_modal_interactions() {
    use diskwarden::foundation::types::FullGovernanceReport;
    use diskwarden::gui::theme_icons::ACCENT_EMERALD_TEXT;
    use eframe::egui::{self, Pos2, RawInput, Rect, Vec2};

    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());

    // 构造真实批次清理并由应用内守护执行一次
    let temp_root = tmp.path().join("temp_gui_test");
    let p1 = temp_root.join("flutter_tools.gui_aaa");
    let p2 = temp_root.join("flutter_tools.gui_bbb");
    fs::create_dir_all(&p1).unwrap();
    fs::create_dir_all(&p2).unwrap();
    fs::write(p1.join("a.bin"), vec![b'A'; 64 * 1024]).unwrap();
    fs::write(p2.join("b.bin"), vec![b'B'; 64 * 1024]).unwrap();

    let node = GovernanceNode {
        id: "r3:temp:gui".into(),
        ring: RingKind::PatternAndCaches,
        provider_id: "temp_flutter_tools".into(),
        name: "Flutter/Dart 临时目录 (flutter_tools.*)".into(),
        path: temp_root.to_string_lossy().into_owned(),
        logical_bytes: 128 * 1024,
        disk_bytes: 128 * 1024,
        reclaimable_bytes: 128 * 1024,
        cluster_waste_bytes: 0,
        file_count: 2,
        ntfs_compressed: false,
        deep_latest_mtime: 0.0,
        thermal: ThermalTier::Cold,
        initial_tier: RestoreCostTier::L0,
        effective_tier: RestoreCostTier::L0,
        recommended_action: GovernanceAction::FastPurge,
        available_actions: vec![GovernanceAction::FastPurge],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 0,
        keep_file_globs: Vec::new(),
        member_paths: vec![
            p1.to_string_lossy().into_owned(),
            p2.to_string_lossy().into_owned(),
        ],
        lock_evidence: Vec::new(),
        notes: String::new(),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };
    let guardian = InAppGuardian::new(cfg.clone(), RulesConfig::builtin(), GuardianConfig::default());
    let run = guardian.run_once_on_nodes(&[node], "low_watermark", false);

    // 额外写入一条同盘暂存备份记录，验证「操作审计日志」与「暂存备份站」完全独立展示且可互跳详情
    let audit = AuditStore::new(cfg.history_db_path());
    let staged_src = tmp.path().join("staged_backup_case");
    fs::create_dir_all(&staged_src).unwrap();
    fs::write(staged_src.join("data.bin"), vec![b'S'; 16 * 1024]).unwrap();
    let _ = move_to_same_volume_trash(
        &staged_src,
        run.operation_id.as_deref().unwrap_or("op_link"),
        0,
        "agent_sprawl",
        48,
        &[],
        &audit,
    )
    .unwrap();

    let ctx = egui::Context::default();
    let mut app = make_headless_test_app(&ctx, tmp.path(), FullGovernanceReport::default());
    app.refresh_history_and_trash();
    assert_eq!(app.staged_trash_count, 1);
    app.set_op_toast(
        format!("应用内守护已自动运行：{}", run.summary),
        ACCENT_EMERALD_TEXT,
        run.operation_id.clone(),
        Some(run.run_id.clone()),
    );

    let collect_texts = |shapes: &[egui::epaint::ClippedShape]| -> Vec<(String, Rect)> {
        let mut out = Vec::new();
        fn walk(s: &egui::Shape, dst: &mut Vec<(String, Rect)>) {
            match s {
                egui::Shape::Vec(v) => {
                    for x in v {
                        walk(x, dst);
                    }
                }
                egui::Shape::Text(t) => {
                    dst.push((
                        t.galley.text().to_string(),
                        t.galley.rect.translate(t.pos.to_vec2()),
                    ));
                }
                _ => {}
            }
        }
        for cs in shapes {
            walk(&cs.shape, &mut out);
        }
        out
    };

    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0));
    let run_frame = |ctx: &egui::Context,
                     app: &mut diskwarden::gui::DiskWardenApp,
                     time: f64,
                     pointer: Option<(Pos2, Option<bool>)>,
                     mode: &str| {
        let mut input = RawInput {
            screen_rect: Some(screen),
            time: Some(time),
            ..Default::default()
        };
        if let Some((pos, btn)) = pointer {
            input.events.push(egui::Event::PointerMoved(pos));
            if let Some(pressed) = btn {
                input.events.push(egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                });
            }
        }
        ctx.run(input, |ctx| {
            if mode == "sidebar" {
                app.render_left_sidebar(ctx);
            }
            app.render_status_footer(ctx);
            egui::CentralPanel::default().show(ctx, |ui| match mode {
                "guardian" => app.render_guardian_rules_tab(ui, ctx),
                "audit" => app.render_audit_history_tab(ui, ctx),
                "trash" => app.render_trash_backup_tab(ui, ctx),
                _ => {}
            });
            app.render_operation_detail_modal(ctx);
        })
    };

    // 1. 底部通知栏必须渲染「查看详情」按钮且不被裁切，点击即打开操作详情弹窗
    let out0 = run_frame(&ctx, &mut app, 0.0, None, "blank");
    let texts0 = collect_texts(&out0.shapes);
    let detail_btn_rect = texts0
        .iter()
        .find(|(t, _)| t == "查看详情")
        .map(|(_, r)| *r)
        .expect("底部守护通知栏必须渲染「查看详情」按钮");
    assert!(
        detail_btn_rect.right() <= screen.right(),
        "底部「查看详情」按钮不可溢出屏幕右侧: {detail_btn_rect:?}"
    );

    let dp = detail_btn_rect.center();
    let _ = run_frame(&ctx, &mut app, 0.1, Some((dp, None)), "blank");
    let _ = run_frame(&ctx, &mut app, 0.2, Some((dp, Some(true))), "blank");
    let _ = run_frame(&ctx, &mut app, 0.25, Some((dp, Some(false))), "blank");
    assert!(
        app.operation_detail_modal.is_some(),
        "点击底部通知栏「查看详情」应立即打开操作审计详情弹窗"
    );

    // 2. 渲染详情弹窗并断言展示具体被删路径、复制按钮与单关闭按钮规范
    let out_modal = run_frame(&ctx, &mut app, 0.3, None, "blank");
    let modal_texts = collect_texts(&out_modal.shapes);
    assert!(
        modal_texts.iter().any(|(t, _)| t.contains("flutter_tools.gui_aaa")),
        "操作详情弹窗必须展示具体被删路径 flutter_tools.gui_aaa"
    );
    assert!(
        modal_texts.iter().any(|(t, _)| t.contains("flutter_tools.gui_bbb")),
        "操作详情弹窗必须展示具体被删路径 flutter_tools.gui_bbb"
    );
    assert!(modal_texts.iter().any(|(t, _)| t == "复制详情 (Markdown)"));
    app.operation_detail_modal = None;
    app.status_toast = None;

    // 3. 守护策略页「近期守护审计日志」每行必须展示「查看详情」且点击可打开详情弹窗
    let out_g = run_frame(&ctx, &mut app, 0.4, None, "guardian");
    let g_texts = collect_texts(&out_g.shapes);
    let g_detail_rect = g_texts
        .iter()
        .find(|(t, _)| t == "查看详情")
        .map(|(_, r)| *r)
        .expect("守护策略页近期守护审计日志必须渲染「查看详情」按钮");
    assert!(
        g_detail_rect.right() <= screen.right(),
        "守护日志「查看详情」按钮不可被截断或推出屏外"
    );
    let gp = g_detail_rect.center();
    let _ = run_frame(&ctx, &mut app, 0.5, Some((gp, None)), "guardian");
    let _ = run_frame(&ctx, &mut app, 0.6, Some((gp, Some(true))), "guardian");
    let _ = run_frame(&ctx, &mut app, 0.65, Some((gp, Some(false))), "guardian");
    assert!(
        app.operation_detail_modal.is_some(),
        "点击守护日志行「查看详情」应打开对应操作详情弹窗"
    );
    app.operation_detail_modal = None;

    // 4. 左侧导航栏必须将「操作审计日志」与「暂存备份站」拆分为两个独立菜单项
    let out_sb = run_frame(&ctx, &mut app, 0.7, None, "sidebar");
    let sb_texts = collect_texts(&out_sb.shapes);
    assert!(
        sb_texts.iter().any(|(t, _)| t == "操作审计日志"),
        "左侧导航栏必须独立展示「操作审计日志」"
    );
    assert!(
        sb_texts.iter().any(|(t, _)| t == "暂存备份站"),
        "左侧导航栏必须独立展示「暂存备份站」"
    );
    assert!(
        !sb_texts.iter().any(|(t, _)| t == "历史审计与备份"),
        "拆分后左侧导航栏不应再合并为「历史审计与备份」"
    );

    // 5. 「操作审计日志」独立页应仅展示审计分类胶囊与「查看详情」，不混入暂存操作按钮
    let out_h = run_frame(&ctx, &mut app, 0.75, None, "audit");
    let h_texts = collect_texts(&out_h.shapes);
    assert!(h_texts.iter().any(|(t, _)| t.starts_with("全部记录 (")));
    assert!(h_texts.iter().any(|(t, _)| t.starts_with("自动守护 (")));
    assert!(
        !h_texts.iter().any(|(t, _)| t == "1 秒撤销还原"),
        "操作审计页不应混入暂存备份条目"
    );
    let h_detail_rect = h_texts
        .iter()
        .find(|(t, _)| t == "查看详情")
        .map(|(_, r)| *r)
        .expect("操作审计页每条操作卡片必须渲染「查看详情」按钮");
    let hp = h_detail_rect.center();
    let _ = run_frame(&ctx, &mut app, 0.8, Some((hp, None)), "audit");
    let _ = run_frame(&ctx, &mut app, 0.9, Some((hp, Some(true))), "audit");
    let _ = run_frame(&ctx, &mut app, 0.95, Some((hp, Some(false))), "audit");
    assert!(
        app.operation_detail_modal.is_some(),
        "点击操作审计记录「查看详情」应打开操作详情弹窗"
    );
    app.operation_detail_modal = None;

    // 6. 「暂存备份站」独立页应展示分区筛选、1 秒撤销还原、永久销毁，且点「来源详情」可打开源操作详情弹窗
    let out_t = run_frame(&ctx, &mut app, 1.0, None, "trash");
    let t_texts = collect_texts(&out_t.shapes);
    assert!(t_texts.iter().any(|(t, _)| t.starts_with("待决备份 1 项")));
    assert!(t_texts.iter().any(|(t, _)| t == "staged_backup_case"));
    assert!(t_texts.iter().any(|(t, _)| t == "1 秒撤销还原"));
    assert!(t_texts.iter().any(|(t, _)| t == "永久销毁"));
    let src_detail_rect = t_texts
        .iter()
        .find(|(t, _)| t == "来源详情")
        .map(|(_, r)| *r)
        .expect("暂存备份条目应渲染「来源详情」按钮");
    let sp = src_detail_rect.center();
    let _ = run_frame(&ctx, &mut app, 1.05, Some((sp, None)), "trash");
    let _ = run_frame(&ctx, &mut app, 1.1, Some((sp, Some(true))), "trash");
    let _ = run_frame(&ctx, &mut app, 1.15, Some((sp, Some(false))), "trash");
    assert!(
        app.operation_detail_modal.is_some(),
        "点击暂存备份条目的「来源详情」应打开对应操作详情弹窗"
    );
}
