use diskwarden::agent_bridge::mcp_stdio::handle_jsonrpc_line;
use diskwarden::agent_bridge::skill_exporter::{merge_mcp_config, render_disk_guardian_skill_md};
use diskwarden::config::DiskWardenConfig;
use diskwarden::domains::agent_sprawl::scan_git_worktrees;
use diskwarden::domains::agent_state::scan_cursor_zombie_workspaces;
use diskwarden::domains::model_hub::ModelHubDomain;
use diskwarden::domains::pattern_and_caches::PatternAndCachesDomain;
use diskwarden::domains::CleanupDomainProvider;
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

    // 有效租约硬阻断，过期租约降级 L1 并带出 keep_globs
    let (ev_la, _, _) = guard.inspect_path(&leased_active, false, false);
    assert!(ev_la.iter().any(|e| e.kind == LockKind::ActiveLease && e.is_hard_blocker));

    let (ev_le, keep_le, tier_override) = guard.inspect_path(&leased_expired, false, false);
    assert!(!ev_le.iter().any(|e| e.is_hard_blocker));
    assert_eq!(tier_override, Some(RestoreCostTier::L1));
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
    rules.warm_hours = 0; // 让新创建的干净 worktree 可在单测中立刻落入 L1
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
    assert_eq!(clean_node.effective_tier, RestoreCostTier::L1);

    // 2. Cursor 僵尸 workspaceStorage 检测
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
    assert_eq!(zombies[0].effective_tier, RestoreCostTier::L1);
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
    assert!(nodes.iter().any(|n| n.id.contains("ollama:orphan_blobs") && n.effective_tier == RestoreCostTier::L1));
    assert!(nodes.iter().any(|n| n.id.contains("hf:incomplete") && n.effective_tier == RestoreCostTier::L0));
    assert!(nodes.iter().any(|n| n.id.contains("hf:old_snapshots") && n.effective_tier == RestoreCostTier::L1));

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

    // 1. 构造 L0 / L1 / L2 / L3 四个文件目录，验证 InAppGuardian 严格遵循四级自治契约
    let l0_dir = tmp.path().join("l0_junk");
    let l1_dir = tmp.path().join("l1_sandbox");
    let l2_dir = tmp.path().join("l2_pkg_cache");
    let l3_dir = tmp.path().join("l3_memory");
    for (d, sz) in [(&l0_dir, 4096), (&l1_dir, 8192), (&l2_dir, 16384), (&l3_dir, 32768)] {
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
        mk("n_l1", &l1_dir, RestoreCostTier::L1, GovernanceAction::SameVolumeTrash, 8192),
        mk("n_l2", &l2_dir, RestoreCostTier::L2, GovernanceAction::FastPurge, 16384),
        mk("n_l3", &l3_dir, RestoreCostTier::L3, GovernanceAction::ManualOnly, 32768),
    ];

    let guardian = InAppGuardian::new(cfg.clone(), RulesConfig::builtin(), GuardianConfig::default());
    let run = guardian.run_once_on_nodes(&nodes, "unit_test", false);
    assert_eq!(run.l0_purged_items, 1);
    assert_eq!(run.l1_trashed_items, 1);
    assert_eq!(run.l2_alert_bytes, 16384);
    assert!(!l0_dir.exists(), "L0 应被自动直清");
    assert!(!l1_dir.exists(), "L1 应被自动移入同盘暂存区");
    assert!(l2_dir.exists(), "L2 绝不允许被自动守护删除");
    assert!(l3_dir.exists(), "L3 绝不允许被自动守护删除");

    // 确认 L1 存在于同盘暂存表且可还原
    let audit = AuditStore::new(cfg.history_db_path());
    let staged = audit.list_trash_entries(true, 10);
    assert_eq!(staged.len(), 1);
    restore_from_same_volume_trash(&staged[0].id, &audit).unwrap();
    assert!(l1_dir.join("data.bin").is_file());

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
