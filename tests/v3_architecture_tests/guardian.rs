#[test]
fn test_v3_strict_l0_ring1_running_client_cooldown_and_webstorage_downgrade() {
    use diskwarden::domains::agent_state::AgentStateDomain;

    let tmp = TempDir::new().unwrap();
    let mut cfg = test_config(tmp.path());

    // 模拟 Cursor 与 Codex 目录结构
    let fake_cursor = tmp.path().join("FakeCursor");
    fs::create_dir_all(fake_cursor.join("User").join("globalStorage")).unwrap();
    fs::write(
        fake_cursor.join("User").join("globalStorage").join("state.vscdb"),
        vec![b'S'; 8 * 1024],
    )
    .unwrap();
    fs::create_dir_all(fake_cursor.join("CachedData")).unwrap();
    fs::write(fake_cursor.join("CachedData").join("v8.bin"), vec![b'C'; 24 * 1024]).unwrap();
    fs::create_dir_all(fake_cursor.join("WebStorage")).unwrap();
    fs::write(fake_cursor.join("WebStorage").join("origin.ldb"), vec![b'W'; 16 * 1024]).unwrap();
    fs::create_dir_all(fake_cursor.join("CachedExtensionVSIXs")).unwrap();
    fs::write(
        fake_cursor.join("CachedExtensionVSIXs").join("ext.vsix"),
        vec![b'E'; 16 * 1024],
    )
    .unwrap();

    let fake_codex = tmp.path().join("FakeCodex");
    fs::create_dir_all(fake_codex.join("cache")).unwrap();
    fs::write(fake_codex.join("cache").join("idx.bin"), vec![b'X'; 16 * 1024]).unwrap();
    fs::create_dir_all(fake_codex.join(".tmp")).unwrap();
    fs::write(fake_codex.join(".tmp").join("scratch.tmp"), vec![b'T'; 12 * 1024]).unwrap();
    fs::create_dir_all(fake_codex.join("visualizations")).unwrap();
    fs::write(
        fake_codex.join("visualizations").join("chart.jar"),
        vec![b'V'; 20 * 1024],
    )
    .unwrap();

    cfg.tool_path_overrides.insert("cursor".into(), fake_cursor.clone());
    cfg.tool_path_overrides.insert("codex".into(), fake_codex.clone());

    let rules = RulesConfig::builtin();
    let env_disc = DiscoveredEnvironment::default();

    // 1. 宿主客户端正在运行时（即使 min_l0_age_hours = 0）：所有缓存必须被 OwningProcessRunning 硬锁升为 L3，绝不进入 L0！
    let running_guard = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(vec![
            ProcessRecord {
                pid: 51001,
                parent_pid: Some(4),
                name: "Cursor.exe".into(),
                exe: None,
                cwd: None,
                cmd_args: vec!["Cursor.exe".into()],
                command_line: "Cursor.exe".into(),
                start_time: (now_unix_secs() - 600.0) as u64,
                referenced_paths: Vec::new(),
            },
            ProcessRecord {
                pid: 51002,
                parent_pid: Some(4),
                name: "codex.exe".into(),
                exe: None,
                cwd: None,
                cmd_args: vec!["codex.exe".into()],
                command_line: "codex.exe".into(),
                start_time: (now_unix_secs() - 600.0) as u64,
                referenced_paths: Vec::new(),
            },
        ]),
        DockerMountSnapshot::default(),
        &[],
        CrossRefIndex::default(),
    );

    let domain_no_cooldown = AgentStateDomain {
        include_optional: false,
        tool_filter: Some(vec!["cursor".into(), "codex".into()]),
        min_l0_age_hours: 0,
    };
    let nodes_running = domain_no_cooldown.scan(&cfg, &rules, &env_disc, &running_guard);
    let cursor_running = nodes_running.iter().find(|n| n.provider_id == "cursor").unwrap();
    let cached_data_running = cursor_running
        .children
        .iter()
        .find(|c| c.name == "CachedData")
        .expect("应扫出 Cursor CachedData");
    assert_eq!(cached_data_running.effective_tier, RestoreCostTier::L3);
    assert_eq!(cached_data_running.recommended_action, GovernanceAction::ManualOnly);
    assert_eq!(cached_data_running.reclaimable_bytes, 0);
    assert!(cached_data_running
        .lock_evidence
        .iter()
        .any(|e| e.kind == LockKind::OwningProcessRunning && e.is_hard_blocker));

    let playbook = build_action_playbook(cached_data_running, cached_data_running.recommended_action);
    assert!(
        playbook.steps.iter().any(|s| s.title.contains("Cursor.exe") || s.description.contains("Cursor.exe")),
        "OwningProcessRunning 操作指南应提示退出正在运行的宿主客户端"
    );

    let codex_running = nodes_running.iter().find(|n| n.provider_id == "codex").unwrap();
    for cname in ["cache", ".tmp", "visualizations"] {
        let sub = codex_running
            .children
            .iter()
            .find(|c| c.name == cname)
            .unwrap_or_else(|| panic!("应扫出 Codex {cname}"));
        assert_eq!(sub.effective_tier, RestoreCostTier::L3, "运行中的 Codex {cname} 绝不能进 L0");
        assert_eq!(sub.reclaimable_bytes, 0);
        assert!(sub
            .lock_evidence
            .iter()
            .any(|e| e.kind == LockKind::OwningProcessRunning && e.is_hard_blocker));
    }

    // 2. 客户端已退出但文件刚刚写入（默认 4h 冷却期）：纯缓存自动降级为 L2，不得进 L0
    let idle_guard = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(Vec::new()),
        DockerMountSnapshot::default(),
        &[],
        CrossRefIndex::default(),
    );
    let domain_default_cooldown = AgentStateDomain {
        include_optional: false,
        tool_filter: Some(vec!["cursor".into(), "codex".into()]),
        ..Default::default()
    };
    let nodes_fresh = domain_default_cooldown.scan(&cfg, &rules, &env_disc, &idle_guard);
    let cursor_fresh = nodes_fresh.iter().find(|n| n.provider_id == "cursor").unwrap();
    let cached_data_fresh = cursor_fresh
        .children
        .iter()
        .find(|c| c.name == "CachedData")
        .unwrap();
    assert_eq!(
        cached_data_fresh.effective_tier,
        RestoreCostTier::L2,
        "刚写入未满 4h 冷却期的 CachedData 必须降级为 L2"
    );
    assert!(cached_data_fresh.warnings.iter().any(|w| w.contains("冷却期")));

    // 3. 客户端已退出且冷却期已满足（模拟 min_l0_age_hours = 0）：
    //    - 纯缓存 CachedData / cache / .tmp / visualizations 可作为 L0 清理；
    //    - WebStorage / CachedExtensionVSIXs 永远降级为 L2 手动处理！
    let nodes_cooled = domain_no_cooldown.scan(&cfg, &rules, &env_disc, &idle_guard);
    let cursor_cooled = nodes_cooled.iter().find(|n| n.provider_id == "cursor").unwrap();
    let mut cached_data_cooled = cursor_cooled
        .children
        .iter()
        .find(|c| c.name == "CachedData")
        .unwrap()
        .clone();
    assert_eq!(cached_data_cooled.effective_tier, RestoreCostTier::L0);
    assert_eq!(cached_data_cooled.recommended_action, GovernanceAction::FastPurge);
    assert!(cached_data_cooled.reclaimable_bytes > 0);

    for l2_only in ["WebStorage", "CachedExtensionVSIXs"] {
        let sub = cursor_cooled
            .children
            .iter()
            .find(|c| c.name == l2_only)
            .unwrap_or_else(|| panic!("应扫出 Cursor {l2_only}"));
        assert_eq!(
            sub.effective_tier,
            RestoreCostTier::L2,
            "Cursor {l2_only} 不应列入第0档 L0"
        );
        assert_eq!(sub.recommended_action, GovernanceAction::SameVolumeTrash);
    }

    // 4. 即使节点在扫描时是 L0，若自动守护执行前 Cursor.exe 启动了，recheck_l0_node_for_guardian 必须实时拦截！
    assert!(
        !running_guard.recheck_l0_node_for_guardian(&mut cached_data_cooled),
        "守护复检发现 Cursor.exe 重新启动后必须拒绝自动清理"
    );
    assert_eq!(cached_data_cooled.effective_tier, RestoreCostTier::L3);
}

#[test]
fn test_v3_strict_l0_cmdline_exe_hsperfdata_and_lock_hints_lifetime() {
    use diskwarden::foundation::guard::process_lock::extract_paths_from_arg;

    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());
    let fake_temp = tmp.path().join("strict_temp");
    fs::create_dir_all(&fake_temp).unwrap();

    // 1. 校验增强命令行路径抽取：-javaagent:path=opt、分号拼接 CLASSPATH、@rsp、file:/// URI
    let jar = fake_temp.join("mockitoboot9911.jar");
    let rsp = fake_temp.join("compile.rsp");
    let cp_a = fake_temp.join("lib_a.jar");
    fs::write(&jar, b"jar").unwrap();
    fs::write(&rsp, b"@args").unwrap();
    fs::write(&cp_a, b"liba").unwrap();

    let javaagent_arg = format!("-javaagent:{}=verbose", jar.display());
    let extracted_ja = extract_paths_from_arg(&javaagent_arg);
    assert!(
        extracted_ja.iter().any(|p| p == &jar),
        "-javaagent:path=opt 应准确抽取出 JAR 路径: {:?}",
        extracted_ja
    );

    let cp_arg = format!("{};{}", cp_a.display(), jar.display());
    let extracted_cp = extract_paths_from_arg(&cp_arg);
    assert!(extracted_cp.iter().any(|p| p == &cp_a));
    assert!(extracted_cp.iter().any(|p| p == &jar));

    let rsp_arg = format!("@{}", rsp.display());
    assert!(extract_paths_from_arg(&rsp_arg).iter().any(|p| p == &rsp));

    let uri_arg = format!(
        "file:///{}",
        jar.to_string_lossy().replace('\\', "/")
    );
    let extracted_uri = extract_paths_from_arg(&uri_arg);
    assert!(
        extracted_uri
            .iter()
            .any(|p| p.to_string_lossy().eq_ignore_ascii_case(&jar.to_string_lossy())),
        "file:/// URI 应正确还原本地路径: {:?}",
        extracted_uri
    );

    // 2. 进程 EXE 位于目标目录内也必须命中命令行/进程锁
    let exe_dir = fake_temp.join("flutter_tools.exe_running");
    fs::create_dir_all(&exe_dir).unwrap();
    let fake_exe = exe_dir.join("helper.exe");
    fs::write(&fake_exe, vec![b'E'; 4096]).unwrap();

    let snap_exe = ProcessSnapshot::from_records(vec![ProcessRecord {
        pid: 61001,
        parent_pid: Some(4),
        name: "helper.exe".into(),
        exe: Some(fake_exe.clone()),
        cwd: None,
        cmd_args: vec!["helper.exe".into()],
        command_line: "helper.exe".into(),
        start_time: (now_unix_secs() - 60.0) as u64,
        referenced_paths: vec![fake_exe.clone()],
    }]);
    assert!(
        !snap_exe.find_cmdline_locks(&exe_dir).is_empty(),
        "进程 exe 路径位于目标目录内必须命中进程锁"
    );

    // 3. hsperfdata_<user> 中包含存活 JVM PID 文件时必须硬锁，纯死 PID 不锁
    let hsperf_live = fake_temp.join("hsperfdata_alice");
    let hsperf_dead = fake_temp.join("hsperfdata_bob");
    fs::create_dir_all(&hsperf_live).unwrap();
    fs::create_dir_all(&hsperf_dead).unwrap();
    fs::write(hsperf_live.join("62001"), vec![b'P'; 1024]).unwrap();
    fs::write(hsperf_dead.join("999998"), vec![b'D'; 1024]).unwrap();

    let snap_jvm = ProcessSnapshot::from_records(vec![ProcessRecord {
        pid: 62001,
        parent_pid: Some(4),
        name: "java.exe".into(),
        exe: None,
        cwd: None,
        cmd_args: vec!["java.exe".into(), "-version".into()],
        command_line: "java.exe -version".into(),
        start_time: (now_unix_secs() - 300.0) as u64,
        referenced_paths: Vec::new(),
    }]);
    let guard_jvm = SafetyGuard::for_testing(
        snap_jvm,
        DockerMountSnapshot::default(),
        &[],
        CrossRefIndex::default(),
    );
    let (ev_live, _, _) = guard_jvm.inspect_path_strict(&hsperf_live, false, false, false);
    assert!(
        ev_live.iter().any(|e| e.is_hard_blocker && e.pid == Some(62001)),
        "hsperfdata 存活 JVM PID 文件必须产生硬阻断锁"
    );
    let (ev_dead, _, _) = guard_jvm.inspect_path_strict(&hsperf_dead, false, false, false);
    assert!(
        !ev_dead.iter().any(|e| e.is_hard_blocker),
        "仅含已退出 PID 的 hsperfdata 孤儿目录不应被误锁"
    );

    // 4. %TEMP% 规则 lock_hints 存活期保护 + 部分锁定成员剥离重算体积
    let temp2 = tmp.path().join("temp_hints");
    let m_locked = temp2.join("flutter_tools.1111aaaa");
    let m_idle = temp2.join("flutter_tools.2222bbbb");
    fs::create_dir_all(&m_locked).unwrap();
    fs::create_dir_all(&m_idle).unwrap();
    fs::write(m_locked.join("a.dill"), vec![b'A'; 16 * 1024]).unwrap();
    fs::write(m_idle.join("b.dill"), vec![b'B'; 24 * 1024]).unwrap();

    let mut rules = RulesConfig::builtin();
    for tr in &mut rules.temp_rules {
        tr.min_age_hours = 0;
        tr.keep_latest_n = None;
    }

    let domain = PatternAndCachesDomain {
        temp_dir_override: Some(temp2.clone()),
        workspace_roots_override: Some(Vec::new()),
        include_package_caches: false,
    };

    // 4a. dart.exe 正在运行且启动早于刚刚生成的 temp 文件 -> 整个批次均命中 OwningProcessRunning 升 L3
    let guard_dart = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(vec![ProcessRecord {
            pid: 63001,
            parent_pid: Some(4),
            name: "dart.exe".into(),
            exe: None,
            cwd: None,
            cmd_args: vec!["dart.exe".into(), "run".into()],
            command_line: "dart.exe run".into(),
            start_time: (now_unix_secs() - 300.0) as u64,
            referenced_paths: Vec::new(),
        }]),
        DockerMountSnapshot::default(),
        &[],
        CrossRefIndex::default(),
    );
    let nodes_dart = domain.scan(&cfg, &rules, &DiscoveredEnvironment::default(), &guard_dart);
    let fl_dart = nodes_dart
        .iter()
        .find(|n| n.provider_id == "temp_flutter_tools")
        .expect("应扫出 flutter_tools 批次");
    assert_eq!(fl_dart.effective_tier, RestoreCostTier::L3);
    assert_eq!(fl_dart.recommended_action, GovernanceAction::ManualOnly);
    assert_eq!(fl_dart.reclaimable_bytes, 0);
    assert!(fl_dart
        .lock_evidence
        .iter()
        .any(|e| e.kind == LockKind::OwningProcessRunning && e.is_hard_blocker));

    // 4b. 仅其中一个成员被某活跃进程命令行引用 -> 自动剥离该成员，保留其余无锁成员并重算体积与数量！
    let guard_partial = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(vec![ProcessRecord {
            pid: 63002,
            parent_pid: Some(4),
            name: "worker.exe".into(),
            exe: None,
            cwd: Some(m_locked.clone()),
            cmd_args: vec!["worker.exe".into()],
            command_line: "worker.exe".into(),
            start_time: (now_unix_secs() - 300.0) as u64,
            referenced_paths: vec![m_locked.clone()],
        }]),
        DockerMountSnapshot::default(),
        &[],
        CrossRefIndex::default(),
    );
    let nodes_part = domain.scan(&cfg, &rules, &DiscoveredEnvironment::default(), &guard_partial);
    let fl_part = nodes_part
        .iter()
        .find(|n| n.provider_id == "temp_flutter_tools")
        .unwrap();
    assert_eq!(fl_part.effective_tier, RestoreCostTier::L0);
    assert_eq!(fl_part.member_paths.len(), 1);
    assert!(fl_part.member_paths[0].ends_with("flutter_tools.2222bbbb"));
    assert_eq!(fl_part.logical_bytes, 24 * 1024);
    assert!(fl_part.name.contains("(1 项)"), "批次名应更新为剩余 1 项: {}", fl_part.name);
    assert!(fl_part.warnings.iter().any(|w| w.contains("已自动排除")));
}

#[test]
fn test_v3_strict_l0_workspace_parent_process_and_model_partial_cooldown() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());

    // 1. 构造含 Flutter RetainLatestN、build/test_cache 和损坏 Git Worktree 的工程目录
    let ws_parent = tmp.path().join("ws_parent");
    let ws = ws_parent.join("active_flutter_repo");
    fs::create_dir_all(ws.join(".dart_tool").join("flutter_build")).unwrap();
    fs::write(ws.join("pubspec.yaml"), "name: strict_demo\n").unwrap();
    let h1 = ws.join(".dart_tool").join("flutter_build").join("11111111111111111111111111111111");
    let h2 = ws.join(".dart_tool").join("flutter_build").join("22222222222222222222222222222222");
    fs::create_dir_all(&h1).unwrap();
    fs::write(h1.join("a.bin"), vec![b'1'; 16 * 1024]).unwrap();
    thread::sleep(StdDuration::from_millis(60));
    fs::create_dir_all(&h2).unwrap();
    fs::write(h2.join("b.bin"), vec![b'2'; 16 * 1024]).unwrap();

    fs::create_dir_all(ws.join("build").join("test_cache")).unwrap();
    fs::write(ws.join("build").join("test_cache").join("t.bin"), vec![b'T'; 96 * 1024]).unwrap();

    // 初始化 Git 主仓并制造损坏的幽灵 worktree
    let git_ok = Command::new("git")
        .args(["init"])
        .current_dir(&ws)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if git_ok {
        let _ = Command::new("git").args(["config", "user.email", "t@t.com"]).current_dir(&ws).output();
        let _ = Command::new("git").args(["config", "user.name", "t"]).current_dir(&ws).output();
        let _ = Command::new("git").args(["add", "pubspec.yaml"]).current_dir(&ws).output();
        let _ = Command::new("git").args(["commit", "-m", "init"]).current_dir(&ws).output();
        let ghost_wt = tmp.path().join("ghost_wt");
        let _ = Command::new("git")
            .args(["worktree", "add", "-b", "ghost", &ghost_wt.to_string_lossy()])
            .current_dir(&ws)
            .output();
        let _ = fs::remove_dir_all(&ghost_wt);
    }

    let mut rules = RulesConfig::builtin();
    for rr in &mut rules.retain_rules {
        rr.min_age_hours = 0;
        rr.keep_latest_n = 1;
    }
    for wr in &mut rules.workspace_artifact_rules {
        wr.min_age_hours = 0;
    }

    let guard_ws_busy = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(vec![ProcessRecord {
            pid: 64001,
            parent_pid: Some(4),
            name: "pwsh.exe".into(),
            exe: None,
            cwd: Some(ws.clone()),
            cmd_args: vec!["pwsh.exe".into()],
            command_line: "pwsh.exe".into(),
            start_time: (now_unix_secs() - 300.0) as u64,
            referenced_paths: vec![ws.clone()],
        }]),
        DockerMountSnapshot::default(),
        &[],
        CrossRefIndex::default(),
    );
    let guard_idle = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(Vec::new()),
        DockerMountSnapshot::default(),
        &[],
        CrossRefIndex::default(),
    );

    let r3 = PatternAndCachesDomain {
        temp_dir_override: Some(tmp.path().join("empty_temp")),
        workspace_roots_override: Some(vec![ws_parent.clone()]),
        include_package_caches: false,
    };
    let busy_nodes = r3.scan(&cfg, &rules, &DiscoveredEnvironment::default(), &guard_ws_busy);
    let retain_busy = busy_nodes
        .iter()
        .find(|n| n.provider_id == "workspace_flutter_build_hashes")
        .expect("应扫出 workspace_flutter_build_hashes");
    let test_cache_busy = busy_nodes
        .iter()
        .find(|n| n.provider_id == "workspace_build_test_cache")
        .expect("应扫出 workspace_build_test_cache");
    assert_eq!(retain_busy.effective_tier, RestoreCostTier::L3);
    assert_eq!(retain_busy.recommended_action, GovernanceAction::ManualOnly);
    assert_eq!(retain_busy.reclaimable_bytes, 0);
    assert_eq!(test_cache_busy.effective_tier, RestoreCostTier::L3);
    assert_eq!(test_cache_busy.recommended_action, GovernanceAction::ManualOnly);

    // 当工程目录空闲无活跃进程时，应恢复为 L0 可清理
    let idle_nodes = r3.scan(&cfg, &rules, &DiscoveredEnvironment::default(), &guard_idle);
    let retain_idle = idle_nodes
        .iter()
        .find(|n| n.provider_id == "workspace_flutter_build_hashes")
        .unwrap();
    let test_cache_idle = idle_nodes
        .iter()
        .find(|n| n.provider_id == "workspace_build_test_cache")
        .unwrap();
    assert_eq!(retain_idle.effective_tier, RestoreCostTier::L0);
    assert_eq!(test_cache_idle.effective_tier, RestoreCostTier::L0);

    if git_ok {
        let now = now_unix_secs();
        let wt_busy = scan_git_worktrees(&[ws.clone()], false, &rules, &guard_ws_busy, now);
        if let Some(prune_node) = wt_busy.iter().find(|n| n.id.starts_with("r2:wt_prune:")) {
            assert_eq!(
                prune_node.effective_tier,
                RestoreCostTier::L3,
                "主仓内有活跃进程时禁止将 git worktree prune 归入 L0"
            );
            assert_eq!(prune_node.recommended_action, GovernanceAction::ManualOnly);
        }
        let wt_idle = scan_git_worktrees(&[ws.clone()], false, &rules, &guard_idle, now);
        if let Some(prune_node) = wt_idle.iter().find(|n| n.id.starts_with("r2:wt_prune:")) {
            assert_eq!(prune_node.effective_tier, RestoreCostTier::L0);
            assert_eq!(prune_node.recommended_action, GovernanceAction::GitWorktreePrune);
        }
    }

    // 2. 第四环大模型下载残片默认 2h 冷却保护 + ollama 进程运行中硬锁
    let ollama = tmp.path().join("ollama_models");
    let hf = tmp.path().join("hf_hub");
    fs::create_dir_all(ollama.join("blobs")).unwrap();
    fs::write(ollama.join("blobs").join("sha256-dl-partial"), vec![b'P'; 16 * 1024]).unwrap();
    let hf_repo = hf.join("models--demo--tiny");
    fs::create_dir_all(hf_repo.join("blobs")).unwrap();
    fs::write(hf_repo.join("blobs").join("chunk.incomplete"), vec![b'I'; 16 * 1024]).unwrap();

    let hubs = vec![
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
    ];

    // 默认 2h 冷却期下，刚写入的 -partial / .incomplete 绝不能进入 L0！
    let model_default = ModelHubDomain {
        hubs_override: Some(hubs.clone()),
        ..Default::default()
    };
    let fresh_models = model_default.scan(&cfg, &rules, &DiscoveredEnvironment::default(), &guard_idle);
    let ol_fresh = fresh_models.iter().find(|n| n.id.contains("ollama:partial")).unwrap();
    let hf_fresh = fresh_models.iter().find(|n| n.id.contains("hf:incomplete")).unwrap();
    assert_eq!(ol_fresh.effective_tier, RestoreCostTier::L2, "未冷却的 Ollama -partial 必须降级 L2");
    assert_eq!(hf_fresh.effective_tier, RestoreCostTier::L2, "未冷却的 HF .incomplete 必须降级 L2");

    // 即使冷却期为 0，只要 ollama.exe 正在运行且早于该下载残片，必须硬锁为 L3！
    let guard_ollama = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(vec![ProcessRecord {
            pid: 64009,
            parent_pid: Some(4),
            name: "ollama.exe".into(),
            exe: None,
            cwd: None,
            cmd_args: vec!["ollama.exe".into(), "serve".into()],
            command_line: "ollama.exe serve".into(),
            start_time: (now_unix_secs() - 600.0) as u64,
            referenced_paths: Vec::new(),
        }]),
        DockerMountSnapshot::default(),
        &[],
        CrossRefIndex::default(),
    );
    let model_zero_age = ModelHubDomain {
        hubs_override: Some(hubs),
        min_partial_age_hours: 0,
        ..Default::default()
    };
    let ol_busy_nodes = model_zero_age.scan(&cfg, &rules, &DiscoveredEnvironment::default(), &guard_ollama);
    let ol_busy = ol_busy_nodes.iter().find(|n| n.id.contains("ollama:partial")).unwrap();
    assert_eq!(ol_busy.effective_tier, RestoreCostTier::L3);
    assert_eq!(ol_busy.recommended_action, GovernanceAction::ManualOnly);
    assert_eq!(ol_busy.reclaimable_bytes, 0);
}

#[cfg(windows)]
#[test]
fn test_v3_strict_l0_os_open_handle_blocks_scan_executor_and_guardian() {
    use diskwarden::foundation::guard::process_lock::probe_active_handle_lock;

    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());

    // 1. 在 %TEMP% 目录构造两个缓存目录，并对其中一个打开真实的 Windows 只读文件句柄
    let fake_temp = tmp.path().join("handle_temp");
    let locked_dir = fake_temp.join("flutter_tools.locked01");
    let idle_dir = fake_temp.join("flutter_tools.idle0002");
    fs::create_dir_all(&locked_dir).unwrap();
    fs::create_dir_all(&idle_dir).unwrap();
    let locked_file = locked_dir.join("active.dill");
    let idle_file = idle_dir.join("stale.dill");
    fs::write(&locked_file, vec![b'L'; 16 * 1024]).unwrap();
    fs::write(&idle_file, vec![b'U'; 16 * 1024]).unwrap();

    // 持有真实 OS 文件句柄（模拟只读/内存映射/无命令行参数的运行中缓存引用）
    let held_handle = fs::OpenOptions::new().read(true).open(&locked_file).unwrap();

    // 1a. 内核共享模式句柄探测必须命中 locked_dir，而放行 idle_dir
    let probe_hit = probe_active_handle_lock(&locked_dir, 16)
        .expect("Windows 内核探测必须捕获打开中的只读文件句柄");
    assert!(!probe_hit.is_dir_handle);
    assert_eq!(probe_hit.win32_error, 32); // ERROR_SHARING_VIOLATION
    assert!(probe_active_handle_lock(&idle_dir, 16).is_none());

    // 1b. 第三环扫描（即使 ProcessSnapshot 为空、命令行无任何线索）也必须剥离持有句柄的目录
    let mut rules = RulesConfig::builtin();
    for tr in &mut rules.temp_rules {
        tr.min_age_hours = 0;
        tr.keep_latest_n = None;
    }
    let guard_empty = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(Vec::new()),
        DockerMountSnapshot::default(),
        &[],
        CrossRefIndex::default(),
    );
    let domain = PatternAndCachesDomain {
        temp_dir_override: Some(fake_temp.clone()),
        workspace_roots_override: Some(Vec::new()),
        include_package_caches: false,
    };
    let scanned = domain.scan(&cfg, &rules, &DiscoveredEnvironment::default(), &guard_empty);
    let batch_scanned = scanned
        .iter()
        .find(|n| n.provider_id == "temp_flutter_tools")
        .expect("应扫出 flutter_tools 批次");
    assert_eq!(batch_scanned.effective_tier, RestoreCostTier::L0);
    assert_eq!(batch_scanned.member_paths.len(), 1);
    assert!(
        batch_scanned.member_paths[0].ends_with("flutter_tools.idle0002"),
        "持有活跃句柄的目录必须从 L0 批次中自动剔除: {:?}",
        batch_scanned.member_paths
    );

    // 1c. 若目录内仅有被句柄锁定的单一项，必须整项升为 L3 并产出 ActiveFileHandle 操作指南
    let only_locked_temp = tmp.path().join("only_locked_temp");
    let only_dir = only_locked_temp.join("flutter_tools.onlylock");
    fs::create_dir_all(&only_dir).unwrap();
    let only_file = only_dir.join("busy.dill");
    fs::write(&only_file, vec![b'B'; 8 * 1024]).unwrap();
    let held_only = fs::OpenOptions::new().read(true).open(&only_file).unwrap();
    let domain_only = PatternAndCachesDomain {
        temp_dir_override: Some(only_locked_temp.clone()),
        workspace_roots_override: Some(Vec::new()),
        include_package_caches: false,
    };
    let scanned_only = domain_only.scan(&cfg, &rules, &DiscoveredEnvironment::default(), &guard_empty);
    let node_only = scanned_only
        .iter()
        .find(|n| n.provider_id == "temp_flutter_tools")
        .unwrap();
    assert_eq!(node_only.effective_tier, RestoreCostTier::L3);
    assert_eq!(node_only.recommended_action, GovernanceAction::ManualOnly);
    assert_eq!(node_only.reclaimable_bytes, 0);
    assert!(node_only
        .lock_evidence
        .iter()
        .any(|e| e.kind == LockKind::ActiveFileHandle && e.is_hard_blocker));
    let pb = build_action_playbook(node_only, node_only.recommended_action);
    assert!(pb.steps.iter().any(|s| s.title.contains("句柄") || s.description.contains("句柄")));
    drop(held_only);

    // 2. 即使绕过扫描，把同时含「活跃句柄成员 + 闲置成员」的过期 L0 批次节点直接送入 InAppGuardian：
    //    守护实时复检与执行器逐成员校验必须保住活跃句柄目录，同时正常清理闲置目录！
    let stale_l0_node = GovernanceNode {
        id: "r3:temp:flutter_tools_live_check".into(),
        ring: RingKind::PatternAndCaches,
        provider_id: "temp_flutter_tools".into(),
        name: "Flutter/Dart 临时目录 (2 项)".into(),
        path: fake_temp.to_string_lossy().into_owned(),
        logical_bytes: 32 * 1024,
        disk_bytes: 32 * 1024,
        reclaimable_bytes: 32 * 1024,
        cluster_waste_bytes: 0,
        file_count: 2,
        ntfs_compressed: false,
        deep_latest_mtime: now_unix_secs() - 7200.0,
        thermal: ThermalTier::Warm,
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
            locked_dir.to_string_lossy().into_owned(),
            idle_dir.to_string_lossy().into_owned(),
        ],
        lock_evidence: Vec::new(),
        notes: String::new(),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };

    let guardian = InAppGuardian::new(
        cfg.clone(),
        rules.clone(),
        GuardianConfig {
            enabled: true,
            auto_purge_l0: true,
            ..Default::default()
        },
    );
    let rec = guardian.run_once_on_nodes(&[stale_l0_node], "manual", false);
    assert_eq!(rec.l0_purged_items, 1);
    assert!(
        locked_file.exists(),
        "持有打开句柄的成员绝不能被自动守护或执行器删除！"
    );
    assert!(
        !idle_dir.exists(),
        "同一批次内真正无锁的闲置缓存成员应正常被清理！"
    );
    drop(held_handle);

    // 3. RetainLatestN 裁剪同样必须跳过持有打开句柄的旧构建哈希目录
    let retain_root = tmp.path().join("flutter_retain_handle");
    let old_locked = retain_root.join("11111111111111111111111111111111");
    let old_idle = retain_root.join("22222222222222222222222222222222");
    let newest = retain_root.join("33333333333333333333333333333333");
    fs::create_dir_all(&old_locked).unwrap();
    fs::write(old_locked.join("kernel_blob.bin"), vec![b'1'; 12 * 1024]).unwrap();
    fs::create_dir_all(&old_idle).unwrap();
    fs::write(old_idle.join("kernel_blob.bin"), vec![b'2'; 12 * 1024]).unwrap();
    thread::sleep(StdDuration::from_millis(80));
    fs::create_dir_all(&newest).unwrap();
    fs::write(newest.join("kernel_blob.bin"), vec![b'3'; 12 * 1024]).unwrap();

    let held_retain = fs::OpenOptions::new()
        .read(true)
        .open(old_locked.join("kernel_blob.bin"))
        .unwrap();

    let retain_node = GovernanceNode {
        id: "r3:retain:handle_test".into(),
        ring: RingKind::PatternAndCaches,
        provider_id: "retain_flutter_build".into(),
        name: "Flutter 构建哈希缓存".into(),
        path: retain_root.to_string_lossy().into_owned(),
        logical_bytes: 36 * 1024,
        disk_bytes: 36 * 1024,
        reclaimable_bytes: 24 * 1024,
        cluster_waste_bytes: 0,
        file_count: 3,
        ntfs_compressed: false,
        deep_latest_mtime: now_unix_secs() - 7200.0,
        thermal: ThermalTier::Warm,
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
    let report = exec.execute_batch(
        &[GovernanceExecRequest {
            node: retain_node,
            action: GovernanceAction::RetainLatestN,
            destination: None,
        }],
        Some(&guard_empty),
        false,
    );
    assert_eq!(report.items[0].status, "success");
    assert!(newest.exists(), "最新构建哈希必须保留");
    assert!(
        old_locked.join("kernel_blob.bin").exists(),
        "旧构建哈希目录正持有活跃文件句柄时绝不能被 RetainLatestN 删除"
    );
    assert!(!old_idle.exists(), "无锁的旧构建哈希目录应正常裁剪");
    drop(held_retain);
}

#[test]
fn test_v3_retain_latest_one_for_temp_flutter_test_cache_codegen_and_custom_globs() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());

    // 1. %TEMP%\flutter_tools* 仅保留最新 1 个（验证内置 temp_flutter_tools 默认 keep_latest_n=1）
    let fake_temp = tmp.path().join("fake_temp_retain");
    let ft_old1 = fake_temp.join("flutter_tools.11111111");
    let ft_old2 = fake_temp.join("flutter_tools.22222222");
    let ft_new = fake_temp.join("flutter_tools.33333333");
    let unrelated = fake_temp.join("keep_unrelated_temp_dir");
    fs::create_dir_all(&ft_old1).unwrap();
    fs::write(ft_old1.join("a.dill"), vec![b'1'; 16 * 1024]).unwrap();
    fs::create_dir_all(&unrelated).unwrap();
    fs::write(unrelated.join("important.dat"), vec![b'U'; 16 * 1024]).unwrap();
    thread::sleep(StdDuration::from_millis(40));
    fs::create_dir_all(&ft_old2).unwrap();
    fs::write(ft_old2.join("b.dill"), vec![b'2'; 24 * 1024]).unwrap();
    thread::sleep(StdDuration::from_millis(40));
    fs::create_dir_all(&ft_new).unwrap();
    fs::write(ft_new.join("c.dill"), vec![b'3'; 32 * 1024]).unwrap();

    // 2. 工程目录：.dart_tool/flutter_build + build/test_cache/build + build/codegen-runs
    let ws_root = tmp.path().join("ws_retain_suite");
    let foundry_dir = ws_root
        .join("palantir")
        .join("202510")
        .join("foundry-client")
        .join("foundry");
    let tc_build = foundry_dir.join("build").join("test_cache").join("build");
    fs::create_dir_all(&tc_build).unwrap();
    fs::write(foundry_dir.join("pubspec.yaml"), "name: foundry\n").unwrap();
    let tc_old = tc_build.join("b81fd3c7");
    let tc_new = tc_build.join("2c6b8cdc7512644365a450527553ed40.cache.dill.track.dill");
    fs::write(&tc_old, vec![b'O'; 80 * 1024]).unwrap();
    thread::sleep(StdDuration::from_millis(40));
    fs::write(&tc_new, vec![b'N'; 96 * 1024]).unwrap();

    let conjure_dir = ws_root
        .join("palantir")
        .join("202510")
        .join("foundry-server")
        .join("open-foundry")
        .join("conjure-parent");
    let cg_runs = conjure_dir.join("build").join("codegen-runs");
    let cg_old = cg_runs.join("11111111-1111-4111-8111-111111111111");
    let cg_new = cg_runs.join("22222222-2222-4222-8222-222222222222");
    fs::create_dir_all(&cg_old).unwrap();
    fs::write(cg_old.join("gen.jar"), vec![b'G'; 48 * 1024]).unwrap();
    thread::sleep(StdDuration::from_millis(40));
    fs::create_dir_all(&cg_new).unwrap();
    fs::write(cg_new.join("gen.jar"), vec![b'H'; 52 * 1024]).unwrap();

    // 3. 验证内置规则默认值：全部为 keep_latest_n = 1
    let mut rules = RulesConfig::builtin();
    let builtin_temp_fl = rules
        .temp_rules
        .iter()
        .find(|r| r.id == "temp_flutter_tools")
        .expect("内置应包含 temp_flutter_tools");
    assert_eq!(builtin_temp_fl.keep_latest_n, Some(1));
    assert!(rules
        .retain_rules
        .iter()
        .any(|r| r.id == "workspace_flutter_build_hashes" && r.keep_latest_n == 1));
    assert!(rules
        .retain_rules
        .iter()
        .any(|r| r.id == "workspace_test_cache_build_retain" && r.keep_latest_n == 1));
    assert!(rules
        .retain_rules
        .iter()
        .any(|r| r.id == "workspace_codegen_runs_retain" && r.keep_latest_n == 1));

    // 清零冷却时间以便立刻在单测中执行裁剪（保留 keep_latest_n = 1 不变）
    for r in &mut rules.temp_rules {
        r.min_age_hours = 0;
    }
    for r in &mut rules.retain_rules {
        r.min_age_hours = 0;
    }
    for r in &mut rules.workspace_artifact_rules {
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

    // temp_flutter_tools 必须只选中旧的 2 个，排除最新 1 个和无关目录
    let temp_node = nodes
        .iter()
        .find(|n| n.provider_id == "temp_flutter_tools")
        .expect("应扫出 temp_flutter_tools");
    assert_eq!(temp_node.retain_keep_n, Some(1));
    assert_eq!(temp_node.member_paths.len(), 2);
    assert!(
        !temp_node
            .member_paths
            .iter()
            .any(|p| p.ends_with("flutter_tools.33333333")),
        "最新的 flutter_tools 目录绝不能进入清理清单: {:?}",
        temp_node.member_paths
    );

    // build/test_cache/build 应命中 retain 规则，且不应再产出冲突的整目录 workspace_build_test_cache
    let tc_node = nodes
        .iter()
        .find(|n| n.provider_id == "workspace_test_cache_build_retain")
        .expect("应扫出 workspace_test_cache_build_retain");
    assert_eq!(tc_node.recommended_action, GovernanceAction::RetainLatestN);
    assert_eq!(tc_node.metadata.get("evictable_count").map(String::as_str), Some("1"));
    assert!(
        !nodes
            .iter()
            .any(|n| n.provider_id == "workspace_build_test_cache"),
        "当 build/test_cache/build 已被 retain 规则纳管时，不应同时产出整目录 fast_purge 冲突节点"
    );

    // conjure-parent/build/codegen-runs（深度 5）必须被扫描发现并识别 1 个可裁剪旧目录
    let cg_node = nodes
        .iter()
        .find(|n| n.provider_id == "workspace_codegen_runs_retain")
        .expect("应扫出 workspace_codegen_runs_retain");
    assert_eq!(cg_node.recommended_action, GovernanceAction::RetainLatestN);
    assert_eq!(cg_node.metadata.get("evictable_count").map(String::as_str), Some("1"));

    // 执行清理：三处均应严格保留最新 1 项并删除历史旧项
    let exec = CleanupExecutor::new(cfg.clone(), GuardianConfig::default());
    let rep = exec.execute_batch(
        &[
            GovernanceExecRequest {
                node: temp_node.clone(),
                action: temp_node.recommended_action,
                destination: None,
            },
            GovernanceExecRequest {
                node: tc_node.clone(),
                action: GovernanceAction::RetainLatestN,
                destination: None,
            },
            GovernanceExecRequest {
                node: cg_node.clone(),
                action: GovernanceAction::RetainLatestN,
                destination: None,
            },
        ],
        Some(&guard),
        false,
    );
    assert!(rep.items.iter().all(|i| i.status == "success"));
    assert!(!ft_old1.exists() && !ft_old2.exists());
    assert!(ft_new.is_dir(), "最新的 flutter_tools* 目录必须保留");
    assert!(unrelated.join("important.dat").is_file(), "无关临时目录绝不能受影响");
    assert!(!tc_old.exists());
    assert!(tc_new.is_file(), "最新的 test_cache/build 文件必须保留");
    assert!(!cg_old.exists());
    assert!(cg_new.is_dir(), "最新的 codegen-runs UUID 目录必须保留");

    // 4. CustomRuleSpec 同时配置 keep_latest_n=1 与具体 globs 时，必须严格只裁剪命中 glob 的条目，绝不误删同目录无关文件
    let mixed_dir = tmp.path().join("mixed_custom_retain");
    let m_old = mixed_dir.join("flutter_tools.aaaa1111");
    let m_new = mixed_dir.join("flutter_tools.bbbb2222");
    let m_other_old = mixed_dir.join("other_precious_app_data");
    fs::create_dir_all(&m_other_old).unwrap();
    fs::write(m_other_old.join("db.bin"), vec![b'P'; 32 * 1024]).unwrap();
    fs::create_dir_all(&m_old).unwrap();
    fs::write(m_old.join("old.dill"), vec![b'1'; 20 * 1024]).unwrap();
    thread::sleep(StdDuration::from_millis(40));
    fs::create_dir_all(&m_new).unwrap();
    fs::write(m_new.join("new.dill"), vec![b'2'; 20 * 1024]).unwrap();

    let mut custom_rules = RulesConfig::builtin();
    custom_rules.temp_rules.clear();
    custom_rules.custom_rules.push(diskwarden::foundation::types::CustomRuleSpec {
        id: "custom_flutter_tools_retain1".into(),
        name: "Custom Flutter Tools Retain 1".into(),
        enabled: true,
        root_dir: mixed_dir.to_string_lossy().into_owned(),
        globs: vec!["flutter_tools*".into()],
        min_age_hours: 0,
        keep_latest_n: Some(1),
        hash_dirs_only: false,
        keep_file_globs: Vec::new(),
        restore_cost: "L0".into(),
        action: "retain_latest_n".into(),
        lock_hints: Vec::new(),
        description: "仅裁剪匹配 flutter_tools* 的旧目录，保留最新 1 个".into(),
        created_by: Some("antigravity".into()),
        updated_at: None,
    });
    let dom_custom = PatternAndCachesDomain {
        temp_dir_override: Some(tmp.path().join("empty_t")),
        workspace_roots_override: Some(Vec::new()),
        include_package_caches: false,
    };
    let c_nodes = dom_custom.scan(&cfg, &custom_rules, &DiscoveredEnvironment::default(), &guard);
    let c_node = c_nodes
        .iter()
        .find(|n| n.provider_id == "custom_flutter_tools_retain1")
        .expect("应扫出 custom retain 节点");
    assert_eq!(c_node.metadata.get("evictable_count").map(String::as_str), Some("1"));
    assert_eq!(c_node.metadata.get("kept_count").map(String::as_str), Some("1"));

    let rep_c = exec.execute_batch(
        &[GovernanceExecRequest {
            node: c_node.clone(),
            action: GovernanceAction::RetainLatestN,
            destination: None,
        }],
        Some(&guard),
        false,
    );
    assert_eq!(rep_c.items[0].status, "success");
    assert!(!m_old.exists(), "更旧的 flutter_tools* 目录应被裁剪");
    assert!(m_new.is_dir(), "最新的 flutter_tools* 目录必须保留");
    assert!(
        m_other_old.join("db.bin").is_file(),
        "未命中 globs 的同目录其他文件/目录绝不能被 RetainLatestN 误删！"
    );
}
