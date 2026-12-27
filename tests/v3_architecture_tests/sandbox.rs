#[test]
fn test_v3_sandbox_build_caches_dual_handling_summaries_gui_and_mcp() {
    use diskwarden::domains::agent_sprawl::sandbox_caches::{
        is_sandbox_cache_node, sandbox_cache_stats,
    };
    use diskwarden::domains::agent_sprawl::{
        scan_git_worktrees_with_options, scan_sandbox_roots_with_options,
    };
    use diskwarden::domains::recompute_report_summaries;
    use diskwarden::foundation::history_index::apply_diff_report_to_cached_report;
    use diskwarden::foundation::types::{FullGovernanceReport, SandboxRootSpec};
    use diskwarden::gui::tab_rings::{
        collect_cleanable_children_of_sandbox, collect_filtered_top_nodes,
        collect_quick_select_targets, collect_sandbox_cache_targets, collect_visible_rows,
        deduplicate_conflicting_exec_entries, select_node_resolving_conflicts,
        summarize_report_for_drive,
    };
    use diskwarden::gui::TierFilter;
    use std::collections::HashSet;

    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());
    let sb_root = tmp.path().join("sandbox_run");

    // 1. 构造活跃/受跨脚本保护的 Agent 沙盒 (active_sb -> L3 整沙盒禁删，但内部包含多种构建缓存)
    let active_sb = sb_root.join("active_sb");
    fs::create_dir_all(active_sb.join("src")).unwrap();
    fs::write(active_sb.join("src").join("main.rs"), "fn main() {}\n").unwrap();
    // 重要防误伤用例：名为 cargo 的源码目录（如 cargokit 插件源码）绝不可误判为构建缓存！
    fs::create_dir_all(active_sb.join("cargo").join("code_forge").join("rust").join("src")).unwrap();
    fs::write(
        active_sb.join("cargo").join("code_forge").join("rust").join("src").join("lib.rs"),
        vec![b'S'; 150 * 1024],
    )
    .unwrap();

    // Flutter 项目：.dart_tool/flutter_build (2 个哈希 + 保护文件) + build/
    let flutter_proj = active_sb.join("foundry");
    let fb_dir = flutter_proj.join(".dart_tool").join("flutter_build");
    let fb_old = fb_dir.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let fb_new = fb_dir.join("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    fs::create_dir_all(&fb_old).unwrap();
    fs::write(flutter_proj.join("pubspec.yaml"), "name: foundry\n").unwrap();
    fs::write(fb_old.join("app.dill"), vec![b'1'; 128 * 1024]).unwrap();
    thread::sleep(StdDuration::from_millis(30));
    fs::create_dir_all(&fb_new).unwrap();
    fs::write(fb_new.join("app.dill"), vec![b'2'; 128 * 1024]).unwrap();
    let registrant = fb_dir.join("dart_plugin_registrant.dart");
    fs::write(&registrant, "// keep registrant\n").unwrap();

    let fl_build = flutter_proj.join("build");
    fs::create_dir_all(fl_build.join("windows").join("x64")).unwrap();
    fs::write(fl_build.join(".last_build_id"), "build123").unwrap();
    fs::write(fl_build.join("windows").join("x64").join("CMakeCache.txt"), "CMAKE=1").unwrap();
    fs::write(fl_build.join("windows").join("x64").join("app.exe"), vec![b'B'; 256 * 1024]).unwrap();

    // 独立 CARGO_TARGET_DIR（无 Cargo.toml，仅 .rustc_info.json）
    let cargo_target = active_sb.join("target");
    fs::create_dir_all(&cargo_target).unwrap();
    fs::write(cargo_target.join(".rustc_info.json"), "{}").unwrap();
    fs::write(cargo_target.join("debug.rlib"), vec![b'R'; 256 * 1024]).unwrap();

    // Gradle 隔离 home caches + Gradle project cache (buildOutputCleanup)
    let gradle_home = active_sb.join("gradle");
    fs::create_dir_all(gradle_home.join("daemon")).unwrap();
    fs::create_dir_all(gradle_home.join("wrapper")).unwrap();
    fs::create_dir_all(gradle_home.join("caches").join("modules-2")).unwrap();
    fs::write(
        gradle_home.join("caches").join("modules-2").join("dep.jar"),
        vec![b'G'; 256 * 1024],
    )
    .unwrap();

    let gradle_proj_cache = active_sb.join("cj8-project-cache");
    fs::create_dir_all(gradle_proj_cache.join("buildOutputCleanup")).unwrap();
    fs::write(
        gradle_proj_cache.join("buildOutputCleanup").join("cache.bin"),
        vec![b'C'; 256 * 1024],
    )
    .unwrap();

    // Dart analyzer cache (.analysis-driver)
    let analysis_cache = active_sb.join("analysis-cache");
    fs::create_dir_all(analysis_cache.join(".analysis-driver")).unwrap();
    fs::write(
        analysis_cache.join(".analysis-driver").join("index.dat"),
        vec![b'A'; 256 * 1024],
    )
    .unwrap();

    // 沙盒局部 tmp/（含 flutter_tools 孤儿 + 用户保留文件）
    let sb_tmp = active_sb.join("tmp");
    fs::create_dir_all(sb_tmp.join("flutter_tools.1111")).unwrap();
    fs::write(
        sb_tmp.join("flutter_tools.1111").join("cache.dill"),
        vec![b'T'; 128 * 1024],
    )
    .unwrap();
    thread::sleep(StdDuration::from_millis(30));
    fs::create_dir_all(sb_tmp.join("flutter_tools.2222")).unwrap();
    fs::write(
        sb_tmp.join("flutter_tools.2222").join("cache.dill"),
        vec![b'T'; 128 * 1024],
    )
    .unwrap();
    let user_tmp_note = sb_tmp.join("keep_user_notes.txt");
    fs::write(&user_tmp_note, "important note").unwrap();

    // 2. 构造冷态 L2 沙盒（整沙盒与内部构建缓存均允许处理）
    let cold_sb = sb_root.join("cold_sb");
    fs::create_dir_all(cold_sb.join("rust_app").join("target")).unwrap();
    fs::write(cold_sb.join("rust_app").join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
    fs::write(
        cold_sb.join("rust_app").join("target").join("compiled.bin"),
        vec![b'K'; 256 * 1024],
    )
    .unwrap();
    fs::write(cold_sb.join("report.md"), "# Keep or trash whole\n").unwrap();

    // 在沙盒父目录写入编排脚本引用 active_sb（模拟 CrossScriptRef 锁定 active_sb 整沙盒）
    fs::write(
        sb_root.join("orchestrate.py"),
        "ACTIVE_DIR = r'active_sb'\n",
    )
    .unwrap();

    // 配置规则：让测试中最小冷却时间为 0，并启用本测试沙盒根
    let mut rules = RulesConfig::builtin();
    rules.sandbox_roots = vec![SandboxRootSpec {
        id: "test_sb_root".into(),
        name: "测试沙盒根".into(),
        path: sb_root.to_string_lossy().into_owned(),
        entry_glob: None,
        bucket_depth: 1,
        enabled: true,
        description: "unit test".into(),
        created_by: None,
        updated_at: None,
    }];
    for r in &mut rules.temp_rules {
        r.min_age_hours = 0;
    }
    for r in &mut rules.retain_rules {
        r.min_age_hours = 0;
    }
    rules.warm_hours = 24;
    rules.stale_days = 4;

    let guard = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(Vec::new()),
        DockerMountSnapshot::default(),
        &rules.protected_globs,
        CrossRefIndex::default(),
    );

    // 用未来时间戳使 cold_sb 处于 Cold (>4d)，active_sb 因跨脚本引用仍为 L3
    let future_now = now_unix_secs() + 6.0 * 86400.0;
    let mut nodes = scan_sandbox_roots_with_options(&rules, &guard, future_now, true, 64 * 1024);

    let active_node = nodes
        .iter()
        .find(|n| n.path.ends_with("active_sb"))
        .expect("应扫描到 active_sb")
        .clone();
    assert_eq!(
        active_node.effective_tier,
        RestoreCostTier::L3,
        "被编排脚本引用的 active_sb 整沙盒必须为 L3 保护"
    );
    let (ac_cnt, ac_disk, ac_rec, ac_whole) = sandbox_cache_stats(&active_node);
    assert_eq!(ac_whole, 0, "L3 沙盒整目录可回收应为 0");
    assert!(ac_cnt >= 6, "应检出 active_sb 内多种构建与临时缓存，实际 {ac_cnt}");
    assert!(ac_disk > 0 && ac_rec > 0);
    assert_eq!(active_node.reclaimable_bytes, ac_rec);
    assert!(
        !active_node
            .children
            .iter()
            .any(|c| c.path.to_ascii_lowercase().contains("code_forge")),
        "cargo/code_forge 源码目录绝不能被误判为构建缓存！"
    );
    assert!(active_node.children.iter().all(is_sandbox_cache_node));
    assert!(active_node.children.iter().any(|c| c.provider_id == "workspace_flutter_build_hashes"));
    assert!(active_node.children.iter().any(|c| c.provider_id == "sandbox_flutter_build"));
    assert!(active_node.children.iter().any(|c| c.provider_id == "sandbox_cargo_target"));
    assert!(active_node.children.iter().any(|c| c.provider_id == "sandbox_gradle_caches"));
    assert!(active_node.children.iter().any(|c| c.provider_id == "sandbox_gradle_project_cache"));
    assert!(active_node.children.iter().any(|c| c.provider_id == "sandbox_analysis_cache"));
    assert!(active_node.children.iter().any(|c| c.provider_id == "temp_flutter_tools"));

    let cold_node = nodes
        .iter()
        .find(|n| n.path.ends_with("cold_sb"))
        .expect("应扫描到 cold_sb")
        .clone();
    assert_eq!(cold_node.effective_tier, RestoreCostTier::L2);
    assert_eq!(cold_node.reclaimable_bytes, cold_node.disk_bytes);
    assert!(
        cold_node.children.iter().any(|c| c.provider_id == "kondo_rust_target"),
        "沙盒内 Rust target 即使未满 14 天也应作为 L2 构建缓存暴露"
    );

    // 3. 验证 Dirty Git Worktree（L3 保护）也能单独发现其内部构建缓存
    let main_repo = tmp.path().join("wt_main_repo");
    fs::create_dir_all(&main_repo).unwrap();
    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git").arg("-C").arg(cwd).args(args).output().unwrap();
        assert!(out.status.success(), "git {:?} failed", args);
    };
    run_git(&main_repo, &["init", "-b", "main"]);
    run_git(&main_repo, &["config", "user.email", "test@diskwarden.dev"]);
    run_git(&main_repo, &["config", "user.name", "DiskWarden Test"]);
    fs::write(main_repo.join("README.md"), "hi\n").unwrap();
    run_git(&main_repo, &["add", "."]);
    run_git(&main_repo, &["commit", "-m", "init"]);
    let wt_dirty = tmp.path().join("wt_dirty_with_cache");
    run_git(&main_repo, &["worktree", "add", "-b", "feat-cache", wt_dirty.to_str().unwrap()]);
    fs::write(wt_dirty.join("uncommitted.rs"), "fn keep_me() {}\n").unwrap();
    fs::create_dir_all(wt_dirty.join("target")).unwrap();
    fs::write(wt_dirty.join("target").join(".rustc_info.json"), "{}").unwrap();
    fs::write(wt_dirty.join("target").join("build.bin"), vec![b'W'; 128 * 1024]).unwrap();

    let wt_nodes = scan_git_worktrees_with_options(
        &[main_repo],
        false,
        &rules,
        &guard,
        future_now,
        true,
        64 * 1024,
    );
    let wt_node = wt_nodes
        .iter()
        .find(|n| n.path.contains("wt_dirty_with_cache"))
        .expect("应扫描到脏 Worktree");
    assert_eq!(wt_node.effective_tier, RestoreCostTier::L3);
    assert_eq!(wt_node.children.len(), 1, "脏 Worktree 仍应检出内部 target 构建缓存");
    assert_eq!(wt_node.children[0].effective_tier, RestoreCostTier::L2);
    assert!(wt_node.reclaimable_bytes > 0);
    nodes.push(wt_node.clone());

    // 4. 验证五环汇总与磁盘范围汇总绝无双重计费（l0 + l2 + l3 == total_disk_bytes）
    let mut report = FullGovernanceReport {
        nodes: nodes.clone(),
        ..Default::default()
    };
    recompute_report_summaries(&mut report);
    let expected_total_disk: u64 = nodes.iter().map(|n| n.disk_bytes).sum();
    assert_eq!(report.total_disk_bytes, expected_total_disk, "总磁盘占用绝不可重复叠加子缓存");
    assert_eq!(
        report.total_l0_reclaimable_bytes
            + report.total_l2_reclaimable_bytes
            + report.total_l3_protected_bytes,
        report.total_disk_bytes,
        "L0 + L2 + L3 必须与物理总占用严格守恒"
    );
    assert!(report.total_l0_reclaimable_bytes > 0, "沙盒内 L0 构建哈希/孤儿临时项应计入 L0");

    let drive_key = diskwarden::foundation::platform_fs::extract_drive_key(
        &sb_root.to_string_lossy(),
    );
    let scoped = summarize_report_for_drive(&report, drive_key.as_deref());
    assert_eq!(scoped.total_disk_bytes, report.total_disk_bytes);
    assert!(scoped.sandbox_cache_count >= 8);
    assert!(scoped.sandbox_cache_reclaimable_bytes > 0);
    let (r3_l0, r3_l2, _, _) = scoped.tier_breakdown(Some(RingKind::PatternAndCaches));
    assert!(r3_l0 + r3_l2 > 0, "切到第三环时等级统计应包含沙盒内构建缓存");

    // 5. 验证 GUI 第三环平铺视图、第二环展开视图、一键选与父子冲突消解
    let r3_flat = collect_filtered_top_nodes(
        &report.nodes,
        Some(RingKind::PatternAndCaches),
        TierFilter::All,
        drive_key.as_deref(),
        "",
    );
    assert!(
        r3_flat.len() >= 8 && r3_flat.iter().all(|n| is_sandbox_cache_node(n)),
        "点击第三环应平铺展示所有沙盒内部构建缓存"
    );

    let mut expanded = HashSet::new();
    expanded.insert(active_node.id.clone());
    let r2_visible = collect_visible_rows(
        &report.nodes,
        Some(RingKind::AgentSprawl),
        TierFilter::All,
        drive_key.as_deref(),
        "",
        &expanded,
    );
    assert!(
        r2_visible.iter().any(|n| n.id == active_node.id)
            && r2_visible.iter().any(|n| is_sandbox_cache_node(n)),
        "在第二环展开沙盒必须正常展示其 R3 构建缓存子节点"
    );

    let l0_targets = collect_quick_select_targets(
        &report.nodes,
        drive_key.as_deref(),
        Some(RestoreCostTier::L0),
        None,
    );
    assert!(
        l0_targets.iter().any(|n| n.provider_id == "workspace_flutter_build_hashes"),
        "一键选自动直清 (L0) 应命中沙盒内的 L0 构建哈希裁剪"
    );
    let sb_cache_targets = collect_sandbox_cache_targets(&report.nodes, drive_key.as_deref());
    assert!(sb_cache_targets.len() >= 8);
    assert!(sb_cache_targets.iter().all(|n| is_sandbox_cache_node(n)));

    // 互斥消解：先选整沙盒，再选其子缓存 -> 整沙盒自动取消；反之亦然
    let mut sel_map = HashMap::new();
    let cold_child = cold_node.children[0].clone();
    select_node_resolving_conflicts(&cold_node, GovernanceAction::SameVolumeTrash, &mut sel_map);
    assert!(sel_map.contains_key(&cold_node.id));
    select_node_resolving_conflicts(&cold_child, GovernanceAction::FastPurge, &mut sel_map);
    assert!(!sel_map.contains_key(&cold_node.id), "选中子构建缓存应自动取消冲突的整沙盒勾选");
    assert!(sel_map.contains_key(&cold_child.id));
    select_node_resolving_conflicts(&cold_node, GovernanceAction::SameVolumeTrash, &mut sel_map);
    assert!(sel_map.contains_key(&cold_node.id));
    assert!(!sel_map.contains_key(&cold_child.id), "选中整沙盒移除应自动取消子构建缓存勾选");

    let (deduped_entries, dropped) = deduplicate_conflicting_exec_entries(vec![
        (cold_node.clone(), GovernanceAction::SameVolumeTrash),
        (cold_child.clone(), GovernanceAction::FastPurge),
    ]);
    assert_eq!(deduped_entries.len(), 1);
    assert_eq!(dropped, 1);

    // 6. 验证 Playbook：锁定沙盒提示先清内部缓存，子缓存提示完整保留沙盒
    let locked_pb = build_action_playbook(&active_node, GovernanceAction::ManualOnly);
    assert!(
        locked_pb.steps.iter().any(|s| s.title.contains("构建缓存")),
        "锁定沙盒的实施步骤应优先提示可单独清理内部构建缓存"
    );
    let cache_pb = build_action_playbook(&cold_child, GovernanceAction::FastPurge);
    assert!(
        cache_pb.steps.iter().any(|s| s.title.contains("保留沙盒")),
        "沙盒构建缓存实施步骤应明确说明保留沙盒本身"
    );

    // 7. 双模式真实执行验证：
    // 模式 A：仅清理 active_sb 内部构建缓存，完整保留 active_sb 源码/cargo源码/用户文件
    let active_cache_reqs: Vec<GovernanceExecRequest> =
        collect_cleanable_children_of_sandbox(&active_node)
            .into_iter()
            .map(|c| GovernanceExecRequest {
                node: c.clone(),
                action: c.recommended_action,
                destination: None,
            })
            .collect();
    let exec = CleanupExecutor::new(cfg.clone(), GuardianConfig::default());
    let cache_diff = exec.execute_batch(&active_cache_reqs, Some(&guard), false);
    assert!(
        cache_diff.items.iter().all(|i| i.status == "success"),
        "沙盒内部构建缓存清理应全部成功: {:?}",
        cache_diff.items
    );
    assert!(active_sb.join("src").join("main.rs").is_file(), "沙盒源码必须完好无损");
    assert!(
        active_sb.join("cargo").join("code_forge").join("rust").join("src").join("lib.rs").is_file(),
        "cargo/code_forge 源码必须完好无损"
    );
    assert!(user_tmp_note.is_file(), "tmp 下非孤儿用户文件必须完好无损");
    assert!(registrant.is_file(), "flutter_build 注册文件必须保留");
    assert!(fb_new.is_dir() && !fb_old.exists(), "flutter_build 应保留最新哈希并删除旧哈希");
    assert!(!fl_build.exists(), "Flutter build/ 应已清理");
    assert!(!cargo_target.exists(), "独立 Cargo target/ 应已清理");
    assert!(!gradle_home.join("caches").exists(), "Gradle caches/ 应已清理");
    assert!(!gradle_proj_cache.exists(), "Gradle 项目构建缓存应已清理");
    assert!(!analysis_cache.exists(), "Dart analysis-cache 应已清理");

    // 本地增量更新缓存报告（0 磁盘重扫）
    let active_disk_before = active_node.disk_bytes;
    apply_diff_report_to_cached_report(&mut report, &cache_diff, Vec::new());
    let active_after = report
        .nodes
        .iter()
        .find(|n| n.id == active_node.id)
        .expect("仅清理内部构建缓存后父沙盒必须仍保留在列表中");
    assert!(
        active_after.disk_bytes < active_disk_before,
        "清理内部构建缓存后父沙盒占用体积应立刻扣减"
    );
    assert_eq!(active_after.reclaimable_bytes, 0);

    // 模式 B：整沙盒暂存清理 cold_sb 并验证本地增量移除
    let whole_diff = exec.execute_batch(
        &[GovernanceExecRequest {
            node: cold_node.clone(),
            action: GovernanceAction::SameVolumeTrash,
            destination: None,
        }],
        Some(&guard),
        false,
    );
    assert_eq!(whole_diff.items[0].status, "success");
    assert!(!cold_sb.exists(), "整沙盒同盘暂存后原目录应已移走");
    apply_diff_report_to_cached_report(&mut report, &whole_diff, Vec::new());
    assert!(
        !report.nodes.iter().any(|n| n.id == cold_node.id),
        "整沙盒移走后应立即从本地缓存报告移除"
    );

    // 8. 验证 MCP reclaim_completed_scratch 的 caches_only=true 双模式
    let mcp_sb = tmp.path().join("mcp_caches_only_sb");
    fs::create_dir_all(mcp_sb.join("target")).unwrap();
    fs::write(mcp_sb.join("report.md"), "# Keep sandbox\n").unwrap();
    fs::write(mcp_sb.join("target").join(".rustc_info.json"), "{}").unwrap();
    fs::write(mcp_sb.join("target").join("junk.bin"), vec![b'M'; 128 * 1024]).unwrap();

    let mcp_resp = handle_jsonrpc_line(
        &json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "reclaim_completed_scratch",
                "arguments": {
                    "path": mcp_sb.display().to_string(),
                    "mode": "fast_purge",
                    "caches_only": true
                }
            }
        })
        .to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(mcp_resp["result"]["isError"], false);
    assert!(mcp_sb.join("report.md").is_file(), "MCP caches_only=true 必须保留沙盒本身与交付物");
    assert!(!mcp_sb.join("target").exists(), "MCP caches_only=true 应清理内部 target 构建缓存");

    // 9. 验证五环 C1~C5 标识、简短标签与兼容解析，以及无头 GUI 渲染第二环（含展开）与第三环（平铺沙盒缓存）无异常
    assert_eq!(RingKind::AgentState.badge_code(), "C1");
    assert_eq!(RingKind::AgentSprawl.badge_code(), "C2");
    assert_eq!(RingKind::PatternAndCaches.badge_code(), "C3");
    assert_eq!(RingKind::ModelHub.badge_code(), "C4");
    assert_eq!(RingKind::ContainerVhdx.badge_code(), "C5");
    assert_eq!(
        diskwarden::gui::theme_icons::ring_badge_letter(RingKind::AgentSprawl),
        "C2"
    );
    assert!(RingKind::AgentState.short_label().starts_with("C1"));
    assert!(RingKind::ContainerVhdx.short_label().starts_with("C5"));
    assert_eq!(RingKind::from_code("c1"), Some(RingKind::AgentState));
    assert_eq!(RingKind::from_code("C2"), Some(RingKind::AgentSprawl));
    assert_eq!(RingKind::from_code("c3"), Some(RingKind::PatternAndCaches));
    assert_eq!(RingKind::from_code("C4"), Some(RingKind::ModelHub));
    assert_eq!(RingKind::from_code("c5"), Some(RingKind::ContainerVhdx));
    assert_eq!(RingKind::from_code("r2"), Some(RingKind::AgentSprawl));

    let ctx = egui::Context::default();
    let mut app = make_headless_test_app(&ctx, tmp.path(), report);
    app.expanded_nodes.insert(active_node.id.clone());
    let mut raw_input = egui::RawInput::default();
    raw_input.screen_rect = Some(egui::Rect::from_min_size(
        egui::Pos2::ZERO,
        egui::Vec2::new(1280.0, 820.0),
    ));
    app.ring_filter = Some(RingKind::AgentSprawl);
    let _ = ctx.run(raw_input.clone(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            app.render_rings_tab(ui, ctx);
        });
    });
    app.ring_filter = Some(RingKind::PatternAndCaches);
    let _ = ctx.run(raw_input, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            app.render_rings_tab(ui, ctx);
        });
    });
}
