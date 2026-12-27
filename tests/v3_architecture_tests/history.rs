#[test]
fn test_v3_history_first_records_ranks_probes_and_skips_full_scan() {
    use diskwarden::foundation::guardian::GuardianScanMode;
    use diskwarden::foundation::history_index::{
        build_target_key, probe_history_targets, rank_history_targets, CleanupHistoryUpsert,
    };
    use diskwarden::foundation::platform_fs::extract_drive_key;
    use diskwarden::foundation::types::CustomRuleSpec;

    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());

    // 1. 构造 1 个 Flutter retain_latest_n 目录 + 1 个自定义 L0 目录 + 1 个手动 L2 目录
    let proj_dir = tmp.path().join("demo_flutter_app");
    let fb_dir = proj_dir.join(".dart_tool").join("flutter_build");
    fs::create_dir_all(&fb_dir).unwrap();
    fs::write(proj_dir.join("pubspec.yaml"), "name: demo\n").unwrap();

    let h1 = fb_dir.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let h2 = fb_dir.join("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    fs::create_dir_all(&h1).unwrap();
    fs::write(h1.join("app.dill"), vec![b'A'; 48 * 1024]).unwrap();
    thread::sleep(StdDuration::from_millis(30));
    fs::create_dir_all(&h2).unwrap();
    fs::write(h2.join("app.dill"), vec![b'B'; 48 * 1024]).unwrap();

    let custom_dir = tmp.path().join("custom_l0_logs");
    fs::create_dir_all(&custom_dir).unwrap();
    fs::write(custom_dir.join("old_run.log"), vec![b'L'; 32 * 1024]).unwrap();

    let manual_l2_dir = tmp.path().join("manual_l2_cache");
    fs::create_dir_all(&manual_l2_dir).unwrap();
    fs::write(manual_l2_dir.join("pkg.whl"), vec![b'M'; 64 * 1024]).unwrap();

    let mut rules = RulesConfig::builtin();
    for r in &mut rules.retain_rules {
        r.min_age_hours = 0;
    }
    rules.custom_rules.push(CustomRuleSpec {
        id: "hist_custom_l0_logs".into(),
        name: "历史日志 L0 测试规则".into(),
        enabled: true,
        root_dir: custom_dir.to_string_lossy().into_owned(),
        globs: vec!["*.log".into()],
        min_age_hours: 0,
        keep_latest_n: None,
        hash_dirs_only: false,
        keep_file_globs: Vec::new(),
        restore_cost: "L0".into(),
        action: "fast_purge".into(),
        lock_hints: Vec::new(),
        description: "单测用 L0 自定义日志目录".into(),
        created_by: None,
        updated_at: None,
    });
    cfg.save_rules(&rules).unwrap();

    let domain = PatternAndCachesDomain {
        temp_dir_override: Some(tmp.path().join("no_temp")),
        workspace_roots_override: Some(vec![tmp.path().to_path_buf()]),
        include_package_caches: false,
    };
    let guard = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(Vec::new()),
        DockerMountSnapshot::default(),
        &rules.protected_globs,
        CrossRefIndex::default(),
    );
    let scanned = domain.scan(&cfg, &rules, &DiscoveredEnvironment::default(), &guard);
    let fb_node = scanned
        .iter()
        .find(|n| n.provider_id == "workspace_flutter_build_hashes")
        .expect("应扫出 flutter_build 节点")
        .clone();
    let custom_node = scanned
        .iter()
        .find(|n| n.provider_id == "hist_custom_l0_logs")
        .expect("应扫出自定义 L0 日志节点")
        .clone();

    let manual_l2_node = GovernanceNode {
        id: format!("r3:manual:{}", manual_l2_dir.display()),
        ring: RingKind::PatternAndCaches,
        provider_id: "manual_pkg".into(),
        name: "手动 L2 缓存".into(),
        path: manual_l2_dir.to_string_lossy().into_owned(),
        logical_bytes: 64 * 1024,
        disk_bytes: 64 * 1024,
        reclaimable_bytes: 64 * 1024,
        cluster_waste_bytes: 0,
        file_count: 1,
        ntfs_compressed: false,
        deep_latest_mtime: 0.0,
        thermal: ThermalTier::Cold,
        initial_tier: RestoreCostTier::L2,
        effective_tier: RestoreCostTier::L2,
        recommended_action: GovernanceAction::FastPurge,
        available_actions: vec![GovernanceAction::FastPurge],
        clear_children_only: true,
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

    // 2. 首次执行真实清理 -> 自动写入 cleanup_history_targets
    let exec = CleanupExecutor::new(cfg.clone(), GuardianConfig::default());
    let first_rep = exec.execute_batch(
        &[
            GovernanceExecRequest {
                node: fb_node,
                action: GovernanceAction::RetainLatestN,
                destination: None,
            },
            GovernanceExecRequest {
                node: custom_node,
                action: GovernanceAction::FastPurge,
                destination: None,
            },
            GovernanceExecRequest {
                node: manual_l2_node,
                action: GovernanceAction::FastPurge,
                destination: None,
            },
        ],
        Some(&guard),
        false,
    );
    assert!(first_rep.items.iter().all(|i| i.status == "success"));
    assert!(!h1.exists());
    assert!(h2.is_dir());
    assert!(!custom_dir.join("old_run.log").exists());

    let audit = AuditStore::new(cfg.history_db_path());
    let summary = audit.history_target_summary(10);
    assert!(
        summary.cleaned_targets >= 3,
        "首次清理的 3 个目标均应写入 cleanup_history_targets，实际 {}",
        summary.cleaned_targets
    );
    assert!(summary.cumulative_freed_bytes >= (48 + 32 + 64) * 1024);

    // 额外注入一个未清理过的 scan_hotspot（另一盘符）验证优先级排序：优先目标盘 > 真实清理过 > 仅扫描热点
    let other_drive_hotspot = CleanupHistoryUpsert {
        target_key: build_target_key("exact_dir", "hotspot_only", r"Z:\fake\big_hotspot"),
        target_kind: "exact_dir".into(),
        ring: RingKind::PatternAndCaches.code().into(),
        provider_id: "hotspot_only".into(),
        name: "未清理大热点".into(),
        path: r"Z:\fake\big_hotspot".into(),
        drive: "Z:".into(),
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
        seen_bytes: 999 * 1024 * 1024,
        observed_at: None,
    };
    audit.record_scan_hotspot_target(&other_drive_hotspot).unwrap();
    let cur_drive = extract_drive_key(&custom_dir.to_string_lossy()).unwrap_or_else(|| "C:".into());
    let ranked_cur = rank_history_targets(
        audit.list_all_history_targets(50),
        &[cur_drive.clone()],
        None,
        true,
        10,
    );
    assert!(!ranked_cur.is_empty());
    assert_eq!(ranked_cur[0].drive, cur_drive, "目标盘应排在首位");
    assert!(ranked_cur[0].clean_count >= 1, "真实清理过的目录必须排在仅扫描热点之前");

    // 3. 在历史目录中重新生成新垃圾（同时往 L2 手动目录也重新写文件，验证守护绝不碰 L2）
    let h3 = fb_dir.join("cccccccccccccccccccccccccccccccc");
    thread::sleep(StdDuration::from_millis(30));
    fs::create_dir_all(&h3).unwrap();
    fs::write(h3.join("app.dill"), vec![b'C'; 48 * 1024]).unwrap();
    fs::write(custom_dir.join("second_run.log"), vec![b'2'; 40 * 1024]).unwrap();
    fs::write(manual_l2_dir.join("pkg2.whl"), vec![b'M'; 64 * 1024]).unwrap();

    // 4. 下一次守护巡检：仅按历史清理目录极速直击，零全盘扫即可腾出空间！
    let mut gcfg = GuardianConfig::default();
    gcfg.auto_purge_l0 = true;
    gcfg.history_first = true;
    gcfg.fallback_full_scan_on_critical = false; // 保证无论测试机磁盘余量如何均不回退全盘
    let guardian = InAppGuardian::new(cfg.clone(), rules.clone(), gcfg);
    let rec = guardian.run_once_with_options(
        "scheduled",
        false,
        &[RingKind::PatternAndCaches],
        GuardianScanMode::HistoryFirst,
        &[cur_drive],
    );

    assert!(rec.full_scan_skipped, "历史优先守护必须跳过全盘扫描");
    assert_eq!(rec.scan_mode, "history_first");
    assert!(rec.history_targets_probed >= 2, "应定向探测已记录的 L0 历史热点");
    assert_eq!(rec.l0_purged_items, 2, "应通过历史直击同时清理 flutter_build 旧哈希与自定义日志");
    assert!(rec.l0_freed_bytes >= (48 + 40) * 1024);
    assert!(!h2.exists(), "历史 flutter_build 的次旧哈希 h2 应被裁剪");
    assert!(h3.is_dir(), "最新哈希 h3 必须保留");
    assert!(!custom_dir.join("second_run.log").exists(), "自定义 L0 历史日志应被直清");
    assert!(
        manual_l2_dir.join("pkg2.whl").is_file(),
        "手动 L2 历史目录绝不允许被自动守护清理！"
    );

    // 验证历史清理次数累加到 2 次，且再次定向探测全部命中后可标注元数据
    let updated_all = audit.list_all_history_targets(50);
    let custom_hist = updated_all
        .iter()
        .find(|t| t.provider_id == "hist_custom_l0_logs")
        .expect("应找到 custom 历史记录");
    assert_eq!(custom_hist.clean_count, 2, "二次历史优先清理后 clean_count 应累加为 2");

    // 验证历史快扫探测返回干净的 metadata 徽标
    fs::write(custom_dir.join("third_run.log"), vec![b'3'; 16 * 1024]).unwrap();
    let probe = probe_history_targets(&[custom_hist.clone()], &rules, &guard, Some(&audit));
    assert_eq!(probe.hit_count, 1);
    assert_eq!(
        probe.nodes[0].metadata.get("history_clean_count").map(String::as_str),
        Some("2")
    );
}

#[test]
fn test_v3_legacy_operations_backfill_and_mcp_history_first_mode() {
    use diskwarden::foundation::types::CustomRuleSpec;
    use diskwarden::models::{DiffItem, DiffReport};

    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());

    let dir_a = tmp.path().join("legacy_cleaned_cache");
    fs::create_dir_all(&dir_a).unwrap();
    fs::write(dir_a.join("stale.log"), vec![b'X'; 24 * 1024]).unwrap();

    let mut rules = RulesConfig::builtin();
    rules.custom_rules.push(CustomRuleSpec {
        id: "legacy_log_rule".into(),
        name: "旧版自定义日志规则".into(),
        enabled: true,
        root_dir: dir_a.to_string_lossy().into_owned(),
        globs: vec!["*.log".into()],
        min_age_hours: 0,
        keep_latest_n: None,
        hash_dirs_only: false,
        keep_file_globs: Vec::new(),
        restore_cost: "L2".into(),
        action: "same_volume_trash".into(),
        lock_hints: Vec::new(),
        description: "回填测试".into(),
        created_by: None,
        updated_at: None,
    });
    cfg.save_rules(&rules).unwrap();

    // 1. 仅写入旧版 operations 记录（cleanup_history_targets 为空）
    let audit = AuditStore::new(cfg.history_db_path());
    let legacy_rep = DiffReport {
        operation_id: "v3_legacy_backfill_01".into(),
        created_at: Utc::now().to_rfc3339(),
        dry_run: false,
        total_before_logical_bytes: 50_000,
        total_before_disk_bytes: 50_000,
        total_after_logical_bytes: 0,
        total_after_disk_bytes: 0,
        total_saved_disk_bytes: 50_000,
        total_saved_percent: 100.0,
        total_duration_seconds: 0.1,
        items: vec![DiffItem {
            path: dir_a.to_string_lossy().into_owned(),
            tool_id: "legacy_log_rule".into(),
            strategy: "same_volume_trash".into(),
            reversible: true,
            status: "success".into(),
            before_logical_bytes: 50_000,
            before_disk_bytes: 50_000,
            after_logical_bytes: 0,
            after_disk_bytes: 0,
            saved_disk_bytes: 50_000,
            saved_percent: 100.0,
            compression_ratio: 1.0,
            duration_seconds: 0.1,
            item_name: "旧版日志目录".into(),
            ring: "pattern_and_caches".into(),
            ..Default::default()
        }],
        source: "gui_manual".into(),
        trigger_reason: "manual".into(),
        title: "历史清理".into(),
        summary: "测试回填".into(),
        guardian_run_id: None,
        related_operation_id: None,
        ..Default::default()
    };
    audit.save_diff_report(&legacy_rep).unwrap();

    let inserted = audit.ensure_history_backfilled(&rules);
    assert_eq!(inserted, 1, "应从存量 operations 表自动回填 1 条历史目录");
    assert_eq!(
        audit.ensure_history_backfilled(&rules),
        0,
        "回填必须幂等，第二次调用不得重复写入"
    );

    let targets = audit.list_all_history_targets(10);
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].target_kind, "custom_rule");
    assert_eq!(targets[0].tier, "L2", "回填绝不能将手动 L2 提升为自动直清 L0");

    // 2. 验证 MCP disk_guardian_status 返回历史热点摘要（零磁盘遍历）
    let st_resp = handle_jsonrpc_line(
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "disk_guardian_status", "arguments": {} }
        })
        .to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(st_resp["result"]["isError"], false);
    let st_text = st_resp["result"]["content"][0]["text"].as_str().unwrap();
    let st_val: serde_json::Value = serde_json::from_str(st_text).unwrap();
    assert_eq!(st_val["cleanup_history_hotspots_count"], 1);
    assert_eq!(st_val["top_history_hotspots"].as_array().unwrap().len(), 1);

    // 3. 验证 MCP inspect_reclaimable_bloat 默认采用 history_first 并跳过全盘扫描
    let insp_resp = handle_jsonrpc_line(
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "inspect_reclaimable_bloat",
                "arguments": { "mode": "history_only" }
            }
        })
        .to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(insp_resp["result"]["isError"], false);
    let insp_text = insp_resp["result"]["content"][0]["text"].as_str().unwrap();
    let insp_val: serde_json::Value = serde_json::from_str(insp_text).unwrap();
    assert_eq!(insp_val["full_scan_skipped"], true);
    assert_eq!(insp_val["scan_mode"], "history_only");
    assert_eq!(insp_val["history_targets_probed"], 1);
    assert!(insp_val["totals"]["reclaimable_bytes"].as_u64().unwrap() >= 24 * 1024);
}

#[test]
fn test_v3_post_cleanup_zero_scan_local_report_patch_and_gui_no_rescan() {
    use diskwarden::foundation::history_index::apply_diff_report_to_cached_report;
    use diskwarden::foundation::types::{
        DriveWatermarkStatus, FullGovernanceReport, RingSummary, WatermarkLevel,
    };
    use diskwarden::gui::BgEvent;
    use diskwarden::models::{AffectedPathDetail, DiffItem, DiffReport};
    use eframe::egui;

    let tmp = TempDir::new().unwrap();
    let drives = vec![DriveWatermarkStatus {
        drive: "C:".into(),
        root: r"C:\".into(),
        total_bytes: 500 * 1024 * 1024 * 1024,
        free_bytes: 12 * 1024 * 1024 * 1024,
        used_percent: 97.6,
        level: WatermarkLevel::Warning,
        warning_threshold_gb: 20,
        critical_threshold_gb: 10,
    }];

    let r3_temp = GovernanceNode {
        id: "r3:temp:temp_flutter_tools".into(),
        ring: RingKind::PatternAndCaches,
        provider_id: "temp_flutter_tools".into(),
        name: "Flutter 临时目录 (2 项)".into(),
        path: r"C:\Users\Test\AppData\Local\Temp".into(),
        logical_bytes: 5_000_000,
        disk_bytes: 5_000_000,
        reclaimable_bytes: 5_000_000,
        cluster_waste_bytes: 0,
        file_count: 10,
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
        min_age_hours: 1,
        keep_file_globs: Vec::new(),
        member_paths: vec![
            r"C:\Users\Test\AppData\Local\Temp\flutter_tools.111".into(),
            r"C:\Users\Test\AppData\Local\Temp\flutter_tools.222".into(),
        ],
        lock_evidence: Vec::new(),
        notes: String::new(),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };
    let r3_retain = GovernanceNode {
        id: "r3:retain:workspace_flutter_build_hashes:D:\\app\\.dart_tool\\flutter_build".into(),
        ring: RingKind::PatternAndCaches,
        provider_id: "workspace_flutter_build_hashes".into(),
        name: "Flutter 哈希裁剪".into(),
        path: r"D:\app\.dart_tool\flutter_build".into(),
        logical_bytes: 9_000_000,
        disk_bytes: 9_000_000,
        reclaimable_bytes: 6_000_000,
        cluster_waste_bytes: 0,
        file_count: 30,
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
        min_age_hours: 1,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: String::new(),
        warnings: vec!["堆积 2 个旧哈希".into()],
        children: Vec::new(),
        metadata: HashMap::from([("evictable_count".into(), "2".into())]),
    };
    let untouched_r4 = GovernanceNode {
        id: "r4:ollama:repo:C:\\ollama".into(),
        ring: RingKind::ModelHub,
        provider_id: "ollama".into(),
        name: "Ollama 模型库".into(),
        path: r"C:\ollama".into(),
        logical_bytes: 20_000_000,
        disk_bytes: 20_000_000,
        reclaimable_bytes: 0,
        cluster_waste_bytes: 0,
        file_count: 5,
        ntfs_compressed: false,
        deep_latest_mtime: 0.0,
        thermal: ThermalTier::Warm,
        initial_tier: RestoreCostTier::L3,
        effective_tier: RestoreCostTier::L3,
        recommended_action: GovernanceAction::RelocateJunction,
        available_actions: vec![GovernanceAction::RelocateJunction],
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

    let report = FullGovernanceReport {
        scanned_at: Utc::now().to_rfc3339(),
        platform: "windows x86_64".into(),
        hostname: "test".into(),
        duration_seconds: 1.0,
        drives: drives.clone(),
        ring_summaries: vec![RingSummary {
            ring: RingKind::PatternAndCaches.code().into(),
            label: RingKind::PatternAndCaches.label().into(),
            node_count: 2,
            total_disk_bytes: 14_000_000,
            total_reclaimable_bytes: 11_000_000,
            l0_bytes: 11_000_000,
            l2_bytes: 0,
            l3_bytes: 0,
            locked_count: 0,
        }],
        total_disk_bytes: 34_000_000,
        total_reclaimable_bytes: 11_000_000,
        total_l0_reclaimable_bytes: 11_000_000,
        total_l2_reclaimable_bytes: 0,
        total_l3_protected_bytes: 20_000_000,
        discovered_workspace_roots: Vec::new(),
        nodes: vec![r3_temp, r3_retain, untouched_r4],
        scan_mode: "full_scan".into(),
        history_targets_probed: 0,
        full_scan_skipped: false,
    };

    let diff = DiffReport {
        operation_id: "v3_patch_test".into(),
        created_at: Utc::now().to_rfc3339(),
        dry_run: false,
        total_before_logical_bytes: 14_000_000,
        total_before_disk_bytes: 14_000_000,
        total_after_logical_bytes: 3_000_000,
        total_after_disk_bytes: 3_000_000,
        total_saved_disk_bytes: 11_000_000,
        total_saved_percent: 78.57,
        total_duration_seconds: 0.05,
        items: vec![
            DiffItem {
                path: r"C:\Users\Test\AppData\Local\Temp".into(),
                tool_id: "temp_flutter_tools".into(),
                strategy: "fast_purge".into(),
                status: "success".into(),
                before_logical_bytes: 5_000_000,
                before_disk_bytes: 5_000_000,
                after_logical_bytes: 0,
                after_disk_bytes: 0,
                saved_disk_bytes: 5_000_000,
                affected_paths: vec![
                    AffectedPathDetail {
                        path: r"C:\Users\Test\AppData\Local\Temp\flutter_tools.111".into(),
                        outcome: "deleted".into(),
                        bytes: 2_500_000,
                        target_path: None,
                        note: "已删除".into(),
                    },
                    AffectedPathDetail {
                        path: r"C:\Users\Test\AppData\Local\Temp\flutter_tools.222".into(),
                        outcome: "deleted".into(),
                        bytes: 2_500_000,
                        target_path: None,
                        note: "已删除".into(),
                    },
                ],
                ..Default::default()
            },
            DiffItem {
                path: r"D:\app\.dart_tool\flutter_build".into(),
                tool_id: "workspace_flutter_build_hashes".into(),
                strategy: "retain_latest_n".into(),
                status: "success".into(),
                before_logical_bytes: 9_000_000,
                before_disk_bytes: 9_000_000,
                after_logical_bytes: 3_000_000,
                after_disk_bytes: 3_000_000,
                saved_disk_bytes: 6_000_000,
                ..Default::default()
            },
        ],
        source: "gui_manual".into(),
        trigger_reason: "manual".into(),
        title: "本地增量更新验证".into(),
        summary: "测试".into(),
        guardian_run_id: None,
        related_operation_id: None,
        ..Default::default()
    };

    // 1. 纯内存本地增量修补报告（0 磁盘读取）
    let mut patched = report.clone();
    apply_diff_report_to_cached_report(&mut patched, &diff, drives);
    assert!(patched.full_scan_skipped);
    assert_eq!(patched.scan_mode, "history_patched");
    assert!(
        !patched.nodes.iter().any(|n| n.provider_id == "temp_flutter_tools"),
        "已彻底删空的批次节点应立刻从列表移除"
    );
    let retain_after = patched
        .nodes
        .iter()
        .find(|n| n.provider_id == "workspace_flutter_build_hashes")
        .expect("保留最新 1 项后的节点应仍保留剩余体积展示");
    assert_eq!(retain_after.disk_bytes, 3_000_000);
    assert_eq!(retain_after.reclaimable_bytes, 0);
    assert_eq!(retain_after.effective_tier, RestoreCostTier::L3);
    assert_eq!(patched.total_reclaimable_bytes, 0);
    assert_eq!(patched.total_disk_bytes, 23_000_000);

    // 2. 验证无头 GUI 收到 ExecDone 后绝不再自动拉起全盘扫描 (app.scanning 保持 false)
    let ctx = egui::Context::default();
    let mut app = make_headless_test_app(&ctx, tmp.path(), report);
    app.tx.send(BgEvent::ExecDone(diff)).unwrap();
    let mut raw_input = egui::RawInput::default();
    raw_input.screen_rect = Some(egui::Rect::from_min_size(
        egui::Pos2::ZERO,
        egui::Vec2::new(1280.0, 820.0),
    ));
    let _ = ctx.run(raw_input, |ctx| {
        app.poll_bg_events(ctx);
        egui::CentralPanel::default().show(ctx, |ui| {
            app.render_rings_tab(ui, ctx);
        });
    });
    assert!(
        !app.scanning,
        "清理完成后 GUI 绝不能再自动拉起全盘五环扫描！"
    );
    let gov = app.gov_report.as_ref().expect("应保留本地增量更新后的报告");
    assert_eq!(gov.total_reclaimable_bytes, 0);
    assert!(!gov.nodes.iter().any(|n| n.provider_id == "temp_flutter_tools"));
}
