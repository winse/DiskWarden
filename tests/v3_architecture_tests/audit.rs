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

    let guardian = InAppGuardian::new(
        cfg.clone(), RulesConfig::builtin(),
        GuardianConfig { auto_purge_l0: true, ..Default::default() },
    );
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
    let guardian = InAppGuardian::new(
        cfg.clone(), RulesConfig::builtin(),
        GuardianConfig { auto_purge_l0: true, ..Default::default() },
    );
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
    let saved = audit.get_diff_report(run.operation_id.as_deref().unwrap()).unwrap();
    for suffix in ["flutter_tools.gui_aaa", "flutter_tools.gui_bbb"] {
        assert!(saved.items.iter().flat_map(|item| &item.affected_paths)
            .any(|p| p.path.ends_with(suffix) && p.outcome == "deleted"), "{suffix}");
    }
    // egui 首帧测量长路径换行后的高度，下一帧才按实际高度居中和裁剪。
    let _ = run_frame(&ctx, &mut app, 0.3, None, "blank");
    let out_modal = run_frame(&ctx, &mut app, 0.35, None, "blank");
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
        !h_texts.iter().any(|(t, _)| t == "撤销还原"),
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

    // 6. 「暂存备份站」独立页应展示分区筛选、撤销还原、永久销毁，且点「来源详情」可打开源操作详情弹窗
    let out_t = run_frame(&ctx, &mut app, 1.0, None, "trash");
    let t_texts = collect_texts(&out_t.shapes);
    assert!(t_texts.iter().any(|(t, _)| t.starts_with("待决备份 1 项")));
    assert!(t_texts.iter().any(|(t, _)| t == "staged_backup_case"));
    assert!(t_texts.iter().any(|(t, _)| t == "撤销还原"));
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

// 仅调试版子进程接受隔离的 DISKWARDEN_TEST_TRASH_ROOT，发布版不得触碰真实卷根。
#[cfg(debug_assertions)]
#[test]
fn test_v32_shared_audit_mcp_cli_headless_gui_roundtrip() {
    use diskwarden::models::DiffReport;
    use eframe::egui;
    use serde_json::Value;
    use std::{io::Write, process::Stdio};

    fn painted(ctx: &egui::Context, mut draw: impl FnMut(&egui::Context)) -> String {
        fn collect(shape: &egui::Shape, out: &mut String) {
            match shape {
                egui::Shape::Vec(children) => {
                    for child in children {
                        collect(child, out);
                    }
                }
                egui::Shape::Text(text) => {
                    out.push_str(text.galley.text());
                    out.push('\n');
                }
                _ => {}
            }
        }

        // 窗口首次出现要先确定尺寸。只读最终一帧，不能混入上一次操作的文字。
        let mut result = String::new();
        for _ in 0..3 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(2000.0, 1400.0),
                )),
                ..Default::default()
            };
            let output = ctx.run(input, |ctx| draw(ctx));
            result.clear();
            for shape in output.shapes {
                collect(&shape.shape, &mut result);
            }
        }
        result
    }

    // 对比端到端契约，排除耗时等与本验收无关的浮点字段。
    fn contract(r: &DiffReport) -> Value {
        assert_eq!(r.items.len(), 1);
        let item = &r.items[0];
        json!({
            "id": r.operation_id, "source": r.source, "parent": r.related_operation_id,
            "dry_run": r.dry_run, "summary": r.summary, "version": r.accounting_version,
            "saved": r.total_saved_disk_bytes, "staged": r.total_staged_bytes,
            "estimate": r.estimated_reclaim_bytes, "unknown": r.unknown_items,
            "path": item.path, "backup": item.quarantine_path, "action": item.strategy,
            "status": item.status, "message": item.message, "paths": item.affected_paths,
        })
    }

    let tmp = TempDir::new().unwrap();
    let base = tmp.path();
    let cfg = test_config(base);
    let audit = AuditStore::new(cfg.history_db_path());
    let trash = base.join("trash");
    let sandbox = base.join("sample-work");
    let profile = base.join("profile");
    for dir in [&trash, &sandbox, &profile] {
        fs::create_dir(dir).unwrap();
    }
    let payload = sandbox.join("payload.bin");
    let original: Vec<_> = (0..32768).map(|n| (n % 251) as u8).collect();
    fs::write(&payload, &original).unwrap();
    let bytes = diskwarden::foundation::scanner::scan_tree_aggregate(&sandbox).disk_bytes;
    assert!(bytes > 0);

    // 只改子进程环境，避免与并行运行的其他测试共享数据库、用户目录或暂存区。
    let command = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_diskwarden"));
        cmd.current_dir(base)
            .env("PATH", base)
            .env("TEMP", base)
            .env("TMP", base)
            .env("TMPDIR", base)
            .env("DISKWARDEN_TEST_TRASH_ROOT", &trash)
            .arg("--data-dir")
            .arg(&cfg.data_dir)
            .arg("--quarantine-dir")
            .arg(cfg.quarantine_dir.as_ref().unwrap());
        for key in ["HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
            cmd.env(key, &profile);
        }
        cmd
    };
    let mcp_call = |name: &str, arguments: Value| -> Value {
        let mut child = command()
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let request = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}
        });
        writeln!(child.stdin.take().unwrap(), "{request}").unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let rpc: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(rpc["result"]["isError"], false, "{rpc}");
        serde_json::from_str(rpc["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    };
    let mcp_reclaim = |dry_run: bool| -> DiffReport {
        let result = mcp_call("reclaim_completed_scratch", json!({
            "path": sandbox, "mode": "same_volume_trash", "dry_run": dry_run
        }));
        assert_eq!(result["status"], if dry_run { "dry_run" } else { "success" });
        assert_eq!(result["dry_run"], dry_run);
        assert_eq!(result["reclaimed"], !dry_run);
        let report: DiffReport = serde_json::from_value(result["report"].clone()).unwrap();
        assert!(!report.operation_id.is_empty());
        assert_eq!(result["operation_id"], report.operation_id);
        assert_eq!(report.dry_run, dry_run);
        assert_eq!(report.source, "mcp");
        report
    };
    let cli_json = |args: &[&str]| -> Value {
        let output = command().args(args).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let ctx = egui::Context::default();
    let mut app = make_headless_test_app(&ctx, base, Default::default());
    app.show_all_trash_entries = true;
    app.guardian_cfg.trash_retention_hours = 72;
    let mut verify = |expected: &DiffReport, required: &[&str]| {
        let id = &expected.operation_id;
        let stored = audit.get_diff_report(id).unwrap();
        let cli: DiffReport = serde_json::from_value(cli_json(&["history", "--id", id])).unwrap();
        assert_eq!(contract(expected), contract(&stored));
        assert_eq!(contract(&cli), contract(&stored));
        assert_eq!(cli.accounting_version, 2);
        assert_eq!(cli.total_saved_disk_bytes, 0);
        assert_eq!(cli.estimated_reclaim_bytes, 0);

        let listed = cli_json(&["trash", "list", "--all", "--json"]);
        assert_eq!(listed, json!(audit.list_trash_entries(false, 10)));
        app.refresh_history_and_trash();
        assert_eq!(listed, json!(app.trash_entries));
        let status = mcp_call("disk_guardian_status", json!({}));
        let pending = audit.count_pending_trash();
        assert_eq!(pending, (app.staged_trash_count, app.staged_trash_bytes));
        assert_eq!(status["pending_trash_count"], pending.0);
        assert_eq!(status["pending_trash_bytes"], pending.1);
        assert_eq!(status["staged_trash_count"], audit.count_staged_trash().0);
        app.history_search = id.clone();
        app.operation_detail_modal = None;
        let listing = painted(&ctx, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.render_audit_history_tab(ui, ctx));
        });
        assert!(app.open_operation_detail_by_id(id));
        let modal = app.operation_detail_modal.as_mut().unwrap();
        assert_eq!(contract(&modal.report), contract(&cli));
        modal.only_issues = cli.items[0].status == "failed";
        let detail = painted(&ctx, |ctx| app.render_operation_detail_modal(ctx));
        for text in [&listing, &detail] {
            assert!(text.contains(&format!("ID: {id}")), "{text}");
            assert!(text.contains(&cli.space_label()), "{text}");
        }
        if let Some(parent) = &cli.related_operation_id {
            assert!(detail.contains(&format!("关联原操作: {parent}")), "{detail}");
        }
        if cli.source == "trash_restore" {
            for text in [&listing, &detail] {
                assert!(text.lines().any(|s| s == "暂存还原"), "{text}");
                assert!(!text.contains("1 秒还原"), "{text}");
            }
            app.operation_detail_modal = None;
            let station = painted(&ctx, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.render_trash_backup_tab(ui, ctx));
            });
            // 匹配独立的状态标签和按钮，不能让顶部常驻的冲突说明代替实际记录。
            let has_label = |label: &str| station.lines().any(|s| s == label);
            assert!(station.contains("新暂存保留 72 小时"), "{station}");
            assert!(!has_label("永久销毁"), "{station}");
            if cli.items[0].status == "failed" {
                assert_eq!(pending, (1, bytes));
                assert_eq!(status["staged_trash_count"], 0);
                assert!(station.contains("待决备份 1 项"), "{station}");
                assert!(has_label("还原冲突，已暂停到期销毁"), "{station}");
                assert!(has_label("撤销还原"), "{station}");
            } else {
                assert!(station.contains("待决备份 0 项"), "{station}");
                assert!(has_label("已还原"), "{station}");
                assert!(!has_label("撤销还原"), "{station}");
            }
        }
        for &needle in required {
            assert!(detail.contains(needle), "操作 {id} 缺少 {needle}\n{detail}");
        }
    };

    let preview = mcp_reclaim(true);
    assert_eq!(preview.total_staged_bytes, 0);
    assert_eq!(preview.items[0].status, "dry_run");
    assert_eq!(fs::read(&payload).unwrap(), original);
    assert_eq!(audit.count_staged_trash(), (0, 0));
    verify(&preview, &["Dry-Run 演练", "预计释放"]);

    let staged = mcp_reclaim(false);
    assert_ne!(staged.operation_id, preview.operation_id);
    assert_eq!(staged.total_staged_bytes, bytes);
    assert_eq!(staged.items[0].affected_paths[0].outcome, "trashed");
    assert!(!sandbox.exists());
    let rec = audit.list_trash_entries(true, 10).remove(0);
    assert_eq!(rec.status, "staged");
    assert_eq!(rec.operation_id, staged.operation_id);
    assert_eq!(audit.count_staged_trash(), (1, bytes));
    let backup = fs::canonicalize(&rec.trash_path).unwrap();
    assert!(backup.starts_with(fs::canonicalize(&trash).unwrap()));
    assert_eq!(fs::read(backup.join("payload.bin")).unwrap(), original);
    verify(&staged, &["暂存/隔离位置", "净释放", &rec.id]);

    // 用原操作 ID、来源和状态定位两次还原，避免依赖同秒记录的排序。
    let restore_report = |status: &str| {
        let report = audit.list_diff_reports(10).into_iter().find(|r| {
            r.source == "trash_restore"
                && r.related_operation_id.as_ref() == Some(&staged.operation_id)
                && r.items[0].status == status
        }).unwrap();
        assert_eq!(report.total_staged_bytes, 0);
        let path = &report.items[0].affected_paths[0];
        assert_eq!(path.path, rec.trash_path);
        assert_eq!(path.target_path.as_ref(), Some(&rec.original_path));
        assert_eq!(path.bytes, bytes);
        report
    };
    let restore = || command().args(["trash", "restore", &rec.id]).output().unwrap();
    fs::create_dir(&sandbox).unwrap();
    fs::write(&payload, b"new content").unwrap();
    let conflict = restore();
    assert!(!conflict.status.success(), "{conflict:?}");
    assert!(String::from_utf8_lossy(&conflict.stderr).contains("拒绝覆盖"), "{conflict:?}");
    assert_eq!(audit.get_trash_entry(&rec.id).unwrap().status, "restore_conflict");
    assert_eq!(fs::read(&payload).unwrap(), b"new content");
    assert_eq!(fs::read(backup.join("payload.bin")).unwrap(), original);
    let failed = restore_report("failed");
    assert_eq!(failed.items[0].affected_paths[0].outcome, "failed");
    verify(&failed, &["含 1 项失败", "拒绝覆盖"]);

    let other = base.join("new-work");
    fs::rename(&sandbox, &other).unwrap();
    let success = restore();
    assert!(success.status.success(), "{success:?}");
    assert!(String::from_utf8_lossy(&success.stdout).contains("已原路还原"), "{success:?}");
    assert_eq!(audit.get_trash_entry(&rec.id).unwrap().status, "restored");
    assert_eq!(fs::read(&payload).unwrap(), original);
    assert_eq!(fs::read(other.join("payload.bin")).unwrap(), b"new content");
    assert!(!backup.exists());
    assert_eq!(audit.count_staged_trash(), (0, 0));
    let restored = restore_report("success");
    assert_ne!(restored.operation_id, failed.operation_id);
    assert_eq!(restored.items[0].affected_paths[0].outcome, "restored");
    verify(&restored, &["执行完成", "已原路还原", &rec.id]);
}

#[cfg(debug_assertions)]
#[test]
fn test_v32_gui_and_mcp_reconcile_interruptions_without_volume_scan() {
    use diskwarden::foundation::audit_store::TrashEntryRecord;
    use diskwarden::foundation::executor::same_vol_trash::lock_trash_entry;
    use serde_json::Value;

    let tmp = TempDir::new().unwrap();
    let base = tmp.path();
    let cfg = test_config(base);
    let audit = AuditStore::new(cfg.history_db_path());
    let ctx = eframe::egui::Context::default();
    let mut app = make_headless_test_app(&ctx, base, Default::default());
    app.refresh_history_and_trash();
    assert_eq!(app.staged_trash_count, 0);

    let insert = |id: &str, status: &str, bytes: u64| {
        audit.insert_trash_entry(&TrashEntryRecord {
            id: id.into(),
            operation_id: format!("op_{id}"),
            original_path: base.join("original").join(id).display().to_string(),
            trash_path: base.join("offline").join(id).display().to_string(),
            volume_root: base.display().to_string(),
            ring: "agent_sprawl".into(),
            name: id.into(),
            disk_bytes: bytes,
            created_at: "2000-01-01T00:00:00Z".into(),
            expires_at: "2000-01-02T00:00:00Z".into(),
            status: status.into(),
        }).unwrap();
    };
    let mcp_status = || {
        let request = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "disk_guardian_status", "arguments": {}}
        });
        let rpc = handle_jsonrpc_line(&request.to_string(), &cfg).unwrap();
        rpc["result"].clone()
    };
    let check_status = |count: usize, bytes: u64| {
        let result = mcp_status();
        assert_eq!(result["isError"], false, "{result}");
        let body: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["staged_trash_count"], 0);
        assert_eq!(body["pending_trash_count"], count);
        assert_eq!(body["pending_trash_bytes"], bytes);
    };

    // GUI 已经打开，另一个进程异常退出。仍由活跃进程持锁的同类记录必须保持原样。
    let lock = lock_trash_entry(&audit, "active").unwrap();
    insert("active", "restoring", 7);
    insert("gui", "staging", 3);
    app.refresh_history_and_trash();
    assert_eq!((app.staged_trash_count, app.staged_trash_bytes), (1, 3));
    assert_eq!(app.trash_entries.len(), 1);
    assert_eq!(app.trash_entries[0].id, "gui");
    assert_eq!(app.trash_entries[0].status, "needs_recovery");
    assert_eq!(audit.get_trash_entry("active").unwrap().status, "restoring");

    // 不经过 GUI 刷新或 CLI 列表，让新 MCP 请求独立发现另一个中断。
    insert("mcp", "purging", 5);
    check_status(2, 8);
    assert_eq!(audit.get_trash_entry("mcp").unwrap().status, "needs_recovery");
    assert_eq!(audit.get_trash_entry("active").unwrap().status, "restoring");

    // 持锁者退出后模拟 SQLite 写入失败。两端都应该明确提示本次未完成核对。
    drop(lock);
    let db = rusqlite::Connection::open(&audit.db_path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER deny_recovery BEFORE UPDATE ON trash_entries
         WHEN NEW.status = 'needs_recovery'
         BEGIN SELECT RAISE(ABORT, 'test recovery failure'); END;"
    ).unwrap();
    app.refresh_history_and_trash();
    assert!(app.status_toast.as_ref().unwrap().message.contains("暂存核对失败"));
    let error = mcp_status();
    assert_eq!(error["isError"], true, "{error}");
    assert!(error["content"][0]["text"].as_str().unwrap().contains("暂存核对失败"));
    assert_eq!(audit.get_trash_entry("active").unwrap().status, "restoring");
    db.execute_batch("DROP TRIGGER deny_recovery;").unwrap();

    check_status(3, 15);
    app.refresh_history_and_trash();
    assert_eq!((app.staged_trash_count, app.staged_trash_bytes), (3, 15));
    assert_eq!(audit.count_staged_trash(), (0, 0));
    assert!(audit.get_meta("trash_legacy_review_v32").is_none());
    assert!(!base.join("offline").exists());
}
