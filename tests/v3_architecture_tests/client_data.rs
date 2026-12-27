#[test]
fn test_v3_ring1_client_bloat_scanners_and_sqlite_safety_sync() {
    use diskwarden::domains::agent_state::client_bloat::{
        scan_antigravity_brain_cleanup_nodes_with_opts, scan_claude_old_local_versions,
        scan_codex_old_sandbox_runners, scan_codex_root_logs_and_leftovers,
        scan_cursor_extension_leftovers, scan_cursor_grok_migrated_sessions,
        scan_cursor_grok_old_versions, scan_cursor_legacy_agent_worker,
        scan_cursor_stale_project_caches, scan_cursor_workspace_sub_caches,
    };
    use diskwarden::foundation::platform_fs::normalize_path_key;
    use diskwarden::sqlite_diag::diagnose_sqlite;
    use std::collections::HashSet;

    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());
    let rules = RulesConfig::builtin();
    let guard = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(Vec::new()),
        DockerMountSnapshot::default(),
        &rules.protected_globs,
        CrossRefIndex::default(),
    );

    // 1. Antigravity brain 衍生缓存：检测 media/steps/tasks/chunks/browser_sandbox/scratch，严禁触碰 transcript.jsonl 与工件
    let brain = tmp.path().join("antigravity_brain");
    let conv = brain.join("4bcf5a42-e707-41af-8a77-fad1e7ad801b");
    fs::create_dir_all(conv.join(".system_generated").join("logs").join("media")).unwrap();
    fs::create_dir_all(conv.join(".system_generated").join("logs").join("chunks")).unwrap();
    fs::create_dir_all(conv.join(".system_generated").join("steps")).unwrap();
    fs::create_dir_all(conv.join(".system_generated").join("tasks")).unwrap();
    fs::create_dir_all(conv.join(".tempmediaStorage")).unwrap();
    fs::create_dir_all(conv.join(".user_uploaded")).unwrap();
    fs::create_dir_all(conv.join("browser_sandbox")).unwrap();
    fs::create_dir_all(conv.join("scratch")).unwrap();

    let transcript = conv.join(".system_generated").join("logs").join("transcript.jsonl");
    let root_artifact = conv.join("implementation_plan.md");
    let user_up = conv.join(".user_uploaded").join("spec.pdf");
    fs::write(&transcript, "{\"type\":\"USER_INPUT\",\"content\":\"hi\"}\n").unwrap();
    fs::write(&root_artifact, "# Plan\n").unwrap();
    fs::write(&user_up, vec![b'U'; 8 * 1024]).unwrap();

    fs::write(
        conv.join(".system_generated").join("logs").join("media").join("frame.jpg"),
        vec![b'M'; 32 * 1024],
    )
    .unwrap();
    fs::write(conv.join(".tempmediaStorage").join("tmp.png"), vec![b'T'; 16 * 1024]).unwrap();
    fs::write(conv.join(".system_generated").join("steps").join("out.txt"), vec![b'S'; 16 * 1024])
        .unwrap();
    fs::write(conv.join(".system_generated").join("tasks").join("t1.log"), vec![b'K'; 8 * 1024])
        .unwrap();
    fs::write(
        conv.join(".system_generated").join("logs").join("chunks").join("c1.json"),
        vec![b'C'; 8 * 1024],
    )
    .unwrap();
    fs::write(conv.join("browser_sandbox").join("shot.png"), vec![b'B'; 16 * 1024]).unwrap();
    fs::write(conv.join("scratch").join("tmp.py"), vec![b'P'; 8 * 1024]).unwrap();

    let ag_nodes =
        scan_antigravity_brain_cleanup_nodes_with_opts(&brain, &[], 0, 1024, &rules, &guard);
    assert_eq!(ag_nodes.len(), 4, "应分别产出 media/sysgen_outputs/browser_sandbox/scratch 4 类节点");
    for n in &ag_nodes {
        assert_eq!(n.effective_tier, RestoreCostTier::L2);
        assert_eq!(n.recommended_action, GovernanceAction::SameVolumeTrash);
        assert!(
            n.member_paths.iter().all(|p| !p.ends_with("transcript.jsonl")
                && !p.contains(".user_uploaded")
                && !p.ends_with("implementation_plan.md")),
            "绝不能把 transcript.jsonl/.user_uploaded/工件文档纳入清理清单"
        );
    }
    let media_node = ag_nodes
        .iter()
        .find(|n| n.id == "r1:antigravity:brain_logs_media")
        .unwrap();
    let ag_pb = build_action_playbook(media_node, GovernanceAction::SameVolumeTrash);
    assert!(ag_pb.steps.iter().any(|s| s.description.contains("transcript.jsonl")));

    // 2. Cursor workspaceStorage (redhat.java + images, 排除僵尸工作区) + legacy agent-worker + extensions + .grok + projects
    let cursor_root = tmp.path().join("Cursor");
    let ws_root = cursor_root.join("User").join("workspaceStorage");
    let ws_active = ws_root.join("ws_active");
    let ws_zombie = ws_root.join("ws_zombie");
    fs::create_dir_all(ws_active.join("redhat.java")).unwrap();
    fs::create_dir_all(ws_active.join("images")).unwrap();
    fs::create_dir_all(ws_zombie.join("redhat.java")).unwrap();
    fs::write(ws_active.join("redhat.java").join("idx.bin"), vec![b'J'; 24 * 1024]).unwrap();
    fs::write(ws_active.join("images").join("clip.png"), vec![b'I'; 16 * 1024]).unwrap();
    fs::write(ws_zombie.join("redhat.java").join("old.bin"), vec![b'Z'; 24 * 1024]).unwrap();

    let mut excluded = HashSet::new();
    excluded.insert(normalize_path_key(&ws_zombie));
    let ws_nodes = scan_cursor_workspace_sub_caches(&ws_root, &excluded, &[], &rules, &guard, 1024);
    assert_eq!(ws_nodes.len(), 2);
    let java_node = ws_nodes
        .iter()
        .find(|n| n.id == "r1:cursor:workspace_java_caches")
        .unwrap();
    assert_eq!(java_node.member_paths.len(), 1, "已纳入僵尸工作区的目录必须自动去重排除");

    let gs_root = cursor_root.join("User").join("globalStorage");
    let worker_dir = gs_root.join("anysphere.cursor-agent-worker");
    fs::create_dir_all(&worker_dir).unwrap();
    fs::write(worker_dir.join("worker.bin"), vec![b'W'; 32 * 1024]).unwrap();

    let grok_daemon = tmp.path().join(".grok").join("agent-host-daemon");
    let grok_vers = grok_daemon.join("versions");
    fs::create_dir_all(grok_vers.join("cur_ver_hash")).unwrap();
    fs::create_dir_all(grok_vers.join("old_ver_hash")).unwrap();
    fs::write(grok_daemon.join("current"), "cur_ver_hash\n").unwrap();
    fs::write(grok_vers.join("cur_ver_hash").join("app.js"), vec![b'1'; 16 * 1024]).unwrap();
    fs::write(grok_vers.join("old_ver_hash").join("app.js"), vec![b'0'; 16 * 1024]).unwrap();

    let worker_node = scan_cursor_legacy_agent_worker(
        &gs_root,
        Some(&grok_daemon),
        &[],
        30,
        1024,
        &rules,
        &guard,
    )
    .expect("存在 .grok/agent-host-daemon 时应识别旧版 anysphere.cursor-agent-worker");
    assert_eq!(worker_node.id, "r1:cursor:legacy_agent_worker");

    let grok_old_ver =
        scan_cursor_grok_old_versions(&grok_daemon, &[], 1024, &rules, &guard)
            .expect("应识别非 current 的 .grok 旧版本");
    assert_eq!(grok_old_ver.member_paths.len(), 1);
    assert!(grok_old_ver.member_paths[0].ends_with("old_ver_hash"));

    let grok_sessions = grok_daemon.join("sessions");
    let s_migrated = grok_sessions.join("0001-migrated");
    let s_native = grok_sessions.join("0002-native");
    fs::create_dir_all(&s_migrated).unwrap();
    fs::create_dir_all(&s_native).unwrap();
    fs::write(
        s_migrated.join("meta.json"),
        r#"{"origin":"migrated-from-renderer-cas","title":"Old Cursor Chat"}"#,
    )
    .unwrap();
    fs::write(s_migrated.join("session.sqlite"), vec![b'S'; 32 * 1024]).unwrap();
    fs::write(
        s_native.join("meta.json"),
        r#"{"origin":"native","title":"New Chat"}"#,
    )
    .unwrap();
    fs::write(s_native.join("session.sqlite"), vec![b'N'; 32 * 1024]).unwrap();
    let migrated_node =
        scan_cursor_grok_migrated_sessions(&grok_daemon, &[], 0, 1024, &rules, &guard)
            .expect("应识别 migrated-from-renderer-cas 迁移会话");
    assert_eq!(migrated_node.member_paths.len(), 1);
    assert!(migrated_node.member_paths[0].ends_with("0001-migrated"));
    assert_eq!(
        migrated_node.recommended_action,
        GovernanceAction::NtfsLzxCompress,
        ".grok 历史迁移会话默认推荐无损 NTFS LZX 高压冷压缩"
    );
    let grok_pb = build_action_playbook(&migrated_node, GovernanceAction::NtfsLzxCompress);
    assert!(grok_pb.headline.contains("LZX"));

    // Extensions: 旧版重复 + 隐藏临时目录
    let ext_root = tmp.path().join(".cursor").join("extensions");
    fs::create_dir_all(ext_root.join("anysphere.cursorpyright-1.0.12")).unwrap();
    fs::create_dir_all(ext_root.join("anysphere.cursorpyright-1.0.13")).unwrap();
    fs::create_dir_all(ext_root.join(".a730b339-ab19-4c2a-bafd-ce97040a0a9f")).unwrap();
    fs::write(
        ext_root.join("anysphere.cursorpyright-1.0.12").join("a.js"),
        vec![b'1'; 16 * 1024],
    )
    .unwrap();
    fs::write(
        ext_root.join("anysphere.cursorpyright-1.0.13").join("a.js"),
        vec![b'2'; 16 * 1024],
    )
    .unwrap();
    fs::write(
        ext_root.join(".a730b339-ab19-4c2a-bafd-ce97040a0a9f").join("tmp.js"),
        vec![b'3'; 16 * 1024],
    )
    .unwrap();
    let ext_node = scan_cursor_extension_leftovers(&ext_root, &[], 1024, &rules, &guard)
        .expect("应检出旧版扩展与隐藏临时目录");
    assert_eq!(ext_node.member_paths.len(), 2);
    assert!(ext_node
        .member_paths
        .iter()
        .all(|p| !p.ends_with("anysphere.cursorpyright-1.0.13")));

    // Cursor projects 陈旧缓存
    let proj_root = tmp.path().join(".cursor").join("projects");
    fs::create_dir_all(proj_root.join("old-proj").join("assets")).unwrap();
    fs::write(
        proj_root.join("old-proj").join("assets").join("shot.png"),
        vec![b'A'; 20 * 1024],
    )
    .unwrap();
    let stale_proj = scan_cursor_stale_project_caches(&proj_root, &[], 0, 1024, &rules, &guard)
        .expect("应识别项目 assets/agent-transcripts 缓存");
    assert_eq!(stale_proj.member_paths.len(), 1);

    // 3. Codex 旧版 sandbox runner 裁剪（保留最新 1 份，绝不触碰 codex.exe）+ 根目录日志与残留
    let codex_root = tmp.path().join(".codex");
    let sb_bin = codex_root.join(".sandbox-bin");
    fs::create_dir_all(&sb_bin).unwrap();
    let codex_exe = sb_bin.join("codex.exe");
    let runner_old = sb_bin.join("codex-command-runner-0.155.0.exe");
    let runner_new = sb_bin.join("codex-command-runner-0.174.0.exe");
    fs::write(&codex_exe, vec![b'X'; 32 * 1024]).unwrap();
    fs::write(&runner_old, vec![b'O'; 16 * 1024]).unwrap();
    thread::sleep(StdDuration::from_millis(30));
    fs::write(&runner_new, vec![b'N'; 16 * 1024]).unwrap();

    let runner_node = scan_codex_old_sandbox_runners(&codex_root, &[], 0, &rules, &guard)
        .expect("应检出旧版 codex-command-runner-*.exe");
    assert_eq!(runner_node.recommended_action, GovernanceAction::RetainLatestN);

    let auth_json = codex_root.join("auth.json");
    let state_db = codex_root.join("state_5.sqlite");
    let logs_db = codex_root.join("logs_2.sqlite");
    let tmp_bak = codex_root.join("..codex-global-state.json.tmp-12345");
    let guard_f = codex_root.join(".codex-provisioning-deadbeef.guard");
    fs::write(&auth_json, "{}").unwrap();
    fs::write(&state_db, vec![b'S'; 16 * 1024]).unwrap();
    fs::write(&logs_db, vec![b'L'; 16 * 1024]).unwrap();
    fs::write(&tmp_bak, vec![b'T'; 4 * 1024]).unwrap();
    fs::write(&guard_f, "").unwrap();

    let codex_left = scan_codex_root_logs_and_leftovers(&codex_root, &[], 0, 1024, &rules, &guard)
        .expect("应检出 Codex 调试日志库与临时状态残留");
    assert_eq!(codex_left.member_paths.len(), 3);
    assert!(codex_left
        .member_paths
        .iter()
        .all(|p| !p.ends_with("auth.json") && !p.ends_with("state_5.sqlite")));

    // 4. Claude Code ~/.local/share/claude/versions 旧版裁剪
    let claude_vers = tmp.path().join(".local").join("share").join("claude").join("versions");
    fs::create_dir_all(&claude_vers).unwrap();
    let cl_old = claude_vers.join("2.1.352");
    let cl_new = claude_vers.join("2.1.358");
    fs::write(&cl_old, vec![b'1'; 24 * 1024]).unwrap();
    thread::sleep(StdDuration::from_millis(30));
    fs::write(&cl_new, vec![b'2'; 24 * 1024]).unwrap();
    let cl_node = scan_claude_old_local_versions(&claude_vers, &[], 0, &rules, &guard)
        .expect("应检出旧版 Claude Code 二进制");
    assert_eq!(cl_node.recommended_action, GovernanceAction::RetainLatestN);

    // 验证 RetainLatestN 实际执行：仅删旧版，完整保留新版与 codex.exe
    let exec = CleanupExecutor::new(cfg, GuardianConfig::default());
    let rep = exec.execute_batch(
        &[
            GovernanceExecRequest {
                node: runner_node,
                action: GovernanceAction::RetainLatestN,
                destination: None,
            },
            GovernanceExecRequest {
                node: cl_node,
                action: GovernanceAction::RetainLatestN,
                destination: None,
            },
        ],
        Some(&guard),
        false,
    );
    assert!(rep.items.iter().all(|i| i.status == "success"));
    assert!(codex_exe.is_file(), "codex.exe 必须原样保留");
    assert!(runner_new.is_file(), "最新 runner 必须原样保留");
    assert!(!runner_old.exists(), "旧版 runner 应已裁剪");
    assert!(cl_new.is_file(), "最新 Claude 版本必须原样保留");
    assert!(!cl_old.exists(), "旧版 Claude 版本应已裁剪");

    // 5. SQLite 诊断：OpenCode 含凭据表强警示 + Cursor state.vscdb 迁移双份提示 + ActionPlaybook
    let oc_db = tmp.path().join("opencode.db");
    {
        let con = rusqlite::Connection::open(&oc_db).unwrap();
        con.execute_batch(
            "CREATE TABLE part (id TEXT, data TEXT);
             CREATE TABLE session_message (id TEXT, data TEXT);
             CREATE TABLE credential (id TEXT, secret TEXT);
             INSERT INTO part VALUES ('1', 'legacy');
             INSERT INTO session_message VALUES ('1', 'v2');",
        )
        .unwrap();
    }
    let oc_health = diagnose_sqlite(&oc_db);
    assert!(
        oc_health.diagnosis_summary.contains("credential")
            && oc_health.diagnosis_summary.contains("严禁整文件删除"),
        "opencode.db 含 credential 表时诊断必须强警示严禁整文件删除: {}",
        oc_health.diagnosis_summary
    );

    let fake_oc_node = GovernanceNode {
        id: "r1:file:opencode:opencode.db".into(),
        ring: RingKind::AgentState,
        provider_id: "opencode".into(),
        name: "opencode.db".into(),
        path: oc_db.to_string_lossy().into_owned(),
        logical_bytes: 100 * 1024 * 1024,
        disk_bytes: 100 * 1024 * 1024,
        reclaimable_bytes: 0,
        cluster_waste_bytes: 0,
        file_count: 1,
        ntfs_compressed: false,
        deep_latest_mtime: 0.0,
        thermal: ThermalTier::Hot,
        initial_tier: RestoreCostTier::L3,
        effective_tier: RestoreCostTier::L3,
        recommended_action: GovernanceAction::SqliteVacuum,
        available_actions: vec![GovernanceAction::SqliteVacuum],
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
    let oc_pb = build_action_playbook(&fake_oc_node, GovernanceAction::SqliteVacuum);
    assert!(oc_pb
        .steps
        .iter()
        .any(|s| s.title.contains("切勿整文件删除") && s.description.contains("env_secret")));
}

#[test]
fn test_v3_cursor_state_vscdb_kv_prune_and_rebuild_preserves_settings_and_backs_up() {
    use diskwarden::domains::agent_state::client_bloat::scan_cursor_state_vscdb_bloat;
    use diskwarden::foundation::executor::cursor_db_prune::{
        estimate_cursor_state_db_bloat, prune_and_rebuild_cursor_state_db,
    };

    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());
    let gs_dir = tmp.path().join("Cursor").join("User").join("globalStorage");
    fs::create_dir_all(&gs_dir).unwrap();
    let db_path = gs_dir.join("state.vscdb");
    let backup_root = tmp.path().join("backups");

    // 写入 agent-host-import-ledger.json 模拟 Cursor 3.x 已完成迁移
    fs::write(
        gs_dir.join("agent-host-import-ledger.json"),
        r#"{"targets":{"molten-local":{"completed":true,"held":{"s1":1}}}}"#,
    )
    .unwrap();

    // 构造与真实 Cursor state.vscdb 完全同构的测试库（含 WAL、user_version=1、二级索引、ItemTable、composerHeaders、cursorDiskKV）
    {
        let con = rusqlite::Connection::open(&db_path).unwrap();
        con.execute_batch(
            "PRAGMA page_size = 4096;
             PRAGMA auto_vacuum = 2;
             PRAGMA user_version = 1;
             PRAGMA journal_mode = WAL;
             CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB);
             CREATE TABLE cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB);
             CREATE TABLE composerHeaders (composerId TEXT PRIMARY KEY, workspaceId TEXT, createdAt INTEGER, lastUpdatedAt INTEGER, value TEXT);
             CREATE INDEX idx_composerHeaders_0 ON composerHeaders (workspaceId, lastUpdatedAt);
             CREATE TABLE remoteAgentHeaders (sessionId TEXT PRIMARY KEY, hostKey TEXT, updatedAtMs INTEGER, value TEXT);
             INSERT INTO ItemTable VALUES ('cursorAuth/accessToken', 'secret-token-keep');
             INSERT INTO ItemTable VALUES ('workbench.theme', X'DEADBEEF');
             INSERT INTO composerHeaders VALUES ('c1', 'ws1', 100, 200, '{\"name\":\"keep\"}');
             INSERT INTO cursorDiskKV VALUES ('agentHostImportMeta:s1', '{\"v\":1,\"importedTurnCount\":5}');
             INSERT INTO cursorDiskKV VALUES ('composerConvHeaders:ws1', '{\"headers\":[]}');
             INSERT INTO cursorDiskKV VALUES ('composerDraft:d1', '{\"text\":\"draft\"}');
             INSERT INTO cursorDiskKV VALUES ('composer.composerHeaders.migratedToTable', '1');
             INSERT INTO cursorDiskKV VALUES ('composer.autoAccept.lastSeenHeadSha', 'abc123');
             INSERT INTO cursorDiskKV VALUES ('slashMenuItems/v7/local', '[]');
             INSERT INTO cursorDiskKV VALUES ('inlineDiffs-ws1', '[]');",
        )
        .unwrap();

        // 写入大量可剥离的历史膨胀键（覆盖全部 10 类前缀）
        let big_blob = "X".repeat(64 * 1024);
        let bloat_keys = [
            "agentKv:blob:001",
            "agentKv:blob:002",
            "agentKv:blob:003",
            "bubbleId:c1:b1",
            "bubbleId:c1:b2",
            "checkpointId:c1:cp1",
            "codeBlockDiff:c1:d1",
            "codeBlockPartialInlineDiffFates:c1:f1",
            "composer.content.0001",
            "composer.content.0002",
            "composerData:c1",
            "inlineDiff:c1:i1",
            "messageRequestContext:c1:m1",
            "ofsContent:001",
        ];
        for k in bloat_keys {
            con.execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2);",
                rusqlite::params![k, &big_blob],
            )
            .unwrap();
        }
        con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
    }

    let before_sz = fs::metadata(&db_path).unwrap().len();
    assert!(before_sz > 500 * 1024, "测试原库应超过 500 KB，实际 {before_sz}");

    // 1. 测试只读评估与 Ring 1 节点扫描
    let est = estimate_cursor_state_db_bloat(&db_path).unwrap();
    assert!(est.agent_host_migration_completed);
    assert_eq!(est.item_table_rows, 2);
    assert_eq!(est.composer_headers_rows, 1);
    assert_eq!(est.bloat_row_count, 14);
    assert_eq!(est.kept_kv_row_count, 7);

    let rules = RulesConfig::builtin();
    let guard = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(Vec::new()),
        DockerMountSnapshot::default(),
        &rules.protected_globs,
        CrossRefIndex::default(),
    );
    let node = scan_cursor_state_vscdb_bloat(&gs_dir, &[], 0, 0, &rules, &guard)
        .expect("应产出 Cursor state.vscdb 瘦身重建节点");
    assert_eq!(node.id, "r1:cursor:state_vscdb_kv_prune");
    assert_eq!(node.effective_tier, RestoreCostTier::L2);
    assert_eq!(node.recommended_action, GovernanceAction::CursorKvPruneRebuild);
    assert!(
        node.warnings
            .iter()
            .any(|w| w.contains("IDE") && w.contains("Agent Window")),
        "节点告警必须明确提示传统 IDE 侧边栏看不到、内容在 Agent Window 中都有: {:?}",
        node.warnings
    );
    let pb = build_action_playbook(&node, GovernanceAction::CursorKvPruneRebuild);
    assert!(pb.risk_summary.contains("IDE") && pb.risk_summary.contains("Agent Window"));
    assert!(pb.steps.iter().any(|s| s.commands.iter().any(|c| c.contains("cursor-prune-db"))));

    // 2. Dry-run 不应修改文件，且消息必须带 IDE vs Agent Window 告警
    let dry = prune_and_rebuild_cursor_state_db(&db_path, Some(&backup_root), None, "op_dry", 48, true)
        .unwrap();
    assert!(dry.dry_run);
    assert!(dry.message.contains("IDE") && dry.message.contains("Agent Window"));
    assert_eq!(fs::metadata(&db_path).unwrap().len(), before_sz);

    // 3. 通过 CleanupExecutor 真实执行（带大空间盘备份目录）
    let exec = CleanupExecutor::new(cfg, GuardianConfig::default());
    let rep = exec.execute_batch(
        &[GovernanceExecRequest {
            node,
            action: GovernanceAction::CursorKvPruneRebuild,
            destination: Some(backup_root.to_string_lossy().into_owned()),
        }],
        Some(&guard),
        false,
    );
    assert_eq!(rep.items[0].status, "success", "{}", rep.items[0].message);
    assert!(
        rep.items[0].message.contains("IDE") && rep.items[0].message.contains("Agent Window"),
        "执行完成消息也应提醒在 Agent Window 中查看历史内容: {}",
        rep.items[0].message
    );
    let after_sz = fs::metadata(&db_path).unwrap().len();
    assert!(
        after_sz < before_sz / 4,
        "重建后体积应大幅下降: before={before_sz}, after={after_sz}"
    );

    // 验证备份文件存在且与原库字节一致
    let bak_p = PathBuf::from(rep.items[0].quarantine_path.as_ref().unwrap());
    assert!(bak_p.is_file());
    assert_eq!(fs::metadata(&bak_p).unwrap().len(), before_sz);

    // 验证新库完整保留 Schema、PRAGMA、ItemTable、composerHeaders 及全部 7 条非膨胀元数据键，且 14 条膨胀键全清
    let con = rusqlite::Connection::open(&db_path).unwrap();
    let integrity: String = con
        .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    let uv: i64 = con
        .query_row("PRAGMA user_version;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(uv, 1);
    let idx_exists: i64 = con
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_composerHeaders_0';",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(idx_exists, 1);

    let tok: String = con
        .query_row(
            "SELECT value FROM ItemTable WHERE key='cursorAuth/accessToken';",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(tok, "secret-token-keep");
    let theme_blob: Vec<u8> = con
        .query_row(
            "SELECT value FROM ItemTable WHERE key='workbench.theme';",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(theme_blob, vec![0xDE, 0xAD, 0xBE, 0xEF]);
    let hdr_cnt: i64 = con
        .query_row("SELECT COUNT(*) FROM composerHeaders;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(hdr_cnt, 1);
    let kv_cnt: i64 = con
        .query_row("SELECT COUNT(*) FROM cursorDiskKV;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kv_cnt, 7, "应精确保留全部 7 条非膨胀元数据键");
    let meta_val: String = con
        .query_row(
            "SELECT value FROM cursorDiskKV WHERE key='agentHostImportMeta:s1';",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(meta_val.contains("importedTurnCount"));
}

#[cfg(windows)]
#[test]
fn test_v3_ntfs_lzx_cold_compression_wof_measurement_idempotency_and_undo() {
    use diskwarden::domains::agent_state::client_bloat::scan_cursor_grok_migrated_sessions;
    use diskwarden::foundation::executor::lzx_compress::{
        execute_ntfs_lzx_compress, execute_ntfs_lzx_decompress,
    };
    use diskwarden::foundation::scanner::scan_tree_aggregate;
    use diskwarden::platform_fs::{get_file_size_info, has_ntfs_lznt1_attr};

    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());
    let daemon = tmp.path().join(".grok").join("agent-host-daemon");
    let s1 = daemon.join("sessions").join("cold-session-01");
    fs::create_dir_all(&s1).unwrap();
    fs::write(
        s1.join("meta.json"),
        r#"{"origin":"migrated-from-renderer-cas","title":"Big Agent Session"}"#,
    )
    .unwrap();
    // 构造 1 MB 高度可压缩内容模拟 session.sqlite，并附带易变 -wal 文件
    let db_f = s1.join("session.sqlite");
    let wal_f = s1.join("session.sqlite-wal");
    fs::write(&db_f, "tool-result shell output log line 1234567890\n".repeat(25_000)).unwrap();
    fs::write(&wal_f, "wal volatile data\n".repeat(2_000)).unwrap();

    let raw_info = get_file_size_info(&db_f);
    assert!(raw_info.logical_bytes > 1_000_000);
    assert_eq!(raw_info.disk_bytes, raw_info.logical_bytes);
    assert!(!raw_info.ntfs_compressed);

    // 1. 通过 Ring 1 扫描器识别：默认策略应为 NtfsLzxCompress
    let rules = RulesConfig::builtin();
    let guard = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(Vec::new()),
        DockerMountSnapshot::default(),
        &rules.protected_globs,
        CrossRefIndex::default(),
    );
    let node = scan_cursor_grok_migrated_sessions(&daemon, &[], 0, 1024, &rules, &guard)
        .expect("未压缩的迁移会话应被检出");
    assert_eq!(node.recommended_action, GovernanceAction::NtfsLzxCompress);
    assert!(node.reclaimable_bytes > 500_000);

    // 2. 通过 CleanupExecutor 执行真实 LZX 压缩，验证 WOF 物理体积探测 & WAL 跳过
    let exec = CleanupExecutor::new(cfg, GuardianConfig::default());
    let rep = exec.execute_batch(
        &[GovernanceExecRequest {
            node,
            action: GovernanceAction::NtfsLzxCompress,
            destination: None,
        }],
        Some(&guard),
        false,
    );
    assert_eq!(rep.items[0].status, "success", "{}", rep.items[0].message);
    assert!(
        rep.items[0].saved_disk_bytes > 500_000,
        "LZX 压缩应显著释放物理磁盘字节: {:?}",
        rep.items[0]
    );

    // 验证 get_file_size_info & scan_tree_aggregate 均准确识别 WOF LZX 真实占用（即使无 FILE_ATTRIBUTE_COMPRESSED）
    let comp_info = get_file_size_info(&db_f);
    assert!(
        comp_info.ntfs_compressed && comp_info.disk_bytes < comp_info.logical_bytes / 4,
        "WOF LZX 压缩后应检出真实高压缩比: {:?}",
        comp_info
    );
    assert!(!has_ntfs_lznt1_attr(&db_f), "WOF LZX 不应设置传统 LZNT1 属性");
    let wal_info = get_file_size_info(&wal_f);
    assert!(!wal_info.ntfs_compressed, "-wal 易变文件必须被跳过不压缩");

    let tree_agg = scan_tree_aggregate(&s1);
    assert!(
        tree_agg.ntfs_compressed && tree_agg.disk_bytes < tree_agg.logical_bytes / 3,
        "目录聚合扫描必须准确统计 WOF LZX 压缩后的物理占用: {:?}",
        tree_agg
    );

    // 3. 幂等性验证：二次执行 LZX 压缩应跳过已 LZX 文件；再次扫描迁移会话不再重复推荐压缩
    let second = execute_ntfs_lzx_compress(&s1, &[], 0, false, false).unwrap();
    assert_eq!(second.lzx_compressed_files, 0);
    assert_eq!(second.skipped_already_lzx_files, 1);
    assert_eq!(second.skipped_volatile_files, 1);
    assert!(
        scan_cursor_grok_migrated_sessions(&daemon, &[], 0, 1024, &rules, &guard).is_none(),
        "已完成 LZX 压缩的会话不应被重复推荐压缩"
    );

    // 4. 一键解压还原验证
    let undo = execute_ntfs_lzx_decompress(&s1, &[], false).unwrap();
    assert_eq!(undo.lzx_compressed_files, 1);
    let restored_info = get_file_size_info(&db_f);
    assert_eq!(
        restored_info.disk_bytes, restored_info.logical_bytes,
        "解压还原后物理体积应恢复等于逻辑大小"
    );
    assert!(!restored_info.ntfs_compressed);
}
