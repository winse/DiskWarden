use diskwarden::adapters::codex::CodexAdapter;
use diskwarden::adapters::cursor::CursorAdapter;
use diskwarden::adapters::opencode::OpenCodeAdapter;
use diskwarden::adapters::ToolAdapter;
use diskwarden::archive::{ArchiveSearchEngine, ArchiveStore, ArchiveSyncEngine};
use diskwarden::config::DiskWardenConfig;
use diskwarden::diff_store::DiffStore;
use diskwarden::models::OptimizationTarget;
use diskwarden::optimizer::{InPlaceOptimizer, OptimizerError};
use diskwarden::platform_fs::is_reparse_point;
use diskwarden::preflight::PreflightGuard;
use diskwarden::scanner::AssetScanner;
use diskwarden::sqlite_diag::diagnose_sqlite;
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn create_mock_workspace(base: &Path) -> DiskWardenConfig {
    // 1. Cursor (legacy User root compat)
    let cursor_root = base.join("Cursor").join("User");
    fs::create_dir_all(cursor_root.join("globalStorage")).unwrap();
    fs::create_dir_all(cursor_root.join("workspaceStorage").join("ws_001")).unwrap();
    fs::create_dir_all(cursor_root.join("History")).unwrap();

    let state_db = cursor_root.join("globalStorage").join("state.vscdb");
    {
        let con = Connection::open(&state_db).unwrap();
        con.execute_batch(
            "CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);
             CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             CREATE TABLE _bloat (id INTEGER PRIMARY KEY, pad TEXT);",
        )
        .unwrap();
        let pad = "X".repeat(4096);
        for _ in 0..120 {
            con.execute("INSERT INTO _bloat (pad) VALUES (?1);", [&pad])
                .unwrap();
        }
        con.execute("DELETE FROM _bloat;", []).unwrap();
        let composer = serde_json::json!({
            "name": "优化 SQLite VACUUM 与 NTFS 压缩方案",
            "createdAt": 1733400000000i64,
            "lastUpdatedAt": 1733403600000i64,
            "workspacePath": "C:\\Users\\P16\\projects\\diskwarden",
            "conversation": [
                {"type": 1, "text": "state.vscdb 已经 35GB 了，怎么安全回收空闲页而不删记录？"},
                {"type": 2, "text": "可以先通过只读 PRAGMA freelist_count 诊断，再在退出 Cursor 后执行 SQLite VACUUM。"}
            ]
        });
        con.execute(
            "INSERT INTO cursorDiskKV (key, value) VALUES (?1, ?2);",
            ["composerData:comp_001", &composer.to_string()],
        )
        .unwrap();
    }

    // 2. Codex
    let codex_root = base.join(".codex");
    fs::create_dir_all(codex_root.join("workspaces").join("proj_a")).unwrap();
    fs::create_dir_all(codex_root.join("visualizations").join("2026").join("12")).unwrap();
    fs::create_dir_all(codex_root.join("sessions").join("2026").join("12")).unwrap();
    fs::write(
        codex_root.join("workspaces").join("proj_a").join("snapshot.txt"),
        "codex workspace data\n".repeat(400),
    )
    .unwrap();
    fs::write(
        codex_root.join("visualizations").join("2026").join("12").join("chart.tmp"),
        "vis cache\n".repeat(300),
    )
    .unwrap();
    let codex_lines = [
        serde_json::json!({"type": "session_meta", "timestamp": "2026-12-05T10:00:00Z", "payload": {"id": "cx-101", "cwd": "C:\\repo\\codex"}}).to_string(),
        serde_json::json!({"type": "response_item", "timestamp": "2026-12-05T10:01:00Z", "payload": {"role": "user", "content": [{"type": "input_text", "text": "帮我排查 Windows compact /c 参数"}]}}).to_string(),
        serde_json::json!({"type": "response_item", "timestamp": "2026-12-05T10:01:20Z", "payload": {"role": "assistant", "content": [{"type": "output_text", "text": "可以使用 compact /c /s:目录 /i /q，并随时通过 compact /u 还原。"}]}}).to_string(),
        serde_json::json!({"type": "response_item", "timestamp": "2026-12-05T10:01:30Z", "payload": {"type": "function_call_output", "output": "EXIT_CODE=0 compressed 142 files"}}).to_string(),
    ];
    fs::write(
        codex_root.join("sessions").join("2026").join("12").join("rollout-001.jsonl"),
        codex_lines.join("\n") + "\n",
    )
    .unwrap();

    // 3. Antigravity
    let ag_root = base.join(".gemini").join("antigravity");
    let ag_logs = ag_root.join("brain").join("conv-ag-001").join(".system_generated").join("logs");
    fs::create_dir_all(&ag_logs).unwrap();
    fs::create_dir_all(ag_root.join("conversations")).unwrap();
    fs::create_dir_all(ag_root.join("cache")).unwrap();
    fs::write(ag_root.join("cache").join("tmp_cache.bin"), vec![b'A'; 2048]).unwrap();
    let ag_lines = [
        serde_json::json!({"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "created_at": "2026-12-19T08:00:00Z", "content": "<USER_REQUEST>\n如何优化 Antigravity brain 目录？\n</USER_REQUEST>"}).to_string(),
        serde_json::json!({"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "created_at": "2026-12-19T08:00:15Z", "response": "可以定期清理超期 logs/media 截图与 scratch 编译产物。"}).to_string(),
    ];
    fs::write(ag_logs.join("transcript.jsonl"), ag_lines.join("\n") + "\n").unwrap();

    // 4. WorkBuddy
    let wb_root = base.join(".workbuddy");
    fs::create_dir_all(wb_root.join("logs")).unwrap();
    fs::create_dir_all(wb_root.join("app").join("session")).unwrap();
    fs::write(wb_root.join("logs").join("app.log"), "workbuddy log\n".repeat(200)).unwrap();
    let wb_lines = [
        serde_json::json!({"role": "user", "content": "整理本周 WorkBuddy 会议纪要", "timestamp": "2026-12-18T09:00:00Z"}).to_string(),
        serde_json::json!({"role": "assistant", "content": "已完成纪要整理并同步归档。", "timestamp": "2026-12-18T09:00:10Z"}).to_string(),
    ];
    fs::write(wb_root.join("app").join("session").join("wb_001.jsonl"), wb_lines.join("\n") + "\n").unwrap();

    // 5. Claude Code
    let cl_root = base.join(".claude");
    fs::create_dir_all(cl_root.join("projects").join("diskwarden")).unwrap();
    let cl_lines = [
        serde_json::json!({"sessionId": "cl-001", "cwd": "C:\\diskwarden", "timestamp": "2026-12-06T08:00:00Z", "message": {"role": "user", "content": "FTS5 trigram 分词器支持中文检索吗？"}}).to_string(),
        serde_json::json!({"sessionId": "cl-001", "cwd": "C:\\diskwarden", "timestamp": "2026-12-06T08:00:10Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "支持！trigram 会按 3 字符切片，中文和英文代码片段都能毫秒级检索。"}]}}).to_string(),
    ];
    fs::write(cl_root.join("projects").join("diskwarden").join("sess_cl_1.jsonl"), cl_lines.join("\n") + "\n").unwrap();

    // 6. OpenCode
    let oc_root = base.join("opencode");
    fs::create_dir_all(oc_root.join("storage")).unwrap();
    let oc_json = serde_json::json!({
        "id": "oc-77",
        "title": "Zstd 压缩压测",
        "directory": "C:\\bench",
        "created_at": "2026-12-04T12:00:00Z",
        "updated_at": "2026-12-04T12:15:00Z",
        "messages": [
            {"role": "user", "content": "测试 Zstd 压缩纯文本对话的压缩比"},
            {"role": "assistant", "content": "纯文本对话通常可达到 8:1 到 12:1 的压缩比。"}
        ]
    });
    fs::write(oc_root.join("storage").join("session_oc1.json"), oc_json.to_string()).unwrap();

    let mut overrides: HashMap<String, PathBuf> = HashMap::new();
    overrides.insert("cursor".into(), cursor_root);
    overrides.insert("codex".into(), codex_root);
    overrides.insert("antigravity".into(), ag_root);
    overrides.insert("workbuddy".into(), wb_root);
    overrides.insert("claude_code".into(), cl_root);
    overrides.insert("opencode".into(), oc_root);

    let data_dir = base.join("vault_data");
    fs::create_dir_all(&data_dir).unwrap();

    DiskWardenConfig {
        data_dir,
        quarantine_dir: Some(base.join("vault_quarantine")),
        tool_path_overrides: overrides,
        extra_root_overrides: HashMap::new(),
        large_file_threshold_bytes: 1024,
        max_large_files_per_subdir: 20,
        vacuum_free_space_multiplier: 1.2,
    }
}

#[test]
fn test_scan_all_six_tools_and_sqlite_health() {
    let tmp = TempDir::new().unwrap();
    let cfg = create_mock_workspace(tmp.path());
    let scanner = AssetScanner::new(cfg);
    let report = scanner.scan_all(None, false, |_, _| {});

    assert_eq!(report.tools.len(), 6);
    assert!(report.tools.iter().all(|t| t.exists));
    assert!(report.total_logical_bytes > 0);
    assert!(report.total_reclaimable_sqlite_bytes > 0);
    assert!(report.total_safe_cleanup_bytes > 0);

    let cursor = report.tools.iter().find(|t| t.tool_id == "cursor").unwrap();
    let gs = cursor.children.iter().find(|c| c.name == "globalStorage").unwrap();
    let vscdb = gs.children.iter().find(|f| f.name == "state.vscdb").unwrap();
    assert!(vscdb.is_sqlite);
    let h = vscdb.sqlite_health.as_ref().unwrap();
    assert!(h.error.is_none());
    assert!(h.freelist_count > 0);
}

#[test]
fn test_preflight_blocks_process_and_low_disk_and_vacuum_reclaims() {
    let tmp = TempDir::new().unwrap();
    let cfg = create_mock_workspace(tmp.path());
    let vscdb = cfg.get_override("cursor").unwrap().join("globalStorage").join("state.vscdb");

    let target = OptimizationTarget {
        path: vscdb.to_string_lossy().into_owned(),
        tool_id: "cursor".into(),
        strategy: "sqlite_vacuum".into(),
        destination: None,
        clear_children_only: false,
        estimated_bytes: None,
    };

    let blocking_guard = PreflightGuard::with_providers(
        cfg.clone(),
        Box::new(|| HashSet::from(["cursor.exe".to_string()])),
        Box::new(|_| 1024),
    );
    let pre = blocking_guard.check(&[target.clone()]);
    assert!(!pre.can_execute);
    let codes: HashSet<&str> = pre.checks.iter().map(|c| c.code.as_str()).collect();
    assert!(codes.contains("PROCESS_RUNNING"));
    assert!(codes.contains("DISK_SPACE_INSUFFICIENT"));

    let clear_guard = PreflightGuard::with_providers(
        cfg.clone(),
        Box::new(HashSet::new),
        Box::new(|_| 100 * 1024 * 1024 * 1024),
    );
    let opt = InPlaceOptimizer::with_components(
        cfg.clone(),
        clear_guard,
        DiffStore::new(cfg.history_db_path()),
        None,
    );
    let before = diagnose_sqlite(&vscdb);
    assert!(before.freelist_count > 0);
    let diff = opt.execute(&[target], false, false).unwrap();
    assert_eq!(diff.items[0].status, "success");
    assert!(diff.total_before_logical_bytes > diff.total_after_logical_bytes);
    let after = diagnose_sqlite(&vscdb);
    assert_eq!(after.freelist_count, 0);
}

#[test]
fn test_safe_quarantine_and_relocate_junction_and_undo() {
    let tmp = TempDir::new().unwrap();
    let cfg = create_mock_workspace(tmp.path());

    // 1. Safe Quarantine (clear_children_only) + Undo
    let vis_dir = cfg.get_override("codex").unwrap().join("visualizations");
    let sample_file = vis_dir.join("2026").join("12").join("chart.tmp");
    assert!(sample_file.is_file());

    let guard = PreflightGuard::with_providers(
        cfg.clone(),
        Box::new(HashSet::new),
        Box::new(|_| 100 * 1024 * 1024 * 1024),
    );
    let opt = InPlaceOptimizer::with_components(
        cfg.clone(),
        guard,
        DiffStore::new(cfg.history_db_path()),
        None,
    );
    let q_target = OptimizationTarget {
        path: vis_dir.to_string_lossy().into_owned(),
        tool_id: "codex".into(),
        strategy: "safe_quarantine".into(),
        destination: None,
        clear_children_only: true,
        estimated_bytes: None,
    };

    let dry = opt.execute(&[q_target.clone()], true, false).unwrap();
    assert_eq!(dry.items[0].status, "dry_run");
    assert!(sample_file.is_file());

    let diff = opt.execute(&[q_target], false, false).unwrap();
    assert_eq!(diff.items[0].status, "success");
    assert!(vis_dir.is_dir());
    assert!(!sample_file.exists());

    let undo = opt.undo_operation(&diff.operation_id, false).unwrap();
    assert_eq!(undo.items[0].status, "success");
    assert_eq!(undo.items[0].strategy, "restore_quarantine");
    assert!(sample_file.is_file());

    // 2. Relocate Junction + Nested Guard + Undo
    let cache_dir = cfg.get_override("antigravity").unwrap().join("cache");
    let orig_bytes = fs::read(cache_dir.join("tmp_cache.bin")).unwrap();
    let bad_target = OptimizationTarget {
        path: cache_dir.to_string_lossy().into_owned(),
        tool_id: "antigravity".into(),
        strategy: "relocate_junction".into(),
        destination: Some(cache_dir.join("nested").to_string_lossy().into_owned()),
        clear_children_only: false,
        estimated_bytes: None,
    };
    let err = opt.execute(&[bad_target], false, false).unwrap_err();
    assert!(matches!(err, OptimizerError::PreflightBlocked(_)));

    let relocated = tmp.path().join("moved").join("ag_cache");
    let r_target = OptimizationTarget {
        path: cache_dir.to_string_lossy().into_owned(),
        tool_id: "antigravity".into(),
        strategy: "relocate_junction".into(),
        destination: Some(relocated.to_string_lossy().into_owned()),
        clear_children_only: false,
        estimated_bytes: None,
    };
    let r_diff = opt.execute(&[r_target], false, false).unwrap();
    assert_eq!(r_diff.items[0].status, "success");
    assert!(is_reparse_point(&cache_dir));
    assert_eq!(fs::read(cache_dir.join("tmp_cache.bin")).unwrap(), orig_bytes);

    let r_undo = opt.undo_operation(&r_diff.operation_id, false).unwrap();
    assert_eq!(r_undo.items[0].status, "success");
    assert_eq!(r_undo.items[0].strategy, "restore_junction");
    assert!(!is_reparse_point(&cache_dir));
    assert!(!relocated.exists());
    assert_eq!(fs::read(cache_dir.join("tmp_cache.bin")).unwrap(), orig_bytes);
}

#[test]
fn test_archive_sync_zstd_fts5_search_and_export() {
    let tmp = TempDir::new().unwrap();
    let cfg = create_mock_workspace(tmp.path());
    let sync = ArchiveSyncEngine::new(cfg.clone());
    let s1 = sync.sync(None, false);
    assert_eq!(s1.sources_checked, 6);
    assert_eq!(s1.sources_parsed, 6);
    assert_eq!(s1.sessions_upserted, 6);
    assert!(s1.errors.is_empty());

    let s2 = sync.sync(None, false);
    assert_eq!(s2.sources_skipped_unchanged, 6);
    assert_eq!(s2.sources_parsed, 0);

    let search = ArchiveSearchEngine::new(ArchiveStore::new(cfg.archive_db_path()));
    let (_tot, hits_cn) = search.search_messages("空闲页", None, None, false, 20).unwrap();
    assert!(!hits_cn.is_empty());

    let (_tot, hits_tool) = search
        .search_messages("EXIT_CODE=0", None, Some("tool"), false, 20)
        .unwrap();
    assert_eq!(hits_tool.len(), 1);
    assert_eq!(hits_tool[0].tool_id, "codex");

    let (_tot, hits_rx) = search
        .search_messages(r"8:1.*12:1", None, None, true, 20)
        .unwrap();
    assert_eq!(hits_rx.len(), 1);
    assert_eq!(hits_rx[0].tool_id, "opencode");

    let (_tot, hits_ag) = search
        .search_messages("scratch", Some("antigravity"), None, false, 20)
        .unwrap();
    assert_eq!(hits_ag.len(), 1);

    let (_tot, hits_wb) = search
        .search_messages("会议纪要", Some("workbuddy"), None, false, 20)
        .unwrap();
    assert_eq!(hits_wb.len(), 1);

    let md = search
        .export_session_markdown(&hits_cn[0].session_id)
        .unwrap();
    assert!(md.contains("# 优化 SQLite VACUUM 与 NTFS 压缩方案"));
    assert!(md.contains("## User"));
}

#[test]
fn test_v2_schemas_codex_thread_items_cursor_bubbles_and_opencode_dual_tables() {
    let tmp = TempDir::new().unwrap();
    let base = tmp.path();

    // 1. Codex thread_items + .jsonl.zst
    let codex_dir = base.join(".codex");
    fs::create_dir_all(codex_dir.join("sessions").join("2026").join("10")).unwrap();
    let zst_path = codex_dir
        .join("sessions")
        .join("2026")
        .join("10")
        .join("rollout-zst.jsonl.zst");
    let raw_jsonl = format!(
        "{}\n{}\n",
        serde_json::json!({"type": "session_meta", "payload": {"id": "zst-01", "cwd": "E:/proj"}}),
        serde_json::json!({"type": "response_item", "payload": {"role": "user", "content": [{"type": "input_text", "text": "测试 zstd 压缩会话流式解析"}]}})
    );
    let compressed = zstd::bulk::compress(raw_jsonl.as_bytes(), 3).unwrap();
    fs::write(&zst_path, compressed).unwrap();
    let zst_sessions = CodexAdapter.parse_source_file(&zst_path, &codex_dir);
    assert_eq!(zst_sessions.len(), 1);
    assert!(zst_sessions[0].messages[0].content.contains("zstd"));

    let th_db = codex_dir.join("thread_history_1.sqlite");
    {
        let con = Connection::open(&th_db).unwrap();
        con.execute_batch(
            "CREATE TABLE thread_turns (thread_id TEXT, turn_id TEXT);
             CREATE TABLE thread_items (thread_id TEXT, turn_id TEXT, item_id TEXT, rollout_ordinal INTEGER, created_at_ms INTEGER, item_json TEXT, item_type TEXT);
             CREATE TABLE thread_history_projection_state (thread_id TEXT PRIMARY KEY);
             INSERT INTO thread_history_projection_state VALUES ('t-v2-01');",
        )
        .unwrap();
        con.execute(
            "INSERT INTO thread_items VALUES ('t-v2-01','turn1','i1',1,1785909545135,?1,'userMessage');",
            [serde_json::json!({"type":"userMessage","content":[{"type":"text","text":"Codex V2 线程解析"}]}).to_string()],
        ).unwrap();
    }
    let th_health = diagnose_sqlite(&th_db);
    assert!(th_health.table_breakdown.iter().any(|b| b.name == "thread_items"));
    assert_eq!(CodexAdapter.parse_source_file(&th_db, &codex_dir).len(), 1);

    // 2. Cursor streaming bubbleId
    let cursor_full = base.join("Cursor");
    fs::create_dir_all(cursor_full.join("User").join("globalStorage")).unwrap();
    let cdb = cursor_full.join("User").join("globalStorage").join("state.vscdb");
    {
        let con = Connection::open(&cdb).unwrap();
        con.execute_batch("CREATE TABLE cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB);").unwrap();
        con.execute("INSERT INTO cursorDiskKV VALUES ('composerData:c1', ?1);", [serde_json::json!({"name": "流式气泡测试"}).to_string()]).unwrap();
        con.execute("INSERT INTO cursorDiskKV VALUES ('bubbleId:c1:1', ?1);", [serde_json::json!({"type": 1, "text": "提问内容"}).to_string()]).unwrap();
        con.execute("INSERT INTO cursorDiskKV VALUES ('bubbleId:c1:2', ?1);", [serde_json::json!({"type": 2, "text": "回复内容"}).to_string()]).unwrap();
        con.execute("INSERT INTO cursorDiskKV VALUES ('agentKv:c1:b1', ?1);", [serde_json::json!({"k": "v"}).to_string()]).unwrap();
    }
    let chealth = diagnose_sqlite(&cdb);
    assert!(chealth.table_breakdown.iter().any(|b| b.name == "agentKv:"));
    let cs = CursorAdapter.parse_source_file(&cdb, &cursor_full);
    assert_eq!(cs.len(), 1);
    assert_eq!(cs[0].messages.len(), 2);

    // 3. OpenCode V1 + V2 dual tables
    let oc_dir = base.join("opencode_dual");
    fs::create_dir_all(&oc_dir).unwrap();
    let odb = oc_dir.join("opencode.db");
    {
        let con = Connection::open(&odb).unwrap();
        con.execute_batch(
            "CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT, title TEXT, time_created INT, time_updated INT);
             CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INT, data TEXT);
             CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_created INT, data TEXT);
             CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT, time_created INT, time_updated INT);
             CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT, seq INT, time_created INT, data TEXT);
             INSERT INTO session VALUES ('s1', 'E:/p1', 'V1', 1769149878873, 1769150382218);
             INSERT INTO message VALUES ('m1', 's1', 1769149878873, '{\"role\":\"user\"}');
             INSERT INTO part VALUES ('p1', 'm1', 's1', 1769149878873, '{\"type\":\"text\",\"text\":\"V1消息\"}');
             INSERT INTO session_v2 VALUES ('s2', 'E:/p2', 'V2', 1789987792724, 1790005617137);
             INSERT INTO session_message VALUES ('sm1', 's2', 'user', 0, 1789988741209, '{\"text\":\"V2消息\"}');"
        ).unwrap();
    }
    let ohealth = diagnose_sqlite(&odb);
    assert!(ohealth.diagnosis_summary.contains("双表并存"));
    assert_eq!(OpenCodeAdapter.parse_source_file(&odb, &oc_dir).len(), 2);
}

#[test]
fn test_direct_delete_and_purge_quarantine() {
    let tmp = TempDir::new().unwrap();
    let cfg = create_mock_workspace(tmp.path());
    let guard = PreflightGuard::with_providers(
        cfg.clone(),
        Box::new(HashSet::new),
        Box::new(|_| 200 * 1024 * 1024 * 1024),
    );
    let diff_store = DiffStore::new(cfg.history_db_path());
    let opt = InPlaceOptimizer::with_components(cfg.clone(), guard, diff_store, None);

    // 1. Direct Delete with clear_children_only + readonly file
    let vis_dir = cfg.get_override("codex").unwrap().join("visualizations");
    let ro_file = vis_dir.join("readonly_cache.jar");
    fs::write(&ro_file, vec![b'R'; 16 * 1024]).unwrap();
    let mut perms = fs::metadata(&ro_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_file, perms).unwrap();

    let del_target = OptimizationTarget {
        path: vis_dir.to_string_lossy().into_owned(),
        tool_id: "codex".into(),
        strategy: "direct_delete".into(),
        destination: None,
        clear_children_only: true,
        estimated_bytes: None,
    };

    let pre = opt.preflight(&[del_target.clone()]);
    assert!(pre.can_execute);
    assert!(pre.checks.iter().any(|c| c.code == "DIRECT_DELETE_SAFE_CONFIRM"));
    assert!(pre.side_effects.iter().any(|s| s.strategy == "direct_delete" && !s.reversible));

    let dry = opt.execute(&[del_target.clone()], true, false).unwrap();
    assert_eq!(dry.items[0].status, "dry_run");
    assert!(ro_file.exists());

    let diff = opt.execute(&[del_target], false, false).unwrap();
    assert_eq!(diff.items[0].status, "success");
    assert!(!diff.items[0].reversible);
    assert!(vis_dir.is_dir()); // 空父目录保留
    assert!(!ro_file.exists());
    assert!(fs::read_dir(&vis_dir).unwrap().next().is_none());

    // 2. Quarantine -> Purge Quarantine
    let cache_dir = cfg.get_override("antigravity").unwrap().join("cache");
    let q_target = OptimizationTarget {
        path: cache_dir.to_string_lossy().into_owned(),
        tool_id: "antigravity".into(),
        strategy: "safe_quarantine".into(),
        destination: None,
        clear_children_only: true,
        estimated_bytes: None,
    };
    let q_diff = opt.execute(&[q_target], false, false).unwrap();
    let q_path = q_diff.items[0].quarantine_path.as_ref().unwrap().clone();
    assert!(std::path::Path::new(&q_path).exists());

    let purge_diff = opt.purge_quarantine_operation(&q_diff.operation_id, false).unwrap();
    assert_eq!(purge_diff.items[0].status, "success");
    assert!(!std::path::Path::new(&q_path).exists());
}
