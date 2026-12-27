#[test]
fn test_v3_agent_mcp_rule_crud_preview_and_scan_effect() {
    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());

    // 构造待清理的自定义日志目录
    let logs_dir = tmp.path().join("app_logs");
    fs::create_dir_all(&logs_dir).unwrap();
    fs::write(logs_dir.join("run1.log"), vec![b'L'; 16 * 1024]).unwrap();
    fs::write(logs_dir.join("run2.log"), vec![b'L'; 24 * 1024]).unwrap();
    fs::write(logs_dir.join("keep.txt"), b"do not touch").unwrap();

    // 1. list_cleanup_rules 初始仅内置规则
    let list_resp = handle_jsonrpc_line(
        &json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"list_cleanup_rules","arguments":{"category":"all"}}}).to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(list_resp["result"]["isError"], false);
    let list_body: serde_json::Value =
        serde_json::from_str(list_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(list_body["rules_file_exists"], false);
    assert!(list_body["counts"]["temp"].as_u64().unwrap() >= 5);

    // 2. preview_cleanup_rule 只读试扫，不得写入 rules.toml
    let prev_resp = handle_jsonrpc_line(
        &json!({
            "jsonrpc":"2.0","id":11,"method":"tools/call",
            "params":{
                "name":"preview_cleanup_rule",
                "arguments":{
                    "category":"custom",
                    "name":"App Build Logs",
                    "root_dir": logs_dir.display().to_string(),
                    "globs":["*.log"],
                    "min_age_hours":0,
                    "restore_cost":"L2",
                    "owner_agent":"codex"
                }
            }
        })
        .to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(prev_resp["result"]["isError"], false);
    let prev_body: serde_json::Value =
        serde_json::from_str(prev_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(prev_body["valid"], true);
    assert_eq!(prev_body["matched_items"], 2);
    assert!(prev_body["reclaimable_bytes"].as_u64().unwrap() >= 40 * 1024);
    assert!(!cfg.rules_path().exists(), "预览绝不能写入 rules.toml");

    // 3. add_cleanup_rule (dry_run=true) 同样不得落盘
    let dry_resp = handle_jsonrpc_line(
        &json!({
            "jsonrpc":"2.0","id":12,"method":"tools/call",
            "params":{
                "name":"add_cleanup_rule",
                "arguments":{
                    "category":"custom",
                    "id":"codex_app_logs",
                    "name":"App Build Logs",
                    "root_dir": logs_dir.display().to_string(),
                    "globs":["*.log"],
                    "min_age_hours":0,
                    "owner_agent":"codex",
                    "dry_run":true
                }
            }
        })
        .to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(dry_resp["result"]["isError"], false);
    let dry_body: serde_json::Value =
        serde_json::from_str(dry_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(dry_body["saved"], false);
    assert_eq!(dry_body["dry_run"], true);
    assert!(!cfg.rules_path().exists());

    // 4. 正式新增全部 7 类规则（由 codex / antigravity / opencode / claude_code 分别写入）
    let add_custom = handle_jsonrpc_line(
        &json!({
            "jsonrpc":"2.0","id":13,"method":"tools/call",
            "params":{
                "name":"add_cleanup_rule",
                "arguments":{
                    "category":"custom",
                    "id":"codex_app_logs",
                    "name":"App Build Logs",
                    "root_dir": logs_dir.display().to_string(),
                    "globs":["*.log"],
                    "min_age_hours":0,
                    "owner_agent":"codex"
                }
            }
        })
        .to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(add_custom["result"]["isError"], false);
    let add_custom_body: serde_json::Value =
        serde_json::from_str(add_custom["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(add_custom_body["saved"], true);
    assert_eq!(add_custom_body["action_taken"], "created");
    assert_eq!(add_custom_body["normalized_rule"]["restore_cost"], "L2");
    assert_eq!(add_custom_body["normalized_rule"]["created_by"], "codex");

    // 重复 ID 且 overwrite=false 必须拒绝
    let dup_err = handle_jsonrpc_line(
        &json!({
            "jsonrpc":"2.0","id":14,"method":"tools/call",
            "params":{
                "name":"add_cleanup_rule",
                "arguments":{
                    "category":"custom",
                    "id":"codex_app_logs",
                    "name":"Duplicate",
                    "root_dir": logs_dir.display().to_string(),
                    "globs":["*.log"],
                    "owner_agent":"codex"
                }
            }
        })
        .to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(dup_err["result"]["isError"], true);

    // 跨类别同 ID 即使 overwrite=true 也必须拒绝
    let cross_cat_err = handle_jsonrpc_line(
        &json!({
            "jsonrpc":"2.0","id":15,"method":"tools/call",
            "params":{
                "name":"add_cleanup_rule",
                "arguments":{
                    "category":"temp",
                    "id":"codex_app_logs",
                    "name":"Cross Cat Collision",
                    "globs":["demo-tmp-*"],
                    "overwrite":true,
                    "owner_agent":"antigravity"
                }
            }
        })
        .to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(cross_cat_err["result"]["isError"], true);

    // 同类别 overwrite=true 成功更新
    let upd_custom = handle_jsonrpc_line(
        &json!({
            "jsonrpc":"2.0","id":16,"method":"tools/call",
            "params":{
                "name":"add_cleanup_rule",
                "arguments":{
                    "category":"custom",
                    "id":"codex_app_logs",
                    "name":"App Build Logs v2",
                    "root_dir": logs_dir.display().to_string(),
                    "globs":["*.log"],
                    "min_age_hours":0,
                    "overwrite":true,
                    "owner_agent":"antigravity"
                }
            }
        })
        .to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(upd_custom["result"]["isError"], false);
    let upd_body: serde_json::Value =
        serde_json::from_str(upd_custom["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(upd_body["action_taken"], "updated");

    // 新增 temp / retain / workspace_artifact / sandbox_root / extra_workspace_root / protected_glob
    let sandbox_dir = tmp.path().join("my_sandboxes");
    let extra_ws_dir = tmp.path().join("my_workspace");
    fs::create_dir_all(&sandbox_dir).unwrap();
    fs::create_dir_all(&extra_ws_dir).unwrap();

    for (req_id, payload) in [
        (
            17,
            json!({
                "category":"temp",
                "id":"agy_temp_demo",
                "name":"Antigravity Temp Demo",
                "globs":["agy-smoke-*"],
                "min_age_hours":2,
                "restore_cost":"L0",
                "owner_agent":"antigravity"
            }),
        ),
        (
            18,
            json!({
                "category":"retain",
                "id":"oc_retain_builds",
                "name":"OpenCode Retain Builds",
                "target_rel_suffix":".my_tool/builds",
                "keep_latest_n":2,
                "min_age_hours":4,
                "restore_cost":"L0",
                "owner_agent":"opencode"
            }),
        ),
        (
            19,
            json!({
                "category":"workspace_artifact",
                "id":"oc_kondo_dist",
                "name":"Idle dist output",
                "kind":"kondo_build_dir",
                "rel_path":"dist-cache",
                "marker_files":["package.json"],
                "min_age_hours":336,
                "restore_cost":"L2",
                "owner_agent":"opencode"
            }),
        ),
        (
            20,
            json!({
                "category":"sandbox_root",
                "id":"cc_sandbox_root",
                "name":"My Sandbox Root",
                "path": sandbox_dir.display().to_string(),
                "bucket_depth":2,
                "owner_agent":"claude_code"
            }),
        ),
        (
            21,
            json!({
                "category":"extra_workspace_root",
                "path": extra_ws_dir.display().to_string(),
                "owner_agent":"codex"
            }),
        ),
        (
            22,
            json!({
                "category":"protected_glob",
                "pattern":"*MyPreciousWeights*",
                "owner_agent":"antigravity"
            }),
        ),
    ] {
        let resp = handle_jsonrpc_line(
            &json!({"jsonrpc":"2.0","id":req_id,"method":"tools/call","params":{"name":"add_cleanup_rule","arguments":payload}}).to_string(),
            &cfg,
        )
        .unwrap();
        assert_eq!(
            resp["result"]["isError"], false,
            "req_id={req_id} failed: {resp}"
        );
    }

    // 5. 验证持久化 rules.toml 真实生效于扫描与白名单保护
    let loaded = cfg.load_rules_strict().unwrap();
    assert!(loaded.custom_rules.iter().any(|r| r.id == "codex_app_logs"));
    assert!(loaded.temp_rules.iter().any(|r| r.id == "agy_temp_demo" && r.created_by.as_deref() == Some("antigravity")));
    assert!(loaded.retain_rules.iter().any(|r| r.id == "oc_retain_builds" && r.keep_latest_n == 2));
    assert!(loaded.workspace_artifact_rules.iter().any(|r| r.id == "oc_kondo_dist"));
    assert!(loaded.sandbox_roots.iter().any(|r| r.id == "cc_sandbox_root" && r.bucket_depth == 2));
    assert!(loaded.extra_workspace_roots.iter().any(|p| p == &extra_ws_dir.display().to_string()));
    assert!(loaded.protected_globs.iter().any(|g| g == "*MyPreciousWeights*"));

    let guard = SafetyGuard::for_testing(
        ProcessSnapshot::from_records(Vec::new()),
        DockerMountSnapshot::default(),
        &loaded.protected_globs,
        CrossRefIndex::default(),
    );
    let domain = PatternAndCachesDomain {
        temp_dir_override: Some(tmp.path().join("no_temp")),
        workspace_roots_override: Some(Vec::new()),
        include_package_caches: false,
    };
    let nodes = domain.scan(&cfg, &loaded, &DiscoveredEnvironment::default(), &guard);
    let custom_node = nodes
        .iter()
        .find(|n| n.provider_id == "codex_app_logs")
        .expect("Agent 添加的 custom 规则必须在扫描中立即命中");
    assert_eq!(custom_node.member_paths.len(), 2);
    assert_eq!(custom_node.effective_tier, RestoreCostTier::L2);

    // 验证新增的 protected_glob 生效为 L3 硬锁
    let protected_dir = tmp.path().join("MyPreciousWeights_v1");
    fs::create_dir_all(&protected_dir).unwrap();
    let (ev, _, _) = guard.inspect_path(&protected_dir, false, false);
    assert!(ev.iter().any(|e| e.kind == LockKind::ProtectedWhitelist && e.is_hard_blocker));

    // 6. 验证启停与删除（含内置规则默认禁止删除保护）
    let dis_resp = handle_jsonrpc_line(
        &json!({
            "jsonrpc":"2.0","id":23,"method":"tools/call",
            "params":{"name":"set_cleanup_rule_enabled","arguments":{"id":"codex_app_logs","enabled":false,"owner_agent":"opencode"}}
        })
        .to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(dis_resp["result"]["isError"], false);
    assert!(!cfg
        .load_rules_strict()
        .unwrap()
        .custom_rules
        .iter()
        .find(|r| r.id == "codex_app_logs")
        .unwrap()
        .enabled);

    let rm_builtin_blocked = handle_jsonrpc_line(
        &json!({
            "jsonrpc":"2.0","id":24,"method":"tools/call",
            "params":{"name":"remove_cleanup_rule","arguments":{"id":"temp_flutter_tools","owner_agent":"codex"}}
        })
        .to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(
        rm_builtin_blocked["result"]["isError"], true,
        "内置规则默认必须禁止直接删除"
    );

    let rm_agent = handle_jsonrpc_line(
        &json!({
            "jsonrpc":"2.0","id":25,"method":"tools/call",
            "params":{"name":"remove_cleanup_rule","arguments":{"id":"codex_app_logs","owner_agent":"codex"}}
        })
        .to_string(),
        &cfg,
    )
    .unwrap();
    assert_eq!(rm_agent["result"]["isError"], false);
    assert!(!cfg
        .load_rules_strict()
        .unwrap()
        .custom_rules
        .iter()
        .any(|r| r.id == "codex_app_logs"));

    // 7. 审计库必须记录了所有规则变更操作
    let audit = AuditStore::new(cfg.history_db_path());
    let reports = audit.list_diff_reports(50);
    assert!(reports.iter().any(|r| r.source == "mcp" && r.trigger_reason == "agent_upsert_rule"));
    assert!(reports.iter().any(|r| r.source == "mcp" && r.trigger_reason == "agent_toggle_rule"));
    assert!(reports.iter().any(|r| r.source == "mcp" && r.trigger_reason == "agent_remove_rule"));
}

#[test]
fn test_v3_agent_rule_safety_guardrails_and_corrupt_toml_protection() {
    use diskwarden::foundation::rule_manager::{upsert_rule, RuleUpsertInput};

    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());

    // 1. 禁止对系统目录、盘符根目录与敏感用户根目录添加清理规则
    for bad_dir in [
        r"C:\",
        r"C:\Windows",
        r"C:\Windows\System32",
        r"C:\Program Files",
    ] {
        let res = upsert_rule(
            &cfg,
            &RuleUpsertInput {
                category: "custom".into(),
                name: Some("Bad System Rule".into()),
                root_dir: Some(bad_dir.into()),
                globs: vec!["*.tmp".into()],
                owner_agent: Some("codex".into()),
                ..Default::default()
            },
            "mcp",
            false,
        );
        assert!(res.is_err(), "系统目录 {bad_dir} 必须被拒止");
    }

    // 2. 含 .diskwardenkeep 的受保护目录必须拒止
    let kept_dir = tmp.path().join("kept_assets");
    fs::create_dir_all(&kept_dir).unwrap();
    fs::write(kept_dir.join(KEEP_MARKER_FILE), "keep").unwrap();
    assert!(
        upsert_rule(
            &cfg,
            &RuleUpsertInput {
                category: "custom".into(),
                name: Some("Touch Kept".into()),
                root_dir: Some(kept_dir.display().to_string()),
                globs: vec!["*.log".into()],
                ..Default::default()
            },
            "mcp",
            false,
        )
        .is_err()
    );

    // 3. %TEMP% 禁止全通配符 `*` / `*.*`
    let safe_dir = tmp.path().join("ok_dir");
    fs::create_dir_all(&safe_dir).unwrap();
    assert!(
        upsert_rule(
            &cfg,
            &RuleUpsertInput {
                category: "temp".into(),
                name: Some("Wildcard Temp".into()),
                globs: vec!["*".into()],
                ..Default::default()
            },
            "mcp",
            false,
        )
        .is_err()
    );

    // 4. L0 规则必须有冷却期 (>=1h) 且禁止无 keep_latest_n 的裸 `*`
    assert!(
        upsert_rule(
            &cfg,
            &RuleUpsertInput {
                category: "custom".into(),
                name: Some("Zero Age L0".into()),
                root_dir: Some(safe_dir.display().to_string()),
                globs: vec!["*.log".into()],
                min_age_hours: Some(0),
                restore_cost: Some("L0".into()),
                ..Default::default()
            },
            "mcp",
            false,
        )
        .is_err()
    );
    assert!(
        upsert_rule(
            &cfg,
            &RuleUpsertInput {
                category: "custom".into(),
                name: Some("Wildcard L0".into()),
                root_dir: Some(safe_dir.display().to_string()),
                globs: vec!["*".into()],
                min_age_hours: Some(24),
                restore_cost: Some("L0".into()),
                ..Default::default()
            },
            "mcp",
            false,
        )
        .is_err()
    );

    // 5. kondo_build_dir 禁止设为 L0 且必须提供 marker_files
    assert!(
        upsert_rule(
            &cfg,
            &RuleUpsertInput {
                category: "workspace_artifact".into(),
                name: Some("Bad Kondo L0".into()),
                kind: Some("kondo_build_dir".into()),
                rel_path: Some("build".into()),
                marker_files: vec!["Cargo.toml".into()],
                restore_cost: Some("L0".into()),
                ..Default::default()
            },
            "mcp",
            false,
        )
        .is_err()
    );
    assert!(
        upsert_rule(
            &cfg,
            &RuleUpsertInput {
                category: "workspace_artifact".into(),
                name: Some("Kondo No Markers".into()),
                kind: Some("kondo_build_dir".into()),
                rel_path: Some("build".into()),
                restore_cost: Some("L2".into()),
                ..Default::default()
            },
            "mcp",
            false,
        )
        .is_err()
    );

    // 6. keep_latest_n=0 与 `..` 路径穿越必须拒止
    assert!(
        upsert_rule(
            &cfg,
            &RuleUpsertInput {
                category: "retain".into(),
                name: Some("Zero Keep".into()),
                target_rel_suffix: Some(".cache/builds".into()),
                keep_latest_n: Some(0),
                ..Default::default()
            },
            "mcp",
            false,
        )
        .is_err()
    );
    assert!(
        upsert_rule(
            &cfg,
            &RuleUpsertInput {
                category: "retain".into(),
                name: Some("Traversal".into()),
                target_rel_suffix: Some("../escape".into()),
                keep_latest_n: Some(1),
                ..Default::default()
            },
            "mcp",
            false,
        )
        .is_err()
    );

    // 7. sandbox_root 盘符根风控：C:\ 禁，H:\ 无具体 glob 禁，H:\ 带具体 entry_glob 允
    assert!(
        upsert_rule(
            &cfg,
            &RuleUpsertInput {
                category: "sandbox_root".into(),
                name: Some("Bad C Root".into()),
                path: Some(r"C:\".into()),
                entry_glob: Some("exp-*".into()),
                ..Default::default()
            },
            "mcp",
            false,
        )
        .is_err()
    );
    assert!(
        upsert_rule(
            &cfg,
            &RuleUpsertInput {
                category: "sandbox_root".into(),
                name: Some("H Root No Glob".into()),
                path: Some(r"H:\".into()),
                ..Default::default()
            },
            "mcp",
            false,
        )
        .is_err()
    );
    assert!(
        upsert_rule(
            &cfg,
            &RuleUpsertInput {
                category: "sandbox_root".into(),
                id: Some("h_exp_glob".into()),
                name: Some("H Exp Glob".into()),
                path: Some(r"H:\".into()),
                entry_glob: Some("exp-*".into()),
                owner_agent: Some("opencode".into()),
                ..Default::default()
            },
            "mcp",
            false,
        )
        .is_ok()
    );

    // 8. 损坏的 rules.toml 必须报错而非静默覆盖
    fs::write(cfg.rules_path(), "[[temp_rules]\nbroken = [unclosed").unwrap();
    let corrupt_err = upsert_rule(
        &cfg,
        &RuleUpsertInput {
            category: "protected_glob".into(),
            pattern: Some("*KeepSafe*".into()),
            ..Default::default()
        },
        "mcp",
        false,
    );
    assert!(corrupt_err.is_err(), "损坏的 rules.toml 绝不能被静默覆盖");
    assert!(fs::read_to_string(cfg.rules_path())
        .unwrap()
        .contains("broken = [unclosed"));
}

#[test]
fn test_v3_cli_rules_add_preview_toggle_remove_and_json_spec() {
    use clap::Parser;
    use diskwarden::cli::{run_cli, Cli};

    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("cli_data");
    let target_dir = tmp.path().join("cli_logs");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&target_dir).unwrap();
    fs::write(target_dir.join("a.tmp"), vec![b'A'; 4096]).unwrap();

    let dd = data_dir.to_string_lossy().into_owned();
    let td = target_dir.to_string_lossy().into_owned();

    // 1. CLI 参数化添加 custom 规则
    let cli_add = Cli::try_parse_from([
        "diskwarden",
        "--data-dir",
        &dd,
        "rules",
        "add",
        "--category",
        "custom",
        "--id",
        "cli_tmp_rule",
        "--name",
        "CLI Temp Rule",
        "--root-dir",
        &td,
        "--glob",
        "*.tmp",
        "--min-age-hours",
        "0",
        "--tier",
        "L2",
        "--agent",
        "codex",
        "--json",
    ])
    .unwrap();
    assert_eq!(run_cli(cli_add), 0);

    // 2. CLI --json-spec 添加 temp 规则（如 OpenCode 直接传 JSON）
    let spec_json = json!({
        "category": "temp",
        "id": "oc_cli_temp",
        "name": "OpenCode Temp Junk",
        "globs": ["oc-smoke-*"],
        "min_age_hours": 4,
        "restore_cost": "L0",
        "owner_agent": "opencode"
    })
    .to_string();
    let cli_json = Cli::try_parse_from([
        "diskwarden",
        "--data-dir",
        &dd,
        "rules",
        "add",
        "--json-spec",
        &spec_json,
        "--json",
    ])
    .unwrap();
    assert_eq!(run_cli(cli_json), 0);

    // 3. CLI preview / disable / enable / remove
    let cli_prev = Cli::try_parse_from([
        "diskwarden",
        "--data-dir",
        &dd,
        "rules",
        "preview",
        "--category",
        "custom",
        "--name",
        "Preview Only",
        "--root-dir",
        &td,
        "--glob",
        "*.tmp",
        "--min-age-hours",
        "0",
        "--json",
    ])
    .unwrap();
    assert_eq!(run_cli(cli_prev), 0);

    let cli_dis = Cli::try_parse_from([
        "diskwarden",
        "--data-dir",
        &dd,
        "rules",
        "disable",
        "cli_tmp_rule",
        "--agent",
        "antigravity",
        "--json",
    ])
    .unwrap();
    assert_eq!(run_cli(cli_dis), 0);

    let cfg = DiskWardenConfig::with_data_dir(data_dir.clone());
    let rules = cfg.load_rules_strict().unwrap();
    assert!(!rules
        .custom_rules
        .iter()
        .find(|r| r.id == "cli_tmp_rule")
        .unwrap()
        .enabled);
    assert!(rules
        .temp_rules
        .iter()
        .any(|r| r.id == "oc_cli_temp" && r.created_by.as_deref() == Some("opencode")));

    let cli_rm = Cli::try_parse_from([
        "diskwarden",
        "--data-dir",
        &dd,
        "rules",
        "remove",
        "cli_tmp_rule",
        "--agent",
        "codex",
        "--json",
    ])
    .unwrap();
    assert_eq!(run_cli(cli_rm), 0);
    assert!(!cfg
        .load_rules_strict()
        .unwrap()
        .custom_rules
        .iter()
        .any(|r| r.id == "cli_tmp_rule"));
}

#[test]
fn test_v3_multi_agent_skill_and_mcp_exporter_codex_antigravity_opencode() {
    use diskwarden::agent_bridge::skill_exporter::{
        install_skills_for_home, list_skill_targets_for_home, render_codex_mcp_toml_snippet,
        render_opencode_mcp_snippet,
    };

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("mock_home");
    fs::create_dir_all(home.join(".codex")).unwrap();
    fs::create_dir_all(home.join(".gemini").join("config")).unwrap();
    fs::create_dir_all(home.join(".config").join("opencode")).unwrap();
    fs::create_dir_all(home.join(".cursor")).unwrap();
    fs::create_dir_all(home.join(".workbuddy")).unwrap();

    // 预置现有配置，验证非破坏性合并
    fs::write(home.join(".codex").join("config.toml"), "model = \"gpt-5\"\n").unwrap();
    fs::write(
        home.join(".gemini").join("config").join("mcp_config.json"),
        r#"{"mcpServers":{"other":{"command":"other-mcp"}}}"#,
    )
    .unwrap();
    fs::write(
        home.join(".config").join("opencode").join("opencode.json"),
        r#"// existing opencode config
{"$schema":"https://opencode.ai/config.json","model":"demo","mcp":{"existing":{"type":"local","command":["echo","hi"]}}}"#,
    )
    .unwrap();

    let exe = Path::new(r"E:\tools\diskwarden.exe");
    let outcomes = install_skills_for_home(&home, None, true, Some(exe));
    assert_eq!(outcomes.len(), 6, "应覆盖 Codex / Antigravity / OpenCode / Claude Code / Cursor / WorkBuddy 6 大客户端");
    assert!(outcomes.iter().all(|o| o.skill_written && o.mcp_updated));

    // 验证 OpenCode 配置符合 @opencode-ai/sdk McpLocalConfig 规范且保留原有字段
    let oc_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(home.join(".config").join("opencode").join("opencode.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(oc_json["model"], "demo");
    assert!(oc_json["mcp"]["existing"].is_object());
    assert_eq!(oc_json["mcp"]["diskwarden"]["type"], "local");
    assert_eq!(oc_json["mcp"]["diskwarden"]["command"][0], r"E:\tools\diskwarden.exe");
    assert_eq!(oc_json["mcp"]["diskwarden"]["command"][1], "mcp");
    assert_eq!(oc_json["mcp"]["diskwarden"]["enabled"], true);

    // 验证 Antigravity 配置非破坏性写入 ~/.gemini/config/mcp_config.json
    let agy_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(home.join(".gemini").join("config").join("mcp_config.json")).unwrap(),
    )
    .unwrap();
    assert!(agy_json["mcpServers"]["other"].is_object());
    assert_eq!(agy_json["mcpServers"]["diskwarden"]["args"][0], "mcp");

    // 验证 Codex config.toml 保留原有 model 并追加 [mcp_servers.diskwarden]
    let codex_toml = fs::read_to_string(home.join(".codex").join("config.toml")).unwrap();
    assert!(codex_toml.contains("model = \"gpt-5\""));
    assert!(codex_toml.contains("[mcp_servers.diskwarden]"));

    // 验证所有客户端状态均识别为 Skill 已装 + MCP 已连
    let targets = list_skill_targets_for_home(&home);
    assert_eq!(targets.len(), 6);
    for t in &targets {
        assert!(t.installed, "{} SKILL.md 应已安装", t.display_name);
        assert!(t.mcp_configured, "{} MCP 应已识别为已配置", t.display_name);
        let md = fs::read_to_string(&t.skill_file).unwrap();
        assert!(md.contains("add_cleanup_rule"));
        assert!(md.contains("preview_cleanup_rule"));
        assert!(md.contains("rules add"));
    }

    assert!(render_opencode_mcp_snippet(exe).contains("\"type\": \"local\""));
    assert!(render_codex_mcp_toml_snippet(exe).contains("[mcp_servers.diskwarden]"));
}

#[test]
fn test_v3_gui_hot_reloads_agent_added_rules_and_renders_agent_badge() {
    use diskwarden::foundation::types::FullGovernanceReport;
    use eframe::egui::{self, RawInput, Rect, Vec2};

    let tmp = TempDir::new().unwrap();
    let ctx = egui::Context::default();
    let mut app = make_headless_test_app(&ctx, tmp.path(), FullGovernanceReport::default());
    app.skill_targets = diskwarden::agent_bridge::skill_exporter::list_skill_targets_for_home(
        &tmp.path().join("empty_home"),
    );

    // 模拟外部 AI Agent (opencode) 通过 MCP 新增一条规则
    let custom_dir = tmp.path().join("agent_watch_dir");
    fs::create_dir_all(&custom_dir).unwrap();
    let add_resp = handle_jsonrpc_line(
        &json!({
            "jsonrpc":"2.0","id":101,"method":"tools/call",
            "params":{
                "name":"add_cleanup_rule",
                "arguments":{
                    "category":"custom",
                    "id":"opencode_custom_rule",
                    "name":"OpenCode Artifact Logs",
                    "root_dir": custom_dir.display().to_string(),
                    "globs":["*.log"],
                    "owner_agent":"opencode"
                }
            }
        })
        .to_string(),
        &app.config,
    )
    .unwrap();
    assert_eq!(add_resp["result"]["isError"], false);

    // 1. GUI 未编辑时自动热同步 rules.toml
    app.check_external_rules_sync(true);
    assert!(app
        .rules_cfg
        .custom_rules
        .iter()
        .any(|r| r.id == "opencode_custom_rule" && r.created_by.as_deref() == Some("opencode")));
    assert!(app
        .status_toast
        .as_ref()
        .map(|t| t.message.contains("rules.toml"))
        .unwrap_or(false));

    // 2. 渲染守护与规则页：应出现 OpenCode 卡片与 `AI: opencode` 来源徽章（放宽高度以展示完整 ScrollArea 内容）
    let mut raw = RawInput::default();
    raw.screen_rect = Some(Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(1280.0, 2400.0)));
    let out = ctx.run(raw, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            app.render_guardian_rules_tab(ui, ctx);
        });
    });
    let mut texts = Vec::new();
    for cs in &out.shapes {
        fn visit(shape: &egui::epaint::Shape, out: &mut Vec<String>) {
            match shape {
                egui::epaint::Shape::Text(ts) => out.push(ts.galley.text().to_string()),
                egui::epaint::Shape::Vec(v) => {
                    for s in v {
                        visit(s, out);
                    }
                }
                _ => {}
            }
        }
        visit(&cs.shape, &mut texts);
    }
    assert!(texts.iter().any(|t| t == "OpenCode"), "AI 协同卡片应包含 OpenCode");
    assert!(texts.iter().any(|t| t == "AI: opencode"), "规则中心应展示 AI 来源徽章");

    // 3. GUI 有未保存改动时，外部更新仅标 pending 不覆盖未保存改动
    app.rules_dirty = true;
    thread::sleep(StdDuration::from_millis(30));
    let _ = handle_jsonrpc_line(
        &json!({
            "jsonrpc":"2.0","id":102,"method":"tools/call",
            "params":{
                "name":"add_cleanup_rule",
                "arguments":{
                    "category":"protected_glob",
                    "pattern":"*DirtyTestProtect*",
                    "owner_agent":"codex"
                }
            }
        })
        .to_string(),
        &app.config,
    )
    .unwrap();
    app.check_external_rules_sync(true);
    assert!(
        app.rules_external_change_pending,
        "有未保存修改时应提示外部变更而非静默覆盖"
    );
    app.reload_rules_from_disk(false, None);
    assert!(!app.rules_external_change_pending);
    assert!(app
        .rules_cfg
        .protected_globs
        .iter()
        .any(|g| g == "*DirtyTestProtect*"));
}

#[test]
fn v6_rules_upgrade_bad_reload_keeps_custom_protection_and_reports_error() {
    let tmp = TempDir::new().unwrap();
    let mut app = make_headless_test_app(&eframe::egui::Context::default(), tmp.path(), Default::default());
    app.rules_cfg.protected_globs = vec!["*custom-keep*".into()];
    app.config.save_rules(&app.rules_cfg).unwrap();
    fs::write(app.config.rules_path(), "[broken").unwrap();
    app.reload_rules_from_disk(true, Some("加载成功".into()));
    assert_eq!(app.rules_cfg.protected_globs, ["*custom-keep*"]);
    assert!(app.rules_external_change_pending);
    let msg = &app.status_toast.as_ref().unwrap().message;
    assert!(msg.contains("修复") && !msg.contains("成功"), "{msg}");
    assert_eq!(fs::read(app.config.rules_path()).unwrap(), b"[broken");
}

#[cfg(windows)]
#[test]
fn v6_guardian_atomic_replace_failure_preserves_last_good_version() {
    use std::os::windows::fs::OpenOptionsExt;
    let tmp = TempDir::new().unwrap();
    let cfg = test_config(tmp.path());
    cfg.save_guardian_config(&GuardianConfig::default()).unwrap();
    let path = cfg.guardian_config_path();
    let old = fs::read(&path).unwrap();
    let _locked = fs::OpenOptions::new().read(true).share_mode(1).open(&path).unwrap();
    let draft = GuardianConfig { auto_purge_l0:true, ..Default::default() };
    assert!(cfg.save_guardian_config(&draft).is_err());
    assert_eq!(fs::read(&path).unwrap(), old);
    assert!(!cfg.load_guardian_config_strict().unwrap().auto_purge_l0);
    assert!(fs::read_dir(&cfg.data_dir).unwrap().all(|f| !f.unwrap().file_name().to_string_lossy().ends_with(".tmp")));
}
