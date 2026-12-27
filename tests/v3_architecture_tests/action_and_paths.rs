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
