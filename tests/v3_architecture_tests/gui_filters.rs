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
