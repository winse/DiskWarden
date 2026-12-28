#[test]
fn test_v3_hover_reveal_combo_popup_persistence_and_sidebar_geometry() {
    use diskwarden::gui::theme_icons::{
        paint_sidebar_toggle_icon, setup_theme, sleek_tristate_checkbox, TriCheckState,
    };
    use diskwarden::gui::{SIDEBAR_COLLAPSED_WIDTH, SIDEBAR_EXPANDED_WIDTH};
    use eframe::egui::{self, Pos2, RawInput, Rect, Vec2};

    assert!(SIDEBAR_EXPANDED_WIDTH > SIDEBAR_COLLAPSED_WIDTH);
    assert!(SIDEBAR_COLLAPSED_WIDTH >= 52.0 && SIDEBAR_COLLAPSED_WIDTH <= 72.0);

    let ctx = egui::Context::default();
    setup_theme(&ctx);

    let mut chosen = GovernanceAction::SameVolumeTrash;
    let mut row_rect = Rect::NOTHING;
    let mut combo_rect = Rect::NOTHING;
    let mut popup_option_rect = Rect::NOTHING;
    let mut controls_shown = false;
    let mut combo_reported_open = false;

    let run_frame = |ctx: &egui::Context,
                     time: f64,
                     pointer_pos: Option<Pos2>,
                     click: Option<bool>,
                     chosen: &mut GovernanceAction,
                     row_rect: &mut Rect,
                     combo_rect: &mut Rect,
                     popup_option_rect: &mut Rect,
                     controls_shown: &mut bool,
                     combo_reported_open: &mut bool| {
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
            time: Some(time),
            ..Default::default()
        };
        if let Some(p) = pointer_pos {
            input.events.push(egui::Event::PointerMoved(p));
            if let Some(pressed) = click {
                input.events.push(egui::Event::PointerButton {
                    pos: p,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                });
            }
        }
        let _ = ctx.run(input, |ctx| {
            egui::SidePanel::left("test_nav")
                .exact_width(SIDEBAR_COLLAPSED_WIDTH)
                .show(ctx, |ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(28.0), egui::Sense::hover());
                    paint_sidebar_toggle_icon(ui.painter(), r, true, egui::Color32::WHITE);
                    let _ = sleek_tristate_checkbox(ui, TriCheckState::Indeterminate);
                });
            egui::CentralPanel::default().show(ctx, |ui| {
                let est = Rect::from_min_size(ui.cursor().min, Vec2::new(ui.available_width(), 44.0));
                let row_hovered = ui.rect_contains_pointer(est.intersect(ui.clip_rect()));
                let r = egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(8, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label("dl11\\w1339");
                            let (cell_rect, _) =
                                ui.allocate_exact_size(Vec2::new(230.0, 32.0), egui::Sense::hover());
                            let mut child = ui.new_child(egui::UiBuilder::new().max_rect(cell_rect));
                            let combo_id =
                                child.make_persistent_id(egui::Id::new(("act_sel", "row_1")));
                            let combo_open = egui::ComboBox::is_open(ctx, combo_id);
                            let show = row_hovered || combo_open;
                            *controls_shown = show;
                            *combo_reported_open = combo_open;
                            if show {
                                let resp = egui::ComboBox::from_id_salt(("act_sel", "row_1"))
                                    .width(170.0)
                                    .selected_text(chosen.label())
                                    .show_ui(&mut child, |ui| {
                                        let _ = ui.selectable_value(
                                            chosen,
                                            GovernanceAction::SameVolumeTrash,
                                            GovernanceAction::SameVolumeTrash.label(),
                                        );
                                        let opt_resp = ui.selectable_value(
                                            chosen,
                                            GovernanceAction::FastPurge,
                                            GovernanceAction::FastPurge.label(),
                                        );
                                        *popup_option_rect = opt_resp.rect;
                                    });
                                *combo_rect = resp.response.rect;
                                *combo_reported_open = egui::ComboBox::is_open(ctx, combo_id);
                            } else {
                                child.label(chosen.label());
                            }
                        });
                    });
                *row_rect = r.response.rect;
            });
        });
    };

    // 1. 指针不在行内：静默模式，不显示操作控件
    run_frame(
        &ctx,
        0.0,
        Some(Pos2::new(10.0, 700.0)),
        None,
        &mut chosen,
        &mut row_rect,
        &mut combo_rect,
        &mut popup_option_rect,
        &mut controls_shown,
        &mut combo_reported_open,
    );
    assert!(!controls_shown, "非悬停状态不应显示治理下拉框与步骤按钮");

    // 2. 鼠标移入该行：显示交互控件
    run_frame(
        &ctx,
        0.1,
        Some(row_rect.center()),
        None,
        &mut chosen,
        &mut row_rect,
        &mut combo_rect,
        &mut popup_option_rect,
        &mut controls_shown,
        &mut combo_reported_open,
    );
    assert!(controls_shown, "悬停行时应立即显示策略下拉框");
    assert!(combo_rect.is_positive());

    // 3. 点击 ComboBox 打开下拉菜单
    run_frame(
        &ctx,
        0.2,
        Some(combo_rect.center()),
        Some(true),
        &mut chosen,
        &mut row_rect,
        &mut combo_rect,
        &mut popup_option_rect,
        &mut controls_shown,
        &mut combo_reported_open,
    );
    run_frame(
        &ctx,
        0.25,
        Some(combo_rect.center()),
        Some(false),
        &mut chosen,
        &mut row_rect,
        &mut combo_rect,
        &mut popup_option_rect,
        &mut controls_shown,
        &mut combo_reported_open,
    );
    assert!(combo_reported_open, "点击后 ComboBox::is_open 必须精准识别为打开状态");

    // 4. 渲染弹出选项并把鼠标移出原行、落到弹出菜单的「极速直删」选项上
    run_frame(
        &ctx,
        0.3,
        Some(combo_rect.center()),
        None,
        &mut chosen,
        &mut row_rect,
        &mut combo_rect,
        &mut popup_option_rect,
        &mut controls_shown,
        &mut combo_reported_open,
    );
    assert!(popup_option_rect.is_positive(), "下拉弹出选项应完成布局");
    assert!(
        !row_rect.contains(popup_option_rect.center()),
        "测试场景应确保弹出选项位于原行之外，以验证不因移出原行而闪退"
    );

    // 指针移到原行外的弹出选项并点击选择 FastPurge
    run_frame(
        &ctx,
        0.35,
        Some(popup_option_rect.center()),
        None,
        &mut chosen,
        &mut row_rect,
        &mut combo_rect,
        &mut popup_option_rect,
        &mut controls_shown,
        &mut combo_reported_open,
    );
    assert!(controls_shown, "指针移入行外下拉菜单时控件必须保持显示不消失");
    run_frame(
        &ctx,
        0.4,
        Some(popup_option_rect.center()),
        Some(true),
        &mut chosen,
        &mut row_rect,
        &mut combo_rect,
        &mut popup_option_rect,
        &mut controls_shown,
        &mut combo_reported_open,
    );
    run_frame(
        &ctx,
        0.45,
        Some(popup_option_rect.center()),
        Some(false),
        &mut chosen,
        &mut row_rect,
        &mut combo_rect,
        &mut popup_option_rect,
        &mut controls_shown,
        &mut combo_reported_open,
    );
    assert_eq!(
        chosen,
        GovernanceAction::FastPurge,
        "点击行外下拉菜单选项后必须成功更新策略"
    );
}

#[test]
fn test_v3_drive_scoped_five_ring_and_tier_stats_sync() {
    use diskwarden::foundation::types::{FullGovernanceReport, LockEvidence, RingSummary};
    use diskwarden::gui::tab_rings::summarize_report_for_drive;

    let gb = 1024u64 * 1024 * 1024;
    let mb = 1024u64 * 1024;

    let mk = |id: &str,
              ring: RingKind,
              path: &str,
              disk: u64,
              reclaim: u64,
              tier: RestoreCostTier|
     -> GovernanceNode {
        GovernanceNode {
            id: id.into(),
            ring,
            provider_id: "test".into(),
            name: id.into(),
            path: path.into(),
            logical_bytes: disk,
            disk_bytes: disk,
            reclaimable_bytes: reclaim,
            cluster_waste_bytes: 0,
            file_count: 1,
            ntfs_compressed: false,
            deep_latest_mtime: 0.0,
            thermal: ThermalTier::Cold,
            initial_tier: tier,
            effective_tier: tier,
            recommended_action: GovernanceAction::SameVolumeTrash,
            available_actions: vec![GovernanceAction::SameVolumeTrash, GovernanceAction::FastPurge],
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

    // R1: Cursor 主目录在 C: (40 GB, 总可回收 6 GB)，其中 1 GB L0 与 3 GB L2 在 C:，另有 2 GB L2 跨盘迁移到 D:
    let mut cursor = mk(
        "r1_cursor",
        RingKind::AgentState,
        r"C:\Users\P16\AppData\Roaming\Cursor",
        40 * gb,
        6 * gb,
        RestoreCostTier::L3,
    );
    cursor.children = vec![
        mk(
            "r1_cursor_logs",
            RingKind::AgentState,
            r"C:\Users\P16\AppData\Roaming\Cursor\logs",
            gb,
            gb,
            RestoreCostTier::L0,
        ),
        mk(
            "r1_cursor_ws",
            RingKind::AgentState,
            r"C:\Users\P16\AppData\Roaming\Cursor\User\workspaceStorage",
            3 * gb,
            3 * gb,
            RestoreCostTier::L2,
        ),
        mk(
            "r1_cursor_d_cache",
            RingKind::AgentState,
            r"D:\DiskWarden-Storage\Cursor_Cache",
            2 * gb,
            2 * gb,
            RestoreCostTier::L2,
        ),
    ];

    // R2: H: 盘两个沙盒（1 个 L2 可回收 5 GB，1 个 L3 活锁保护 10 GB）
    let h_sandbox = mk(
        "r2_h_old",
        RingKind::AgentSprawl,
        r"H:\run\dl11\w1339",
        20 * gb,
        5 * gb,
        RestoreCostTier::L2,
    );
    let mut h_locked = mk(
        "r2_h_hot",
        RingKind::AgentSprawl,
        r"H:\run\active",
        10 * gb,
        0,
        RestoreCostTier::L3,
    );
    h_locked.lock_evidence.push(LockEvidence {
        kind: LockKind::ProcessCmdline,
        is_hard_blocker: true,
        summary: "PID 999 正在使用".into(),
        detail: String::new(),
        pid: Some(999),
        parent_pid: None,
        process_name: Some("python.exe".into()),
        command_line: None,
        is_orphan_reapable: false,
        container_name: None,
        container_running: false,
        ref_file: None,
        ref_line: None,
        ref_snippet: None,
    });

    // R3: C: 盘 L0 缓存 500 MB + E: 盘 L2 构建产物 8 GB
    let c_temp = mk(
        "r3_c_temp",
        RingKind::PatternAndCaches,
        r"C:\Users\P16\AppData\Local\Temp\flutter_tools.1",
        500 * mb,
        500 * mb,
        RestoreCostTier::L0,
    );
    let e_target = mk(
        "r3_e_target",
        RingKind::PatternAndCaches,
        r"E:\work\proj\target",
        8 * gb,
        8 * gb,
        RestoreCostTier::L2,
    );

    // R4: 跨盘重复权重（主副本在 C:，副本在 E:）
    let mut cross_dup = mk(
        "r4_dup",
        RingKind::ModelHub,
        r"C:\models\qwen.gguf",
        4 * gb,
        2 * gb,
        RestoreCostTier::L2,
    );
    cross_dup.member_paths = vec![r"E:\models\qwen.gguf".into()];

    // R5: Docker 虚拟节点通过 docker_vhdx_path 归属 G: + G: 盘 VHDX 文件
    let mut docker_img = mk(
        "r5_docker_img",
        RingKind::ContainerVhdx,
        "docker://Images",
        80 * gb,
        40 * gb,
        RestoreCostTier::L2,
    );
    docker_img.metadata.insert(
        "docker_vhdx_path".into(),
        r"G:\Docker\DockerDesktopWSL\disk\docker_data.vhdx".into(),
    );
    let g_vhdx = mk(
        "r5_vhdx",
        RingKind::ContainerVhdx,
        r"G:\Docker\DockerDesktopWSL\disk\docker_data.vhdx",
        100 * gb,
        10 * gb,
        RestoreCostTier::L2,
    );

    let report = FullGovernanceReport {
        ring_summaries: vec![
            RingSummary {
                ring: RingKind::AgentState.code().into(),
                label: RingKind::AgentState.label().into(),
                node_count: 1,
                total_disk_bytes: 40 * gb,
                total_reclaimable_bytes: 6 * gb,
                l0_bytes: gb,
                l2_bytes: 5 * gb,
                l3_bytes: 34 * gb,
                locked_count: 0,
            },
            RingSummary {
                ring: RingKind::AgentSprawl.code().into(),
                label: RingKind::AgentSprawl.label().into(),
                node_count: 2,
                total_disk_bytes: 30 * gb,
                total_reclaimable_bytes: 5 * gb,
                l0_bytes: 0,
                l2_bytes: 5 * gb,
                l3_bytes: 10 * gb,
                locked_count: 1,
            },
            RingSummary {
                ring: RingKind::PatternAndCaches.code().into(),
                label: RingKind::PatternAndCaches.label().into(),
                node_count: 2,
                total_disk_bytes: 8 * gb + 500 * mb,
                total_reclaimable_bytes: 8 * gb + 500 * mb,
                l0_bytes: 500 * mb,
                l2_bytes: 8 * gb,
                l3_bytes: 0,
                locked_count: 0,
            },
            RingSummary {
                ring: RingKind::ModelHub.code().into(),
                label: RingKind::ModelHub.label().into(),
                node_count: 1,
                total_disk_bytes: 4 * gb,
                total_reclaimable_bytes: 2 * gb,
                l0_bytes: 0,
                l2_bytes: 2 * gb,
                l3_bytes: 2 * gb,
                locked_count: 0,
            },
            RingSummary {
                ring: RingKind::ContainerVhdx.code().into(),
                label: RingKind::ContainerVhdx.label().into(),
                node_count: 2,
                total_disk_bytes: 100 * gb,
                total_reclaimable_bytes: 50 * gb,
                l0_bytes: 0,
                l2_bytes: 50 * gb,
                l3_bytes: 0,
                locked_count: 0,
            },
        ],
        total_disk_bytes: 182 * gb + 500 * mb,
        total_reclaimable_bytes: 71 * gb + 500 * mb,
        total_l0_reclaimable_bytes: gb + 500 * mb,
        total_l2_reclaimable_bytes: 70 * gb,
        total_l3_protected_bytes: 46 * gb,
        nodes: vec![
            cursor, h_sandbox, h_locked, c_temp, e_target, cross_dup, docker_img, g_vhdx,
        ],
        ..Default::default()
    };

    // 1. 未选磁盘时与全景报告完全一致
    let mut recomputed = report.clone();
    diskwarden::domains::recompute_report_summaries(&mut recomputed);
    assert_eq!(recomputed.total_disk_bytes, report.total_disk_bytes);
    assert_eq!(recomputed.total_reclaimable_bytes, report.total_reclaimable_bytes);
    assert_eq!(recomputed.total_l3_protected_bytes, report.total_l3_protected_bytes);
    let all = summarize_report_for_drive(&report, None);
    assert_eq!(all.total_disk_bytes, report.total_disk_bytes);
    assert_eq!(all.total_reclaimable_bytes, report.total_reclaimable_bytes);
    assert_eq!(all.total_l0_reclaimable_bytes, gb + 500 * mb);
    assert_eq!(all.total_l2_reclaimable_bytes, 70 * gb);
    assert_eq!(all.locked_count, 1);

    // 2. 选择 C: 盘：仅统计 C: 的五环与清理数据（剔除 D: 子节点、H: 沙盒、E: 产物、G: 容器）
    // 主库 40 GiB 中 2 GiB 挂在 D；C 的 2 GiB 主权重只贡献占用，不贡献回收。
    let c_stats = summarize_report_for_drive(&report, Some("C:"));
    assert_eq!(c_stats.ring_summary(RingKind::AgentState).unwrap().total_disk_bytes, 38 * gb);
    assert_eq!(c_stats.ring_summary(RingKind::AgentState).unwrap().total_reclaimable_bytes, 4 * gb);
    assert_eq!(c_stats.ring_summary(RingKind::AgentState).unwrap().l0_bytes, gb);
    assert_eq!(c_stats.ring_summary(RingKind::AgentState).unwrap().l2_bytes, 3 * gb);
    assert_eq!(c_stats.ring_summary(RingKind::AgentSprawl).unwrap().total_disk_bytes, 0);
    assert_eq!(c_stats.ring_summary(RingKind::PatternAndCaches).unwrap().total_disk_bytes, 500 * mb);
    assert_eq!(c_stats.ring_summary(RingKind::ModelHub).unwrap().total_disk_bytes, 2 * gb);
    assert_eq!(c_stats.ring_summary(RingKind::ContainerVhdx).unwrap().total_disk_bytes, 0);
    assert_eq!(c_stats.total_disk_bytes, 40 * gb + 500 * mb);
    assert_eq!(c_stats.total_reclaimable_bytes, 4 * gb + 500 * mb);
    assert_eq!(c_stats.total_l0_reclaimable_bytes, gb + 500 * mb);
    assert_eq!(c_stats.total_l2_reclaimable_bytes, 3 * gb);
    assert_eq!(c_stats.tier_breakdown(Some(RingKind::PatternAndCaches)), (500 * mb, 0, 0, 0));

    // 3. 选择 D: 盘：自动下钻命中迁移到 D: 的 Cursor 子节点（不含 C: 盘父节点 40 GB）
    let d_stats = summarize_report_for_drive(&report, Some("D:"));
    assert_eq!(d_stats.total_disk_bytes, 2 * gb);
    assert_eq!(d_stats.total_reclaimable_bytes, 2 * gb);
    assert_eq!(d_stats.total_l0_reclaimable_bytes, 0);
    assert_eq!(d_stats.total_l2_reclaimable_bytes, 2 * gb);
    assert_eq!(d_stats.ring_summary(RingKind::AgentState).unwrap().node_count, 1);

    // 4. 选择 H: 盘：仅统计 H: 盘沙盒及活锁数
    let h_stats = summarize_report_for_drive(&report, Some("H:"));
    assert_eq!(h_stats.total_disk_bytes, 30 * gb);
    assert_eq!(h_stats.total_reclaimable_bytes, 5 * gb);
    assert_eq!(h_stats.total_l0_reclaimable_bytes, 0);
    assert_eq!(h_stats.total_l2_reclaimable_bytes, 5 * gb);
    assert_eq!(h_stats.total_l3_protected_bytes, 10 * gb);
    assert_eq!(h_stats.locked_count, 1);
    assert_eq!(h_stats.ring_summary(RingKind::AgentSprawl).unwrap().total_disk_bytes, 30 * gb);
    assert_eq!(h_stats.ring_summary(RingKind::ContainerVhdx).unwrap().total_disk_bytes, 0);

    // 5. 选择 G: 盘：命中 docker_vhdx_path 关联的 Docker 镜像层与 VHDX 虚拟磁盘
    // 镜像已包含在宿主 VHDX 的占用中，两类处理建议均保留。
    let g_stats = summarize_report_for_drive(&report, Some("G:"));
    assert_eq!(g_stats.total_disk_bytes, 100 * gb);
    assert_eq!(g_stats.total_reclaimable_bytes, 50 * gb);
    assert_eq!(g_stats.total_l0_reclaimable_bytes, 0);
    assert_eq!(g_stats.total_l2_reclaimable_bytes, 50 * gb);
    assert_eq!(g_stats.ring_summary(RingKind::ContainerVhdx).unwrap().node_count, 2);

    // 6. 选择无资产的 F: 盘：全部五环与清理数据均归零
    let f_stats = summarize_report_for_drive(&report, Some("F:"));
    assert_eq!(f_stats.total_disk_bytes, 0);
    assert_eq!(f_stats.total_reclaimable_bytes, 0);
    assert_eq!(f_stats.total_l0_reclaimable_bytes, 0);
    assert_eq!(f_stats.total_l2_reclaimable_bytes, 0);
    assert_eq!(f_stats.tier_breakdown(None), (0, 0, 0, 0));

    // 7. 无头 GUI 联动验证：点击「分区水位」中的 H: 盘胶囊后，顶部汇总、五环胶囊与清理等级按钮文案同步刷新为 H: 盘数据
    let tmp = TempDir::new().unwrap();
    let ctx = eframe::egui::Context::default();
    let mut ui_report = report.clone();
    ui_report.drives = vec![
        diskwarden::foundation::types::DriveWatermarkStatus {
            drive: "C:".into(),
            root: r"C:\".into(),
            total_bytes: 500 * gb,
            free_bytes: 18 * gb,
            used_percent: 96.4,
            level: diskwarden::foundation::types::WatermarkLevel::Warning,
            warning_threshold_gb: 20,
            critical_threshold_gb: 10,
        },
        diskwarden::foundation::types::DriveWatermarkStatus {
            drive: "H:".into(),
            root: r"H:\".into(),
            total_bytes: 1000 * gb,
            free_bytes: 715 * gb,
            used_percent: 28.5,
            level: diskwarden::foundation::types::WatermarkLevel::Healthy,
            warning_threshold_gb: 20,
            critical_threshold_gb: 10,
        },
    ];
    let mut app = make_headless_test_app(&ctx, tmp.path(), ui_report);

    let collect_texts = |shapes: &[eframe::egui::epaint::ClippedShape]| -> Vec<(String, eframe::egui::Rect)> {
        let mut out = Vec::new();
        fn walk(s: &eframe::egui::Shape, dst: &mut Vec<(String, eframe::egui::Rect)>) {
            match s {
                eframe::egui::Shape::Vec(v) => {
                    for x in v {
                        walk(x, dst);
                    }
                }
                eframe::egui::Shape::Text(t) => {
                    let r = t.galley.rect.translate(t.pos.to_vec2());
                    dst.push((t.galley.text().to_string(), r));
                }
                _ => {}
            }
        }
        for cs in shapes {
            walk(&cs.shape, &mut out);
        }
        out
    };

    let run_panel = |ctx: &eframe::egui::Context,
                     app: &mut diskwarden::gui::DiskWardenApp,
                     time: f64,
                     click: Option<(eframe::egui::Pos2, Option<bool>)>| {
        let mut input = eframe::egui::RawInput {
            screen_rect: Some(eframe::egui::Rect::from_min_size(
                eframe::egui::Pos2::ZERO,
                eframe::egui::Vec2::new(1380.0, 880.0),
            )),
            time: Some(time),
            ..Default::default()
        };
        if let Some((pos, btn)) = click {
            input.events.push(eframe::egui::Event::PointerMoved(pos));
            if let Some(pressed) = btn {
                input.events.push(eframe::egui::Event::PointerButton {
                    pos,
                    button: eframe::egui::PointerButton::Primary,
                    pressed,
                    modifiers: eframe::egui::Modifiers::NONE,
                });
            }
        }
        ctx.run(input, |ctx| {
            eframe::egui::CentralPanel::default().show(ctx, |ui| {
                app.render_rings_tab(ui, ctx);
            });
        })
    };

    let out0 = run_panel(&ctx, &mut app, 0.0, None);
    let texts0 = collect_texts(&out0.shapes);
    assert!(texts0.iter().any(|(t, _)| t.contains("全部五环 182.49 GB")));
    assert!(texts0.iter().any(|(t, _)| t.contains("手动处理 70.00 GB")));
    let h_pill_rect = texts0
        .iter()
        .find(|(t, _)| t.starts_with("H: 剩"))
        .map(|(_, r)| *r)
        .expect("应渲染 H: 分区水位胶囊");

    // 点击 H: 分区水位胶囊
    let hp = h_pill_rect.center();
    let _ = run_panel(&ctx, &mut app, 0.1, Some((hp, None)));
    let _ = run_panel(&ctx, &mut app, 0.2, Some((hp, Some(true))));
    let _ = run_panel(&ctx, &mut app, 0.25, Some((hp, Some(false))));
    let out1 = run_panel(&ctx, &mut app, 0.3, None);
    let texts1 = collect_texts(&out1.shapes);
    assert_eq!(app.drive_filter.as_deref(), Some("H:"));
    assert!(
        texts1.iter().any(|(t, _)| t == "H: 总占用 30.00 GB"),
        "顶部总占用应同步更新为 H: 盘"
    );
    assert!(
        texts1.iter().any(|(t, _)| t == "可回收 5.00 GB"),
        "顶部可回收应同步更新为 H: 盘"
    );
    assert!(
        texts1.iter().any(|(t, _)| t == "全部五环 30.00 GB"),
        "全部五环胶囊应同步更新为 H: 盘"
    );
    assert!(
        texts1
            .iter()
            .any(|(t, _)| t == "C2 Agent 沙盒/Worktree 30.00 GB (省 5.00 GB)"),
        "C2 胶囊应同步更新为 H: 盘"
    );
    assert!(
        texts1.iter().any(|(t, _)| t == "C5 容器与 VHDX 0 B"),
        "无容器数据的 H: 盘 C5 应归零"
    );
    assert!(
        texts1.iter().any(|(t, _)| t == "自动直清 0 B"),
        "自动直清清理数据应同步更新为 H: 盘"
    );
    assert!(
        texts1.iter().any(|(t, _)| t == "手动处理 5.00 GB"),
        "手动处理清理数据应同步更新为 H: 盘"
    );
}

fn make_headless_test_app(
    ctx: &eframe::egui::Context,
    base: &Path,
    report: diskwarden::foundation::types::FullGovernanceReport,
) -> diskwarden::gui::DiskWardenApp {
    use diskwarden::gui::theme_icons::{build_app_icon, setup_theme, ActiveTab};
    use diskwarden::gui::{DiskWardenApp, HistoryCategoryFilter, TierFilter};
    use diskwarden::models::ArchiveStats;
    use eframe::egui;
    use std::collections::HashSet;
    use std::sync::atomic::AtomicBool;
    use std::sync::{mpsc, Arc};

    setup_theme(ctx);
    let icon = build_app_icon();
    let img = egui::ColorImage::from_rgba_unmultiplied(
        [icon.width as usize, icon.height as usize],
        &icon.rgba,
    );
    let logo_tex = ctx.load_texture("dw_logo_test", img, egui::TextureOptions::LINEAR);
    let (tx, rx) = mpsc::channel();

    DiskWardenApp {
        config: test_config(base),
        rules_cfg: RulesConfig::builtin(),
        guardian_cfg: GuardianConfig::default(),
        guardian_draft: GuardianConfig::default(),
        tx,
        rx,
        guardian_stop: Arc::new(AtomicBool::new(true)),
        logo_tex,
        titlebar_styled: true,
        active_tab: ActiveTab::Rings,
        sidebar_collapsed: false,
        scanning: false,
        scanning_history: false,
        busy_label: None,
        status_toast: None,
        drives: report.drives.clone(),
        gov_report: Some(report),
        history_summary: Default::default(),
        drive_filter: None,
        ring_filter: None,
        tier_filter: TierFilter::All,
        ring_search: String::new(),
        expanded_nodes: HashSet::new(),
        expanded_detail_lists: HashSet::new(),
        node_action_overrides: HashMap::new(),
        selected_nodes: HashMap::new(),
        custom_destination: String::new(),
        open_action_combo_node: None,
        preflight_modal: None,
        action_guide_modal: None,
        operation_detail_modal: None,
        guardian_runs: Vec::new(),
        guardian_total_freed: 0,
        skill_targets: Vec::new(),
        rules_disk_snapshot: RulesConfig::builtin(),
        rules_file_mtime: None,
        rules_dirty: false,
        rules_external_change_pending: false,
        last_rules_sync_check: std::time::Instant::now(),
        new_rule_name: String::new(),
        new_rule_dir: String::new(),
        new_rule_glob: String::new(),
        new_rule_age_h: 24,
        new_rule_tier: "L2".into(),
        history_items: Vec::new(),
        history_total_count: 0,
        history_limit: 200,
        history_category: HistoryCategoryFilter::All,
        history_search: String::new(),
        trash_entries: Vec::new(),
        trash_recovery_paths: Default::default(),
        staged_trash_count: 0,
        staged_trash_bytes: 0,
        show_all_trash_entries: false,
        trash_volume_filter: None,
        trash_search: String::new(),
        archive_stats: ArchiveStats::default(),
        archive_sessions: Vec::new(),
        archive_total: 0,
        search_hits: Vec::new(),
        search_error: None,
        search_query: String::new(),
        filter_tool: String::new(),
        filter_role: String::new(),
        sort_by: "updated_at".into(),
        use_regex: false,
        active_session_id: None,
        active_session_detail: None,
        sync_status_text: String::new(),
    }
}

#[test]
fn test_v3_collapsed_sidebar_logo_expands_and_active_item_has_no_outer_border() {
    use diskwarden::foundation::types::FullGovernanceReport;
    use diskwarden::gui::theme_icons::ACCENT_BLUE;
    use diskwarden::gui::SIDEBAR_COLLAPSED_WIDTH;
    use eframe::egui::{self, Color32, Pos2, RawInput, Rect, Vec2};

    let tmp = TempDir::new().unwrap();
    let ctx = egui::Context::default();
    let mut app = make_headless_test_app(&ctx, tmp.path(), FullGovernanceReport::default());
    app.sidebar_collapsed = true;

    let run_sidebar = |ctx: &egui::Context,
                       app: &mut diskwarden::gui::DiskWardenApp,
                       time: f64,
                       click_pos: Option<(Pos2, Option<bool>)>| {
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
            time: Some(time),
            ..Default::default()
        };
        if let Some((pos, btn)) = click_pos {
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
            app.render_left_sidebar(ctx);
            egui::CentralPanel::default().show(ctx, |_| {});
        })
    };

    // 1. 折叠态首帧渲染并检查绘制形状
    let out = run_sidebar(&ctx, &mut app, 0.0, None);
    let mut logo_rect: Option<Rect> = None;
    let mut has_left_indicator = false;
    let mut active_nav_outer_border_found = false;
    let mut extra_expand_btn_found = false;

    let mut all_shapes = Vec::new();
    for cs in &out.shapes {
        fn collect(s: &egui::Shape, dst: &mut Vec<egui::Shape>) {
            match s {
                egui::Shape::Vec(v) => {
                    for inner in v {
                        collect(inner, dst);
                    }
                }
                other => dst.push(other.clone()),
            }
        }
        collect(&cs.shape, &mut all_shapes);
    }

    for shape in &all_shapes {
        match shape {
            egui::Shape::Mesh(m) if m.texture_id == app.logo_tex.id() => {
                logo_rect = Some(m.calc_bounds());
            }
            egui::Shape::Rect(r) if r.rect.right() <= SIDEBAR_COLLAPSED_WIDTH + 1.0 => {
                // 左侧竖向激活指示条（宽度 ~3.2px，高度 ~18px，ACCENT_BLUE）
                if r.fill == ACCENT_BLUE
                    && r.rect.width() <= 5.0
                    && r.rect.height() >= 14.0
                {
                    has_left_indicator = true;
                }
                // 激活导航项（高度 38px）不应再绘制外框描边
                if (r.rect.height() - 38.0).abs() <= 1.0
                    && r.stroke.width > 0.0
                    && r.stroke.color != Color32::TRANSPARENT
                {
                    active_nav_outer_border_found = true;
                }
                // 折叠态顶部不再绘制 38x28 的独立展开按钮
                if (r.rect.width() - 38.0).abs() <= 1.0
                    && (r.rect.height() - 28.0).abs() <= 1.0
                    && r.rect.top() < 120.0
                {
                    extra_expand_btn_found = true;
                }
            }
            _ => {}
        }
    }

    let logo_rect = logo_rect.expect("折叠态侧栏应渲染品牌 Logo");
    assert!(has_left_indicator, "激活导航项必须保留左侧竖向指示条");
    assert!(
        !active_nav_outer_border_found,
        "有左侧激活指示条时不应再绘制导航项外边框"
    );
    assert!(
        !extra_expand_btn_found,
        "折叠态不应在 Logo 下方再显示独立的展开按钮"
    );

    // 2. 点击 Logo 即可展开侧边栏
    let pos = logo_rect.center();
    let _ = run_sidebar(&ctx, &mut app, 0.1, Some((pos, None)));
    let _ = run_sidebar(&ctx, &mut app, 0.2, Some((pos, Some(true))));
    let _ = run_sidebar(&ctx, &mut app, 0.25, Some((pos, Some(false))));
    assert!(
        !app.sidebar_collapsed,
        "折叠态下点击 Logo 应将左侧导航栏展开"
    );
}

#[test]
fn test_v3_table_row_blank_click_expands_without_interfering_with_controls() {
    use diskwarden::foundation::types::{FullGovernanceReport, RingSummary};
    use eframe::egui::{self, Pos2, RawInput, Rect, Vec2};

    let tmp = TempDir::new().unwrap();
    let real_dir = tmp.path().join("gradle_cache");
    fs::create_dir_all(&real_dir).unwrap();

    let node = GovernanceNode {
        id: "r3:test_row".into(),
        ring: RingKind::PatternAndCaches,
        provider_id: "gradle".into(),
        name: "Gradle 全局依赖缓存".into(),
        path: real_dir.to_string_lossy().into_owned(),
        logical_bytes: 10 * 1024 * 1024 * 1024,
        disk_bytes: 10 * 1024 * 1024 * 1024,
        reclaimable_bytes: 10 * 1024 * 1024 * 1024,
        cluster_waste_bytes: 0,
        file_count: 100,
        ntfs_compressed: false,
        deep_latest_mtime: 0.0,
        thermal: ThermalTier::Cold,
        initial_tier: RestoreCostTier::L2,
        effective_tier: RestoreCostTier::L2,
        recommended_action: GovernanceAction::FastPurge,
        available_actions: vec![
            GovernanceAction::FastPurge,
            GovernanceAction::SameVolumeTrash,
        ],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 0,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: "测试说明".into(),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };
    let report = FullGovernanceReport {
        ring_summaries: vec![RingSummary {
            ring: RingKind::PatternAndCaches.code().into(),
            label: RingKind::PatternAndCaches.label().into(),
            node_count: 1,
            total_disk_bytes: node.disk_bytes,
            total_reclaimable_bytes: node.reclaimable_bytes,
            l0_bytes: 0,
            l2_bytes: node.reclaimable_bytes,
            l3_bytes: 0,
            locked_count: 0,
        }],
        total_disk_bytes: node.disk_bytes,
        total_reclaimable_bytes: node.reclaimable_bytes,
        total_l2_reclaimable_bytes: node.reclaimable_bytes,
        nodes: vec![node.clone()],
        ..Default::default()
    };

    let ctx = egui::Context::default();
    let mut app = make_headless_test_app(&ctx, tmp.path(), report);

    let run_tab = |ctx: &egui::Context,
                   app: &mut diskwarden::gui::DiskWardenApp,
                   time: f64,
                   pointer: Option<(Pos2, Option<bool>)>| {
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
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
            egui::CentralPanel::default().show(ctx, |ui| {
                app.render_rings_tab(ui, ctx);
            });
        })
    };

    // 首帧完成布局，并从绘制输出找到行背景矩形（BG_ROW_TOOL = rgb(22, 33, 56)）
    let out = run_tab(&ctx, &mut app, 0.0, None);
    let mut row_rect = None;
    for cs in &out.shapes {
        fn find_row(s: &egui::Shape, out: &mut Option<Rect>) {
            match s {
                egui::Shape::Vec(v) => {
                    for x in v {
                        find_row(x, out);
                    }
                }
                egui::Shape::Rect(r) => {
                    if r.fill == diskwarden::gui::theme_icons::BG_ROW_TOOL
                        && r.rect.width() > 600.0
                        && r.rect.height() >= 36.0
                        && r.rect.height() <= 64.0
                    {
                        *out = Some(r.rect);
                    }
                }
                _ => {}
            }
        }
        find_row(&cs.shape, &mut row_rect);
    }
    let row_rect = row_rect.expect("应定位到五环治理表格数据行矩形");

    // 1. 点击行中部空白/体积列区域 -> 应展开行
    let blank_mid = Pos2::new(row_rect.left() + row_rect.width() * 0.42, row_rect.center().y);
    let _ = run_tab(&ctx, &mut app, 0.1, Some((blank_mid, None)));
    let _ = run_tab(&ctx, &mut app, 0.2, Some((blank_mid, Some(true))));
    let _ = run_tab(&ctx, &mut app, 0.25, Some((blank_mid, Some(false))));
    assert!(
        app.expanded_nodes.contains(&node.id),
        "点击整行空白处应展开当前行 (row_rect={row_rect:?}, click={blank_mid:?})"
    );

    // 2. 点击行顶部空白边缘区域 -> 应收起行
    let blank_edge = Pos2::new(row_rect.left() + row_rect.width() * 0.68, row_rect.top() + 3.0);
    let _ = run_tab(&ctx, &mut app, 0.3, Some((blank_edge, None)));
    let _ = run_tab(&ctx, &mut app, 0.4, Some((blank_edge, Some(true))));
    let _ = run_tab(&ctx, &mut app, 0.45, Some((blank_edge, Some(false))));
    assert!(
        !app.expanded_nodes.contains(&node.id),
        "再次点击行空白处应切换收起当前行"
    );

    // 3. 点击首列复选框 -> 仅勾选，不应误触展开行
    let check_pos = Pos2::new(row_rect.left() + 12.0 + 8.0, row_rect.center().y);
    let _ = run_tab(&ctx, &mut app, 0.5, Some((check_pos, None)));
    let _ = run_tab(&ctx, &mut app, 0.6, Some((check_pos, Some(true))));
    let _ = run_tab(&ctx, &mut app, 0.65, Some((check_pos, Some(false))));
    assert!(
        app.selected_nodes.contains_key(&node.id),
        "点击首列复选框应正常勾选该行"
    );
    assert!(
        !app.expanded_nodes.contains(&node.id),
        "点击复选框不应误触展开行"
    );

    // 4. 点击「手动」等级徽章按钮 -> 仅打开实施步骤弹窗，不应误触展开行
    let out_labels = run_tab(&ctx, &mut app, 0.7, None);
    let mut tier_btn_pos = None;
    let mut thermal_pill_pos = None;
    let mut size_text_pos = None;
    for cs in &out_labels.shapes {
        fn find_texts(
            s: &egui::Shape,
            row_rect: Rect,
            tier_btn: &mut Option<Pos2>,
            thermal: &mut Option<Pos2>,
            size_txt: &mut Option<Pos2>,
        ) {
            match s {
                egui::Shape::Vec(v) => {
                    for x in v {
                        find_texts(x, row_rect, tier_btn, thermal, size_txt);
                    }
                }
                egui::Shape::Text(t) => {
                    let r = t.galley.rect.translate(t.pos.to_vec2());
                    if row_rect.contains(r.center()) {
                        match t.galley.text() {
                            "手动" => *tier_btn = Some(r.center()),
                            "Cold >4d" => *thermal = Some(r.center()),
                            "10.00 GB" => *size_txt = Some(r.center()),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        find_texts(
            &cs.shape,
            row_rect,
            &mut tier_btn_pos,
            &mut thermal_pill_pos,
            &mut size_text_pos,
        );
    }

    let tier_pos = tier_btn_pos.expect("应定位到行内「手动」等级徽章");
    let _ = run_tab(&ctx, &mut app, 0.8, Some((tier_pos, None)));
    let _ = run_tab(&ctx, &mut app, 0.9, Some((tier_pos, Some(true))));
    let _ = run_tab(&ctx, &mut app, 0.95, Some((tier_pos, Some(false))));
    assert!(
        app.action_guide_modal.is_some(),
        "点击「手动」等级徽章应正常打开建议实施步骤弹窗"
    );
    assert!(
        !app.expanded_nodes.contains(&node.id),
        "点击「手动」等级徽章不应误触展开行"
    );
    app.action_guide_modal = None;

    // 5. 点击体积数字（非交互标签）与冷热标签（Cold >4d）也应切换展开/收起
    let sz_pos = size_text_pos.expect("应定位到行内体积文字 10.00 GB");
    let _ = run_tab(&ctx, &mut app, 1.0, Some((sz_pos, None)));
    let _ = run_tab(&ctx, &mut app, 1.1, Some((sz_pos, Some(true))));
    let _ = run_tab(&ctx, &mut app, 1.15, Some((sz_pos, Some(false))));
    assert!(
        app.expanded_nodes.contains(&node.id),
        "点击占用体积列文字区域也应展开行"
    );

    let th_pos = thermal_pill_pos.expect("应定位到行内冷热胶囊 Cold >4d");
    let _ = run_tab(&ctx, &mut app, 1.2, Some((th_pos, None)));
    let _ = run_tab(&ctx, &mut app, 1.3, Some((th_pos, Some(true))));
    let _ = run_tab(&ctx, &mut app, 1.35, Some((th_pos, Some(false))));
    assert!(
        !app.expanded_nodes.contains(&node.id),
        "点击冷热胶囊非交互区域也应切换收起行"
    );
}
