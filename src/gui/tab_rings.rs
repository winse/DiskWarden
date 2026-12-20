use crate::foundation::platform_fs::{format_bytes, is_system_path, system_path_exists_cached};
use crate::foundation::types::{
    FullGovernanceReport, GovernanceAction, GovernanceNode, RestoreCostTier, RingKind, RingSummary,
    ThermalTier,
};
use crate::gui::theme_icons::*;
use crate::gui::tooltips::*;
use crate::gui::{DiskWardenApp, TierFilter};
use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, Pos2, Rect, RichText, ScrollArea,
    Sense, Stroke, Vec2,
};
use std::collections::{HashMap, HashSet};

/// 规范化路径或盘符文本为统一驱动器键（Windows 返回大写 `C:`，非 Windows 对绝对路径返回 `/`）
pub fn extract_drive_key(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.contains("://") {
        return None;
    }
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(s);
    if stripped.starts_with(r"\\")
        || stripped.starts_with("UNC\\")
        || stripped.starts_with("unc\\")
    {
        return None;
    }
    let b = stripped.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        if b.len() == 2 || b[2] == b'\\' || b[2] == b'/' {
            return Some(format!("{}:", (b[0] as char).to_ascii_uppercase()));
        }
    }
    if stripped.starts_with('/') {
        return Some("/".to_string());
    }
    None
}

/// 判断治理节点本身是否归属指定驱动器（支持主路径、聚合 member_paths 与 Docker 虚拟节点关联的 docker_vhdx_path）
pub fn node_belongs_to_drive(node: &GovernanceNode, target_drive: &str) -> bool {
    let Some(target) = extract_drive_key(target_drive) else {
        return true;
    };
    if extract_drive_key(&node.path).as_deref() == Some(target.as_str()) {
        return true;
    }
    if node
        .member_paths
        .iter()
        .any(|p| extract_drive_key(p).as_deref() == Some(target.as_str()))
    {
        return true;
    }
    if let Some(vhdx) = node.metadata.get("docker_vhdx_path") {
        if extract_drive_key(vhdx).as_deref() == Some(target.as_str()) {
            return true;
        }
    }
    false
}

/// 五环治理表统一多维过滤判定（五环 × 恢复等级 × 磁盘盘符 × 关键词，并支持父节点因匹配子节点而保留展示）
pub fn node_matches_filters(
    node: &GovernanceNode,
    ring_filter: Option<RingKind>,
    tier_filter: TierFilter,
    drive_filter: Option<&str>,
    search: &str,
) -> bool {
    if let Some(rf) = ring_filter {
        if node.ring != rf {
            return false;
        }
    }
    let q = search.trim().to_ascii_lowercase();
    let text_ok = q.is_empty()
        || node.name.to_ascii_lowercase().contains(&q)
        || node.path.to_ascii_lowercase().contains(&q)
        || node.notes.to_ascii_lowercase().contains(&q);
    let tier_ok = match tier_filter {
        TierFilter::All => true,
        TierFilter::L0 => node.effective_tier == RestoreCostTier::L0,
        TierFilter::L2 => node.effective_tier == RestoreCostTier::L2,
        TierFilter::L3 => node.effective_tier == RestoreCostTier::L3,
        TierFilter::LockedOnly => !node.lock_evidence.is_empty(),
    };
    let drive_ok = drive_filter
        .map(|df| node_belongs_to_drive(node, df))
        .unwrap_or(true);

    if text_ok && tier_ok && drive_ok {
        return true;
    }
    // 父节点（如第一环客户端）若有匹配子节点，也显示以便展开查看
    node.children
        .iter()
        .any(|c| node_matches_filters(c, ring_filter, tier_filter, drive_filter, search))
}

/// 收集一键勾选规则命中的全部叶子治理节点（自动展开第一环客户端子节点、跳过硬阻断节点，并遵循当前磁盘过滤）
pub fn collect_quick_select_targets<'a>(
    nodes: &'a [GovernanceNode],
    drive_filter: Option<&str>,
    tier: Option<RestoreCostTier>,
    action: Option<GovernanceAction>,
) -> Vec<&'a GovernanceNode> {
    let mut out = Vec::new();
    let mut stack: Vec<&'a GovernanceNode> = nodes.iter().collect();
    while let Some(n) = stack.pop() {
        if !n.children.is_empty() && n.ring == RingKind::AgentState {
            stack.extend(n.children.iter());
            continue;
        }
        if n.has_hard_blocker() {
            continue;
        }
        if let Some(df) = drive_filter {
            if !node_belongs_to_drive(n, df) {
                continue;
            }
        }
        let tier_hit = tier.map(|t| n.effective_tier == t).unwrap_or(true);
        let act_hit = action.map(|a| n.recommended_action == a).unwrap_or(true);
        if tier_hit
            && act_hit
            && (n.reclaimable_bytes > 0
                || n.recommended_action == GovernanceAction::GitWorktreePrune)
        {
            out.push(n);
        }
    }
    out
}

/// 判断一键勾选规则对应的目标集合是否处于“全部已勾选”激活态
pub fn is_quick_select_active(
    targets: &[&GovernanceNode],
    selected_nodes: &HashMap<String, (GovernanceNode, GovernanceAction)>,
) -> bool {
    !targets.is_empty() && targets.iter().all(|n| selected_nodes.contains_key(&n.id))
}

/// 切换一键勾选规则对应的目标集合：若已全选则仅取消该批次勾选，否则全选该批次；返回切换后是否处于激活态
pub fn toggle_quick_select(
    targets: &[&GovernanceNode],
    selected_nodes: &mut HashMap<String, (GovernanceNode, GovernanceAction)>,
    node_action_overrides: &mut HashMap<String, GovernanceAction>,
) -> bool {
    if targets.is_empty() {
        return false;
    }
    if is_quick_select_active(targets, selected_nodes) {
        for n in targets {
            selected_nodes.remove(&n.id);
        }
        false
    } else {
        for n in targets {
            let act = n.recommended_action;
            node_action_overrides.insert(n.id.clone(), act);
            selected_nodes.insert(n.id.clone(), ((*n).clone(), act));
        }
        true
    }
}

/// 判断某节点在安全策略允许范围内是否支持指定治理动作
pub fn node_allows_action(node: &GovernanceNode, action: GovernanceAction) -> bool {
    node.available_actions.contains(&action) || node.recommended_action == action
}

/// 读取节点当前生效的治理策略（优先用户覆盖，否则推荐策略）
pub fn effective_node_action(
    node: &GovernanceNode,
    overrides: &HashMap<String, GovernanceAction>,
) -> GovernanceAction {
    overrides
        .get(&node.id)
        .copied()
        .unwrap_or(node.recommended_action)
}

/// 收集当前筛选与展开状态下表格中实际可见的全部行（保持与表格完全一致的排序与展开层级）
pub fn collect_visible_rows<'a>(
    nodes: &'a [GovernanceNode],
    ring_filter: Option<RingKind>,
    tier_filter: TierFilter,
    drive_filter: Option<&str>,
    search: &str,
    expanded_nodes: &HashSet<String>,
) -> Vec<&'a GovernanceNode> {
    let mut top: Vec<&'a GovernanceNode> = nodes
        .iter()
        .filter(|n| node_matches_filters(n, ring_filter, tier_filter, drive_filter, search))
        .collect();
    top.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.disk_bytes.cmp(&a.disk_bytes))
    });

    fn push_expanded<'a>(
        node: &'a GovernanceNode,
        ring_filter: Option<RingKind>,
        tier_filter: TierFilter,
        drive_filter: Option<&str>,
        search: &str,
        expanded_nodes: &HashSet<String>,
        out: &mut Vec<&'a GovernanceNode>,
    ) {
        out.push(node);
        if expanded_nodes.contains(&node.id) && !node.children.is_empty() {
            for child in &node.children {
                if node_matches_filters(child, ring_filter, tier_filter, drive_filter, search) {
                    push_expanded(
                        child,
                        ring_filter,
                        tier_filter,
                        drive_filter,
                        search,
                        expanded_nodes,
                        out,
                    );
                }
            }
        }
    }

    let mut out = Vec::with_capacity(top.len());
    for n in top {
        push_expanded(
            n,
            ring_filter,
            tier_filter,
            drive_filter,
            search,
            expanded_nodes,
            &mut out,
        );
    }
    out
}

/// 批量修改治理策略执行结果统计
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchStrategyOutcome {
    pub updated: usize,
    pub unchanged: usize,
    pub skipped_unsupported: usize,
}

const CANONICAL_BATCH_ACTIONS: [GovernanceAction; 11] = [
    GovernanceAction::SameVolumeTrash,
    GovernanceAction::FastPurge,
    GovernanceAction::RetainLatestN,
    GovernanceAction::NtfsCompress,
    GovernanceAction::RelocateJunction,
    GovernanceAction::SafeQuarantine,
    GovernanceAction::HardlinkDedup,
    GovernanceAction::SqliteVacuum,
    GovernanceAction::VhdxCompactElevated,
    GovernanceAction::GitWorktreePrune,
    GovernanceAction::ManualOnly,
];

/// 汇总目标节点集合中所有可选的批量治理策略及各自适用的节点数（全量适用者优先）
pub fn collect_batch_strategy_candidates(nodes: &[&GovernanceNode]) -> Vec<(GovernanceAction, usize)> {
    if nodes.is_empty() {
        return Vec::new();
    }
    let total = nodes.len();
    let mut ranked: Vec<(usize, GovernanceAction, usize)> = CANONICAL_BATCH_ACTIONS
        .iter()
        .enumerate()
        .filter_map(|(ord, &act)| {
            let cnt = nodes.iter().filter(|n| node_allows_action(n, act)).count();
            (cnt > 0).then_some((ord, act, cnt))
        })
        .collect();
    ranked.sort_by(|a, b| {
        (b.2 == total)
            .cmp(&(a.2 == total))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.0.cmp(&b.0))
    });
    ranked.into_iter().map(|(_, act, cnt)| (act, cnt)).collect()
}

/// 对一组节点批量修改治理策略（严格尊重每个节点的 available_actions 安全约束，并同步更新已勾选队列）
pub fn apply_batch_strategy(
    nodes: &[&GovernanceNode],
    target: GovernanceAction,
    node_action_overrides: &mut HashMap<String, GovernanceAction>,
    selected_nodes: &mut HashMap<String, (GovernanceNode, GovernanceAction)>,
) -> BatchStrategyOutcome {
    let mut outcome = BatchStrategyOutcome {
        updated: 0,
        unchanged: 0,
        skipped_unsupported: 0,
    };
    for node in nodes {
        if !node_allows_action(node, target) {
            outcome.skipped_unsupported += 1;
            continue;
        }
        let cur = effective_node_action(node, node_action_overrides);
        if target == node.recommended_action {
            node_action_overrides.remove(&node.id);
        } else {
            node_action_overrides.insert(node.id.clone(), target);
        }
        if let Some(entry) = selected_nodes.get_mut(&node.id) {
            entry.1 = target;
        }
        if cur == target {
            outcome.unchanged += 1;
        } else {
            outcome.updated += 1;
        }
    }
    outcome
}

/// 将一组节点的治理策略批量恢复为各自默认推荐策略
pub fn reset_batch_strategy(
    nodes: &[&GovernanceNode],
    node_action_overrides: &mut HashMap<String, GovernanceAction>,
    selected_nodes: &mut HashMap<String, (GovernanceNode, GovernanceAction)>,
) -> usize {
    let mut reset_cnt = 0usize;
    for node in nodes {
        let prev = effective_node_action(node, node_action_overrides);
        node_action_overrides.remove(&node.id);
        if let Some(entry) = selected_nodes.get_mut(&node.id) {
            entry.1 = node.recommended_action;
        }
        if prev != node.recommended_action {
            reset_cnt += 1;
        }
    }
    reset_cnt
}

/// 按当前磁盘筛选范围实时汇总的五环与恢复等级统计视图
#[derive(Debug, Clone, Default)]
pub struct ScopedRingStats {
    pub ring_summaries: Vec<RingSummary>,
    pub total_disk_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub total_l0_reclaimable_bytes: u64,
    pub total_l2_reclaimable_bytes: u64,
    pub total_l3_protected_bytes: u64,
    pub locked_count: usize,
}

impl ScopedRingStats {
    pub fn ring_summary(&self, ring: RingKind) -> Option<&RingSummary> {
        self.ring_summaries.iter().find(|s| s.ring == ring.code())
    }

    /// 获取当前五环筛选范围内的恢复等级统计：(l0_bytes, l2_bytes, l3_bytes, locked_count)
    pub fn tier_breakdown(&self, ring_filter: Option<RingKind>) -> (u64, u64, u64, usize) {
        if let Some(rk) = ring_filter {
            if let Some(s) = self.ring_summary(rk) {
                (s.l0_bytes, s.l2_bytes, s.l3_bytes, s.locked_count)
            } else {
                (0, 0, 0, 0)
            }
        } else {
            (
                self.total_l0_reclaimable_bytes,
                self.total_l2_reclaimable_bytes,
                self.total_l3_protected_bytes,
                self.locked_count,
            )
        }
    }
}

fn accumulate_node_for_drive(node: &GovernanceNode, target_drive: &str, sum: &mut RingSummary) {
    if node_belongs_to_drive(node, target_drive) {
        sum.node_count += 1;
        sum.total_disk_bytes += node.disk_bytes;
        if node.has_hard_blocker() {
            sum.locked_count += 1;
        }

        if !node.children.is_empty() && node.ring == RingKind::AgentState {
            let mut matching_child_reclaim = 0u64;
            let mut off_drive_child_reclaim = 0u64;
            for c in &node.children {
                if node_belongs_to_drive(c, target_drive) {
                    match c.effective_tier {
                        RestoreCostTier::L0 => {
                            sum.l0_bytes += c.reclaimable_bytes;
                            matching_child_reclaim += c.reclaimable_bytes;
                        }
                        RestoreCostTier::L2 => {
                            sum.l2_bytes += c.reclaimable_bytes;
                            matching_child_reclaim += c.reclaimable_bytes;
                        }
                        RestoreCostTier::L3 => {}
                    }
                } else {
                    off_drive_child_reclaim += c.reclaimable_bytes;
                }
            }
            sum.total_reclaimable_bytes +=
                node.reclaimable_bytes.saturating_sub(off_drive_child_reclaim);
            sum.l3_bytes += node.disk_bytes.saturating_sub(matching_child_reclaim);
            return;
        }

        sum.total_reclaimable_bytes += node.reclaimable_bytes;
        match node.effective_tier {
            RestoreCostTier::L0 => sum.l0_bytes += node.reclaimable_bytes,
            RestoreCostTier::L2 => sum.l2_bytes += node.reclaimable_bytes,
            RestoreCostTier::L3 => sum.l3_bytes += node.disk_bytes,
        }
        return;
    }

    // 父节点不在目标磁盘时，继续下钻检查跨盘子节点（如迁移到其它盘的客户端缓存目录）
    for child in &node.children {
        accumulate_node_for_drive(child, target_drive, sum);
    }
}

/// 按选定磁盘实时汇总五环占比与三级清理数据；未筛选磁盘时直接沿用全景报告汇总
pub fn summarize_report_for_drive(
    report: &FullGovernanceReport,
    drive_filter: Option<&str>,
) -> ScopedRingStats {
    let Some(target_drive) = drive_filter.and_then(extract_drive_key) else {
        let locked_count = report.ring_summaries.iter().map(|s| s.locked_count).sum();
        return ScopedRingStats {
            ring_summaries: report.ring_summaries.clone(),
            total_disk_bytes: report.total_disk_bytes,
            total_reclaimable_bytes: report.total_reclaimable_bytes,
            total_l0_reclaimable_bytes: report.total_l0_reclaimable_bytes,
            total_l2_reclaimable_bytes: report.total_l2_reclaimable_bytes,
            total_l3_protected_bytes: report.total_l3_protected_bytes,
            locked_count,
        };
    };

    let scanned_rings: HashSet<&str> = report
        .ring_summaries
        .iter()
        .map(|s| s.ring.as_str())
        .collect();
    let mut ring_summaries = Vec::with_capacity(RingKind::ALL.len());
    for rk in RingKind::ALL {
        let ring_nodes: Vec<&GovernanceNode> =
            report.nodes.iter().filter(|n| n.ring == rk).collect();
        if !scanned_rings.contains(rk.code()) && ring_nodes.is_empty() {
            continue;
        }
        let mut sum = RingSummary {
            ring: rk.code().into(),
            label: rk.label().into(),
            ..Default::default()
        };
        for n in ring_nodes {
            accumulate_node_for_drive(n, &target_drive, &mut sum);
        }
        ring_summaries.push(sum);
    }

    let total_disk_bytes = ring_summaries.iter().map(|s| s.total_disk_bytes).sum();
    let total_reclaimable_bytes = ring_summaries
        .iter()
        .map(|s| s.total_reclaimable_bytes)
        .sum();
    let total_l0_reclaimable_bytes = ring_summaries.iter().map(|s| s.l0_bytes).sum();
    let total_l2_reclaimable_bytes = ring_summaries.iter().map(|s| s.l2_bytes).sum();
    let total_l3_protected_bytes = ring_summaries.iter().map(|s| s.l3_bytes).sum();
    let locked_count = ring_summaries.iter().map(|s| s.locked_count).sum();

    ScopedRingStats {
        ring_summaries,
        total_disk_bytes,
        total_reclaimable_bytes,
        total_l0_reclaimable_bytes,
        total_l2_reclaimable_bytes,
        total_l3_protected_bytes,
        locked_count,
    }
}

fn ring_capsule_fg(ring: RingKind) -> Color32 {
    match ring {
        RingKind::AgentState => ACCENT_BLUE_TEXT,
        RingKind::AgentSprawl => ACCENT_EMERALD_TEXT,
        RingKind::PatternAndCaches => ACCENT_CYAN_TEXT,
        RingKind::ModelHub => ACCENT_VIOLET_TEXT,
        RingKind::ContainerVhdx => ACCENT_AMBER_TEXT,
    }
}

fn detail_kv(ui: &mut egui::Ui, key: &str, value: &str, value_color: Color32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        ui.label(RichText::new(format!("{key}:")).color(TEXT_MUTED).size(10.5));
        ui.label(
            RichText::new(value)
                .color(value_color)
                .size(10.5)
                .strong(),
        );
    });
}

fn fixed_col_cell(
    ui: &mut egui::Ui,
    w: f32,
    h: f32,
    layout: Layout,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, h), Sense::empty());
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect).layout(layout));
    child.set_clip_rect(rect.intersect(ui.clip_rect()));
    add_contents(&mut child);
}

struct RingTableCols {
    check: f32,
    name: f32,
    size: f32,
    tier: f32,
    evidence: f32,
    action: f32,
    gap: f32,
}

impl RingTableCols {
    fn compute(full_w: f32) -> Self {
        let inner = (full_w - 28.0).max(680.0);
        let compact = inner < 880.0;
        let gap = if compact { 8.0 } else { 10.0 };
        let check = 24.0;
        let size = if compact { 104.0 } else { 118.0 };
        let tier = if compact { 122.0 } else { 140.0 };
        let action = if compact { 216.0 } else { 236.0 };
        let fixed = check + size + tier + action + gap * 5.0;
        let flex = (inner - fixed).max(200.0);
        let name = (flex * 0.46).clamp(150.0, 380.0);
        let evidence = (flex - name).max(120.0);
        Self {
            check,
            name,
            size,
            tier,
            evidence,
            action,
            gap,
        }
    }
}

impl DiskWardenApp {
    /// 统一的五环治理总览与筛选面板（将原先分散在顶栏、双仪表盘和筛选条的三处五环治理控件合而为一）
    fn render_unified_rings_panel(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut trigger_scan = false;
        let mut clicked_drive: Option<String> = None;

        let report_snap = self.gov_report.clone();
        let mut scoped_stats = report_snap
            .as_ref()
            .map(|rep| summarize_report_for_drive(rep, self.drive_filter.as_deref()));

        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());

                // 1. 头部：五环磁盘治理标题 + 汇总统计（随磁盘筛选同步更新）+ 「全景五环扫描」主操作
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.label(
                        RichText::new("五环磁盘治理")
                            .size(16.5)
                            .strong()
                            .color(Color32::WHITE),
                    );
                    if let Some(stats) = &scoped_stats {
                        let total_lbl = if let Some(df) = self.drive_filter.as_deref() {
                            format!("{df} 总占用 {}", format_bytes(stats.total_disk_bytes))
                        } else {
                            format!("总占用 {}", format_bytes(stats.total_disk_bytes))
                        };
                        draw_pill(ui, &total_lbl, BG_CONTROL, TEXT_SECONDARY);
                        let (rec_bg, rec_fg) = if stats.total_reclaimable_bytes > 0 {
                            (ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT)
                        } else {
                            (BG_CONTROL, TEXT_MUTED)
                        };
                        draw_pill(
                            ui,
                            &format!("可回收 {}", format_bytes(stats.total_reclaimable_bytes)),
                            rec_bg,
                            rec_fg,
                        );
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if btn_tip_disabled(
                            ui.add_enabled(
                                !self.scanning && self.busy_label.is_none(),
                                styled_btn(
                                    "全景五环扫描",
                                    ACCENT_BLUE,
                                    ACCENT_BLUE_TEXT,
                                    Color32::WHITE,
                                ),
                            ),
                            "全景五环磁盘扫描",
                            "并发测绘本机五环磁盘资产（客户端状态、Agent 沙盒/Worktree、临时与构建缓存、本地大模型、容器与 VHDX），同步刷新各分区水位、进程句柄锁与 Docker 挂载证据。",
                            "点击立即重新扫描并更新下方五环统计与资产表；首次打开软件会自动运行一次，手动清理或关闭占用进程后可点此重新测绘。",
                            if self.scanning {
                                "正在执行五环扫描，请等待本次扫描完成。"
                            } else {
                                "当前有后台任务正在执行，请等待完成后再重新扫描。"
                            },
                        )
                        .clicked()
                        {
                            trigger_scan = true;
                        }
                        if self.scanning {
                            ui.label(
                                RichText::new("五环扫描中...")
                                    .color(ACCENT_AMBER_TEXT)
                                    .size(11.5),
                            );
                            ui.spinner();
                        } else if let Some(lbl) = &self.busy_label {
                            ui.label(RichText::new(lbl).color(ACCENT_BLUE_TEXT).size(11.5));
                            ui.spinner();
                        }
                    });
                });

                ui.add_space(7.0);
                let line_w = ui.available_width();
                let (lr1, _) = ui.allocate_exact_size(Vec2::new(line_w, 1.0), Sense::hover());
                ui.painter().line_segment(
                    [Pos2::new(lr1.left(), lr1.center().y), Pos2::new(lr1.right(), lr1.center().y)],
                    Stroke::new(1.0, BORDER_SUBTLE),
                );
                ui.add_space(7.0);

                // 2. 分区水位灯带（点击按盘符过滤，选中实色胶囊）
                if !self.drives.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.spacing_mut().item_spacing.y = 4.0;
                        ui.label(
                            RichText::new("分区水位:")
                                .color(TEXT_SECONDARY)
                                .size(11.2)
                                .strong(),
                        );
                        for d in &self.drives {
                            let drive_key = extract_drive_key(&d.drive)
                                .unwrap_or_else(|| d.drive.trim().to_ascii_uppercase());
                            let active = self.drive_filter.as_deref() == Some(drive_key.as_str());
                            let (bg, fg) = watermark_color(d.level);
                            let (solid_bg, solid_border, solid_fg) = watermark_solid_style(d.level);
                            let label = format!(
                                "{} 剩 {} ({:.0}%)",
                                d.drive,
                                format_bytes(d.free_bytes),
                                d.used_percent
                            );
                            let tip = drive_capsule_guide(d, active);
                            if attach_btn_tooltip(
                                filter_capsule(
                                    ui,
                                    &label,
                                    10.8,
                                    true,
                                    active,
                                    bg,
                                    fg,
                                    solid_bg,
                                    solid_border,
                                    solid_fg,
                                ),
                                &tip,
                            )
                            .clicked()
                            {
                                clicked_drive = Some(drive_key);
                            }
                        }
                    });
                    ui.add_space(7.0);
                }

                // 若本帧点击了分区水位胶囊，立即生效并重算当前盘统计，使下方五环、清理数据与表格同帧同步
                if let Some(dk) = clicked_drive.take() {
                    self.drive_filter = if self.drive_filter.as_deref() == Some(dk.as_str()) {
                        None
                    } else {
                        Some(dk)
                    };
                    scoped_stats = report_snap
                        .as_ref()
                        .map(|rep| summarize_report_for_drive(rep, self.drive_filter.as_deref()));
                    ctx.request_repaint();
                }

                // 3. 五环空间占比条 + 唯一合并后的五环统计筛选胶囊（随选定磁盘实时同步更新）
                if let Some(stats) = &scoped_stats {
                    let total = stats.total_disk_bytes.max(1) as f32;
                    let bar_w = ui.available_width().max(200.0);
                    let (bar_rect, _) =
                        ui.allocate_exact_size(Vec2::new(bar_w, 8.0), Sense::hover());
                    ui.painter()
                        .rect_filled(bar_rect, CornerRadius::same(4), BG_INPUT);

                    let mut cur_x = bar_rect.left();
                    for rk in RingKind::ALL {
                        let Some(s) = stats.ring_summary(rk) else {
                            continue;
                        };
                        if s.total_disk_bytes == 0 {
                            continue;
                        }
                        let frac = (s.total_disk_bytes as f32 / total).clamp(0.015, 1.0);
                        let seg_w = (bar_w * frac).min(bar_rect.right() - cur_x);
                        if seg_w <= 0.5 {
                            continue;
                        }
                        let seg_rect = Rect::from_min_max(
                            Pos2::new(cur_x, bar_rect.top()),
                            Pos2::new(cur_x + seg_w, bar_rect.bottom()),
                        );
                        let col = ring_color(rk);
                        let seg_col = match self.ring_filter {
                            Some(active_rk) if active_rk != rk => {
                                Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 90)
                            }
                            _ => col,
                        };
                        ui.painter()
                            .rect_filled(seg_rect, CornerRadius::same(3), seg_col);
                        let seg_tip = ring_filter_guide(rk, self.ring_filter == Some(rk), Some(s));
                        if attach_btn_tooltip(
                            ui.interact(
                                seg_rect,
                                ui.id().with(("unified_ring_bar", rk.code())),
                                Sense::click(),
                            ),
                            &seg_tip,
                        )
                        .clicked()
                        {
                            self.ring_filter = if self.ring_filter == Some(rk) {
                                None
                            } else {
                                Some(rk)
                            };
                        }
                        cur_x += seg_w + 1.5;
                    }
                    ui.add_space(6.0);
                }

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.spacing_mut().item_spacing.y = 5.0;

                    let all_active = self.ring_filter.is_none();
                    let all_label = if let Some(stats) = &scoped_stats {
                        if stats.total_disk_bytes > 0 || self.drive_filter.is_some() {
                            format!("全部五环 {}", format_bytes(stats.total_disk_bytes))
                        } else {
                            "全部五环".to_string()
                        }
                    } else {
                        "全部五环".to_string()
                    };
                    if btn_tip(
                        filter_capsule(
                            ui,
                            &all_label,
                            11.0,
                            false,
                            all_active,
                            BG_CONTROL,
                            TEXT_SECONDARY,
                            SOLID_BLUE,
                            ACCENT_BLUE_TEXT,
                            Color32::WHITE,
                        ),
                        "显示全部五环资产",
                        "取消按五环分类筛选，同时展示客户端状态、Agent 沙盒/Worktree、临时与构建缓存、本地大模型、容器与 VHDX 全部五个环的资产。",
                        if all_active {
                            "当前已显示全部五环；点击右侧任一环胶囊可聚焦单环排查。"
                        } else {
                            "点击立即取消单环过滤，恢复查看全部五环治理项。"
                        },
                    )
                    .clicked()
                    {
                        self.ring_filter = None;
                    }

                    for rk in RingKind::ALL {
                        let active = self.ring_filter == Some(rk);
                        let summary = scoped_stats.as_ref().and_then(|s| s.ring_summary(rk));
                        let capsule_text = match summary {
                            Some(s) if s.total_disk_bytes > 0 && s.total_reclaimable_bytes > 0 => {
                                format!(
                                    "{} {} (省 {})",
                                    rk.label(),
                                    format_bytes(s.total_disk_bytes),
                                    format_bytes(s.total_reclaimable_bytes)
                                )
                            }
                            Some(s) if s.total_disk_bytes > 0 => {
                                format!("{} {}", rk.label(), format_bytes(s.total_disk_bytes))
                            }
                            Some(_) => format!("{} 0 B", rk.label()),
                            None => rk.label().to_string(),
                        };
                        let (solid_bg, solid_border, solid_fg) = ring_solid_style(rk);
                        let ring_tip = ring_filter_guide(rk, active, summary);
                        if attach_btn_tooltip(
                            filter_capsule(
                                ui,
                                &capsule_text,
                                10.8,
                                true,
                                active,
                                BG_CONTROL,
                                ring_capsule_fg(rk),
                                solid_bg,
                                solid_border,
                                solid_fg,
                            ),
                            &ring_tip,
                        )
                        .clicked()
                        {
                            self.ring_filter = if active { None } else { Some(rk) };
                        }
                    }
                });

                ui.add_space(7.0);
                let line_w2 = ui.available_width();
                let (lr2, _) = ui.allocate_exact_size(Vec2::new(line_w2, 1.0), Sense::hover());
                ui.painter().line_segment(
                    [Pos2::new(lr2.left(), lr2.center().y), Pos2::new(lr2.right(), lr2.center().y)],
                    Stroke::new(1.0, BORDER_SUBTLE),
                );
                ui.add_space(7.0);

                // 4. 恢复成本等级（随磁盘与五环筛选同步更新可清理体积）+ 关键词搜索 + 盘符/重置快捷操作
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.spacing_mut().item_spacing.y = 5.0;

                    let (l0_hint, l2_hint, l3_hint) = scoped_stats
                        .as_ref()
                        .map(|stats| {
                            let (l0, l2, l3, _) = stats.tier_breakdown(self.ring_filter);
                            (Some(l0), Some(l2), Some(l3))
                        })
                        .unwrap_or((None, None, None));
                    let show_zero = self.drive_filter.is_some() || self.ring_filter.is_some();
                    let l0_lbl = match l0_hint {
                        Some(b) if b > 0 || show_zero => format!("自动直清 {}", format_bytes(b)),
                        _ => "自动直清".to_string(),
                    };
                    let l2_lbl = match l2_hint {
                        Some(b) if b > 0 || show_zero => format!("手动处理 {}", format_bytes(b)),
                        _ => "手动处理".to_string(),
                    };

                    for (tf, lbl) in [
                        (TierFilter::All, "全部等级".to_string()),
                        (TierFilter::L0, l0_lbl),
                        (TierFilter::L2, l2_lbl),
                        (TierFilter::L3, "核心保护".to_string()),
                        (TierFilter::LockedOnly, "活锁/引用".to_string()),
                    ] {
                        let active = self.tier_filter == tf;
                        let (solid_bg, solid_border, solid_fg) = tier_filter_solid_style(tf);
                        let bytes_hint = match tf {
                            TierFilter::L0 => l0_hint,
                            TierFilter::L2 => l2_hint,
                            TierFilter::L3 => l3_hint,
                            _ => None,
                        };
                        let tier_tip = tier_filter_guide(tf, active, bytes_hint);
                        if attach_btn_tooltip(
                            toggle_btn(
                                ui,
                                &lbl,
                                active,
                                BG_CONTROL,
                                BORDER_CONTROL,
                                TEXT_SECONDARY,
                                solid_bg,
                                solid_border,
                                solid_fg,
                            ),
                            &tier_tip,
                        )
                        .clicked()
                        {
                            self.tier_filter = if active && tf != TierFilter::All {
                                TierFilter::All
                            } else {
                                tf
                            };
                        }
                    }

                    input_tip(
                        ui.add(
                            egui::TextEdit::singleline(&mut self.ring_search)
                                .desired_width(190.0)
                                .text_color(TEXT_PRIMARY)
                                .hint_text("过滤名称或路径..."),
                        ),
                        "关键词实时过滤",
                        "按资产名称、完整路径或诊断说明进行模糊匹配（不区分大小写），若子节点匹配则父节点也会保留以便展开。",
                        "直接输入关键词（如 temp、cargo、docker、worktree）即时筛选；清空输入框即恢复全部显示。",
                    );

                    if let Some(df) = self.drive_filter.clone() {
                        let (solid_bg, solid_border, solid_fg) = self
                            .drives
                            .iter()
                            .find(|d| extract_drive_key(&d.drive).as_deref() == Some(df.as_str()))
                            .map(|d| watermark_solid_style(d.level))
                            .unwrap_or((SOLID_BLUE, ACCENT_BLUE_TEXT, Color32::WHITE));
                        if btn_tip(
                            filter_capsule(
                                ui,
                                &format!("磁盘 {df} ×"),
                                10.8,
                                false,
                                true,
                                BG_CONTROL,
                                TEXT_SECONDARY,
                                solid_bg,
                                solid_border,
                                solid_fg,
                            ),
                            format!("清除磁盘 {df} 过滤"),
                            format!("当前五环汇总、清理数据、表格和底部「一键选」均仅限定在 {df} 盘范围内。"),
                            format!("点击此胶囊即可取消 {df} 盘过滤，恢复查看本机全部磁盘分区的治理项。"),
                        )
                        .clicked()
                        {
                            self.drive_filter = None;
                            ctx.request_repaint();
                        }
                    }

                    let any_filter = self.drive_filter.is_some()
                        || self.ring_filter.is_some()
                        || self.tier_filter != TierFilter::All
                        || !self.ring_search.trim().is_empty();
                    if any_filter
                        && btn_tip(
                            ui.add(styled_btn(
                                "重置筛选",
                                BG_CONTROL,
                                BORDER_CONTROL,
                                TEXT_SECONDARY,
                            )),
                            "重置全部筛选条件",
                            "一键清除当前的磁盘盘符、五环分类、恢复等级及关键词搜索框，恢复展示完整五环资产。",
                            "点击立即清空全部筛选条件。",
                        )
                        .clicked()
                    {
                        self.drive_filter = None;
                        self.ring_filter = None;
                        self.tier_filter = TierFilter::All;
                        self.ring_search.clear();
                        ctx.request_repaint();
                    }
                });
            });

        if trigger_scan {
            self.start_full_scan(ctx);
        }
    }

    pub fn render_rings_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut quick_sel_l0 = false;
        let mut quick_sel_retain = false;
        let mut clear_sel = false;
        let mut run_preflight = false;
        let mut batch_apply_action: Option<GovernanceAction> = None;
        let mut batch_reset_default = false;

        // 1. 统一五环治理总览与筛选面板（扫描 + 分区水位 + 五环占比与过滤 + 恢复等级 + 搜索）
        self.render_unified_rings_panel(ui, ctx);
        ui.add_space(8.0);

        let report_opt = self.gov_report.clone();
        let visible_rows: Vec<&GovernanceNode> = report_opt
            .as_ref()
            .map(|r| {
                collect_visible_rows(
                    &r.nodes,
                    self.ring_filter,
                    self.tier_filter,
                    self.drive_filter.as_deref(),
                    &self.ring_search,
                    &self.expanded_nodes,
                )
            })
            .unwrap_or_default();

        let (l0_count, l0_active, retain_count, retain_active) =
            if let Some(report) = &report_opt {
                let l0_targets = collect_quick_select_targets(
                    &report.nodes,
                    self.drive_filter.as_deref(),
                    Some(RestoreCostTier::L0),
                    None,
                );
                let retain_targets = collect_quick_select_targets(
                    &report.nodes,
                    self.drive_filter.as_deref(),
                    None,
                    Some(GovernanceAction::RetainLatestN),
                );
                (
                    l0_targets.len(),
                    is_quick_select_active(&l0_targets, &self.selected_nodes),
                    retain_targets.len(),
                    is_quick_select_active(&retain_targets, &self.selected_nodes),
                )
            } else {
                (0, false, 0, false)
            };

        let sel_cnt = self.selected_nodes.len();
        let batch_uses_selected = sel_cnt > 0;
        let batch_scope_owned: Vec<GovernanceNode> = if batch_uses_selected {
            self.selected_nodes.values().map(|(n, _)| n.clone()).collect()
        } else {
            visible_rows.iter().map(|n| (*n).clone()).collect()
        };
        let batch_scope_refs: Vec<&GovernanceNode> = batch_scope_owned.iter().collect();
        let batch_scope_len = batch_scope_refs.len();
        let batch_candidates = collect_batch_strategy_candidates(&batch_scope_refs);
        let batch_override_cnt = batch_scope_refs
            .iter()
            .filter(|n| {
                effective_node_action(n, &self.node_action_overrides) != n.recommended_action
            })
            .count();

        // 2. 底部固定操作栏（含一键选、批量改策略、跨盘目标与五维风控预检）
        egui::TopBottomPanel::bottom("rings_action_bar")
            .resizable(false)
            .show_separator_line(false)
            .default_height(56.0)
            .frame(Frame::NONE.inner_margin(Margin {
                left: 0,
                right: 0,
                top: 8,
                bottom: 0,
            }))
            .show_inside(ui, |ui| {
                Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(12, 9))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 7.0;
                            let l0_effect = format!(
                                "批量勾选当前磁盘筛选范围内所有无硬阻断锁且可回收的 L0 零成本孤儿垃圾（当前命中 {l0_count} 项），并自动套用推荐策略；此按钮仅负责勾选，不会立刻删除任何文件。"
                            );
                            let l0_usage = if l0_count == 0 {
                                "当前范围暂无可勾选的 L0 项，可清除磁盘过滤或点击上方「全景五环扫描」刷新。".to_string()
                            } else if l0_active {
                                format!("已全选这 {l0_count} 项 L0 资产；再次点击可取消该批勾选，或直接点右侧「五维风控预检并执行」进入二次核验。")
                            } else {
                                format!("点击一键勾选这 {l0_count} 项，随后点右侧「五维风控预检并执行」预览并清理；再次点击可撤销这批勾选。")
                            };
                            if btn_tip(
                                toggle_btn(
                                    ui,
                                    "一键选自动直清 (L0)",
                                    l0_active,
                                    BG_CONTROL,
                                    BORDER_CONTROL,
                                    TEXT_PRIMARY,
                                    SOLID_CYAN,
                                    ACCENT_CYAN_TEXT,
                                    Color32::WHITE,
                                ),
                                "一键勾选自动直清 (L0)",
                                l0_effect,
                                l0_usage,
                            )
                            .clicked()
                            {
                                quick_sel_l0 = true;
                            }

                            let retain_effect = format!(
                                "批量勾选当前磁盘筛选范围内推荐策略为「保留最新 N 项裁剪」的条目（当前命中 {retain_count} 项，如多版本构建哈希缓存），执行时自动保留最新 N 项与注册文件，只清理更旧副本。"
                            );
                            let retain_usage = if retain_count == 0 {
                                "当前范围暂无适用「保留最新 N 项裁剪」的条目。".to_string()
                            } else if retain_active {
                                format!("已全选这 {retain_count} 项裁剪条目；再次点击取消勾选，或点右侧「五维风控预检并执行」检查明细。")
                            } else {
                                format!("点击一键勾选这 {retain_count} 项，随后点右侧「五维风控预检并执行」进行 Dry-Run 或正式裁剪；再次点击可撤销勾选。")
                            };
                            if btn_tip(
                                toggle_btn(
                                    ui,
                                    "一键选保留最新 N 项裁剪",
                                    retain_active,
                                    BG_CONTROL,
                                    BORDER_CONTROL,
                                    TEXT_PRIMARY,
                                    SOLID_EMERALD,
                                    ACCENT_EMERALD_TEXT,
                                    Color32::WHITE,
                                ),
                                "一键勾选保留最新 N 项裁剪",
                                retain_effect,
                                retain_usage,
                            )
                            .clicked()
                            {
                                quick_sel_retain = true;
                            }

                            // 批量修改治理策略（已勾选优先作用于已勾选项；未勾选时作用于当前筛选列表可见项）
                            let batch_btn_text = if batch_uses_selected {
                                format!("批量改策略 ({sel_cnt} 已选)")
                            } else if batch_scope_len > 0 {
                                format!("批量改策略 (当前 {batch_scope_len} 项)")
                            } else {
                                "批量改策略".to_string()
                            };
                            let batch_text_col = if batch_uses_selected {
                                ACCENT_BLUE_TEXT
                            } else if batch_scope_len > 0 {
                                TEXT_PRIMARY
                            } else {
                                TEXT_MUTED
                            };
                            let batch_combo = ui.add_enabled_ui(
                                batch_scope_len > 0 && !batch_candidates.is_empty(),
                                |ui| {
                                    egui::ComboBox::from_id_salt("batch_strategy_combo")
                                        .width(164.0)
                                        .selected_text(
                                            RichText::new(&batch_btn_text)
                                                .size(11.5)
                                                .color(batch_text_col)
                                                .strong(),
                                        )
                                        .show_ui(ui, |ui| {
                                            ui.set_min_width(280.0);
                                            let scope_hint = if batch_uses_selected {
                                                format!(
                                                    "对已勾选的 {sel_cnt} 项批量修改治理策略（仅作用于安全允许该策略的条目）："
                                                )
                                            } else {
                                                format!(
                                                    "对当前筛选列表的 {batch_scope_len} 项批量修改策略（仅修改策略，不自动勾选/不执行）："
                                                )
                                            };
                                            ui.label(
                                                RichText::new(scope_hint)
                                                    .color(TEXT_MUTED)
                                                    .size(10.8),
                                            );
                                            ui.separator();

                                            for (act, applicable) in &batch_candidates {
                                                let act_col = action_badge_style(*act).1;
                                                let ratio_txt = if *applicable == batch_scope_len {
                                                    format!("全部 {applicable} 项适用")
                                                } else {
                                                    format!("{applicable}/{batch_scope_len} 项适用")
                                                };
                                                let item_label = RichText::new(format!(
                                                    "{}  ·  {}",
                                                    act.label(),
                                                    ratio_txt
                                                ))
                                                .color(act_col)
                                                .size(11.5);
                                                let guide = governance_action_guide(*act);
                                                if attach_btn_tooltip(
                                                    ui.selectable_label(false, item_label),
                                                    &guide,
                                                )
                                                .clicked()
                                                {
                                                    batch_apply_action = Some(*act);
                                                }
                                            }

                                            ui.separator();
                                            let reset_lbl = if batch_override_cnt > 0 {
                                                format!(
                                                    "恢复默认推荐策略（重置 {batch_override_cnt} 项已改策略）"
                                                )
                                            } else {
                                                "恢复默认推荐策略".to_string()
                                            };
                                            if btn_tip(
                                                ui.selectable_label(
                                                    false,
                                                    RichText::new(reset_lbl)
                                                        .color(TEXT_SECONDARY)
                                                        .size(11.3),
                                                ),
                                                "批量恢复默认推荐策略",
                                                "撤销当前作用范围内所有手动修改过的治理策略，还原为 DiskWarden 扫描推荐的默认策略。",
                                                "点击一键恢复，不会影响已勾选状态。",
                                            )
                                            .clicked()
                                            {
                                                batch_reset_default = true;
                                            }
                                        })
                                },
                            );
                            btn_tip_disabled(
                                batch_combo.inner.response,
                                "批量修改治理策略",
                                if batch_uses_selected {
                                    format!(
                                        "一键将已勾选的 {sel_cnt} 个治理项批量切换为同一种策略（如统一改为「极速直删」或「同盘暂存备份」），自动跳过受 L3/安全约束不支持该策略的项。"
                                    )
                                } else {
                                    format!(
                                        "当前未勾选单行，点击后可直接对当前筛选列表中的 {batch_scope_len} 项批量修改治理策略（也可先点表头复选框全选或勾选部分条目再批量修改）。"
                                    )
                                },
                                "点击下拉选择目标策略即可立即生效（悬停每个策略项可查看详细说明）；本操作仅调整策略，不会直接删文件。",
                                "当前筛选列表暂无可修改策略的治理项。",
                            );

                            if sel_cnt > 0
                                && btn_tip(
                                    ui.add(styled_btn(
                                        "清空勾选",
                                        BG_CONTROL,
                                        BORDER_CONTROL,
                                        TEXT_SECONDARY,
                                    )),
                                    "清空所有已勾选项",
                                    format!(
                                        "一次性取消当前已勾选的全部 {} 个治理项，不会改动已调整过的治理策略。",
                                        sel_cnt
                                    ),
                                    "想重新挑选待处理条目时点击即可全部取消勾选。",
                                )
                                .clicked()
                            {
                                clear_sel = true;
                            }

                            ui.label(RichText::new("跨盘迁往/隔离:").color(TEXT_MUTED).size(11.5));
                            input_tip(
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.custom_destination)
                                        .desired_width(175.0)
                                        .text_color(TEXT_PRIMARY)
                                        .hint_text(r"如 E:\DiskWarden-Storage"),
                                ),
                                "跨盘迁移 / 隔离目标根目录",
                                "当已勾选项采用「跨盘迁移 + Junction」或「跨盘安全隔离」策略时，数据将被迁往此根目录下的对应子目录；留空则使用程序默认隔离目录。",
                                r"输入空间充足的目标盘目录路径（如 E:\DiskWarden-Storage），再勾选需要迁移的资产并点击右侧「五维风控预检并执行」。",
                            );

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let btn_text = format!("五维风控预检并执行 ({sel_cnt})");
                                let btn = styled_btn(
                                    &btn_text,
                                    if sel_cnt > 0 { ACCENT_BLUE } else { BG_CONTROL },
                                    if sel_cnt > 0 {
                                        ACCENT_BLUE_TEXT
                                    } else {
                                        BORDER_SUBTLE
                                    },
                                    if sel_cnt > 0 {
                                        Color32::WHITE
                                    } else {
                                        TEXT_MUTED
                                    },
                                );
                                let disabled_reason = if sel_cnt == 0 {
                                    "请先勾选至少 1 个治理项（可点击表头全选复选框、单行复选框或左下角「一键选」）。"
                                } else {
                                    "当前有后台任务正在执行，请等待完成后再发起预检。"
                                };
                                if btn_tip_disabled(
                                    ui.add_enabled(sel_cnt > 0 && self.busy_label.is_none(), btn),
                                    "五维风控预检并执行",
                                    format!(
                                        "对已勾选的 {sel_cnt} 项资产实时执行五维安全风控检测（进程命令行、Windows 句柄锁、Docker 运行挂载、Git 脏状态、跨脚本引用/租约），并打开预检确认弹窗；绝不会跳过确认直接删文件。"
                                    ),
                                    "先在表格勾选条目或用左下角「一键选」批量选中，再点此打开预检弹窗；弹窗内可先跑 Dry-Run 演练或解锁僵尸孤儿进程，确认无误后再执行。",
                                    disabled_reason,
                                )
                                .clicked()
                                {
                                    run_preflight = true;
                                }
                            });
                        });
                    });
            });

        if let Some(target_action) = batch_apply_action {
            let out = apply_batch_strategy(
                &batch_scope_refs,
                target_action,
                &mut self.node_action_overrides,
                &mut self.selected_nodes,
            );
            let scope_name = if batch_uses_selected {
                "已勾选项"
            } else {
                "当前列表"
            };
            let msg = if out.updated > 0 && out.skipped_unsupported > 0 {
                format!(
                    "已将{scope_name}中 {} 项策略批量修改为「{}」（{} 项受安全约束保持原策略）",
                    out.updated,
                    target_action.label(),
                    out.skipped_unsupported
                )
            } else if out.updated > 0 {
                format!(
                    "已将{scope_name}中 {} 项策略批量修改为「{}」",
                    out.updated,
                    target_action.label()
                )
            } else if out.unchanged > 0 {
                format!(
                    "{scope_name}中适用的 {} 项已全部处于「{}」策略",
                    out.unchanged,
                    target_action.label()
                )
            } else {
                format!(
                    "{scope_name}中没有安全允许切换为「{}」的条目",
                    target_action.label()
                )
            };
            let accent = if out.updated > 0 {
                ACCENT_EMERALD_TEXT
            } else {
                ACCENT_AMBER_TEXT
            };
            self.set_simple_toast(msg, accent);
            ctx.request_repaint();
        }
        if batch_reset_default {
            let cnt = reset_batch_strategy(
                &batch_scope_refs,
                &mut self.node_action_overrides,
                &mut self.selected_nodes,
            );
            self.set_simple_toast(
                if cnt > 0 {
                    format!("已将 {cnt} 项治理策略恢复为默认推荐策略")
                } else {
                    "当前作用范围内所有条目均已使用默认推荐策略".into()
                },
                ACCENT_EMERALD_TEXT,
            );
            ctx.request_repaint();
        }
        if quick_sel_l0 {
            if !self.toggle_select_by_tier_or_action(Some(RestoreCostTier::L0), None)
                && l0_count == 0
            {
                self.set_simple_toast(
                    "当前筛选范围暂无可勾选的自动直清 (L0) 项",
                    TEXT_SECONDARY,
                );
            }
            ctx.request_repaint();
        }
        if quick_sel_retain {
            if !self.toggle_select_by_tier_or_action(None, Some(GovernanceAction::RetainLatestN))
                && retain_count == 0
            {
                self.set_simple_toast(
                    "当前筛选范围暂无可勾选的保留最新 N 项裁剪条目",
                    TEXT_SECONDARY,
                );
            }
            ctx.request_repaint();
        }
        if clear_sel {
            self.selected_nodes.clear();
            ctx.request_repaint();
        }
        if run_preflight {
            self.start_preflight_selected(ctx);
        }

        // 3. 五环治理高密度表格（占据统一治理面板与底部操作栏之间的全部剩余空间）
        egui::CentralPanel::default()
            .frame(Frame::NONE)
            .show_inside(ui, |ui| {
                let Some(report) = report_opt.as_ref() else {
                    Frame::new()
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::same(40))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.vertical_centered(|ui| {
                                if self.scanning {
                                    ui.spinner();
                                    ui.add_space(8.0);
                                    ui.label(
                                        RichText::new("正在并发扫描五环磁盘资产、进程句柄锁、Docker 挂载与 VHDX 空洞...")
                                            .color(TEXT_SECONDARY)
                                            .size(13.0),
                                    );
                                } else {
                                    ui.label(
                                        RichText::new("点击上方「全景五环扫描」开始测绘本机存储。")
                                            .color(TEXT_SECONDARY)
                                            .size(13.0),
                                    );
                                }
                            });
                        });
                    return;
                };

                let full_w = ui.available_width();
                let cols = RingTableCols::compute(full_w);

                let vis_selected_cnt = visible_rows
                    .iter()
                    .filter(|n| self.selected_nodes.contains_key(&n.id))
                    .count();
                let header_check_state = if visible_rows.is_empty() || vis_selected_cnt == 0 {
                    TriCheckState::Unchecked
                } else if vis_selected_cnt == visible_rows.len() {
                    TriCheckState::Checked
                } else {
                    TriCheckState::Indeterminate
                };
                let mut toggle_select_all_visible = false;

                // 表头（含首列三态全选复选框 + 悬停操作提示）
                Frame::new()
                    .fill(BG_TABLE_HEAD)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .corner_radius(CornerRadius {
                        nw: 8,
                        ne: 8,
                        sw: 0,
                        se: 0,
                    })
                    .inner_margin(Margin::symmetric(12, 7))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = cols.gap;
                            fixed_col_cell(
                                ui,
                                cols.check,
                                16.0,
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    let vis_total = visible_rows.len();
                                    let resp = ui.add_enabled_ui(vis_total > 0, |ui| {
                                        sleek_tristate_checkbox(ui, header_check_state)
                                    });
                                    let tip_title = match header_check_state {
                                        TriCheckState::Checked => {
                                            format!("取消全选当前列表 ({vis_total} 项)")
                                        }
                                        _ => format!("全选当前列表 ({vis_total} 项)"),
                                    };
                                    if btn_tip_disabled(
                                        resp.inner,
                                        tip_title,
                                        format!(
                                            "一键勾选或取消当前筛选可见的全部 {vis_total} 个资产（已选 {vis_selected_cnt} 项），便于配合底部「批量改策略」和「五维风控预检并执行」。"
                                        ),
                                        "点击全选或取消全选；勾选后不会立刻删改任何文件。",
                                        "当前筛选列表为空，暂无可勾选条目。",
                                    )
                                    .clicked()
                                    {
                                        toggle_select_all_visible = true;
                                    }
                                },
                            );

                            for (w, title) in [
                                (cols.name, "治理资产 / 路径"),
                                (cols.size, "占用 / 可回收"),
                                (cols.tier, "恢复成本 / 冷热"),
                                (cols.evidence, "风控锁证据 / 诊断说明"),
                            ] {
                                fixed_col_cell(
                                    ui,
                                    w,
                                    16.0,
                                    Layout::left_to_right(Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new(title)
                                                .color(TEXT_SECONDARY)
                                                .size(11.5)
                                                .strong(),
                                        );
                                    },
                                );
                            }

                            fixed_col_cell(
                                ui,
                                cols.action,
                                16.0,
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    let hdr = ui.add(
                                        egui::Label::new(
                                            RichText::new("治理策略 / 实施步骤")
                                                .color(TEXT_SECONDARY)
                                                .size(11.5)
                                                .strong(),
                                        )
                                        .sense(Sense::hover()),
                                    );
                                    input_tip(
                                        hdr,
                                        "治理策略与实施步骤（悬停显示操作 · 支持批量修改）",
                                        "平时静默展示各行当前策略以保持界面清爽；鼠标悬停任意行时自动显示策略下拉框与「步骤」按钮。",
                                        "单行调整请将鼠标移至目标行操作；如需批量修改多行策略，请使用底部操作栏「批量改策略」。",
                                    );
                                },
                            );
                        });
                    });

                if toggle_select_all_visible {
                    if header_check_state == TriCheckState::Checked {
                        for n in &visible_rows {
                            self.selected_nodes.remove(&n.id);
                        }
                    } else {
                        for n in &visible_rows {
                            let act = effective_node_action(n, &self.node_action_overrides);
                            self.selected_nodes
                                .insert(n.id.clone(), ((*n).clone(), act));
                        }
                    }
                    ctx.request_repaint();
                }

                // 表体滚动区
                Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .corner_radius(CornerRadius {
                        nw: 0,
                        ne: 0,
                        sw: 8,
                        se: 8,
                    })
                    .inner_margin(Margin::same(0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let h = ui.available_height().max(120.0);
                        ScrollArea::vertical()
                            .id_salt("rings_table_scroll")
                            .max_height(h)
                            .show(ui, |ui| {
                                let mut sorted_nodes: Vec<&GovernanceNode> = report
                                    .nodes
                                    .iter()
                                    .filter(|n| self.node_matches_ring_filters(n))
                                    .collect();
                                sorted_nodes.sort_by(|a, b| {
                                    b.reclaimable_bytes
                                        .cmp(&a.reclaimable_bytes)
                                        .then_with(|| b.disk_bytes.cmp(&a.disk_bytes))
                                });
                                let popup_open_before_rows = ctx.memory(|m| m.any_popup_open());
                                let rendered = sorted_nodes.len();
                                for node in sorted_nodes {
                                    self.render_gov_row(
                                        ui,
                                        ctx,
                                        node,
                                        0,
                                        &cols,
                                        popup_open_before_rows,
                                    );
                                }
                                if rendered == 0 {
                                    ui.add_space(40.0);
                                    ui.vertical_centered(|ui| {
                                        if self.scanning {
                                            ui.spinner();
                                            ui.add_space(8.0);
                                            ui.label(
                                                RichText::new("正在并发扫描五环磁盘资产、进程句柄锁、Docker 挂载与 VHDX 空洞，各环结果完成后将实时填充...")
                                                    .color(TEXT_SECONDARY)
                                                    .size(12.5),
                                            );
                                        } else {
                                            ui.label(
                                                RichText::new("当前筛选条件下暂无匹配治理项。")
                                                    .color(TEXT_MUTED)
                                                    .size(12.5),
                                            );
                                            let any_filter = self.drive_filter.is_some()
                                                || self.ring_filter.is_some()
                                                || self.tier_filter != TierFilter::All
                                                || !self.ring_search.trim().is_empty();
                                            if any_filter {
                                                ui.add_space(8.0);
                                                if btn_tip(
                                                    ui.add(styled_btn(
                                                        "重置全部筛选",
                                                        BG_CONTROL,
                                                        BORDER_CONTROL,
                                                        TEXT_PRIMARY,
                                                    )),
                                                    "重置全部筛选条件",
                                                    "一键清除当前的磁盘盘符、五环分类、恢复等级及关键词搜索框，恢复展示完整五环扫描结果。",
                                                    "当组合筛选导致列表为空时点击即可立刻恢复全部治理项。",
                                                )
                                                .clicked()
                                                {
                                                    self.drive_filter = None;
                                                    self.ring_filter = None;
                                                    self.tier_filter = TierFilter::All;
                                                    self.ring_search.clear();
                                                    ctx.request_repaint();
                                                }
                                            }
                                        }
                                    });
                                    ui.add_space(40.0);
                                }
                            });
                    });
            });
    }

    fn node_matches_ring_filters(&self, node: &GovernanceNode) -> bool {
        node_matches_filters(
            node,
            self.ring_filter,
            self.tier_filter,
            self.drive_filter.as_deref(),
            &self.ring_search,
        )
    }

    fn render_gov_row(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        node: &GovernanceNode,
        depth: usize,
        cols: &RingTableCols,
        suppress_bg_expand: bool,
    ) {
        let has_children = !node.children.is_empty();
        let is_expanded = self.expanded_nodes.contains(&node.id);
        let base_bg = match depth {
            0 => BG_ROW_TOOL,
            1 => BG_ROW_SUB,
            _ => BG_ROW_FILE,
        };
        let row_h_key = ui.make_persistent_id(("row_h", &node.id));
        let prev_row_h = ui
            .data(|d| d.get_temp::<f32>(row_h_key))
            .unwrap_or(48.0);
        let row_est_rect = Rect::from_min_size(
            ui.cursor().min,
            Vec2::new(ui.available_width(), prev_row_h),
        );
        let row_vis_rect = row_est_rect.intersect(ui.clip_rect());
        let row_hovered = row_vis_rect.is_positive() && ui.rect_contains_pointer(row_vis_rect);
        let prev_combo_open = self.open_action_combo_node.as_deref() == Some(node.id.as_str());
        let row_bg = if row_hovered || prev_combo_open {
            blend_color(base_bg, BG_CONTROL_HOVER, 0.42)
        } else {
            base_bg
        };

        let mut toggle_expand = false;
        let mut open_guide = false;
        let mut open_explorer_path: Option<String> = None;

        let cur_action = effective_node_action(node, &self.node_action_overrides);
        let mut checked = self.selected_nodes.contains_key(&node.id);
        let locked = node.has_hard_blocker();

        // 整行空白区域点击即展开/收起：通过先于子控件注册的 scope_builder 承接底图点击，
        // 复选框、路径链接、等级指南、策略下拉框与步骤按钮等交互控件自然处于更高层而不冲突
        let row_scope = ui.scope_builder(
            egui::UiBuilder::new()
                .id_salt(("gov_row", &node.id))
                .sense(Sense::click()),
            |ui| {
                ui.style_mut().interaction.selectable_labels = false;
                Frame::new()
                    .fill(row_bg)
                    .inner_margin(Margin::symmetric(12, 7))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = cols.gap;

                    // 1. 复选框
                    fixed_col_cell(
                        ui,
                        cols.check,
                        34.0,
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            if btn_tip(
                                sleek_checkbox(ui, &mut checked, ""),
                                if checked {
                                    "取消勾选此治理项"
                                } else {
                                    "勾选加入待治理批次"
                                },
                                format!(
                                    "将「{}」{}待执行队列（当前策略：{}）；勾选本身不会修改磁盘文件。",
                                    node.name,
                                    if checked { "移出" } else { "加入" },
                                    cur_action.label()
                                ),
                                "点击切换勾选状态；选好所有目标后点击右下角「五维风控预检并执行」统一核验并处理。",
                            )
                            .changed()
                            {
                                if checked {
                                    self.selected_nodes
                                        .insert(node.id.clone(), (node.clone(), cur_action));
                                } else {
                                    self.selected_nodes.remove(&node.id);
                                }
                                ui.ctx().request_repaint();
                            }
                        },
                    );

                    // 2. 展开箭头（每一项均可展开查看详情）+ 环徽章 + 名称 + 系统路径链接
                    fixed_col_cell(
                        ui,
                        cols.name,
                        34.0,
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            let indent = (depth as f32) * 16.0;
                            if indent > 0.0 {
                                ui.add_space(indent);
                            }
                            let (cr, cresp) =
                                ui.allocate_exact_size(Vec2::splat(16.0), Sense::click());
                            if cresp.hovered() {
                                ui.painter().rect_filled(
                                    cr,
                                    CornerRadius::same(4),
                                    BG_CONTROL_HOVER,
                                );
                            }
                            let chev_col = if cresp.hovered() || is_expanded {
                                ACCENT_BLUE_TEXT
                            } else {
                                TEXT_SECONDARY
                            };
                            paint_chevron(ui.painter(), cr.center(), is_expanded, chev_col);
                            let cresp = btn_tip(
                                cresp,
                                if is_expanded {
                                    "收起详情面板"
                                } else if has_children {
                                    "展开详情与下属子资产"
                                } else {
                                    "展开完整资产详情"
                                },
                                if has_children {
                                    format!(
                                        "查看「{}」的完整路径、占用指标、锁证据明细及其下属 {} 个子资产。",
                                        node.name,
                                        node.children.len()
                                    )
                                } else {
                                    format!(
                                        "查看「{}」的完整路径、冷热时间、诊断说明、风控锁明细及涉及成员路径。",
                                        node.name
                                    )
                                },
                                "点击此箭头或整行任意空白处即可切换展开与收起。",
                            );
                            if cresp.clicked() {
                                toggle_expand = true;
                            }

                            let (br, bresp) =
                                ui.allocate_exact_size(Vec2::new(22.0, 18.0), Sense::hover());
                            paint_ring_badge(ui.painter(), br, node.ring);
                            input_tip(
                                bresp,
                                format!("{} ({})", node.ring.short_label(), ring_badge_letter(node.ring)),
                                format!("该资产归属「{}」，可通过上方同色环过滤按钮快速聚合查看。", node.ring.label()),
                                "此徽章仅作所属环标识，展开行或点击顶部环按钮可按环筛选。",
                            );
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                let lbl = btn_tip(
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&node.name)
                                                .color(TEXT_PRIMARY)
                                                .size(12.2)
                                                .strong(),
                                        )
                                        .selectable(false)
                                        .sense(Sense::click())
                                        .truncate(),
                                    ),
                                    node.name.clone(),
                                    if has_children {
                                        format!("点击可展开/收起此资产详情与下属 {} 个子项。", node.children.len())
                                    } else {
                                        "点击可展开/收起此资产的完整路径、锁证据与成员明细。".to_string()
                                    },
                                    if is_expanded {
                                        "当前已展开，再次点击收起。"
                                    } else {
                                        "点击展开查看完整信息。"
                                    },
                                );
                                if lbl.clicked() {
                                    toggle_expand = true;
                                }
                                if path_link_label(ui, &node.path, 10.2, true, false) {
                                    open_explorer_path = Some(node.path.clone());
                                }
                            });
                        },
                    );

                    // 3. 占用 / 可回收
                    fixed_col_cell(
                        ui,
                        cols.size,
                        34.0,
                        Layout::top_down(Align::LEFT),
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 1.0;
                            ui.label(
                                RichText::new(format_bytes(node.disk_bytes))
                                    .color(TEXT_PRIMARY)
                                    .size(12.0)
                                    .strong(),
                            );
                            if node.reclaimable_bytes > 0 {
                                ui.label(
                                    RichText::new(format!(
                                        "可省 {}",
                                        format_bytes(node.reclaimable_bytes)
                                    ))
                                    .color(ACCENT_EMERALD_TEXT)
                                    .size(10.5),
                                );
                            } else if node.ntfs_compressed {
                                ui.label(
                                    RichText::new("NTFS 已压缩")
                                        .color(ACCENT_BLUE_TEXT)
                                        .size(10.5),
                                );
                            } else {
                                ui.label(
                                    RichText::new(format!("{} 文件", node.file_count))
                                        .color(TEXT_MUTED)
                                        .size(10.5),
                                );
                            }
                        },
                    );

                    // 4. 恢复成本 L0-L3 + 冷热标签（点击等级徽章可直接打开建议实施步骤）
                    fixed_col_cell(
                        ui,
                        cols.tier,
                        34.0,
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            let (t_bg, t_fg, t_lbl) = tier_badge_style(node.effective_tier);
                            let border =
                                Color32::from_rgba_unmultiplied(t_fg.r(), t_fg.g(), t_fg.b(), 80);
                            ui.scope(|ui| {
                                ui.spacing_mut().button_padding = Vec2::new(7.0, 2.0);
                                let tier_btn = egui::Button::new(
                                    RichText::new(t_lbl).color(t_fg).size(10.5).strong(),
                                )
                                .fill(t_bg)
                                .stroke(Stroke::new(1.0, border))
                                .corner_radius(CornerRadius::same(99));
                                let tier_tip = tier_badge_button_guide(node.effective_tier, cur_action);
                                if attach_btn_tooltip(ui.add(tier_btn), &tier_tip).clicked() {
                                    open_guide = true;
                                }
                            });
                            if node.thermal != ThermalTier::Unknown {
                                let (th_bg, th_fg) = thermal_badge_style(node.thermal);
                                draw_pill(ui, node.thermal.badge(), th_bg, th_fg);
                            }
                        },
                    );

                    // 5. 锁证据 / 警告 / 说明（点击可直接展开查看完整诊断明细）
                    fixed_col_cell(
                        ui,
                        cols.evidence,
                        34.0,
                        Layout::top_down(Align::LEFT),
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            if let Some(first_lock) = node.lock_evidence.first() {
                                let (bg, fg) = if first_lock.is_hard_blocker {
                                    (ACCENT_ROSE_BG, ACCENT_ROSE_TEXT)
                                } else {
                                    (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT)
                                };
                                let lock_resp = btn_tip(
                                    ui.horizontal(|ui| {
                                        draw_pill(ui, &first_lock.summary, bg, fg);
                                        if node.lock_evidence.len() > 1 {
                                            ui.label(
                                                RichText::new(format!(
                                                    "+{}",
                                                    node.lock_evidence.len() - 1
                                                ))
                                                .color(fg)
                                                .size(10.5),
                                            );
                                        }
                                    })
                                    .response
                                    .interact(Sense::click()),
                                    format!("风控锁证据（共 {} 条）", node.lock_evidence.len()),
                                    format!(
                                        "{}{}",
                                        first_lock.summary,
                                        if first_lock.detail.is_empty() {
                                            String::new()
                                        } else {
                                            format!("：{}", first_lock.detail)
                                        }
                                    ),
                                    "点击展开当前行查看全部锁证据、占用进程 PID、容器挂载与引用代码行；如需解锁指引请点右侧「步骤」。",
                                );
                                if lock_resp.clicked() {
                                    toggle_expand = true;
                                }
                            } else if let Some(warn) = node.warnings.first() {
                                let wresp = btn_tip(
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(warn)
                                                .color(ACCENT_AMBER_TEXT)
                                                .size(11.0),
                                        )
                                        .selectable(false)
                                        .sense(Sense::click())
                                        .truncate(),
                                    ),
                                    "诊断提示",
                                    warn.clone(),
                                    "点击展开查看该资产的完整风险提示与成员明细。",
                                );
                                if wresp.clicked() {
                                    toggle_expand = true;
                                }
                            }
                            if !node.notes.is_empty() {
                                let nresp = btn_tip(
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&node.notes)
                                                .color(TEXT_SECONDARY)
                                                .size(10.5),
                                        )
                                        .selectable(false)
                                        .sense(Sense::click())
                                        .truncate(),
                                    ),
                                    "诊断说明",
                                    node.notes.clone(),
                                    "点击展开查看完整诊断说明与治理细节。",
                                );
                                if nresp.clicked() {
                                    toggle_expand = true;
                                }
                            }
                        },
                    );

                    // 6. 策略选择器 + 建议实施步骤入口（平时静默展示当前策略文本，鼠标悬停或下拉展开时再显示交互控件）
                    fixed_col_cell(
                        ui,
                        cols.action,
                        34.0,
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            let mut chosen = cur_action;
                            let mut options = node.available_actions.clone();
                            if !options.contains(&chosen) {
                                options.insert(0, chosen);
                            }
                            let only_manual = !locked
                                && options.len() == 1
                                && chosen == GovernanceAction::ManualOnly;

                            let combo_id =
                                ui.make_persistent_id(egui::Id::new(("act_sel", &node.id)));
                            let combo_open = egui::ComboBox::is_open(ctx, combo_id);
                            let show_controls = row_hovered || combo_open;

                            if !show_controls {
                                if self.open_action_combo_node.as_deref() == Some(node.id.as_str()) {
                                    self.open_action_combo_node = None;
                                }
                                if locked {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 5.0;
                                        let (dr, _) =
                                            ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                                        ui.painter().circle_filled(dr.center(), 3.0, ACCENT_ROSE);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new("活锁保护")
                                                    .color(Color32::from_rgba_unmultiplied(
                                                        251, 113, 133, 210,
                                                    ))
                                                    .size(11.2),
                                            )
                                            .selectable(false)
                                            .truncate(),
                                        );
                                    });
                                } else if only_manual {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new("仅诊断 / 保护")
                                                .color(TEXT_MUTED)
                                                .size(11.0),
                                        )
                                        .selectable(false)
                                        .truncate(),
                                    );
                                } else {
                                    let customized = cur_action != node.recommended_action;
                                    let act_col = blend_color(
                                        action_badge_style(chosen).1,
                                        TEXT_SECONDARY,
                                        0.24,
                                    );
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 5.0;
                                        if customized {
                                            let (dr, _) = ui.allocate_exact_size(
                                                Vec2::splat(6.0),
                                                Sense::hover(),
                                            );
                                            ui.painter().circle_filled(
                                                dr.center(),
                                                2.6,
                                                ACCENT_BLUE_TEXT,
                                            );
                                        }
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(chosen.label())
                                                    .color(act_col)
                                                    .size(11.2),
                                            )
                                            .selectable(false)
                                            .truncate(),
                                        );
                                    });
                                }
                            } else if only_manual {
                                let (fill, border, fg) =
                                    if node.effective_tier == RestoreCostTier::L2 {
                                        (ACCENT_AMBER_BG, ACCENT_AMBER, ACCENT_AMBER_TEXT)
                                    } else {
                                        (ACCENT_BLUE_BG, ACCENT_BLUE, ACCENT_BLUE_TEXT)
                                    };
                                let guide_btn = egui::Button::new(
                                    RichText::new("查看建议实施步骤")
                                        .color(fg)
                                        .size(11.2)
                                        .strong(),
                                )
                                .fill(fill)
                                .stroke(Stroke::new(1.0, border))
                                .corner_radius(CornerRadius::same(6))
                                .min_size(Vec2::new(cols.action - 6.0, 24.0));
                                if btn_tip(
                                    ui.add(guide_btn),
                                    "查看建议实施步骤",
                                    "该资产为「仅诊断 / 保护」手动项，不支持直接一键删改；点此打开分步实施指南，查看风险评估、原理解析与可复制命令。",
                                    "点击弹出操作手册窗口，按步骤复制命令在终端执行，或通过手册底部快捷按钮进入后续紧缩/配置。",
                                )
                                .clicked()
                                {
                                    open_guide = true;
                                }
                            } else {
                                let combo_resp = egui::ComboBox::from_id_salt(("act_sel", &node.id))
                                    .width((cols.action - 60.0).max(110.0))
                                    .selected_text(
                                        RichText::new(if locked {
                                            "活锁保护 (点步骤/预检)"
                                        } else {
                                            chosen.label()
                                        })
                                        .size(11.0)
                                        .color(if locked {
                                            ACCENT_ROSE_TEXT
                                        } else {
                                            action_badge_style(chosen).1
                                        }),
                                    )
                                    .show_ui(ui, |ui| {
                                        for opt in options {
                                            let opt_guide = governance_action_guide(opt);
                                            if attach_btn_tooltip(
                                                ui.selectable_value(&mut chosen, opt, opt.label()),
                                                &opt_guide,
                                            )
                                            .changed()
                                            {
                                                if chosen == node.recommended_action {
                                                    self.node_action_overrides.remove(&node.id);
                                                } else {
                                                    self.node_action_overrides
                                                        .insert(node.id.clone(), chosen);
                                                }
                                                if let Some(entry) =
                                                    self.selected_nodes.get_mut(&node.id)
                                                {
                                                    entry.1 = chosen;
                                                }
                                            }
                                        }
                                    });
                                if egui::ComboBox::is_open(ctx, combo_id) {
                                    self.open_action_combo_node = Some(node.id.clone());
                                } else if self.open_action_combo_node.as_deref()
                                    == Some(node.id.as_str())
                                {
                                    self.open_action_combo_node = None;
                                }

                                let active_guide = if locked {
                                    let base = governance_action_guide(chosen);
                                    TooltipGuide::new(
                                        format!("活锁保护 · 当前策略：{}", chosen.label()),
                                        format!(
                                            "该路径命中硬性风控阻断锁（执行破坏性清理会被拦截）。{}",
                                            base.effect
                                        ),
                                        "点击下拉可预先切换策略；请点击右侧「步骤」查看解锁指南，或勾选后进预检解锁僵尸孤儿进程。",
                                    )
                                } else {
                                    let base = governance_action_guide(chosen);
                                    TooltipGuide::new(
                                        format!("治理策略选择 · {}", chosen.label()),
                                        base.effect,
                                        format!(
                                            "点击下拉切换该项策略（悬停每个选项可查看说明，切换后立即同步到已勾选队列；如需多行同改请用底部「批量改策略」）。{}",
                                            base.usage
                                        ),
                                    )
                                };
                                attach_btn_tooltip(combo_resp.response, &active_guide);

                                let highlight_steps = locked
                                    || node.effective_tier == RestoreCostTier::L2
                                    || chosen == GovernanceAction::ManualOnly;
                                let (s_fill, s_border, s_fg) = if locked {
                                    (ACCENT_ROSE_BG, ACCENT_ROSE, ACCENT_ROSE_TEXT)
                                } else if highlight_steps {
                                    (ACCENT_AMBER_BG, ACCENT_AMBER, ACCENT_AMBER_TEXT)
                                } else {
                                    (BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY)
                                };
                                ui.scope(|ui| {
                                    ui.spacing_mut().button_padding = Vec2::new(7.0, 3.0);
                                    let step_btn = egui::Button::new(
                                        RichText::new("步骤").color(s_fg).size(10.8).strong(),
                                    )
                                    .fill(s_fill)
                                    .stroke(Stroke::new(1.0, s_border))
                                    .corner_radius(CornerRadius::same(6))
                                    .min_size(Vec2::new(46.0, 22.0));
                                    if btn_tip(
                                        ui.add(step_btn),
                                        "查看建议实施步骤",
                                        format!(
                                            "为「{}」生成基于当前策略（{}）的专属操作手册，包含风险评估、预期释放效果、活锁解锁方法及可复制命令。",
                                            node.name,
                                            cur_action.label()
                                        ),
                                        "点击弹出步骤指南；可直接复制单条命令或 Markdown 全文，也可从弹窗底部一键进入预检。",
                                    )
                                    .clicked()
                                    {
                                        open_guide = true;
                                    }
                                });
                            }
                        },
                    );
                        });
                    });
            },
        );

        let row_resp = row_scope
            .response
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        if row_resp.clicked() && !suppress_bg_expand {
            toggle_expand = true;
        }

        // 行底部分割线并记录本行真实高度供下帧悬停判定精准贴合
        let rr = row_resp.rect;
        ui.data_mut(|d| d.insert_temp(row_h_key, rr.height()));
        ui.painter().line_segment(
            [Pos2::new(rr.left(), rr.bottom()), Pos2::new(rr.right(), rr.bottom())],
            Stroke::new(1.0, BORDER_SUBTLE),
        );

        if let Some(target_path) = open_explorer_path {
            self.open_path_in_explorer(&target_path);
        }

        if open_guide {
            self.open_action_guide(node.clone(), cur_action);
        }

        if toggle_expand {
            if is_expanded {
                self.expanded_nodes.remove(&node.id);
            } else {
                self.expanded_nodes.insert(node.id.clone());
            }
            ctx.request_repaint();
        }

        if self.expanded_nodes.contains(&node.id) {
            self.render_node_detail_panel(ui, ctx, node, depth, cur_action);
            if has_children {
                for child in &node.children {
                    if !self.node_matches_ring_filters(child) {
                        continue;
                    }
                    self.render_gov_row(ui, ctx, child, depth + 1, cols, suppress_bg_expand);
                }
            }
        }
    }

    fn render_node_detail_panel(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        node: &GovernanceNode,
        depth: usize,
        cur_action: GovernanceAction,
    ) {
        let mut open_explorer_path: Option<String> = None;
        let mut copy_toast: Option<(String, String)> = None;
        let mut open_guide = false;
        let mut toggle_list_key: Option<String> = None;

        let panel_bg = if depth == 0 { BG_ROW_FILE } else { BG_INPUT };
        let left_margin = (34usize + depth.saturating_mul(16)).min(96) as i8;
        let accent = ring_color(node.ring);

        let frame_resp = Frame::new()
            .fill(panel_bg)
            .inner_margin(Margin {
                left: left_margin,
                right: 16,
                top: 9,
                bottom: 10,
            })
            .show(ui, |ui| {
                let content_w = ui.available_width().max(320.0);
                ui.set_width(content_w);
                ui.spacing_mut().item_spacing.y = 5.0;

                // 1. 完整路径（点击路径直接用 Explorer 定位）+ 复制 / 步骤按钮
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if is_system_path(&node.path) {
                        if system_path_exists_cached(&node.path) {
                            draw_pill(ui, "系统路径", ACCENT_BLUE_BG, ACCENT_BLUE_TEXT);
                        } else {
                            draw_pill(ui, "路径已不存在", BG_CONTROL, TEXT_MUTED);
                        }
                    } else {
                        draw_pill(ui, "虚拟标识", BG_CONTROL, TEXT_MUTED);
                    }

                    if path_link_label(ui, &node.path, 11.0, false, true) {
                        open_explorer_path = Some(node.path.clone());
                    }

                    ui.scope(|ui| {
                        ui.spacing_mut().button_padding = Vec2::new(7.0, 2.0);
                        if btn_tip(
                            ui.add(compact_btn(
                                "复制路径",
                                BG_CONTROL,
                                BORDER_CONTROL,
                                TEXT_SECONDARY,
                            )),
                            "复制完整路径",
                            "将该资产的完整系统路径或虚拟标识复制到剪贴板，便于粘贴到终端、脚本或资源管理器地址栏。",
                            "点击一键复制，底部通知栏会确认复制成功。",
                        )
                        .clicked()
                        {
                            copy_toast = Some((
                                node.path.clone(),
                                format!("已复制路径：{}", node.path),
                            ));
                        }
                        if btn_tip(
                            ui.add(compact_btn(
                                "建议实施步骤",
                                BG_CONTROL,
                                BORDER_CONTROL,
                                TEXT_PRIMARY,
                            )),
                            "打开建议实施步骤指南",
                            format!(
                                "弹出该资产在「{}」策略下的分步操作指南，展示风险说明、解锁方法及可复制终端命令。",
                                cur_action.label()
                            ),
                            "点击打开步骤弹窗；可导出 Markdown 指南或直接从弹窗底部进入五维风控预检。",
                        )
                        .clicked()
                        {
                            open_guide = true;
                        }
                    });
                });

                // 2. 核心属性指标带
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    ui.spacing_mut().item_spacing.y = 3.0;
                    detail_kv(ui, "所属环", node.ring.short_label(), accent);
                    detail_kv(ui, "规则来源", &node.provider_id, TEXT_PRIMARY);
                    detail_kv(ui, "物理占用", &format_bytes(node.disk_bytes), TEXT_PRIMARY);
                    if node.logical_bytes > 0 && node.logical_bytes != node.disk_bytes {
                        detail_kv(
                            ui,
                            "逻辑大小",
                            &format_bytes(node.logical_bytes),
                            TEXT_SECONDARY,
                        );
                    }
                    if node.reclaimable_bytes > 0 {
                        detail_kv(
                            ui,
                            "预计可回收",
                            &format_bytes(node.reclaimable_bytes),
                            ACCENT_EMERALD_TEXT,
                        );
                    }
                    if node.file_count > 0 {
                        detail_kv(
                            ui,
                            "文件/条目",
                            &node.file_count.to_string(),
                            TEXT_PRIMARY,
                        );
                    }
                    if node.cluster_waste_bytes > 0 {
                        detail_kv(
                            ui,
                            "NTFS 簇损耗",
                            &format_bytes(node.cluster_waste_bytes),
                            ACCENT_AMBER_TEXT,
                        );
                    }
                    if node.ntfs_compressed {
                        detail_kv(ui, "NTFS 压缩", "已启用", ACCENT_BLUE_TEXT);
                    }
                    if node.deep_latest_mtime > 0.0 {
                        detail_kv(
                            ui,
                            "末次改动",
                            &format_unix_mtime(node.deep_latest_mtime),
                            TEXT_SECONDARY,
                        );
                    }
                    if node.initial_tier != node.effective_tier {
                        detail_kv(
                            ui,
                            "恢复等级",
                            &format!(
                                "{} -> {} (风控提级)",
                                node.initial_tier.code(),
                                node.effective_tier.label()
                            ),
                            ACCENT_AMBER_TEXT,
                        );
                    } else {
                        detail_kv(
                            ui,
                            "恢复等级",
                            node.effective_tier.label(),
                            tier_badge_style(node.effective_tier).1,
                        );
                    }
                    let act_text = if cur_action != node.recommended_action {
                        format!(
                            "{} (推荐: {})",
                            cur_action.label(),
                            node.recommended_action.label()
                        )
                    } else {
                        cur_action.label().to_string()
                    };
                    detail_kv(ui, "当前策略", &act_text, action_badge_style(cur_action).1);
                    if let Some(keep_n) = node.retain_keep_n {
                        detail_kv(
                            ui,
                            "保留规则",
                            &format!("保留最新 {keep_n} 项"),
                            ACCENT_CYAN_TEXT,
                        );
                    }
                    if node.min_age_hours > 0 {
                        detail_kv(
                            ui,
                            "冷却阈值",
                            &format!("≥ {} 小时", node.min_age_hours),
                            TEXT_SECONDARY,
                        );
                    }
                    if node.clear_children_only {
                        detail_kv(
                            ui,
                            "清理方式",
                            "仅清空目录内容（保留空目录）",
                            TEXT_SECONDARY,
                        );
                    }
                    if !node.keep_file_globs.is_empty() {
                        detail_kv(
                            ui,
                            "强制保留交付物",
                            &node.keep_file_globs.join(", "),
                            ACCENT_EMERALD_TEXT,
                        );
                    }
                    if !node.children.is_empty() {
                        detail_kv(
                            ui,
                            "子资产",
                            &format!("{} 项（下方已列出）", node.children.len()),
                            ACCENT_BLUE_TEXT,
                        );
                    }
                });

                // 3. 完整诊断说明（不截断）
                if !node.notes.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        ui.label(
                            RichText::new("完整诊断:")
                                .color(TEXT_MUTED)
                                .size(11.0)
                                .strong(),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(&node.notes)
                                    .color(TEXT_PRIMARY)
                                    .size(11.0),
                            )
                            .selectable(true)
                            .wrap(),
                        );
                    });
                }

                // 4. 全部诊断警告 / 提示
                if !node.warnings.is_empty() {
                    for warn in &node.warnings {
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("• 风险/提示：{warn}"))
                                    .color(ACCENT_AMBER_TEXT)
                                    .size(11.0),
                            )
                            .selectable(true)
                            .wrap(),
                        );
                    }
                }

                // 5. 风控锁与保护证据明细
                if !node.lock_evidence.is_empty() {
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new(format!(
                            "风控锁与保护证据（共 {} 条）",
                            node.lock_evidence.len()
                        ))
                        .color(ACCENT_ROSE_TEXT)
                        .size(11.2)
                        .strong(),
                    );
                    for lk in &node.lock_evidence {
                        let (bg, fg, tag) = if lk.is_hard_blocker {
                            (ACCENT_ROSE_BG, ACCENT_ROSE_TEXT, "硬性阻断")
                        } else {
                            (ACCENT_AMBER_BG, ACCENT_AMBER_TEXT, "保护提示")
                        };
                        Frame::new()
                            .fill(bg)
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(8, 5))
                            .show(ui, |ui| {
                                ui.set_width((content_w - 16.0).max(260.0));
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    draw_pill(ui, tag, BG_INPUT, fg);
                                    ui.label(
                                        RichText::new(&lk.summary)
                                            .color(fg)
                                            .size(11.0)
                                            .strong(),
                                    );
                                    if let Some(pid) = lk.pid {
                                        let proc_txt = match (&lk.process_name, lk.parent_pid) {
                                            (Some(pn), Some(ppid)) => {
                                                format!("PID {pid} ({pn}, PPID {ppid})")
                                            }
                                            (Some(pn), None) => format!("PID {pid} ({pn})"),
                                            _ => format!("PID {pid}"),
                                        };
                                        ui.label(
                                            RichText::new(proc_txt)
                                                .monospace()
                                                .color(TEXT_SECONDARY)
                                                .size(10.3),
                                        );
                                    }
                                    if lk.is_orphan_reapable {
                                        draw_pill(
                                            ui,
                                            "僵尸孤儿可手动解锁",
                                            ACCENT_AMBER_BG,
                                            ACCENT_AMBER_TEXT,
                                        );
                                    }
                                    if let Some(cname) = &lk.container_name {
                                        ui.label(
                                            RichText::new(format!(
                                                "容器 {} ({})",
                                                cname,
                                                if lk.container_running {
                                                    "运行中"
                                                } else {
                                                    "已停止"
                                                }
                                            ))
                                            .color(TEXT_SECONDARY)
                                            .size(10.5),
                                        );
                                    }
                                });
                                if !lk.detail.is_empty() {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&lk.detail)
                                                .color(TEXT_SECONDARY)
                                                .size(10.8),
                                        )
                                        .selectable(true)
                                        .wrap(),
                                    );
                                }
                                if let Some(cmd) = &lk.command_line {
                                    if !cmd.is_empty() {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(format!("命令行: {cmd}"))
                                                    .monospace()
                                                    .color(TEXT_MUTED)
                                                    .size(10.2),
                                            )
                                            .selectable(true)
                                            .wrap(),
                                        );
                                    }
                                }
                                if let Some(rf) = &lk.ref_file {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 4.0;
                                        ui.label(
                                            RichText::new("引用文件:")
                                                .color(TEXT_MUTED)
                                                .size(10.3),
                                        );
                                        if path_link_label(ui, rf, 10.3, false, true) {
                                            open_explorer_path = Some(rf.clone());
                                        }
                                        if let Some(rl) = lk.ref_line {
                                            let sn = lk.ref_snippet.as_deref().unwrap_or("");
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(format!(":{rl} -> {sn}"))
                                                        .monospace()
                                                        .color(ACCENT_AMBER_TEXT)
                                                        .size(10.3),
                                                )
                                                .selectable(true)
                                                .wrap(),
                                            );
                                        }
                                    });
                                }
                            });
                    }
                }

                // 6. 扩展元数据（命令、关联系统路径、Docker Bind-Mount 等）
                if !node.metadata.is_empty() {
                    if let Some(cli) = node.metadata.get("docker_cli_hint") {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            ui.label(
                                RichText::new("参考命令:")
                                    .color(TEXT_MUTED)
                                    .size(10.8)
                                    .strong(),
                            );
                            Frame::new()
                                .fill(BG_INPUT)
                                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                .corner_radius(CornerRadius::same(4))
                                .inner_margin(Margin::symmetric(7, 2))
                                .show(ui, |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(cli)
                                                .monospace()
                                                .color(ACCENT_CYAN_TEXT)
                                                .size(10.8),
                                        )
                                        .selectable(true),
                                    );
                                });
                            ui.scope(|ui| {
                                ui.spacing_mut().button_padding = Vec2::new(6.0, 2.0);
                                if btn_tip(
                                    ui.add(compact_btn(
                                        "复制命令",
                                        ACCENT_BLUE_BG,
                                        ACCENT_BLUE,
                                        ACCENT_BLUE_TEXT,
                                    )),
                                    "复制参考命令",
                                    "将左侧参考 CLI 命令复制到系统剪贴板，不会自动在后台执行。",
                                    "点击复制后粘贴到 PowerShell 或终端中按需运行。",
                                )
                                .clicked()
                                {
                                    copy_toast = Some((
                                        cli.clone(),
                                        format!("已复制命令到剪贴板：{cli}"),
                                    ));
                                }
                            });
                        });
                    }

                    // 关联的系统路径（例如 Git 主仓 / 关联 docker_data.vhdx）
                    for (key, label) in [
                        ("main_repo", "关联 Git 主仓:"),
                        ("docker_vhdx_path", "关联虚拟磁盘:"),
                    ] {
                        if let Some(val) = node.metadata.get(key) {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0;
                                ui.label(
                                    RichText::new(label)
                                        .color(TEXT_MUTED)
                                        .size(10.8)
                                        .strong(),
                                );
                                if path_link_label(ui, val, 10.8, false, true) {
                                    open_explorer_path = Some(val.clone());
                                }
                            });
                        }
                    }

                    // 其余标量元数据
                    let mut scalar_items: Vec<(String, String)> = Vec::new();
                    let known_order = [
                        ("docker_kind", "Docker 类别"),
                        ("docker_total_count", "总条目"),
                        ("docker_active_count", "活跃条目"),
                        ("docker_size_raw", "Docker 统计占用"),
                        ("docker_reclaimable_raw", "Docker 统计可回收"),
                        ("docker_running_mounts", "运行中 Bind-Mount"),
                        ("distro_name", "WSL 发行版"),
                        ("sparse_vhd_enabled", "WSL sparseVhd"),
                        ("internal_used_bytes", "虚拟盘内部已用"),
                        ("kept_count", "保留项数"),
                        ("evictable_count", "可裁剪项数"),
                    ];
                    for (k, lbl) in known_order {
                        if let Some(v) = node.metadata.get(k) {
                            let formatted = match k {
                                "sparse_vhd_enabled" => {
                                    if v == "true" {
                                        "已开启".into()
                                    } else {
                                        "未开启".into()
                                    }
                                }
                                "internal_used_bytes" => v
                                    .parse::<u64>()
                                    .map(format_bytes)
                                    .unwrap_or_else(|_| v.clone()),
                                _ => v.clone(),
                            };
                            scalar_items.push((lbl.to_string(), formatted));
                        }
                    }
                    let mut extra_keys: Vec<&String> = node
                        .metadata
                        .keys()
                        .filter(|k| {
                            !matches!(
                                k.as_str(),
                                "docker_cli_hint"
                                    | "docker_bind_mounts_json"
                                    | "docker_vhdx_path"
                                    | "main_repo"
                                    | "docker_kind"
                                    | "docker_total_count"
                                    | "docker_active_count"
                                    | "docker_size_raw"
                                    | "docker_reclaimable_raw"
                                    | "docker_running_mounts"
                                    | "distro_name"
                                    | "sparse_vhd_enabled"
                                    | "internal_used_bytes"
                                    | "kept_count"
                                    | "evictable_count"
                            )
                        })
                        .collect();
                    extra_keys.sort();
                    for k in extra_keys {
                        if let Some(v) = node.metadata.get(k) {
                            scalar_items.push((k.clone(), v.clone()));
                        }
                    }

                    if !scalar_items.is_empty() {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 12.0;
                            ui.spacing_mut().item_spacing.y = 2.0;
                            for (k, v) in scalar_items {
                                if is_system_path(&v) {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 4.0;
                                        ui.label(
                                            RichText::new(format!("{k}:"))
                                                .color(TEXT_MUTED)
                                                .size(10.5),
                                        );
                                        if path_link_label(ui, &v, 10.5, false, true) {
                                            open_explorer_path = Some(v.clone());
                                        }
                                    });
                                } else {
                                    detail_kv(ui, &k, &v, TEXT_SECONDARY);
                                }
                            }
                        });
                    }

                    // Docker 容器 Bind-Mount 宿主机路径列表（每条宿主机路径可直接点开 Explorer 定位）
                    if let Some(mounts_raw) = node.metadata.get("docker_bind_mounts_json") {
                        if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(mounts_raw)
                        {
                            if !arr.is_empty() {
                                let list_key = format!("mounts:{}", node.id);
                                let show_all = self.expanded_detail_lists.contains(&list_key);
                                let default_limit = 12usize;
                                let limit = if show_all { arr.len() } else { default_limit };

                                ui.add_space(2.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.label(
                                        RichText::new(format!(
                                            "受保护的容器 Bind-Mount 宿主机路径（共 {} 处，点击路径可定位打开）",
                                            arr.len()
                                        ))
                                        .color(ACCENT_AMBER_TEXT)
                                        .size(11.0)
                                        .strong(),
                                    );
                                    if arr.len() > default_limit {
                                        ui.scope(|ui| {
                                            ui.spacing_mut().button_padding = Vec2::new(6.0, 1.5);
                                            let lbl = if show_all {
                                                "收起列表".into()
                                            } else {
                                                format!("展开全部 {} 处", arr.len())
                                            };
                                            if btn_tip(
                                                ui.add(compact_btn(
                                                    &lbl,
                                                    BG_CONTROL,
                                                    BORDER_CONTROL,
                                                    TEXT_SECONDARY,
                                                )),
                                                if show_all {
                                                    "收起容器挂载列表"
                                                } else {
                                                    "展开全部容器挂载路径"
                                                },
                                                format!(
                                                    "切换展示全部 {} 处受 Docker 容器 Bind-Mount 保护的宿主机路径，方便排查占用来源。",
                                                    arr.len()
                                                ),
                                                "点击展开或收起列表；列表中每条蓝色宿主机路径均可直接点击在 Explorer 中定位。",
                                            )
                                            .clicked()
                                            {
                                                toggle_list_key = Some(list_key.clone());
                                            }
                                        });
                                    }
                                });

                                Frame::new()
                                    .fill(BG_INPUT)
                                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                    .corner_radius(CornerRadius::same(6))
                                    .inner_margin(Margin::symmetric(8, 6))
                                    .show(ui, |ui| {
                                        ui.set_width((content_w - 16.0).max(260.0));
                                        ui.spacing_mut().item_spacing.y = 3.0;
                                        for item in arr.iter().take(limit) {
                                            let cname = item
                                                .get("container")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("container");
                                            let state = item
                                                .get("state")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("unknown");
                                            let running = item
                                                .get("running")
                                                .and_then(|v| v.as_bool())
                                                .unwrap_or(false);
                                            let host = item
                                                .get("host")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("");
                                            let dest = item
                                                .get("dest")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("");

                                            ui.horizontal_wrapped(|ui| {
                                                ui.spacing_mut().item_spacing.x = 5.0;
                                                let (s_bg, s_fg, s_txt) = if running {
                                                    (
                                                        ACCENT_EMERALD_BG,
                                                        ACCENT_EMERALD_TEXT,
                                                        "运行中",
                                                    )
                                                } else {
                                                    (BG_CONTROL, TEXT_MUTED, state)
                                                };
                                                draw_pill(ui, s_txt, s_bg, s_fg);
                                                ui.label(
                                                    RichText::new(cname)
                                                        .color(TEXT_PRIMARY)
                                                        .size(10.5)
                                                        .strong(),
                                                );
                                                if path_link_label(ui, host, 10.5, false, true) {
                                                    open_explorer_path = Some(host.to_string());
                                                }
                                                if !dest.is_empty() {
                                                    ui.label(
                                                        RichText::new(format!("-> {dest}"))
                                                            .monospace()
                                                            .color(TEXT_MUTED)
                                                            .size(10.2),
                                                    );
                                                }
                                            });
                                        }
                                        if !show_all && arr.len() > default_limit {
                                            ui.label(
                                                RichText::new(format!(
                                                    "... 还有 {} 处挂载未展开",
                                                    arr.len() - default_limit
                                                ))
                                                .color(TEXT_MUTED)
                                                .size(10.3),
                                            );
                                        }
                                    });
                            }
                        }
                    }
                }

                // 7. 涉及成员路径明细（每条系统路径可直接点开 Explorer 定位）
                if !node.member_paths.is_empty() {
                    let list_key = format!("members:{}", node.id);
                    let show_all = self.expanded_detail_lists.contains(&list_key);
                    let default_limit = 15usize;
                    let limit = if show_all {
                        node.member_paths.len()
                    } else {
                        default_limit
                    };

                    ui.add_space(2.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.label(
                            RichText::new(format!(
                                "涉及成员路径明细（共 {} 项，点击路径可用 Explorer 定位）",
                                node.member_paths.len()
                            ))
                            .color(TEXT_SECONDARY)
                            .size(11.0)
                            .strong(),
                        );
                        if node.member_paths.len() > default_limit {
                            ui.scope(|ui| {
                                ui.spacing_mut().button_padding = Vec2::new(6.0, 1.5);
                                let lbl = if show_all {
                                    "收起列表".into()
                                } else {
                                    format!("展开全部 {} 项", node.member_paths.len())
                                };
                                if btn_tip(
                                    ui.add(compact_btn(
                                        &lbl,
                                        BG_CONTROL,
                                        BORDER_CONTROL,
                                        TEXT_SECONDARY,
                                    )),
                                    if show_all {
                                        "收起成员路径列表"
                                    } else {
                                        "展开全部成员路径"
                                    },
                                    format!(
                                        "切换展示该聚合资产包含的全部 {} 条实际文件或目录路径，便于清理前逐条核验。",
                                        node.member_paths.len()
                                    ),
                                    "点击展开或收起列表；点击列表中任意蓝色路径即可用 Explorer 定位查看。",
                                )
                                .clicked()
                                {
                                    toggle_list_key = Some(list_key.clone());
                                }
                            });
                        }
                    });

                    Frame::new()
                        .fill(BG_INPUT)
                        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            ui.set_width((content_w - 16.0).max(260.0));
                            ui.spacing_mut().item_spacing.y = 2.0;
                            for (idx, mp) in node.member_paths.iter().take(limit).enumerate() {
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    ui.label(
                                        RichText::new(format!("{}.", idx + 1))
                                            .monospace()
                                            .color(TEXT_MUTED)
                                            .size(10.2),
                                    );
                                    if path_link_label(ui, mp, 10.5, false, true) {
                                        open_explorer_path = Some(mp.clone());
                                    }
                                });
                            }
                            if !show_all && node.member_paths.len() > default_limit {
                                ui.label(
                                    RichText::new(format!(
                                        "... 以及其余 {} 项",
                                        node.member_paths.len() - default_limit
                                    ))
                                    .color(TEXT_MUTED)
                                    .size(10.3),
                                );
                            }
                        });
                }
            });

        // 左侧环色竖条 + 底部分割线
        let dr = frame_resp.response.rect;
        let bar_x = dr.left() + (left_margin as f32 - 12.0).max(8.0);
        ui.painter().rect_filled(
            Rect::from_min_max(
                Pos2::new(bar_x, dr.top() + 4.0),
                Pos2::new(bar_x + 2.5, dr.bottom() - 4.0),
            ),
            CornerRadius::same(2),
            Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 165),
        );
        ui.painter().line_segment(
            [Pos2::new(dr.left(), dr.bottom()), Pos2::new(dr.right(), dr.bottom())],
            Stroke::new(1.0, BORDER_SUBTLE),
        );

        if let Some(target_path) = open_explorer_path {
            self.open_path_in_explorer(&target_path);
        }
        if let Some((text, toast)) = copy_toast {
            ctx.copy_text(text);
            self.set_simple_toast(toast, ACCENT_EMERALD_TEXT);
        }
        if open_guide {
            self.open_action_guide(node.clone(), cur_action);
        }
        if let Some(k) = toggle_list_key {
            if self.expanded_detail_lists.contains(&k) {
                self.expanded_detail_lists.remove(&k);
            } else {
                self.expanded_detail_lists.insert(k);
            }
            ctx.request_repaint();
        }
    }

    fn toggle_select_by_tier_or_action(
        &mut self,
        tier: Option<RestoreCostTier>,
        action: Option<GovernanceAction>,
    ) -> bool {
        let Some(report) = self.gov_report.clone() else {
            return false;
        };
        let targets = collect_quick_select_targets(
            &report.nodes,
            self.drive_filter.as_deref(),
            tier,
            action,
        );
        toggle_quick_select(
            &targets,
            &mut self.selected_nodes,
            &mut self.node_action_overrides,
        )
    }
}
