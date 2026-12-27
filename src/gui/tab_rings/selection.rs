//! 勾选冲突、批量策略与预检候选。
use super::filters::node_belongs_to_drive;
use crate::domains::agent_sprawl::sandbox_caches::{is_sandbox_cache_node, META_SANDBOX_ROOT};
use crate::foundation::platform_fs::{is_path_same_or_descendant, is_system_path, normalize_path_key};
use crate::foundation::types::{GovernanceAction, GovernanceNode, RestoreCostTier, RingKind};
use std::collections::HashMap;

/// 判断指定治理策略是否会整体移除/迁移目标目录（用于防止同时勾选父沙盒与子构建缓存造成冲突或重复统计）
pub fn is_whole_path_removal_action(action: GovernanceAction) -> bool {
    matches!(
        action,
        GovernanceAction::FastPurge
            | GovernanceAction::SameVolumeTrash
            | GovernanceAction::SafeQuarantine
            | GovernanceAction::RelocateJunction
    )
}

/// 勾选单个节点并自动消解父沙盒与内部构建缓存的互斥冲突：
/// - 勾选整沙盒删除/暂存/隔离/迁移时，自动取消其内部构建缓存子节点勾选；
/// - 勾选沙盒内部构建缓存子节点时，若父沙盒已勾选整目录移除/迁移则自动取消父沙盒勾选。
pub fn select_node_resolving_conflicts(
    node: &GovernanceNode,
    action: GovernanceAction,
    selected_nodes: &mut HashMap<String, (GovernanceNode, GovernanceAction)>,
) {
    if node.ring == RingKind::AgentSprawl
        && !node.children.is_empty()
        && is_whole_path_removal_action(action)
    {
        for child in &node.children {
            selected_nodes.remove(&child.id);
        }
    } else if is_sandbox_cache_node(node) {
        let sb_root_key = node
            .metadata
            .get(META_SANDBOX_ROOT)
            .map(|r| normalize_path_key(std::path::Path::new(r)));
        let node_path = std::path::Path::new(&node.path);
        selected_nodes.retain(|_, (existing, existing_act)| {
            if existing.ring != RingKind::AgentSprawl || !is_whole_path_removal_action(*existing_act)
            {
                return true;
            }
            let ex_path = std::path::Path::new(&existing.path);
            let same_root = sb_root_key
                .as_deref()
                .map(|k| normalize_path_key(ex_path) == k)
                .unwrap_or(false);
            !(same_root || is_path_same_or_descendant(node_path, ex_path))
        });
    }
    selected_nodes.insert(node.id.clone(), (node.clone(), action));
}

/// 预检前防御性去重：若批次中同时包含整目录移除/迁移的祖先路径及其子孙路径，自动剔除冗余子孙条目避免重复计费与执行报错
pub fn deduplicate_conflicting_exec_entries(
    entries: Vec<(GovernanceNode, GovernanceAction)>,
) -> (Vec<(GovernanceNode, GovernanceAction)>, usize) {
    let whole_ancestors: Vec<(String, std::path::PathBuf)> = entries
        .iter()
        .filter(|(n, act)| {
            is_whole_path_removal_action(*act)
                && n.member_paths.is_empty()
                && !n.clear_children_only
                && is_system_path(&n.path)
        })
        .map(|(n, _)| {
            let pb = std::path::PathBuf::from(&n.path);
            (normalize_path_key(&pb), pb)
        })
        .collect();
    if whole_ancestors.is_empty() {
        return (entries, 0);
    }

    let mut kept = Vec::with_capacity(entries.len());
    let mut dropped = 0usize;
    for (node, act) in entries {
        if is_system_path(&node.path) {
            let np = std::path::Path::new(&node.path);
            let nk = normalize_path_key(np);
            let subsumed = whole_ancestors
                .iter()
                .any(|(ak, ap)| *ak != nk && is_path_same_or_descendant(np, ap));
            if subsumed {
                dropped += 1;
                continue;
            }
        }
        kept.push((node, act));
    }
    (kept, dropped)
}

/// 收集一键勾选规则命中的全部叶子治理节点（自动展开第一环客户端子节点与第二环沙盒 L0/裁剪构建缓存子节点、跳过硬阻断节点，并遵循当前磁盘过滤）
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
        if !n.children.is_empty()
            && n.ring == RingKind::AgentSprawl
            && (tier == Some(RestoreCostTier::L0)
                || action == Some(GovernanceAction::RetainLatestN))
        {
            stack.extend(n.children.iter());
            continue;
        }
        if n.has_hard_blocker() || n.recommended_action == GovernanceAction::ManualOnly {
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

/// 收集单个 Agent 沙盒 / Git Worktree 内所有无硬阻断且可单独清理的构建缓存子节点（绝不含父沙盒本身）
pub fn collect_cleanable_children_of_sandbox<'a>(
    sandbox: &'a GovernanceNode,
) -> Vec<&'a GovernanceNode> {
    sandbox
        .children
        .iter()
        .filter(|c| {
            !c.has_hard_blocker()
                && c.recommended_action != GovernanceAction::ManualOnly
                && c.reclaimable_bytes > 0
        })
        .collect()
}

/// 收集当前磁盘范围内全部 Agent 沙盒 / Git Worktree 内部无硬阻断、可单独清理的构建缓存子节点（绝不选中父沙盒本身）
pub fn collect_sandbox_cache_targets<'a>(
    nodes: &'a [GovernanceNode],
    drive_filter: Option<&str>,
) -> Vec<&'a GovernanceNode> {
    let mut out = Vec::new();
    for n in nodes {
        if n.ring != RingKind::AgentSprawl || n.children.is_empty() {
            continue;
        }
        for c in collect_cleanable_children_of_sandbox(n) {
            if let Some(df) = drive_filter {
                if !node_belongs_to_drive(c, df) {
                    continue;
                }
            }
            out.push(c);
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

/// 切换一键勾选规则对应的目标集合：若已全选则仅取消该批次勾选，否则全选该批次并消解父子冲突；返回切换后是否处于激活态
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
            let act = effective_node_action(n, node_action_overrides);
            select_node_resolving_conflicts(n, act, selected_nodes);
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

/// 批量修改治理策略执行结果统计
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchStrategyOutcome {
    pub updated: usize,
    pub unchanged: usize,
    pub skipped_unsupported: usize,
}

const CANONICAL_BATCH_ACTIONS: [GovernanceAction; 13] = [
    GovernanceAction::SameVolumeTrash,
    GovernanceAction::FastPurge,
    GovernanceAction::RetainLatestN,
    GovernanceAction::NtfsLzxCompress,
    GovernanceAction::NtfsCompress,
    GovernanceAction::RelocateJunction,
    GovernanceAction::SafeQuarantine,
    GovernanceAction::HardlinkDedup,
    GovernanceAction::SqliteVacuum,
    GovernanceAction::CursorKvPruneRebuild,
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
