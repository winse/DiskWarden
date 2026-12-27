//! 筛选五环节点、展开子项与可见行。仅依赖扫描快照和筛选状态。
use crate::foundation::platform_fs::extract_drive_key;
use crate::foundation::types::{GovernanceNode, RestoreCostTier, RingKind};
use crate::gui::TierFilter;
use std::collections::HashSet;

/// 判断治理节点本身是否归属指定驱动器（支持主路径、聚合 member_paths 与 Docker 虚拟节点关联的 docker_vhdx_path）
pub fn node_belongs_to_drive(node: &GovernanceNode, target_drive: &str) -> bool {
    let Some(target) = extract_drive_key(target_drive) else {
        return true;
    };
    use crate::foundation::platform_fs::path_belongs_to_drive;
    path_belongs_to_drive(&node.path, &target)
        || node.member_paths.iter().any(|p| path_belongs_to_drive(p, &target))
        || node.metadata.get("docker_vhdx_path").is_some_and(|p| path_belongs_to_drive(p, &target))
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

/// 收集当前筛选条件下表格顶层应展示的全部节点：
/// 当用户聚焦「临时与构建缓存 (R3)」环时，除独立 R3 节点外，同步平铺展示所有第二环沙盒/Worktree 内部的构建缓存，
/// 让用户可以免逐个展开沙盒、一次性查看并批量清理全部构建缓存（绝不误触沙盒本身）。
pub fn collect_filtered_top_nodes<'a>(
    nodes: &'a [GovernanceNode],
    ring_filter: Option<RingKind>,
    tier_filter: TierFilter,
    drive_filter: Option<&str>,
    search: &str,
) -> Vec<&'a GovernanceNode> {
    let mut top: Vec<&'a GovernanceNode> = nodes
        .iter()
        .filter(|n| node_matches_filters(n, ring_filter, tier_filter, drive_filter, search))
        .collect();

    if ring_filter == Some(RingKind::PatternAndCaches) {
        for n in nodes {
            if n.ring != RingKind::AgentSprawl || n.children.is_empty() {
                continue;
            }
            for child in &n.children {
                if node_matches_filters(child, ring_filter, tier_filter, drive_filter, search) {
                    top.push(child);
                }
            }
        }
    }

    top.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.disk_bytes.cmp(&a.disk_bytes))
    });
    top
}

/// 判定已展开父节点下的子节点是否应显示（当环筛选锁定父节点所属环时，允许展开查看其跨环子资产如沙盒内 R3 构建缓存）
pub fn child_matches_ring_filters(
    parent: &GovernanceNode,
    child: &GovernanceNode,
    ring_filter: Option<RingKind>,
    tier_filter: TierFilter,
    drive_filter: Option<&str>,
    search: &str,
) -> bool {
    let eff_ring = if ring_filter == Some(parent.ring) {
        None
    } else {
        ring_filter
    };
    node_matches_filters(child, eff_ring, tier_filter, drive_filter, search)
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
    let top = collect_filtered_top_nodes(nodes, ring_filter, tier_filter, drive_filter, search);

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
                if child_matches_ring_filters(
                    node,
                    child,
                    ring_filter,
                    tier_filter,
                    drive_filter,
                    search,
                ) {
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
