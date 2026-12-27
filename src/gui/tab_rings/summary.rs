//! 分盘视图。物理文件与回收量的归属由 domains 统一计算。
use super::filters::node_belongs_to_drive;
use crate::foundation::platform_fs::extract_drive_key;
use crate::foundation::types::{FullGovernanceReport, GovernanceNode, RestoreCostTier, RingKind, RingSummary};

/// 按当前磁盘筛选范围实时汇总的五环与恢复等级统计视图（含沙盒内部构建缓存专项透视统计，不重复计入总占用）
#[derive(Debug, Clone, Default)]
pub struct ScopedRingStats {
    pub ring_summaries: Vec<RingSummary>,
    pub total_disk_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub total_l0_reclaimable_bytes: u64,
    pub total_l2_reclaimable_bytes: u64,
    pub total_l3_protected_bytes: u64,
    pub locked_count: usize,
    /// 第二环 Agent 沙盒/Worktree 内部检出的构建缓存统计（用于第三环胶囊与视图展示，绝不重复计入总磁盘占用）
    pub sandbox_cache_count: usize,
    pub sandbox_cache_disk_bytes: u64,
    pub sandbox_cache_reclaimable_bytes: u64,
    pub sandbox_cache_l0_bytes: u64,
    pub sandbox_cache_l2_bytes: u64,
    pub sandbox_cache_l3_bytes: u64,
    pub sandbox_cache_locked_count: usize,
}

impl ScopedRingStats {
    pub fn ring_summary(&self, ring: RingKind) -> Option<&RingSummary> {
        self.ring_summaries.iter().find(|s| s.ring == ring.code())
    }

    /// 获取当前五环筛选范围内的恢复等级统计：(l0_bytes, l2_bytes, l3_bytes, locked_count)
    pub fn tier_breakdown(&self, ring_filter: Option<RingKind>) -> (u64, u64, u64, usize) {
        if let Some(rk) = ring_filter {
            let (base_l0, base_l2, base_l3, base_locked) = self
                .ring_summary(rk)
                .map(|s| (s.l0_bytes, s.l2_bytes, s.l3_bytes, s.locked_count))
                .unwrap_or((0, 0, 0, 0));
            if rk == RingKind::PatternAndCaches {
                (
                    base_l0.saturating_add(self.sandbox_cache_l0_bytes),
                    base_l2.saturating_add(self.sandbox_cache_l2_bytes),
                    base_l3.saturating_add(self.sandbox_cache_l3_bytes),
                    base_locked.saturating_add(self.sandbox_cache_locked_count),
                )
            } else {
                (base_l0, base_l2, base_l3, base_locked)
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

fn collect_sandbox_cache_rollup_for_drive(
    nodes: &[GovernanceNode],
    target_drive: Option<&str>,
) -> (usize, u64, u64, u64, u64, u64, usize) {
    let mut cnt = 0usize;
    let mut disk = 0u64;
    let mut rec = 0u64;
    let mut l0 = 0u64;
    let mut l2 = 0u64;
    let mut l3 = 0u64;
    let mut locked = 0usize;

    for n in nodes {
        if n.ring != RingKind::AgentSprawl || n.children.is_empty() {
            continue;
        }
        for c in &n.children {
            if let Some(td) = target_drive {
                if !node_belongs_to_drive(c, td) {
                    continue;
                }
            }
            cnt += 1;
            disk = disk.saturating_add(c.disk_bytes);
            rec = rec.saturating_add(c.reclaimable_bytes);
            if c.has_hard_blocker() {
                locked += 1;
            }
            match c.effective_tier {
                RestoreCostTier::L0 => l0 = l0.saturating_add(c.reclaimable_bytes),
                RestoreCostTier::L2 => l2 = l2.saturating_add(c.reclaimable_bytes),
                RestoreCostTier::L3 => l3 = l3.saturating_add(c.disk_bytes),
            }
        }
    }
    (cnt, disk, rec, l0, l2, l3, locked)
}

/// 按选定磁盘实时汇总五环占比与三级清理数据；未筛选磁盘时直接沿用全景报告汇总
pub fn summarize_report_for_drive(
    report: &FullGovernanceReport,
    drive_filter: Option<&str>,
) -> ScopedRingStats {
    let Some(target_drive) = drive_filter.and_then(extract_drive_key) else {
        let locked_count = report.ring_summaries.iter().map(|s| s.locked_count).sum();
        let (sb_cnt, sb_disk, sb_rec, sb_l0, sb_l2, sb_l3, sb_locked) =
            collect_sandbox_cache_rollup_for_drive(&report.nodes, None);
        return ScopedRingStats {
            ring_summaries: report.ring_summaries.clone(),
            total_disk_bytes: report.total_disk_bytes,
            total_reclaimable_bytes: report.total_reclaimable_bytes,
            total_l0_reclaimable_bytes: report.total_l0_reclaimable_bytes,
            total_l2_reclaimable_bytes: report.total_l2_reclaimable_bytes,
            total_l3_protected_bytes: report.total_l3_protected_bytes,
            locked_count,
            sandbox_cache_count: sb_cnt,
            sandbox_cache_disk_bytes: sb_disk,
            sandbox_cache_reclaimable_bytes: sb_rec,
            sandbox_cache_l0_bytes: sb_l0,
            sandbox_cache_l2_bytes: sb_l2,
            sandbox_cache_l3_bytes: sb_l3,
            sandbox_cache_locked_count: sb_locked,
        };
    };

    let ring_summaries = crate::domains::scoped_summaries(
        &report.nodes, &report.ring_summaries, Some(&target_drive),
    );
    let total_disk_bytes = ring_summaries.iter().map(|s| s.total_disk_bytes).sum();
    let total_reclaimable_bytes = ring_summaries
        .iter()
        .map(|s| s.total_reclaimable_bytes)
        .sum();
    let total_l0_reclaimable_bytes = ring_summaries.iter().map(|s| s.l0_bytes).sum();
    let total_l2_reclaimable_bytes = ring_summaries.iter().map(|s| s.l2_bytes).sum();
    let total_l3_protected_bytes = ring_summaries.iter().map(|s| s.l3_bytes).sum();
    let locked_count = ring_summaries.iter().map(|s| s.locked_count).sum();
    let (sb_cnt, sb_disk, sb_rec, sb_l0, sb_l2, sb_l3, sb_locked) =
        collect_sandbox_cache_rollup_for_drive(&report.nodes, Some(&target_drive));

    ScopedRingStats {
        ring_summaries,
        total_disk_bytes,
        total_reclaimable_bytes,
        total_l0_reclaimable_bytes,
        total_l2_reclaimable_bytes,
        total_l3_protected_bytes,
        locked_count,
        sandbox_cache_count: sb_cnt,
        sandbox_cache_disk_bytes: sb_disk,
        sandbox_cache_reclaimable_bytes: sb_rec,
        sandbox_cache_l0_bytes: sb_l0,
        sandbox_cache_l2_bytes: sb_l2,
        sandbox_cache_l3_bytes: sb_l3,
        sandbox_cache_locked_count: sb_locked,
    }
}
