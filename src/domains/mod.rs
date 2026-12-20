pub mod agent_sprawl;
pub mod agent_state;
pub mod container_vhdx;
pub mod model_hub;
pub mod pattern_and_caches;

use crate::config::DiskWardenConfig;
use crate::domains::agent_sprawl::AgentSprawlDomain;
use crate::domains::agent_state::AgentStateDomain;
use crate::domains::container_vhdx::ContainerVhdxDomain;
use crate::domains::model_hub::ModelHubDomain;
use crate::domains::pattern_and_caches::PatternAndCachesDomain;
use crate::foundation::discovery::{AutoDiscovery, DiscoveredEnvironment};
use crate::foundation::guard::SafetyGuard;
use crate::foundation::platform_fs::list_disk_drives;
use crate::foundation::types::{
    DriveWatermarkStatus, FullGovernanceReport, GovernanceNode, GuardianConfig, RestoreCostTier,
    RingKind, RingSummary, RulesConfig,
};
use chrono::Utc;
use rayon::prelude::*;
use std::env;
use std::time::Instant;

/// 五环治理业务域统一接口
pub trait CleanupDomainProvider: Send + Sync {
    fn ring(&self) -> RingKind;

    fn scan(
        &self,
        config: &DiskWardenConfig,
        rules: &RulesConfig,
        env: &DiscoveredEnvironment,
        guard: &SafetyGuard,
    ) -> Vec<GovernanceNode>;
}

/// 五环编排注册中心：并发调度所有启用的治理环，汇总水位、四级恢复成本统计与全景报告
pub struct RingRegistry {
    providers: Vec<Box<dyn CleanupDomainProvider>>,
}

impl RingRegistry {
    pub fn default_all(include_optional_clients: bool) -> Self {
        Self {
            providers: vec![
                Box::new(AgentStateDomain {
                    include_optional: include_optional_clients,
                    tool_filter: None,
                }),
                Box::new(AgentSprawlDomain::default()),
                Box::new(PatternAndCachesDomain::default()),
                Box::new(ModelHubDomain::default()),
                Box::new(ContainerVhdxDomain::default()),
            ],
        }
    }

    pub fn with_providers(providers: Vec<Box<dyn CleanupDomainProvider>>) -> Self {
        Self { providers }
    }

    pub fn scan_rings(
        &self,
        config: &DiskWardenConfig,
        rules: &RulesConfig,
        guardian_cfg: &GuardianConfig,
        ring_filter: Option<&[RingKind]>,
        enable_restart_manager: bool,
    ) -> FullGovernanceReport {
        let t0 = Instant::now();
        let env_info = AutoDiscovery::discover(config, rules);
        let guard = SafetyGuard::capture(rules, enable_restart_manager);
        self.scan_rings_with_ctx(config, rules, guardian_cfg, &env_info, &guard, ring_filter, t0)
    }

    /// 流式并发扫描五环：每完成一个环立刻回调 `on_ring_done`，最后返回完整汇总报告（让 GUI 首屏秒级出数）
    pub fn scan_rings_progressive<F>(
        &self,
        config: &DiskWardenConfig,
        rules: &RulesConfig,
        guardian_cfg: &GuardianConfig,
        ring_filter: Option<&[RingKind]>,
        enable_restart_manager: bool,
        on_ring_done: F,
    ) -> FullGovernanceReport
    where
        F: Fn(RingKind, RingSummary, Vec<GovernanceNode>) + Send + Sync,
    {
        let t0 = Instant::now();
        let env_info = AutoDiscovery::discover(config, rules);
        let guard = SafetyGuard::capture(rules, enable_restart_manager);

        let active_providers: Vec<&Box<dyn CleanupDomainProvider>> = self
            .providers
            .iter()
            .filter(|p| {
                ring_filter
                    .map(|f| f.is_empty() || f.contains(&p.ring()))
                    .unwrap_or(true)
            })
            .collect();

        let per_ring: Vec<(RingKind, RingSummary, Vec<GovernanceNode>)> = active_providers
            .par_iter()
            .map(|p| {
                let ring = p.ring();
                let nodes = p.scan(config, rules, &env_info, &guard);
                let sum = summarize_ring(ring, &nodes);
                on_ring_done(ring, sum.clone(), nodes.clone());
                (ring, sum, nodes)
            })
            .collect();

        let mut all_nodes = Vec::new();
        let mut summaries = Vec::new();
        for (_ring, sum, nodes) in per_ring {
            summaries.push(sum);
            all_nodes.extend(nodes);
        }

        build_full_report(t0, guardian_cfg, &env_info, summaries, all_nodes)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn scan_rings_with_ctx(
        &self,
        config: &DiskWardenConfig,
        rules: &RulesConfig,
        guardian_cfg: &GuardianConfig,
        env_info: &DiscoveredEnvironment,
        guard: &SafetyGuard,
        ring_filter: Option<&[RingKind]>,
        t0: Instant,
    ) -> FullGovernanceReport {
        let active_providers: Vec<&Box<dyn CleanupDomainProvider>> = self
            .providers
            .iter()
            .filter(|p| {
                ring_filter
                    .map(|f| f.is_empty() || f.contains(&p.ring()))
                    .unwrap_or(true)
            })
            .collect();

        let per_ring: Vec<(RingKind, Vec<GovernanceNode>)> = active_providers
            .par_iter()
            .map(|p| (p.ring(), p.scan(config, rules, env_info, guard)))
            .collect();

        let mut all_nodes = Vec::new();
        let mut summaries = Vec::new();

        for (ring, nodes) in per_ring {
            let sum = summarize_ring(ring, &nodes);
            summaries.push(sum);
            all_nodes.extend(nodes);
        }

        build_full_report(t0, guardian_cfg, env_info, summaries, all_nodes)
    }
}

fn build_full_report(
    t0: Instant,
    guardian_cfg: &GuardianConfig,
    env_info: &DiscoveredEnvironment,
    summaries: Vec<RingSummary>,
    all_nodes: Vec<GovernanceNode>,
) -> FullGovernanceReport {
    let drives: Vec<DriveWatermarkStatus> = list_disk_drives()
        .iter()
        .map(|d| {
            DriveWatermarkStatus::from_drive(
                d,
                guardian_cfg.warning_free_gb,
                guardian_cfg.critical_free_gb,
            )
        })
        .collect();

    let total_disk_bytes: u64 = summaries.iter().map(|s| s.total_disk_bytes).sum();
    let total_reclaimable_bytes: u64 = summaries.iter().map(|s| s.total_reclaimable_bytes).sum();
    let total_l0_reclaimable_bytes: u64 = summaries.iter().map(|s| s.l0_bytes).sum();
    let total_l1_reclaimable_bytes: u64 = summaries.iter().map(|s| s.l1_bytes).sum();
    let total_l2_reclaimable_bytes: u64 = summaries.iter().map(|s| s.l2_bytes).sum();
    let total_l3_protected_bytes: u64 = summaries.iter().map(|s| s.l3_bytes).sum();

    FullGovernanceReport {
        scanned_at: Utc::now().to_rfc3339(),
        platform: format!("{} {}", env::consts::OS, env::consts::ARCH),
        hostname: env::var("COMPUTERNAME")
            .or_else(|_| env::var("HOSTNAME"))
            .unwrap_or_else(|_| "localhost".into()),
        duration_seconds: (t0.elapsed().as_secs_f64() * 100.0).round() / 100.0,
        drives,
        ring_summaries: summaries,
        total_disk_bytes,
        total_reclaimable_bytes,
        total_l0_reclaimable_bytes,
        total_l1_reclaimable_bytes,
        total_l2_reclaimable_bytes,
        total_l3_protected_bytes,
        discovered_workspace_roots: env_info
            .workspace_roots
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        nodes: all_nodes,
    }
}

fn summarize_ring(ring: RingKind, nodes: &[GovernanceNode]) -> RingSummary {
    let mut sum = RingSummary {
        ring: ring.code().into(),
        label: ring.label().into(),
        node_count: nodes.len(),
        ..Default::default()
    };
    for n in nodes {
        sum.total_disk_bytes += n.disk_bytes;
        sum.total_reclaimable_bytes += n.reclaimable_bytes;
        if n.has_hard_blocker() {
            sum.locked_count += 1;
        }
        accumulate_tier_bytes(n, &mut sum);
    }
    sum
}

/// 精确按四级恢复成本统计可释放/保护字节（若工具根节点为 L3 但子节点含 L0/L1，下钻统计子节点）
fn accumulate_tier_bytes(node: &GovernanceNode, sum: &mut RingSummary) {
    if !node.children.is_empty() && node.ring == RingKind::AgentState {
        let mut accounted_child_reclaim = 0u64;
        for c in &node.children {
            match c.effective_tier {
                RestoreCostTier::L0 => {
                    sum.l0_bytes += c.reclaimable_bytes;
                    accounted_child_reclaim += c.reclaimable_bytes;
                }
                RestoreCostTier::L1 => {
                    sum.l1_bytes += c.reclaimable_bytes;
                    accounted_child_reclaim += c.reclaimable_bytes;
                }
                RestoreCostTier::L2 => {
                    sum.l2_bytes += c.reclaimable_bytes;
                    accounted_child_reclaim += c.reclaimable_bytes;
                }
                RestoreCostTier::L3 => {}
            }
        }
        sum.l3_bytes += node.disk_bytes.saturating_sub(accounted_child_reclaim);
        return;
    }

    match node.effective_tier {
        RestoreCostTier::L0 => sum.l0_bytes += node.reclaimable_bytes,
        RestoreCostTier::L1 => sum.l1_bytes += node.reclaimable_bytes,
        RestoreCostTier::L2 => sum.l2_bytes += node.reclaimable_bytes,
        RestoreCostTier::L3 => sum.l3_bytes += node.disk_bytes,
    }
}
