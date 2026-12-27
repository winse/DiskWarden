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
use crate::foundation::audit_store::AuditStore;
use crate::foundation::discovery::{AutoDiscovery, DiscoveredEnvironment};
use crate::foundation::guard::SafetyGuard;
use crate::foundation::history_index::{
    annotate_report_with_history, record_scan_report_hotspots,
};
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

/// 五环编排注册中心：并发调度所有启用的治理环，汇总水位、三级恢复成本统计与全景报告
pub struct RingRegistry {
    providers: Vec<Box<dyn CleanupDomainProvider>>,
}

impl RingRegistry {
    pub fn default_all(include_optional_clients: bool) -> Self {
        Self {
            providers: vec![
                Box::new(AgentStateDomain {
                    include_optional: include_optional_clients,
                    ..Default::default()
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

        let mut report = build_full_report(t0, guardian_cfg, &env_info, summaries, all_nodes);
        let audit = AuditStore::new(config.history_db_path());
        record_scan_report_hotspots(&audit, &report, rules);
        let hist = audit.list_all_history_targets(500);
        annotate_report_with_history(&mut report, &hist);
        report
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

        let mut report = build_full_report(t0, guardian_cfg, env_info, summaries, all_nodes);
        let audit = AuditStore::new(config.history_db_path());
        record_scan_report_hotspots(&audit, &report, rules);
        let hist = audit.list_all_history_targets(500);
        annotate_report_with_history(&mut report, &hist);
        report
    }
}

fn build_full_report(
    t0: Instant,
    guardian_cfg: &GuardianConfig,
    env_info: &DiscoveredEnvironment,
    summaries: Vec<RingSummary>,
    mut all_nodes: Vec<GovernanceNode>,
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

    coalesce_workspace_recommendations(&mut all_nodes);
    let summaries = scoped_summaries(&all_nodes, &summaries, None);
    let total_disk_bytes: u64 = summaries.iter().map(|s| s.total_disk_bytes).sum();
    let total_reclaimable_bytes: u64 = summaries.iter().map(|s| s.total_reclaimable_bytes).sum();
    let total_l0_reclaimable_bytes: u64 = summaries.iter().map(|s| s.l0_bytes).sum();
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
        total_l2_reclaimable_bytes,
        total_l3_protected_bytes,
        discovered_workspace_roots: env_info
            .workspace_roots
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        nodes: all_nodes,
        scan_mode: "full_scan".into(),
        history_targets_probed: 0,
        full_scan_skipped: false,
    }
}

/// 根据当前节点列表重新汇总五环摘要与全局总量（用于历史快扫合并与清理后零扫描本地刷新）
pub fn recompute_report_summaries(report: &mut FullGovernanceReport) {
    coalesce_workspace_recommendations(&mut report.nodes);
    let summaries = scoped_summaries(&report.nodes, &report.ring_summaries, None);
    report.total_disk_bytes = summaries.iter().map(|s| s.total_disk_bytes).sum();
    report.total_reclaimable_bytes = summaries.iter().map(|s| s.total_reclaimable_bytes).sum();
    report.total_l0_reclaimable_bytes = summaries.iter().map(|s| s.l0_bytes).sum();
    report.total_l2_reclaimable_bytes = summaries.iter().map(|s| s.l2_bytes).sum();
    report.total_l3_protected_bytes = summaries.iter().map(|s| s.l3_bytes).sum();
    report.ring_summaries = summaries;
}

/// 只合并单目录的同一条建议。共享父路径的聚合批次仍按各自成员区分。
/// C2 缓存会在 C3 展开显示，保留该子节点及两侧更严格的锁定结论。
fn coalesce_workspace_recommendations(nodes: &mut Vec<GovernanceNode>) {
    use crate::foundation::platform_fs::storage_path_key;
    use std::collections::{HashMap, HashSet};
    use std::path::Path;

    let mut children = HashMap::new();
    for (i, parent) in nodes.iter().enumerate().filter(|(_, n)| n.ring == RingKind::AgentSprawl) {
        for (j, child) in parent.children.iter().enumerate().filter(|(_, c)| c.member_paths.is_empty()) {
            children.insert(storage_path_key(Path::new(&child.path)), (i, j));
        }
    }
    if children.is_empty() { return; }
    let mut drop_ids = HashSet::new();
    for i in 0..nodes.len() {
        let other = &nodes[i];
        if other.ring != RingKind::PatternAndCaches || !other.member_paths.is_empty() { continue; }
        let Some(&(parent, child)) = children.get(&storage_path_key(Path::new(&other.path))) else { continue };
        drop_ids.insert(other.id.clone());
        if other.has_hard_blocker() {
            let locks = other.lock_evidence.clone();
            let cache = &mut nodes[parent].children[child];
            cache.lock_evidence.extend(locks);
            cache.effective_tier = RestoreCostTier::L3;
            cache.reclaimable_bytes = 0;
            agent_sprawl::sandbox_caches::recompute_sandbox_cache_rollup(&mut nodes[parent]);
        }
    }
    nodes.retain(|n| n.ring != RingKind::PatternAndCaches || !drop_ids.contains(&n.id));
}

/// A single projection feeds full, progressive and drive-filtered views.
/// Snapshots contain the member allocations, so painting the UI never walks a directory.
pub fn scoped_summaries(
    nodes: &[GovernanceNode],
    scanned: &[RingSummary],
    drive: Option<&str>,
) -> Vec<RingSummary> {
    use crate::foundation::platform_fs::{path_belongs_to_drive, storage_path_key};
    use std::collections::HashSet;
    use std::path::Path;

    let matches = |path: &str| drive.is_none_or(|d| path_belongs_to_drive(path, d));
    let vhdx: HashSet<_> = nodes.iter()
        .filter(|n| n.ring == RingKind::ContainerVhdx && !n.path.contains("://"))
        .map(|n| storage_path_key(Path::new(&n.path)))
        .collect();

    let mut result = Vec::new();
    for ring in RingKind::ALL {
        let group: Vec<_> = nodes.iter().filter(|n| n.ring == ring).collect();
        if group.is_empty() && !scanned.iter().any(|s| s.ring == ring.code()) { continue; }
        let mut sum = empty_summary(ring);
        if ring == RingKind::ModelHub {
            model_hub::accounting::summarize(&group, drive, &mut sum);
            result.push(sum);
            continue;
        }
        let mut seen = HashSet::new();
        for n in group {
            let owner = n.metadata.get("docker_vhdx_path").map_or(n.path.as_str(), String::as_str);
            let here = matches(owner) || n.member_paths.iter().any(|m| matches(m));
            if ring == RingKind::AgentSprawl && !seen.insert(storage_path_key(Path::new(&n.path))) {
                continue;
            }
            if !here {
                if matches!(ring, RingKind::AgentState | RingKind::AgentSprawl) {
                    for child in n.children.iter().filter(|c| matches(&c.path)) {
                        add_leaf(child, child.disk_bytes, &mut sum);
                    }
                }
                continue;
            }
            if !n.children.is_empty() && matches!(ring, RingKind::AgentState | RingKind::AgentSprawl) {
                let mut off_disk = 0u64;
                let mut off_rec = 0u64;
                let mut child_l0 = 0u64;
                let mut child_l2 = 0u64;
                for c in &n.children {
                    if !matches(&c.path) {
                        off_disk = off_disk.saturating_add(c.disk_bytes);
                        off_rec = off_rec.saturating_add(c.reclaimable_bytes);
                    } else {
                        match c.effective_tier {
                            RestoreCostTier::L0 => child_l0 = child_l0.saturating_add(c.reclaimable_bytes),
                            RestoreCostTier::L2 => child_l2 = child_l2.saturating_add(c.reclaimable_bytes),
                            RestoreCostTier::L3 => {}
                        }
                    }
                }
                let disk = n.disk_bytes.saturating_sub(off_disk);
                let l0 = child_l0.min(disk);
                let l2 = child_l2.min(disk - l0);
                let rec = match n.effective_tier {
                    RestoreCostTier::L3 => l0 + l2,
                    _ => n.reclaimable_bytes.saturating_sub(off_rec).max(l0 + l2).min(disk),
                };
                sum.node_count += 1;
                sum.locked_count += n.has_hard_blocker() as usize;
                sum.total_disk_bytes += disk;
                sum.total_reclaimable_bytes += rec;
                if n.effective_tier == RestoreCostTier::L0 {
                    sum.l0_bytes += rec;
                } else {
                    sum.l0_bytes += l0;
                    sum.l2_bytes += rec - l0;
                    if n.effective_tier == RestoreCostTier::L3 { sum.l3_bytes += disk - rec; }
                }
            } else {
                // Docker layers are inside the VHDX. Count their recommendations, not the allocation twice.
                let inside_vhdx = n.metadata.contains_key("docker_vhdx_path")
                    && vhdx.contains(&storage_path_key(Path::new(owner)));
                add_leaf(n, if inside_vhdx { 0 } else { n.disk_bytes }, &mut sum);
            }
        }
        if ring == RingKind::ContainerVhdx {
            sum.l0_bytes = sum.l0_bytes.min(sum.total_disk_bytes);
            sum.l2_bytes = sum.l2_bytes.min(sum.total_disk_bytes - sum.l0_bytes);
            sum.total_reclaimable_bytes = sum.l0_bytes + sum.l2_bytes;
        }
        result.push(sum);
    }
    result
}

fn empty_summary(ring: RingKind) -> RingSummary {
    RingSummary { ring: ring.code().into(), label: ring.label().into(), ..Default::default() }
}

fn add_leaf(n: &GovernanceNode, disk: u64, sum: &mut RingSummary) {
    sum.node_count += 1;
    sum.total_disk_bytes += disk;
    sum.locked_count += n.has_hard_blocker() as usize;
    match n.effective_tier {
        RestoreCostTier::L0 => sum.l0_bytes += n.reclaimable_bytes,
        RestoreCostTier::L2 => sum.l2_bytes += n.reclaimable_bytes,
        RestoreCostTier::L3 => { sum.l3_bytes += disk; return; }
    }
    sum.total_reclaimable_bytes += n.reclaimable_bytes;
}

pub fn summarize_ring(ring: RingKind, nodes: &[GovernanceNode]) -> RingSummary {
    scoped_summaries(nodes, &[], None).into_iter()
        .find(|s| s.ring == ring.code()).unwrap_or_else(|| empty_summary(ring))
}
