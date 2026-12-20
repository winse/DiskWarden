use crate::config::DiskWardenConfig;
use crate::domains::RingRegistry;
use crate::foundation::audit_store::{AuditStore, GuardianRunRecord};
use crate::foundation::executor::same_vol_trash::{
    build_expired_trash_diff_item, purge_expired_trash_detailed,
};
use crate::foundation::executor::{CleanupExecutor, ExecAuditContext, GovernanceExecRequest};
use crate::foundation::guard::SafetyGuard;
use crate::foundation::platform_fs::{format_bytes, list_disk_drives};
use crate::foundation::types::{
    DriveWatermarkStatus, GovernanceAction, GovernanceNode, GuardianConfig, RestoreCostTier,
    RingKind, RulesConfig, WatermarkLevel,
};
use crate::models::DiffItem;
use chrono::Utc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct GuardianTickEvent {
    pub drives: Vec<DriveWatermarkStatus>,
    pub run_record: Option<GuardianRunRecord>,
    pub low_watermark_drives: Vec<String>,
}

/// 纯绿色应用内定时与磁盘低水位守护引擎：
/// - 绝不写 Windows 注册表开机自启、绝不创建计划任务；
/// - 仅在 DiskWarden GUI 窗口运行/最小化期间，或显式运行 `diskwarden guard` 期间存活；
/// - 严格执行三级自治契约：
///   - L0 自动直清（无锁过冷却纯孤儿垃圾）-> 允许自动 fast_purge / retain_latest_n；
///   - L2 手动处理（含原低成本暂存类与重建缓存）与 L3 核心保护 -> 绝不自动动刀，仅汇总待手动处理提醒；
///   - 绝不自动终止任何进程（僵尸孤儿进程仅限用户界面显式点击确认）。
pub struct InAppGuardian {
    pub config: DiskWardenConfig,
    pub rules: RulesConfig,
    pub guardian_cfg: GuardianConfig,
}

impl InAppGuardian {
    pub fn new(
        config: DiskWardenConfig,
        rules: RulesConfig,
        guardian_cfg: GuardianConfig,
    ) -> Self {
        Self {
            config,
            rules,
            guardian_cfg,
        }
    }

    /// 零开销检查各盘当前水位（仅调用 Win32 GetDiskFreeSpaceExW）
    pub fn poll_drive_watermarks(&self) -> Vec<DriveWatermarkStatus> {
        list_disk_drives()
            .iter()
            .map(|d| {
                DriveWatermarkStatus::from_drive(
                    d,
                    self.guardian_cfg.warning_free_gb,
                    self.guardian_cfg.critical_free_gb,
                )
            })
            .collect()
    }

    /// 执行一次受三级自治契约与熔断上限严格约束的守护巡检
    pub fn run_once(&self, trigger_reason: &str, dry_run: bool) -> GuardianRunRecord {
        self.run_once_filtered(
            trigger_reason,
            dry_run,
            &[
                RingKind::AgentState,
                RingKind::AgentSprawl,
                RingKind::PatternAndCaches,
                RingKind::ModelHub,
            ],
            false,
        )
    }

    /// 执行按指定环约束的守护巡检（三级自治下仅自动直清 L0，`l0_only` 保留兼容）
    pub fn run_once_filtered(
        &self,
        trigger_reason: &str,
        dry_run: bool,
        rings: &[RingKind],
        l0_only: bool,
    ) -> GuardianRunRecord {
        let _ = l0_only;
        let registry = RingRegistry::default_all(false);
        let report = registry.scan_rings(
            &self.config,
            &self.rules,
            &self.guardian_cfg,
            if rings.is_empty() { None } else { Some(rings) },
            false,
        );
        self.run_once_on_nodes(&report.nodes, trigger_reason, dry_run)
    }

    /// 在给定节点集合上执行一次自治守护（便于单元测试直接注入可控节点树）
    pub fn run_once_on_nodes(
        &self,
        nodes: &[GovernanceNode],
        trigger_reason: &str,
        dry_run: bool,
    ) -> GuardianRunRecord {
        let audit = AuditStore::new(self.config.history_db_path());
        let executor = CleanupExecutor::new(self.config.clone(), self.guardian_cfg.clone());
        let guard = SafetyGuard::capture(&self.rules, true);

        let mut flat: Vec<GovernanceNode> = Vec::new();
        flatten_leaf_nodes(nodes, &mut flat);

        let mut l0_reqs: Vec<GovernanceExecRequest> = Vec::new();
        let mut l2_alert_bytes = 0u64;
        let mut budgeted_bytes = 0u64;
        let mut budgeted_items = 0usize;

        for node in flat {
            // 手动处理 (L2) / 核心保护 (L3) 或任何命中硬锁节点：严格禁止自动执行
            if node.has_hard_blocker() {
                continue;
            }
            match node.effective_tier {
                RestoreCostTier::L3 => continue,
                RestoreCostTier::L2 => {
                    l2_alert_bytes += node.reclaimable_bytes;
                    continue;
                }
                RestoreCostTier::L0 => {
                    if !self.guardian_cfg.auto_purge_l0 {
                        continue;
                    }
                    let est = node.reclaimable_bytes.max(node.disk_bytes);
                    if est == 0 && node.recommended_action != GovernanceAction::GitWorktreePrune {
                        continue;
                    }
                    if budgeted_items >= self.guardian_cfg.max_auto_items_per_run
                        || budgeted_bytes.saturating_add(est)
                            > self.guardian_cfg.max_auto_reclaim_bytes_per_run
                    {
                        continue;
                    }
                    let action = match node.recommended_action {
                        GovernanceAction::RetainLatestN => GovernanceAction::RetainLatestN,
                        GovernanceAction::GitWorktreePrune => GovernanceAction::GitWorktreePrune,
                        _ => GovernanceAction::FastPurge,
                    };
                    budgeted_items += 1;
                    budgeted_bytes += est;
                    l0_reqs.push(GovernanceExecRequest {
                        node,
                        action,
                        destination: None,
                    });
                }
            }
        }

        let t0 = Instant::now();
        let run_id = format!(
            "grd_{}_{}",
            Utc::now().format("%Y%m%d_%H%M%S"),
            &Uuid::new_v4().simple().to_string()[..6]
        );
        let source = match trigger_reason {
            "low_watermark" => "guardian_auto_low_watermark",
            "scheduled" => "guardian_auto_scheduled",
            _ => "guardian_manual",
        };
        let title_base = match trigger_reason {
            "low_watermark" => "应用内守护 · 低水位自动巡检",
            "scheduled" => "应用内守护 · 定时巡检",
            _ => "手动应用内守护巡检",
        };
        let title = if dry_run {
            format!("{title_base} (Dry-Run 演练)")
        } else {
            title_base.to_string()
        };

        let mut l0_purged_items = 0usize;
        let mut l0_freed_bytes = 0u64;
        let mut audit_items: Vec<DiffItem> = Vec::new();
        if !l0_reqs.is_empty() {
            let rep = executor.execute_batch_with_context(
                &l0_reqs,
                Some(&guard),
                dry_run,
                ExecAuditContext {
                    source: source.into(),
                    trigger_reason: trigger_reason.into(),
                    title: title.clone(),
                    summary: None,
                    guardian_run_id: Some(run_id.clone()),
                    related_operation_id: None,
                    save_to_audit: false,
                },
            );
            for item in &rep.items {
                if item.status == "success" || item.status == "dry_run" {
                    l0_purged_items += 1;
                    l0_freed_bytes += item.saved_disk_bytes.max(0) as u64;
                }
            }
            audit_items.extend(rep.items);
        }

        // 顺带回收用户手动暂存备份中后悔期（默认 48h）已满的条目，并合并入本次守护统一审计记录
        let expired_res = purge_expired_trash_detailed(&audit, dry_run);
        let expired_cnt = expired_res.count;
        let expired_freed = expired_res.freed_bytes;
        if let Some(exp_item) = build_expired_trash_diff_item(&expired_res, dry_run) {
            audit_items.push(exp_item);
        }

        let summary = format!(
            "[{}] 自动直清 {} 项 ({}) | 到期暂存备份清理 {} 项 ({}) | 待手动处理提醒 {}",
            if dry_run { "演练" } else { trigger_reason },
            l0_purged_items,
            format_bytes(l0_freed_bytes),
            expired_cnt,
            format_bytes(expired_freed),
            format_bytes(l2_alert_bytes)
        );

        let audit_report = audit.record_event(
            source,
            trigger_reason,
            &title,
            &summary,
            dry_run,
            t0.elapsed().as_secs_f64(),
            audit_items,
            Some(run_id.clone()),
            None,
        );

        let rec = GuardianRunRecord {
            run_id,
            started_at: audit_report.created_at.clone(),
            trigger_reason: trigger_reason.to_string(),
            dry_run,
            l0_purged_items,
            l0_freed_bytes,
            l1_trashed_items: 0,
            l1_trashed_bytes: 0,
            expired_trash_purged_bytes: expired_freed,
            l2_alert_bytes,
            summary,
            operation_id: Some(audit_report.operation_id),
        };
        let _ = audit.save_guardian_run(&rec);
        rec
    }

    /// 在应用后台线程中启动循环水位哨兵与定时守护（窗口关闭时通过 `stop_flag` 优雅退出，零系统残留）
    pub fn spawn_background<F>(
        self,
        stop_flag: Arc<AtomicBool>,
        mut on_tick: F,
    ) -> JoinHandle<()>
    where
        F: FnMut(GuardianTickEvent) + Send + 'static,
    {
        thread::spawn(move || {
            let poll_secs = self.guardian_cfg.watermark_poll_seconds.max(15);
            let sweep_secs = self.guardian_cfg.sweep_interval_minutes.max(15) * 60;
            let mut last_sweep = Instant::now();
            let mut last_low_trigger: Option<Instant> = None;

            while !stop_flag.load(Ordering::Relaxed) {
                let drives = self.poll_drive_watermarks();
                let low_drives: Vec<String> = drives
                    .iter()
                    .filter(|d| d.level == WatermarkLevel::Critical)
                    .map(|d| format!("{} (剩 {})", d.drive, format_bytes(d.free_bytes)))
                    .collect();

                let mut run_record = None;
                if self.guardian_cfg.enabled {
                    let low_cooldown_ok = last_low_trigger
                        .map(|t| t.elapsed() >= Duration::from_secs(30 * 60))
                        .unwrap_or(true);
                    if !low_drives.is_empty() && low_cooldown_ok {
                        run_record = Some(self.run_once("low_watermark", false));
                        last_low_trigger = Some(Instant::now());
                        last_sweep = Instant::now();
                    } else if last_sweep.elapsed() >= Duration::from_secs(sweep_secs) {
                        run_record = Some(self.run_once("scheduled", false));
                        last_sweep = Instant::now();
                    }
                }

                on_tick(GuardianTickEvent {
                    drives,
                    run_record,
                    low_watermark_drives: low_drives,
                });

                // 分片休眠，确保关闭窗口 200ms 内立刻响应退出
                for _ in 0..(poll_secs * 5) {
                    if stop_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(200));
                }
            }
        })
    }
}

fn flatten_leaf_nodes(nodes: &[GovernanceNode], out: &mut Vec<GovernanceNode>) {
    for n in nodes {
        if !n.children.is_empty() && n.ring == RingKind::AgentState {
            flatten_leaf_nodes(&n.children, out);
        } else {
            out.push(n.clone());
        }
    }
}
