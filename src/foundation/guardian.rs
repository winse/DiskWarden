use crate::config::DiskWardenConfig;
use crate::domains::agent_sprawl::scan_git_worktrees;
use crate::domains::agent_state::AgentStateDomain;
use crate::domains::model_hub::{scan_model_hub_l0_only, DEFAULT_PARTIAL_MIN_AGE_HOURS};
use crate::domains::pattern_and_caches::scan_pattern_and_caches_l0_only;
use crate::domains::CleanupDomainProvider;
use crate::foundation::audit_store::{AuditStore, GuardianRunRecord};
use crate::foundation::discovery::AutoDiscovery;
use crate::foundation::executor::same_vol_trash::{
    build_expired_trash_diff_item, purge_expired_trash_detailed, ExpiredTrashPurgeResult,
};
use crate::foundation::executor::{CleanupExecutor, ExecAuditContext, GovernanceExecRequest};
use crate::foundation::guard::SafetyGuard;
use crate::foundation::history_index::{
    history_upsert_from_node, probe_history_targets, rank_history_targets, CleanupHistoryTarget,
    META_HISTORY_DRIVE,
};
use crate::foundation::platform_fs::{extract_drive_key, format_bytes, list_disk_drives};
use crate::foundation::scanner::now_unix_secs;
use crate::foundation::types::{
    DriveWatermarkStatus, GovernanceAction, GovernanceNode, GuardianConfig, RestoreCostTier,
    RingKind, RulesConfig, WatermarkLevel,
};
use crate::models::DiffItem;
use chrono::{DateTime, Utc};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use uuid::Uuid;

const META_LAST_FULL_SCAN_AT: &str = "guardian_last_full_scan_at";
const META_LAST_LOW_TRIGGER_AT: &str = "guardian_last_low_trigger_at";

/// 应用内守护巡检扫描策略
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardianScanMode {
    /// 默认历史优先：先回收过期暂存 + 仅按历史清理目录（优先告警盘）直击腾空间；
    /// 仅当冷启动无任何历史记录，或低水位盘清理后仍处于 Critical 且回退冷却期已满时，才回退执行轻量 L0 探索扫描。
    HistoryFirst,
    /// 仅按历史清理目录与到期暂存处理，绝不触发全盘探索扫描
    HistoryOnly,
    /// 显式执行轻量 L0 全量探索扫描（并把发现与清理目录写入历史索引供下次极速直击）
    ForceFullScan,
}

/// 一次启动期间不可被策略热加载覆盖的请求参数。
#[derive(Debug, Clone)]
pub struct GuardianRunOptions {
    pub dry_run: bool,
    pub rings: Vec<RingKind>,
    pub mode: GuardianScanMode,
    pub preferred_drives: Vec<String>,
}

impl Default for GuardianRunOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            rings: Vec::new(),
            mode: GuardianScanMode::HistoryFirst,
            preferred_drives: Vec::new(),
        }
    }
}

#[derive(Default)]
struct TriggerTimes {
    last_sweep: Option<Instant>,
    last_low_trigger: Option<Instant>,
}

pub struct GuardianSchedule {
    live: TriggerTimes,
    preview: TriggerTimes,
    had_rules: bool,
    had_guardian: bool,
}

impl GuardianSchedule {
    pub fn new(config: &DiskWardenConfig) -> Self {
        Self {
            live: TriggerTimes::default(),
            preview: TriggerTimes::default(),
            had_rules: config.rules_path().exists(),
            had_guardian: config.guardian_config_path().exists(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct GuardianTickEvent {
    pub effective_config: GuardianConfig,
    pub warning: Option<String>,
    pub drives: Vec<DriveWatermarkStatus>,
    pub run_record: Option<GuardianRunRecord>,
    pub low_watermark_drives: Vec<String>,
}

/// 纯绿色应用内定时与磁盘低水位守护引擎：
/// - 绝不写 Windows 注册表开机自启、绝不创建计划任务；
/// - 仅在 DiskWarden GUI 窗口运行/最小化期间，或显式运行 `diskwarden guard` 期间存活；
/// - 优先按历史清理目录极速腾空间，避免每次巡检一上来就全盘扫描消耗磁盘 I/O；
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

    /// 零开销检查各盘当前水位（仅调用 Win32 GetDiskFreeSpaceExW，零目录遍历）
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

    /// 执行一次受三级自治契约与历史优先策略严格约束的守护巡检
    pub fn run_once(&self, trigger_reason: &str, dry_run: bool) -> GuardianRunRecord {
        self.run_request(trigger_reason, &GuardianRunOptions { dry_run, ..Default::default() })
    }

    pub fn run_request(&self, reason: &str, options: &GuardianRunOptions) -> GuardianRunRecord {
        self.run_once_with_options(
            reason,
            options.dry_run,
            &options.rings,
            options.mode,
            &options.preferred_drives,
        )
    }

    fn skipped_run(&self, reason: &str, dry_run: bool) -> Option<GuardianRunRecord> {
        let scheduled = matches!(reason, "scheduled" | "low_watermark");
        if dry_run || (self.guardian_cfg.auto_purge_l0 && (!scheduled || self.guardian_cfg.enabled)) {
            return None;
        }
        Some(GuardianRunRecord {
            run_id: Uuid::new_v4().to_string(),
            started_at: Utc::now().to_rfc3339(),
            trigger_reason: reason.into(),
            dry_run: false,
            l0_purged_items: 0,
            l0_freed_bytes: 0,
            l1_trashed_items: 0,
            l1_trashed_bytes: 0,
            expired_trash_purged_bytes: 0,
            l2_alert_bytes: 0,
            summary: "仅监测，未授权本次守护清理。L0 与到期暂存均未处理，可用 --dry-run 演练。".into(),
            operation_id: None,
            scan_mode: "monitor_only".into(),
            history_targets_probed: 0,
            full_scan_skipped: true,
        })
    }

    /// 执行按指定环约束的守护巡检（默认遵循历史优先策略；三级自治下仅自动直清 L0，`l0_only` 保留兼容）
    pub fn run_once_filtered(
        &self,
        trigger_reason: &str,
        dry_run: bool,
        rings: &[RingKind],
        l0_only: bool,
    ) -> GuardianRunRecord {
        let _ = l0_only;
        self.run_once_with_options(
            trigger_reason,
            dry_run,
            rings,
            GuardianScanMode::HistoryFirst,
            &[],
        )
    }

    /// 按显式扫描模式与优先磁盘执行一次守护巡检（支持 HistoryFirst / HistoryOnly / ForceFullScan）
    pub fn run_once_with_options(
        &self,
        trigger_reason: &str,
        dry_run: bool,
        rings: &[RingKind],
        mode: GuardianScanMode,
        preferred_drives: &[String],
    ) -> GuardianRunRecord {
        if let Some(skipped) = self.skipped_run(trigger_reason, dry_run) {
            return skipped;
        }
        let t0 = Instant::now();
        let audit = AuditStore::new(self.config.history_db_path());
        let effective_rings: Vec<RingKind> = if rings.is_empty() {
            vec![
                RingKind::AgentState,
                RingKind::AgentSprawl,
                RingKind::PatternAndCaches,
                RingKind::ModelHub,
            ]
        } else {
            rings.to_vec()
        };

        let drives_before = self.poll_drive_watermarks();
        let critical_drives_before: Vec<String> = drives_before
            .iter()
            .filter(|d| d.level == WatermarkLevel::Critical)
            .filter_map(|d| extract_drive_key(&d.drive))
            .collect();

        let mut merged_pref_drives: Vec<String> = Vec::new();
        for d in preferred_drives.iter().chain(critical_drives_before.iter()) {
            if let Some(dk) = extract_drive_key(d) {
                if !merged_pref_drives.contains(&dk) {
                    merged_pref_drives.push(dk);
                }
            }
        }

        let effective_mode = if mode == GuardianScanMode::HistoryFirst && !self.guardian_cfg.history_first {
            GuardianScanMode::ForceFullScan
        } else {
            mode
        };

        let executor = CleanupExecutor::new(self.config.clone(), self.guardian_cfg.clone());
        let guard = SafetyGuard::capture(&self.rules, true);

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
        let mut l2_alert_bytes = 0u64;
        let mut budgeted_items = 0usize;
        let mut budgeted_bytes = 0u64;
        let mut audit_items: Vec<DiffItem> = Vec::new();
        let mut handled_keys: HashSet<String> = HashSet::new();

        // 读取失败不能视为空历史而扩大扫描。升级前的演练使用同一份只读回放。
        let history = if effective_mode == GuardianScanMode::ForceFullScan {
            if !dry_run {
                audit.ensure_history_backfilled(&self.rules);
            }
            l2_alert_bytes = audit.history_target_summary(0).cached_l2_alert_bytes;
            Ok(Vec::new())
        } else {
            audit.guardian_history_targets(&self.rules, dry_run)
        };
        let expired_res = if let Err(e) = &history {
            audit_items.push(DiffItem {
                strategy: "history_probe".into(),
                status: "failed".into(),
                message: format!("无法读取历史热点，本轮未清理：{e}"),
                ..Default::default()
            });
            ExpiredTrashPurgeResult::default()
        } else {
            guardian_expiry(&audit, dry_run)
        };
        let expired_cnt = expired_res.count;
        let expired_freed = expired_res.freed_bytes;
        append_expiry_result(&mut audit_items, &expired_res, dry_run);

        let mut history_targets_probed = 0usize;
        let mut fallback_discovered = 0usize;
        let full_scan_skipped: bool;
        let mut fallback_blocked_by_cooldown = false;
        let scan_mode: String;

        if history.is_err() {
            full_scan_skipped = true;
            scan_mode = "history_unavailable".into();
        } else if effective_mode == GuardianScanMode::ForceFullScan {
            full_scan_skipped = false;
            scan_mode = "full_scan".into();
            let discovered = self.discover_l0_nodes_lightweight(&effective_rings, &guard);
            fallback_discovered = discovered.len();
            if !dry_run {
                self.seed_discovered_l0_history(&audit, &discovered);
            }
            let mut extra_l2 = 0u64;
            let reqs = self.collect_l0_requests(
                &discovered,
                &merged_pref_drives,
                &guard,
                &mut handled_keys,
                &mut budgeted_items,
                &mut budgeted_bytes,
                &mut extra_l2,
            );
            if extra_l2 > l2_alert_bytes {
                l2_alert_bytes = extra_l2;
            }
            self.execute_guardian_requests(
                &executor,
                &guard,
                &reqs,
                dry_run,
                source,
                trigger_reason,
                &title,
                &run_id,
                &mut l0_purged_items,
                &mut l0_freed_bytes,
                &mut audit_items,
            );
            if !dry_run {
                let _ = audit.set_meta(META_LAST_FULL_SCAN_AT, &Utc::now().to_rfc3339());
            }
        } else {
            // Phase 1：按历史清理目录优先直击（零全盘扫描、零工作区树遍历）
            let all = history.unwrap_or_default();
            let total_known_history = all.len();
            l2_alert_bytes = all.iter().filter(|t| t.tier == "L2")
                .fold(0u64, |sum, t| sum.saturating_add(t.last_seen_bytes));
            let hist_targets = rank_history_targets(
                all,
                &merged_pref_drives,
                Some(&effective_rings),
                true,
                200,
            );

            if !hist_targets.is_empty() {
                if trigger_reason == "low_watermark" && !critical_drives_before.is_empty() {
                    let crit_set: HashSet<&str> =
                        merged_pref_drives.iter().map(String::as_str).collect();
                    let (crit_targets, other_targets): (
                        Vec<CleanupHistoryTarget>,
                        Vec<CleanupHistoryTarget>,
                    ) = hist_targets
                        .into_iter()
                        .partition(|t| crit_set.contains(t.drive.as_str()));

                    if !crit_targets.is_empty() {
                        history_targets_probed += crit_targets.len();
                        let probe = probe_history_targets(
                            &crit_targets,
                            &self.rules,
                            &guard,
                            if dry_run { None } else { Some(&audit) },
                        );
                        let mut dummy_l2 = 0u64;
                        let reqs = self.collect_l0_requests(
                            &probe.nodes,
                            &merged_pref_drives,
                            &guard,
                            &mut handled_keys,
                            &mut budgeted_items,
                            &mut budgeted_bytes,
                            &mut dummy_l2,
                        );
                        self.execute_guardian_requests(
                            &executor,
                            &guard,
                            &reqs,
                            dry_run,
                            source,
                            trigger_reason,
                            &title,
                            &run_id,
                            &mut l0_purged_items,
                            &mut l0_freed_bytes,
                            &mut audit_items,
                        );
                    }

                    // 清理完低水位盘历史目录后立刻 0 开销复查水位：若告警盘均已脱离低水位则提前收兵
                    let still_crit_after_first_wave = self
                        .poll_drive_watermarks()
                        .iter()
                        .any(|d| d.level == WatermarkLevel::Critical);
                    if still_crit_after_first_wave && !other_targets.is_empty() {
                        history_targets_probed += other_targets.len();
                        let probe = probe_history_targets(
                            &other_targets,
                            &self.rules,
                            &guard,
                            if dry_run { None } else { Some(&audit) },
                        );
                        let mut dummy_l2 = 0u64;
                        let reqs = self.collect_l0_requests(
                            &probe.nodes,
                            &merged_pref_drives,
                            &guard,
                            &mut handled_keys,
                            &mut budgeted_items,
                            &mut budgeted_bytes,
                            &mut dummy_l2,
                        );
                        self.execute_guardian_requests(
                            &executor,
                            &guard,
                            &reqs,
                            dry_run,
                            source,
                            trigger_reason,
                            &title,
                            &run_id,
                            &mut l0_purged_items,
                            &mut l0_freed_bytes,
                            &mut audit_items,
                        );
                    }
                } else {
                    history_targets_probed += hist_targets.len();
                    let probe = probe_history_targets(
                        &hist_targets,
                        &self.rules,
                        &guard,
                        if dry_run { None } else { Some(&audit) },
                    );
                    let mut dummy_l2 = 0u64;
                    let reqs = self.collect_l0_requests(
                        &probe.nodes,
                        &merged_pref_drives,
                        &guard,
                        &mut handled_keys,
                        &mut budgeted_items,
                        &mut budgeted_bytes,
                        &mut dummy_l2,
                    );
                    self.execute_guardian_requests(
                        &executor,
                        &guard,
                        &reqs,
                        dry_run,
                        source,
                        trigger_reason,
                        &title,
                        &run_id,
                        &mut l0_purged_items,
                        &mut l0_freed_bytes,
                        &mut audit_items,
                    );
                }
            }

            // Phase 2：判断是否真的需要回退执行轻量 L0 探索扫描
            let still_critical = self
                .poll_drive_watermarks()
                .iter()
                .any(|d| d.level == WatermarkLevel::Critical);
            let cooldown_ok = self.is_full_scan_cooldown_elapsed(&audit);
            let need_fallback = match effective_mode {
                GuardianScanMode::HistoryOnly => false,
                GuardianScanMode::HistoryFirst => {
                    if total_known_history == 0 {
                        // 真正冷启动（尚无任何历史记录）：允许执行一次引导发现并记入历史
                        if !cooldown_ok {
                            fallback_blocked_by_cooldown = true;
                        }
                        cooldown_ok
                    } else if still_critical && self.guardian_cfg.fallback_full_scan_on_critical {
                        if !cooldown_ok {
                            fallback_blocked_by_cooldown = true;
                        }
                        cooldown_ok
                    } else {
                        false
                    }
                }
                GuardianScanMode::ForceFullScan => true,
            };

            if need_fallback {
                full_scan_skipped = false;
                scan_mode = "history_plus_fallback".into();
                let discovered = self.discover_l0_nodes_lightweight(&effective_rings, &guard);
                fallback_discovered = discovered.len();
                if !dry_run {
                    self.seed_discovered_l0_history(&audit, &discovered);
                }
                let mut extra_l2 = 0u64;
                let reqs = self.collect_l0_requests(
                    &discovered,
                    &merged_pref_drives,
                    &guard,
                    &mut handled_keys,
                    &mut budgeted_items,
                    &mut budgeted_bytes,
                    &mut extra_l2,
                );
                if extra_l2 > l2_alert_bytes {
                    l2_alert_bytes = extra_l2;
                }
                self.execute_guardian_requests(
                    &executor,
                    &guard,
                    &reqs,
                    dry_run,
                    source,
                    trigger_reason,
                    &title,
                    &run_id,
                    &mut l0_purged_items,
                    &mut l0_freed_bytes,
                    &mut audit_items,
                );
                if !dry_run {
                    let _ = audit.set_meta(META_LAST_FULL_SCAN_AT, &Utc::now().to_rfc3339());
                }
            } else {
                full_scan_skipped = true;
                scan_mode = if effective_mode == GuardianScanMode::HistoryOnly {
                    "history_only".into()
                } else {
                    "history_first".into()
                };
            }
        }

        let mode_tag = match scan_mode.as_str() {
            "history_unavailable" => "历史读取失败，已停止巡检",
            "history_only" => "仅历史目录·免全盘扫",
            "history_first" => {
                if fallback_blocked_by_cooldown {
                    "历史优先·免全盘扫(回退冷却中)"
                } else {
                    "历史优先·免全盘扫"
                }
            }
            "history_plus_fallback" => "历史优先+轻量L0回退探索",
            _ => "L0全量探索巡检",
        };
        let probe_part = if fallback_discovered > 0 {
            format!("历史热点 {history_targets_probed} 项 + 探索 {fallback_discovered} 项")
        } else {
            format!("历史热点 {history_targets_probed} 项")
        };
        let summary = format!(
            "[{} · {}] {} | 自动直清 {} 项 ({}) | 到期暂存备份清理 {} 项 ({}) | 待手动处理提醒 {}",
            if dry_run { "演练 · 以下为预计值" } else { trigger_reason },
            mode_tag,
            probe_part,
            l0_purged_items,
            format_bytes(l0_freed_bytes),
            expired_cnt,
            format_bytes(expired_freed),
            format_bytes(l2_alert_bytes)
        );

        let summary = summarize_outcome(summary, &audit_items);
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

        let mut rec = GuardianRunRecord {
            run_id,
            started_at: audit_report.created_at.clone(),
            trigger_reason: trigger_reason.to_string(),
            dry_run,
            l0_purged_items: if dry_run { 0 } else { l0_purged_items },
            l0_freed_bytes: if dry_run { 0 } else { l0_freed_bytes },
            l1_trashed_items: 0,
            l1_trashed_bytes: 0,
            expired_trash_purged_bytes: if dry_run { 0 } else { expired_freed },
            l2_alert_bytes,
            summary: audit_report.summary,
            operation_id: Some(audit_report.operation_id),
            scan_mode,
            history_targets_probed,
            full_scan_skipped,
        };
        if let Err(e) = audit.save_guardian_run(&rec) {
            rec.summary.push_str(&format!(" · 守护记录保存失败：{e}，请核对操作明细"));
        }
        if !dry_run && trigger_reason == "low_watermark" && rec.scan_mode != "history_unavailable" {
            let _ = audit.set_meta(META_LAST_LOW_TRIGGER_AT, &Utc::now().to_rfc3339());
        }
        rec
    }

    /// 在给定节点集合上执行一次自治守护（便于单元测试直接注入可控节点树）
    pub fn run_once_on_nodes(
        &self,
        nodes: &[GovernanceNode],
        trigger_reason: &str,
        dry_run: bool,
    ) -> GuardianRunRecord {
        if let Some(skipped) = self.skipped_run(trigger_reason, dry_run) {
            return skipped;
        }
        let audit = AuditStore::new(self.config.history_db_path());
        let executor = CleanupExecutor::new(self.config.clone(), self.guardian_cfg.clone());
        let guard = SafetyGuard::capture(&self.rules, true);

        let mut handled_keys = HashSet::new();
        let mut l2_alert_bytes = 0u64;
        let mut budgeted_bytes = 0u64;
        let mut budgeted_items = 0usize;
        let l0_reqs = self.collect_l0_requests(
            nodes,
            &[],
            &guard,
            &mut handled_keys,
            &mut budgeted_items,
            &mut budgeted_bytes,
            &mut l2_alert_bytes,
        );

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
        self.execute_guardian_requests(
            &executor,
            &guard,
            &l0_reqs,
            dry_run,
            source,
            trigger_reason,
            &title,
            &run_id,
            &mut l0_purged_items,
            &mut l0_freed_bytes,
            &mut audit_items,
        );

        // 顺带回收用户手动暂存备份中后悔期（默认 48h）已满的条目，并合并入本次守护统一审计记录
        let expired_res = guardian_expiry(&audit, dry_run);
        let expired_cnt = expired_res.count;
        let expired_freed = expired_res.freed_bytes;
        append_expiry_result(&mut audit_items, &expired_res, dry_run);

        let summary = format!(
            "[{}] 自动直清 {} 项 ({}) | 到期暂存备份清理 {} 项 ({}) | 待手动处理提醒 {}",
            if dry_run { "演练 · 以下为预计值" } else { trigger_reason },
            l0_purged_items,
            format_bytes(l0_freed_bytes),
            expired_cnt,
            format_bytes(expired_freed),
            format_bytes(l2_alert_bytes)
        );

        let summary = summarize_outcome(summary, &audit_items);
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

        let mut rec = GuardianRunRecord {
            run_id,
            started_at: audit_report.created_at.clone(),
            trigger_reason: trigger_reason.to_string(),
            dry_run,
            l0_purged_items: if dry_run { 0 } else { l0_purged_items },
            l0_freed_bytes: if dry_run { 0 } else { l0_freed_bytes },
            l1_trashed_items: 0,
            l1_trashed_bytes: 0,
            expired_trash_purged_bytes: if dry_run { 0 } else { expired_freed },
            l2_alert_bytes,
            summary: audit_report.summary,
            operation_id: Some(audit_report.operation_id),
            scan_mode: "injected_nodes".into(),
            history_targets_probed: 0,
            full_scan_skipped: true,
        };
        if let Err(e) = audit.save_guardian_run(&rec) {
            rec.summary.push_str(&format!(" · 守护记录保存失败：{e}，请核对操作明细"));
        }
        rec
    }

    fn is_full_scan_cooldown_elapsed(&self, audit: &AuditStore) -> bool {
        let cooldown_hours = self.guardian_cfg.full_scan_cooldown_hours;
        if cooldown_hours == 0 {
            return true;
        }
        let Some(raw) = audit.get_meta(META_LAST_FULL_SCAN_AT) else {
            return true;
        };
        let Ok(last_dt) = DateTime::parse_from_rfc3339(&raw) else {
            return true;
        };
        let elapsed_secs = (Utc::now() - last_dt.with_timezone(&Utc)).num_seconds().max(0) as u64;
        elapsed_secs >= cooldown_hours.saturating_mul(3600)
    }

    fn is_low_watermark_cooldown_elapsed(&self, audit: &AuditStore) -> bool {
        let Some(raw) = audit.get_meta(META_LAST_LOW_TRIGGER_AT) else {
            return true;
        };
        let Ok(last_dt) = DateTime::parse_from_rfc3339(&raw) else {
            return true;
        };
        let elapsed_secs = (Utc::now() - last_dt.with_timezone(&Utc)).num_seconds().max(0) as u64;
        elapsed_secs >= 30 * 60
    }

    /// 轻量 L0 专用回退发现：绝不扫描 L2 全局包缓存、Kondo 巨型目录、多轮沙盒根、Playwright 或 BLAKE3 大模型查重
    fn discover_l0_nodes_lightweight(
        &self,
        rings: &[RingKind],
        guard: &SafetyGuard,
    ) -> Vec<GovernanceNode> {
        let env_info = AutoDiscovery::discover(&self.config, &self.rules);
        let mut nodes = Vec::new();
        if rings.contains(&RingKind::PatternAndCaches) {
            nodes.extend(scan_pattern_and_caches_l0_only(
                &self.rules,
                &env_info,
                guard,
                None,
                None,
            ));
        }
        if rings.contains(&RingKind::ModelHub) {
            nodes.extend(scan_model_hub_l0_only(
                &self.rules,
                &env_info,
                guard,
                DEFAULT_PARTIAL_MIN_AGE_HOURS,
            ));
        }
        if rings.contains(&RingKind::AgentState) {
            let r1 = AgentStateDomain::default();
            nodes.extend(r1.scan(&self.config, &self.rules, &env_info, guard));
        }
        if rings.contains(&RingKind::AgentSprawl) {
            // 第二环仅 L0 项是损坏/失联 Git Worktree 元数据，不扫描巨型沙盒目录与 Playwright
            let now = now_unix_secs();
            let wt_nodes = scan_git_worktrees(&env_info.workspace_roots, false, &self.rules, guard, now);
            nodes.extend(
                wt_nodes
                    .into_iter()
                    .filter(|n| n.effective_tier == RestoreCostTier::L0),
            );
        }
        nodes
    }

    fn seed_discovered_l0_history(&self, audit: &AuditStore, nodes: &[GovernanceNode]) {
        let mut flat = Vec::new();
        flatten_leaf_nodes(nodes, &mut flat);
        for n in &flat {
            if n.effective_tier == RestoreCostTier::L0
                && (n.reclaimable_bytes > 0
                    || n.recommended_action == GovernanceAction::GitWorktreePrune)
            {
                if let Some(up) =
                    history_upsert_from_node(n, n.recommended_action, &self.rules, 0)
                {
                    let _ = audit.record_scan_hotspot_target(&up);
                }
            }
        }
    }

    fn collect_l0_requests(
        &self,
        nodes: &[GovernanceNode],
        preferred_drives: &[String],
        guard: &SafetyGuard,
        handled_keys: &mut HashSet<String>,
        budgeted_items: &mut usize,
        budgeted_bytes: &mut u64,
        l2_alert_bytes: &mut u64,
    ) -> Vec<GovernanceExecRequest> {
        let mut flat: Vec<GovernanceNode> = Vec::new();
        flatten_nodes_for_guardian(nodes, &mut flat, l2_alert_bytes);
        // 探测完成后节点已按体积重排。预算生效前恢复显式盘符优先级。
        if !preferred_drives.is_empty() {
            flat.sort_by_cached_key(|n| {
                let drive = n.metadata.get(META_HISTORY_DRIVE).cloned()
                    .or_else(|| extract_drive_key(&n.path));
                preferred_drives.iter().position(|d| Some(d) == drive.as_ref())
                    .unwrap_or(usize::MAX)
            });
        }
        let mut l0_reqs: Vec<GovernanceExecRequest> = Vec::new();

        for mut node in flat {
            if node.has_hard_blocker() {
                continue;
            }
            match node.effective_tier {
                RestoreCostTier::L3 => continue,
                RestoreCostTier::L2 => {
                    *l2_alert_bytes = l2_alert_bytes.saturating_add(node.reclaimable_bytes);
                    continue;
                }
                RestoreCostTier::L0 => {
                    let action = match node.recommended_action {
                        GovernanceAction::FastPurge | GovernanceAction::GitWorktreePrune => node.recommended_action,
                        GovernanceAction::RetainLatestN
                            if node.member_paths.is_empty() && node.retain_keep_n.is_some_and(|n| n > 0) =>
                            GovernanceAction::RetainLatestN,
                        // 仅手动、暂存、未知或不完整的裁剪规则不能变成永久删除。
                        _ => continue,
                    };
                    let dedup_key = format!(
                        "{}|{}",
                        node.provider_id.to_ascii_lowercase(),
                        crate::foundation::platform_fs::normalize_path_key(std::path::Path::new(
                            &node.path
                        ))
                    );
                    if handled_keys.contains(&dedup_key) {
                        continue;
                    }
                    // 第0档终极实时复核：自动清理前必须再次确认无宿主进程运行、无句柄/内核共享锁、无活跃工程引用且冷却期未失效
                    if !guard.recheck_l0_node_for_guardian(&mut node) {
                        continue;
                    }
                    let est = node.reclaimable_bytes.max(node.disk_bytes);
                    if est == 0 && node.recommended_action != GovernanceAction::GitWorktreePrune {
                        continue;
                    }
                    if *budgeted_items >= self.guardian_cfg.max_auto_items_per_run
                        || budgeted_bytes.saturating_add(est)
                            > self.guardian_cfg.max_auto_reclaim_bytes_per_run
                    {
                        continue;
                    }
                    handled_keys.insert(dedup_key);
                    *budgeted_items += 1;
                    *budgeted_bytes += est;
                    l0_reqs.push(GovernanceExecRequest {
                        node,
                        action,
                        destination: None,
                    });
                }
            }
        }
        l0_reqs
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_guardian_requests(
        &self,
        executor: &CleanupExecutor,
        guard: &SafetyGuard,
        reqs: &[GovernanceExecRequest],
        dry_run: bool,
        source: &str,
        trigger_reason: &str,
        title: &str,
        run_id: &str,
        l0_purged_items: &mut usize,
        l0_freed_bytes: &mut u64,
        audit_items: &mut Vec<DiffItem>,
    ) {
        if reqs.is_empty() {
            return;
        }
        let rep = executor.execute_batch_with_context(
            reqs,
            Some(guard),
            dry_run,
            ExecAuditContext {
                source: source.into(),
                trigger_reason: trigger_reason.into(),
                title: title.to_string(),
                summary: None,
                guardian_run_id: Some(run_id.to_string()),
                related_operation_id: None,
                save_to_audit: false,
            },
        );
        let (completed, bytes) = guardian_batch_totals(&rep.items, dry_run);
        *l0_purged_items += completed;
        *l0_freed_bytes = l0_freed_bytes.saturating_add(bytes);
        audit_items.extend(rep.items);
    }

    fn reload_background_policy(&mut self, schedule: &mut GuardianSchedule) -> Result<(), String> {
        // 文件从未存在时可使用内置规则；运行中消失时，用户的保护项可能也一起消失。
        self.guardian_cfg = self.config.load_guardian_config_strict()?;
        if self.config.guardian_config_path().is_file() {
            schedule.had_guardian = true;
        } else if schedule.had_guardian {
            return Err("guardian.toml 已移除".into());
        }
        let rules = self.config.load_rules_strict()?;
        if self.config.rules_path().is_file() {
            schedule.had_rules = true;
        } else if schedule.had_rules {
            return Err("rules.toml 已移除，需恢复规则文件".into());
        }
        self.rules = rules;
        Ok(())
    }

    /// 单次调度。时钟和水位采样由调用者提供，首轮只报告状态。
    pub fn background_tick(
        &mut self,
        schedule: &mut GuardianSchedule,
        options: &GuardianRunOptions,
        now: Instant,
        sample: impl FnOnce(&Self) -> Vec<DriveWatermarkStatus>,
    ) -> GuardianTickEvent {
        let warning = self.reload_background_policy(schedule).err().map(|e| {
            self.guardian_cfg.auto_purge_l0 = false;
            format!("守护已转为只监测，{e}")
        });
        let drives = sample(self);
        let low_watermark_drives: Vec<String> = drives
            .iter()
            .filter(|d| d.level == WatermarkLevel::Critical)
            .map(|d| format!("{} (剩 {})", d.drive, format_bytes(d.free_bytes)))
            .collect();
        // 首轮为两种模式设置共同起点，此后演练不能推迟同进程的实清触发。
        let first_tick = schedule.live.last_sweep.is_none();
        if first_tick {
            schedule.live.last_sweep = Some(now);
            schedule.preview.last_sweep = Some(now);
        }
        let times = if options.dry_run { &mut schedule.preview } else { &mut schedule.live };
        let last_sweep = times.last_sweep.unwrap_or(now);
        let mut run_record = None;
        let authorized = self.guardian_cfg.enabled && self.guardian_cfg.auto_purge_l0;
        if !first_tick && warning.is_none() && (options.dry_run || authorized) {
            let due = self.guardian_cfg.sweep_interval_minutes.max(15).saturating_mul(60);
            let low_due = !low_watermark_drives.is_empty()
                && times.last_low_trigger
                    .map(|last| now.saturating_duration_since(last) >= Duration::from_secs(30 * 60))
                    .unwrap_or(true)
                && (options.dry_run || self.is_low_watermark_cooldown_elapsed(
                    &AuditStore::new(self.config.history_db_path()),
                ));
            let reason = if low_due {
                times.last_low_trigger = Some(now);
                Some("low_watermark")
            } else if now.saturating_duration_since(last_sweep).as_secs() >= due {
                Some("scheduled")
            } else {
                None
            };
            if let Some(reason) = reason {
                run_record = Some(self.run_request(reason, options));
                times.last_sweep = Some(now);
            }
        }
        GuardianTickEvent {
            effective_config: self.guardian_cfg.clone(),
            warning,
            drives,
            run_record,
            low_watermark_drives,
        }
    }

    pub fn spawn_background<F>(self, stop_flag: Arc<AtomicBool>, on_tick: F) -> JoinHandle<()>
    where
        F: FnMut(GuardianTickEvent) + Send + 'static,
    {
        self.spawn_background_with_options(stop_flag, GuardianRunOptions::default(), on_tick)
    }

    pub fn spawn_background_with_options<F>(
        mut self,
        stop_flag: Arc<AtomicBool>,
        options: GuardianRunOptions,
        mut on_tick: F,
    ) -> JoinHandle<()>
    where
        F: FnMut(GuardianTickEvent) + Send + 'static,
    {
        let mut schedule = GuardianSchedule::new(&self.config);
        thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                let event = self.background_tick(
                    &mut schedule, &options, Instant::now(), Self::poll_drive_watermarks,
                );
                let poll_secs = self.guardian_cfg.watermark_poll_seconds.max(15);
                on_tick(event);
                for _ in 0..poll_secs.saturating_mul(5) {
                    if stop_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(200));
                }
            }
        })
    }
}

fn guardian_expiry(audit: &AuditStore, dry_run: bool) -> ExpiredTrashPurgeResult {
    if !dry_run {
        if let Err(e) = crate::foundation::executor::same_vol_trash::reconcile_interrupted_trash(audit) {
            return ExpiredTrashPurgeResult {
                errors: vec![format!("暂存核对失败，本轮未销毁到期项：{e}")],
                ..Default::default()
            };
        }
    }
    purge_expired_trash_detailed(audit, dry_run)
}

fn append_expiry_result(items: &mut Vec<DiffItem>, res: &ExpiredTrashPurgeResult, dry_run: bool) {
    if let Some(item) = build_expired_trash_diff_item(res, dry_run) {
        items.push(item);
    } else if !res.errors.is_empty() {
        items.push(DiffItem {
            strategy: "purge_expired_trash".into(),
            status: "failed".into(),
            message: res.errors.join(" / "),
            ..Default::default()
        });
    }
}

fn guardian_batch_totals(items: &[DiffItem], dry_run: bool) -> (usize, u64) {
    let mut completed = 0;
    let mut bytes = 0u64;
    for item in items {
        match (dry_run, item.status.as_str()) {
            (true, "dry_run") => {
                completed += 1;
                bytes = bytes.saturating_add(item.estimated_reclaim_bytes.unwrap_or(0));
            }
            (false, "success" | "partial") => {
                // 部分完成不计入成功项数，但已实际释放的字节仍然计入本轮。
                completed += usize::from(item.status == "success");
                bytes = bytes.saturating_add(item.saved_disk_bytes.max(0) as u64);
            }
            _ => {}
        }
    }
    (completed, bytes)
}

#[test]
fn guardian_policy_partial_counts_only_confirmed_bytes() {
    let row = |status: &str, saved| DiffItem {
        status: status.into(),
        saved_disk_bytes: saved,
        estimated_reclaim_bytes: Some(500),
        ..Default::default()
    };
    let items = [row("partial", 20), row("success", 10), row("dry_run", 0)];
    assert_eq!(guardian_batch_totals(&items, false), (1, 30));
    assert_eq!(guardian_batch_totals(&items, true), (1, 500));
}

fn summarize_outcome(mut summary: String, items: &[DiffItem]) -> String {
    let mut errors = items.iter().filter(|i| matches!(i.status.as_str(), "failed" | "partial"));
    if let Some(first) = errors.next() {
        summary.push_str(&format!(" · {} 项失败或部分完成，{}", errors.count() + 1, first.message));
    }
    summary
}

fn flatten_leaf_nodes(nodes: &[GovernanceNode], out: &mut Vec<GovernanceNode>) {
    for n in nodes {
        if !n.children.is_empty()
            && matches!(n.ring, RingKind::AgentState | RingKind::AgentSprawl)
        {
            flatten_leaf_nodes(&n.children, out);
        } else {
            out.push(n.clone());
        }
    }
}

/// 供自动守护收集 L0 叶子节点并精确计算 L2 提醒字节（对第二环含构建缓存子节点的 L2 沙盒避免父子双重计入 l2_alert_bytes）
fn flatten_nodes_for_guardian(
    nodes: &[GovernanceNode],
    out: &mut Vec<GovernanceNode>,
    l2_alert_bytes: &mut u64,
) {
    for n in nodes {
        if !n.children.is_empty() && n.ring == RingKind::AgentState {
            flatten_nodes_for_guardian(&n.children, out, l2_alert_bytes);
        } else if !n.children.is_empty() && n.ring == RingKind::AgentSprawl {
            if n.effective_tier == RestoreCostTier::L2 && !n.has_hard_blocker() {
                let child_l0: u64 = n
                    .children
                    .iter()
                    .filter(|c| c.effective_tier == RestoreCostTier::L0 && !c.has_hard_blocker())
                    .map(|c| c.reclaimable_bytes)
                    .sum();
                let l2_part = n.reclaimable_bytes.saturating_sub(child_l0);
                *l2_alert_bytes = l2_alert_bytes.saturating_add(l2_part);
                for c in &n.children {
                    if c.effective_tier == RestoreCostTier::L0 {
                        out.push(c.clone());
                    }
                }
            } else {
                flatten_nodes_for_guardian(&n.children, out, l2_alert_bytes);
            }
        } else {
            out.push(n.clone());
        }
    }
}
