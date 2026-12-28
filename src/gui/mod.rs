pub mod modal_action_guide;
pub mod modal_operation_detail;
pub mod modal_preflight;
pub mod tab_archive;
pub mod tab_audit_history;
pub mod tab_guardian_rules;
pub mod tab_rings;
pub mod tab_trash_backup;
pub mod theme_icons;
pub mod tooltips;

use crate::agent_bridge::skill_exporter::{list_skill_targets, AgentSkillTarget};
use crate::archive::{ArchiveSearchEngine, ArchiveStore, ArchiveSyncEngine};
use crate::config::DiskWardenConfig;
use crate::domains::RingRegistry;
use crate::foundation::audit_store::{AuditStore, GuardianRunRecord, TrashEntryRecord};
use crate::foundation::executor::same_vol_trash::{
    purge_expired_trash_audited, purge_same_volume_trash_entry_audited,
    restore_from_same_volume_trash_audited,
};
use crate::foundation::executor::{CleanupExecutor, ExecAuditContext, GovernanceExecRequest};
use crate::foundation::guard::SafetyGuard;
use crate::foundation::guardian::{GuardianScanMode, GuardianTickEvent, InAppGuardian};
use crate::foundation::history_index::{
    annotate_report_with_history, apply_diff_report_to_cached_report,
    build_report_from_history_probe, merge_history_probe_into_report, probe_history_targets,
    CleanupHistorySummary,
};
use crate::foundation::platform_fs::{
    extract_drive_key, format_bytes, invalidate_path_exists_cache, invalidate_path_exists_entry,
    list_disk_drives, reveal_in_explorer,
};
use crate::foundation::types::{
    DriveWatermarkStatus, FullGovernanceReport, GovernanceAction, GovernanceNode, GuardianConfig,
    RingKind, RingSummary, RulesConfig, WatermarkLevel,
};
use crate::gui::modal_action_guide::ActionGuideModalState;
use crate::gui::modal_operation_detail::OperationDetailModalState;
use crate::gui::modal_preflight::{PreflightModalItem, PreflightModalState};
use crate::gui::tab_rings::deduplicate_conflicting_exec_entries;
use crate::gui::theme_icons::*;
use crate::gui::tooltips::*;
use crate::models::{
    ArchiveStats, DiffReport, SearchHit, SessionDetail, SessionSummary, SyncSummary,
};
use crate::optimizer::InPlaceOptimizer;
use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, Pos2, Rect, RichText, Sense, Stroke,
    StrokeKind, Vec2,
};

pub const SIDEBAR_EXPANDED_WIDTH: f32 = 224.0;
pub const SIDEBAR_COLLAPSED_WIDTH: f32 = 60.0;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TierFilter {
    All,
    L0,
    L2,
    L3,
    LockedOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryCategoryFilter {
    All,
    Governance,
    Guardian,
    TrashUndo,
    System,
}

#[derive(Debug, Clone)]
pub struct StatusToast {
    pub message: String,
    pub accent: Color32,
    pub operation_id: Option<String>,
    pub guardian_run_id: Option<String>,
}

impl StatusToast {
    pub fn simple(message: impl Into<String>, accent: Color32) -> Self {
        Self {
            message: message.into(),
            accent,
            operation_id: None,
            guardian_run_id: None,
        }
    }

    pub fn with_operation(
        message: impl Into<String>,
        accent: Color32,
        operation_id: Option<String>,
        guardian_run_id: Option<String>,
    ) -> Self {
        Self {
            message: message.into(),
            accent,
            operation_id,
            guardian_run_id,
        }
    }

    pub fn has_detail(&self) -> bool {
        self.operation_id
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false)
            || self
                .guardian_run_id
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false)
    }
}

pub enum BgEvent {
    RingPartialDone {
        ring: RingKind,
        summary: RingSummary,
        nodes: Vec<GovernanceNode>,
    },
    FullScanDone(FullGovernanceReport),
    HistoryScanDone {
        report: FullGovernanceReport,
        probed_count: usize,
        hit_count: usize,
    },
    PreflightDone(PreflightModalState),
    ExecDone(DiffReport),
    GuardianTick(GuardianTickEvent),
    GuardianManualDone(GuardianRunRecord),
    TrashOpDone {
        result: Result<String, String>,
        operation_id: Option<String>,
    },
    UndoDone(Result<DiffReport, String>),
    SyncDone {
        summary: SyncSummary,
        operation_id: Option<String>,
    },
    ArchiveLoaded {
        stats: ArchiveStats,
        sessions: Vec<SessionSummary>,
        total_sessions: usize,
        hits: Vec<SearchHit>,
        search_error: Option<String>,
    },
    SessionDetailLoaded(Option<SessionDetail>),
}

pub struct DiskWardenApp {
    pub config: DiskWardenConfig,
    pub rules_cfg: RulesConfig,
    pub guardian_cfg: GuardianConfig,
    pub guardian_draft: GuardianConfig,
    pub tx: Sender<BgEvent>,
    pub rx: Receiver<BgEvent>,
    pub guardian_stop: Arc<AtomicBool>,

    pub logo_tex: egui::TextureHandle,
    pub titlebar_styled: bool,
    pub active_tab: ActiveTab,
    pub sidebar_collapsed: bool,
    pub scanning: bool,
    pub scanning_history: bool,
    pub busy_label: Option<String>,
    pub status_toast: Option<StatusToast>,

    // Top dashboard & Five-Ring state
    pub drives: Vec<DriveWatermarkStatus>,
    pub gov_report: Option<FullGovernanceReport>,
    pub history_summary: CleanupHistorySummary,
    pub drive_filter: Option<String>,
    pub ring_filter: Option<RingKind>,
    pub tier_filter: TierFilter,
    pub ring_search: String,
    pub expanded_nodes: HashSet<String>,
    pub expanded_detail_lists: HashSet<String>,
    pub node_action_overrides: HashMap<String, GovernanceAction>,
    pub selected_nodes: HashMap<String, (GovernanceNode, GovernanceAction)>,
    pub custom_destination: String,
    pub open_action_combo_node: Option<String>,

    // Preflight, Action Guide & Operation Detail modals
    pub preflight_modal: Option<PreflightModalState>,
    pub action_guide_modal: Option<ActionGuideModalState>,
    pub operation_detail_modal: Option<OperationDetailModalState>,

    // Guardian / Rules / Skill tab
    /// 最近一次从磁盘加载或成功保存的规则基线，用于拒绝 GUI 草稿覆盖外部写入。
    pub rules_disk_snapshot: RulesConfig,
    pub guardian_runs: Vec<GuardianRunRecord>,
    pub guardian_total_freed: u64,
    pub skill_targets: Vec<AgentSkillTarget>,
    pub rules_file_mtime: Option<SystemTime>,
    pub rules_dirty: bool,
    pub rules_external_change_pending: bool,
    pub last_rules_sync_check: Instant,
    pub new_rule_name: String,
    pub new_rule_dir: String,
    pub new_rule_glob: String,
    pub new_rule_age_h: u64,
    pub new_rule_tier: String,

    // Audit History tab
    pub history_items: Vec<DiffReport>,
    pub history_total_count: usize,
    pub history_limit: usize,
    pub history_category: HistoryCategoryFilter,
    pub history_search: String,

    // Staging Trash Backup tab
    pub trash_entries: Vec<TrashEntryRecord>,
    pub trash_recovery_paths: HashMap<String, Vec<String>>,
    // 沿用旧字段名，界面汇总所有待决记录，包括还原冲突和待核对项。
    pub staged_trash_count: usize,
    pub staged_trash_bytes: u64,
    pub show_all_trash_entries: bool,
    pub trash_volume_filter: Option<String>,
    pub trash_search: String,

    // Archive tab
    pub archive_stats: ArchiveStats,
    pub archive_sessions: Vec<SessionSummary>,
    pub archive_total: usize,
    pub search_hits: Vec<SearchHit>,
    pub search_error: Option<String>,
    pub search_query: String,
    pub filter_tool: String,
    pub filter_role: String,
    pub sort_by: String,
    pub use_regex: bool,
    pub active_session_id: Option<String>,
    pub active_session_detail: Option<SessionDetail>,
    pub sync_status_text: String,
}

impl Drop for DiskWardenApp {
    fn drop(&mut self) {
        // 窗口退出时优雅终止纯绿色应用内守护线程，零后台残留
        self.guardian_stop.store(true, Ordering::Relaxed);
    }
}

impl DiskWardenApp {
    pub fn new(cc: &eframe::CreationContext<'_>, config: DiskWardenConfig) -> Self {
        setup_chinese_fonts(&cc.egui_ctx);
        setup_theme(&cc.egui_ctx);

        let icon = build_app_icon();
        let img = egui::ColorImage::from_rgba_unmultiplied(
            [icon.width as usize, icon.height as usize],
            &icon.rgba,
        );
        let logo_tex = cc
            .egui_ctx
            .load_texture("dw_logo_v3", img, egui::TextureOptions::LINEAR);

        let (rules_cfg, startup_rule_error) = match config.load_rules_strict() {
            Ok(rules) => (rules, None),
            Err(e) => (RulesConfig::builtin(), Some(e)),
        };
        let rules_file_mtime = config.rules_mtime();
        let guardian_cfg = config.load_guardian_config();
        let history_limit = 200usize;
        let audit = AuditStore::new(config.history_db_path());
        let recovery = crate::foundation::executor::same_vol_trash::reconcile_trash(&audit);
        // 首次升级自动从存量 operations 表回填历史清理目录热点（纯 SQLite 操作，零磁盘扫描）
        if startup_rule_error.is_none() {
            audit.ensure_history_backfilled(&rules_cfg);
        }
        let history_items = audit.list_diff_reports(history_limit);
        let history_total_count = audit.count_diff_reports();
        let history_summary = audit.history_target_summary(10);
        let all_history_targets = audit.list_all_history_targets(500);
        let trash_entries = audit.list_trash_entries(true, i32::MAX as usize);
        let (staged_trash_count, staged_trash_bytes) = audit.count_pending_trash();
        let guardian_runs = audit.list_guardian_runs(50);
        let guardian_total_freed = audit.total_guardian_freed_bytes();
        let archive_stats = ArchiveStore::new(config.archive_db_path()).get_stats();
        let skill_targets = list_skill_targets();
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

        let (tx, rx) = mpsc::channel();
        let guardian_stop = Arc::new(AtomicBool::new(false));

        // 启动纯绿色应用内水位哨兵（窗口存活期间 定期轮询水位，默认历史优先免全盘扫，关窗即停）
        let g_runner = InAppGuardian::new(config.clone(), rules_cfg.clone(), guardian_cfg.clone());
        let tx_g = tx.clone();
        let ctx_g = cc.egui_ctx.clone();
        let _ = g_runner.spawn_background(guardian_stop.clone(), move |ev| {
            let _ = tx_g.send(BgEvent::GuardianTick(ev));
            ctx_g.request_repaint();
        });

        let mut cached_report = std::fs::read_to_string(config.data_dir.join("v3_2_scan_snapshot.json"))
            .ok()
            .and_then(|raw| serde_json::from_str::<FullGovernanceReport>(&raw).ok());
        if let Some(rep) = cached_report.as_mut() {
            rep.drives = drives.clone();
            annotate_report_with_history(rep, &all_history_targets);
        }

        let has_cached_snapshot = cached_report.is_some();
        let has_history_targets = history_summary.total_targets > 0;

        let rules_disk_snapshot = rules_cfg.clone();
        let mut app = Self {
            config,
            rules_cfg,
            guardian_draft: guardian_cfg.clone(),
            guardian_cfg,
            tx,
            rx,
            guardian_stop,
            logo_tex,
            titlebar_styled: false,
            active_tab: ActiveTab::Rings,
            sidebar_collapsed: false,
            scanning: false,
            scanning_history: false,
            busy_label: None,
            status_toast: None,
            drives,
            gov_report: cached_report,
            history_summary,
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
            guardian_runs,
            guardian_total_freed,
            skill_targets,
            rules_disk_snapshot,
            rules_file_mtime,
            rules_dirty: false,
            rules_external_change_pending: false,
            last_rules_sync_check: Instant::now(),
            new_rule_name: String::new(),
            new_rule_dir: String::new(),
            new_rule_glob: String::new(),
            new_rule_age_h: 24,
            new_rule_tier: "L2".into(),
            history_items,
            history_total_count,
            history_limit,
            history_category: HistoryCategoryFilter::All,
            history_search: String::new(),
            trash_recovery_paths: Self::recovery_paths(&audit, &trash_entries),
            trash_entries,
            staged_trash_count,
            staged_trash_bytes,
            show_all_trash_entries: false,
            trash_volume_filter: None,
            trash_search: String::new(),
            archive_stats,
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
        };

        // 启动策略：
        // - 已有上次快照：直接零盘扫描秒开（仅实时刷新分区水位），避免每次启动就全盘读目录；
        // - 无快照但已有历史清理目录：仅执行极速「历史目录快扫」；
        // - 全新冷启动（既无快照也无历史）：才执行一次全景五环扫描建立基线。
        if !has_cached_snapshot && startup_rule_error.is_none() {
            if has_history_targets {
                app.start_history_scan(&cc.egui_ctx);
            } else {
                app.start_full_scan(&cc.egui_ctx);
            }
        }
        match recovery {
            Ok(0) => {}
            Ok(n) => app.set_simple_toast(format!("{n} 项暂存需要核对，请查看暂存历史"), ACCENT_AMBER),
            Err(e) => app.set_simple_toast(format!("暂存核对失败，未执行销毁：{e}"), ACCENT_ROSE),
        }
        if let Some(e) = startup_rule_error {
            app.rules_external_change_pending = true;
            app.set_simple_toast(format!("规则未加载，请修复原文件后重新加载。{e}"), ACCENT_ROSE);
        }
        app
    }

    pub fn set_simple_toast(&mut self, msg: impl Into<String>, accent: Color32) {
        self.status_toast = Some(StatusToast::simple(msg, accent));
    }

    pub fn set_op_toast(
        &mut self,
        msg: impl Into<String>,
        accent: Color32,
        operation_id: Option<String>,
        guardian_run_id: Option<String>,
    ) {
        self.status_toast = Some(StatusToast::with_operation(
            msg,
            accent,
            operation_id,
            guardian_run_id,
        ));
    }

    pub fn open_toast_detail(&mut self) -> bool {
        let Some(toast) = self.status_toast.clone() else {
            return false;
        };
        if let Some(op_id) = toast.operation_id.as_deref().filter(|s| !s.is_empty()) {
            if self.open_operation_detail_by_id(op_id) {
                return true;
            }
        }
        if let Some(run_id) = toast.guardian_run_id.as_deref().filter(|s| !s.is_empty()) {
            let audit = AuditStore::new(self.config.history_db_path());
            if let Some(run) = audit
                .get_guardian_run(run_id)
                .or_else(|| self.guardian_runs.iter().find(|r| r.run_id == run_id).cloned())
            {
                self.open_guardian_run_detail(run);
                return true;
            }
        }
        false
    }

    pub fn open_path_in_explorer(&mut self, raw: &str) {
        match reveal_in_explorer(raw) {
            Ok(msg) => {
                self.set_simple_toast(msg, ACCENT_EMERALD_TEXT);
            }
            Err(err) => {
                invalidate_path_exists_entry(raw);
                self.set_simple_toast(err, ACCENT_AMBER_TEXT);
            }
        }
    }

    fn recovery_paths(audit: &AuditStore, entries: &[TrashEntryRecord]) -> HashMap<String, Vec<String>> {
        use crate::foundation::executor::cursor_db_prune::recovery_paths;
        entries.iter().filter_map(|entry| {
            let paths = recovery_paths(audit, entry);
            if paths.is_empty() { return None; }
            Some((entry.id.clone(), paths.into_iter().map(|p| p.display().to_string()).collect()))
        }).collect()
    }

    pub fn refresh_history_and_trash(&mut self) {
        invalidate_path_exists_cache();
        let audit = AuditStore::new(self.config.history_db_path());
        if let Err(e) = crate::foundation::executor::same_vol_trash::reconcile_interrupted_trash(&audit) {
            self.set_simple_toast(format!("暂存核对失败，待决列表可能不完整：{e}"), ACCENT_ROSE);
        }
        let lim = self.history_limit.max(50);
        self.history_items = audit.list_diff_reports(lim);
        self.history_total_count = audit.count_diff_reports();
        self.trash_entries = audit.list_trash_entries(!self.show_all_trash_entries, i32::MAX as usize);
        self.trash_recovery_paths = Self::recovery_paths(&audit, &self.trash_entries);
        let (staged_cnt, staged_bytes) = audit.count_pending_trash();
        self.staged_trash_count = staged_cnt;
        self.staged_trash_bytes = staged_bytes;
        self.guardian_runs = audit.list_guardian_runs(50);
        self.guardian_total_freed = audit.total_guardian_freed_bytes();
        self.history_summary = audit.history_target_summary(10);
    }

    /// 零目录遍历刷新各盘当前可用空间与水位（仅调用 Win32 GetDiskFreeSpaceExW）
    pub fn refresh_drives_zero_scan(&mut self) {
        let fresh: Vec<DriveWatermarkStatus> = list_disk_drives()
            .iter()
            .map(|d| {
                DriveWatermarkStatus::from_drive(
                    d,
                    self.guardian_cfg.warning_free_gb,
                    self.guardian_cfg.critical_free_gb,
                )
            })
            .collect();
        self.drives = fresh.clone();
        self.prune_stale_drive_filter();
        if let Some(rep) = self.gov_report.as_mut() {
            rep.drives = fresh;
        }
    }

    fn persist_gov_snapshot(&self) {
        if let Some(rep) = &self.gov_report {
            if let Ok(json) = serde_json::to_string(rep) {
                let _ = std::fs::write(self.config.data_dir.join("v3_2_scan_snapshot.json"), json);
            }
        }
    }

    pub fn reload_rules_from_disk(&mut self, notify: bool, custom_msg: Option<String>) {
        let mtime = self.config.rules_mtime();
        let rules = match self.config.load_rules_strict() {
            Ok(rules) => rules,
            Err(e) => {
                self.rules_file_mtime = mtime;
                self.rules_external_change_pending = true;
                self.set_simple_toast(format!("规则未更新，已保留当前设置。请修复原文件后重试。{e}"), ACCENT_ROSE);
                return;
            }
        };
        self.rules_cfg = rules;
        self.rules_disk_snapshot = self.rules_cfg.clone();
        self.rules_file_mtime = mtime;
        self.rules_dirty = false;
        self.rules_external_change_pending = false;
        if notify {
            self.refresh_history_and_trash();
            let msg = custom_msg.unwrap_or_else(|| {
                format!(
                    "已从 {} 重新加载规则库",
                    self.config.rules_path().display()
                )
            });
            self.set_simple_toast(msg, ACCENT_EMERALD_TEXT);
        }
    }

    /// 检测 rules.toml 是否被外部（如 Codex / Antigravity / OpenCode 等 AI Agent 或 CLI）修改并热同步
    pub fn check_external_rules_sync(&mut self, force: bool) {
        if !force && self.last_rules_sync_check.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.last_rules_sync_check = Instant::now();
        let disk_mtime = self.config.rules_mtime();
        if disk_mtime.is_some() && disk_mtime != self.rules_file_mtime {
            if self.rules_dirty {
                self.rules_external_change_pending = true;
            } else {
                self.reload_rules_from_disk(
                    true,
                    Some("检测到外部（AI Agent / CLI）更新了 rules.toml，已自动同步最新规则".into()),
                );
            }
        }
    }

    /// 优先按历史清理目录与已知热点极速快扫（零全盘遍历；若尚无任何历史记录则自动退回一次全景扫描建库）
    pub fn start_history_scan(&mut self, ctx: &egui::Context) {
        if self.scanning {
            return;
        }
        self.check_external_rules_sync(true);
        let audit_check = AuditStore::new(self.config.history_db_path());
        audit_check.ensure_history_backfilled(&self.rules_cfg);
        let summary_check = audit_check.history_target_summary(10);
        self.history_summary = summary_check;
        if self.history_summary.total_targets == 0 {
            self.set_simple_toast(
                "暂无历史清理目录记录，自动执行一次全景五环扫描以建立历史热点索引...",
                ACCENT_BLUE_TEXT,
            );
            self.start_full_scan(ctx);
            return;
        }

        self.scanning = true;
        self.scanning_history = true;
        let cfg = self.config.clone();
        let rules = self.rules_cfg.clone();
        let gcfg = self.guardian_cfg.clone();
        let existing_report = self.gov_report.clone();
        let mut preferred_drives: Vec<String> = Vec::new();
        if let Some(df) = &self.drive_filter {
            preferred_drives.push(df.clone());
        }
        for d in &self.drives {
            if d.level == WatermarkLevel::Critical {
                if let Some(dk) = extract_drive_key(&d.drive) {
                    if !preferred_drives.contains(&dk) {
                        preferred_drives.push(dk);
                    }
                }
            }
        }
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();

        thread::spawn(move || {
            let audit = AuditStore::new(cfg.history_db_path());
            let targets = audit.list_history_targets_prioritized(&preferred_drives, None, false, 200);
            let guard = SafetyGuard::capture(&rules, false);
            let probe = probe_history_targets(&targets, &rules, &guard, Some(&audit));
            let fresh_drives: Vec<DriveWatermarkStatus> = list_disk_drives()
                .iter()
                .map(|d| {
                    DriveWatermarkStatus::from_drive(d, gcfg.warning_free_gb, gcfg.critical_free_gb)
                })
                .collect();
            let mut report = if let Some(prev) = existing_report.as_ref() {
                merge_history_probe_into_report(prev, &probe, &targets, fresh_drives)
            } else {
                build_report_from_history_probe(&probe, &gcfg, "history_only")
            };
            let all_hist = audit.list_all_history_targets(500);
            annotate_report_with_history(&mut report, &all_hist);
            let _ = tx.send(BgEvent::HistoryScanDone {
                report,
                probed_count: probe.probed_count,
                hit_count: probe.hit_count,
            });
            ctx_c.request_repaint();
        });
    }

    pub fn start_full_scan(&mut self, ctx: &egui::Context) {
        if self.scanning {
            return;
        }
        self.check_external_rules_sync(true);
        self.scanning = true;
        self.scanning_history = false;
        if self.gov_report.is_none() {
            self.gov_report = Some(FullGovernanceReport {
                drives: self.drives.clone(),
                ..Default::default()
            });
        }
        let cfg = self.config.clone();
        let rules = self.rules_cfg.clone();
        let gcfg = self.guardian_cfg.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let registry = RingRegistry::default_all(false);
            let tx_p = tx.clone();
            let ctx_p = ctx_c.clone();
            let report = registry.scan_rings_progressive(
                &cfg,
                &rules,
                &gcfg,
                None,
                false,
                move |ring, summary, nodes| {
                    let _ = tx_p.send(BgEvent::RingPartialDone {
                        ring,
                        summary,
                        nodes,
                    });
                    ctx_p.request_repaint();
                },
            );
            let _ = tx.send(BgEvent::FullScanDone(report));
            ctx_c.request_repaint();
        });
    }

    pub fn start_preflight_selected(&mut self, ctx: &egui::Context) {
        let raw_entries: Vec<(GovernanceNode, GovernanceAction)> =
            self.selected_nodes.values().cloned().collect();
        if raw_entries.is_empty() {
            return;
        }
        let (entries, dropped_redundant) = deduplicate_conflicting_exec_entries(raw_entries);
        if dropped_redundant > 0 {
            self.set_simple_toast(
                format!(
                    "已自动合并去重 {dropped_redundant} 项被父沙盒整目录操作涵盖的内部构建缓存，避免重复处理"
                ),
                ACCENT_CYAN_TEXT,
            );
        }
        self.busy_label = Some("正在执行五维路径锁与 RestartManager 句柄预检...".into());
        let rules = self.rules_cfg.clone();
        let dest = self.custom_destination.trim().to_string();
        let cfg = self.config.clone();
        let policy = self.guardian_cfg.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();

        thread::spawn(move || {
            let guard = SafetyGuard::capture(&rules, true);
            let executor = CleanupExecutor::new(cfg, policy);
            let mut items = Vec::with_capacity(entries.len());
            let mut has_hard_blocker = false;
            let mut total_reclaim_est = 0u64;
            let mut has_irreversible = false;
            let mut has_vhdx_uac = false;

            for (node, action) in entries {
                let mut live_locks = node.lock_evidence.clone();
                // 统一执行全维度实时复检（覆盖单路径、member_paths 批次、宿主客户端进程、所属工程活跃进程与内核共享锁）
                for e in guard.inspect_node_live(&node) {
                    if !live_locks
                        .iter()
                        .any(|x| x.summary == e.summary && x.ref_file == e.ref_file)
                    {
                        live_locks.push(e);
                    }
                }
                if live_locks.iter().any(|l| l.is_hard_blocker)
                    && matches!(
                        action,
                        GovernanceAction::FastPurge
                            | GovernanceAction::SameVolumeTrash
                            | GovernanceAction::SafeQuarantine
                            | GovernanceAction::RetainLatestN
                            | GovernanceAction::GitWorktreePrune
                            | GovernanceAction::CursorKvPruneRebuild
                            | GovernanceAction::NtfsLzxCompress
                    )
                {
                    has_hard_blocker = true;
                }
                if matches!(
                    action,
                    GovernanceAction::FastPurge
                        | GovernanceAction::RetainLatestN
                        | GovernanceAction::VhdxCompactElevated
                ) {
                    has_irreversible = true;
                }
                if action == GovernanceAction::VhdxCompactElevated {
                    has_vhdx_uac = true;
                }
                // Reuse the executor's read-only selection, including lease and nested keep rules.
                let space_preview = if live_locks.iter().any(|l| l.is_hard_blocker) {
                    "阻断项不计入预计释放".into()
                } else if matches!(action, GovernanceAction::FastPurge | GovernanceAction::SameVolumeTrash
                    | GovernanceAction::RetainLatestN) {
                    let preview = executor.execute_batch_with_context(
                        &[GovernanceExecRequest { node: node.clone(), action, destination: None }],
                        Some(&guard), true, ExecAuditContext { save_to_audit: false, ..Default::default() }
                    );
                    let item = &preview.items[0];
                    if item.status != "dry_run" {
                        has_hard_blocker = true;
                        format!("已阻断 · {}", item.message)
                    } else if action == GovernanceAction::SameVolumeTrash {
                        let moved = item.before_disk_bytes.saturating_sub(item.after_disk_bytes);
                        format!("预计暂存 {} · 净释放 0", format_bytes(moved))
                    } else {
                        total_reclaim_est = total_reclaim_est.saturating_add(preview.estimated_reclaim_bytes);
                        preview.space_label()
                    }
                } else {
                    match action {
                        GovernanceAction::CursorKvPruneRebuild => "保留原库，另需新库空间".into(),
                        GovernanceAction::RelocateJunction | GovernanceAction::SafeQuarantine =>
                            "目标盘新增占用，全机净释放预计为 0".into(),
                        _ if node.reclaimable_bytes == 0 => "预计释放待测".into(),
                        _ => {
                            total_reclaim_est = total_reclaim_est.saturating_add(node.reclaimable_bytes);
                            format!("预计释放 {}", format_bytes(node.reclaimable_bytes))
                        }
                    }
                };

                let item_dest = if matches!(
                    action,
                    GovernanceAction::RelocateJunction
                        | GovernanceAction::SafeQuarantine
                        | GovernanceAction::CursorKvPruneRebuild
                ) && !dest.is_empty()
                {
                    if action == GovernanceAction::CursorKvPruneRebuild {
                        Some(dest.clone())
                    } else {
                        let sub = node
                            .name
                            .chars()
                            .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                            .collect::<String>();
                        Some(Path::new(&dest).join(sub).to_string_lossy().into_owned())
                    }
                } else {
                    None
                };

                items.push(PreflightModalItem {
                    node,
                    action,
                    destination: item_dest,
                    live_locks,
                    space_preview,
                });
            }

            let state = PreflightModalState {
                items,
                has_hard_blocker,
                total_reclaim_est,
                has_irreversible,
                has_vhdx_uac,
                confirm_irreversible: false,
                confirming_orphan: None,
            };
            let _ = tx.send(BgEvent::PreflightDone(state));
            ctx_c.request_repaint();
        });
    }

    pub fn start_execute_preflight(&mut self, ctx: &egui::Context, dry_run: bool) {
        let Some(modal) = self.preflight_modal.take() else {
            return;
        };
        self.busy_label = Some(if dry_run {
            "正在执行 Dry-Run 演练...".into()
        } else {
            "正在执行空间治理策略...".into()
        });
        let cfg = self.config.clone();
        let (rules, gcfg) = match cfg.load_rules_strict().and_then(|r| cfg.load_guardian_config_strict().map(|g| (r,g))) {
            Ok(v) => v,
            Err(e) => { self.busy_label = None; self.set_simple_toast(e, ACCENT_ROSE); return; }
        };
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();

        thread::spawn(move || {
            let reqs: Vec<GovernanceExecRequest> = modal
                .items
                .into_iter()
                .map(|it| GovernanceExecRequest {
                    node: it.node,
                    action: it.action,
                    destination: it.destination,
                })
                .collect();
            let req_count = reqs.len();
            let guard = SafetyGuard::capture(&rules, true);
            let exec = CleanupExecutor::new(cfg, gcfg);
            let rep = exec.execute_batch_with_context(
                &reqs,
                Some(&guard),
                dry_run,
                ExecAuditContext {
                    source: "gui_manual".into(),
                    trigger_reason: "manual".into(),
                    title: format!(
                        "五环磁盘治理批量执行（{req_count} 项）{}",
                        if dry_run { " (Dry-Run 演练)" } else { "" }
                    ),
                    summary: None,
                    guardian_run_id: None,
                    related_operation_id: None,
                    save_to_audit: true,
                },
            );
            let _ = tx.send(BgEvent::ExecDone(rep));
            ctx_c.request_repaint();
        });
    }

    pub fn start_guardian_sweep(&mut self, ctx: &egui::Context, dry_run: bool) {
        self.start_guardian_sweep_with_mode(ctx, dry_run, GuardianScanMode::HistoryFirst);
    }

    pub fn start_guardian_sweep_with_mode(
        &mut self,
        ctx: &egui::Context,
        dry_run: bool,
        mode: GuardianScanMode,
    ) {
        self.check_external_rules_sync(true);
        let settings = self.config.load_guardian_config_strict()
            .and_then(|cfg| self.config.load_rules_strict().map(|rules| (cfg, rules)));
        let (cfg, rules) = match settings {
            Ok(v) => v,
            Err(e) => { self.set_simple_toast(e, ACCENT_ROSE); return; }
        };
        if !dry_run && !cfg.auto_purge_l0 {
            self.set_simple_toast("当前仅监测。可先演练，启用并保存直清设置后再执行。", ACCENT_AMBER);
            return;
        }
        self.busy_label = Some(match (dry_run, mode) {
            (true, GuardianScanMode::ForceFullScan) => "守护全量探索演练中 (Dry-Run)...".into(),
            (true, _) => "历史优先守护演练中 (免全盘扫 Dry-Run)...".into(),
            (false, GuardianScanMode::ForceFullScan) => "正在执行轻量 L0 全量探索守护...".into(),
            (false, _) => "正在按历史清理目录优先执行守护 (免全盘扫)...".into(),
        });
        let guardian = InAppGuardian::new(self.config.clone(), rules, cfg);
        let pref_drives: Vec<String> = self.drive_filter.clone().into_iter().collect();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let rec = guardian.run_once_with_options(
                "manual",
                dry_run,
                &[
                    RingKind::AgentState,
                    RingKind::AgentSprawl,
                    RingKind::PatternAndCaches,
                    RingKind::ModelHub,
                ],
                mode,
                &pref_drives,
            );
            let _ = tx.send(BgEvent::GuardianManualDone(rec));
            ctx_c.request_repaint();
        });
    }

    pub fn start_restore_trash(&mut self, ctx: &egui::Context, trash_id: String) {
        self.busy_label = Some("正在核对备份并恢复...".into());
        let db = self.config.history_db_path();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let audit = AuditStore::new(db);
            let (res, rep) = restore_from_same_volume_trash_audited(&trash_id, &audit, "trash_restore");
            let msg_res = trash_result(&rep, res.map(|_| ()));
            let _ = tx.send(BgEvent::TrashOpDone {
                result: msg_res,
                operation_id: rep.audit_error.is_none().then_some(rep.operation_id),
            });
            ctx_c.request_repaint();
        });
    }

    pub fn start_purge_trash(&mut self, ctx: &egui::Context, trash_id: String) {
        self.busy_label = Some("正在多线程销毁暂存备份项...".into());
        let db = self.config.history_db_path();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let audit = AuditStore::new(db);
            let (res, rep) = purge_same_volume_trash_entry_audited(&trash_id, &audit, "trash_purge");
            let msg_res = trash_result(&rep, res.map(|_| ()));
            let _ = tx.send(BgEvent::TrashOpDone {
                result: msg_res,
                operation_id: rep.audit_error.is_none().then_some(rep.operation_id),
            });
            ctx_c.request_repaint();
        });
    }

    pub fn start_purge_expired_trash(&mut self, ctx: &egui::Context) {
        self.busy_label = Some("正在清理到期暂存备份...".into());
        let db = self.config.history_db_path();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let audit = AuditStore::new(db);
            let (out, rep) = purge_expired_trash_audited(&audit, false, "trash_purge_expired");
            let _ = tx.send(BgEvent::TrashOpDone {
                result: trash_result(&rep, match out.errors.first() {
                    Some(reason) => Err(format!("已处理 {} 项，{} 项异常。{}", out.count, out.errors.len(), reason)),
                    None => Ok(()),
                }),
                operation_id: rep.audit_error.is_none().then_some(rep.operation_id),
            });
            ctx_c.request_repaint();
        });
    }

    pub fn start_undo_v2_op(&mut self, ctx: &egui::Context, op_id: String) {
        self.busy_label = Some("正在撤销历史操作...".into());
        let cfg = self.config.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let opt = InPlaceOptimizer::new(cfg);
            let res = opt.undo_operation(&op_id, false).map_err(|e| e.to_string());
            let _ = tx.send(BgEvent::UndoDone(res));
            ctx_c.request_repaint();
        });
    }

    pub fn start_purge_v2_quarantine(&mut self, ctx: &egui::Context, op_id: String) {
        self.busy_label = Some("正在清空隔离区副本...".into());
        let cfg = self.config.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let opt = InPlaceOptimizer::new(cfg);
            let res = opt
                .purge_quarantine_operation(&op_id, false)
                .map_err(|e| e.to_string());
            let _ = tx.send(BgEvent::UndoDone(res));
            ctx_c.request_repaint();
        });
    }

    pub fn start_archive_sync(&mut self, ctx: &egui::Context) {
        self.busy_label = Some("正在增量同步 AI 会话到 Zstd FTS5 归档库...".into());
        let cfg = self.config.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let history_db = cfg.history_db_path();
            let archive_db = cfg.archive_db_path();
            let eng = ArchiveSyncEngine::new(cfg);
            let sum = eng.sync(None, false);
            let audit = AuditStore::new(history_db);
            let rep = audit.record_archive_sync("archive", &archive_db, &sum);
            let _ = tx.send(BgEvent::SyncDone {
                summary: sum,
                operation_id: Some(rep.operation_id),
            });
            ctx_c.request_repaint();
        });
    }

    pub fn refresh_archive(&mut self, ctx: &egui::Context) {
        let db = self.config.archive_db_path();
        let q = self.search_query.clone();
        let tool = if self.filter_tool.is_empty() {
            None
        } else {
            Some(self.filter_tool.clone())
        };
        let role = if self.filter_role.is_empty() {
            None
        } else {
            Some(self.filter_role.clone())
        };
        let sort = self.sort_by.clone();
        let use_rx = self.use_regex;
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let store = ArchiveStore::new(db);
            let stats = store.get_stats();
            let engine = ArchiveSearchEngine::new(store);
            let (total_sessions, sessions) =
                engine.browse_sessions(tool.as_deref(), None, &sort, 80, 0);
            let (hits, search_error) = if q.trim().is_empty() {
                (Vec::new(), None)
            } else {
                match engine.search_messages(&q, tool.as_deref(), role.as_deref(), use_rx, 80) {
                    Ok((_, h)) => (h, None),
                    Err(e) => (Vec::new(), Some(e)),
                }
            };
            let _ = tx.send(BgEvent::ArchiveLoaded {
                stats,
                sessions,
                total_sessions,
                hits,
                search_error,
            });
            ctx_c.request_repaint();
        });
    }

    pub fn open_session_detail(&mut self, ctx: &egui::Context, sid: String) {
        self.active_session_id = Some(sid.clone());
        let db = self.config.archive_db_path();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let eng = ArchiveSearchEngine::new(ArchiveStore::new(db));
            let detail = eng.get_session_detail(&sid);
            let _ = tx.send(BgEvent::SessionDetailLoaded(detail));
            ctx_c.request_repaint();
        });
    }

    pub fn poll_bg_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                BgEvent::RingPartialDone {
                    ring,
                    summary,
                    nodes,
                } => {
                    invalidate_path_exists_cache();
                    let rep = self.gov_report.get_or_insert_with(Default::default);
                    rep.ring_summaries.retain(|s| s.ring != ring.code());
                    rep.ring_summaries.push(summary);
                    rep.nodes.retain(|n| n.ring != ring);
                    rep.nodes.extend(nodes);
                    crate::domains::recompute_report_summaries(rep);
                }
                BgEvent::FullScanDone(rep) => {
                    self.scanning = false;
                    self.scanning_history = false;
                    invalidate_path_exists_cache();
                    self.drives = rep.drives.clone();
                    self.prune_stale_drive_filter();
                    self.gov_report = Some(rep);
                    self.persist_gov_snapshot();
                    self.refresh_history_and_trash();
                    self.selected_nodes.clear();
                }
                BgEvent::HistoryScanDone {
                    report,
                    probed_count,
                    hit_count,
                } => {
                    self.scanning = false;
                    self.scanning_history = false;
                    invalidate_path_exists_cache();
                    let dur = report.duration_seconds;
                    self.drives = report.drives.clone();
                    self.prune_stale_drive_filter();
                    self.gov_report = Some(report);
                    self.persist_gov_snapshot();
                    self.refresh_history_and_trash();
                    self.selected_nodes.clear();
                    self.set_simple_toast(
                        format!(
                            "历史目录快扫完成（{:.2}s）：定向复查 {probed_count} 个历史热点，命中 {hit_count} 项（已免全盘扫描）",
                            dur
                        ),
                        ACCENT_EMERALD_TEXT,
                    );
                }
                BgEvent::PreflightDone(modal) => {
                    self.busy_label = None;
                    self.preflight_modal = Some(modal);
                }
                BgEvent::ExecDone(diff) => {
                    self.busy_label = None;
                    self.selected_nodes.clear();
                    self.refresh_history_and_trash();
                    let label = if diff.dry_run { "Dry-Run 演练完成" } else { "治理执行完成" };
                    let op_id = diff.operation_id.clone();
                    let gr_id = diff.guardian_run_id.clone();
                    self.set_op_toast(
                        format!(
                            "{label} · {} · {} 项{}",
                            diff.space_label(), diff.items.len(),
                            diff.audit_error.as_ref().map(|e|format!(" · 审计失败：{e}")).unwrap_or_default()
                        ),
                        if diff.audit_error.is_some() || diff.counts().2 > 0 { ACCENT_ROSE } else { ACCENT_EMERALD_TEXT },
                        Some(op_id),
                        gr_id,
                    );
                    if !diff.dry_run {
                        // 零目录遍历：仅 1ms 刷新分区水位 + 纯内存按 DiffReport 本地更新节点快照，不再触发全盘扫描！
                        self.refresh_drives_zero_scan();
                        let fresh_drives = self.drives.clone();
                        let audit = AuditStore::new(self.config.history_db_path());
                        let hist = audit.list_all_history_targets(500);
                        if let Some(rep) = self.gov_report.as_mut() {
                            apply_diff_report_to_cached_report(rep, &diff, fresh_drives);
                            annotate_report_with_history(rep, &hist);
                        }
                        self.persist_gov_snapshot();
                    }
                }
                BgEvent::GuardianTick(tick) => {
                    // 外部更新与脏草稿冲突时放弃过期草稿，避免撤权后再次提交旧开关。
                    if self.guardian_cfg != tick.effective_config {
                        if self.guardian_draft != self.guardian_cfg {
                            self.set_simple_toast("守护策略已在外部更改，过期草稿已撤销。请重新核对授权。", ACCENT_AMBER);
                        }
                        self.guardian_draft = tick.effective_config.clone();
                    }
                    self.guardian_cfg = tick.effective_config;
                    if let Some(warning) = tick.warning {
                        self.set_simple_toast(warning, ACCENT_AMBER);
                    }
                    self.drives = tick.drives.clone();
                    self.prune_stale_drive_filter();
                    if let Some(rep) = self.gov_report.as_mut() {
                        rep.drives = tick.drives;
                    }
                    if let Some(rec) = tick.run_record {
                        self.refresh_history_and_trash();
                        if !rec.dry_run {
                            if let Some(op_id) = rec.operation_id.as_deref() {
                                let audit = AuditStore::new(self.config.history_db_path());
                                if let Some(diff) = audit.get_diff_report(op_id) {
                                    let fresh_drives = self.drives.clone();
                                    let hist = audit.list_all_history_targets(500);
                                    if let Some(rep) = self.gov_report.as_mut() {
                                        apply_diff_report_to_cached_report(rep, &diff, fresh_drives);
                                        annotate_report_with_history(rep, &hist);
                                    }
                                    self.persist_gov_snapshot();
                                }
                            }
                        }
                        self.set_op_toast(
                            format!("应用内守护已自动运行：{}", rec.summary),
                            ACCENT_EMERALD_TEXT,
                            rec.operation_id.clone(),
                            Some(rec.run_id.clone()),
                        );
                    }
                }
                BgEvent::GuardianManualDone(rec) => {
                    self.busy_label = None;
                    self.refresh_history_and_trash();
                    self.set_op_toast(
                        rec.summary.clone(),
                        ACCENT_EMERALD_TEXT,
                        rec.operation_id.clone(),
                        Some(rec.run_id.clone()),
                    );
                    if !rec.dry_run {
                        // 零全盘重扫：刷新分区水位 + 按守护审计记录本地增量更新视图
                        self.refresh_drives_zero_scan();
                        if let Some(op_id) = rec.operation_id.as_deref() {
                            let audit = AuditStore::new(self.config.history_db_path());
                            if let Some(diff) = audit.get_diff_report(op_id) {
                                let fresh_drives = self.drives.clone();
                                let hist = audit.list_all_history_targets(500);
                                if let Some(rep) = self.gov_report.as_mut() {
                                    apply_diff_report_to_cached_report(rep, &diff, fresh_drives);
                                    annotate_report_with_history(rep, &hist);
                                }
                            }
                        }
                        self.persist_gov_snapshot();
                    }
                }
                BgEvent::TrashOpDone {
                    result,
                    operation_id,
                } => {
                    self.busy_label = None;
                    self.refresh_history_and_trash();
                    // Even a partial failure can change the actual drive balance.
                    self.refresh_drives_zero_scan();
                    self.persist_gov_snapshot();
                    match result {
                        Ok(msg) => {
                            self.set_op_toast(msg, ACCENT_EMERALD_TEXT, operation_id, None);
                        }
                        Err(e) => self.set_op_toast(e, ACCENT_ROSE_TEXT, operation_id, None),
                    }
                }
                BgEvent::UndoDone(res) => {
                    self.busy_label = None;
                    self.refresh_history_and_trash();
                    match res {
                        Ok(d) => {
                            self.refresh_drives_zero_scan();
                            self.persist_gov_snapshot();
                            self.set_op_toast(
                                format!(
                                    "操作完成：{}（{} · 已刷新分区水位，如需更新目录体积可点「历史目录快扫」）",
                                    d.effective_title(),
                                    d.operation_id
                                ),
                                ACCENT_EMERALD_TEXT,
                                Some(d.operation_id),
                                None,
                            );
                        }
                        Err(e) => self.set_simple_toast(e, ACCENT_ROSE_TEXT),
                    }
                }
                BgEvent::SyncDone {
                    summary: s,
                    operation_id,
                } => {
                    self.busy_label = None;
                    self.refresh_history_and_trash();
                    self.sync_status_text = format!(
                        "同步完成 ({:.2}s)：解析 {} 源 / 跳过未变更 {} / 更新 {} 会话",
                        s.duration_seconds,
                        s.sources_parsed,
                        s.sources_skipped_unchanged,
                        s.sessions_upserted
                    );
                    self.set_op_toast(
                        self.sync_status_text.clone(),
                        ACCENT_EMERALD_TEXT,
                        operation_id,
                        None,
                    );
                    self.refresh_archive(ctx);
                }
                BgEvent::ArchiveLoaded {
                    stats,
                    sessions,
                    total_sessions,
                    hits,
                    search_error,
                } => {
                    self.archive_stats = stats;
                    self.archive_sessions = sessions;
                    self.archive_total = total_sessions;
                    self.search_hits = hits;
                    self.search_error = search_error;
                }
                BgEvent::SessionDetailLoaded(d) => {
                    self.active_session_detail = d;
                }
            }
        }
    }

    fn prune_stale_drive_filter(&mut self) {
        if let Some(df) = self.drive_filter.as_deref() {
            if !self.drives.is_empty()
                && !self.drives.iter().any(|d| {
                    tab_rings::extract_drive_key(&d.drive).as_deref() == Some(df)
                })
            {
                self.drive_filter = None;
            }
        }
    }

    pub fn switch_active_tab(&mut self, tab: ActiveTab, ctx: &egui::Context) {
        self.active_tab = tab;
        invalidate_path_exists_cache();
        match tab {
            ActiveTab::AuditHistory | ActiveTab::TrashBackup => self.refresh_history_and_trash(),
            ActiveTab::GuardianRules => {
                self.check_external_rules_sync(true);
                self.refresh_history_and_trash();
                self.skill_targets = list_skill_targets();
            }
            ActiveTab::Archive => self.refresh_archive(ctx),
            ActiveTab::Rings => {
                self.check_external_rules_sync(true);
            }
        }
    }

    fn paint_sidebar_divider(ui: &mut egui::Ui) {
        let avail_w = ui.available_width();
        let (rect, _) = ui.allocate_exact_size(Vec2::new(avail_w, 1.0), Sense::hover());
        ui.painter().line_segment(
            [
                Pos2::new(rect.left() + 2.0, rect.center().y),
                Pos2::new(rect.right() - 2.0, rect.center().y),
            ],
            Stroke::new(1.0, BORDER_SUBTLE),
        );
    }

    fn render_sidebar_nav_item(
        &self,
        ui: &mut egui::Ui,
        tab: ActiveTab,
        label: &str,
        badge: Option<usize>,
        show_spinner: bool,
    ) -> egui::Response {
        let active = self.active_tab == tab;
        let collapsed = self.sidebar_collapsed;
        let item_h = 38.0;
        let (rect, resp) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), item_h), Sense::click());
        let hovered = resp.hovered();

        if ui.is_rect_visible(rect) {
            let p = ui.painter();
            if active {
                let fill = if hovered {
                    Color32::from_rgb(28, 45, 78)
                } else {
                    Color32::from_rgb(24, 39, 68)
                };
                p.rect_filled(rect, CornerRadius::same(8), fill);
                // WinUI 3 / Magpie 标志性左侧竖向激活指示条（已有左侧指示，无需外框）
                let bar = Rect::from_min_max(
                    Pos2::new(rect.left() + 2.0, rect.center().y - 9.0),
                    Pos2::new(rect.left() + 5.2, rect.center().y + 9.0),
                );
                p.rect_filled(bar, CornerRadius::same(2), ACCENT_BLUE);
            } else if hovered {
                p.rect_filled(
                    rect,
                    CornerRadius::same(8),
                    Color32::from_rgba_unmultiplied(255, 255, 255, 11),
                );
            }

            let icon_color = if active {
                ACCENT_BLUE_TEXT
            } else if hovered {
                TEXT_PRIMARY
            } else {
                TEXT_MUTED
            };

            if collapsed {
                let icon_rect = Rect::from_center_size(rect.center(), Vec2::splat(16.0));
                paint_tab_icon(p, icon_rect, tab, icon_color);

                if show_spinner {
                    let dot_c = Pos2::new(rect.right() - 8.5, rect.top() + 8.5);
                    p.circle_filled(dot_c, 3.3, ACCENT_AMBER);
                } else if let Some(cnt) = badge {
                    let badge_txt = if cnt > 99 {
                        "99+".to_string()
                    } else {
                        cnt.to_string()
                    };
                    let galley = ui.fonts(|f| {
                        f.layout_no_wrap(
                            badge_txt,
                            egui::FontId::proportional(9.0),
                            if active { Color32::WHITE } else { ACCENT_BLUE_TEXT },
                        )
                    });
                    let bw = (galley.size().x + 6.0).max(14.0);
                    let bh = 13.0;
                    let b_rect = Rect::from_min_size(
                        Pos2::new(rect.right() - bw - 2.0, rect.top() + 2.5),
                        Vec2::new(bw, bh),
                    );
                    p.rect_filled(
                        b_rect,
                        CornerRadius::same(99),
                        if active { SOLID_BLUE } else { ACCENT_BLUE_BG },
                    );
                    p.rect_stroke(
                        b_rect,
                        CornerRadius::same(99),
                        Stroke::new(1.0, ACCENT_BLUE),
                        StrokeKind::Inside,
                    );
                    let tp = Pos2::new(
                        b_rect.center().x - galley.size().x * 0.5,
                        b_rect.center().y - galley.size().y * 0.5,
                    );
                    p.galley(tp, galley, Color32::WHITE);
                }
            } else {
                let icon_rect = Rect::from_center_size(
                    Pos2::new(rect.left() + 22.0, rect.center().y),
                    Vec2::splat(15.0),
                );
                paint_tab_icon(p, icon_rect, tab, icon_color);

                let text_col = if active {
                    Color32::WHITE
                } else if hovered {
                    TEXT_PRIMARY
                } else {
                    TEXT_SECONDARY
                };
                let mut rt = RichText::new(label).size(12.8).color(text_col);
                if active {
                    rt = rt.strong();
                }
                let max_text_w = (rect.width() - 48.0 - if badge.is_some() || show_spinner { 34.0 } else { 8.0 }).max(40.0);
                let galley = egui::WidgetText::from(rt).into_galley(
                    ui,
                    Some(egui::TextWrapMode::Truncate),
                    max_text_w,
                    egui::TextStyle::Button,
                );
                let text_pos = Pos2::new(
                    rect.left() + 38.0,
                    rect.center().y - galley.size().y * 0.5,
                );
                p.add(
                    egui::epaint::TextShape::new(text_pos, galley, text_col)
                        .with_override_text_color(text_col),
                );

                if show_spinner {
                    let spin_rect = Rect::from_center_size(
                        Pos2::new(rect.right() - 16.0, rect.center().y),
                        Vec2::splat(12.0),
                    );
                    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(spin_rect));
                    child.add(egui::Spinner::new().size(12.0).color(ACCENT_AMBER_TEXT));
                } else if let Some(cnt) = badge {
                    let badge_txt = if cnt > 999 {
                        "999+".to_string()
                    } else {
                        cnt.to_string()
                    };
                    let fg = if active { ACCENT_BLUE_TEXT } else { TEXT_MUTED };
                    let bg = if active { ACCENT_BLUE_BG } else { BG_CONTROL };
                    let border = Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 70);
                    let galley = ui.fonts(|f| {
                        f.layout_no_wrap(badge_txt, egui::FontId::proportional(10.0), fg)
                    });
                    let bw = (galley.size().x + 10.0).max(20.0);
                    let bh = 17.0;
                    let b_rect = Rect::from_min_size(
                        Pos2::new(rect.right() - bw - 8.0, rect.center().y - bh * 0.5),
                        Vec2::new(bw, bh),
                    );
                    p.rect_filled(b_rect, CornerRadius::same(99), bg);
                    p.rect_stroke(
                        b_rect,
                        CornerRadius::same(99),
                        Stroke::new(1.0, border),
                        StrokeKind::Inside,
                    );
                    let tp = Pos2::new(
                        b_rect.center().x - galley.size().x * 0.5,
                        b_rect.center().y - galley.size().y * 0.5,
                    );
                    p.galley(tp, galley, fg);
                }
            }
        }

        attach_btn_tooltip(resp, &active_tab_guide(tab))
    }

    /// 左侧可折叠导航栏（参考 CC-Switch / Magpie 现代桌面端导航模式）
    pub fn render_left_sidebar(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::B)) {
            self.sidebar_collapsed = !self.sidebar_collapsed;
        }

        let collapsed = self.sidebar_collapsed;
        let sidebar_w = if collapsed {
            SIDEBAR_COLLAPSED_WIDTH
        } else {
            SIDEBAR_EXPANDED_WIDTH
        };
        let mut clicked_tab: Option<ActiveTab> = None;
        let mut toggle_collapse = false;

        let audit_cnt = self.history_total_count.max(self.history_items.len());
        let audit_badge = (audit_cnt > 0).then_some(audit_cnt);
        let trash_badge = (self.staged_trash_count > 0).then_some(self.staged_trash_count);
        let archive_badge = (self.archive_stats.session_count > 0)
            .then_some(self.archive_stats.session_count as usize);

        let panel_resp = egui::SidePanel::left("v3_nav_sidebar")
            .resizable(false)
            .show_separator_line(false)
            .exact_width(sidebar_w)
            .frame(
                Frame::new()
                    .fill(BG_HEADER)
                    .inner_margin(Margin {
                        left: if collapsed { 8 } else { 11 },
                        right: if collapsed { 8 } else { 11 },
                        top: 12,
                        bottom: 12,
                    }),
            )
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;

                // 1. 顶部品牌与折叠按钮（折叠后不额外显示展开按钮，Logo 本身即展开按钮）
                if collapsed {
                    ui.vertical_centered(|ui| {
                        let (logo_slot, logo_resp) =
                            ui.allocate_exact_size(Vec2::splat(34.0), Sense::click());
                        if logo_resp.hovered() {
                            ui.painter().rect_filled(
                                logo_slot,
                                CornerRadius::same(8),
                                Color32::from_rgba_unmultiplied(255, 255, 255, 14),
                            );
                        }
                        let logo_rect = Rect::from_center_size(logo_slot.center(), Vec2::splat(28.0));
                        ui.painter().image(
                            self.logo_tex.id(),
                            logo_rect,
                            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                            Color32::WHITE,
                        );
                        if btn_tip(
                            logo_resp,
                            concat!("DiskWarden v", env!("CARGO_PKG_VERSION"), " · 点击展开导航栏 (Ctrl+B)"),
                            "AI 时代五环磁盘守护工具（五环治理 · 三级自治 · 路径风控 · 内置 MCP/Skill）。折叠态下点击 Logo 即可展开左侧导航栏。",
                            "点击 Logo 展开左侧完整菜单与守护状态卡片，或随时按快捷键 Ctrl+B 切换折叠 / 展开。",
                        )
                        .clicked()
                        {
                            toggle_collapse = true;
                        }
                    });
                } else {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        ui.add(egui::Image::new((self.logo_tex.id(), Vec2::splat(28.0))));
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            ui.label(
                                RichText::new("DiskWarden")
                                    .size(15.0)
                                    .strong()
                                    .color(Color32::WHITE),
                            );
                            ui.label(
                                RichText::new(concat!("v", env!("CARGO_PKG_VERSION"), " · 磁盘守望者"))
                                    .size(10.2)
                                    .color(ACCENT_BLUE_TEXT),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let (tr, tresp) =
                                ui.allocate_exact_size(Vec2::splat(28.0), Sense::click());
                            if tresp.hovered() {
                                ui.painter()
                                    .rect_filled(tr, CornerRadius::same(7), BG_CONTROL_HOVER);
                                ui.painter().rect_stroke(
                                    tr,
                                    CornerRadius::same(7),
                                    Stroke::new(1.0, BORDER_CONTROL),
                                    StrokeKind::Inside,
                                );
                            }
                            paint_sidebar_toggle_icon(
                                ui.painter(),
                                tr,
                                false,
                                if tresp.hovered() { Color32::WHITE } else { TEXT_MUTED },
                            );
                            if btn_tip(
                                tresp,
                                "收起左侧导航栏 (Ctrl+B)",
                                "将左侧导航折叠为紧凑图标栏，为右侧五环资产表或会话检索腾出更大横向视野。",
                                "点击此按钮或按快捷键 Ctrl+B 切换折叠 / 展开。",
                            )
                            .clicked()
                            {
                                toggle_collapse = true;
                            }
                        });
                    });
                }

                ui.add_space(8.0);
                Self::paint_sidebar_divider(ui);
                ui.add_space(8.0);

                // 2. 主功能导航组
                if !collapsed {
                    ui.horizontal(|ui| {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new("工作区")
                                .color(TEXT_MUTED)
                                .size(10.5)
                                .strong(),
                        );
                    });
                    ui.add_space(2.0);
                }

                for (tab, label, badge, spin) in [
                    (ActiveTab::Rings, "五环磁盘治理", None, self.scanning),
                    (ActiveTab::AuditHistory, "操作审计日志", audit_badge, false),
                    (ActiveTab::TrashBackup, "暂存备份站", trash_badge, false),
                    (ActiveTab::Archive, "会话归档与检索", archive_badge, false),
                ] {
                    if self
                        .render_sidebar_nav_item(ui, tab, label, badge, spin)
                        .clicked()
                    {
                        clicked_tab = Some(tab);
                    }
                }

                ui.add_space(8.0);
                Self::paint_sidebar_divider(ui);
                ui.add_space(8.0);

                if !collapsed {
                    ui.horizontal(|ui| {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new("守护与协同")
                                .color(TEXT_MUTED)
                                .size(10.5)
                                .strong(),
                        );
                    });
                    ui.add_space(2.0);
                }

                if self
                    .render_sidebar_nav_item(
                        ui,
                        ActiveTab::GuardianRules,
                        "守护策略与规则",
                        None,
                        false,
                    )
                    .clicked()
                {
                    clicked_tab = Some(ActiveTab::GuardianRules);
                }

                // 3. 底部贴底状态区（应用内守护状态 + 后台任务实时提示）
                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;

                    let any_crit = self
                        .drives
                        .iter()
                        .any(|d| d.level == WatermarkLevel::Critical);
                    let any_warn = self
                        .drives
                        .iter()
                        .any(|d| d.level == WatermarkLevel::Warning);
                    let (dot_col, status_title, card_border) = if !self.guardian_cfg.enabled {
                        (TEXT_MUTED, "应用内守护已暂停", BORDER_SUBTLE)
                    } else if !self.guardian_cfg.auto_purge_l0 {
                        (ACCENT_AMBER, "仅监测水位", BORDER_SUBTLE)
                    } else if any_crit {
                        (
                            ACCENT_ROSE,
                            "低水位守护中",
                            Color32::from_rgba_unmultiplied(244, 63, 94, 110),
                        )
                    } else if any_warn {
                        (
                            ACCENT_AMBER,
                            "关注水位守护中",
                            Color32::from_rgba_unmultiplied(245, 158, 11, 100),
                        )
                    } else {
                        (
                            ACCENT_EMERALD,
                            "应用内守护中",
                            Color32::from_rgba_unmultiplied(16, 185, 129, 90),
                        )
                    };

                    let drives_summary = if self.drives.is_empty() {
                        "暂未读取到分区水位".to_string()
                    } else {
                        self.drives
                            .iter()
                            .map(|d| {
                                format!(
                                    "{} 剩 {} ({:.0}%)",
                                    d.drive,
                                    format_bytes(d.free_bytes),
                                    d.used_percent
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(" · ")
                    };
                    let guardian_tip = TooltipGuide::new(
                        format!("{status_title} · 累计静默省 {}", format_bytes(self.guardian_total_freed)),
                        format!(
                            "纯绿色应用内水位哨兵（窗口存活期间仅自动直清 L0 孤儿垃圾，关窗即停）。当前分区：{drives_summary}"
                        ),
                        "点击跳转至「守护策略与规则」调整水位阈值、规则或立即演练巡检。",
                    );

                    if collapsed {
                        let (sr, sresp) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 36.0),
                            Sense::click(),
                        );
                        let bg = if sresp.hovered() {
                            BG_CONTROL_HOVER
                        } else {
                            BG_CARD
                        };
                        ui.painter().rect_filled(sr, CornerRadius::same(8), bg);
                        ui.painter().rect_stroke(
                            sr,
                            CornerRadius::same(8),
                            Stroke::new(1.0, card_border),
                            StrokeKind::Inside,
                        );
                        ui.painter().circle_filled(
                            sr.center(),
                            6.5,
                            Color32::from_rgba_unmultiplied(dot_col.r(), dot_col.g(), dot_col.b(), 50),
                        );
                        ui.painter().circle_filled(sr.center(), 3.6, dot_col);
                        if attach_btn_tooltip(sresp, &guardian_tip).clicked() {
                            clicked_tab = Some(ActiveTab::GuardianRules);
                        }
                    } else {
                        let card_resp = Frame::new()
                            .fill(BG_CARD)
                            .stroke(Stroke::new(1.0, card_border))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    let (dr, _) =
                                        ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                                    ui.painter().circle_filled(dr.center(), 3.6, dot_col);
                                    ui.label(
                                        RichText::new(status_title)
                                            .color(TEXT_PRIMARY)
                                            .size(11.5)
                                            .strong(),
                                    );
                                });
                                ui.add_space(2.0);
                                ui.label(
                                    RichText::new(format!(
                                        "累计静默省 {}",
                                        format_bytes(self.guardian_total_freed)
                                    ))
                                    .color(TEXT_MUTED)
                                    .size(10.5),
                                );
                            });
                        let click = card_resp.response.interact(Sense::click());
                        if click.hovered() {
                            ui.painter().rect_stroke(
                                card_resp.response.rect,
                                CornerRadius::same(8),
                                Stroke::new(1.0, BORDER_FOCUS),
                                StrokeKind::Inside,
                            );
                        }
                        if attach_btn_tooltip(click, &guardian_tip).clicked() {
                            clicked_tab = Some(ActiveTab::GuardianRules);
                        }
                    }

                    if let Some(lbl) = &self.busy_label {
                        if collapsed {
                            ui.vertical_centered(|ui| {
                                let resp = ui.add(
                                    egui::Spinner::new().size(16.0).color(ACCENT_BLUE_TEXT),
                                );
                                input_tip(
                                    resp,
                                    "后台任务执行中",
                                    lbl.clone(),
                                    "请稍候，任务完成后底部横幅会自动提示结果。",
                                );
                            });
                        } else {
                            Frame::new()
                                .fill(ACCENT_BLUE_BG)
                                .stroke(Stroke::new(1.0, ACCENT_BLUE))
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(Margin::symmetric(8, 6))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::Spinner::new()
                                                .size(12.0)
                                                .color(ACCENT_BLUE_TEXT),
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(lbl)
                                                    .color(ACCENT_BLUE_TEXT)
                                                    .size(10.8),
                                            )
                                            .truncate(),
                                        );
                                    });
                                });
                        }
                    }
                });
            });

        // 侧栏右边界清晰分割线
        let pr = panel_resp.response.rect;
        ctx.layer_painter(panel_resp.response.layer_id).line_segment(
            [Pos2::new(pr.right(), pr.top()), Pos2::new(pr.right(), pr.bottom())],
            Stroke::new(1.0, BORDER_SUBTLE),
        );

        if toggle_collapse {
            self.sidebar_collapsed = !self.sidebar_collapsed;
        }
        if let Some(tab) = clicked_tab {
            self.switch_active_tab(tab, ctx);
        }
    }

    fn render_page_header(
        ui: &mut egui::Ui,
        title: &str,
        subtitle: &str,
        add_right_actions: impl FnOnce(&mut egui::Ui),
    ) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(
                    RichText::new(title)
                        .size(17.0)
                        .strong()
                        .color(Color32::WHITE),
                );
                ui.label(RichText::new(subtitle).color(TEXT_MUTED).size(11.3));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 7.0;
                add_right_actions(ui);
            });
        });
        ui.add_space(8.0);
        let avail_w = ui.available_width();
        let (lr, _) = ui.allocate_exact_size(Vec2::new(avail_w, 1.0), Sense::hover());
        ui.painter().line_segment(
            [Pos2::new(lr.left(), lr.center().y), Pos2::new(lr.right(), lr.center().y)],
            Stroke::new(1.0, BORDER_SUBTLE),
        );
        ui.add_space(10.0);
    }
    /// 渲染工作区底部状态横幅（带操作审计记录时提供醒目「查看详情」按钮及整条可点击进入详情弹窗）
    pub fn render_status_footer(&mut self, ctx: &egui::Context) {
        let Some(toast) = self.status_toast.clone() else {
            return;
        };
        let has_detail = toast.has_detail();
        let mut open_detail = false;
        let mut dismiss = false;

        egui::TopBottomPanel::bottom("v3_status_footer")
            .frame(
                Frame::new()
                    .fill(BG_HEADER)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(16, 6)),
            )
            .show(ctx, |ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 7.0;
                    if btn_tip(
                        ui.add(styled_btn("关闭", BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY)),
                        "关闭状态通知栏",
                        "隐藏底部当前这条运行状态提示，不会撤销操作，操作记录仍永久保存在「操作审计日志」。",
                        "阅读完提示信息后点击即可收起底部横幅。",
                    )
                    .clicked()
                    {
                        dismiss = true;
                    }
                    if has_detail {
                        if btn_tip(
                            ui.add(styled_btn(
                                "查看详情",
                                ACCENT_BLUE_BG,
                                ACCENT_BLUE,
                                ACCENT_BLUE_TEXT,
                            )),
                            "查看本次操作完整审计详情",
                            "立刻打开本次操作的完整详情弹窗，逐项查看受影响的具体路径、字节变化、风控跳过原因与守护统计，并支持一键复制 Markdown/JSON。",
                            "点击查看详情；关闭通知栏后也可随时在「操作审计日志」中再次查看。",
                        )
                        .clicked()
                        {
                            open_detail = true;
                        }
                    }

                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 7.0;
                        let (dr, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                        ui.painter().circle_filled(dr.center(), 3.5, toast.accent);

                        if has_detail {
                            let lbl_resp = ui
                                .add(
                                    egui::Label::new(
                                        RichText::new(&toast.message)
                                            .color(TEXT_PRIMARY)
                                            .size(11.8),
                                    )
                                    .truncate()
                                    .sense(Sense::click()),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand);
                            if btn_tip(
                                lbl_resp,
                                "查看本次操作完整详情",
                                format!("本次操作已完整持久化写入本地审计库 (operations.db)：\n{}", toast.message),
                                "点击此提示或右侧「查看详情」按钮，即可查看具体清理/涉及的路径、大小、跳过原因与耗时。",
                            )
                            .clicked()
                            {
                                open_detail = true;
                            }
                        } else {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&toast.message)
                                        .color(TEXT_PRIMARY)
                                        .size(11.8),
                                )
                                .truncate(),
                            );
                        }
                    });
                });
            });

        if open_detail {
            if !self.open_toast_detail() {
                self.switch_active_tab(ActiveTab::AuditHistory, ctx);
            }
        }
        if dismiss {
            self.status_toast = None;
        }
    }
}

impl eframe::App for DiskWardenApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.titlebar_styled {
            self.titlebar_styled = apply_windows_dark_titlebar();
        }
        self.poll_bg_events(ctx);
        self.check_external_rules_sync(false);

        // 1. 左侧可折叠主导航栏（贯通顶部到底部）
        self.render_left_sidebar(ctx);

        // 2. 右侧工作区底部 Toast 通知栏（关联审计记录时提供「查看详情」）
        self.render_status_footer(ctx);

        // 3. 主工作区（每页仅渲染自身聚焦内容，不再强行叠加跨页顶栏与重复五环面板）
        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG_CANVAS).inner_margin(Margin::symmetric(16, 12)))
            .show(ctx, |ui| {
                match self.active_tab {
                    ActiveTab::Rings => self.render_rings_tab(ui, ctx),
                    ActiveTab::GuardianRules => {
                        Self::render_page_header(
                            ui,
                            "守护策略 · 规则 · AI 协同",
                            "纯绿色应用内低水位自动守护（关窗即停） · 自定义清理规则 · 一键安装 AI Skill 与 MCP 配置",
                            |_ui| {},
                        );
                        self.render_guardian_rules_tab(ui, ctx);
                    }
                    ActiveTab::AuditHistory => {
                        let mut refresh_audit = false;
                        Self::render_page_header(
                            ui,
                            "操作审计日志",
                            "每次自动守护、五环治理、暂存还原/销毁、撤销与配置变更的全量留痕与路径级详情追溯",
                            |ui| {
                                if btn_tip(
                                    ui.add(styled_btn(
                                        "刷新记录",
                                        BG_CONTROL,
                                        BORDER_CONTROL,
                                        TEXT_PRIMARY,
                                    )),
                                    "刷新操作审计日志",
                                    "重新从本地 SQLite 审计库 (operations.db) 读取最新的全量操作记录与守护统计。",
                                    "在终端通过 CLI/MCP 执行过操作，或想确认最新审计流水时点击刷新。",
                                )
                                .clicked()
                                {
                                    refresh_audit = true;
                                }
                            },
                        );
                        if refresh_audit {
                            self.refresh_history_and_trash();
                        }
                        self.render_audit_history_tab(ui, ctx);
                    }
                    ActiveTab::TrashBackup => {
                        let mut refresh_trash = false;
                        let mut purge_expired = false;
                        let busy = self.busy_label.is_some();
                        Self::render_page_header(
                            ui,
                            "同盘暂存备份站",
                            "同盘暂存备份 · 核对后还原或永久销毁，销毁才释放空间",
                            |ui| {
                                if btn_tip(
                                    ui.add(styled_btn(
                                        "刷新列表",
                                        BG_CONTROL,
                                        BORDER_CONTROL,
                                        TEXT_PRIMARY,
                                    )),
                                    "刷新暂存备份列表",
                                    "重新从本地 SQLite 审计库读取各分区 .diskwarden-trash 最新暂存条目与待决统计。",
                                    "点击同步最新暂存备份状态。",
                                )
                                .clicked()
                                {
                                    refresh_trash = true;
                                }
                                if btn_tip_disabled(
                                    ui.add_enabled(
                                        !busy,
                                        styled_btn(
                                            "清理全部到期项",
                                            ACCENT_AMBER_BG,
                                            ACCENT_AMBER,
                                            ACCENT_AMBER_TEXT,
                                        ),
                                    ),
                                    "销毁全部已到期暂存备份",
                                    "多线程永久删除所有已超过后悔保留期（到期时间早于当前时间）的暂存项，真正释放所占磁盘空间并写入操作审计日志；未到期条目原样保留。",
                                    "点击一键回收全部过期备份空间（不可撤销）；未到期的备份不会受影响。",
                                    "当前有后台任务正在执行，请等待完成后再清理。",
                                )
                                .clicked()
                                {
                                    purge_expired = true;
                                }
                            },
                        );
                        if refresh_trash {
                            self.refresh_history_and_trash();
                        }
                        if purge_expired {
                            self.start_purge_expired_trash(ctx);
                        }
                        self.render_trash_backup_tab(ui, ctx);
                    }
                    ActiveTab::Archive => {
                        let mut trigger_sync = false;
                        let busy = self.busy_label.is_some();
                        Self::render_page_header(
                            ui,
                            "会话归档与全文检索",
                            "增量抓取本机 AI 客户端对话 · Zstd 压缩与本地 SQLite FTS5 跨工具离线全文/正则检索",
                            |ui| {
                                if btn_tip_disabled(
                                    ui.add_enabled(
                                        !busy,
                                        styled_btn(
                                            "增量同步归档",
                                            ACCENT_BLUE,
                                            ACCENT_BLUE_TEXT,
                                            Color32::WHITE,
                                        ),
                                    ),
                                    "增量同步 AI 会话归档",
                                    "增量抓取本机各 AI 客户端（Codex / Cursor / Claude Code / Antigravity / OpenCode / WorkBuddy 等）的历史对话，经 Zstd 压缩并写入本地 FTS5 全文检索库，仅处理变更源。",
                                    "建议在压缩、迁移或清理 C1 AI 客户端目录前点击一次备份对话；同步后即可在本页离线检索或导出 Markdown。",
                                    "当前有后台任务正在执行，请等待完成后再点击同步。",
                                )
                                .clicked()
                                {
                                    trigger_sync = true;
                                }
                            },
                        );
                        if trigger_sync {
                            self.start_archive_sync(ctx);
                        }
                        self.render_archive_tab(ui, ctx);
                    }
                }
            });

        self.render_preflight_modal(ctx);
        self.render_action_guide_modal(ctx);
        self.render_operation_detail_modal(ctx);
    }
}

pub fn run_gui(config: DiskWardenConfig) -> i32 {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(concat!("DiskWarden v", env!("CARGO_PKG_VERSION"), " — 磁盘守望者 · AI 时代五环磁盘守护工具"))
            .with_icon(Arc::new(build_app_icon()))
            .with_inner_size([1380.0, 880.0])
            .with_min_inner_size([1000.0, 660.0]),
        ..Default::default()
    };

    match eframe::run_native(
        "DiskWarden",
        options,
        Box::new(move |cc| Ok(Box::new(DiskWardenApp::new(cc, config)))),
    ) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("启动桌面 GUI 失败: {e}");
            1
        }
    }
}

/// A successful file operation can be followed by an unsuccessful journal write.
fn trash_result(report: &crate::models::DiffReport, action: Result<(), String>) -> Result<String, String> {
    match (action, &report.audit_error) {
        (Ok(()), None) => Ok(report.effective_summary()),
        (Ok(()), Some(_)) => Err(format!("{}。请勿重复执行", report.effective_summary())),
        (Err(reason), Some(e)) => Err(format!("{reason} · 审计写入失败：{e}，请先核对双方路径")),
        (Err(reason), None) => Err(reason),
    }
}

#[cfg(test)]
mod trash_feedback_tests {
    use super::trash_result;
    use crate::models::DiffReport;

    #[test]
    fn completed_restore_with_failed_audit_is_a_warning() {
        let mut report = DiffReport { summary: "已还原".into(), ..Default::default() };
        assert_eq!(trash_result(&report, Ok(())).unwrap(), "已还原");
        report.audit_error = Some("db unavailable".into());
        let warning = trash_result(&report, Ok(())).unwrap_err();
        assert!(warning.contains("已还原") && warning.contains("请勿重复执行"));
        let failed = trash_result(&report, Err("冲突".into())).unwrap_err();
        assert!(failed.contains("冲突") && failed.contains("db unavailable"));
    }
}
