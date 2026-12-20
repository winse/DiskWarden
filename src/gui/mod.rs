pub mod modal_preflight;
pub mod tab_archive;
pub mod tab_guardian_rules;
pub mod tab_history_trash;
pub mod tab_rings;
pub mod theme_icons;

use crate::agent_bridge::skill_exporter::{list_skill_targets, AgentSkillTarget};
use crate::archive::{ArchiveSearchEngine, ArchiveStore, ArchiveSyncEngine};
use crate::config::AgentVaultConfig;
use crate::domains::RingRegistry;
use crate::foundation::audit_store::{AuditStore, GuardianRunRecord, TrashEntryRecord};
use crate::foundation::executor::same_vol_trash::{
    purge_expired_trash, purge_same_volume_trash_entry, restore_from_same_volume_trash,
};
use crate::foundation::executor::{CleanupExecutor, GovernanceExecRequest};
use crate::foundation::guard::SafetyGuard;
use crate::foundation::guardian::{GuardianTickEvent, InAppGuardian};
use crate::foundation::platform_fs::{format_bytes, list_disk_drives};
use crate::foundation::types::{
    DriveWatermarkStatus, FullGovernanceReport, GovernanceAction, GovernanceNode, GuardianConfig,
    RingKind, RingSummary, RulesConfig, WatermarkLevel,
};
use crate::gui::modal_preflight::{PreflightModalItem, PreflightModalState};
use crate::gui::theme_icons::*;
use crate::models::{
    ArchiveStats, DiffReport, SearchHit, SessionDetail, SessionSummary, SyncSummary,
};
use crate::optimizer::InPlaceOptimizer;
use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, Pos2, Rect, RichText, Sense, Stroke,
    Vec2,
};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TierFilter {
    All,
    L0,
    L1,
    L2,
    L3,
    LockedOnly,
}

pub enum BgEvent {
    RingPartialDone {
        ring: RingKind,
        summary: RingSummary,
        nodes: Vec<GovernanceNode>,
    },
    FullScanDone(FullGovernanceReport),
    PreflightDone(PreflightModalState),
    ExecDone(DiffReport),
    GuardianTick(GuardianTickEvent),
    GuardianManualDone(GuardianRunRecord),
    TrashOpDone(Result<String, String>),
    UndoDone(Result<DiffReport, String>),
    SyncDone(SyncSummary),
    ArchiveLoaded {
        stats: ArchiveStats,
        sessions: Vec<SessionSummary>,
        total_sessions: usize,
        hits: Vec<SearchHit>,
        search_error: Option<String>,
    },
    SessionDetailLoaded(Option<SessionDetail>),
}

pub struct AgentVaultApp {
    pub config: AgentVaultConfig,
    pub rules_cfg: RulesConfig,
    pub guardian_cfg: GuardianConfig,
    pub tx: Sender<BgEvent>,
    pub rx: Receiver<BgEvent>,
    pub guardian_stop: Arc<AtomicBool>,

    pub logo_tex: egui::TextureHandle,
    pub titlebar_styled: bool,
    pub active_tab: ActiveTab,
    pub scanning: bool,
    pub busy_label: Option<String>,
    pub status_toast: Option<(String, Color32)>,

    // Top dashboard & Five-Ring state
    pub drives: Vec<DriveWatermarkStatus>,
    pub gov_report: Option<FullGovernanceReport>,
    pub ring_filter: Option<RingKind>,
    pub tier_filter: TierFilter,
    pub ring_search: String,
    pub expanded_nodes: HashSet<String>,
    pub node_action_overrides: HashMap<String, GovernanceAction>,
    pub selected_nodes: HashMap<String, (GovernanceNode, GovernanceAction)>,
    pub custom_destination: String,

    // Preflight modal
    pub preflight_modal: Option<PreflightModalState>,

    // Guardian / Rules / Skill tab
    pub guardian_runs: Vec<GuardianRunRecord>,
    pub guardian_total_freed: u64,
    pub skill_targets: Vec<AgentSkillTarget>,
    pub new_rule_name: String,
    pub new_rule_dir: String,
    pub new_rule_glob: String,
    pub new_rule_age_h: u64,
    pub new_rule_tier: String,

    // History & Trash tab
    pub history_items: Vec<DiffReport>,
    pub trash_entries: Vec<TrashEntryRecord>,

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

impl Drop for AgentVaultApp {
    fn drop(&mut self) {
        // 窗口退出时优雅终止纯绿色应用内守护线程，零后台残留
        self.guardian_stop.store(true, Ordering::Relaxed);
    }
}

impl AgentVaultApp {
    pub fn new(cc: &eframe::CreationContext<'_>, config: AgentVaultConfig) -> Self {
        setup_chinese_fonts(&cc.egui_ctx);
        setup_theme(&cc.egui_ctx);

        let icon = build_app_icon();
        let img = egui::ColorImage::from_rgba_unmultiplied(
            [icon.width as usize, icon.height as usize],
            &icon.rgba,
        );
        let logo_tex = cc
            .egui_ctx
            .load_texture("av_logo_v3", img, egui::TextureOptions::LINEAR);

        let rules_cfg = config.load_rules();
        let guardian_cfg = config.load_guardian_config();
        let audit = AuditStore::new(config.history_db_path());
        let history_items = audit.list_diff_reports(30);
        let trash_entries = audit.list_trash_entries(true, 200);
        let guardian_runs = audit.list_guardian_runs(10);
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

        // 启动纯绿色应用内水位哨兵（窗口存活期间 60s 零开销轮询水位，关闭即停）
        let g_runner = InAppGuardian::new(config.clone(), rules_cfg.clone(), guardian_cfg.clone());
        let tx_g = tx.clone();
        let ctx_g = cc.egui_ctx.clone();
        let _ = g_runner.spawn_background(guardian_stop.clone(), move |ev| {
            let _ = tx_g.send(BgEvent::GuardianTick(ev));
            ctx_g.request_repaint();
        });

        let cached_report = std::fs::read_to_string(config.data_dir.join("v3_scan_snapshot.json"))
            .ok()
            .and_then(|raw| serde_json::from_str::<FullGovernanceReport>(&raw).ok());

        let mut app = Self {
            config,
            rules_cfg,
            guardian_cfg,
            tx,
            rx,
            guardian_stop,
            logo_tex,
            titlebar_styled: false,
            active_tab: ActiveTab::Rings,
            scanning: false,
            busy_label: None,
            status_toast: None,
            drives,
            gov_report: cached_report,
            ring_filter: None,
            tier_filter: TierFilter::All,
            ring_search: String::new(),
            expanded_nodes: HashSet::new(),
            node_action_overrides: HashMap::new(),
            selected_nodes: HashMap::new(),
            custom_destination: String::new(),
            preflight_modal: None,
            guardian_runs,
            guardian_total_freed,
            skill_targets,
            new_rule_name: String::new(),
            new_rule_dir: String::new(),
            new_rule_glob: String::new(),
            new_rule_age_h: 24,
            new_rule_tier: "L1".into(),
            history_items,
            trash_entries,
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

        // 首屏自动并发执行五环全景扫描
        app.start_full_scan(&cc.egui_ctx);
        app
    }

    pub fn refresh_history_and_trash(&mut self) {
        let audit = AuditStore::new(self.config.history_db_path());
        self.history_items = audit.list_diff_reports(30);
        self.trash_entries = audit.list_trash_entries(true, 200);
        self.guardian_runs = audit.list_guardian_runs(10);
        self.guardian_total_freed = audit.total_guardian_freed_bytes();
    }

    pub fn start_full_scan(&mut self, ctx: &egui::Context) {
        if self.scanning {
            return;
        }
        self.scanning = true;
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
        let entries: Vec<(GovernanceNode, GovernanceAction)> =
            self.selected_nodes.values().cloned().collect();
        if entries.is_empty() {
            return;
        }
        self.busy_label = Some("正在执行五维路径锁与 RestartManager 句柄预检...".into());
        let rules = self.rules_cfg.clone();
        let dest = self.custom_destination.trim().to_string();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();

        thread::spawn(move || {
            let guard = SafetyGuard::capture(&rules, true);
            let mut items = Vec::with_capacity(entries.len());
            let mut has_hard_blocker = false;
            let mut total_reclaim_est = 0u64;
            let mut has_irreversible = false;
            let mut has_vhdx_uac = false;

            for (node, action) in entries {
                let mut live_locks = node.lock_evidence.clone();
                if node.member_paths.is_empty() && Path::new(&node.path).exists() {
                    let (ev, _, _) = guard.inspect_path(
                        Path::new(&node.path),
                        node.provider_id == "git_worktree",
                        true,
                    );
                    // 合并最新句柄/进程锁
                    for e in ev {
                        if !live_locks.iter().any(|x| x.summary == e.summary) {
                            live_locks.push(e);
                        }
                    }
                }
                if live_locks.iter().any(|l| l.is_hard_blocker)
                    && matches!(
                        action,
                        GovernanceAction::FastPurge
                            | GovernanceAction::SameVolumeTrash
                            | GovernanceAction::SafeQuarantine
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
                total_reclaim_est += node.reclaimable_bytes.max(node.disk_bytes);

                let item_dest = if matches!(
                    action,
                    GovernanceAction::RelocateJunction | GovernanceAction::SafeQuarantine
                ) && !dest.is_empty()
                {
                    let sub = node
                        .name
                        .chars()
                        .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                        .collect::<String>();
                    Some(Path::new(&dest).join(sub).to_string_lossy().into_owned())
                } else {
                    None
                };

                items.push(PreflightModalItem {
                    node,
                    action,
                    destination: item_dest,
                    live_locks,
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
        let rules = self.rules_cfg.clone();
        let gcfg = self.guardian_cfg.clone();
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
            let guard = SafetyGuard::capture(&rules, true);
            let exec = CleanupExecutor::new(cfg, gcfg);
            let rep = exec.execute_batch(&reqs, Some(&guard), dry_run);
            let _ = tx.send(BgEvent::ExecDone(rep));
            ctx_c.request_repaint();
        });
    }

    pub fn start_guardian_sweep(&mut self, ctx: &egui::Context, dry_run: bool) {
        self.busy_label = Some(if dry_run {
            "守护演练中 (L0/L1 Dry-Run)...".into()
        } else {
            "正在执行应用内守护巡检 (L0 直清 / L1 同盘暂存)...".into()
        });
        let guardian = InAppGuardian::new(
            self.config.clone(),
            self.rules_cfg.clone(),
            self.guardian_cfg.clone(),
        );
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let rec = guardian.run_once("manual", dry_run);
            let _ = tx.send(BgEvent::GuardianManualDone(rec));
            ctx_c.request_repaint();
        });
    }

    pub fn start_restore_trash(&mut self, ctx: &egui::Context, trash_id: String) {
        self.busy_label = Some("正在 1 秒原路撤销还原...".into());
        let db = self.config.history_db_path();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let audit = AuditStore::new(db);
            let res = restore_from_same_volume_trash(&trash_id, &audit)
                .map(|r| format!("已原路还原 {} -> {}", r.name, r.original_path));
            let _ = tx.send(BgEvent::TrashOpDone(res));
            ctx_c.request_repaint();
        });
    }

    pub fn start_purge_trash(&mut self, ctx: &egui::Context, trash_id: String) {
        self.busy_label = Some("正在多线程销毁暂存项...".into());
        let db = self.config.history_db_path();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let audit = AuditStore::new(db);
            let res = purge_same_volume_trash_entry(&trash_id, &audit)
                .map(|(r, b)| format!("已永久销毁 {}（释放 {}）", r.name, format_bytes(b)));
            let _ = tx.send(BgEvent::TrashOpDone(res));
            ctx_c.request_repaint();
        });
    }

    pub fn start_purge_expired_trash(&mut self, ctx: &egui::Context) {
        self.busy_label = Some("正在清理到期暂存区...".into());
        let db = self.config.history_db_path();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            let audit = AuditStore::new(db);
            let (cnt, freed, _) = purge_expired_trash(&audit, false);
            let _ = tx.send(BgEvent::TrashOpDone(Ok(format!(
                "已清理 {cnt} 项到期暂存，释放 {}",
                format_bytes(freed)
            ))));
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
            let eng = ArchiveSyncEngine::new(cfg);
            let sum = eng.sync(None, false);
            let _ = tx.send(BgEvent::SyncDone(sum));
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

    fn poll_bg_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                BgEvent::RingPartialDone {
                    ring,
                    summary,
                    nodes,
                } => {
                    let rep = self.gov_report.get_or_insert_with(Default::default);
                    rep.ring_summaries.retain(|s| s.ring != ring.code());
                    rep.ring_summaries.push(summary);
                    rep.nodes.retain(|n| n.ring != ring);
                    rep.nodes.extend(nodes);
                    rep.total_disk_bytes = rep.ring_summaries.iter().map(|s| s.total_disk_bytes).sum();
                    rep.total_reclaimable_bytes = rep
                        .ring_summaries
                        .iter()
                        .map(|s| s.total_reclaimable_bytes)
                        .sum();
                    rep.total_l0_reclaimable_bytes =
                        rep.ring_summaries.iter().map(|s| s.l0_bytes).sum();
                    rep.total_l1_reclaimable_bytes =
                        rep.ring_summaries.iter().map(|s| s.l1_bytes).sum();
                    rep.total_l2_reclaimable_bytes =
                        rep.ring_summaries.iter().map(|s| s.l2_bytes).sum();
                    rep.total_l3_protected_bytes =
                        rep.ring_summaries.iter().map(|s| s.l3_bytes).sum();
                }
                BgEvent::FullScanDone(rep) => {
                    self.scanning = false;
                    self.drives = rep.drives.clone();
                    if let Ok(json) = serde_json::to_string(&rep) {
                        let _ = std::fs::write(self.config.data_dir.join("v3_scan_snapshot.json"), json);
                    }
                    self.gov_report = Some(rep);
                    self.selected_nodes.clear();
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
                    self.status_toast = Some((
                        format!(
                            "{label}：预计/实际释放 {} ({} 项)",
                            format_bytes(diff.total_saved_disk_bytes.max(0) as u64),
                            diff.items.len()
                        ),
                        ACCENT_EMERALD_TEXT,
                    ));
                    if !diff.dry_run {
                        self.start_full_scan(ctx);
                    }
                }
                BgEvent::GuardianTick(tick) => {
                    self.drives = tick.drives;
                    if let Some(rec) = tick.run_record {
                        self.refresh_history_and_trash();
                        self.status_toast = Some((
                            format!("应用内守护已自动运行：{}", rec.summary),
                            ACCENT_EMERALD_TEXT,
                        ));
                    }
                }
                BgEvent::GuardianManualDone(rec) => {
                    self.busy_label = None;
                    self.refresh_history_and_trash();
                    self.status_toast = Some((rec.summary, ACCENT_EMERALD_TEXT));
                    if !rec.dry_run {
                        self.start_full_scan(ctx);
                    }
                }
                BgEvent::TrashOpDone(res) => {
                    self.busy_label = None;
                    self.refresh_history_and_trash();
                    match res {
                        Ok(msg) => {
                            self.status_toast = Some((msg, ACCENT_EMERALD_TEXT));
                            self.start_full_scan(ctx);
                        }
                        Err(e) => self.status_toast = Some((e, ACCENT_ROSE_TEXT)),
                    }
                }
                BgEvent::UndoDone(res) => {
                    self.busy_label = None;
                    self.refresh_history_and_trash();
                    match res {
                        Ok(d) => {
                            self.status_toast = Some((
                                format!("操作完成：{}", d.operation_id),
                                ACCENT_EMERALD_TEXT,
                            ));
                            self.start_full_scan(ctx);
                        }
                        Err(e) => self.status_toast = Some((e, ACCENT_ROSE_TEXT)),
                    }
                }
                BgEvent::SyncDone(s) => {
                    self.busy_label = None;
                    self.sync_status_text = format!(
                        "同步完成 ({:.2}s)：解析 {} 源 / 跳过未变更 {} / 更新 {} 会话",
                        s.duration_seconds,
                        s.sources_parsed,
                        s.sources_skipped_unchanged,
                        s.sessions_upserted
                    );
                    self.status_toast =
                        Some((self.sync_status_text.clone(), ACCENT_EMERALD_TEXT));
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

    /// 顶部双仪表盘：多盘实时水位芯片 + 五环堆叠空间占比条（点击任一环直接过滤表格）
    fn render_top_dual_dashboard(&mut self, ui: &mut egui::Ui) {
        let avail_w = ui.available_width();
        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(avail_w - 28.0);
                // 行 1：多盘实时水位灯带 + 四级可省概览
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 7.0;
                    ui.label(RichText::new("分区水位:").color(TEXT_SECONDARY).size(11.5).strong());
                    for d in &self.drives {
                        let (bg, fg) = watermark_color(d.level);
                        Frame::new()
                            .fill(bg)
                            .stroke(Stroke::new(
                                1.0,
                                Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 80),
                            ))
                            .corner_radius(CornerRadius::same(99))
                            .inner_margin(Margin::symmetric(8, 3))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 4.0;
                                    let (dr, _) =
                                        ui.allocate_exact_size(Vec2::splat(6.0), Sense::hover());
                                    ui.painter().circle_filled(dr.center(), 3.0, fg);
                                    ui.label(
                                        RichText::new(format!(
                                            "{} 剩 {} ({:.0}%)",
                                            d.drive,
                                            format_bytes(d.free_bytes),
                                            d.used_percent
                                        ))
                                        .color(fg)
                                        .size(11.0)
                                        .strong(),
                                    );
                                });
                            });
                    }

                    if let Some(rep) = &self.gov_report {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            draw_pill(
                                ui,
                                &format!("L2 手动 {}", format_bytes(rep.total_l2_reclaimable_bytes)),
                                ACCENT_AMBER_BG,
                                ACCENT_AMBER_TEXT,
                            );
                            draw_pill(
                                ui,
                                &format!("L1 暂存 {}", format_bytes(rep.total_l1_reclaimable_bytes)),
                                ACCENT_EMERALD_BG,
                                ACCENT_EMERALD_TEXT,
                            );
                            draw_pill(
                                ui,
                                &format!("L0 直清 {}", format_bytes(rep.total_l0_reclaimable_bytes)),
                                ACCENT_CYAN_BG,
                                ACCENT_CYAN_TEXT,
                            );
                        });
                    }
                });

                // 行 2：五环空间堆叠占比条（点击任一环过滤）
                if let Some(rep) = self.gov_report.clone() {
                    let total = rep.total_disk_bytes.max(1) as f32;
                    ui.add_space(8.0);
                    let bar_w = ui.available_width().max(200.0);
                    let (bar_rect, _) =
                        ui.allocate_exact_size(Vec2::new(bar_w, 10.0), Sense::hover());
                    ui.painter()
                        .rect_filled(bar_rect, CornerRadius::same(5), BG_INPUT);

                    let mut cur_x = bar_rect.left();
                    for s in &rep.ring_summaries {
                        let Some(rk) = RingKind::from_code(&s.ring) else {
                            continue;
                        };
                        if s.total_disk_bytes == 0 {
                            continue;
                        }
                        let frac = (s.total_disk_bytes as f32 / total).clamp(0.015, 1.0);
                        let seg_w = (bar_w * frac).min(bar_rect.right() - cur_x);
                        let seg_rect = Rect::from_min_max(
                            Pos2::new(cur_x, bar_rect.top()),
                            Pos2::new(cur_x + seg_w, bar_rect.bottom()),
                        );
                        let col = ring_color(rk);
                        ui.painter()
                            .rect_filled(seg_rect, CornerRadius::same(3), col);
                        let seg_resp = ui
                            .interact(seg_rect, ui.id().with(("ring_bar", s.ring.as_str())), Sense::click())
                            .on_hover_text(format!(
                                "{}：总占 {} / 可回收 {}（点击过滤）",
                                s.label,
                                format_bytes(s.total_disk_bytes),
                                format_bytes(s.total_reclaimable_bytes)
                            ));
                        if seg_resp.clicked() {
                            self.ring_filter = if self.ring_filter == Some(rk) {
                                None
                            } else {
                                Some(rk)
                            };
                            self.active_tab = ActiveTab::Rings;
                        }
                        cur_x += seg_w + 1.5;
                    }

                    ui.add_space(5.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 12.0;
                        for s in &rep.ring_summaries {
                            let Some(rk) = RingKind::from_code(&s.ring) else {
                                continue;
                            };
                            let col = ring_color(rk);
                            let active = self.ring_filter == Some(rk);
                            let resp = ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                let (dr, _) =
                                    ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                                ui.painter().circle_filled(dr.center(), 3.2, col);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "{} {} (省 {})",
                                            s.label,
                                            format_bytes(s.total_disk_bytes),
                                            format_bytes(s.total_reclaimable_bytes)
                                        ))
                                        .color(if active { Color32::WHITE } else { TEXT_SECONDARY })
                                        .size(11.0),
                                    )
                                    .sense(Sense::click()),
                                )
                            });
                            if resp.inner.clicked() {
                                self.ring_filter = if active { None } else { Some(rk) };
                                self.active_tab = ActiveTab::Rings;
                            }
                        }
                    });
                }
            });
    }
}

impl eframe::App for AgentVaultApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.titlebar_styled {
            self.titlebar_styled = apply_windows_dark_titlebar();
        }
        self.poll_bg_events(ctx);

        // 顶栏 Header
        egui::TopBottomPanel::top("v3_topbar")
            .frame(
                Frame::new()
                    .fill(BG_HEADER)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(16, 10)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.add(egui::Image::new((self.logo_tex.id(), Vec2::splat(34.0))));
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("AgentVault")
                                    .size(18.0)
                                    .strong()
                                    .color(Color32::WHITE),
                            );
                            draw_pill(ui, "v3.0 · Disk Guardian", ACCENT_BLUE_BG, ACCENT_BLUE_TEXT);
                            let any_crit = self
                                .drives
                                .iter()
                                .any(|d| d.level == WatermarkLevel::Critical);
                            if self.guardian_cfg.enabled {
                                let (gbg, gfg) = if any_crit {
                                    (ACCENT_ROSE_BG, ACCENT_ROSE_TEXT)
                                } else {
                                    (ACCENT_EMERALD_BG, ACCENT_EMERALD_TEXT)
                                };
                                draw_pill(
                                    ui,
                                    &format!(
                                        "{} · 累计静默省 {}",
                                        if any_crit { "低水位守护中" } else { "应用内守护中" },
                                        format_bytes(self.guardian_total_freed)
                                    ),
                                    gbg,
                                    gfg,
                                );
                            }
                        });
                        ui.label(
                            RichText::new("五环磁盘治理 · L0–L3 恢复成本自治 · 路径级风控与孤儿进程解锁 · 内置 MCP / Skill")
                                .color(TEXT_MUTED)
                                .size(11.0),
                        );
                    });

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 7.0;
                        if ui
                            .add_enabled(
                                self.busy_label.is_none(),
                                styled_btn("增量同步归档", ACCENT_BLUE, ACCENT_BLUE_TEXT, Color32::WHITE),
                            )
                            .clicked()
                        {
                            self.start_archive_sync(ctx);
                        }
                        if ui
                            .add_enabled(
                                !self.scanning && self.busy_label.is_none(),
                                styled_btn("全景五环扫描", BG_CONTROL, BORDER_CONTROL, TEXT_PRIMARY),
                            )
                            .clicked()
                        {
                            self.start_full_scan(ctx);
                        }
                        if self.scanning {
                            ui.label(RichText::new("五环扫描中...").color(ACCENT_AMBER_TEXT).size(11.5));
                            ui.spinner();
                        } else if let Some(lbl) = &self.busy_label {
                            ui.label(RichText::new(lbl).color(ACCENT_BLUE_TEXT).size(11.5));
                            ui.spinner();
                        }
                    });
                });
            });

        // 底部 Toast
        if let Some((toast, accent)) = self.status_toast.clone() {
            egui::TopBottomPanel::bottom("v3_status_footer")
                .frame(
                    Frame::new()
                        .fill(BG_HEADER)
                        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                        .inner_margin(Margin::symmetric(16, 6)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        let (dr, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                        ui.painter().circle_filled(dr.center(), 3.5, accent);
                        ui.label(RichText::new(toast).color(TEXT_PRIMARY).size(11.8));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(styled_btn("关闭", BG_CONTROL, BORDER_CONTROL, TEXT_SECONDARY))
                                .clicked()
                            {
                                self.status_toast = None;
                            }
                        });
                    });
                });
        }

        // 主工作区
        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG_CANVAS).inner_margin(Margin::symmetric(16, 12)))
            .show(ctx, |ui| {
                self.render_top_dual_dashboard(ui);
                ui.add_space(10.0);

                // 下划线主导航条
                let tb = ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    let tabs = [
                        (ActiveTab::Rings, "五环磁盘治理".to_string(), None),
                        (
                            ActiveTab::GuardianRules,
                            "守护策略 · 规则 · AI 协同".to_string(),
                            None,
                        ),
                        (
                            ActiveTab::HistoryTrash,
                            "历史审计与同盘暂存站".to_string(),
                            if !self.trash_entries.is_empty() {
                                Some(self.trash_entries.len())
                            } else {
                                None
                            },
                        ),
                        (
                            ActiveTab::Archive,
                            "会话归档与全文检索".to_string(),
                            if self.archive_stats.session_count > 0 {
                                Some(self.archive_stats.session_count as usize)
                            } else {
                                None
                            },
                        ),
                    ];

                    for (tab, label, badge) in tabs {
                        let active = self.active_tab == tab;
                        let inner = Frame::new()
                            .fill(Color32::TRANSPARENT)
                            .inner_margin(Margin::symmetric(11, 7))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    let (ir, _) =
                                        ui.allocate_exact_size(Vec2::splat(13.0), Sense::hover());
                                    paint_tab_icon(
                                        ui.painter(),
                                        ir,
                                        tab,
                                        if active { ACCENT_BLUE_TEXT } else { TEXT_MUTED },
                                    );
                                    ui.label(
                                        RichText::new(label)
                                            .size(12.8)
                                            .color(if active { Color32::WHITE } else { TEXT_SECONDARY })
                                            .strong(),
                                    );
                                    if let Some(c) = badge {
                                        draw_pill(
                                            ui,
                                            &c.to_string(),
                                            if active { ACCENT_BLUE_BG } else { BG_CONTROL },
                                            if active { ACCENT_BLUE_TEXT } else { TEXT_MUTED },
                                        );
                                    }
                                });
                            });
                        let rect = inner.response.rect;
                        let click = ui.interact(rect, ui.id().with(("v3_tab", tab as u8)), Sense::click());
                        if click.hovered() && !active {
                            ui.painter().rect_filled(
                                rect,
                                CornerRadius::same(6),
                                Color32::from_rgba_unmultiplied(255, 255, 255, 10),
                            );
                        }
                        if active {
                            let line = Rect::from_min_max(
                                Pos2::new(rect.left() + 8.0, rect.bottom() - 2.5),
                                Pos2::new(rect.right() - 8.0, rect.bottom()),
                            );
                            ui.painter().rect_filled(line, CornerRadius::same(2), ACCENT_BLUE);
                        }
                        if click.clicked() {
                            self.active_tab = tab;
                            match tab {
                                ActiveTab::HistoryTrash => self.refresh_history_and_trash(),
                                ActiveTab::GuardianRules => {
                                    self.refresh_history_and_trash();
                                    self.skill_targets = list_skill_targets();
                                }
                                ActiveTab::Archive => self.refresh_archive(ctx),
                                ActiveTab::Rings => {}
                            }
                        }
                    }
                });
                let tr = tb.response.rect;
                ui.painter().line_segment(
                    [
                        Pos2::new(tr.left(), tr.bottom()),
                        Pos2::new(tr.left() + ui.available_width(), tr.bottom()),
                    ],
                    Stroke::new(1.0, BORDER_SUBTLE),
                );
                ui.add_space(10.0);

                match self.active_tab {
                    ActiveTab::Rings => self.render_rings_tab(ui, ctx),
                    ActiveTab::GuardianRules => self.render_guardian_rules_tab(ui, ctx),
                    ActiveTab::HistoryTrash => self.render_history_trash_tab(ui, ctx),
                    ActiveTab::Archive => self.render_archive_tab(ui, ctx),
                }
            });

        self.render_preflight_modal(ctx);
    }
}

pub fn run_gui(config: AgentVaultConfig) -> i32 {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("AgentVault v3.0 — AI 时代的磁盘守护工具 (Disk Guardian)")
            .with_icon(Arc::new(build_app_icon()))
            .with_inner_size([1380.0, 880.0])
            .with_min_inner_size([1000.0, 660.0]),
        ..Default::default()
    };

    match eframe::run_native(
        "AgentVault",
        options,
        Box::new(move |cc| Ok(Box::new(AgentVaultApp::new(cc, config)))),
    ) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("启动桌面 GUI 失败: {e}");
            1
        }
    }
}
