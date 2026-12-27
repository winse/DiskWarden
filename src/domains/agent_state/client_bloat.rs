use crate::foundation::executor::cursor_db_prune::estimate_cursor_state_db_bloat;
use crate::foundation::executor::retain_trimmer::{
    encode_retain_entry_globs, plan_retain_latest_n_with_globs, META_RETAIN_ENTRY_GLOBS,
};
use crate::foundation::guard::{NodeGuardContext, SafetyGuard};
use crate::foundation::platform_fs::{format_bytes, is_reparse_point, normalize_path_key};
use crate::foundation::scanner::{now_unix_secs, scan_tree_aggregate, shallow_mtime};
use crate::foundation::types::{
    GovernanceAction, GovernanceNode, RestoreCostTier, RingKind, RulesConfig, ThermalTier,
};
use rayon::prelude::*;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// 默认最小聚合字节阈值（1 MB，避免碎片空壳目录刷屏）
pub const DEFAULT_BLOAT_MIN_BYTES: u64 = 1024 * 1024;
/// Antigravity brain 衍生日志/截图默认冷却小时数（跳过当前活跃会话）
pub const DEFAULT_ANTIGRAVITY_BRAIN_COOL_HOURS: u64 = 4;
/// Cursor Agent Host (.grok) 迁移历史会话默认保留天数（保护近期活跃对话）
pub const DEFAULT_GROK_MIGRATED_MIN_AGE_DAYS: u64 = 7;
/// Cursor 项目 Agent 缓存默认陈旧天数
pub const DEFAULT_CURSOR_PROJECT_STALE_DAYS: u64 = 60;
/// Cursor 旧版 agent-worker 判定过期天数（无 .grok 目录时启用）
pub const DEFAULT_LEGACY_WORKER_STALE_DAYS: u64 = 30;
/// 旧版二进制裁剪默认冷却小时数
pub const DEFAULT_VERSION_RETAIN_COOL_HOURS: u64 = 24;

#[derive(Debug, Clone)]
struct MemberAgg {
    path: PathBuf,
    label: String,
    logical_bytes: u64,
    disk_bytes: u64,
    file_count: u64,
    latest_mtime: f64,
}

#[allow(clippy::too_many_arguments)]
fn build_batch_node(
    id: String,
    provider_id: &str,
    name_prefix: &str,
    parent_path: &Path,
    mut members: Vec<MemberAgg>,
    notes_prefix: &str,
    extra_warnings: Vec<String>,
    owner_procs: &[&str],
    min_age_hours: u64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
    now: f64,
    min_total_bytes: u64,
) -> Option<GovernanceNode> {
    if members.is_empty() {
        return None;
    }
    members.sort_by(|a, b| b.disk_bytes.cmp(&a.disk_bytes));
    let total_logical: u64 = members.iter().map(|m| m.logical_bytes).sum();
    let total_disk: u64 = members.iter().map(|m| m.disk_bytes).sum();
    if total_disk < min_total_bytes {
        return None;
    }
    let total_files: u64 = members.iter().map(|m| m.file_count).sum();
    let latest_mt = members
        .iter()
        .map(|m| m.latest_mtime)
        .fold(0.0f64, f64::max);
    let age_h = if latest_mt > 0.0 {
        (now - latest_mt).max(0.0) / 3600.0
    } else {
        0.0
    };

    let preview: Vec<String> = members
        .iter()
        .take(3)
        .map(|m| format!("{} ({})", m.label, format_bytes(m.disk_bytes)))
        .collect();
    let member_paths: Vec<String> = members
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();

    let notes = if preview.is_empty() {
        notes_prefix.to_string()
    } else {
        format!("{notes_prefix} · Top: {}", preview.join(" | "))
    };

    let mut node = GovernanceNode {
        id,
        ring: RingKind::AgentState,
        provider_id: provider_id.to_string(),
        name: format!("{name_prefix} ({} 项)", member_paths.len()),
        path: parent_path.to_string_lossy().into_owned(),
        logical_bytes: total_logical,
        disk_bytes: total_disk,
        reclaimable_bytes: total_disk,
        cluster_waste_bytes: 0,
        file_count: total_files,
        ntfs_compressed: false,
        deep_latest_mtime: latest_mt,
        thermal: ThermalTier::from_age_hours(age_h, rules.warm_hours, rules.stale_days),
        initial_tier: RestoreCostTier::L2,
        effective_tier: RestoreCostTier::L2,
        recommended_action: GovernanceAction::SameVolumeTrash,
        available_actions: vec![
            GovernanceAction::SameVolumeTrash,
            GovernanceAction::FastPurge,
            GovernanceAction::SafeQuarantine,
        ],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours,
        keep_file_globs: Vec::new(),
        member_paths,
        lock_evidence: Vec::new(),
        notes,
        warnings: extra_warnings,
        children: Vec::new(),
        metadata: HashMap::new(),
    };
    guard.evaluate_node_with_context(
        &mut node,
        &NodeGuardContext {
            owner_process_names: owner_procs,
            ..Default::default()
        },
    );
    Some(node)
}

// ============================================================================
// 1. Antigravity brain/* 衍生日志/截图/沙箱/草稿扫描器
//    严格保留 transcript.jsonl / .user_uploaded / 会话根目录工件，仅面向衍生缓存
// ============================================================================

/// 扫描 Antigravity `brain/` 下可安全清理的衍生缓存批次（默认跳过 4h 冷却期内活跃会话）
pub fn scan_antigravity_brain_cleanup_nodes(
    brain_dir: &Path,
    owner_procs: &[&str],
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Vec<GovernanceNode> {
    scan_antigravity_brain_cleanup_nodes_with_opts(
        brain_dir,
        owner_procs,
        DEFAULT_ANTIGRAVITY_BRAIN_COOL_HOURS,
        DEFAULT_BLOAT_MIN_BYTES,
        rules,
        guard,
    )
}

pub fn scan_antigravity_brain_cleanup_nodes_with_opts(
    brain_dir: &Path,
    owner_procs: &[&str],
    min_cool_hours: u64,
    min_total_bytes: u64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Vec<GovernanceNode> {
    if !brain_dir.is_dir() || is_reparse_point(brain_dir) {
        return Vec::new();
    }
    let Ok(rd) = fs::read_dir(brain_dir) else {
        return Vec::new();
    };
    let conv_dirs: Vec<(PathBuf, String)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.is_dir() && !is_reparse_point(&p) {
                Some((p, e.file_name().to_string_lossy().into_owned()))
            } else {
                None
            }
        })
        .collect();
    if conv_dirs.is_empty() {
        return Vec::new();
    }

    let now = now_unix_secs();
    let cool_secs = (min_cool_hours as f64) * 3600.0;

    #[derive(Default)]
    struct PerConvHits {
        media: Vec<MemberAgg>,
        sysgen_outputs: Vec<MemberAgg>,
        browser_sandbox: Vec<MemberAgg>,
        scratch: Vec<MemberAgg>,
        cooled_skipped: usize,
    }

    let per_conv: Vec<PerConvHits> = conv_dirs
        .par_iter()
        .map(|(conv_path, conv_name)| {
            let mut hits = PerConvHits::default();
            let short_id: String = conv_name.chars().take(8).collect();
            let sysgen = conv_path.join(".system_generated");
            let logs = sysgen.join("logs");

            let mut check_and_push = |target: PathBuf, tag: &str, dest: &mut Vec<MemberAgg>| {
                if !target.is_dir() || is_reparse_point(&target) {
                    return;
                }
                let agg = scan_tree_aggregate(&target);
                if agg.disk_bytes == 0 {
                    return;
                }
                let mt = if agg.deep_latest_mtime > 0.0 {
                    agg.deep_latest_mtime
                } else {
                    shallow_mtime(&target)
                };
                if cool_secs > 0.0 && mt > 0.0 && (now - mt) < cool_secs {
                    hits.cooled_skipped += 1;
                    return;
                }
                dest.push(MemberAgg {
                    path: target,
                    label: format!("{short_id}/{tag}"),
                    logical_bytes: agg.logical_bytes,
                    disk_bytes: agg.disk_bytes,
                    file_count: agg.file_count,
                    latest_mtime: mt,
                });
            };

            // 1) 日志媒体截图与临时媒体（绝不触碰 transcript.jsonl / .user_uploaded）
            check_and_push(logs.join("media"), "logs/media", &mut hits.media);
            check_and_push(
                conv_path.join(".tempmediaStorage"),
                ".tempmediaStorage",
                &mut hits.media,
            );

            // 2) 工具输出截断落盘、任务日志、日志分块（保留 transcript.jsonl 供归档同步）
            check_and_push(sysgen.join("steps"), "steps", &mut hits.sysgen_outputs);
            check_and_push(sysgen.join("tasks"), "tasks", &mut hits.sysgen_outputs);
            check_and_push(logs.join("chunks"), "logs/chunks", &mut hits.sysgen_outputs);

            // 3) 浏览器子代理沙箱缓存
            check_and_push(
                conv_path.join("browser_sandbox"),
                "browser_sandbox",
                &mut hits.browser_sandbox,
            );

            // 4) 会话一次性草稿目录
            check_and_push(conv_path.join("scratch"), "scratch", &mut hits.scratch);

            hits
        })
        .collect();

    let mut media_all = Vec::new();
    let mut outputs_all = Vec::new();
    let mut sandbox_all = Vec::new();
    let mut scratch_all = Vec::new();
    let mut cooled_skipped = 0usize;
    for h in per_conv {
        media_all.extend(h.media);
        outputs_all.extend(h.sysgen_outputs);
        sandbox_all.extend(h.browser_sandbox);
        scratch_all.extend(h.scratch);
        cooled_skipped += h.cooled_skipped;
    }

    let cool_warn = || -> Vec<String> {
        if cooled_skipped > 0 && min_cool_hours > 0 {
            vec![format!(
                "已自动跳过 {cooled_skipped} 个近 {min_cool_hours}h 内有写入的活跃会话子目录"
            )]
        } else {
            Vec::new()
        }
    };

    let mut out = Vec::new();
    if let Some(n) = build_batch_node(
        "r1:antigravity:brain_logs_media".into(),
        "antigravity",
        "Antigravity 会话日志截图与临时媒体",
        brain_dir,
        media_all,
        "汇总各非活跃会话 .system_generated/logs/media 与 .tempmediaStorage（完整保留主对话 .pb、transcript.jsonl、.user_uploaded 与工件文档）",
        cool_warn(),
        owner_procs,
        min_cool_hours,
        rules,
        guard,
        now,
        min_total_bytes,
    ) {
        out.push(n);
    }
    if let Some(n) = build_batch_node(
        "r1:antigravity:brain_sysgen_outputs".into(),
        "antigravity",
        "Antigravity 会话步骤/任务/分块日志",
        brain_dir,
        outputs_all,
        "汇总各非活跃会话 .system_generated/steps、tasks 与 logs/chunks（完整保留 transcript.jsonl 供归档与检索）",
        cool_warn(),
        owner_procs,
        min_cool_hours,
        rules,
        guard,
        now,
        min_total_bytes,
    ) {
        out.push(n);
    }
    if let Some(n) = build_batch_node(
        "r1:antigravity:brain_browser_sandbox".into(),
        "antigravity",
        "Antigravity 浏览器子代理沙箱缓存",
        brain_dir,
        sandbox_all,
        "汇总各非活跃会话 browser_sandbox 临时缓存、截图与下载目录",
        cool_warn(),
        owner_procs,
        min_cool_hours,
        rules,
        guard,
        now,
        min_total_bytes,
    ) {
        out.push(n);
    }
    if let Some(n) = build_batch_node(
        "r1:antigravity:brain_scratch".into(),
        "antigravity",
        "Antigravity 会话临时草稿 scratch",
        brain_dir,
        scratch_all,
        "汇总各非活跃会话 scratch/ 一次性脚本与中间数据（建议先同盘暂存 48h 备份确认无重要脚本）",
        cool_warn(),
        owner_procs,
        min_cool_hours,
        rules,
        guard,
        now,
        min_total_bytes,
    ) {
        out.push(n);
    }
    out
}

// ============================================================================
// 2. Cursor / .cursor / .grok 细分清理扫描器
//    覆盖 workspaceStorage redhat.java & images、旧版 agent-worker、重复/临时扩展、
//    .grok 旧版本与迁移历史会话、陈旧项目 Agent 缓存
// ============================================================================

/// 扫描 Cursor 工作区内的 `redhat.java` 语言服务缓存与历史聊天 `images`（自动排除已被僵尸工作区纳管的目录避免重叠）
pub fn scan_cursor_workspace_sub_caches(
    ws_storage_dir: &Path,
    excluded_ws_keys: &HashSet<String>,
    owner_procs: &[&str],
    rules: &RulesConfig,
    guard: &SafetyGuard,
    min_total_bytes: u64,
) -> Vec<GovernanceNode> {
    if !ws_storage_dir.is_dir() || is_reparse_point(ws_storage_dir) {
        return Vec::new();
    }
    let Ok(rd) = fs::read_dir(ws_storage_dir) else {
        return Vec::new();
    };
    let ws_dirs: Vec<(PathBuf, String)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if !p.is_dir() || is_reparse_point(&p) {
                return None;
            }
            if excluded_ws_keys.contains(&normalize_path_key(&p)) {
                return None;
            }
            Some((p, e.file_name().to_string_lossy().into_owned()))
        })
        .collect();
    if ws_dirs.is_empty() {
        return Vec::new();
    }

    let now = now_unix_secs();
    let per_ws: Vec<(Option<MemberAgg>, Option<MemberAgg>)> = ws_dirs
        .par_iter()
        .map(|(ws_path, ws_name)| {
            let short_ws: String = ws_name.chars().take(8).collect();
            let scan_one = |sub: &str| -> Option<MemberAgg> {
                let p = ws_path.join(sub);
                if !p.is_dir() || is_reparse_point(&p) {
                    return None;
                }
                let agg = scan_tree_aggregate(&p);
                if agg.disk_bytes == 0 {
                    return None;
                }
                Some(MemberAgg {
                    path: p,
                    label: format!("{short_ws}/{sub}"),
                    logical_bytes: agg.logical_bytes,
                    disk_bytes: agg.disk_bytes,
                    file_count: agg.file_count,
                    latest_mtime: agg.deep_latest_mtime,
                })
            };
            (scan_one("redhat.java"), scan_one("images"))
        })
        .collect();

    let mut java_hits = Vec::new();
    let mut img_hits = Vec::new();
    for (j, i) in per_ws {
        if let Some(m) = j {
            java_hits.push(m);
        }
        if let Some(m) = i {
            img_hits.push(m);
        }
    }

    let mut out = Vec::new();
    if let Some(n) = build_batch_node(
        "r1:cursor:workspace_java_caches".into(),
        "cursor",
        "Cursor 工作区 Java 语言服务缓存 (redhat.java)",
        ws_storage_dir,
        java_hits,
        "Eclipse JDT.LS 语言服务索引缓存，清理不影响项目代码与聊天记录，下次打开 Java 项目自动重建",
        Vec::new(),
        owner_procs,
        0,
        rules,
        guard,
        now,
        min_total_bytes,
    ) {
        out.push(n);
    }
    if let Some(n) = build_batch_node(
        "r1:cursor:workspace_chat_images".into(),
        "cursor",
        "Cursor 工作区历史聊天粘贴图片 (images)",
        ws_storage_dir,
        img_hits,
        "工作区历史对话中粘贴/附加的图片缓存，清理不影响代码与文本对话（仅历史聊天图片无法预览）",
        Vec::new(),
        owner_procs,
        0,
        rules,
        guard,
        now,
        min_total_bytes,
    ) {
        out.push(n);
    }
    out
}

/// Cursor `state.vscdb` 触发历史 KV 瘦身重建建议的默认最小体积（256 MB）
pub const DEFAULT_CURSOR_DB_MIN_BYTES: u64 = 256 * 1024 * 1024;
/// Cursor `state.vscdb` 触发历史 KV 瘦身重建建议的默认最小可回收体积（100 MB）
pub const DEFAULT_CURSOR_DB_MIN_RECLAIM_BYTES: u64 = 100 * 1024 * 1024;

/// 扫描 Cursor `User/globalStorage/state.vscdb`：利用 B-tree 补集索引秒级评估 `cursorDiskKV` 历史对话膨胀量，
/// 产出可直接一键执行的 `CursorKvPruneRebuild` L2 治理节点（100% 保留 `ItemTable` 登录/设置与非膨胀元数据）。
pub fn scan_cursor_state_vscdb_bloat(
    global_storage_dir: &Path,
    owner_procs: &[&str],
    min_db_bytes: u64,
    min_reclaim_bytes: u64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Option<GovernanceNode> {
    scan_cursor_db_path(&global_storage_dir.join("state.vscdb"), owner_procs,
        min_db_bytes, min_reclaim_bytes, rules, guard)
}

pub fn scan_cursor_db_path(
    db_path: &Path,
    owner_procs: &[&str],
    min_db_bytes: u64,
    min_reclaim_bytes: u64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Option<GovernanceNode> {
    if !db_path.is_file() || is_reparse_point(&db_path) {
        return None;
    }
    let meta = fs::metadata(&db_path).ok()?;
    if meta.len() < min_db_bytes {
        return None;
    }
    let est = estimate_cursor_state_db_bloat(&db_path).ok()?;
    if est.bloat_row_count == 0 || est.estimated_reclaimable_bytes < min_reclaim_bytes {
        return None;
    }
    let now = now_unix_secs();
    let mt = shallow_mtime(&db_path);
    let age_h = if mt > 0.0 {
        (now - mt).max(0.0) / 3600.0
    } else {
        0.0
    };
    let top_prefixes: Vec<String> = est
        .prefix_counts
        .iter()
        .take(3)
        .map(|(k, c)| format!("{k} {c}条"))
        .collect();
    let mig_note = if est.agent_host_migration_completed {
        "Cursor 3.x 已完成历史迁移至 ~/.grok/agent-host-daemon (completed=true)"
    } else {
        "建议先执行「增量同步归档」备份历史对话"
    };
    let mut node = GovernanceNode {
        id: "r1:cursor:state_vscdb_kv_prune".into(),
        ring: RingKind::AgentState,
        provider_id: "cursor".into(),
        name: format!(
            "Cursor state.vscdb 历史 KV 瘦身重建 ({} -> ~{})",
            format_bytes(est.before_bytes),
            format_bytes(est.estimated_after_bytes)
        ),
        path: db_path.to_string_lossy().into_owned(),
        logical_bytes: est.before_bytes,
        disk_bytes: est.before_bytes,
        reclaimable_bytes: est.estimated_reclaimable_bytes,
        cluster_waste_bytes: 0,
        file_count: 1,
        ntfs_compressed: false,
        deep_latest_mtime: mt,
        thermal: ThermalTier::from_age_hours(age_h, rules.warm_hours, rules.stale_days),
        initial_tier: RestoreCostTier::L2,
        effective_tier: RestoreCostTier::L2,
        recommended_action: GovernanceAction::CursorKvPruneRebuild,
        available_actions: vec![
            GovernanceAction::CursorKvPruneRebuild,
            GovernanceAction::NtfsCompress,
        ],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 0,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: format!(
            "仅剥离 cursorDiskKV 中 {} 条历史膨胀键（{}），完整保留 ItemTable ({} 条登录/配置)、composerHeaders ({} 条) 与 {} 条元数据键并自动备份原库；{}。注意：瘦身后传统 IDE 侧边栏旧聊天将显示 Chat could not be loaded，历史内容需改在 Cursor Agent Window 中查看",
            est.bloat_row_count,
            top_prefixes.join(" / "),
            est.item_table_rows,
            est.composer_headers_rows,
            est.kept_kv_row_count,
            mig_note
        ),
        warnings: vec![
            "⚠️ 告警：瘦身后在 Cursor 传统 IDE 侧边栏中将看不到旧对话（提示 Chat could not be loaded），执行前请在 Cursor Agent Window 中核实所需历史是否已迁移，并保留原库备份。".into(),
            format!(
                "原路径预计缩小 {}。原库按配置同盘暂存或备份至指定目录，保留备份时新库另占空间。",
                format_bytes(est.estimated_reclaimable_bytes)
            ),
        ],
        children: Vec::new(),
        metadata: HashMap::from([
            ("bloat_row_count".into(), est.bloat_row_count.to_string()),
            ("kept_kv_row_count".into(), est.kept_kv_row_count.to_string()),
            (
                "agent_host_migration_completed".into(),
                est.agent_host_migration_completed.to_string(),
            ),
        ]),
    };
    guard.evaluate_node_with_context(
        &mut node,
        &NodeGuardContext {
            owner_process_names: owner_procs,
            ..Default::default()
        },
    );
    Some(node)
}

/// 扫描 Cursor `User/globalStorage/anysphere.cursor-agent-worker` 旧版遗留组件（当 `.grok/agent-host-daemon` 已启用或超 30 天未更新时标记可清）
pub fn scan_cursor_legacy_agent_worker(
    global_storage_dir: &Path,
    grok_daemon_dir: Option<&Path>,
    owner_procs: &[&str],
    stale_days: u64,
    min_total_bytes: u64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Option<GovernanceNode> {
    let worker_dir = global_storage_dir.join("anysphere.cursor-agent-worker");
    if !worker_dir.is_dir() || is_reparse_point(&worker_dir) {
        return None;
    }
    let agg = scan_tree_aggregate(&worker_dir);
    if agg.disk_bytes < min_total_bytes {
        return None;
    }
    let now = now_unix_secs();
    let mt = if agg.deep_latest_mtime > 0.0 {
        agg.deep_latest_mtime
    } else {
        shallow_mtime(&worker_dir)
    };
    let age_days = if mt > 0.0 {
        (now - mt).max(0.0) / 86400.0
    } else {
        0.0
    };
    let superseded_by_grok = grok_daemon_dir.map(|p| p.is_dir()).unwrap_or(false);
    if !superseded_by_grok && age_days < stale_days as f64 {
        return None;
    }

    let reason = if superseded_by_grok {
        format!(
            "已检测到 Cursor 3.x Agent Host Daemon (~/.grok/agent-host-daemon)，旧版 agent-worker 已 {:.0} 天未更新",
            age_days
        )
    } else {
        format!("旧版 agent-worker 已超过 {:.0} 天未更新", age_days)
    };

    let mut node = GovernanceNode {
        id: "r1:cursor:legacy_agent_worker".into(),
        ring: RingKind::AgentState,
        provider_id: "cursor".into(),
        name: "Cursor 旧版 Agent Worker 遗留 (anysphere.cursor-agent-worker)".into(),
        path: worker_dir.to_string_lossy().into_owned(),
        logical_bytes: agg.logical_bytes,
        disk_bytes: agg.disk_bytes,
        reclaimable_bytes: agg.disk_bytes,
        cluster_waste_bytes: 0,
        file_count: agg.file_count,
        ntfs_compressed: agg.ntfs_compressed,
        deep_latest_mtime: mt,
        thermal: ThermalTier::from_age_hours(age_days * 24.0, rules.warm_hours, rules.stale_days),
        initial_tier: RestoreCostTier::L2,
        effective_tier: RestoreCostTier::L2,
        recommended_action: GovernanceAction::SameVolumeTrash,
        available_actions: vec![
            GovernanceAction::SameVolumeTrash,
            GovernanceAction::FastPurge,
            GovernanceAction::SafeQuarantine,
        ],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 24,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: format!("{reason}，建议退出 Cursor 后先同盘暂存 48h 备份验证"),
        warnings: vec![reason],
        children: Vec::new(),
        metadata: HashMap::new(),
    };
    guard.evaluate_node_with_context(
        &mut node,
        &NodeGuardContext {
            owner_process_names: owner_procs,
            ..Default::default()
        },
    );
    Some(node)
}

/// 解析 VS Code / Cursor 扩展目录名，拆出 `(扩展ID, 语义版本号数组)`
fn parse_extension_dir_version(name: &str) -> Option<(String, Vec<u64>)> {
    let bytes = name.as_bytes();
    for i in 1..bytes.len().saturating_sub(2) {
        if bytes[i] == b'-' && bytes[i + 1].is_ascii_digit() {
            let base = &name[..i];
            let ver_part = &name[i + 1..];
            // 提取开头的数字段（如 "1.0.12-win32-x64" -> [1, 0, 12]）
            let ver_core = ver_part.split('-').next().unwrap_or(ver_part);
            let nums: Vec<u64> = ver_core
                .split('.')
                .filter_map(|s| s.parse::<u64>().ok())
                .collect();
            if nums.len() >= 2 && !base.is_empty() {
                return Some((base.to_ascii_lowercase(), nums));
            }
        }
    }
    None
}

/// 扫描 `~/.cursor/extensions` 下的旧版重复扩展（每扩展保留最新 1 版）与隐藏 UUID 临时残留目录
pub fn scan_cursor_extension_leftovers(
    extensions_dir: &Path,
    owner_procs: &[&str],
    min_total_bytes: u64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Option<GovernanceNode> {
    if !extensions_dir.is_dir() || is_reparse_point(extensions_dir) {
        return None;
    }
    let Ok(rd) = fs::read_dir(extensions_dir) else {
        return None;
    };

    let mut hidden_temp_dirs: Vec<(PathBuf, String)> = Vec::new();
    let mut by_ext: HashMap<String, Vec<(PathBuf, String, Vec<u64>, f64)>> = HashMap::new();

    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() || is_reparse_point(&p) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            // 隐藏临时解包目录（如 .a730b339-ab19-4c2a-bafd-ce97040a0a9f）
            hidden_temp_dirs.push((p, name));
            continue;
        }
        if let Some((base, ver_nums)) = parse_extension_dir_version(&name) {
            let mt = shallow_mtime(&p);
            by_ext.entry(base).or_default().push((p, name, ver_nums, mt));
        }
    }

    let mut candidate_dirs: Vec<(PathBuf, String)> = hidden_temp_dirs;
    for (_base, mut vers) in by_ext {
        if vers.len() <= 1 {
            continue;
        }
        // 按语义版本号降序、mtime 降序排列，保留最新 1 份
        vers.sort_by(|a, b| {
            b.2.cmp(&a.2)
                .then_with(|| b.3.partial_cmp(&a.3).unwrap_or(std::cmp::Ordering::Equal))
                .then_with(|| b.1.cmp(&a.1))
        });
        for (p, name, _, _) in vers.into_iter().skip(1) {
            candidate_dirs.push((p, name));
        }
    }

    if candidate_dirs.is_empty() {
        return None;
    }

    let members: Vec<MemberAgg> = candidate_dirs
        .par_iter()
        .filter_map(|(p, name)| {
            let agg = scan_tree_aggregate(p);
            if agg.disk_bytes == 0 {
                return None;
            }
            Some(MemberAgg {
                path: p.clone(),
                label: name.clone(),
                logical_bytes: agg.logical_bytes,
                disk_bytes: agg.disk_bytes,
                file_count: agg.file_count,
                latest_mtime: agg.deep_latest_mtime,
            })
        })
        .collect();

    let now = now_unix_secs();
    build_batch_node(
        "r1:cursor:extension_leftovers".into(),
        "cursor",
        "Cursor 旧版重复扩展与隐藏临时目录",
        extensions_dir,
        members,
        "同扩展旧版本残留（已自动保留最新版本）及安装/卸载遗留的隐藏临时目录",
        Vec::new(),
        owner_procs,
        0,
        rules,
        guard,
        now,
        min_total_bytes,
    )
}

/// 扫描 `~/.grok/agent-host-daemon/versions` 下非 `current` 指向的旧版本目录
pub fn scan_cursor_grok_old_versions(
    daemon_dir: &Path,
    owner_procs: &[&str],
    min_total_bytes: u64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Option<GovernanceNode> {
    let versions_dir = daemon_dir.join("versions");
    let current_file = daemon_dir.join("current");
    if !versions_dir.is_dir() || is_reparse_point(&versions_dir) || !current_file.is_file() {
        return None;
    }
    let current_id = fs::read_to_string(&current_file)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;

    // 必须确认 current 指向的目录真实存在，防止误判
    if !versions_dir.join(&current_id).exists() {
        return None;
    }

    let Ok(rd) = fs::read_dir(&versions_dir) else {
        return None;
    };
    let mut members = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if is_reparse_point(&p) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == current_id {
            continue;
        }
        let agg = scan_tree_aggregate(&p);
        if agg.disk_bytes == 0 {
            continue;
        }
        let short_name: String = name.chars().take(12).collect();
        members.push(MemberAgg {
            path: p,
            label: short_name,
            logical_bytes: agg.logical_bytes,
            disk_bytes: agg.disk_bytes,
            file_count: agg.file_count,
            latest_mtime: agg.deep_latest_mtime,
        });
    }

    let now = now_unix_secs();
    let short_cur: String = current_id.chars().take(12).collect();
    build_batch_node(
        "r1:cursor:grok_old_versions".into(),
        "cursor",
        "Cursor Agent Host 旧版本残留 (.grok/versions)",
        &versions_dir,
        members,
        &format!("已排除当前生效版本 ({short_cur})，仅回收历史旧版本"),
        Vec::new(),
        owner_procs,
        0,
        rules,
        guard,
        now,
        min_total_bytes,
    )
}

/// 扫描 `~/.grok/agent-host-daemon/sessions` 下超过 `min_age_days` 的迁移历史会话（`origin == "migrated-from-renderer-cas"`）
pub fn scan_cursor_grok_migrated_sessions(
    daemon_dir: &Path,
    owner_procs: &[&str],
    min_age_days: u64,
    min_total_bytes: u64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Option<GovernanceNode> {
    let sessions_dir = daemon_dir.join("sessions");
    if !sessions_dir.is_dir() || is_reparse_point(&sessions_dir) {
        return None;
    }
    let Ok(rd) = fs::read_dir(&sessions_dir) else {
        return None;
    };
    let entries: Vec<(PathBuf, String)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.is_dir() && !is_reparse_point(&p) {
                Some((p, e.file_name().to_string_lossy().into_owned()))
            } else {
                None
            }
        })
        .collect();
    if entries.is_empty() {
        return None;
    }

    let now = now_unix_secs();
    let min_age_secs = (min_age_days as f64) * 86400.0;

    let members: Vec<MemberAgg> = entries
        .par_iter()
        .filter_map(|(sdir, sname)| {
            let meta_path = sdir.join("meta.json");
            let raw = fs::read_to_string(&meta_path).ok()?;
            let val: Value = serde_json::from_str(&raw).ok()?;
            let origin = val.get("origin").and_then(Value::as_str).unwrap_or("");
            if origin != "migrated-from-renderer-cas" {
                return None;
            }
            let agg = scan_tree_aggregate(sdir);
            if agg.disk_bytes == 0 {
                return None;
            }
            let fs_mt = if agg.deep_latest_mtime > 0.0 {
                agg.deep_latest_mtime
            } else {
                shallow_mtime(sdir)
            };
            if min_age_secs > 0.0 && fs_mt > 0.0 && (now - fs_mt) < min_age_secs {
                return None;
            }
            // 已处于高倍 LZX 压缩状态（物理占用 <= 逻辑大小 45%）的会话直接跳过，避免重复推荐压缩
            if agg.logical_bytes >= 64 * 1024
                && agg.disk_bytes.saturating_mul(100) <= agg.logical_bytes.saturating_mul(45)
            {
                return None;
            }
            let title = val
                .get("title")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.chars().take(24).collect::<String>())
                .unwrap_or_else(|| sname.chars().take(10).collect());
            Some(MemberAgg {
                path: sdir.clone(),
                label: title,
                logical_bytes: agg.logical_bytes,
                disk_bytes: agg.disk_bytes,
                file_count: agg.file_count,
                latest_mtime: fs_mt,
            })
        })
        .collect();

    let mut node = build_batch_node(
        "r1:cursor:grok_migrated_sessions".into(),
        "cursor",
        &format!("Cursor Agent Host 旧历史会话 LZX 压缩 (>{min_age_days}天)"),
        &sessions_dir,
        members,
        "Cursor Agent Window 历史会话。预估压缩收益来自历史样本，实际效果取决于会话内容。",
        vec![
            "LZX 按历史样本估算可节省 75%，请以实际测量为准。若手动选择删除或暂存，请先核对本目录是否是历史对话的唯一本地副本。".into(),
            format!(
                "仅纳入 origin=migrated-from-renderer-cas、超 {min_age_days} 天未更新且尚未 LZX 高压压缩的会话"
            ),
        ],
        owner_procs,
        min_age_days * 24,
        rules,
        guard,
        now,
        min_total_bytes,
    )?;

    // 默认策略设为无损 NTFS LZX 高压冷压缩（仅在不被宿主锁阻断时覆写，避免绕过 SafetyGuard）
    if !node.has_hard_blocker() {
        node.recommended_action = GovernanceAction::NtfsLzxCompress;
        // 实测 60 份随机会话与大单库压缩比 4.5x~4.8x，保守按 75% 估算无损可省空间
        node.reclaimable_bytes = ((node.disk_bytes as f64) * 0.75) as u64;
    }
    node.available_actions = vec![
        GovernanceAction::NtfsLzxCompress,
        GovernanceAction::NtfsCompress,
        GovernanceAction::SameVolumeTrash,
        GovernanceAction::SafeQuarantine,
        GovernanceAction::FastPurge,
    ];
    Some(node)
}

/// 扫描 `~/.cursor/projects/*/assets` 与 `agent-transcripts` 中超过 `stale_days` 未更新的历史项目缓存
pub fn scan_cursor_stale_project_caches(
    projects_dir: &Path,
    owner_procs: &[&str],
    stale_days: u64,
    min_total_bytes: u64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Option<GovernanceNode> {
    if !projects_dir.is_dir() || is_reparse_point(projects_dir) {
        return None;
    }
    let Ok(rd) = fs::read_dir(projects_dir) else {
        return None;
    };
    let proj_dirs: Vec<(PathBuf, String)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.is_dir() && !is_reparse_point(&p) {
                Some((p, e.file_name().to_string_lossy().into_owned()))
            } else {
                None
            }
        })
        .collect();
    if proj_dirs.is_empty() {
        return None;
    }

    let now = now_unix_secs();
    let stale_secs = (stale_days as f64) * 86400.0;

    let members: Vec<MemberAgg> = proj_dirs
        .par_iter()
        .flat_map(|(pdir, pname)| {
            let mut hits = Vec::new();
            for sub in ["assets", "agent-transcripts"] {
                let sp = pdir.join(sub);
                if !sp.is_dir() || is_reparse_point(&sp) {
                    continue;
                }
                let agg = scan_tree_aggregate(&sp);
                if agg.disk_bytes == 0 {
                    continue;
                }
                let mt = if agg.deep_latest_mtime > 0.0 {
                    agg.deep_latest_mtime
                } else {
                    shallow_mtime(&sp)
                };
                if stale_secs > 0.0 && mt > 0.0 && (now - mt) < stale_secs {
                    continue;
                }
                let short_p: String = pname.chars().take(28).collect();
                hits.push(MemberAgg {
                    path: sp,
                    label: format!("{short_p}/{sub}"),
                    logical_bytes: agg.logical_bytes,
                    disk_bytes: agg.disk_bytes,
                    file_count: agg.file_count,
                    latest_mtime: mt,
                });
            }
            hits
        })
        .collect();

    build_batch_node(
        "r1:cursor:stale_project_assets".into(),
        "cursor",
        &format!("Cursor 陈旧项目 Agent 图片与转录缓存 (>{stale_days}天)"),
        projects_dir,
        members,
        "~/.cursor/projects 下长期未更新项目的 assets 图片附件与 agent-transcripts 文本缓存，不影响项目源码与规则配置",
        Vec::new(),
        owner_procs,
        stale_days * 24,
        rules,
        guard,
        now,
        min_total_bytes,
    )
}

// ============================================================================
// 3. Codex 旧版沙盒 runner 裁剪 + 根目录日志/临时状态残留扫描器
// ============================================================================

/// 扫描 `~/.codex/.sandbox-bin` 下历史版本的 `codex-command-runner-*.exe`（保留最新 1 份，绝不触碰 `codex.exe`）
pub fn scan_codex_old_sandbox_runners(
    codex_root: &Path,
    owner_procs: &[&str],
    min_age_hours: u64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Option<GovernanceNode> {
    let bin_dir = codex_root.join(".sandbox-bin");
    if !bin_dir.is_dir() || is_reparse_point(&bin_dir) {
        return None;
    }
    let globs = vec!["codex-command-runner-*.exe".to_string()];
    let plan = plan_retain_latest_n_with_globs(
        &bin_dir,
        1,
        false,
        &globs,
        &[],
        min_age_hours,
        Some(guard),
        false,
        &[],
    );
    if plan.evictable.is_empty() || plan.reclaimable_bytes == 0 {
        return None;
    }
    let now = now_unix_secs();
    let latest_mt = plan
        .kept
        .iter()
        .chain(plan.evictable.iter())
        .map(|c| c.agg.deep_latest_mtime)
        .fold(0.0f64, f64::max);
    let total_logical: u64 = plan
        .kept
        .iter()
        .chain(plan.evictable.iter())
        .map(|c| c.agg.logical_bytes)
        .sum();
    let total_files: u64 = plan
        .kept
        .iter()
        .chain(plan.evictable.iter())
        .map(|c| c.agg.file_count)
        .sum();
    let evict_cnt = plan.evictable.len();
    let kept_cnt = plan.kept.len();

    let mut metadata = HashMap::from([
        ("evictable_count".into(), evict_cnt.to_string()),
        ("kept_count".into(), kept_cnt.to_string()),
    ]);
    if let Some(encoded) = encode_retain_entry_globs(&globs) {
        metadata.insert(META_RETAIN_ENTRY_GLOBS.into(), encoded);
    }

    let mut node = GovernanceNode {
        id: "r1:codex:old_sandbox_runners".into(),
        ring: RingKind::AgentState,
        provider_id: "codex".into(),
        name: format!("Codex 历史沙盒 Runner 裁剪 ({evict_cnt} 个旧版本)"),
        path: bin_dir.to_string_lossy().into_owned(),
        logical_bytes: total_logical,
        disk_bytes: plan.total_disk_bytes,
        reclaimable_bytes: plan.reclaimable_bytes,
        cluster_waste_bytes: 0,
        file_count: total_files,
        ntfs_compressed: false,
        deep_latest_mtime: latest_mt,
        thermal: ThermalTier::from_age_hours(
            (now - latest_mt).max(0.0) / 3600.0,
            rules.warm_hours,
            rules.stale_days,
        ),
        initial_tier: RestoreCostTier::L2,
        effective_tier: RestoreCostTier::L2,
        recommended_action: GovernanceAction::RetainLatestN,
        available_actions: vec![GovernanceAction::RetainLatestN],
        clear_children_only: false,
        retain_keep_n: Some(1),
        retain_hash_dirs_only: false,
        min_age_hours,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: format!(
            "仅匹配 codex-command-runner-*.exe（保留最新 {kept_cnt} 份 / 可裁剪 {evict_cnt} 份，完整保留 codex.exe）"
        ),
        warnings: vec![format!(
            "堆积 {evict_cnt} 个旧版 codex-command-runner-*.exe，裁剪可回收 {}",
            format_bytes(plan.reclaimable_bytes)
        )],
        children: Vec::new(),
        metadata,
    };
    guard.evaluate_node_with_context(
        &mut node,
        &NodeGuardContext {
            owner_process_names: owner_procs,
            ..Default::default()
        },
    );
    Some(node)
}

fn is_codex_root_log_or_temp_leftover(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    if low.starts_with("logs_")
        && (low.ends_with(".sqlite") || low.ends_with(".sqlite-wal") || low.ends_with(".sqlite-shm"))
    {
        return true;
    }
    if low.starts_with("sandbox.") && low.ends_with(".log") {
        return true;
    }
    if low.starts_with("..codex-global-state.json") && low.contains(".tmp-") {
        return true;
    }
    if matches!(
        low.as_str(),
        ".codex-global-state.json.bak"
            | ".codex-global-state.json.magpie-before-projects"
            | "models_cache.json"
    ) {
        return true;
    }
    if low.starts_with(".codex-provisioning-") && low.ends_with(".guard") {
        return true;
    }
    false
}

/// 扫描 `~/.codex` 根目录下的纯调试日志库 (`logs_*.sqlite*`) 与临时状态/guard 残留（绝不触碰 `auth.json`/`config.toml`/`state_*.sqlite`/`thread_history_*.sqlite`/`memories*`）
pub fn scan_codex_root_logs_and_leftovers(
    codex_root: &Path,
    owner_procs: &[&str],
    min_age_hours: u64,
    min_total_bytes: u64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Option<GovernanceNode> {
    if !codex_root.is_dir() || is_reparse_point(codex_root) {
        return None;
    }
    let Ok(rd) = fs::read_dir(codex_root) else {
        return None;
    };
    let now = now_unix_secs();
    let cool_secs = (min_age_hours as f64) * 3600.0;
    let mut members = Vec::new();

    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() || is_reparse_point(&p) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_codex_root_log_or_temp_leftover(&name) {
            continue;
        }
        let agg = scan_tree_aggregate(&p);
        let mt = if agg.deep_latest_mtime > 0.0 {
            agg.deep_latest_mtime
        } else {
            shallow_mtime(&p)
        };
        if cool_secs > 0.0 && mt > 0.0 && (now - mt) < cool_secs {
            continue;
        }
        members.push(MemberAgg {
            path: p,
            label: name,
            logical_bytes: agg.logical_bytes,
            disk_bytes: agg.disk_bytes,
            file_count: agg.file_count,
            latest_mtime: mt,
        });
    }

    build_batch_node(
        "r1:codex:root_logs_and_leftovers".into(),
        "codex",
        "Codex 调试日志库与临时状态残留",
        codex_root,
        members,
        "包含 logs_*.sqlite* 调试日志库、..codex-global-state*.tmp-* 临时备份、models_cache.json 与 .codex-provisioning-*.guard 残留（绝不触碰配置、凭据与对话主库）",
        Vec::new(),
        owner_procs,
        min_age_hours,
        rules,
        guard,
        now,
        min_total_bytes,
    )
}

// ============================================================================
// 4. Claude Code ~/.local/share/claude/versions 旧版本二进制裁剪
// ============================================================================

/// 扫描 `~/.local/share/claude/versions` 历史版本二进制（保留最新 1 份，回收旧版 ~300MB/份）
pub fn scan_claude_old_local_versions(
    versions_dir: &Path,
    owner_procs: &[&str],
    min_age_hours: u64,
    rules: &RulesConfig,
    guard: &SafetyGuard,
) -> Option<GovernanceNode> {
    if !versions_dir.is_dir() || is_reparse_point(versions_dir) {
        return None;
    }
    let plan = plan_retain_latest_n_with_globs(
        versions_dir,
        1,
        false,
        &[],
        &[],
        min_age_hours,
        Some(guard),
        false,
        &[],
    );
    if plan.evictable.is_empty() || plan.reclaimable_bytes == 0 {
        return None;
    }
    let now = now_unix_secs();
    let latest_mt = plan
        .kept
        .iter()
        .chain(plan.evictable.iter())
        .map(|c| c.agg.deep_latest_mtime)
        .fold(0.0f64, f64::max);
    let total_logical: u64 = plan
        .kept
        .iter()
        .chain(plan.evictable.iter())
        .map(|c| c.agg.logical_bytes)
        .sum();
    let total_files: u64 = plan
        .kept
        .iter()
        .chain(plan.evictable.iter())
        .map(|c| c.agg.file_count)
        .sum();
    let evict_cnt = plan.evictable.len();
    let kept_cnt = plan.kept.len();
    let kept_names: Vec<&str> = plan.kept.iter().map(|c| c.name.as_str()).collect();
    let evict_names: Vec<&str> = plan.evictable.iter().map(|c| c.name.as_str()).collect();

    let mut node = GovernanceNode {
        id: "r1:claude_code:old_local_versions".into(),
        ring: RingKind::AgentState,
        provider_id: "claude_code".into(),
        name: format!("Claude Code 旧版本二进制裁剪 ({evict_cnt} 个旧版)"),
        path: versions_dir.to_string_lossy().into_owned(),
        logical_bytes: total_logical,
        disk_bytes: plan.total_disk_bytes,
        reclaimable_bytes: plan.reclaimable_bytes,
        cluster_waste_bytes: 0,
        file_count: total_files,
        ntfs_compressed: false,
        deep_latest_mtime: latest_mt,
        thermal: ThermalTier::from_age_hours(
            (now - latest_mt).max(0.0) / 3600.0,
            rules.warm_hours,
            rules.stale_days,
        ),
        initial_tier: RestoreCostTier::L2,
        effective_tier: RestoreCostTier::L2,
        recommended_action: GovernanceAction::RetainLatestN,
        available_actions: vec![GovernanceAction::RetainLatestN],
        clear_children_only: false,
        retain_keep_n: Some(1),
        retain_hash_dirs_only: false,
        min_age_hours,
        keep_file_globs: Vec::new(),
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: format!(
            "~/.local/share/claude/versions 保留最新 {kept_cnt} 份 [{}] / 裁剪 {evict_cnt} 份旧版 [{}]（不影响 ~/.local/bin/claude.exe）",
            kept_names.join(", "),
            evict_names.join(", ")
        ),
        warnings: vec![format!(
            "检测到 {evict_cnt} 个历史 Claude Code 二进制残留，裁剪可回收 {}",
            format_bytes(plan.reclaimable_bytes)
        )],
        children: Vec::new(),
        metadata: HashMap::from([
            ("evictable_count".into(), evict_cnt.to_string()),
            ("kept_count".into(), kept_cnt.to_string()),
        ]),
    };
    guard.evaluate_node_with_context(
        &mut node,
        &NodeGuardContext {
            owner_process_names: owner_procs,
            ..Default::default()
        },
    );
    Some(node)
}
