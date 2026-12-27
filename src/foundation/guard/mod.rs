pub mod docker_mount;
pub mod git_guard;
pub mod orphan_reaper;
pub mod process_lock;
pub mod ref_and_lease;

use crate::foundation::executor::retain_trimmer::{
    decode_retain_entry_globs, is_match_all_entry_globs, plan_retain_latest_n_with_globs,
};
use crate::foundation::guard::docker_mount::DockerMountSnapshot;
use crate::foundation::guard::git_guard::inspect_git_worktree_health;
use crate::foundation::guard::orphan_reaper::is_zombie_orphan_process;
use crate::foundation::guard::process_lock::{
    probe_active_handle_lock, query_restart_manager_locks, ProcessSnapshot,
};
use crate::foundation::guard::ref_and_lease::{
    find_keep_marker, inspect_sandbox_lease, CrossRefIndex, LeaseStatus, WhitelistGuard,
};
use crate::foundation::scanner::{now_unix_secs, scan_tree_aggregate, shallow_mtime};
use crate::foundation::types::{
    GovernanceAction, GovernanceNode, LockEvidence, LockKind, RestoreCostTier, RulesConfig,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// 节点元数据键：用于在扫描、预检、守护与执行期共享一致的运行中引用风控上下文
pub const META_OWNER_PROCESSES: &str = "guard_owner_processes";
pub const META_HINT_PROCESSES: &str = "guard_hint_processes";
pub const META_PARENT_WORKSPACE: &str = "guard_parent_workspace";

/// 节点级运行引用与风控上下文
#[derive(Debug, Clone, Default)]
pub struct NodeGuardContext<'a> {
    pub check_git_worktree: bool,
    pub run_rm_handles: bool,
    /// 是否执行 Windows 内核共享模式文件/目录句柄探测（L0 节点与执行/预检期默认强制开启）
    pub probe_open_handles: bool,
    /// 所属客户端/运行时进程名列表（如 Cursor.exe / Antigravity.exe）；任一运行即视为当前正在引用
    pub owner_process_names: &'a [&'a str],
    /// 关联临时缓存提示进程名（如 TempRuleSpec.lock_hints）；运行中且在进程存活期近 24h 内写入即阻断
    pub hint_process_names: &'a [String],
    /// 所属工程/Git 主仓根目录；若有活跃进程运行于该目录内，则其 L0 构建缓存受保护禁删
    pub parent_workspace_dir: Option<&'a Path>,
}

/// 统一路径级五维安全守卫上下文（单次扫描共享快照，零重复开销）
pub struct SafetyGuard {
    pub processes: ProcessSnapshot,
    pub docker: DockerMountSnapshot,
    pub whitelist: WhitelistGuard,
    pub cross_refs: CrossRefIndex,
    /// 是否对目标运行 Win32 Restart Manager 句柄探测（扫描期默认仅对关键锁候选开启，执行预检期全量开启）
    pub enable_restart_manager: bool,
}

impl SafetyGuard {
    pub fn capture(rules: &RulesConfig, enable_restart_manager: bool) -> Self {
        Self {
            processes: ProcessSnapshot::capture(),
            docker: DockerMountSnapshot::capture(),
            whitelist: WhitelistGuard::new(&rules.protected_globs),
            cross_refs: CrossRefIndex::default(),
            enable_restart_manager,
        }
    }

    pub fn with_cross_refs(mut self, cross_refs: CrossRefIndex) -> Self {
        self.cross_refs = cross_refs;
        self
    }

    pub fn for_testing(
        processes: ProcessSnapshot,
        docker: DockerMountSnapshot,
        protected_globs: &[String],
        cross_refs: CrossRefIndex,
    ) -> Self {
        Self {
            processes,
            docker,
            whitelist: WhitelistGuard::new(protected_globs),
            cross_refs,
            enable_restart_manager: false,
        }
    }

    /// 对单个路径执行全维度风控检测，返回锁证据列表与推荐的租约保留 glob
    pub fn inspect_path(
        &self,
        target: &Path,
        check_git_worktree: bool,
        run_rm_handles: bool,
    ) -> (Vec<LockEvidence>, Vec<String>, Option<RestoreCostTier>) {
        self.inspect_path_strict(
            target,
            check_git_worktree,
            run_rm_handles,
            self.enable_restart_manager || run_rm_handles,
        )
    }

    /// 对单个路径执行严格全维度风控检测（可选叠加 Win32 内核共享锁句柄探测，覆盖只读/mmap/提权进程与目录 CWD 占用）
    pub fn inspect_path_strict(
        &self,
        target: &Path,
        check_git_worktree: bool,
        run_rm_handles: bool,
        probe_open_handles: bool,
    ) -> (Vec<LockEvidence>, Vec<String>, Option<RestoreCostTier>) {
        let mut evidence = Vec::new();
        let mut extra_keep_globs = Vec::new();
        let mut lease_override_tier = None;

        // 1. .diskwardenkeep 永久哨兵
        if let Some(marker) = find_keep_marker(target) {
            evidence.push(LockEvidence {
                kind: LockKind::KeepMarker,
                is_hard_blocker: true,
                summary: "含 .diskwardenkeep 永久保护标记".into(),
                detail: format!("检测到保护标记文件 {}，禁止自动或批量删除。", marker.display()),
                pid: None,
                parent_pid: None,
                process_name: None,
                command_line: None,
                is_orphan_reapable: false,
                container_name: None,
                container_running: false,
                ref_file: Some(marker.to_string_lossy().into_owned()),
                ref_line: None,
                ref_snippet: None,
            });
        }

        // 2. .diskwarden.toml AI 沙盒租约
        match inspect_sandbox_lease(target) {
            LeaseStatus::None => {}
            LeaseStatus::Active {
                lease,
                remaining_hours,
                file_path,
            } => {
                extra_keep_globs.extend(lease.keep_globs.clone());
                evidence.push(LockEvidence {
                    kind: LockKind::ActiveLease,
                    is_hard_blocker: true,
                    summary: format!(
                        "AI 沙盒租约保护中 ({}, 剩余 {:.1}h)",
                        lease.owner, remaining_hours
                    ),
                    detail: format!(
                        "用途: {} | 到期: {} | 租约文件: {}",
                        lease.purpose,
                        lease.expires_at,
                        file_path.display()
                    ),
                    pid: None,
                    parent_pid: None,
                    process_name: None,
                    command_line: None,
                    is_orphan_reapable: false,
                    container_name: None,
                    container_running: false,
                    ref_file: Some(file_path.to_string_lossy().into_owned()),
                    ref_line: None,
                    ref_snippet: None,
                });
            }
            LeaseStatus::Expired {
                lease,
                overdue_hours,
                file_path,
            } => {
                extra_keep_globs.extend(lease.keep_globs.clone());
                lease_override_tier = Some(RestoreCostTier::L2);
                evidence.push(LockEvidence {
                    kind: LockKind::ActiveLease,
                    is_hard_blocker: false,
                    summary: format!(
                        "沙盒租约已过期 {:.1}h ({} · 已转入手动处理，建议暂存备份)",
                        overdue_hours, lease.owner
                    ),
                    detail: format!(
                        "原用途: {} | 保留交付物规则: {:?} | 文件: {}",
                        lease.purpose,
                        lease.keep_globs,
                        file_path.display()
                    ),
                    pid: None,
                    parent_pid: None,
                    process_name: None,
                    command_line: None,
                    is_orphan_reapable: false,
                    container_name: None,
                    container_running: false,
                    ref_file: Some(file_path.to_string_lossy().into_owned()),
                    ref_line: None,
                    ref_snippet: None,
                });
            }
        }

        // 3. 永久保护白名单（如 Foundry-Demos / DataHealth / *-plan.md）
        if let Some(reason) = self.whitelist.match_target(target) {
            evidence.push(LockEvidence {
                kind: LockKind::ProtectedWhitelist,
                is_hard_blocker: true,
                summary: "命中孤本/白名单永久保护".into(),
                detail: reason,
                pid: None,
                parent_pid: None,
                process_name: None,
                command_line: None,
                is_orphan_reapable: false,
                container_name: None,
                container_running: false,
                ref_file: None,
                ref_line: None,
                ref_snippet: None,
            });
        }

        // 4. 进程命令行与 CWD 路径锁 + 僵尸孤儿甄别
        let mut seen_pids = HashSet::new();
        for proc_rec in self.processes.find_cmdline_locks(target) {
            seen_pids.insert(proc_rec.pid);
            let orphan_msg = is_zombie_orphan_process(proc_rec, &self.processes, target);
            let is_orphan = orphan_msg.is_some();
            evidence.push(LockEvidence {
                kind: if is_orphan {
                    LockKind::OrphanProcess
                } else {
                    LockKind::ProcessCmdline
                },
                is_hard_blocker: true,
                summary: if is_orphan {
                    format!("PID {} {} · 僵尸孤儿进程", proc_rec.pid, proc_rec.name)
                } else {
                    format!("PID {} {} 正在使用此路径", proc_rec.pid, proc_rec.name)
                },
                detail: orphan_msg.unwrap_or_else(|| {
                    format!(
                        "命令行/CWD 命中路径: {}",
                        proc_rec.command_line.chars().take(180).collect::<String>()
                    )
                }),
                pid: Some(proc_rec.pid),
                parent_pid: proc_rec.parent_pid,
                process_name: Some(proc_rec.name.clone()),
                command_line: Some(proc_rec.command_line.clone()),
                is_orphan_reapable: is_orphan,
                container_name: None,
                container_running: false,
                ref_file: None,
                ref_line: None,
                ref_snippet: None,
            });
        }

        // 4b. %TEMP%\hsperfdata_<user>\<PID> 活跃 JVM 性能计数器映射检测
        for proc_rec in self.processes.find_hsperfdata_live_jvm_locks(target) {
            if !seen_pids.insert(proc_rec.pid) {
                continue;
            }
            evidence.push(LockEvidence {
                kind: LockKind::ProcessCmdline,
                is_hard_blocker: true,
                summary: format!("PID {} {} 正在使用 JVM 性能映射", proc_rec.pid, proc_rec.name),
                detail: format!(
                    "检测到 hsperfdata 中对应正在运行的 JVM 进程 {} (PID {})，禁止清理正在引用的运行时缓冲。",
                    proc_rec.name, proc_rec.pid
                ),
                pid: Some(proc_rec.pid),
                parent_pid: proc_rec.parent_pid,
                process_name: Some(proc_rec.name.clone()),
                command_line: Some(proc_rec.command_line.clone()),
                is_orphan_reapable: false,
                container_name: None,
                container_running: false,
                ref_file: Some(target.to_string_lossy().into_owned()),
                ref_line: None,
                ref_snippet: None,
            });
        }

        // 5. Win32 Restart Manager 句柄级锁定探测
        if self.enable_restart_manager || run_rm_handles {
            for hlock in query_restart_manager_locks(target, 48) {
                if !seen_pids.insert(hlock.pid) {
                    continue;
                }
                let proc_rec = self.processes.processes.get(&hlock.pid);
                let orphan_msg = proc_rec
                    .and_then(|r| is_zombie_orphan_process(r, &self.processes, target));
                let is_orphan = orphan_msg.is_some();
                let pname = proc_rec
                    .map(|r| r.name.clone())
                    .unwrap_or_else(|| hlock.app_name.clone());
                evidence.push(LockEvidence {
                    kind: if is_orphan {
                        LockKind::OrphanProcess
                    } else {
                        LockKind::RestartManagerHandle
                    },
                    is_hard_blocker: true,
                    summary: if is_orphan {
                        format!("PID {} {} · 句柄锁(僵尸孤儿)", hlock.pid, pname)
                    } else {
                        format!("PID {} {} 持有文件句柄锁", hlock.pid, pname)
                    },
                    detail: orphan_msg.unwrap_or_else(|| {
                        format!(
                            "Windows RestartManager 检测到占用路径: {}",
                            hlock.locked_file.display()
                        )
                    }),
                    pid: Some(hlock.pid),
                    parent_pid: proc_rec.and_then(|r| r.parent_pid),
                    process_name: Some(pname),
                    command_line: proc_rec.map(|r| r.command_line.clone()),
                    is_orphan_reapable: is_orphan,
                    container_name: None,
                    container_running: false,
                    ref_file: Some(hlock.locked_file.to_string_lossy().into_owned()),
                    ref_line: None,
                    ref_snippet: None,
                });
            }
        }

        // 5b. Win32 内核共享模式实时句柄探测（兜底捕获只读、内存映射、提权进程与目录 CWD 占用）
        if (probe_open_handles || self.enable_restart_manager || run_rm_handles)
            && seen_pids.is_empty()
        {
            if let Some(hit) = probe_active_handle_lock(target, 48) {
                evidence.push(LockEvidence {
                    kind: LockKind::ActiveFileHandle,
                    is_hard_blocker: true,
                    summary: if hit.is_dir_handle {
                        "目录正被运行中进程句柄/CWD 占用".into()
                    } else {
                        "文件正被运行中进程句柄引用 (共享锁)".into()
                    },
                    detail: format!(
                        "Windows 内核共享探测命中实时句柄占用 (Win32 错误码 {}): {}",
                        hit.win32_error,
                        hit.locked_path.display()
                    ),
                    pid: None,
                    parent_pid: None,
                    process_name: None,
                    command_line: None,
                    is_orphan_reapable: false,
                    container_name: None,
                    container_running: false,
                    ref_file: Some(hit.locked_path.to_string_lossy().into_owned()),
                    ref_line: None,
                    ref_snippet: None,
                });
            }
        }

        // 6. Docker Bind-Mount 锁
        let docker_hits = self.docker.find_mounts_for(target);
        if !docker_hits.is_empty() {
            let running: Vec<_> = docker_hits.iter().filter(|m| m.is_running).collect();
            let stopped: Vec<_> = docker_hits.iter().filter(|m| !m.is_running).collect();
            if !running.is_empty() {
                let names: Vec<String> = running
                    .iter()
                    .take(4)
                    .map(|m| m.container_name.clone())
                    .collect();
                evidence.push(LockEvidence {
                    kind: LockKind::DockerBindMount,
                    is_hard_blocker: true,
                    summary: format!("Docker: {} 个运行中容器挂载", running.len()),
                    detail: format!(
                        "活跃容器正在 Bind-Mount 此路径子树: {}（强制保护禁删）",
                        names.join(", ")
                    ),
                    pid: None,
                    parent_pid: None,
                    process_name: None,
                    command_line: None,
                    is_orphan_reapable: false,
                    container_name: Some(names.join(", ")),
                    container_running: true,
                    ref_file: None,
                    ref_line: None,
                    ref_snippet: None,
                });
            }
            if !stopped.is_empty() {
                let names: Vec<String> = stopped
                    .iter()
                    .take(4)
                    .map(|m| m.container_name.clone())
                    .collect();
                evidence.push(LockEvidence {
                    kind: LockKind::DockerBindMount,
                    is_hard_blocker: false,
                    summary: format!("Docker: {} 个已停止容器曾挂载", stopped.len()),
                    detail: format!(
                        "已停止容器引用此路径: {}，建议先移除旧容器后再清理。",
                        names.join(", ")
                    ),
                    pid: None,
                    parent_pid: None,
                    process_name: None,
                    command_line: None,
                    is_orphan_reapable: false,
                    container_name: Some(names.join(", ")),
                    container_running: false,
                    ref_file: None,
                    ref_line: None,
                    ref_snippet: None,
                });
            }
        }

        // 7. Git Worktree 脏状态与未合并提交保护
        if check_git_worktree {
            let gh = inspect_git_worktree_health(target);
            if gh.is_git_dir && !gh.is_safe_to_reclaim() {
                evidence.push(LockEvidence {
                    kind: LockKind::GitDirtyWorktree,
                    is_hard_blocker: true,
                    summary: if gh.is_dirty {
                        format!("Git 脏工作区 ({} 处未提交)", gh.dirty_file_count)
                    } else {
                        format!("Git 未合并提交 ({} commits)", gh.unpushed_commit_count)
                    },
                    detail: gh.summary,
                    pid: None,
                    parent_pid: None,
                    process_name: None,
                    command_line: None,
                    is_orphan_reapable: false,
                    container_name: None,
                    container_running: false,
                    ref_file: None,
                    ref_line: None,
                    ref_snippet: None,
                });
            }
        }

        // 8. 跨脚本硬编码引用图
        for xref in self.cross_refs.references_to(target) {
            let ref_fname = xref
                .source_file
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| xref.source_file.display().to_string());
            evidence.push(LockEvidence {
                kind: LockKind::CrossScriptRef,
                is_hard_blocker: true,
                summary: format!("被脚本 {} 引用", ref_fname),
                detail: format!(
                    "{}:{} -> {}",
                    xref.source_file.display(),
                    xref.line_number,
                    xref.snippet
                ),
                pid: None,
                parent_pid: None,
                process_name: None,
                command_line: None,
                is_orphan_reapable: false,
                container_name: None,
                container_running: false,
                ref_file: Some(xref.source_file.to_string_lossy().into_owned()),
                ref_line: Some(xref.line_number),
                ref_snippet: Some(xref.snippet.clone()),
            });
        }

        (evidence, extra_keep_globs, lease_override_tier)
    }

    /// 检测所属客户端/运行时主进程是否正在运行（用于保护客户端自身缓存目录不被运行中清理）
    pub fn check_owner_processes(&self, owner_names: &[&str], asset_label: &str) -> Vec<LockEvidence> {
        let mut out = Vec::new();
        for proc_rec in self.processes.find_running_by_names(owner_names).into_iter().take(3) {
            out.push(LockEvidence {
                kind: LockKind::OwningProcessRunning,
                is_hard_blocker: true,
                summary: format!("宿主进程 {} (PID {}) 正在运行", proc_rec.name, proc_rec.pid),
                detail: format!(
                    "检测到所属客户端/运行时 {} (PID {}) 当前正在运行，为防止破坏运行中引用的缓存已强制保护（{}）。",
                    proc_rec.name, proc_rec.pid, asset_label
                ),
                pid: Some(proc_rec.pid),
                parent_pid: proc_rec.parent_pid,
                process_name: Some(proc_rec.name.clone()),
                command_line: Some(proc_rec.command_line.clone()),
                is_orphan_reapable: false,
                container_name: None,
                container_running: false,
                ref_file: None,
                ref_line: None,
                ref_snippet: None,
            });
        }
        out
    }

    /// 检测所属工程/Git 主仓目录是否存在正在运行的进程或 `.git/index.lock`（防止清理活跃工程的构建/测试缓存）
    pub fn check_parent_workspace_lock(&self, ws_dir: &Path) -> Vec<LockEvidence> {
        let mut out = Vec::new();
        let ws_name = ws_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| ws_dir.display().to_string());

        let git_lock = ws_dir.join(".git").join("index.lock");
        if git_lock.is_file() {
            out.push(LockEvidence {
                kind: LockKind::ActiveFileHandle,
                is_hard_blocker: true,
                summary: format!("所属仓库 {ws_name} 存在 .git/index.lock"),
                detail: format!(
                    "检测到 Git 操作活动锁 {}，表明仓库正在执行 Git 任务，已暂停清理。",
                    git_lock.display()
                ),
                pid: None,
                parent_pid: None,
                process_name: Some("git".into()),
                command_line: None,
                is_orphan_reapable: false,
                container_name: None,
                container_running: false,
                ref_file: Some(git_lock.to_string_lossy().into_owned()),
                ref_line: None,
                ref_snippet: None,
            });
        }

        for proc_rec in self.processes.find_cmdline_locks(ws_dir).into_iter().take(3) {
            out.push(LockEvidence {
                kind: LockKind::ProcessCmdline,
                is_hard_blocker: true,
                summary: format!(
                    "PID {} {} 正在所属工程 ({ws_name}) 运行",
                    proc_rec.pid, proc_rec.name
                ),
                detail: format!(
                    "进程 {} (PID {}) 当前工作目录/命令行正在引用所属工程 {}，禁止第0档清理其运行中构建/测试缓冲。",
                    proc_rec.name,
                    proc_rec.pid,
                    ws_dir.display()
                ),
                pid: Some(proc_rec.pid),
                parent_pid: proc_rec.parent_pid,
                process_name: Some(proc_rec.name.clone()),
                command_line: Some(proc_rec.command_line.clone()),
                is_orphan_reapable: false,
                container_name: None,
                container_running: false,
                ref_file: None,
                ref_line: None,
                ref_snippet: None,
            });
        }
        out
    }

    /// 对配置了 `lock_hints` 的临时/缓存规则执行「关联进程存活期」检查：
    /// 若关联进程仍在运行，且目标文件/目录在近 24 小时内并于该进程启动后发生过写入，则视为当前运行中引用，禁止列入第0档自动直清。
    pub fn check_hint_process_lifetime_lock(
        &self,
        hint_names: &[String],
        target: &Path,
        item_mtime: f64,
        now: f64,
    ) -> Vec<LockEvidence> {
        if hint_names.is_empty() {
            return Vec::new();
        }
        let running = self.processes.find_running_by_names_str(hint_names);
        if running.is_empty() {
            return Vec::new();
        }
        let eff_mtime = if item_mtime > 0.0 {
            item_mtime
        } else if target.is_dir() {
            scan_tree_aggregate(target).deep_latest_mtime
        } else {
            shallow_mtime(target)
        };
        let age_secs = if eff_mtime > 0.0 {
            (now - eff_mtime).max(0.0)
        } else {
            0.0
        };
        if age_secs >= 24.0 * 3600.0 {
            return Vec::new();
        }

        let mut out = Vec::new();
        for proc_rec in running {
            let written_during_proc = proc_rec.start_time == 0
                || eff_mtime <= 0.0
                || eff_mtime + 60.0 >= proc_rec.start_time as f64;
            if written_during_proc {
                out.push(LockEvidence {
                    kind: LockKind::OwningProcessRunning,
                    is_hard_blocker: true,
                    summary: format!(
                        "关联进程 {} (PID {}) 运行期间写入/引用",
                        proc_rec.name, proc_rec.pid
                    ),
                    detail: format!(
                        "关联进程 {} (PID {}) 仍在运行，且目标 {} 于该进程存活期内（{:.1}h 前）存在写入活动，禁止第0档清理。",
                        proc_rec.name,
                        proc_rec.pid,
                        target.display(),
                        age_secs / 3600.0
                    ),
                    pid: Some(proc_rec.pid),
                    parent_pid: proc_rec.parent_pid,
                    process_name: Some(proc_rec.name.clone()),
                    command_line: Some(proc_rec.command_line.clone()),
                    is_orphan_reapable: false,
                    container_name: None,
                    container_running: false,
                    ref_file: Some(target.to_string_lossy().into_owned()),
                    ref_line: None,
                    ref_snippet: None,
                });
                if out.len() >= 2 {
                    break;
                }
            }
        }
        out
    }

    /// 对一个治理节点应用风控校验，动态升降级 `effective_tier`（任何硬性阻断均强制升为 L3；L0 节点自动强制开启句柄级实时探测）
    pub fn evaluate_node(&self, node: &mut GovernanceNode, check_git: bool, run_rm: bool) {
        let ctx = NodeGuardContext {
            check_git_worktree: check_git,
            run_rm_handles: run_rm,
            probe_open_handles: run_rm,
            ..Default::default()
        };
        self.evaluate_node_with_context(node, &ctx);
    }

    /// 带宿主进程 / 关联进程 / 所属工程上下文的完整节点风控评估（自动持久化上下文至 metadata 供预检、守护与执行器复用）
    pub fn evaluate_node_with_context(
        &self,
        node: &mut GovernanceNode,
        ctx: &NodeGuardContext<'_>,
    ) {
        if !ctx.owner_process_names.is_empty() {
            node.metadata.insert(
                META_OWNER_PROCESSES.into(),
                ctx.owner_process_names.join(","),
            );
        }
        if !ctx.hint_process_names.is_empty() {
            node.metadata.insert(
                META_HINT_PROCESSES.into(),
                ctx.hint_process_names.join(","),
            );
        }
        if let Some(ws) = ctx.parent_workspace_dir {
            node.metadata.insert(
                META_PARENT_WORKSPACE.into(),
                ws.to_string_lossy().into_owned(),
            );
        }

        let strict_l0 = node.initial_tier == RestoreCostTier::L0
            || node.effective_tier == RestoreCostTier::L0;
        let run_rm = ctx.run_rm_handles || self.enable_restart_manager || strict_l0;
        let probe_handles = ctx.probe_open_handles || run_rm;
        let now = now_unix_secs();

        let mut all_evidence = Vec::new();
        let mut all_keep = Vec::new();
        let mut lease_override = None;

        // 0. 节点级宿主进程与所属工程运行引用校验
        if !ctx.owner_process_names.is_empty() {
            all_evidence.extend(self.check_owner_processes(ctx.owner_process_names, &node.name));
        }
        if let Some(ws_dir) = ctx.parent_workspace_dir {
            all_evidence.extend(self.check_parent_workspace_lock(ws_dir));
        }
        let node_context_blocked = all_evidence.iter().any(|e| e.is_hard_blocker);

        if node.member_paths.is_empty() {
            let target = Path::new(&node.path);
            let retain_globs = decode_retain_entry_globs(node);
            let scoped_retain =
                node.retain_keep_n.is_some() && !is_match_all_entry_globs(&retain_globs);
            if scoped_retain {
                // 带子项白名单过滤的 RetainLatestN（如 %TEMP% + flutter_tools*）：
                // 候选子项已在 plan_retain_latest_n_with_globs 内逐项检查锁与句柄；
                // 此处仅对共享父目录检查保护哨兵与白名单，绝不因无关子项误锁整个父目录。
                if let Some(marker) = find_keep_marker(target) {
                    all_evidence.push(LockEvidence {
                        kind: LockKind::KeepMarker,
                        is_hard_blocker: true,
                        summary: "含 .diskwardenkeep 永久保护标记".into(),
                        detail: format!(
                            "检测到保护标记文件 {}，禁止自动或批量删除。",
                            marker.display()
                        ),
                        pid: None,
                        parent_pid: None,
                        process_name: None,
                        command_line: None,
                        is_orphan_reapable: false,
                        container_name: None,
                        container_running: false,
                        ref_file: Some(marker.to_string_lossy().into_owned()),
                        ref_line: None,
                        ref_snippet: None,
                    });
                }
                if let Some(reason) = self.whitelist.match_target(target) {
                    all_evidence.push(LockEvidence {
                        kind: LockKind::ProtectedWhitelist,
                        is_hard_blocker: true,
                        summary: "命中孤本/白名单永久保护".into(),
                        detail: reason,
                        pid: None,
                        parent_pid: None,
                        process_name: None,
                        command_line: None,
                        is_orphan_reapable: false,
                        container_name: None,
                        container_running: false,
                        ref_file: None,
                        ref_line: None,
                        ref_snippet: None,
                    });
                }
            } else {
                let (ev, keep, lo) = self.inspect_path_strict(
                    target,
                    ctx.check_git_worktree,
                    run_rm,
                    probe_handles,
                );
                all_evidence.extend(ev);
                all_keep.extend(keep);
                lease_override = lo;
                if strict_l0
                    && !ctx.hint_process_names.is_empty()
                    && !all_evidence.iter().any(|e| e.is_hard_blocker)
                {
                    all_evidence.extend(self.check_hint_process_lifetime_lock(
                        ctx.hint_process_names,
                        target,
                        node.deep_latest_mtime,
                        now,
                    ));
                }
            }
        } else {
            // 批次聚合节点（如 %TEMP%\flutter_tools.*、下载残片等）：逐个严格校验每个成员，自动剥离运行中引用项并重算可回收体积
            let orig_count = node.member_paths.len();
            let mut unlocked_members = Vec::new();
            let mut locked_count = 0usize;
            let mut member_evidence = Vec::new();
            let hint_procs_active = strict_l0
                && !ctx.hint_process_names.is_empty()
                && !self
                    .processes
                    .find_running_by_names_str(ctx.hint_process_names)
                    .is_empty();

            for mp in &node.member_paths {
                let mp_path = Path::new(mp);
                let (mut ev, keep, _) =
                    self.inspect_path_strict(mp_path, false, run_rm, probe_handles);
                if hint_procs_active && !ev.iter().any(|e| e.is_hard_blocker) {
                    ev.extend(self.check_hint_process_lifetime_lock(
                        ctx.hint_process_names,
                        mp_path,
                        0.0,
                        now,
                    ));
                }
                if ev.iter().any(|e| e.is_hard_blocker) {
                    locked_count += 1;
                    member_evidence.extend(ev);
                } else {
                    unlocked_members.push(mp.clone());
                }
                all_keep.extend(keep);
            }

            if node_context_blocked || (locked_count > 0 && unlocked_members.is_empty()) {
                // 节点级宿主锁或全部成员均被锁定 -> 整体标为阻断
                all_evidence.extend(member_evidence);
            } else if locked_count > 0 {
                // 部分成员被锁定 -> 仅保留无锁成员，重算体积与数量，并将已跳过项的锁证据保留为非阻断提示
                let mut new_log = 0u64;
                let mut new_disk = 0u64;
                let mut new_waste = 0u64;
                let mut new_files = 0u64;
                let mut new_latest = 0.0f64;
                for mp in &unlocked_members {
                    let agg = scan_tree_aggregate(Path::new(mp));
                    new_log += agg.logical_bytes;
                    new_disk += agg.disk_bytes;
                    new_waste += agg.cluster_waste_bytes;
                    new_files += agg.file_count;
                    if agg.deep_latest_mtime > new_latest {
                        new_latest = agg.deep_latest_mtime;
                    }
                }
                node.logical_bytes = new_log;
                node.disk_bytes = new_disk;
                node.reclaimable_bytes = new_disk;
                node.cluster_waste_bytes = new_waste;
                node.file_count = new_files;
                if new_latest > 0.0 {
                    node.deep_latest_mtime = new_latest;
                }
                let old_tag = format!("({orig_count} 项)");
                let new_tag = format!("({} 项)", unlocked_members.len());
                if node.name.contains(&old_tag) {
                    node.name = node.name.replace(&old_tag, &new_tag);
                }
                node.warnings.push(format!(
                    "批次中 {locked_count} 项正被运行中进程/句柄引用已自动排除，仅保留其余 {} 项无锁可清理条目",
                    unlocked_members.len()
                ));
                node.member_paths = unlocked_members;
                for ev in &mut member_evidence {
                    ev.is_hard_blocker = false;
                }
                all_evidence.extend(member_evidence);
            }
        }

        crate::foundation::executor::lease_policy::remember(node);
        for k in all_keep {
            if !node.keep_file_globs.contains(&k) {
                node.keep_file_globs.push(k);
            }
        }
        for ev in all_evidence {
            if !node
                .lock_evidence
                .iter()
                .any(|x| x.summary == ev.summary && x.ref_file == ev.ref_file)
            {
                node.lock_evidence.push(ev);
            }
        }

        if node.has_hard_blocker() {
            node.effective_tier = RestoreCostTier::L3;
            if matches!(
                node.recommended_action,
                GovernanceAction::FastPurge
                    | GovernanceAction::SameVolumeTrash
                    | GovernanceAction::RetainLatestN
                    | GovernanceAction::SafeQuarantine
                    | GovernanceAction::GitWorktreePrune
                    | GovernanceAction::CursorKvPruneRebuild
                    | GovernanceAction::NtfsLzxCompress
            ) {
                node.recommended_action = GovernanceAction::ManualOnly;
                node.reclaimable_bytes = 0;
            }
        } else if let Some(lt) = lease_override {
            node.effective_tier = lt;
            if node.recommended_action == GovernanceAction::ManualOnly {
                node.recommended_action = GovernanceAction::SameVolumeTrash;
            }
        } else {
            node.effective_tier = node.initial_tier;
        }
    }

    /// 提取节点元数据中的宿主进程/关联进程/所属工程上下文，执行节点级实时运行引用校验（供预检、守护与执行器共用）
    pub fn inspect_node_context_blockers(&self, node: &GovernanceNode) -> Vec<LockEvidence> {
        let mut out = Vec::new();
        if let Some(raw_owners) = node.metadata.get(META_OWNER_PROCESSES) {
            let owners: Vec<&str> = raw_owners
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !owners.is_empty() {
                out.extend(self.check_owner_processes(&owners, &node.name));
            }
        }
        let ws_opt = node
            .metadata
            .get(META_PARENT_WORKSPACE)
            .or_else(|| {
                if node.provider_id == "git_worktree" {
                    node.metadata.get("main_repo")
                } else {
                    None
                }
            })
            .map(PathBuf::from);
        if let Some(ws_dir) = ws_opt {
            if ws_dir.exists() {
                out.extend(self.check_parent_workspace_lock(&ws_dir));
            }
        }
        out
    }

    /// 对批次聚合节点中的单个成员路径执行实时严格校验（命令行/CWD/EXE + hsperfdata + RestartManager + 内核句柄探测 + lock_hints 存活期）
    pub fn inspect_member_live(&self, member_path: &Path, node: &GovernanceNode) -> Vec<LockEvidence> {
        let (mut ev, _, _) = self.inspect_path_strict(member_path, false, true, true);
        let strict_l0 = node.initial_tier == RestoreCostTier::L0
            || node.effective_tier == RestoreCostTier::L0;
        if strict_l0 && !ev.iter().any(|e| e.is_hard_blocker) {
            let hints = parse_hint_processes(node);
            if !hints.is_empty() {
                ev.extend(self.check_hint_process_lifetime_lock(
                    &hints,
                    member_path,
                    0.0,
                    now_unix_secs(),
                ));
            }
        }
        ev
    }

    /// 对任意治理节点执行实时全量风控复检（供 GUI 预检弹窗与执行器复用，覆盖单路径与 member_paths 批次节点）
    pub fn inspect_node_live(&self, node: &GovernanceNode) -> Vec<LockEvidence> {
        let mut locks = self.inspect_node_context_blockers(node);
        let strict_l0 = node.initial_tier == RestoreCostTier::L0
            || node.effective_tier == RestoreCostTier::L0;
        let hints = parse_hint_processes(node);
        let now = now_unix_secs();

        if node.member_paths.is_empty() {
            let target = Path::new(&node.path);
            let retain_globs = decode_retain_entry_globs(node);
            let scoped_retain =
                node.retain_keep_n.is_some() && !is_match_all_entry_globs(&retain_globs);
            if target.exists() {
                if scoped_retain {
                    if let Some(marker) = find_keep_marker(target) {
                        locks.push(LockEvidence {
                            kind: LockKind::KeepMarker,
                            is_hard_blocker: true,
                            summary: "含 .diskwardenkeep 永久保护标记".into(),
                            detail: format!(
                                "检测到保护标记文件 {}，禁止自动或批量删除。",
                                marker.display()
                            ),
                            pid: None,
                            parent_pid: None,
                            process_name: None,
                            command_line: None,
                            is_orphan_reapable: false,
                            container_name: None,
                            container_running: false,
                            ref_file: Some(marker.to_string_lossy().into_owned()),
                            ref_line: None,
                            ref_snippet: None,
                        });
                    }
                    if let Some(reason) = self.whitelist.match_target(target) {
                        locks.push(LockEvidence {
                            kind: LockKind::ProtectedWhitelist,
                            is_hard_blocker: true,
                            summary: "命中孤本/白名单永久保护".into(),
                            detail: reason,
                            pid: None,
                            parent_pid: None,
                            process_name: None,
                            command_line: None,
                            is_orphan_reapable: false,
                            container_name: None,
                            container_running: false,
                            ref_file: None,
                            ref_line: None,
                            ref_snippet: None,
                        });
                    }
                } else {
                    let (ev, _, _) = self.inspect_path_strict(
                        target,
                        node.provider_id == "git_worktree",
                        true,
                        true,
                    );
                    for e in ev {
                        if !locks.iter().any(|x| x.summary == e.summary && x.ref_file == e.ref_file) {
                            locks.push(e);
                        }
                    }
                    if strict_l0 && !hints.is_empty() && !locks.iter().any(|e| e.is_hard_blocker) {
                        locks.extend(self.check_hint_process_lifetime_lock(
                            &hints,
                            target,
                            node.deep_latest_mtime,
                            now,
                        ));
                    }
                }
            }
        } else {
            let mut locked_members = 0usize;
            let mut total_existing = 0usize;
            let mut member_locks = Vec::new();
            for mp in &node.member_paths {
                let p = Path::new(mp);
                if !p.exists() {
                    continue;
                }
                total_existing += 1;
                let ev = self.inspect_member_live(p, node);
                if ev.iter().any(|e| e.is_hard_blocker) {
                    locked_members += 1;
                    member_locks.extend(ev);
                }
            }
            if locked_members > 0 {
                let all_locked = total_existing > 0 && locked_members >= total_existing;
                for mut e in member_locks {
                    // 若批次中全部现存成员均被锁，保留为硬阻断；若仅部分被锁，执行期会逐项跳过被锁成员，预检中以告警提示
                    if !all_locked {
                        e.is_hard_blocker = false;
                    }
                    if !locks.iter().any(|x| x.summary == e.summary && x.ref_file == e.ref_file) {
                        locks.push(e);
                    }
                }
            }
        }
        locks
    }

    /// 应用内守护自动执行 L0 前的终极实时复核：
    /// - 重新检测宿主进程、所属工程活跃进程、命令行/CWD/EXE、RestartManager 与内核句柄占用；
    /// - 复核 `min_age_hours` 冷却期（防止扫描后刚发生新写入的缓存被误清）；
    /// - 对批次节点自动剔除新出现锁定的成员；返回 `true` 仅当节点仍严格满足无运行引用 L0 条件。
    pub fn recheck_l0_node_for_guardian(&self, node: &mut GovernanceNode) -> bool {
        if node.effective_tier != RestoreCostTier::L0 || node.has_hard_blocker() {
            return false;
        }
        let ctx_blockers = self.inspect_node_context_blockers(node);
        if ctx_blockers.iter().any(|e| e.is_hard_blocker) {
            node.lock_evidence.extend(ctx_blockers);
            node.effective_tier = RestoreCostTier::L3;
            return false;
        }

        let now = now_unix_secs();
        let min_age_secs = (node.min_age_hours as f64) * 3600.0;
        let hints = parse_hint_processes(node);

        if node.member_paths.is_empty() {
            let target = Path::new(&node.path);
            if node.recommended_action != GovernanceAction::GitWorktreePrune {
                if !target.exists() {
                    return false;
                }
                if node.recommended_action == GovernanceAction::RetainLatestN {
                    if find_keep_marker(target).is_some() || self.whitelist.match_target(target).is_some() {
                        node.effective_tier = RestoreCostTier::L3;
                        return false;
                    }
                    let keep_n = node.retain_keep_n.unwrap_or(1);
                    let retain_globs = decode_retain_entry_globs(node);
                    let plan = plan_retain_latest_n_with_globs(
                        target,
                        keep_n,
                        node.retain_hash_dirs_only,
                        &retain_globs,
                        &node.keep_file_globs,
                        node.min_age_hours,
                        Some(self),
                        true,
                        &hints,
                    );
                    if plan.evictable.is_empty() {
                        return false;
                    }
                    return true;
                }
                let (ev, _, _) = self.inspect_path_strict(target, false, true, true);
                if ev.iter().any(|e| e.is_hard_blocker) {
                    node.lock_evidence.extend(ev);
                    node.effective_tier = RestoreCostTier::L3;
                    return false;
                }
                // 对非 RetainLatestN 节点实时复核最新修改时间，防止扫描后刚写入的活动目录被直删
                if min_age_secs > 0.0 {
                    let live_mtime = if target.is_dir() {
                        scan_tree_aggregate(target).deep_latest_mtime
                    } else {
                        shallow_mtime(target)
                    };
                    if live_mtime > 0.0 && (now - live_mtime).max(0.0) < min_age_secs {
                        return false;
                    }
                    if !hints.is_empty() {
                        let hint_ev = self.check_hint_process_lifetime_lock(
                            &hints,
                            target,
                            live_mtime,
                            now,
                        );
                        if hint_ev.iter().any(|e| e.is_hard_blocker) {
                            node.lock_evidence.extend(hint_ev);
                            node.effective_tier = RestoreCostTier::L3;
                            return false;
                        }
                    }
                }
            }
            true
        } else {
            let mut safe_members = Vec::new();
            for mp in &node.member_paths {
                let p = Path::new(mp);
                if !p.exists() {
                    continue;
                }
                let ev = self.inspect_member_live(p, node);
                if ev.iter().any(|e| e.is_hard_blocker) {
                    continue;
                }
                if min_age_secs > 0.0 {
                    let live_mtime = if p.is_dir() {
                        scan_tree_aggregate(p).deep_latest_mtime
                    } else {
                        shallow_mtime(p)
                    };
                    if live_mtime > 0.0 && (now - live_mtime).max(0.0) < min_age_secs {
                        continue;
                    }
                }
                safe_members.push(mp.clone());
            }
            if safe_members.is_empty() {
                node.effective_tier = RestoreCostTier::L3;
                return false;
            }
            node.member_paths = safe_members;
            true
        }
    }
}

pub fn parse_hint_processes(node: &GovernanceNode) -> Vec<String> {
    node.metadata
        .get(META_HINT_PROCESSES)
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}
