pub mod docker_mount;
pub mod git_guard;
pub mod orphan_reaper;
pub mod process_lock;
pub mod ref_and_lease;

use crate::foundation::guard::docker_mount::DockerMountSnapshot;
use crate::foundation::guard::git_guard::inspect_git_worktree_health;
use crate::foundation::guard::orphan_reaper::is_zombie_orphan_process;
use crate::foundation::guard::process_lock::{query_restart_manager_locks, ProcessSnapshot};
use crate::foundation::guard::ref_and_lease::{
    find_keep_marker, inspect_sandbox_lease, CrossRefIndex, LeaseStatus, WhitelistGuard,
};
use crate::foundation::types::{
    GovernanceAction, GovernanceNode, LockEvidence, LockKind, RestoreCostTier, RulesConfig,
};
use std::collections::HashSet;
use std::path::Path;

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

        // 5. Win32 Restart Manager 句柄级锁定探测
        if self.enable_restart_manager || run_rm_handles {
            for hlock in query_restart_manager_locks(target, 24) {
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
                            "Windows RestartManager 检测到占用文件: {}",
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

    /// 对一个治理节点应用风控校验，动态升降级 `effective_tier`（任何硬性阻断均强制升为 L3）
    pub fn evaluate_node(&self, node: &mut GovernanceNode, check_git: bool, run_rm: bool) {
        let mut all_evidence = Vec::new();
        let mut all_keep = Vec::new();
        let mut lease_override = None;

        if node.member_paths.is_empty() {
            let (ev, keep, lo) = self.inspect_path(Path::new(&node.path), check_git, run_rm);
            all_evidence.extend(ev);
            all_keep.extend(keep);
            lease_override = lo;
        } else {
            // 批次聚合节点（如 %TEMP%\flutter_tools.*）：逐个过滤出未被锁的成员，并汇总被锁成员证据
            let mut unlocked_members = Vec::new();
            let mut locked_count = 0usize;
            for mp in &node.member_paths {
                let (ev, keep, _) = self.inspect_path(Path::new(mp), false, run_rm);
                if ev.iter().any(|e| e.is_hard_blocker) {
                    locked_count += 1;
                    all_evidence.extend(ev);
                } else {
                    unlocked_members.push(mp.clone());
                }
                all_keep.extend(keep);
            }
            if locked_count > 0 && unlocked_members.is_empty() {
                // 全部成员均被锁定 -> 整体标为阻断
            } else if locked_count > 0 {
                // 部分成员被锁定 -> 保留未锁成员供安全清理，并将锁证据降级为提示（不阻断未锁成员，但保留孤儿进程提示）
                node.warnings.push(format!(
                    "批次中 {locked_count} 项正被进程占用已自动跳过，其余 {} 项可安全清理",
                    unlocked_members.len()
                ));
                node.member_paths = unlocked_members;
                for ev in &mut all_evidence {
                    ev.is_hard_blocker = false;
                }
            }
        }

        for k in all_keep {
            if !node.keep_file_globs.contains(&k) {
                node.keep_file_globs.push(k);
            }
        }
        node.lock_evidence.extend(all_evidence);

        if node.has_hard_blocker() {
            node.effective_tier = RestoreCostTier::L3;
            if matches!(
                node.recommended_action,
                GovernanceAction::FastPurge
                    | GovernanceAction::SameVolumeTrash
                    | GovernanceAction::RetainLatestN
                    | GovernanceAction::SafeQuarantine
            ) {
                node.recommended_action = GovernanceAction::ManualOnly;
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
}
