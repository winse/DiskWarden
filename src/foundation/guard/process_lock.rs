use crate::foundation::platform_fs::{
    is_path_same_or_descendant, is_reparse_point, normalize_path_key,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[derive(Debug, Clone)]
pub struct ProcessRecord {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub exe: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
    pub cmd_args: Vec<String>,
    pub command_line: String,
    pub start_time: u64,
    /// 从命令行参数与 CWD 中抽取的规范化路径列表
    pub referenced_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct ProcessSnapshot {
    pub processes: HashMap<u32, ProcessRecord>,
    pub self_pid: u32,
    pub self_ancestors: HashSet<u32>,
}

impl ProcessSnapshot {
    pub fn capture() -> Self {
        let mut sys = System::new();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::new()
                .with_cmd(UpdateKind::Always)
                .with_cwd(UpdateKind::Always)
                .with_exe(UpdateKind::Always),
        );

        let mut processes = HashMap::new();
        for (pid, proc_info) in sys.processes() {
            let pid_u32 = pid.as_u32();
            let parent_pid = proc_info.parent().map(Pid::as_u32);
            let name = proc_info.name().to_string_lossy().into_owned();
            let exe = proc_info.exe().map(Path::to_path_buf);
            let cwd = proc_info.cwd().map(Path::to_path_buf);
            let cmd_args: Vec<String> = proc_info
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect();
            let command_line = cmd_args.join(" ");

            let mut referenced_paths = Vec::new();
            if let Some(c) = &cwd {
                referenced_paths.push(c.clone());
            }
            for arg in &cmd_args {
                for extracted in extract_paths_from_arg(arg) {
                    referenced_paths.push(extracted);
                }
            }

            processes.insert(
                pid_u32,
                ProcessRecord {
                    pid: pid_u32,
                    parent_pid,
                    name,
                    exe,
                    cwd,
                    cmd_args,
                    command_line,
                    start_time: proc_info.start_time(),
                    referenced_paths,
                },
            );
        }

        let self_pid = std::process::id();
        let mut self_ancestors = HashSet::new();
        self_ancestors.insert(self_pid);
        let mut cur = self_pid;
        for _ in 0..16 {
            if let Some(parent) = processes.get(&cur).and_then(|p| p.parent_pid) {
                if !self_ancestors.insert(parent) {
                    break;
                }
                cur = parent;
            } else {
                break;
            }
        }

        Self {
            processes,
            self_pid,
            self_ancestors,
        }
    }

    /// 供测试注入模拟进程快照
    pub fn from_records(records: Vec<ProcessRecord>) -> Self {
        let mut processes = HashMap::new();
        for r in records {
            processes.insert(r.pid, r);
        }
        Self {
            processes,
            self_pid: std::process::id(),
            self_ancestors: HashSet::from([std::process::id()]),
        }
    }

    /// 精确路径级进程锁定检查：仅当进程的 CWD 或命令行引用的路径落在 target 子树下，
    /// 或 target 位于该进程活跃路径的祖先链上时才视为命中（不误伤同盘兄弟目录）。
    pub fn find_cmdline_locks(&self, target: &Path) -> Vec<&ProcessRecord> {
        let target_key = normalize_path_key(target);
        if target_key.len() <= 3 {
            // 裸盘符不直接按字符串前缀全盘锁死
            return Vec::new();
        }
        let mut matched = Vec::new();
        for rec in self.processes.values() {
            if rec.pid == self.self_pid {
                continue;
            }
            let hit = rec.referenced_paths.iter().any(|rp| {
                // 进程在 target 内部工作（rp 是 target 或其子路径）
                is_path_same_or_descendant(rp, target)
            });
            if hit {
                matched.push(rec);
            }
        }
        matched.sort_by_key(|r| r.pid);
        matched
    }
}

/// 从命令行参数中提取可能的绝对路径（兼容 --flag=C:\foo\bar、-Ddir=H:/run/x、"D:\path" 等）
pub fn extract_paths_from_arg(arg: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let trimmed = arg.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        return out;
    }
    // 尝试整段和 `=` 右侧
    let mut candidates = vec![trimmed];
    if let Some((_, rhs)) = trimmed.split_once('=') {
        let rhs_clean = rhs.trim().trim_matches('"').trim_matches('\'');
        if !rhs_clean.is_empty() {
            candidates.push(rhs_clean);
        }
    }
    for cand in candidates {
        if looks_like_abs_path(cand) {
            out.push(PathBuf::from(cand));
        }
    }
    out
}

fn looks_like_abs_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    #[cfg(not(windows))]
    {
        if s.starts_with('/') && s.len() > 2 {
            return true;
        }
    }
    false
}

/// Win32 Restart Manager 句柄探测结果
#[derive(Debug, Clone)]
pub struct HandleLockInfo {
    pub pid: u32,
    pub app_name: String,
    pub locked_file: PathBuf,
}

/// 使用 Windows 原生 Rstrtmgr.dll 查询占用目标文件（或目录内采样文件）句柄的具体进程 PID
#[cfg(windows)]
pub fn query_restart_manager_locks(target: &Path, max_sample_files: usize) -> Vec<HandleLockInfo> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::RestartManager::{
        RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
        RM_PROCESS_INFO,
    };

    if !target.exists() || is_reparse_point(target) {
        return Vec::new();
    }

    let files = collect_probe_files(target, max_sample_files);
    if files.is_empty() {
        return Vec::new();
    }

    let mut session: u32 = 0;
    let mut key_buf = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
    let rc = unsafe { RmStartSession(&mut session, 0, key_buf.as_mut_ptr()) };
    if rc != ERROR_SUCCESS {
        return Vec::new();
    }

    let wide_paths: Vec<Vec<u16>> = files
        .iter()
        .map(|p| {
            p.as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        })
        .collect();
    let ptrs: Vec<*const u16> = wide_paths.iter().map(|w| w.as_ptr()).collect();

    let reg_rc = unsafe {
        RmRegisterResources(
            session,
            ptrs.len() as u32,
            ptrs.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        )
    };

    let mut out = Vec::new();
    if reg_rc == ERROR_SUCCESS {
        let mut needed: u32 = 0;
        let mut count: u32 = 0;
        let mut reasons: u32 = 0;
        let rc1 = unsafe {
            RmGetList(
                session,
                &mut needed,
                &mut count,
                std::ptr::null_mut(),
                &mut reasons,
            )
        };
        if (rc1 == ERROR_MORE_DATA || rc1 == ERROR_SUCCESS) && needed > 0 {
            let cap = (needed as usize).min(256);
            let mut infos: Vec<RM_PROCESS_INFO> = vec![unsafe { std::mem::zeroed() }; cap];
            count = cap as u32;
            let rc2 = unsafe {
                RmGetList(
                    session,
                    &mut needed,
                    &mut count,
                    infos.as_mut_ptr(),
                    &mut reasons,
                )
            };
            if rc2 == ERROR_SUCCESS {
                let mut seen = HashSet::new();
                for info in infos.into_iter().take(count as usize) {
                    let pid = info.Process.dwProcessId;
                    if pid == std::process::id() || !seen.insert(pid) {
                        continue;
                    }
                    let end = info
                        .strAppName
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(info.strAppName.len());
                    let app_name = String::from_utf16_lossy(&info.strAppName[..end]);
                    out.push(HandleLockInfo {
                        pid,
                        app_name,
                        locked_file: files[0].clone(),
                    });
                }
            }
        }
    }

    unsafe {
        RmEndSession(session);
    }
    out
}

#[cfg(not(windows))]
pub fn query_restart_manager_locks(_target: &Path, _max_sample_files: usize) -> Vec<HandleLockInfo> {
    Vec::new()
}

/// 收集目录内用于 Restart Manager 句柄探测的采样文件（优先常见被锁文件：.db/.sqlite/.lock/.jar/.dill/.log/.exe）
fn collect_probe_files(target: &Path, max_files: usize) -> Vec<PathBuf> {
    if target.is_file() {
        return vec![target.to_path_buf()];
    }
    let mut priority = Vec::new();
    let mut regular = Vec::new();
    let mut stack = vec![(target.to_path_buf(), 0usize)];
    let mut visited = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        if depth > 4 || visited > 600 || priority.len() >= max_files {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            visited += 1;
            let p = entry.path();
            if is_reparse_point(&p) {
                continue;
            }
            if p.is_dir() {
                if depth < 4 {
                    stack.push((p, depth + 1));
                }
            } else {
                let low = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if low.ends_with(".lock")
                    || low.ends_with(".lck")
                    || low.ends_with(".jar")
                    || low.ends_with(".dill")
                    || low.ends_with(".sqlite")
                    || low.ends_with(".db")
                    || low.ends_with(".vscdb")
                    || low.ends_with(".log")
                    || low.ends_with(".exe")
                    || low.ends_with(".dll")
                    || low.ends_with(".vhdx")
                {
                    priority.push(p);
                } else if regular.len() < max_files {
                    regular.push(p);
                }
            }
            if priority.len() >= max_files {
                break;
            }
        }
    }

    priority.extend(regular);
    priority.truncate(max_files.max(1));
    priority
}
