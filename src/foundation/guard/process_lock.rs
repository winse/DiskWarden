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
            if let Some(e) = &exe {
                referenced_paths.push(e.clone());
            }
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

    /// 精确路径级进程锁定检查：仅当进程的 CWD、可执行文件路径或命令行引用的路径落在 target 子树下时才视为命中（不误伤同盘兄弟目录）。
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
            let hit = rec
                .referenced_paths
                .iter()
                .chain(rec.cwd.iter())
                .chain(rec.exe.iter())
                .any(|rp| is_path_same_or_descendant(rp, target))
                || rec.cmd_args.iter().any(|arg| {
                    extract_paths_from_arg(arg)
                        .iter()
                        .any(|rp| is_path_same_or_descendant(rp, target))
                });
            if hit {
                matched.push(rec);
            }
        }
        matched.sort_by_key(|r| r.pid);
        matched
    }

    /// 按进程名查找当前正在运行的宿主/关联进程（忽略大小写及可选 `.exe` 后缀，自动排除当前进程自身）
    pub fn find_running_by_names(&self, names: &[&str]) -> Vec<&ProcessRecord> {
        let wanted: HashSet<String> = names
            .iter()
            .map(|n| normalize_process_name(n))
            .filter(|n| !n.is_empty())
            .collect();
        if wanted.is_empty() {
            return Vec::new();
        }
        let mut matched = Vec::new();
        for rec in self.processes.values() {
            if rec.pid == self.self_pid {
                continue;
            }
            let pnorm = normalize_process_name(&rec.name);
            if wanted.contains(&pnorm) {
                matched.push(rec);
            }
        }
        matched.sort_by_key(|r| r.pid);
        matched
    }

    pub fn find_running_by_names_str(&self, names: &[String]) -> Vec<&ProcessRecord> {
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        self.find_running_by_names(&refs)
    }

    /// 专项识别 `%TEMP%\hsperfdata_<user>\<PID>` 中仍对应活跃运行 JVM 的性能映射文件
    pub fn find_hsperfdata_live_jvm_locks(&self, target: &Path) -> Vec<&ProcessRecord> {
        let Some(fname) = target.file_name().and_then(|n| n.to_str()) else {
            return Vec::new();
        };
        let fname_low = fname.to_ascii_lowercase();
        let mut candidate_pids = HashSet::new();

        if target.is_dir() && fname_low.starts_with("hsperfdata_") {
            if let Ok(rd) = fs::read_dir(target) {
                for entry in rd.flatten().take(128) {
                    if let Ok(pid) = entry.file_name().to_string_lossy().trim().parse::<u32>() {
                        candidate_pids.insert(pid);
                    }
                }
            }
        } else if target.is_file() {
            let parent_is_hsperf = target
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .map(|n| n.to_ascii_lowercase().starts_with("hsperfdata_"))
                .unwrap_or(false);
            if parent_is_hsperf {
                if let Ok(pid) = fname.trim().parse::<u32>() {
                    candidate_pids.insert(pid);
                }
            }
        }

        if candidate_pids.is_empty() {
            return Vec::new();
        }
        let mut matched: Vec<&ProcessRecord> = candidate_pids
            .into_iter()
            .filter(|pid| *pid != self.self_pid)
            .filter_map(|pid| self.processes.get(&pid))
            .collect();
        matched.sort_by_key(|r| r.pid);
        matched
    }
}

fn normalize_process_name(raw: &str) -> String {
    let low = raw.trim().to_ascii_lowercase();
    low.strip_suffix(".exe").unwrap_or(&low).to_string()
}

/// 从命令行参数中提取可能的绝对路径（兼容 --flag=C:\foo\bar、-javaagent:C:\a.jar=opt、@C:\rsp.txt、
/// `;` 分隔 CLASSPATH、`file:///C:/...` URI 以及 shell 命令内嵌引号路径）
pub fn extract_paths_from_arg(arg: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push_path = |raw: &str| {
        let cleaned = raw
            .trim()
            .trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';'))
            .trim();
        if cleaned.is_empty() {
            return;
        }
        if let Some(uri_path) = decode_file_uri_arg(cleaned) {
            let key = normalize_path_key(&uri_path);
            if key.len() > 3 && seen.insert(key) {
                out.push(uri_path);
            }
            return;
        }
        if looks_like_abs_path(cleaned) {
            let pb = PathBuf::from(cleaned);
            let key = normalize_path_key(&pb);
            if key.len() > 3 && seen.insert(key) {
                out.push(pb);
            }
        }
    };

    let mut pieces: Vec<&str> = Vec::new();
    let trimmed = arg.trim();
    if trimmed.is_empty() {
        return out;
    }
    pieces.push(trimmed);

    // 提取内嵌在 shell 脚本参数里的单/双引号片段（如 pwsh -Command "cd 'H:\run\exp'"）
    for quote in ['"', '\''] {
        let mut rest = trimmed;
        while let Some(start) = rest.find(quote) {
            let after_start = &rest[start + 1..];
            if let Some(end) = after_start.find(quote) {
                let inner = &after_start[..end];
                if !inner.is_empty() {
                    pieces.push(inner);
                }
                rest = &after_start[end + 1..];
            } else {
                break;
            }
        }
    }

    for piece in pieces {
        for seg in piece.split(';') {
            let s = seg.trim().trim_matches('"').trim_matches('\'');
            if s.is_empty() {
                continue;
            }
            push_path(s);

            // 处理 --flag=C:\... 或 -Dkey=C:\...
            if let Some((_, rhs)) = s.split_once('=') {
                let rhs_clean = rhs.trim().trim_matches('"').trim_matches('\'');
                push_path(rhs_clean);
            }

            // 处理响应文件 @C:\...、编译器 -IC:\... / -LC:\...
            for pfx in ["@", "-I", "-L", "/I", "/L"] {
                if let Some(rest) = s.strip_prefix(pfx) {
                    push_path(rest);
                }
            }

            // 处理 JVM/MSBuild 冒号前缀参数（如 -javaagent:C:\Temp\mockitoboot.jar=opt、/OUT:C:\...）
            if (s.starts_with('-') || s.starts_with('/')) && s.contains(':') {
                if let Some((_, rhs)) = s.split_once(':') {
                    let rhs_clean = rhs.trim().trim_matches('"').trim_matches('\'');
                    push_path(rhs_clean);
                    if let Some((before_eq, _)) = rhs_clean.split_once('=') {
                        push_path(before_eq);
                    }
                }
            }

            // 兼容命令行内按空白分隔的多段参数（如 `cmd /c cd /d D:\proj && ...`）
            if s.contains(' ') {
                for tok in s.split_whitespace() {
                    let t = tok.trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')' | ',' | ';'));
                    if t.is_empty() {
                        continue;
                    }
                    push_path(t);
                    if let Some((_, rhs)) = t.split_once('=') {
                        push_path(rhs);
                    }
                    if let Some(rest) = t.strip_prefix('@') {
                        push_path(rest);
                    }
                    if (t.starts_with('-') || t.starts_with('/')) && t.contains(':') {
                        if let Some((_, rhs)) = t.split_once(':') {
                            push_path(rhs);
                            if let Some((before_eq, _)) = rhs.split_once('=') {
                                push_path(before_eq);
                            }
                        }
                    }
                }
            }
        }
    }

    out
}

fn decode_file_uri_arg(raw: &str) -> Option<PathBuf> {
    let low = raw.to_ascii_lowercase();
    let rest = if low.starts_with("file:///") {
        &raw[8..]
    } else if low.starts_with("file://") {
        &raw[7..]
    } else {
        return None;
    };
    let decoded = percent_decode_simple(rest);
    if looks_like_abs_path(&decoded) {
        Some(PathBuf::from(if cfg!(windows) {
            decoded.replace('/', "\\")
        } else {
            decoded
        }))
    } else {
        None
    }
}

fn percent_decode_simple(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = (bytes[i + 1] as char).to_digit(16);
            let h2 = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                out.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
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
                        locked_file: if files.len() == 1 {
                            files[0].clone()
                        } else {
                            target.to_path_buf()
                        },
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

/// Win32 内核共享模式句柄探测命中结果（无破坏只读探测，捕获只读/mmap/提权进程与目录 CWD 占用）
#[derive(Debug, Clone)]
pub struct ActiveHandleProbe {
    pub locked_path: PathBuf,
    pub is_dir_handle: bool,
    pub win32_error: u32,
}

/// 使用 Windows 原生共享模式冲突探测判断目标文件或目录当前是否正被任意运行中进程引用：
/// 1. 对目录（及浅层子目录）以 `DELETE` + 全共享 (`READ|WRITE|DELETE`) 探测：仅检测 CWD 等无 `FILE_SHARE_DELETE` 的目录句柄，不修改/不删除且绝不阻塞他人；
/// 2. 对目标文件或目录内高优先级/最新修改采样文件以 `FILE_READ_DATA` + `dwShareMode=0` 探测：只要任意运行进程（含只读、内存映射、提权进程）持有句柄即立即返回 `ERROR_SHARING_VIOLATION` / `ERROR_LOCK_VIOLATION`。
#[cfg(windows)]
pub fn probe_active_handle_lock(
    target: &Path,
    max_sample_files: usize,
) -> Option<ActiveHandleProbe> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION};
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    };

    if !target.exists() || is_reparse_point(target) {
        return None;
    }

    if target.is_dir() {
        let dirs = collect_probe_dirs(target, 24);
        for d in dirs {
            match fs::OpenOptions::new()
                .access_mode(DELETE)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&d)
            {
                Ok(_handle) => {}
                Err(e) => {
                    if let Some(code) = e.raw_os_error() {
                        let err = code as u32;
                        if err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION {
                            return Some(ActiveHandleProbe {
                                locked_path: d,
                                is_dir_handle: true,
                                win32_error: err,
                            });
                        }
                    }
                }
            }
        }
    }

    let files = collect_probe_files(target, max_sample_files);
    for f in files {
        match fs::OpenOptions::new()
            .access_mode(FILE_READ_DATA)
            .share_mode(0)
            .open(&f)
        {
            Ok(_handle) => {}
            Err(e) => {
                if let Some(code) = e.raw_os_error() {
                    let err = code as u32;
                    if err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION {
                        return Some(ActiveHandleProbe {
                            locked_path: f,
                            is_dir_handle: false,
                            win32_error: err,
                        });
                    }
                }
            }
        }
    }

    None
}

#[cfg(not(windows))]
pub fn probe_active_handle_lock(
    _target: &Path,
    _max_sample_files: usize,
) -> Option<ActiveHandleProbe> {
    None
}

fn collect_probe_dirs(target: &Path, max_dirs: usize) -> Vec<PathBuf> {
    let mut out = vec![target.to_path_buf()];
    let mut stack = vec![(target.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth >= 2 || out.len() >= max_dirs {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if out.len() >= max_dirs {
                break;
            }
            let p = entry.path();
            if p.is_dir() && !is_reparse_point(&p) {
                out.push(p.clone());
                if depth + 1 < 2 {
                    stack.push((p, depth + 1));
                }
            }
        }
    }
    out
}

fn is_priority_lock_filename(low: &str) -> bool {
    low == "lock"
        || low == "lockfile"
        || low == "current"
        || low == "index"
        || low.starts_with("manifest-")
        || low.starts_with("data_")
        || low.contains("-partial")
        || low.ends_with(".lock")
        || low.ends_with(".lck")
        || low.ends_with(".pid")
        || low.ends_with(".jar")
        || low.ends_with(".dill")
        || low.ends_with(".sqlite")
        || low.ends_with(".sqlite3")
        || low.ends_with(".db")
        || low.ends_with(".vscdb")
        || low.ends_with("-wal")
        || low.ends_with("-shm")
        || low.ends_with(".journal")
        || low.ends_with(".log")
        || low.ends_with(".exe")
        || low.ends_with(".dll")
        || low.ends_with(".pyd")
        || low.ends_with(".so")
        || low.ends_with(".node")
        || low.ends_with(".vhdx")
        || low.ends_with(".ldb")
        || low.ends_with(".sst")
        || low.ends_with(".pak")
        || low.ends_with(".bin")
        || low.ends_with(".dat")
        || low.ends_with(".tmp")
        || low.ends_with(".incomplete")
        || low.ends_with(".stamp")
        || low.ends_with(".v8")
        || low.ends_with(".cache")
}

/// 收集目录内用于 Restart Manager 与内核共享锁探测的采样文件：
/// 同时兼顾高风险运行时/锁文件扩展名与「最近修改时间最新」的活跃文件（确保运行中缓存被命中）。
fn collect_probe_files(target: &Path, max_files: usize) -> Vec<PathBuf> {
    if target.is_file() {
        return vec![target.to_path_buf()];
    }
    let cap = max_files.max(1);
    let mut priority: Vec<(f64, PathBuf)> = Vec::new();
    let mut regular: Vec<(f64, PathBuf)> = Vec::new();
    let mut stack = vec![(target.to_path_buf(), 0usize)];
    let mut visited = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        if depth > 6 || visited > 2000 {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            visited += 1;
            if visited > 2000 {
                break;
            }
            let p = entry.path();
            if is_reparse_point(&p) {
                continue;
            }
            if p.is_dir() {
                if depth < 6 {
                    stack.push((p, depth + 1));
                }
            } else {
                let low = entry.file_name().to_string_lossy().to_ascii_lowercase();
                let mt = entry
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0);
                if is_priority_lock_filename(&low) {
                    priority.push((mt, p));
                } else {
                    regular.push((mt, p));
                }
            }
        }
    }

    priority.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    regular.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));

    let prio_quota = if regular.is_empty() {
        cap
    } else {
        ((cap * 2) / 3).max(1)
    };
    let mut selected: Vec<PathBuf> = priority
        .into_iter()
        .take(prio_quota)
        .map(|(_, p)| p)
        .collect();
    let remaining = cap.saturating_sub(selected.len());
    selected.extend(regular.into_iter().take(remaining).map(|(_, p)| p));
    selected
}
