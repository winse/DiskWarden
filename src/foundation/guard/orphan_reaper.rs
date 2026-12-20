use crate::foundation::guard::process_lock::{ProcessRecord, ProcessSnapshot};
use std::path::Path;

/// 绝对禁止标记为“可手动收割孤儿”的系统关键进程、IDE 主进程、数据库与容器核心进程
const PROTECTED_PROCESS_DENYLIST: &[&str] = &[
    "system",
    "idle",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "svchost.exe",
    "dwm.exe",
    "explorer.exe",
    "taskmgr.exe",
    "diskwarden.exe",
    "code.exe",
    "cursor.exe",
    "codex.exe",
    "antigravity.exe",
    "windsurf.exe",
    "workbuddy.exe",
    "idea64.exe",
    "studio64.exe",
    "devenv.exe",
    "dockerd.exe",
    "docker desktop.exe",
    "com.docker.backend.exe",
    "wslservice.exe",
    "vmmem",
    "vmmemwsl",
    "postgres.exe",
    "mysqld.exe",
    "sqlservr.exe",
    "mongod.exe",
    "redis-server.exe",
    "ollama.exe",
    "ollama_llama_server.exe",
];

/// 判断指定进程是否满足“僵尸孤儿开发/Agent 子进程”条件：
/// 1. 非受保护系统/IDE/数据库/自身祖先进程；
/// 2. 父进程已退出，或父 PID 已被更新进程复用（parent.start_time > child.start_time）；
/// 3. 属于已知开发/Agent 派生子进程白名单（dartaotruntime / dart / gradle java / headless chrome / temp MCP node/python）。
pub fn is_zombie_orphan_process(
    proc_rec: &ProcessRecord,
    snapshot: &ProcessSnapshot,
    locked_target: &Path,
) -> Option<String> {
    if snapshot.self_ancestors.contains(&proc_rec.pid) {
        return None;
    }
    let name_low = proc_rec.name.to_ascii_lowercase();
    if PROTECTED_PROCESS_DENYLIST
        .iter()
        .any(|deny| name_low == *deny)
    {
        return None;
    }

    // 1. 校验父进程是否已退出或发生 PID 复用
    let orphan_reason = match proc_rec.parent_pid {
        None => return None,
        Some(0) => return None,
        Some(ppid) => match snapshot.processes.get(&ppid) {
            None => format!("父进程 PID {ppid} 已退出"),
            Some(parent) => {
                if parent.start_time > 0
                    && proc_rec.start_time > 0
                    && parent.start_time > proc_rec.start_time
                {
                    format!("原父进程 PID {ppid} 已销毁并被新进程复用")
                } else {
                    return None;
                }
            }
        },
    };

    // 2. 校验属于已知开发/Agent 派生子进程白名单
    let cmd_low = proc_rec.command_line.to_ascii_lowercase();
    let target_low = locked_target.to_string_lossy().to_ascii_lowercase();
    let in_temp_or_sandbox = target_low.contains("\\temp\\")
        || target_low.contains("/temp/")
        || target_low.contains("\\run\\")
        || target_low.contains("codextemp")
        || target_low.contains("flutter_tools")
        || target_low.contains(".dart_tool")
        || target_low.contains("scoped_dir")
        || target_low.contains("playwright");

    let allowed = match name_low.as_str() {
        "dartaotruntime.exe" | "dart.exe" | "flutter_tester.exe" => true,
        "java.exe" | "javaw.exe" => {
            cmd_low.contains("gradle")
                || cmd_low.contains("mockito")
                || cmd_low.contains("junit")
                || cmd_low.contains("kotlin")
                || cmd_low.contains("flutter_tools")
        }
        "chrome.exe" | "msedge.exe" | "chromium.exe" | "firefox.exe" => {
            cmd_low.contains("--headless")
                || cmd_low.contains("scoped_dir")
                || cmd_low.contains("playwright")
                || cmd_low.contains("puppeteer")
                || (cmd_low.contains("--user-data-dir") && cmd_low.contains("\\temp\\"))
        }
        "node.exe" | "python.exe" | "uv.exe" => {
            in_temp_or_sandbox
                && (cmd_low.contains("mcp")
                    || cmd_low.contains("playwright")
                    || cmd_low.contains("smoke")
                    || cmd_low.contains("\\temp\\")
                    || cmd_low.contains("\\run\\"))
        }
        _ => false,
    };

    if allowed {
        Some(format!(
            "僵尸孤儿进程（{}，占用 {}）",
            orphan_reason,
            locked_target.display()
        ))
    } else {
        None
    }
}

/// 仅限用户显式手动点击确认后调用：终止前重新实时抓取进程快照二次复核孤儿条件，绝不误杀！
pub fn terminate_verified_orphan(pid: u32, expected_target: &Path) -> Result<String, String> {
    let snap = ProcessSnapshot::capture();
    let Some(rec) = snap.processes.get(&pid) else {
        return Ok(format!("进程 PID {pid} 已自行退出，无需终止"));
    };
    let Some(reason) = is_zombie_orphan_process(rec, &snap, expected_target) else {
        return Err(format!(
            "安全拒止：PID {pid} ({}) 当前不再满足僵尸孤儿进程白名单条件，拒绝终止",
            rec.name
        ));
    };

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, PROCESS_TERMINATE,
        };
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if handle.is_null() {
            return Err(format!(
                "无法打开进程 PID {pid} ({}) 句柄（可能已退出或权限不足）",
                rec.name
            ));
        }
        let ok = unsafe { TerminateProcess(handle, 1) };
        unsafe {
            CloseHandle(handle);
        }
        if ok == 0 {
            return Err(format!("TerminateProcess 结束 PID {pid} ({}) 失败", rec.name));
        }
        Ok(format!(
            "已安全结束僵尸孤儿进程 PID {pid} ({}) — {reason}",
            rec.name
        ))
    }

    #[cfg(not(windows))]
    {
        let _ = reason;
        Err("当前非 Windows 平台暂未启用孤儿进程终止".into())
    }
}
