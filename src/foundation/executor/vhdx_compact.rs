use crate::adapters::home_dir;
use crate::foundation::platform_fs::{format_bytes, launch_elevated_self};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VhdxCompactResult {
    pub vhdx_path: String,
    pub success: bool,
    pub method: String, // "Optimize-VHD" | "diskpart" | "dry_run" | "failed"
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub saved_bytes: i64,
    pub duration_seconds: f64,
    pub message: String,
}

/// 查询当前正在运行的 WSL 发行版名称列表（避免被动扫描唤醒已停止的 WSL 虚拟机）
pub fn list_running_wsl_distros() -> HashSet<String> {
    let mut cmd = Command::new("wsl");
    cmd.args(["--list", "--running", "--quiet"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let Ok(out) = cmd.output() else {
        return HashSet::new();
    };
    if !out.status.success() {
        return HashSet::new();
    }
    decode_wsl_output(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

/// 仅对已运行中的 WSL 发行版调用 `df -B1 /` 获取内部真实已用字节数
pub fn query_running_wsl_used_bytes(distro_name: &str) -> Option<u64> {
    let mut cmd = Command::new("wsl");
    cmd.args(["-d", distro_name, "--", "df", "-B1", "/"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let txt = String::from_utf8_lossy(&out.stdout);
    // Filesystem 1B-blocks Used Available Use% Mounted on
    for line in txt.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 {
            if let Ok(used) = cols[2].parse::<u64>() {
                return Some(used);
            }
        }
    }
    None
}

/// 检测 `%USERPROFILE%\.wslconfig` 是否已开启 `sparseVhd=true`
pub fn is_wsl_sparse_vhd_enabled() -> (bool, PathBuf) {
    let cfg = home_dir().join(".wslconfig");
    let enabled = fs::read_to_string(&cfg)
        .map(|raw| {
            raw.lines().any(|l| {
                let clean = l.trim().replace(' ', "").to_ascii_lowercase();
                clean == "sparsevhd=true"
            })
        })
        .unwrap_or(false);
    (enabled, cfg)
}

/// 安全写入/开启 `%USERPROFILE%\.wslconfig` 的 `[experimental] sparseVhd=true`
pub fn enable_wsl_sparse_vhd() -> Result<String, String> {
    let (already, cfg_path) = is_wsl_sparse_vhd_enabled();
    if already {
        return Ok(format!("{} 已启用 sparseVhd=true", cfg_path.display()));
    }
    let existing = fs::read_to_string(&cfg_path).unwrap_or_default();
    let updated = if existing.to_ascii_lowercase().contains("[experimental]") {
        let mut lines: Vec<String> = existing.lines().map(String::from).collect();
        let mut inserted = false;
        for i in 0..lines.len() {
            if lines[i].trim().eq_ignore_ascii_case("[experimental]") {
                lines.insert(i + 1, "sparseVhd=true".into());
                inserted = true;
                break;
            }
        }
        if !inserted {
            lines.push("sparseVhd=true".into());
        }
        lines.join("\r\n") + "\r\n"
    } else if existing.trim().is_empty() {
        "[experimental]\r\nsparseVhd=true\r\n".to_string()
    } else {
        format!("{}\r\n\r\n[experimental]\r\nsparseVhd=true\r\n", existing.trim_end())
    };

    fs::write(&cfg_path, updated).map_err(|e| format!("写入 {} 失败: {e}", cfg_path.display()))?;
    Ok(format!(
        "已写入 sparseVhd=true 到 {}（下次 wsl --shutdown 重启 WSL 后生效）",
        cfg_path.display()
    ))
}

/// 普通权限主进程调用：按需单次 UAC 提权执行 `agentvault.exe internal-compact-vhdx`，等待结果文件回传
pub fn request_elevated_vhdx_compact(
    vhdx_path: &Path,
    dry_run: bool,
) -> Result<VhdxCompactResult, String> {
    if !vhdx_path.is_file() {
        return Err(format!("VHDX 文件不存在: {}", vhdx_path.display()));
    }
    let before = fs::metadata(vhdx_path).map(|m| m.len()).unwrap_or(0);
    if dry_run {
        return Ok(VhdxCompactResult {
            vhdx_path: vhdx_path.to_string_lossy().into_owned(),
            success: true,
            method: "dry_run".into(),
            before_bytes: before,
            after_bytes: before,
            saved_bytes: 0,
            duration_seconds: 0.0,
            message: format!(
                "演练模式：将按需发起单次 UAC 提权，执行 wsl --shutdown 并紧缩 {} (当前物理大小 {})",
                vhdx_path.display(),
                format_bytes(before)
            ),
        });
    }

    let tmp_res = std::env::temp_dir().join(format!(
        "agentvault-vhdx-res-{}.json",
        &Uuid::new_v4().simple().to_string()[..10]
    ));
    let args = format!(
        "internal-compact-vhdx --vhdx \"{}\" --result-file \"{}\"",
        vhdx_path.display(),
        tmp_res.display()
    );
    launch_elevated_self(&args).map_err(|e| e.to_string())?;

    // 轮询结果文件（VHDX 紧缩可能耗时数分钟，上限 15 分钟）
    let deadline = Instant::now() + Duration::from_secs(900);
    while Instant::now() < deadline {
        if tmp_res.is_file() {
            if let Ok(raw) = fs::read_to_string(&tmp_res) {
                if let Ok(res) = serde_json::from_str::<VhdxCompactResult>(&raw) {
                    let _ = fs::remove_file(&tmp_res);
                    return Ok(res);
                }
            }
        }
        thread::sleep(Duration::from_millis(500));
    }

    Err("等待提权 VHDX 紧缩子进程超时（请确认是否取消了 UAC 弹窗或紧缩仍在进行）".into())
}

/// 在提权子进程中运行：`wsl --shutdown` -> 优先 `Optimize-VHD -Mode Full` -> 失败回退 `diskpart`
pub fn run_internal_compact_vhdx(vhdx_path: &Path, result_file: Option<&Path>) -> VhdxCompactResult {
    let t0 = Instant::now();
    let before = fs::metadata(vhdx_path).map(|m| m.len()).unwrap_or(0);
    if !vhdx_path.is_file() {
        let r = VhdxCompactResult {
            vhdx_path: vhdx_path.to_string_lossy().into_owned(),
            success: false,
            method: "failed".into(),
            before_bytes: 0,
            after_bytes: 0,
            saved_bytes: 0,
            duration_seconds: 0.0,
            message: format!("目标 .vhdx 不存在: {}", vhdx_path.display()),
        };
        write_result(result_file, &r);
        return r;
    }

    // 1. 先关闭 WSL2 以解除 .vhdx 独占锁
    let _ = run_cmd_hidden("wsl", &["--shutdown"]);
    thread::sleep(Duration::from_secs(2));

    // 2. 优先尝试 Hyper-V PowerShell Optimize-VHD -Mode Full
    let ps_script = format!(
        "Optimize-VHD -Path '{}' -Mode Full",
        vhdx_path.display().to_string().replace('\'', "''")
    );
    let (ok, method, detail) =
        match run_cmd_hidden("powershell", &["-NoProfile", "-Command", &ps_script]) {
            Ok((true, _)) => (true, "Optimize-VHD".to_string(), "PowerShell Optimize-VHD -Mode Full 完成".to_string()),
            _ => {
                // 3. 回退 Windows 内置 diskpart（无需安装 Hyper-V 管理模块）
                match run_diskpart_compact(vhdx_path) {
                    Ok(msg) => (true, "diskpart".to_string(), msg),
                    Err(err) => (false, "failed".to_string(), err),
                }
            }
        };

    let after = fs::metadata(vhdx_path).map(|m| m.len()).unwrap_or(before);
    let saved = before as i64 - after as i64;
    let res = VhdxCompactResult {
        vhdx_path: vhdx_path.to_string_lossy().into_owned(),
        success: ok,
        method,
        before_bytes: before,
        after_bytes: after,
        saved_bytes: saved,
        duration_seconds: (t0.elapsed().as_secs_f64() * 100.0).round() / 100.0,
        message: if ok {
            format!(
                "{detail}：{} -> {}（回收 {}）",
                format_bytes(before),
                format_bytes(after),
                format_bytes(saved.max(0) as u64)
            )
        } else {
            detail
        },
    };
    write_result(result_file, &res);
    res
}

fn run_diskpart_compact(vhdx_path: &Path) -> Result<String, String> {
    let script_path = std::env::temp_dir().join(format!(
        "agentvault-diskpart-{}.txt",
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    let script = format!(
        "select vdisk file=\"{}\"\r\nattach vdisk readonly\r\ncompact vdisk\r\ndetach vdisk\r\nexit\r\n",
        vhdx_path.display()
    );
    fs::write(&script_path, script).map_err(|e| format!("写入 diskpart 脚本失败: {e}"))?;
    let res = run_cmd_hidden("diskpart", &["/s", &script_path.to_string_lossy()]);
    let _ = fs::remove_file(&script_path);
    match res {
        Ok((true, _)) => Ok("diskpart compact vdisk 完成".into()),
        Ok((false, out)) => Err(format!("diskpart 紧缩失败: {}", out.trim().chars().take(240).collect::<String>())),
        Err(e) => Err(format!("启动 diskpart 失败: {e}")),
    }
}

fn run_cmd_hidden(program: &str, args: &[&str]) -> Result<(bool, String), std::io::Error> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let out = cmd.output()?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok((out.status.success(), combined))
}

fn write_result(result_file: Option<&Path>, res: &VhdxCompactResult) {
    if let Some(p) = result_file {
        if let Ok(json) = serde_json::to_string_pretty(res) {
            let _ = fs::write(p, json);
        }
    }
}

fn decode_wsl_output(raw: &[u8]) -> String {
    // wsl.exe 默认输出 UTF-16LE，兼容 UTF-8
    if raw.len() >= 2 && raw.len() % 2 == 0 && raw.iter().skip(1).step_by(2).filter(|&&b| b == 0).count() > raw.len() / 4 {
        let u16s: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s).trim_start_matches('\u{feff}').to_string()
    } else {
        String::from_utf8_lossy(raw).into_owned()
    }
}
