pub use crate::platform_fs::{
    check_write_permission, create_directory_junction, format_bytes, format_bytes_signed,
    get_dir_size_info, get_file_size_info, get_free_disk_bytes, is_ntfs_compressed,
    is_reparse_point, is_windows, list_disk_drives, move_path_cross_volume,
    remove_directory_junction, same_volume, walk_tree_visit, FileSizeInfo, TreeEntry,
};

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// 规范化路径为统一可比对小写键（Windows 去除 \\?\ 前缀与尾部反斜杠）
pub fn normalize_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let unified = if cfg!(windows) {
        stripped.replace('/', "\\")
    } else {
        stripped.to_string()
    };
    let trimmed = unified.trim_end_matches(['\\', '/']);
    if cfg!(windows) {
        // 保留盘符根 "c:" 形式，规范为小写
        trimmed.to_ascii_lowercase()
    } else if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

/// 判断 candidate 是否等于 root 或位于 root 子树下（基于路径键，不访问磁盘）
pub fn is_path_same_or_descendant(candidate: &Path, root: &Path) -> bool {
    let c = normalize_path_key(candidate);
    let r = normalize_path_key(root);
    if c == r {
        return true;
    }
    let sep = if cfg!(windows) { '\\' } else { '/' };
    if r.ends_with(sep) {
        c.starts_with(&r)
    } else {
        c.starts_with(&format!("{r}{sep}"))
    }
}

/// 提取路径所在卷根目录（Windows 返回如 `H:\`，非 Windows 返回 `/`）
pub fn volume_root(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        let bytes = trimmed.as_bytes();
        if bytes.len() >= 2 && bytes[1] == b':' {
            let drive = (bytes[0] as char).to_ascii_uppercase();
            return PathBuf::from(format!("{drive}:\\"));
        }
        if let Ok(canon) = fs::canonicalize(path) {
            let cs = canon.to_string_lossy();
            let ct = cs.strip_prefix(r"\\?\").unwrap_or(&cs);
            let cb = ct.as_bytes();
            if cb.len() >= 2 && cb[1] == b':' {
                let drive = (cb[0] as char).to_ascii_uppercase();
                return PathBuf::from(format!("{drive}:\\"));
            }
        }
        PathBuf::from("C:\\")
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        PathBuf::from("/")
    }
}

/// 估算 NTFS 4KB 簇对齐引起的空间损耗（对大量小文件目录非常显著）
pub fn estimate_cluster_waste(logical_size: u64, disk_size: u64, compressed: bool) -> u64 {
    if compressed || logical_size == 0 {
        return 0;
    }
    // NTFS 极小文件 (<~700 B) 常驻 MFT，不占独立数据簇
    if logical_size <= 700 {
        return 0;
    }
    const CLUSTER: u64 = 4096;
    let allocated = ((disk_size + CLUSTER - 1) / CLUSTER) * CLUSTER;
    allocated.saturating_sub(disk_size)
}

/// 清除文件或目录的只读属性（解决 .git/objects/pack 与 Gradle JAR 拒删问题）
pub fn clear_readonly_attr(path: &Path) {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_READONLY,
            INVALID_FILE_ATTRIBUTES,
        };
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let attrs = GetFileAttributesW(wide.as_ptr());
            if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0 {
                SetFileAttributesW(wide.as_ptr(), attrs & !FILE_ATTRIBUTE_READONLY);
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(meta) = fs::symlink_metadata(path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = fs::set_permissions(path, perms);
            }
        }
    }
}

/// 通过 Win32 ShellExecuteW("runas") 仅对单个子命令发起按需单次 UAC 提权执行
#[cfg(windows)]
pub fn launch_elevated_self(args: &str) -> io::Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    let exe = std::env::current_exe()?;
    let verb = wide(OsStr::new("runas"));
    let file = wide(exe.as_os_str());
    let params = wide(OsStr::new(args));

    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_HIDE,
        )
    };
    if (res as isize) <= 32 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "UAC 提权启动失败或被用户取消 (ShellExecuteW 返回码: {})",
                res as isize
            ),
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn launch_elevated_self(_args: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "按需 UAC 提权仅适用于 Windows 平台",
    ))
}

/// 读取当前用户注册表 `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss` 下的 WSL2 发行版路径（只读零写入）
#[derive(Debug, Clone)]
pub struct WslRegistryDistro {
    pub guid: String,
    pub distro_name: String,
    pub base_path: PathBuf,
    pub vhdx_path: PathBuf,
}

#[cfg(windows)]
pub fn query_wsl_registry_distros() -> Vec<WslRegistryDistro> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn read_reg_string(hkey: HKEY, value_name: &str) -> Option<String> {
        let vname = wide(value_name);
        let mut rtype: u32 = 0;
        let mut size: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                vname.as_ptr(),
                std::ptr::null_mut(),
                &mut rtype,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if rc != ERROR_SUCCESS || size == 0 || (rtype != REG_SZ && rtype != REG_EXPAND_SZ) {
            return None;
        }
        let mut buf = vec![0u16; (size as usize + 1) / 2];
        let rc2 = unsafe {
            RegQueryValueExW(
                hkey,
                vname.as_ptr(),
                std::ptr::null_mut(),
                &mut rtype,
                buf.as_mut_ptr() as *mut u8,
                &mut size,
            )
        };
        if rc2 != ERROR_SUCCESS {
            return None;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..end]))
    }

    let mut out = Vec::new();
    let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Lxss");
    let mut root_key: HKEY = std::ptr::null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_READ,
            &mut root_key,
        )
    };
    if rc != ERROR_SUCCESS {
        return out;
    }

    let mut index: u32 = 0;
    loop {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let enum_rc = unsafe {
            RegEnumKeyExW(
                root_key,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if enum_rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        index += 1;
        if enum_rc != ERROR_SUCCESS {
            continue;
        }
        let guid = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let mut distro_key: HKEY = std::ptr::null_mut();
        let guid_w = wide(&guid);
        let open_rc = unsafe {
            RegOpenKeyExW(root_key, guid_w.as_ptr(), 0, KEY_READ, &mut distro_key)
        };
        if open_rc != ERROR_SUCCESS {
            continue;
        }
        let distro_name = read_reg_string(distro_key, "DistributionName").unwrap_or_else(|| guid.clone());
        let base_raw = read_reg_string(distro_key, "BasePath");
        unsafe {
            RegCloseKey(distro_key);
        }
        if let Some(bp) = base_raw {
            let cleaned = bp.strip_prefix(r"\\?\").unwrap_or(&bp).trim().to_string();
            if cleaned.is_empty() {
                continue;
            }
            let base_path = PathBuf::from(&cleaned);
            let vhdx_path = base_path.join("ext4.vhdx");
            out.push(WslRegistryDistro {
                guid,
                distro_name,
                base_path,
                vhdx_path,
            });
        }
    }

    unsafe {
        RegCloseKey(root_key);
    }
    out
}

#[cfg(not(windows))]
pub fn query_wsl_registry_distros() -> Vec<WslRegistryDistro> {
    Vec::new()
}

/// 获取文件的底层卷序列号与文件唯一索引（用于检测两份文件是否已为同一份 NTFS 硬链接）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    pub volume_serial: u32,
    pub file_index: u64,
    pub num_links: u32,
}

#[cfg(windows)]
pub fn get_file_identity(path: &Path) -> Option<FileIdentity> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let file = fs::File::open(path).ok()?;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) };
    if ok == 0 {
        return None;
    }
    let idx = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    Some(FileIdentity {
        volume_serial: info.dwVolumeSerialNumber,
        file_index: idx,
        num_links: info.nNumberOfLinks,
    })
}

#[cfg(not(windows))]
pub fn get_file_identity(_path: &Path) -> Option<FileIdentity> {
    None
}
