pub use crate::platform_fs::{
    check_write_permission, create_directory_junction, decode_utf8_or_oem_output,
    decode_windows_oem_output, format_bytes, format_bytes_signed, get_dir_size_info,
    get_file_size_info, get_free_disk_bytes, is_ntfs_compressed, is_reparse_point, is_windows,
    list_disk_drives, move_path_cross_volume, remove_directory_junction, same_volume,
    walk_tree_visit, FileSizeInfo, TreeEntry,
};
#[cfg(windows)]
pub use crate::platform_fs::decode_windows_codepage;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 规范化路径或盘符文本为统一驱动器键（Windows 返回大写 `C:`，非 Windows 对绝对路径返回 `/`）
pub fn extract_drive_key(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.contains("://") {
        return None;
    }
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(s);
    if stripped.starts_with(r"\\")
        || stripped.starts_with("UNC\\")
        || stripped.starts_with("unc\\")
    {
        return None;
    }
    let b = stripped.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        if b.len() == 2 || b[2] == b'\\' || b[2] == b'/' {
            return Some(format!("{}:", (b[0] as char).to_ascii_uppercase()));
        }
    }
    if stripped.starts_with('/') {
        return Some("/".to_string());
    }
    None
}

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

/// 仅用于统计和去重，展开本地 SUBST 映射。保留原操作路径，不穿透目录联接。
pub fn storage_path_key(path: &Path) -> String {
    let key = normalize_path_key(path);
    #[cfg(windows)]
    {
        let mut key = key;
        for _ in 0..26 {
            let Some(drive) = extract_drive_key(&key) else { break };
            let Some(root) = subst_target(&drive) else { break };
            key = format!("{}{}", root, &key[2..]);
        }
        key
    }
    #[cfg(not(windows))]
    { key }
}

#[cfg(windows)]
fn subst_target(drive: &str) -> Option<String> {
    use std::cell::RefCell;
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    // 避免每帧按文件查询盘符。短期缓存后重新检查动态改挂。
    thread_local! {
        static CACHE: RefCell<HashMap<String, (Instant, Option<String>)>> = RefCell::new(HashMap::new());
    }
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if let Some((when, root)) = cache.get(drive) {
            if when.elapsed() < Duration::from_secs(2) { return root.clone(); }
        }
        let wide: Vec<_> = drive.encode_utf16().chain(Some(0)).collect();
        let mut buf = [0u16; 4096];
        let n = unsafe { QueryDosDeviceW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        let end = buf[..n as usize].iter().position(|&c| c == 0).unwrap_or(n as usize);
        let target = String::from_utf16_lossy(&buf[..end]);
        let mapped = target.strip_prefix(r"\??\")
            .filter(|p| extract_drive_key(p).is_some_and(|d| d.len() == 2))
            .map(|p| normalize_path_key(Path::new(p)));
        cache.insert(drive.to_string(), (Instant::now(), mapped.clone()));
        mapped
    })
}

/// 普通盘覆盖该卷，映射盘只覆盖映射的子树，不能按文件名前缀匹配。
pub fn path_belongs_to_drive(path: &str, target: &str) -> bool {
    let Some(drive) = extract_drive_key(target) else { return false };
    if extract_drive_key(path).as_ref() == Some(&drive) { return true; }
    #[cfg(windows)]
    {
        let root = storage_path_key(Path::new(&drive));
        let key = storage_path_key(Path::new(path));
        key == root || key.strip_prefix(&root).is_some_and(|tail| tail.starts_with('\\'))
    }
    #[cfg(not(windows))]
    { false }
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

#[cfg(unix)]
pub fn get_file_identity(path: &Path) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).ok()?;
    Some(FileIdentity {
        volume_serial: meta.dev() as u32,
        file_index: meta.ino(),
        num_links: meta.nlink() as u32,
    })
}

#[cfg(not(any(windows, unix)))]
pub fn get_file_identity(_path: &Path) -> Option<FileIdentity> {
    None
}

/// 判断字符串是否为本机系统文件系统路径（排除 `docker://`、`http://` 等虚拟协议路径，零磁盘 I/O）
pub fn is_system_path(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.contains("://") {
        return false;
    }
    // Windows 扩展路径或 UNC 路径: \\?\C:\..., \\?\UNC\..., \\server\share
    if s.starts_with(r"\\") {
        return s.len() >= 3;
    }
    // Windows 盘符绝对路径: C:\..., C:/..., 或 C:
    let b = s.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return b.len() == 2 || b[2] == b'\\' || b[2] == b'/';
    }
    // 非 Windows 平台支持 POSIX 绝对路径
    #[cfg(not(windows))]
    {
        if s.starts_with('/') {
            return true;
        }
    }
    false
}

/// 将路径规范化为 Windows Explorer 可靠识别的格式（去除 `\\?\` 前缀、统一反斜杠、裁剪非根目录尾部分隔符）
pub fn normalize_windows_explorer_path(raw: &str) -> String {
    let cleaned = raw.trim().replace('"', "");
    let stripped = if let Some(rest) = cleaned
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| cleaned.strip_prefix(r"\\?\unc\"))
    {
        format!(r"\\{rest}")
    } else if let Some(rest) = cleaned.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        cleaned
    };

    let unified = stripped.replace('/', "\\");
    let b = unified.as_bytes();
    if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return format!("{}:\\", (b[0] as char).to_ascii_uppercase());
    }
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let trimmed = unified.trim_end_matches('\\');
        if trimmed.len() == 2 {
            return format!("{trimmed}\\");
        }
        return trimmed.to_string();
    }
    if unified.starts_with(r"\\") {
        let trimmed = unified.trim_end_matches('\\');
        if trimmed.len() >= 3 {
            return trimmed.to_string();
        }
    }
    unified
}

fn is_windows_root_path(normalized: &str) -> bool {
    let b = normalized.as_bytes();
    if b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
        return true;
    }
    if let Some(rest) = normalized.strip_prefix(r"\\") {
        let parts: Vec<&str> = rest.split('\\').filter(|s| !s.is_empty()).collect();
        return parts.len() <= 2;
    }
    false
}

/// 构造传给 `explorer.exe` 的原生命令行参数（避免 `Command::arg` 对 `/select,` 和含空格/逗号路径加错引号）
pub fn build_explorer_raw_arg(normalized: &str, select_item: bool) -> String {
    if !select_item || is_windows_root_path(normalized) {
        format!("\"{normalized}\"")
    } else {
        format!("/select,\"{normalized}\"")
    }
}

fn path_exists_cache_key(raw: &str) -> String {
    #[cfg(windows)]
    {
        normalize_windows_explorer_path(raw)
    }
    #[cfg(not(windows))]
    {
        raw.trim().to_string()
    }
}

fn check_normalized_exists(normalized: &str) -> bool {
    let target = Path::new(normalized);
    match fs::symlink_metadata(target) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => true,
        Err(_) => target.exists(),
    }
}

/// 实时检测给定字符串是否为本机系统路径且当前确实存在于磁盘（支持普通文件、目录、盘符根及目录联接/符号链接）
pub fn system_path_exists(raw: &str) -> bool {
    if !is_system_path(raw) {
        return false;
    }
    let normalized = path_exists_cache_key(raw);
    check_normalized_exists(&normalized)
}

struct PathExistsCache {
    entries: HashMap<String, (bool, Instant)>,
    pending_unc: HashSet<String>,
}

const PATH_EXISTS_CACHE_TTL: Duration = Duration::from_secs(3);
const PATH_EXISTS_CACHE_MAX_ENTRIES: usize = 4096;

fn path_exists_cache() -> &'static Mutex<PathExistsCache> {
    static CACHE: OnceLock<Mutex<PathExistsCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(PathExistsCache {
            entries: HashMap::new(),
            pending_unc: HashSet::new(),
        })
    })
}

/// 带短 TTL 缓存的磁盘存在性检测（专供高频 60fps GUI 渲染判断路径是否可点击，避免每帧重复磁盘 I/O；
/// Windows UNC 网络路径采用后台异步探测以免阻塞主界面线程）
pub fn system_path_exists_cached(raw: &str) -> bool {
    if !is_system_path(raw) {
        return false;
    }
    let key = path_exists_cache_key(raw);
    let now = Instant::now();

    #[cfg(windows)]
    let is_unc = key.starts_with(r"\\");
    #[cfg(not(windows))]
    let is_unc = false;

    if let Ok(mut guard) = path_exists_cache().lock() {
        if let Some(&(exists, checked_at)) = guard.entries.get(&key) {
            if now.duration_since(checked_at) < PATH_EXISTS_CACHE_TTL {
                return exists;
            }
            if is_unc {
                if guard.pending_unc.insert(key.clone()) {
                    let probe_key = key.clone();
                    std::thread::spawn(move || {
                        let ok = check_normalized_exists(&probe_key);
                        if let Ok(mut g) = path_exists_cache().lock() {
                            g.pending_unc.remove(&probe_key);
                            g.entries.insert(probe_key, (ok, Instant::now()));
                        }
                    });
                }
                return exists;
            }
        } else if is_unc {
            if guard.pending_unc.insert(key.clone()) {
                let probe_key = key.clone();
                std::thread::spawn(move || {
                    let ok = check_normalized_exists(&probe_key);
                    if let Ok(mut g) = path_exists_cache().lock() {
                        g.pending_unc.remove(&probe_key);
                        g.entries.insert(probe_key, (ok, Instant::now()));
                    }
                });
            }
            return false;
        }
    }

    let exists = check_normalized_exists(&key);
    if let Ok(mut guard) = path_exists_cache().lock() {
        if guard.entries.len() >= PATH_EXISTS_CACHE_MAX_ENTRIES {
            let cutoff = Instant::now();
            guard
                .entries
                .retain(|_, (_, ts)| cutoff.duration_since(*ts) < PATH_EXISTS_CACHE_TTL);
            if guard.entries.len() >= PATH_EXISTS_CACHE_MAX_ENTRIES {
                guard.entries.clear();
            }
        }
        guard.entries.insert(key, (exists, Instant::now()));
    }
    exists
}

/// 清空路径存在性缓存（在扫描、治理执行、暂存还原/销毁、标签页切换等磁盘状态变更后调用）
pub fn invalidate_path_exists_cache() {
    if let Ok(mut guard) = path_exists_cache().lock() {
        guard.entries.clear();
    }
}

/// 使单条路径的存在性缓存立即失效（例如点击时发现目标刚刚被外部删除）
pub fn invalidate_path_exists_entry(raw: &str) {
    if !is_system_path(raw) {
        return;
    }
    let key = path_exists_cache_key(raw);
    if let Ok(mut guard) = path_exists_cache().lock() {
        guard.entries.remove(&key);
    }
}

/// 在系统文件管理器中定位并打开指定系统路径（Windows 使用 `explorer.exe /select,"<path>"` 精准定位；若目标已不存在则拒绝打开并返回错误）
pub fn reveal_in_explorer(raw: &str) -> Result<String, String> {
    if !is_system_path(raw) {
        return Err(format!("非本机系统路径，无法使用资源管理器打开：{raw}"));
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        let normalized = normalize_windows_explorer_path(raw);
        if !check_normalized_exists(&normalized) {
            return Err(format!("路径已不存在，无法在资源管理器中定位：{normalized}"));
        }

        let arg = build_explorer_raw_arg(&normalized, true);
        Command::new("explorer.exe")
            .raw_arg(&arg)
            .spawn()
            .map_err(|e| format!("启动 explorer.exe 失败：{e}"))?;
        Ok(format!("已在资源管理器中定位：{normalized}"))
    }

    #[cfg(not(windows))]
    {
        use std::process::Command;

        let trimmed = raw.trim();
        if !check_normalized_exists(trimmed) {
            return Err(format!("路径已不存在，无法在文件管理器中定位：{trimmed}"));
        }
        let open_target = Path::new(trimmed);

        #[cfg(target_os = "macos")]
        {
            Command::new("open")
                .arg("-R")
                .arg(open_target)
                .spawn()
                .map_err(|e| format!("打开 Finder 失败：{e}"))?;
        }
        #[cfg(not(target_os = "macos"))]
        {
            let dir = if open_target.is_dir() {
                open_target
            } else {
                open_target.parent().unwrap_or(open_target)
            };
            Command::new("xdg-open")
                .arg(dir)
                .spawn()
                .map_err(|e| format!("打开文件管理器失败：{e}"))?;
        }
        Ok(format!("已在文件管理器中定位：{}", open_target.display()))
    }
}

/// 将 RFC3339 时间戳格式化为本机时区易读时间 (`YYYY-MM-DD HH:MM:SS`)
pub fn format_rfc3339_local(raw: &str) -> String {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(raw) {
        dt.with_timezone(&chrono::Local)
            .format("%Y-%m-%d %H:%M:%S")
            .to_string()
    } else {
        raw.chars().take(19).collect::<String>().replace('T', " ")
    }
}
