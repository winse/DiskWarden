use crate::models::DiskDriveInfo;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone, Copy, Default)]
pub struct FileSizeInfo {
    pub logical_bytes: u64,
    pub disk_bytes: u64,
    pub ntfs_compressed: bool,
}

#[derive(Debug, Clone)]
pub struct TreeEntry {
    pub dir: PathBuf,
    pub name: String,
    pub path: PathBuf,
    pub size: u64,
    pub disk_bytes: u64,
    pub compressed: bool,
    pub mtime: f64,
    pub in_brain_media: bool,
    pub in_brain_scratch: bool,
}

pub fn is_windows() -> bool {
    cfg!(windows)
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Storage::FileSystem::{
        GetCompressedFileSizeW, GetDiskFreeSpaceExW, GetFileAttributesW, GetLogicalDriveStringsW,
        FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES,
        INVALID_FILE_SIZE,
    };

    pub const ATTR_COMPRESSED: u32 = FILE_ATTRIBUTE_COMPRESSED;
    pub const ATTR_REPARSE_POINT: u32 = FILE_ATTRIBUTE_REPARSE_POINT;

    pub fn to_wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn get_attributes(path: &Path) -> Option<u32> {
        let wide = to_wide(path.as_os_str());
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            None
        } else {
            Some(attrs)
        }
    }

    pub fn compressed_disk_bytes(path: &Path, fallback: u64) -> u64 {
        let wide = to_wide(path.as_os_str());
        let mut high: u32 = 0;
        let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &mut high) };
        if low == INVALID_FILE_SIZE {
            let err = unsafe { GetLastError() };
            if err != 0 {
                return fallback;
            }
        }
        ((high as u64) << 32) | (low as u64)
    }

    pub fn free_disk_bytes(path: &Path) -> u64 {
        let mut probe = path.to_path_buf();
        while !probe.exists() {
            if let Some(parent) = probe.parent() {
                if parent == probe {
                    break;
                }
                probe = parent.to_path_buf();
            } else {
                break;
            }
        }
        let wide = to_wide(probe.as_os_str());
        let mut free_avail: u64 = 0;
        let mut total: u64 = 0;
        let mut total_free: u64 = 0;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_avail,
                &mut total,
                &mut total_free,
            )
        };
        if ok != 0 {
            free_avail
        } else {
            0
        }
    }

    pub fn list_drives() -> Vec<DiskDriveInfo> {
        let mut buf = [0u16; 512];
        let len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
        if len == 0 || len > buf.len() {
            return Vec::new();
        }
        let mut drives = Vec::new();
        for slice in buf[..len].split(|&c| c == 0) {
            if slice.is_empty() {
                continue;
            }
            let root = String::from_utf16_lossy(slice);
            let drive = root.trim_end_matches('\\').to_string();
            let wide: Vec<u16> = slice.iter().copied().chain(std::iter::once(0)).collect();
            let mut free_avail: u64 = 0;
            let mut total: u64 = 0;
            let mut total_free: u64 = 0;
            let ok = unsafe {
                GetDiskFreeSpaceExW(
                    wide.as_ptr(),
                    &mut free_avail,
                    &mut total,
                    &mut total_free,
                )
            };
            if ok != 0 && total > 0 {
                let used = total.saturating_sub(free_avail);
                let used_pct = ((used as f64 / total as f64) * 1000.0).round() / 10.0;
                drives.push(DiskDriveInfo {
                    drive,
                    root,
                    total_bytes: total,
                    free_bytes: free_avail,
                    used_percent: used_pct,
                });
            }
        }
        drives
    }
}

pub fn is_ntfs_compressed(path: &Path) -> bool {
    #[cfg(windows)]
    {
        win::get_attributes(path)
            .map(|a| (a & win::ATTR_COMPRESSED) != 0)
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

pub fn is_reparse_point(path: &Path) -> bool {
    #[cfg(windows)]
    {
        if let Some(attrs) = win::get_attributes(path) {
            if (attrs & win::ATTR_REPARSE_POINT) != 0 {
                return true;
            }
        }
    }
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

pub fn get_file_size_info(path: &Path) -> FileSizeInfo {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return FileSizeInfo::default(),
    };
    let logical = meta.len();
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let attrs = meta.file_attributes();
        let compressed = (attrs & win::ATTR_COMPRESSED) != 0;
        let disk = if compressed {
            win::compressed_disk_bytes(path, logical)
        } else {
            logical
        };
        FileSizeInfo {
            logical_bytes: logical,
            disk_bytes: disk,
            ntfs_compressed: compressed,
        }
    }
    #[cfg(not(windows))]
    {
        FileSizeInfo {
            logical_bytes: logical,
            disk_bytes: logical,
            ntfs_compressed: false,
        }
    }
}

fn metadata_mtime(meta: &fs::Metadata) -> f64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// 零额外 syscall 迭代指定目录子树（Windows 下直接复用 FindNextFileW 缓存的 Metadata，
/// 安全跳过 NTFS Junction / 符号链接），按目录级一次性计算路径特征避免百万次堆分配。
pub fn walk_tree_visit<F: FnMut(TreeEntry)>(root: &Path, mut visit: F) {
    let sep = std::path::MAIN_SEPARATOR;
    let media_pat = format!("{sep}logs{sep}media");
    let scratch_pat = format!("{sep}scratch");
    let mut stack = vec![root.to_path_buf()];
    while let Some(current) = stack.pop() {
        let rd = match fs::read_dir(&current) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let cur_low = current.to_string_lossy().to_ascii_lowercase();
        let in_media = cur_low.contains(&media_pat);
        let in_scratch = !in_media && cur_low.contains(&scratch_pat);

        for entry_res in rd {
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => continue,
            };
            // Windows 下 entry.metadata() 直接读取 WIN32_FIND_DATAW 缓存（0 额外 syscall，不跟随 Junction）
            #[cfg(windows)]
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            #[cfg(not(windows))]
            let meta = match fs::symlink_metadata(entry.path()) {
                Ok(m) => m,
                Err(_) => continue,
            };

            #[cfg(windows)]
            let (is_reparse, compressed) = {
                use std::os::windows::fs::MetadataExt;
                let attrs = meta.file_attributes();
                (
                    (attrs & win::ATTR_REPARSE_POINT) != 0,
                    (attrs & win::ATTR_COMPRESSED) != 0,
                )
            };
            #[cfg(not(windows))]
            let (is_reparse, compressed) = (meta.file_type().is_symlink(), false);

            if is_reparse {
                continue;
            }
            let path = entry.path();
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            let size = meta.len();
            #[cfg(windows)]
            let disk = if compressed {
                win::compressed_disk_bytes(&path, size)
            } else {
                size
            };
            #[cfg(not(windows))]
            let disk = size;

            let name = entry.file_name().to_string_lossy().into_owned();
            visit(TreeEntry {
                dir: current.clone(),
                name,
                path,
                size,
                disk_bytes: disk,
                compressed,
                mtime: metadata_mtime(&meta),
                in_brain_media: in_media,
                in_brain_scratch: in_scratch,
            });
        }
    }
}

pub fn get_dir_size_info(root: &Path) -> (u64, u64, u64, bool) {
    if !root.exists() || is_reparse_point(root) {
        return (0, 0, 0, false);
    }
    if root.is_file() {
        let info = get_file_size_info(root);
        return (info.logical_bytes, info.disk_bytes, 1, info.ntfs_compressed);
    }
    let mut logical = 0u64;
    let mut disk = 0u64;
    let mut count = 0u64;
    let mut compressed = is_ntfs_compressed(root);
    walk_tree_visit(root, |e| {
        logical += e.size;
        disk += e.disk_bytes;
        count += 1;
        if e.compressed {
            compressed = true;
        }
    });
    (logical, disk, count, compressed)
}

pub fn get_free_disk_bytes(path: &Path) -> u64 {
    #[cfg(windows)]
    {
        win::free_disk_bytes(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        u64::MAX / 2
    }
}

pub fn list_disk_drives() -> Vec<DiskDriveInfo> {
    #[cfg(windows)]
    {
        win::list_drives()
    }
    #[cfg(not(windows))]
    {
        vec![DiskDriveInfo {
            drive: "/".into(),
            root: "/".into(),
            total_bytes: 0,
            free_bytes: 0,
            used_percent: 0.0,
        }]
    }
}

pub fn check_write_permission(path: &Path) -> (bool, String) {
    if !path.exists() {
        return (false, format!("目标路径不存在: {}", path.display()));
    }
    if path.is_dir() {
        match fs::read_dir(path) {
            Ok(_) => (true, "目录具备读写与属性修改权限".into()),
            Err(e) => (false, format!("缺少目录访问权限: {e}")),
        }
    } else {
        match fs::metadata(path) {
            Ok(m) if m.permissions().readonly() => {
                (false, format!("文件为只读属性: {}", path.display()))
            }
            Ok(_) => (true, "文件及所在目录具备读写权限".into()),
            Err(e) => (false, format!("缺少文件访问权限: {e}")),
        }
    }
}

pub fn same_volume(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        let norm_drive = |p: &Path| -> Option<String> {
            let s = p.to_string_lossy();
            let trimmed = s.strip_prefix(r"\\?\").unwrap_or(&s);
            let bytes = trimmed.as_bytes();
            if bytes.len() >= 2 && bytes[1] == b':' {
                Some((bytes[0] as char).to_ascii_uppercase().to_string())
            } else {
                None
            }
        };
        let da = norm_drive(a).or_else(|| fs::canonicalize(a).ok().and_then(|p| norm_drive(&p)));
        let db = norm_drive(b).or_else(|| {
            let mut probe = b.to_path_buf();
            while !probe.exists() {
                if let Some(p) = probe.parent() {
                    probe = p.to_path_buf();
                } else {
                    break;
                }
            }
            fs::canonicalize(&probe).ok().and_then(|p| norm_drive(&p))
        });
        da.is_some() && da == db
    }
    #[cfg(not(windows))]
    {
        let _ = (a, b);
        true
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry_res in fs::read_dir(src)? {
        let entry = entry_res?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        if is_reparse_point(&sp) {
            continue;
        }
        let meta = fs::symlink_metadata(&sp)?;
        if meta.is_dir() {
            copy_dir_recursive(&sp, &dp)?;
        } else {
            fs::copy(&sp, &dp)?;
        }
    }
    Ok(())
}

pub fn move_path_cross_volume(src: &Path, dst: &Path) -> io::Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if same_volume(src, dst) {
        if fs::rename(src, dst).is_ok() {
            return Ok(());
        }
    }
    if is_reparse_point(src) {
        remove_directory_junction(src)?;
        return Ok(());
    }
    if src.is_dir() {
        copy_dir_recursive(src, dst)?;
        fs::remove_dir_all(src)?;
    } else {
        fs::copy(src, dst)?;
        fs::remove_file(src)?;
    }
    Ok(())
}

pub fn create_directory_junction(link_path: &Path, target_path: &Path) -> io::Result<()> {
    if let Some(parent) = link_path.parent() {
        fs::create_dir_all(parent)?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let clean_target = target_path
            .to_string_lossy()
            .strip_prefix(r"\\?\")
            .unwrap_or(&target_path.to_string_lossy())
            .to_string();
        let clean_link = link_path
            .to_string_lossy()
            .strip_prefix(r"\\?\")
            .unwrap_or(&link_path.to_string_lossy())
            .to_string();
        let output = Command::new("cmd")
            .args(["/C", "mklink", "/J", &clean_link, &clean_target])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            let out = String::from_utf8_lossy(&output.stdout);
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("mklink /J 失败: {} {}", err.trim(), out.trim()),
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        std::os::unix::fs::symlink(target_path, link_path)
    }
}

pub fn remove_directory_junction(link_path: &Path) -> io::Result<()> {
    if !is_reparse_point(link_path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("路径并非目录联接或符号链接，拒绝卸载: {}", link_path.display()),
        ));
    }
    #[cfg(windows)]
    {
        fs::remove_dir(link_path).or_else(|_| fs::remove_file(link_path))
    }
    #[cfg(not(windows))]
    {
        fs::remove_file(link_path)
    }
}

pub fn format_bytes(num_bytes: u64) -> String {
    let mut value = num_bytes as f64;
    for unit in ["B", "KB", "MB", "GB", "TB"] {
        if value < 1024.0 || unit == "TB" {
            if unit == "B" {
                return format!("{} B", value as u64);
            }
            return format!("{value:.2} {unit}");
        }
        value /= 1024.0;
    }
    format!("{value:.2} TB")
}

pub fn format_bytes_signed(num_bytes: i64) -> String {
    if num_bytes < 0 {
        format!("-{}", format_bytes(num_bytes.unsigned_abs()))
    } else {
        format_bytes(num_bytes as u64)
    }
}
