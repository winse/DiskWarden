"""跨平台文件系统双口径体积与权限探测模块.

在 Windows 下通过 Win32 API (GetCompressedFileSizeW / GetFileAttributesW) 精确获取：
  - 逻辑大小 (logical_bytes)
  - 磁盘实际占用 (disk_bytes, Size on Disk)
  - NTFS 压缩属性状态 (FILE_ATTRIBUTE_COMPRESSED)
在非 Windows (Linux / macOS) 下使用 stat().st_blocks * 512 估算磁盘占用，便于开发与跨平台测试。
"""

from __future__ import annotations

import os
import shutil
import string
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, List, NamedTuple, Tuple

FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
FILE_ATTRIBUTE_COMPRESSED = 0x00000800
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
INVALID_FILE_SIZE = 0xFFFFFFFF

if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.GetCompressedFileSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    _kernel32.GetCompressedFileSizeW.restype = wintypes.DWORD
    _kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
    _kernel32.GetFileAttributesW.restype = wintypes.DWORD
else:
    _kernel32 = None


@dataclass
class FileSizeInfo:
    logical_bytes: int
    disk_bytes: int
    ntfs_compressed: bool


def is_windows() -> bool:
    return os.name == "nt"


def is_ntfs_compressed(path: Path) -> bool:
    """检查单个文件或目录是否启用了 NTFS 压缩属性."""
    if not path.exists():
        return False
    if _kernel32 is not None:
        attrs = _kernel32.GetFileAttributesW(str(path))
        if attrs == INVALID_FILE_ATTRIBUTES:
            return False
        return bool(attrs & FILE_ATTRIBUTE_COMPRESSED)
    # 非 Windows 环境下不支持 NTFS 属性，返回 False
    return False


def get_file_size_info(path: Path) -> FileSizeInfo:
    """读取单个文件的逻辑大小、磁盘实际占用和 NTFS 压缩标记."""
    try:
        st = path.stat()
    except OSError:
        return FileSizeInfo(logical_bytes=0, disk_bytes=0, ntfs_compressed=False)

    logical = st.st_size
    if _kernel32 is not None:
        high = wintypes.DWORD(0)
        low = _kernel32.GetCompressedFileSizeW(str(path), ctypes.byref(high))
        err = ctypes.get_last_error()
        if low == INVALID_FILE_SIZE and err != 0:
            disk = logical
        else:
            disk = (high.value << 32) | low
        compressed = is_ntfs_compressed(path)
        return FileSizeInfo(logical_bytes=logical, disk_bytes=disk, ntfs_compressed=compressed)

    # POSIX 回退：st_blocks 以 512 字节为单位
    blocks = getattr(st, "st_blocks", 0)
    if blocks > 0:
        disk = blocks * 512
    else:
        disk = logical
    return FileSizeInfo(logical_bytes=logical, disk_bytes=disk, ntfs_compressed=False)


class TreeEntry(NamedTuple):
    """单次遍历产出的文件条目（属性已在枚举时取回，无需额外系统调用）.

    字段 `dir` 供调用方按目录做一次性归属判断，避免对每个文件重复计算路径。
    """

    dir: str
    name: str
    path: str
    size: int
    disk_bytes: int
    compressed: bool
    mtime: float = 0.0


def _attributes_of(st: os.stat_result) -> int:
    """Windows 下 os.stat_result 直接携带 dwFileAttributes."""
    return getattr(st, "st_file_attributes", 0)


def _compressed_disk_bytes(path: str, fallback: int) -> int:
    """仅对确实启用了 NTFS 压缩的文件查询真实占用（这类文件极少）."""
    if _kernel32 is None:
        return fallback
    high = wintypes.DWORD(0)
    low = _kernel32.GetCompressedFileSizeW(path, ctypes.byref(high))
    if low == INVALID_FILE_SIZE and ctypes.get_last_error() != 0:
        return fallback
    return (high.value << 32) | low


def is_reparse_point(path: Path) -> bool:
    """判断路径是否为符号链接或 Windows NTFS 目录联接 (Junction / ReparsePoint)."""
    try:
        if path.is_symlink():
            return True
        if _kernel32 is not None:
            attrs = _kernel32.GetFileAttributesW(str(path))
            if attrs != INVALID_FILE_ATTRIBUTES and bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT):
                return True
        st = os.lstat(path)
        return bool(_attributes_of(st) & FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return False


def iter_tree_entries(root: Path) -> Iterator[TreeEntry]:
    """单次 os.scandir 深度遍历，yield 每个文件的体积与压缩状态.

    性能要点：Windows 的 FindFirstFile/FindNextFile 会在目录枚举时一并返回
    dwFileAttributes 与文件大小，`DirEntry.stat()` 命中该缓存几乎零成本；
    因此这里不需要额外的 GetFileAttributesW（每个文件约 0.1ms，十万级文件即数十秒）。
    对普通文件，磁盘占用与逻辑大小一致（GetCompressedFileSizeW 亦返回逻辑大小），
    仅压缩文件才需要逐文件查询真实分配尺寸。

    同时显式拦截 Windows NTFS Directory Junction（FILE_ATTRIBUTE_REPARSE_POINT），
    防止目录联接导致双倍计数或递归死循环。
    """
    stack: list[str] = [str(root)]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        st = entry.stat(follow_symlinks=False)
                        attrs = _attributes_of(st)
                        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                            continue
                    except OSError:
                        continue
                    size = st.st_size
                    compressed = bool(attrs & FILE_ATTRIBUTE_COMPRESSED)
                    disk = _compressed_disk_bytes(entry.path, size) if compressed else size
                    yield TreeEntry(
                        dir=current,
                        name=entry.name,
                        path=entry.path,
                        size=size,
                        disk_bytes=disk,
                        compressed=compressed,
                        mtime=st.st_mtime,
                    )
        except OSError:
            # 权限不足或目录已被删除：跳过该分支而非中断整次扫描
            continue


def get_dir_size_info(root: Path) -> Tuple[int, int, int, bool]:
    """递归计算目录的 (logical_bytes, disk_bytes, file_count, any_compressed)."""
    if not root.exists():
        return 0, 0, 0, False
    if root.is_file():
        info = get_file_size_info(root)
        return info.logical_bytes, info.disk_bytes, 1, info.ntfs_compressed

    logical_total = 0
    disk_total = 0
    file_count = 0
    compressed_flag = is_ntfs_compressed(root)

    for entry in iter_tree_entries(root):
        logical_total += entry.size
        disk_total += entry.disk_bytes
        file_count += 1
        if entry.compressed:
            compressed_flag = True

    return logical_total, disk_total, file_count, compressed_flag


def get_free_disk_bytes(path: Path) -> int:
    """获取目标路径所在分区的可用字节数."""
    probe = path
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    usage = shutil.disk_usage(probe)
    return usage.free


def check_write_permission(path: Path) -> Tuple[bool, str]:
    """校验当前进程是否具备对目标路径的修改/压缩权限."""
    if not path.exists():
        return False, f"目标路径不存在: {path}"
    if path.is_dir():
        if os.access(path, os.W_OK | os.R_OK):
            return True, "目录具备读写与属性修改权限"
        return False, f"缺少目录写入权限: {path}"
    # 文件：需要文件自身可写且父目录可写（VACUUM / compact 均需要）
    file_ok = os.access(path, os.W_OK | os.R_OK)
    parent_ok = os.access(path.parent, os.W_OK)
    if file_ok and parent_ok:
        return True, "文件及所在目录具备读写权限"
    return False, f"缺少文件或父目录写入权限: {path}"


def format_bytes(num_bytes: int) -> str:
    """将字节数格式化为人类可读字符串."""
    sign = "-" if num_bytes < 0 else ""
    value = float(abs(num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{sign}{int(value)} B"
            return f"{sign}{value:.2f} {unit}"
        value /= 1024.0
    return f"{sign}{value:.2f} TB"


def same_volume(path_a: Path, path_b: Path) -> bool:
    """判断两个路径是否位于同一盘符/挂载点."""
    if os.name == "nt":
        drive_a = os.path.splitdrive(str(path_a.resolve()))[0].upper()
        drive_b = os.path.splitdrive(str(path_b.resolve()))[0].upper()
        return bool(drive_a) and drive_a == drive_b
    try:
        probe_a = path_a
        while not probe_a.exists() and probe_a.parent != probe_a:
            probe_a = probe_a.parent
        probe_b = path_b
        while not probe_b.exists() and probe_b.parent != probe_b:
            probe_b = probe_b.parent
        return os.stat(probe_a).st_dev == os.stat(probe_b).st_dev
    except OSError:
        return False


def move_path_cross_volume(src: Path, dst: Path) -> None:
    """支持同盘原子移动与跨盘安全复制+删除（保留符号链接，不跟随 NTFS Junction）."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    if same_volume(src, dst):
        os.replace(src, dst) if (src.is_file() and not dst.is_dir()) else shutil.move(str(src), str(dst))
        return

    if is_reparse_point(src):
        # 对重解析点仅安全移除，避免跨盘拷贝重复实体
        remove_directory_junction(src)
        return

    if src.is_dir():
        shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=True)
        shutil.rmtree(src)
    else:
        shutil.copy2(src, dst)
        src.unlink()


def create_directory_junction(link_path: Path, target_path: Path) -> None:
    """在 Windows 下创建 NTFS 目录联接 (mklink /J)，非 Windows 下创建目录符号链接."""
    link_path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_path), str(target_path)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            raise OSError(f"创建 NTFS Junction 失败 (exit={proc.returncode}): {err}")
    else:
        os.symlink(str(target_path), str(link_path), target_is_directory=True)


def remove_directory_junction(link_path: Path) -> None:
    """安全移除目录联接或符号链接，绝不删除其指向的目标目录数据."""
    if not is_reparse_point(link_path):
        raise OSError(f"路径并非目录联接或符号链接，拒绝卸载: {link_path}")
    if os.name == "nt":
        # Windows 下对 NTFS Junction 使用 os.rmdir 仅删除重解析点自身
        try:
            os.rmdir(link_path)
        except OSError:
            link_path.unlink()
    else:
        link_path.unlink()


def list_disk_drives() -> List[Dict[str, Any]]:
    """枚举当前系统可用磁盘分区与剩余空间（供跨盘迁移 / 隔离区选盘使用）."""
    drives: List[Dict[str, Any]] = []
    if os.name == "nt":
        for letter in string.ascii_uppercase:
            root = Path(f"{letter}:\\")
            if not root.exists():
                continue
            try:
                usage = shutil.disk_usage(root)
            except OSError:
                continue
            drives.append(
                {
                    "drive": f"{letter}:",
                    "root": str(root),
                    "total_bytes": usage.total,
                    "free_bytes": usage.free,
                    "used_percent": round((usage.used / usage.total) * 100.0, 1) if usage.total > 0 else 0.0,
                }
            )
    else:
        root = Path("/")
        try:
            usage = shutil.disk_usage(root)
            drives.append(
                {
                    "drive": "/",
                    "root": "/",
                    "total_bytes": usage.total,
                    "free_bytes": usage.free,
                    "used_percent": round((usage.used / usage.total) * 100.0, 1) if usage.total > 0 else 0.0,
                }
            )
        except OSError:
            pass
    return drives
