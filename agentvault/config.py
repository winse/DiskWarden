"""AgentVault 运行配置与默认路径管理."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional


def is_frozen() -> bool:
    """判断当前是否以 PyInstaller Portable 单文件模式运行."""
    return bool(getattr(sys, "frozen", False))


def default_data_dir() -> Path:
    """返回 AgentVault 自身数据目录（存归档库、操作历史、对比报告）.

    - 优先使用环境变量 AGENTVAULT_DATA_DIR
    - Portable 单文件运行模式下，默认保存在可执行文件同级的 data/ 目录，实现真正的便携免安装
    - 源码运行模式下，Windows 存于 %LOCALAPPDATA%\\AgentVault，其他系统存于 ~/.agentvault
    """
    env_dir = os.environ.get("AGENTVAULT_DATA_DIR")
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    if is_frozen():
        return Path(sys.executable).resolve().parent / "data"
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "AgentVault"
    return Path.home() / ".agentvault"


@dataclass
class AgentVaultConfig:
    """全局运行配置."""

    data_dir: Path = field(default_factory=default_data_dir)
    quarantine_dir: Optional[Path] = None
    tool_path_overrides: Dict[str, Path] = field(default_factory=dict)
    extra_root_overrides: Dict[str, List[Path]] = field(default_factory=dict)
    large_file_threshold_bytes: int = 10 * 1024 * 1024
    max_large_files_per_subdir: int = 20
    vacuum_free_space_multiplier: float = 1.2
    scan_cache_ttl_seconds: int = 300
    host: str = "127.0.0.1"
    port: int = 18765

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir).expanduser().resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if self.quarantine_dir is not None:
            self.quarantine_dir = Path(self.quarantine_dir).expanduser().resolve()
        else:
            env_q = os.environ.get("AGENTVAULT_QUARANTINE_DIR")
            if env_q:
                self.quarantine_dir = Path(env_q).expanduser().resolve()
        normalized: Dict[str, Path] = {}
        for k, v in self.tool_path_overrides.items():
            normalized[k.lower()] = Path(v).expanduser().resolve()
        self.tool_path_overrides = normalized
        norm_extra: Dict[str, List[Path]] = {}
        for k, paths in self.extra_root_overrides.items():
            norm_extra[k.lower()] = [Path(p).expanduser().resolve() for p in paths]
        self.extra_root_overrides = norm_extra

    @property
    def resolved_quarantine_dir(self) -> Path:
        return self.quarantine_dir if self.quarantine_dir is not None else (self.data_dir / "quarantine")

    @property
    def archive_db_path(self) -> Path:
        return self.data_dir / "archive.db"

    @property
    def history_db_path(self) -> Path:
        return self.data_dir / "operations.db"

    @property
    def scan_snapshot_path(self) -> Path:
        """上次扫描结果的快照，用于打开页面时先秒出结果再后台刷新."""
        return self.data_dir / "scan_snapshot.json"

    def get_override(self, tool_id: str) -> Optional[Path]:
        return self.tool_path_overrides.get(tool_id.lower())

    def get_extra_overrides(self, tool_id: str) -> Optional[List[Path]]:
        return self.extra_root_overrides.get(tool_id.lower())
