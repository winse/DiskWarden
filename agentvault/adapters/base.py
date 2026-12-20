"""AI Agent 工具 Adapter 抽象基类."""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, List, Optional

from ..config import AgentVaultConfig
from ..models import SessionRecord


@dataclass
class SubdirSpec:
    """工具核心子目录声明."""

    name: str
    rel_path: str
    description: str
    recommended_strategies: List[str]
    cleanup_tier: str = ""  # "" | "safe" | "review"
    clear_children_only: bool = False


@dataclass
class ExtraRootSpec:
    """工具位于主目录之外的关联缓存/安装残留/伴生数据目录声明."""

    name: str
    path: Path
    description: str
    recommended_strategies: List[str]
    cleanup_tier: str = ""  # "" | "safe" | "review"
    clear_children_only: bool = False
    subdirs: List[SubdirSpec] = field(default_factory=list)


class BaseToolAdapter(ABC):
    """每个 AI Agent 工具需实现的统一适配器接口."""

    tool_id: str = ""
    display_name: str = ""
    process_names: List[str] = []
    enabled_by_default: bool = True

    def resolve_root_path(self, config: AgentVaultConfig) -> Path:
        override = config.get_override(self.tool_id)
        if override is not None:
            return override
        return self.default_root_path()

    @abstractmethod
    def default_root_path(self) -> Path:
        """返回当前操作系统下该工具的默认本地数据目录."""

    @abstractmethod
    def core_subdirs(self) -> List[SubdirSpec]:
        """返回该工具的核心子目录配置（按工具 -> 核心子目录 -> 大文件分层）."""

    def core_subdirs_for(self, root: Path) -> List[SubdirSpec]:
        """根据实际解析到的根路径返回适配的子目录配置（兼容旧版覆盖路径）."""
        return self.core_subdirs()

    def default_extra_roots(self) -> List[ExtraRootSpec]:
        """返回主目录之外的关联存储/缓存/更新残留路径（多根目录支持）."""
        return []

    def resolve_extra_roots(self, config: AgentVaultConfig) -> List[ExtraRootSpec]:
        """解析工具的附加根目录；单测使用 tool_path_overrides 时保持隔离不误扫宿主目录."""
        extra_override = config.get_extra_overrides(self.tool_id)
        if extra_override is not None:
            return [
                ExtraRootSpec(
                    name=p.name,
                    path=p,
                    description="自定义附加目录",
                    recommended_strategies=["ntfs_compress"],
                )
                for p in extra_override
            ]
        if config.get_override(self.tool_id) is not None:
            return []
        return self.default_extra_roots()

    def root_level_sqlite_patterns(self) -> List[str]:
        """位于工具根目录下的关键 SQLite 文件 glob 模式."""
        return ["*.sqlite", "*.sqlite3", "*.db", "*.vscdb"]

    def discover_conversation_sources(self, root: Path) -> List[Path]:
        """发现包含对话记录的只读源文件列表（供归档增量同步使用）."""
        return []

    def parse_source_file(self, source_path: Path, root: Path) -> Iterator[SessionRecord]:
        """以只读方式解析单个源文件，产出统一格式的 SessionRecord."""
        return iter(())

    @staticmethod
    def iso_from_mtime(path: Path) -> str:
        try:
            ts = path.stat().st_mtime
            return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        except OSError:
            return datetime.now(tz=timezone.utc).isoformat()

    @staticmethod
    def normalize_timestamp(value: object, fallback: str) -> str:
        if value is None:
            return fallback
        if isinstance(value, (int, float)):
            # 区分秒级和毫秒级时间戳
            ts = value / 1000.0 if value > 1e12 else float(value)
            try:
                return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
            except (ValueError, OSError, OverflowError):
                return fallback
        if isinstance(value, str) and value.strip():
            return value.strip()
        return fallback

    @staticmethod
    def home_dir() -> Path:
        return Path.home()

    @staticmethod
    def appdata_roaming() -> Path:
        if os.name == "nt":
            return Path(os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming")))
        return Path.home() / ".config"

    @staticmethod
    def appdata_local() -> Path:
        if os.name == "nt":
            return Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
        return Path.home() / ".local" / "share"

    @staticmethod
    def local_share() -> Path:
        if os.name == "nt":
            # OpenCode 在 Windows 上通常位于 %USERPROFILE%\.local\share\opencode
            return Path.home() / ".local" / "share"
        return Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share")))
