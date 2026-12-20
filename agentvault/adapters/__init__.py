"""Adapter 注册表."""

from __future__ import annotations

from typing import Dict, List, Optional

from .antigravity import AntigravityAdapter
from .base import BaseToolAdapter, ExtraRootSpec, SubdirSpec
from .claude_code import ClaudeCodeAdapter
from .codex import CodexAdapter
from .cursor import CursorAdapter
from .extensible import ClineAdapter, WindsurfAdapter
from .opencode import OpenCodeAdapter
from .workbuddy import WorkBuddyAdapter

_REGISTRY: Dict[str, BaseToolAdapter] = {}


def register_adapter(adapter: BaseToolAdapter) -> None:
    _REGISTRY[adapter.tool_id.lower()] = adapter


def get_adapter(tool_id: str) -> Optional[BaseToolAdapter]:
    return _REGISTRY.get(tool_id.lower())


def list_adapters(include_optional: bool = False) -> List[BaseToolAdapter]:
    if include_optional:
        return list(_REGISTRY.values())
    return [a for a in _REGISTRY.values() if a.enabled_by_default]


# 注册六大默认工具 + 预留扩展位
for _adapter in (
    CodexAdapter(),
    CursorAdapter(),
    AntigravityAdapter(),
    OpenCodeAdapter(),
    WorkBuddyAdapter(),
    ClaudeCodeAdapter(),
    WindsurfAdapter(),
    ClineAdapter(),
):
    register_adapter(_adapter)

__all__ = [
    "BaseToolAdapter",
    "SubdirSpec",
    "ExtraRootSpec",
    "CodexAdapter",
    "CursorAdapter",
    "AntigravityAdapter",
    "OpenCodeAdapter",
    "WorkBuddyAdapter",
    "ClaudeCodeAdapter",
    "WindsurfAdapter",
    "ClineAdapter",
    "register_adapter",
    "get_adapter",
    "list_adapters",
]
