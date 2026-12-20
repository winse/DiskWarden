"""WorkBuddy 适配器：~/.workbuddy 与桌面端更新残留/缓存盘点."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator, List

from ..models import MessageRecord, SessionRecord
from .base import BaseToolAdapter, ExtraRootSpec, SubdirSpec


class WorkBuddyAdapter(BaseToolAdapter):
    tool_id = "workbuddy"
    display_name = "WorkBuddy"
    process_names = ["WorkBuddy.exe", "workbuddy.exe", "workbuddy"]

    def default_root_path(self) -> Path:
        return self.home_dir() / ".workbuddy"

    def core_subdirs(self) -> List[SubdirSpec]:
        return [
            SubdirSpec(
                name="binaries",
                rel_path="binaries",
                description="内置 Node/Python 运行时（切勿删除）",
                recommended_strategies=["ntfs_compress"],
            ),
            SubdirSpec(
                name="workspace_sessions",
                rel_path="workspace/sessions",
                description="会话文件修改快照 (modify_backup_v2)",
                recommended_strategies=["ntfs_compress"],
                cleanup_tier="review",
            ),
            SubdirSpec(
                name="app_session",
                rel_path="app/session",
                description="应用会话状态数据",
                recommended_strategies=["ntfs_compress"],
                cleanup_tier="review",
            ),
            SubdirSpec(
                name="logs",
                rel_path="logs",
                description="历史运行日志（可安全隔离清理）",
                recommended_strategies=["safe_quarantine", "ntfs_compress"],
                cleanup_tier="safe",
                clear_children_only=True,
            ),
            SubdirSpec(
                name="plugins_cache",
                rel_path="plugins/cache",
                description="插件下载缓存",
                recommended_strategies=["safe_quarantine"],
                cleanup_tier="safe",
                clear_children_only=True,
            ),
        ]

    def default_extra_roots(self) -> List[ExtraRootSpec]:
        return [
            ExtraRootSpec(
                name="workbuddy-updater",
                path=self.appdata_local() / "@genieworkbuddy-desktop-updater",
                description="更新安装包残留 (installer.exe，安装后无需保留)",
                recommended_strategies=["safe_quarantine"],
                cleanup_tier="safe",
                clear_children_only=True,
            ),
            ExtraRootSpec(
                name="workbuddy-roaming",
                path=self.appdata_roaming() / "WorkBuddy",
                description="Electron WebStorage 与 CachedData 缓存（可安全重建）",
                recommended_strategies=["safe_quarantine", "ntfs_compress"],
                cleanup_tier="safe",
                clear_children_only=True,
            ),
        ]

    def discover_conversation_sources(self, root: Path) -> List[Path]:
        sources: List[Path] = []
        for sub in ("app/session", "workspace/sessions"):
            d = root / sub
            if d.is_dir():
                sources.extend(sorted(d.rglob("*.jsonl")))
        return sources

    def parse_source_file(self, source_path: Path, root: Path) -> Iterator[SessionRecord]:
        if not source_path.is_file() or source_path.suffix.lower() != ".jsonl":
            return
        fallback_ts = self.iso_from_mtime(source_path)
        messages: List[MessageRecord] = []
        title = ""
        created_at = fallback_ts
        updated_at = fallback_ts
        try:
            raw_bytes = source_path.stat().st_size
            with source_path.open("r", encoding="utf-8", errors="replace") as f:
                for idx, line in enumerate(f):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    ts = self.normalize_timestamp(obj.get("timestamp") or obj.get("created_at"), fallback_ts)
                    if idx == 0:
                        created_at = ts
                    updated_at = ts
                    role = str(obj.get("role") or "assistant").lower()
                    if role not in ("user", "assistant", "tool", "system"):
                        role = "assistant"
                    content = obj.get("content") or obj.get("text") or ""
                    if isinstance(content, str) and content.strip():
                        text = content.strip()
                        if not title and role == "user":
                            title = text.splitlines()[0][:80]
                        messages.append(MessageRecord(role=role, content=text, timestamp=ts, seq=len(messages)))
        except OSError:
            return

        if messages:
            sid = source_path.stem
            yield SessionRecord(
                tool_id=self.tool_id,
                session_id=f"workbuddy:{sid}",
                title=title or f"WorkBuddy {sid[:12]}",
                project_path="workbuddy",
                source_path=str(source_path),
                created_at=created_at,
                updated_at=updated_at,
                raw_bytes=raw_bytes,
                messages=messages,
            )
