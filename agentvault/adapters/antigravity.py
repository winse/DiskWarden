"""Antigravity 适配器：~/.gemini/antigravity 盘点、异常膨胀识别与 transcript.jsonl 解析."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterator, List

from ..models import MessageRecord, SessionRecord
from .base import BaseToolAdapter, ExtraRootSpec, SubdirSpec

_USER_REQ_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.S)


class AntigravityAdapter(BaseToolAdapter):
    tool_id = "antigravity"
    display_name = "Antigravity"
    process_names = ["Antigravity.exe", "antigravity.exe", "antigravity", "language_server_windows_x64.exe"]

    def default_root_path(self) -> Path:
        return self.home_dir() / ".gemini" / "antigravity"

    def core_subdirs(self) -> List[SubdirSpec]:
        return [
            SubdirSpec(
                name="brain",
                rel_path="brain",
                description="会话工作目录（含 .system_generated 截图/日志与 scratch 编译产物）",
                recommended_strategies=["ntfs_compress", "relocate_junction"],
                cleanup_tier="review",
            ),
            SubdirSpec(
                name="conversations",
                rel_path="conversations",
                description="会话数据库目录 (*.db，开启 NTFS 压缩收益极高)",
                recommended_strategies=["ntfs_compress", "relocate_junction"],
                cleanup_tier="review",
            ),
            SubdirSpec(
                name="browser_recordings",
                rel_path="browser_recordings",
                description="浏览器操作录制缓存（可安全隔离清理）",
                recommended_strategies=["safe_quarantine"],
                cleanup_tier="safe",
                clear_children_only=True,
            ),
            SubdirSpec(
                name="crashes",
                rel_path="crashes",
                description="崩溃转储与诊断日志",
                recommended_strategies=["safe_quarantine"],
                cleanup_tier="safe",
                clear_children_only=True,
            ),
            SubdirSpec(
                name="cache",
                rel_path="cache",
                description="本地临时缓存",
                recommended_strategies=["safe_quarantine"],
                cleanup_tier="safe",
                clear_children_only=True,
            ),
        ]

    def default_extra_roots(self) -> List[ExtraRootSpec]:
        return [
            ExtraRootSpec(
                name="antigravity-backup",
                path=self.home_dir() / ".gemini" / "antigravity-backup",
                description="旧版目录备份 (~/.gemini/antigravity-backup，确认无需回滚可隔离)",
                recommended_strategies=["safe_quarantine"],
                cleanup_tier="safe",
            ),
            ExtraRootSpec(
                name="antigravity-roaming",
                path=self.appdata_roaming() / "Antigravity",
                description="Electron 桌面客户端缓存与配置 (AppData/Roaming/Antigravity)",
                recommended_strategies=["ntfs_compress"],
                cleanup_tier="review",
            ),
            ExtraRootSpec(
                name="antigravity-browser-profile",
                path=self.home_dir() / ".gemini" / "antigravity-browser-profile",
                description="内置浏览器 Profile 缓存",
                recommended_strategies=["ntfs_compress"],
                cleanup_tier="review",
            ),
        ]

    def discover_conversation_sources(self, root: Path) -> List[Path]:
        brain = root / "brain"
        if not brain.is_dir():
            return []
        sources: List[Path] = []
        for conv_dir in sorted(brain.iterdir()):
            if not conv_dir.is_dir():
                continue
            tx = conv_dir / ".system_generated" / "logs" / "transcript.jsonl"
            if tx.is_file():
                sources.append(tx)
        return sources

    def parse_source_file(self, source_path: Path, root: Path) -> Iterator[SessionRecord]:
        if not source_path.is_file():
            return
        fallback_ts = self.iso_from_mtime(source_path)
        # .../brain/<conv_id>/.system_generated/logs/transcript.jsonl
        try:
            conv_id = source_path.parents[2].name
        except IndexError:
            conv_id = source_path.stem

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

                    ts = self.normalize_timestamp(obj.get("created_at"), fallback_ts)
                    if idx == 0:
                        created_at = ts
                    updated_at = ts

                    step_type = str(obj.get("type") or "")
                    source = str(obj.get("source") or "")
                    if step_type == "USER_INPUT" or source == "USER_EXPLICIT":
                        raw_content = str(obj.get("content") or "").strip()
                        m = _USER_REQ_RE.search(raw_content)
                        text = m.group(1).strip() if m else raw_content
                        if text:
                            if not title:
                                title = text.splitlines()[0][:80]
                            messages.append(MessageRecord(role="user", content=text, timestamp=ts, seq=len(messages)))
                    elif step_type == "PLANNER_RESPONSE":
                        text = str(obj.get("response") or obj.get("content") or "").strip()
                        if text:
                            messages.append(MessageRecord(role="assistant", content=text, timestamp=ts, seq=len(messages)))
                    elif step_type == "GENERIC":
                        text = str(obj.get("content") or "").strip()
                        if text:
                            messages.append(MessageRecord(role="tool", content=text[:4000], timestamp=ts, seq=len(messages)))
        except OSError:
            return

        if messages:
            yield SessionRecord(
                tool_id=self.tool_id,
                session_id=f"antigravity:{conv_id}",
                title=title or f"Antigravity {conv_id[:12]}",
                project_path="antigravity",
                source_path=str(source_path),
                created_at=created_at,
                updated_at=updated_at,
                raw_bytes=raw_bytes,
                messages=messages,
            )
