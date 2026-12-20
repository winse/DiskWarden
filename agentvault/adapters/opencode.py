"""OpenCode 适配器：多根目录盘点、遗留 storage 识别与 V1/V2 SQLite/JSON 解析."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, Iterator, List
from urllib.parse import quote

from ..models import MessageRecord, SessionRecord
from .base import BaseToolAdapter, ExtraRootSpec, SubdirSpec


class OpenCodeAdapter(BaseToolAdapter):
    tool_id = "opencode"
    display_name = "OpenCode"
    process_names = ["opencode.exe", "opencode", "OpenCode.exe", "opencode-cli.exe", "ai.opencode.desktop.exe"]

    def default_root_path(self) -> Path:
        return self.local_share() / "opencode"

    def core_subdirs(self) -> List[SubdirSpec]:
        return [
            SubdirSpec(
                name="storage",
                rel_path="storage",
                description="JSON 会话与消息块存储目录（若 opencode.db 已启用，通常为迁移前遗留副本）",
                recommended_strategies=["safe_quarantine", "ntfs_compress"],
                cleanup_tier="review",
            ),
            SubdirSpec(
                name="snapshot",
                rel_path="snapshot",
                description="内部 Git 影子回滚快照（清空仅影响旧会话 /undo，可在 opencode.jsonc 设 snapshots:false）",
                recommended_strategies=["safe_quarantine", "ntfs_compress"],
                cleanup_tier="safe",
                clear_children_only=True,
            ),
            SubdirSpec(
                name="log",
                rel_path="log",
                description="本地运行日志",
                recommended_strategies=["safe_quarantine", "ntfs_compress"],
                cleanup_tier="safe",
                clear_children_only=True,
            ),
            SubdirSpec(
                name="bin",
                rel_path="bin",
                description="LSP 语言服务缓存 (eslint / jdtls 等)",
                recommended_strategies=["ntfs_compress"],
            ),
        ]

    def default_extra_roots(self) -> List[ExtraRootSpec]:
        return [
            ExtraRootSpec(
                name="opencode-cache",
                path=self.home_dir() / ".cache" / "opencode",
                description="插件与依赖缓存 (~/.cache/opencode，易出现多份重复插件，可安全清空重建)",
                recommended_strategies=["safe_quarantine", "ntfs_compress"],
                cleanup_tier="safe",
                clear_children_only=True,
            ),
            ExtraRootSpec(
                name="opencodedesktop-updater",
                path=self.appdata_local() / "@opencodedesktop-updater",
                description="桌面端更新安装包残留 (installer.exe)",
                recommended_strategies=["safe_quarantine"],
                cleanup_tier="safe",
                clear_children_only=True,
            ),
            ExtraRootSpec(
                name="opencode-aidesktop-updater",
                path=self.appdata_local() / "@opencode-aidesktop-updater",
                description="AI 桌面端更新安装包残留 (installer.exe / pending)",
                recommended_strategies=["safe_quarantine"],
                cleanup_tier="safe",
                clear_children_only=True,
            ),
            ExtraRootSpec(
                name="ai.opencode.desktop",
                path=self.appdata_roaming() / "ai.opencode.desktop",
                description="桌面端 CLI 缓存与浏览器缓存",
                recommended_strategies=["ntfs_compress"],
                cleanup_tier="review",
            ),
        ]

    def discover_conversation_sources(self, root: Path) -> List[Path]:
        sources: List[Path] = []
        for pattern in ("*.db", "*.sqlite", "*.sqlite3"):
            sources.extend(sorted(root.glob(pattern)))
        storage_dir = root / "storage"
        if storage_dir.is_dir():
            sources.extend(sorted(storage_dir.rglob("*.json")))
        return sources

    def parse_source_file(self, source_path: Path, root: Path) -> Iterator[SessionRecord]:
        if not source_path.is_file():
            return
        if source_path.suffix.lower() == ".json":
            yield from self._parse_json_session(source_path)
        elif source_path.suffix.lower() in (".db", ".sqlite", ".sqlite3"):
            yield from self._parse_sqlite(source_path)

    def _parse_json_session(self, source_path: Path) -> Iterator[SessionRecord]:
        fallback_ts = self.iso_from_mtime(source_path)
        try:
            raw_text = source_path.read_text(encoding="utf-8", errors="replace")
            data = json.loads(raw_text)
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(data, dict):
            return

        raw_messages = data.get("messages")
        if not isinstance(raw_messages, list) or not raw_messages:
            return

        session_id = str(data.get("id") or source_path.stem)
        title = str(data.get("title") or f"OpenCode {session_id[:12]}").strip()
        project_path = str(data.get("directory") or data.get("project_path") or "unknown")
        time_obj = data.get("time") if isinstance(data.get("time"), dict) else {}
        created_at = self.normalize_timestamp(data.get("created_at") or time_obj.get("created"), fallback_ts)
        updated_at = self.normalize_timestamp(data.get("updated_at") or time_obj.get("updated"), created_at)

        messages: List[MessageRecord] = []
        for idx, item in enumerate(raw_messages):
            if not isinstance(item, dict):
                continue
            role = str(item.get("role") or "assistant").lower()
            if role not in ("user", "assistant", "tool", "system"):
                role = "assistant"
            content = self._extract_text(item)
            if not content:
                continue
            ts = self.normalize_timestamp(item.get("timestamp") or item.get("created_at"), updated_at)
            messages.append(MessageRecord(role=role, content=content, timestamp=ts, seq=idx))

        if messages:
            yield SessionRecord(
                tool_id=self.tool_id,
                session_id=f"opencode:{session_id}",
                title=title,
                project_path=project_path,
                source_path=str(source_path),
                created_at=created_at,
                updated_at=updated_at,
                raw_bytes=len(raw_text.encode("utf-8")),
                messages=messages,
            )

    def _parse_sqlite(self, db_path: Path) -> Iterator[SessionRecord]:
        fallback_ts = self.iso_from_mtime(db_path)
        uri_path = quote(db_path.resolve().as_posix(), safe="/:")
        con = None
        try:
            try:
                con = sqlite3.connect(f"file:{uri_path}?mode=ro", uri=True, timeout=2.0)
            except sqlite3.Error:
                con = sqlite3.connect(f"file:{uri_path}?mode=ro&immutable=1", uri=True, timeout=2.0)
            con.execute("PRAGMA query_only = ON;")
            cur = con.cursor()
            tables = {
                row[0]
                for row in cur.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()
            }

            # 1) V2 新表：session_v2 + session_message
            if "session_v2" in tables and "session_message" in tables:
                yield from self._parse_sqlite_v2(cur, db_path, fallback_ts)

            # 2) V1 单数表：session + message + part
            if "session" in tables and "part" in tables:
                yield from self._parse_sqlite_v1(cur, db_path, fallback_ts, has_message=("message" in tables))

            # 3) 兼容早期/测试复数表：sessions + messages
            if "sessions" in tables and "messages" in tables:
                rows = cur.execute("SELECT id, title, directory, created_at, updated_at FROM sessions;").fetchall()
                for sid, title, directory, created, updated in rows:
                    msg_rows = cur.execute(
                        "SELECT role, content, created_at FROM messages WHERE session_id = ? ORDER BY rowid ASC;",
                        (sid,),
                    ).fetchall()
                    msgs = [
                        MessageRecord(
                            role=str(r or "assistant").lower(),
                            content=str(c or "").strip(),
                            timestamp=self.normalize_timestamp(ts, fallback_ts),
                            seq=i,
                        )
                        for i, (r, c, ts) in enumerate(msg_rows)
                        if str(c or "").strip()
                    ]
                    if msgs:
                        yield SessionRecord(
                            tool_id=self.tool_id,
                            session_id=f"opencode:db:{sid}",
                            title=str(title or f"OpenCode {str(sid)[:10]}"),
                            project_path=str(directory or "unknown"),
                            source_path=str(db_path),
                            created_at=self.normalize_timestamp(created, fallback_ts),
                            updated_at=self.normalize_timestamp(updated, fallback_ts),
                            raw_bytes=sum(len(m.content.encode("utf-8")) for m in msgs),
                            messages=msgs,
                        )
        except sqlite3.Error:
            return
        finally:
            if con is not None:
                try:
                    con.close()
                except sqlite3.Error:
                    pass

    def _parse_sqlite_v2(self, cur: sqlite3.Cursor, db_path: Path, fallback_ts: str) -> Iterator[SessionRecord]:
        sessions = cur.execute(
            "SELECT id, title, directory, time_created, time_updated FROM session_v2;"
        ).fetchall()
        for sid, title, directory, t_created, t_updated in sessions:
            msgs: List[MessageRecord] = []
            for mtype, raw_data, m_created in cur.execute(
                "SELECT type, data, time_created FROM session_message WHERE session_id = ? ORDER BY seq ASC;",
                (sid,),
            ):
                if not raw_data:
                    continue
                try:
                    obj = json.loads(raw_data)
                except json.JSONDecodeError:
                    continue
                if not isinstance(obj, dict):
                    continue
                role = str(mtype or obj.get("role") or "assistant").lower()
                if role not in ("user", "assistant", "tool", "system"):
                    role = "assistant"
                text = self._extract_text(obj)
                if text:
                    msgs.append(
                        MessageRecord(
                            role=role,
                            content=text,
                            timestamp=self.normalize_timestamp(m_created, fallback_ts),
                            seq=len(msgs),
                        )
                    )
            if msgs:
                yield SessionRecord(
                    tool_id=self.tool_id,
                    session_id=f"opencode:v2:{sid}",
                    title=str(title or f"OpenCode {str(sid)[:12]}"),
                    project_path=str(directory or "unknown"),
                    source_path=str(db_path),
                    created_at=self.normalize_timestamp(t_created, fallback_ts),
                    updated_at=self.normalize_timestamp(t_updated, fallback_ts),
                    raw_bytes=sum(len(m.content.encode("utf-8")) for m in msgs),
                    messages=msgs,
                )

    def _parse_sqlite_v1(
        self,
        cur: sqlite3.Cursor,
        db_path: Path,
        fallback_ts: str,
        has_message: bool,
    ) -> Iterator[SessionRecord]:
        sessions = cur.execute(
            "SELECT id, title, directory, time_created, time_updated FROM session;"
        ).fetchall()
        for sid, title, directory, t_created, t_updated in sessions:
            role_by_msg: Dict[str, str] = {}
            if has_message:
                for mid, raw_m in cur.execute("SELECT id, data FROM message WHERE session_id = ?;", (sid,)):
                    try:
                        mobj = json.loads(raw_m) if raw_m else {}
                        r = str(mobj.get("role") or "assistant").lower()
                        if r in ("user", "assistant", "tool", "system"):
                            role_by_msg[mid] = r
                    except json.JSONDecodeError:
                        pass

            msgs: List[MessageRecord] = []
            for mid, raw_p, p_created in cur.execute(
                "SELECT message_id, data, time_created FROM part WHERE session_id = ? ORDER BY time_created ASC, rowid ASC;",
                (sid,),
            ):
                if not raw_p:
                    continue
                try:
                    pobj = json.loads(raw_p)
                except json.JSONDecodeError:
                    continue
                if not isinstance(pobj, dict):
                    continue
                ptype = str(pobj.get("type") or "")
                if ptype == "text" and isinstance(pobj.get("text"), str) and pobj["text"].strip():
                    role = role_by_msg.get(mid, "assistant")
                    msgs.append(
                        MessageRecord(
                            role=role,
                            content=pobj["text"].strip(),
                            timestamp=self.normalize_timestamp(p_created, fallback_ts),
                            seq=len(msgs),
                        )
                    )
                elif ptype == "tool" and isinstance(pobj.get("state"), dict):
                    out = pobj["state"].get("output")
                    if isinstance(out, str) and out.strip():
                        msgs.append(
                            MessageRecord(
                                role="tool",
                                content=out.strip()[:4000],
                                timestamp=self.normalize_timestamp(p_created, fallback_ts),
                                seq=len(msgs),
                            )
                        )
            if msgs:
                yield SessionRecord(
                    tool_id=self.tool_id,
                    session_id=f"opencode:v1:{sid}",
                    title=str(title or f"OpenCode {str(sid)[:12]}"),
                    project_path=str(directory or "unknown"),
                    source_path=str(db_path),
                    created_at=self.normalize_timestamp(t_created, fallback_ts),
                    updated_at=self.normalize_timestamp(t_updated, fallback_ts),
                    raw_bytes=sum(len(m.content.encode("utf-8")) for m in msgs),
                    messages=msgs,
                )

    @staticmethod
    def _extract_text(item: Dict[str, Any]) -> str:
        for key in ("content", "text"):
            content = item.get(key)
            if isinstance(content, str) and content.strip():
                return content.strip()
            if isinstance(content, list):
                parts = []
                for p in content:
                    if isinstance(p, str):
                        parts.append(p)
                    elif isinstance(p, dict) and isinstance(p.get("text"), str):
                        parts.append(p["text"])
                joined = "\n".join(x for x in parts if x.strip())
                if joined:
                    return joined
        if isinstance(item.get("parts"), list):
            parts = []
            for p in item["parts"]:
                if isinstance(p, dict) and isinstance(p.get("text"), str) and p["text"].strip():
                    parts.append(p["text"].strip())
            if parts:
                return "\n".join(parts)
        return ""
