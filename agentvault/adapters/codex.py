"""Codex 适配器：visualizations、sessions (*.jsonl / *.jsonl.zst) 与 thread_history_*.sqlite 只读解析."""

from __future__ import annotations

import io
import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Dict, Iterator, List
from urllib.parse import quote

from ..models import MessageRecord, SessionRecord
from .base import BaseToolAdapter, ExtraRootSpec, SubdirSpec

try:
    import zstandard as zstd  # type: ignore
except ImportError:
    zstd = None


class CodexAdapter(BaseToolAdapter):
    tool_id = "codex"
    display_name = "Codex"
    process_names = ["codex.exe", "codex", "Codex.exe", "codex-computer-use.exe"]

    def default_root_path(self) -> Path:
        env_home = os.environ.get("CODEX_HOME")
        if env_home:
            return Path(env_home).expanduser()
        return self.home_dir() / ".codex"

    def core_subdirs(self) -> List[SubdirSpec]:
        return [
            SubdirSpec(
                name="visualizations",
                rel_path="visualizations",
                description="数据可视化与临时构建缓存（易堆积异常 Gradle/JAR 产物，清理不影响对话文字）",
                recommended_strategies=["safe_quarantine", "ntfs_compress"],
                cleanup_tier="safe",
                clear_children_only=True,
            ),
            SubdirSpec(
                name="sessions",
                rel_path="sessions",
                description="历史会话记录（.jsonl / .jsonl.zst，建议压缩或跨盘迁移）",
                recommended_strategies=["ntfs_compress", "relocate_junction"],
                cleanup_tier="review",
            ),
            SubdirSpec(
                name="workspaces",
                rel_path="workspaces",
                description="沙盒工作区与项目快照",
                recommended_strategies=["ntfs_compress"],
            ),
            SubdirSpec(
                name="worktrees",
                rel_path="worktrees",
                description="Git 隔离工作树缓存",
                recommended_strategies=["ntfs_compress", "safe_quarantine"],
                cleanup_tier="review",
            ),
            SubdirSpec(
                name=".tmp",
                rel_path=".tmp",
                description="临时文件与插件解包缓存",
                recommended_strategies=["safe_quarantine"],
                cleanup_tier="safe",
                clear_children_only=True,
            ),
            SubdirSpec(
                name="cache",
                rel_path="cache",
                description="远程插件目录与元数据缓存",
                recommended_strategies=["safe_quarantine", "ntfs_compress"],
                cleanup_tier="safe",
                clear_children_only=True,
            ),
        ]

    def default_extra_roots(self) -> List[ExtraRootSpec]:
        return [
            ExtraRootSpec(
                name="codex-runtimes",
                path=self.home_dir() / ".cache" / "codex-runtimes",
                description="Codex 运行时与内置插件缓存 (~/.cache/codex-runtimes)",
                recommended_strategies=["ntfs_compress", "safe_quarantine"],
                cleanup_tier="review",
            ),
        ]

    def discover_conversation_sources(self, root: Path) -> List[Path]:
        sources: List[Path] = []
        sessions_dir = root / "sessions"
        if sessions_dir.is_dir():
            sources.extend(sorted(sessions_dir.rglob("*.jsonl")))
            sources.extend(sorted(sessions_dir.rglob("*.jsonl.zst")))
        for db in sorted(root.glob("thread_history*.sqlite*")):
            if db.is_file() and db.suffix in (".sqlite", ".sqlite3", ".db"):
                sources.append(db)
        return sources

    def parse_source_file(self, source_path: Path, root: Path) -> Iterator[SessionRecord]:
        if not source_path.is_file():
            return
        lower_name = source_path.name.lower()
        if lower_name.endswith(".jsonl") or lower_name.endswith(".jsonl.zst"):
            yield from self._parse_jsonl(source_path)
        elif source_path.suffix.lower() in (".sqlite", ".sqlite3", ".db"):
            yield from self._parse_thread_history_sqlite(source_path)

    def _open_jsonl_text(self, source_path: Path):
        if source_path.name.lower().endswith(".jsonl.zst"):
            if zstd is None:
                return None
            raw_fh = source_path.open("rb")
            dctx = zstd.ZstdDecompressor()
            reader = dctx.stream_reader(raw_fh, closefd=True)
            return io.TextIOWrapper(reader, encoding="utf-8", errors="replace")
        return source_path.open("r", encoding="utf-8", errors="replace")

    def _parse_jsonl(self, source_path: Path) -> Iterator[SessionRecord]:
        fallback_ts = self.iso_from_mtime(source_path)
        messages: List[MessageRecord] = []
        session_id = source_path.name
        for suffix in (".jsonl.zst", ".jsonl"):
            if session_id.lower().endswith(suffix):
                session_id = session_id[: -len(suffix)]
                break
        project_path = ""
        title = ""
        created_at = fallback_ts
        updated_at = fallback_ts

        try:
            raw_bytes = source_path.stat().st_size
            fh = self._open_jsonl_text(source_path)
            if fh is None:
                return
            with fh as f:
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

                    obj_type = obj.get("type")
                    payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else obj
                    if obj_type == "session_meta":
                        session_id = str(payload.get("id") or session_id)
                        project_path = str(payload.get("cwd") or payload.get("project_path") or project_path)
                        continue

                    role, text = self._extract_codex_message(obj, payload)
                    if text:
                        if not title and role == "user":
                            title = text.splitlines()[0][:80]
                        messages.append(
                            MessageRecord(role=role, content=text, timestamp=ts, seq=len(messages))
                        )
        except Exception:
            return

        if messages:
            yield SessionRecord(
                tool_id=self.tool_id,
                session_id=f"codex:{session_id}",
                title=title or f"Codex Session {session_id[:12]}",
                project_path=project_path or "unknown",
                source_path=str(source_path),
                created_at=created_at,
                updated_at=updated_at,
                raw_bytes=raw_bytes,
                messages=messages,
            )

    @staticmethod
    def _extract_codex_message(obj: Dict[str, Any], payload: Dict[str, Any]) -> tuple[str, str]:
        raw_role = payload.get("role") or obj.get("role") or ""
        p_type = payload.get("type") or obj.get("type") or ""

        if p_type in ("function_call_output", "tool_output", "tool_result"):
            out = payload.get("output") or payload.get("content") or ""
            return "tool", str(out).strip()

        role = "assistant"
        if raw_role in ("user", "human") or p_type in ("userMessage", "user_message"):
            role = "user"
        elif raw_role in ("tool", "function"):
            role = "tool"
        elif raw_role == "system":
            role = "system"
        elif raw_role == "assistant" or p_type in ("agentMessage", "agent_message"):
            role = "assistant"

        content = payload.get("content") if "content" in payload else payload.get("text")
        if isinstance(content, str):
            return role, content.strip()
        if isinstance(content, list):
            parts: List[str] = []
            for part in content:
                if isinstance(part, str):
                    parts.append(part)
                elif isinstance(part, dict):
                    txt = part.get("text") or part.get("input_text") or part.get("output_text") or ""
                    if txt:
                        parts.append(str(txt))
            return role, "\n".join(parts).strip()
        return role, ""

    def _parse_thread_history_sqlite(self, db_path: Path) -> Iterator[SessionRecord]:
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
            if "threads" in tables and "messages" in tables:
                threads = cur.execute("SELECT id, title, cwd, created_at, updated_at FROM threads;").fetchall()
                for tid, title, cwd, created, updated in threads:
                    msg_rows = cur.execute(
                        "SELECT role, content, created_at FROM messages WHERE thread_id = ? ORDER BY rowid ASC;",
                        (tid,),
                    ).fetchall()
                    msgs = [
                        MessageRecord(
                            role=str(r or "assistant"),
                            content=str(c or "").strip(),
                            timestamp=self.normalize_timestamp(ts, fallback_ts),
                            seq=i,
                        )
                        for i, (r, c, ts) in enumerate(msg_rows)
                        if str(c or "").strip()
                    ]
                    if msgs:
                        raw_bytes = sum(len(m.content.encode("utf-8")) for m in msgs)
                        yield SessionRecord(
                            tool_id=self.tool_id,
                            session_id=f"codex:thread:{tid}",
                            title=str(title or f"Codex Thread {str(tid)[:10]}"),
                            project_path=str(cwd or "unknown"),
                            source_path=str(db_path),
                            created_at=self.normalize_timestamp(created, fallback_ts),
                            updated_at=self.normalize_timestamp(updated, fallback_ts),
                            raw_bytes=raw_bytes,
                            messages=msgs,
                        )
            elif "thread_items" in tables:
                yield from self._parse_thread_items_v2(cur, db_path, fallback_ts)
        except sqlite3.Error:
            return
        finally:
            if con is not None:
                try:
                    con.close()
                except sqlite3.Error:
                    pass

    def _parse_thread_items_v2(
        self,
        cur: sqlite3.Cursor,
        db_path: Path,
        fallback_ts: str,
    ) -> Iterator[SessionRecord]:
        """解析 2026 新版 Codex thread_history_*.sqlite (thread_items / thread_turns)."""
        thread_ids = [
            row[0]
            for row in cur.execute("SELECT DISTINCT thread_id FROM thread_items;").fetchall()
            if row and row[0]
        ]
        for tid in thread_ids:
            msgs: List[MessageRecord] = []
            title = ""
            created_at = fallback_ts
            updated_at = fallback_ts
            rows = cur.execute(
                "SELECT item_type, item_json, created_at_ms FROM thread_items "
                "WHERE thread_id = ? AND item_type IN ('userMessage', 'agentMessage', 'assistantMessage') "
                "ORDER BY rollout_ordinal ASC;",
                (tid,),
            )
            for item_type, raw_json, ts_ms in rows:
                if not raw_json:
                    continue
                try:
                    item = json.loads(raw_json)
                except json.JSONDecodeError:
                    continue
                if not isinstance(item, dict):
                    continue
                role, text = self._extract_codex_message(item, item)
                if item_type == "userMessage":
                    role = "user"
                elif item_type in ("agentMessage", "assistantMessage"):
                    role = "assistant"
                if not text:
                    continue
                ts = self.normalize_timestamp(ts_ms, fallback_ts)
                if not msgs:
                    created_at = ts
                updated_at = ts
                if not title and role == "user":
                    title = text.splitlines()[0][:80]
                msgs.append(MessageRecord(role=role, content=text, timestamp=ts, seq=len(msgs)))

            if msgs:
                raw_bytes = sum(len(m.content.encode("utf-8")) for m in msgs)
                yield SessionRecord(
                    tool_id=self.tool_id,
                    session_id=f"codex:thread:{tid}",
                    title=title or f"Codex Thread {str(tid)[:12]}",
                    project_path="unknown",
                    source_path=str(db_path),
                    created_at=created_at,
                    updated_at=updated_at,
                    raw_bytes=raw_bytes,
                    messages=msgs,
                )
