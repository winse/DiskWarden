"""SQLite 只读健康度与内部热点诊断模块.

严格以只读方式打开目标 SQLite / .vscdb 数据库，执行只读 PRAGMA：
  - page_size / page_count / freelist_count / journal_mode / auto_vacuum
并针对已知大型 AI Agent 数据库（Cursor state.vscdb、Codex thread_history_*.sqlite、
OpenCode opencode.db）做低开销只读热点剖析，避免在 freelist=0 时误导用户执行无效 VACUUM。
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import quote

from .models import SqliteHealth
from .platform_fs import format_bytes

SQLITE_EXTENSIONS = {".sqlite", ".sqlite3", ".db", ".vscdb"}
SQLITE_MAGIC = b"SQLite format 3\x00"


def is_sqlite_file(path: Path) -> bool:
    """判断路径是否为 SQLite 数据库文件（扩展名 + 文件头双重确认）."""
    if not path.is_file():
        return False
    if path.suffix.lower() not in SQLITE_EXTENSIONS:
        return False
    try:
        with path.open("rb") as f:
            header = f.read(16)
        return header == SQLITE_MAGIC
    except OSError:
        return False


def _open_readonly_connection(path: Path, immutable: bool = False) -> sqlite3.Connection:
    resolved = path.resolve()
    uri_path = quote(resolved.as_posix(), safe="/:")
    query = "mode=ro&immutable=1" if immutable else "mode=ro"
    uri = f"file:{uri_path}?{query}"
    con = sqlite3.connect(uri, uri=True, timeout=2.0)
    con.execute("PRAGMA query_only = ON;")
    return con


def _inspect_hotspots(
    cur: sqlite3.Cursor,
    logical_bytes: int,
    reclaimable_bytes: int,
    reclaimable_ratio: float,
) -> Tuple[List[Dict[str, Any]], str]:
    """对已知 AI Agent 数据库做只读低开销热点剖析."""
    breakdown: List[Dict[str, Any]] = []
    summary = ""
    try:
        tables = {
            row[0]
            for row in cur.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()
        }
    except sqlite3.Error:
        return breakdown, summary

    # 1) Cursor state.vscdb (cursorDiskKV 索引前缀抽样剖析)
    if "cursorDiskKV" in tables:
        prefixes = [
            ("agentKv:", "Agent KV 上下文缓存"),
            ("bubbleId:", "对话气泡与工具输出"),
            ("composerData:", "Composer 会话元数据"),
            ("checkpointId:", "代码检查点快照"),
        ]
        top_parts: List[str] = []
        for pf, label in prefixes:
            hi = pf[:-1] + chr(ord(pf[-1]) + 1)
            try:
                cnt = int(
                    cur.execute(
                        "SELECT COUNT(*) FROM cursorDiskKV WHERE key >= ? AND key < ?;",
                        (pf, hi),
                    ).fetchone()[0]
                )
                if cnt <= 0:
                    continue
                avg_row = cur.execute(
                    "SELECT AVG(LENGTH(value)) FROM "
                    "(SELECT value FROM cursorDiskKV WHERE key >= ? AND key < ? LIMIT 100);",
                    (pf, hi),
                ).fetchone()
                avg_len = float(avg_row[0] or 0.0)
                est_bytes = int(cnt * avg_len)
                breakdown.append(
                    {
                        "name": pf,
                        "label": label,
                        "rows": cnt,
                        "estimated_bytes": est_bytes,
                    }
                )
                if est_bytes >= 50 * 1024 * 1024 or cnt >= 10000:
                    top_parts.append(f"{pf} {cnt:,}条 (~{format_bytes(est_bytes)})")
            except sqlite3.Error:
                continue

        if breakdown and reclaimable_ratio < 0.02 and logical_bytes >= 100 * 1024 * 1024:
            detail = " / ".join(top_parts[:2]) if top_parts else "cursorDiskKV 活跃记录"
            summary = (
                f"空闲页仅 {format_bytes(reclaimable_bytes)}，主因为 {detail}；"
                "直接 VACUUM 无效，建议先在 Cursor 执行 GC Agent KV Blobs 或删除旧会话后再压缩"
            )
        return breakdown, summary

    # 2) Codex thread_history_*.sqlite (sessions 投影副本)
    if "thread_items" in tables and "thread_turns" in tables:
        proj_threads = 0
        if "thread_history_projection_state" in tables:
            try:
                proj_threads = int(
                    cur.execute("SELECT COUNT(*) FROM thread_history_projection_state;").fetchone()[0]
                )
            except sqlite3.Error:
                proj_threads = 0
        breakdown.append(
            {
                "name": "thread_items",
                "label": "sessions/ 投影历史表（重复未压缩存储）",
                "rows": proj_threads,
                "estimated_bytes": logical_bytes,
            }
        )
        if reclaimable_ratio < 0.02 and logical_bytes >= 100 * 1024 * 1024:
            thread_hint = f"（已投影 {proj_threads} 个线程）" if proj_threads > 0 else ""
            summary = (
                f"sessions/ 的 SQLite 投影副本{thread_hint}，空闲页几乎为 0，直接 VACUUM 无效；"
                "建议清理旧 sessions 后备份并移走本文件让 Codex 重建"
            )
        return breakdown, summary

    # 3) OpenCode opencode.db (V1 part 与 V2 session_message 双表检测)
    if "part" in tables and "session_message" in tables:
        v1_bytes = 0
        v2_bytes = 0
        v1_rows = 0
        v2_rows = 0
        # 仅在 4GB 以内快速统计 payload 体积，避免超大库长时间扫描
        try:
            if logical_bytes <= 4 * 1024 * 1024 * 1024:
                r1 = cur.execute("SELECT COUNT(*), COALESCE(SUM(LENGTH(data)), 0) FROM part;").fetchone()
                v1_rows, v1_bytes = int(r1[0]), int(r1[1])
                r2 = cur.execute("SELECT COUNT(*), COALESCE(SUM(LENGTH(data)), 0) FROM session_message;").fetchone()
                v2_rows, v2_bytes = int(r2[0]), int(r2[1])
            else:
                v1_rows = int(cur.execute("SELECT COUNT(*) FROM session;").fetchone()[0]) if "session" in tables else 0
                v2_rows = int(cur.execute("SELECT COUNT(*) FROM session_v2;").fetchone()[0]) if "session_v2" in tables else 0
        except sqlite3.Error:
            pass

        if v1_rows > 0:
            breakdown.append(
                {"name": "part (V1)", "label": "V1 旧结构消息块", "rows": v1_rows, "estimated_bytes": v1_bytes}
            )
        if v2_rows > 0:
            breakdown.append(
                {"name": "session_message (V2)", "label": "V2 新结构消息表", "rows": v2_rows, "estimated_bytes": v2_bytes}
            )
        if v1_rows > 0 and v2_rows > 0:
            if v1_bytes > 0 and v2_bytes > 0:
                summary = (
                    f"检测到 V1 (part: {format_bytes(v1_bytes)}) 与 V2 (session_message: {format_bytes(v2_bytes)}) 双表并存，"
                    "确认不再回退旧版后可清理 V1 表再 VACUUM"
                )
            else:
                summary = "检测到 V1 (session/part) 与 V2 (session_v2/session_message) 双表并存"
        return breakdown, summary

    return breakdown, summary


def diagnose_sqlite(path: Path) -> SqliteHealth:
    """对 SQLite 文件执行只读 PRAGMA 与热点健康度诊断."""
    logical_bytes = path.stat().st_size if path.exists() else 0
    wal_path = Path(f"{path}-wal")
    wal_bytes = wal_path.stat().st_size if wal_path.exists() else 0

    if not path.exists() or not path.is_file():
        return SqliteHealth(
            path=str(path),
            page_size=0,
            page_count=0,
            freelist_count=0,
            logical_bytes=0,
            error="文件不存在",
        )

    last_err: str | None = None
    # 先尝试标准只读（可看到 WAL 状态），若数据库被占用锁定则回退到 immutable=1 只读快照
    for immutable in (False, True):
        con = None
        try:
            con = _open_readonly_connection(path, immutable=immutable)
            cur = con.cursor()
            page_size = int(cur.execute("PRAGMA page_size;").fetchone()[0])
            page_count = int(cur.execute("PRAGMA page_count;").fetchone()[0])
            freelist_count = int(cur.execute("PRAGMA freelist_count;").fetchone()[0])
            jm_row = cur.execute("PRAGMA journal_mode;").fetchone()
            journal_mode = str(jm_row[0]) if jm_row else "unknown"
            av_row = cur.execute("PRAGMA auto_vacuum;").fetchone()
            auto_vacuum = int(av_row[0]) if av_row else 0

            total_from_pages = page_size * page_count
            reclaimable_bytes = page_size * freelist_count
            denom = max(total_from_pages, logical_bytes, 1)
            reclaimable_ratio = round(reclaimable_bytes / denom, 4)

            breakdown, diag_summary = _inspect_hotspots(
                cur,
                logical_bytes=logical_bytes,
                reclaimable_bytes=reclaimable_bytes,
                reclaimable_ratio=reclaimable_ratio,
            )

            return SqliteHealth(
                path=str(path),
                page_size=page_size,
                page_count=page_count,
                freelist_count=freelist_count,
                journal_mode=journal_mode,
                logical_bytes=logical_bytes,
                reclaimable_bytes=reclaimable_bytes,
                reclaimable_ratio=reclaimable_ratio,
                wal_bytes=wal_bytes,
                auto_vacuum=auto_vacuum,
                table_breakdown=breakdown,
                diagnosis_summary=diag_summary,
                error=None,
            )
        except sqlite3.Error as exc:
            last_err = str(exc)
        finally:
            if con is not None:
                try:
                    con.close()
                except sqlite3.Error:
                    pass

    return SqliteHealth(
        path=str(path),
        page_size=0,
        page_count=0,
        freelist_count=0,
        logical_bytes=logical_bytes,
        wal_bytes=wal_bytes,
        error=f"只读诊断失败: {last_err}",
    )
