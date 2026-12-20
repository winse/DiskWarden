"""Phase 5 (v2) 测试：多根目录、异常膨胀告警、SQLite 热点诊断、隔离清理、跨盘联接与新版解析器."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from agentvault.adapters import CodexAdapter, CursorAdapter, OpenCodeAdapter
from agentvault.archive import ArchiveSearchEngine, ArchiveStore, ArchiveSyncEngine
from agentvault.config import AgentVaultConfig
from agentvault.models import OptimizationTarget
from agentvault.optimizer import InPlaceOptimizer, PreflightBlockedError
from agentvault.platform_fs import is_reparse_point
from agentvault.preflight import PreflightGuard
from agentvault.scanner import AssetScanner
from agentvault.sqlite_diag import diagnose_sqlite
from tests.helpers import create_mock_workspace


class TestPhase5V2Upgrade(unittest.TestCase):
    def test_safe_quarantine_clear_children_and_undo_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cfg = create_mock_workspace(base)
            vis_dir = cfg.get_override("codex") / "visualizations"
            sample_file = vis_dir / "2026" / "12" / "chart.tmp"
            self.assertTrue(sample_file.is_file())

            guard = PreflightGuard(cfg, process_provider=lambda: set())
            opt = InPlaceOptimizer(cfg, guard=guard)
            target = OptimizationTarget(
                path=str(vis_dir),
                tool_id="codex",
                strategy="safe_quarantine",
                clear_children_only=True,
            )

            # Dry-run 不应修改磁盘
            dry = opt.execute([target], dry_run=True)
            self.assertEqual(dry.items[0].status, "dry_run")
            self.assertTrue(sample_file.is_file())

            # 实际移入隔离区：父目录保留，子项已移走
            diff = opt.execute([target], dry_run=False)
            self.assertEqual(diff.items[0].status, "success")
            self.assertGreater(diff.total_saved_disk_bytes, 0)
            self.assertTrue(vis_dir.is_dir())
            self.assertFalse(sample_file.exists())
            self.assertIsNotNone(diff.items[0].quarantine_path)
            self.assertTrue(Path(diff.items[0].quarantine_path).is_dir())

            # 一键撤销：完整还原回原路径
            undo_diff = opt.undo_operation(diff.operation_id, dry_run=False)
            self.assertEqual(undo_diff.items[0].status, "success")
            self.assertEqual(undo_diff.items[0].strategy, "restore_quarantine")
            self.assertTrue(sample_file.is_file())

            # 不可重复撤销
            with self.assertRaises(ValueError):
                opt.undo_operation(diff.operation_id)

    def test_relocate_junction_and_undo_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cfg = create_mock_workspace(base)
            ag_root = cfg.get_override("antigravity")
            cache_dir = ag_root / "cache"
            cache_file = cache_dir / "tmp_cache.bin"
            orig_bytes = cache_file.read_bytes()

            relocated = base / "moved_storage" / "ag_cache"
            guard = PreflightGuard(cfg, process_provider=lambda: set())
            opt = InPlaceOptimizer(cfg, guard=guard)

            # 目标在源目录内部应被前置风控拦截
            bad_target = OptimizationTarget(
                path=str(cache_dir),
                tool_id="antigravity",
                strategy="relocate_junction",
                destination=str(cache_dir / "nested"),
            )
            with self.assertRaises(PreflightBlockedError):
                opt.execute([bad_target], dry_run=False)

            # 正常迁移并建 Junction
            target = OptimizationTarget(
                path=str(cache_dir),
                tool_id="antigravity",
                strategy="relocate_junction",
                destination=str(relocated),
            )
            diff = opt.execute([target], dry_run=False)
            self.assertEqual(diff.items[0].status, "success")
            self.assertEqual(diff.items[0].relocate_target, str(relocated.resolve()))
            self.assertTrue(is_reparse_point(cache_dir))
            self.assertTrue(relocated.is_dir())
            # 通过原路径（Junction）仍可透明读取原文件
            self.assertEqual((cache_dir / "tmp_cache.bin").read_bytes(), orig_bytes)

            # 重复迁移已是 Junction 的目录应被拦截
            pre_dup = guard.check([target])
            self.assertFalse(pre_dup.can_execute)
            self.assertIn("ALREADY_JUNCTION", {c.code for c in pre_dup.checks})

            # 一键撤销：卸载联接并回迁原位置
            undo_diff = opt.undo_operation(diff.operation_id, dry_run=False)
            self.assertEqual(undo_diff.items[0].status, "success")
            self.assertEqual(undo_diff.items[0].strategy, "restore_junction")
            self.assertFalse(is_reparse_point(cache_dir))
            self.assertFalse(relocated.exists())
            self.assertEqual(cache_file.read_bytes(), orig_bytes)

    def test_cursor_streaming_bubbles_and_hotspots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cursor_full = base / "Cursor"
            (cursor_full / "User" / "globalStorage").mkdir(parents=True)
            (cursor_full / "snapshots" / "codebases").mkdir(parents=True)
            (cursor_full / "snapshots" / "codebases" / "dump.bin").write_bytes(b"S" * 4096)

            dot_cursor = base / ".cursor"
            (dot_cursor / "extensions" / "anthropic.claude-code-2.1.325-win32-x64").mkdir(parents=True)
            (dot_cursor / "extensions" / "anthropic.claude-code-2.1.353-win32-x64").mkdir(parents=True)

            dbp = cursor_full / "User" / "globalStorage" / "state.vscdb"
            con = sqlite3.connect(str(dbp))
            con.execute("CREATE TABLE cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB);")
            con.execute(
                "INSERT INTO cursorDiskKV VALUES (?, ?);",
                ("composerData:cid_stream", json.dumps({"name": "流式气泡会话", "createdAt": 1734000000000})),
            )
            con.execute(
                "INSERT INTO cursorDiskKV VALUES (?, ?);",
                ("bubbleId:cid_stream:001", json.dumps({"type": 1, "text": "帮我验证流式索引查询"})),
            )
            con.execute(
                "INSERT INTO cursorDiskKV VALUES (?, ?);",
                ("bubbleId:cid_stream:002", json.dumps({"type": 2, "text": "已通过范围索引按需加载，不再 OOM"})),
            )
            con.execute(
                "INSERT INTO cursorDiskKV VALUES (?, ?);",
                ("agentKv:cid_stream:blob1", json.dumps({"payload": "Z" * 2048})),
            )
            con.commit()
            con.close()

            health = diagnose_sqlite(dbp)
            self.assertIsNone(health.error)
            names = {b["name"] for b in health.table_breakdown}
            self.assertIn("bubbleId:", names)
            self.assertIn("agentKv:", names)

            adapter = CursorAdapter()
            sessions = list(adapter.parse_source_file(dbp, cursor_full))
            self.assertEqual(len(sessions), 1)
            self.assertEqual(sessions[0].title, "流式气泡会话")
            self.assertEqual(len(sessions[0].messages), 2)
            self.assertIn("不再 OOM", sessions[0].messages[1].content)

            cfg = AgentVaultConfig(
                data_dir=base / "vault_data",
                tool_path_overrides={"cursor": cursor_full},
                extra_root_overrides={"cursor": [dot_cursor]},
                large_file_threshold_bytes=1024,
            )
            report = AssetScanner(cfg).scan_all(tool_ids=["cursor"])
            cursor_node = report.tools[0]
            child_names = {c.name for c in cursor_node.children}
            self.assertIn("snapshots", child_names)
            self.assertIn("globalStorage", child_names)
            self.assertIn(".cursor", child_names)
            snap_node = next(c for c in cursor_node.children if c.name == "snapshots")
            self.assertEqual(snap_node.cleanup_tier, "safe")

    def test_codex_v2_thread_items_and_opencode_v1_v2_and_legacy_storage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            # 1) Codex 2026 thread_history_1.sqlite (thread_turns + thread_items)
            codex_dir = base / ".codex"
            codex_dir.mkdir(parents=True)
            th_db = codex_dir / "thread_history_1.sqlite"
            con = sqlite3.connect(str(th_db))
            con.execute("CREATE TABLE thread_turns (thread_id TEXT, turn_id TEXT);")
            con.execute(
                "CREATE TABLE thread_items (thread_id TEXT, turn_id TEXT, item_id TEXT, "
                "rollout_ordinal INTEGER, created_at_ms INTEGER, item_json TEXT, item_type TEXT);"
            )
            con.execute("CREATE TABLE thread_history_projection_state (thread_id TEXT PRIMARY KEY);")
            con.execute("INSERT INTO thread_history_projection_state VALUES ('t-v2-01');")
            con.execute(
                "INSERT INTO thread_items VALUES (?, ?, ?, ?, ?, ?, ?);",
                (
                    "t-v2-01",
                    "turn-1",
                    "item-1",
                    1,
                    1785909545135,
                    json.dumps({"type": "userMessage", "content": [{"type": "text", "text": "Codex V2 线程表解析测试"}]}),
                    "userMessage",
                ),
            )
            con.execute(
                "INSERT INTO thread_items VALUES (?, ?, ?, ?, ?, ?, ?);",
                (
                    "t-v2-01",
                    "turn-1",
                    "item-2",
                    2,
                    1785909555135,
                    json.dumps({"type": "agentMessage", "text": "已成功解析 thread_items 表！"}),
                    "agentMessage",
                ),
            )
            con.commit()
            con.close()

            th_health = diagnose_sqlite(th_db)
            self.assertTrue(any(b["name"] == "thread_items" for b in th_health.table_breakdown))
            cx_sessions = list(CodexAdapter().parse_source_file(th_db, codex_dir))
            self.assertEqual(len(cx_sessions), 1)
            self.assertEqual(len(cx_sessions[0].messages), 2)

            # 2) OpenCode V1 + V2 dual tables + stale storage/ detection
            oc_dir = base / "opencode"
            (oc_dir / "storage" / "part").mkdir(parents=True)
            old_json = oc_dir / "storage" / "part" / "old.json"
            old_json.write_text("{}", encoding="utf-8")
            old_ts = time.time() - 60 * 86400
            os.utime(old_json, (old_ts, old_ts))

            oc_db = oc_dir / "opencode.db"
            con = sqlite3.connect(str(oc_db))
            con.execute("CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT, title TEXT, time_created INT, time_updated INT);")
            con.execute("CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INT, data TEXT);")
            con.execute("CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_created INT, data TEXT);")
            con.execute("CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT, time_created INT, time_updated INT);")
            con.execute("CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT, seq INT, time_created INT, data TEXT);")

            con.execute("INSERT INTO session VALUES ('s1', 'E:/proj', 'OpenCode V1 会话', 1769149878873, 1769150382218);")
            con.execute("INSERT INTO message VALUES ('m1', 's1', 1769149878873, ?);", (json.dumps({"role": "user"}),))
            con.execute("INSERT INTO part VALUES ('p1', 'm1', 's1', 1769149878873, ?);", (json.dumps({"type": "text", "text": "V1 旧表文本"}),))

            con.execute("INSERT INTO session_v2 VALUES ('s2', 'E:/proj2', 'OpenCode V2 会话', 1789987792724, 1790005617137);")
            con.execute("INSERT INTO session_message VALUES ('sm1', 's2', 'user', 0, 1789988741209, ?);", (json.dumps({"text": "V2 新表文本"}),))
            con.commit()
            con.close()

            oc_health = diagnose_sqlite(oc_db)
            self.assertIn("双表并存", oc_health.diagnosis_summary)
            oc_sessions = list(OpenCodeAdapter().parse_source_file(oc_db, oc_dir))
            self.assertEqual(len(oc_sessions), 2)

            cfg = AgentVaultConfig(
                data_dir=base / "vault_data",
                tool_path_overrides={"opencode": oc_dir},
            )
            rep = AssetScanner(cfg).scan_all(tool_ids=["opencode"])
            storage_node = next(c for c in rep.tools[0].children if c.name == "storage")
            self.assertEqual(storage_node.cleanup_tier, "safe")
            self.assertTrue(any("迁移遗留" in w for w in storage_node.bloat_warnings))

    def test_antigravity_and_workbuddy_archive_search(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = create_mock_workspace(Path(tmp))
            store = ArchiveStore(cfg.archive_db_path)
            ArchiveSyncEngine(cfg, store=store).sync(tool_ids=["antigravity", "workbuddy"])
            search = ArchiveSearchEngine(store)

            ag_hits = search.search_messages("scratch", tool_id="antigravity")
            self.assertEqual(ag_hits["total"], 1)
            wb_hits = search.search_messages("会议纪要", tool_id="workbuddy")
            self.assertEqual(wb_hits["total"], 1)


if __name__ == "__main__":
    unittest.main()
