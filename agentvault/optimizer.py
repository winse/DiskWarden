"""Phase 2/v2: 空间优化执行器 (InPlaceOptimizer).

支持五大策略与全链路可撤销：
  - ntfs_compress / ntfs_decompress：Windows NTFS 透明压缩与一键解压还原
  - sqlite_vacuum：SQLite 原地重组，回收 freelist 空闲页
  - safe_quarantine / restore_quarantine：安全隔离清理（移入隔离区，支持一键完整还原）
  - relocate_junction / restore_junction：跨盘迁移 + NTFS 目录联接，支持一键回迁还原
"""

from __future__ import annotations

import shutil
import sqlite3
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, List, Optional, Tuple

from .config import AgentVaultConfig
from .diff_store import DiffStore
from .models import DiffItem, DiffReport, OptimizationTarget, PreflightReport
from .platform_fs import (
    create_directory_junction,
    get_dir_size_info,
    get_file_size_info,
    is_reparse_point,
    is_windows,
    move_path_cross_volume,
    remove_directory_junction,
)
from .preflight import PreflightGuard

REVERSIBLE_STRATEGIES = ("ntfs_compress", "safe_quarantine", "relocate_junction")


class PreflightBlockedError(RuntimeError):
    """当存在未通过的硬性前置条件 (blocker) 时抛出."""

    def __init__(self, report: PreflightReport) -> None:
        self.report = report
        reasons = [c.title for c in report.checks if c.severity == "blocker" and not c.passed]
        super().__init__(f"前置风控未通过 ({report.blocker_count} 项阻断): " + "; ".join(reasons))


class InPlaceOptimizer:
    """多策略安全空间优化器（原地优化 + 可逆隔离清理 + 可逆跨盘迁移联接）."""

    def __init__(
        self,
        config: Optional[AgentVaultConfig] = None,
        guard: Optional[PreflightGuard] = None,
        diff_store: Optional[DiffStore] = None,
        compact_runner: Optional[Callable[[Path, bool], Tuple[bool, str]]] = None,
    ) -> None:
        self.config = config or AgentVaultConfig()
        self.guard = guard or PreflightGuard(self.config)
        self.diff_store = diff_store or DiffStore(self.config.history_db_path)
        self._compact_runner = compact_runner or self._run_windows_compact

    def preflight(self, targets: Iterable[OptimizationTarget]) -> PreflightReport:
        return self.guard.check(targets)

    def execute(
        self,
        targets: Iterable[OptimizationTarget],
        dry_run: bool = False,
        force_skip_preflight: bool = False,
    ) -> DiffReport:
        target_list = list(targets)
        if not force_skip_preflight:
            pre = self.guard.check(target_list)
            if not pre.can_execute and not dry_run:
                raise PreflightBlockedError(pre)

        op_id = f"op_{datetime.now(tz=timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        t0 = time.perf_counter()
        diff_items: List[DiffItem] = []

        for idx, target in enumerate(target_list):
            diff_items.append(self._execute_single(target, op_id=op_id, idx=idx, dry_run=dry_run))

        total_duration = round(time.perf_counter() - t0, 3)
        tot_b_log = sum(i.before_logical_bytes for i in diff_items)
        tot_b_disk = sum(i.before_disk_bytes for i in diff_items)
        tot_a_log = sum(i.after_logical_bytes for i in diff_items)
        tot_a_disk = sum(i.after_disk_bytes for i in diff_items)
        tot_saved = tot_b_disk - tot_a_disk
        tot_pct = round((tot_saved / tot_b_disk) * 100.0, 2) if tot_b_disk > 0 else 0.0

        report = DiffReport(
            operation_id=op_id,
            created_at=datetime.now(tz=timezone.utc).isoformat(),
            dry_run=dry_run,
            total_before_logical_bytes=tot_b_log,
            total_before_disk_bytes=tot_b_disk,
            total_after_logical_bytes=tot_a_log,
            total_after_disk_bytes=tot_a_disk,
            total_saved_disk_bytes=tot_saved,
            total_saved_percent=tot_pct,
            total_duration_seconds=total_duration,
            items=diff_items,
        )
        self.diff_store.save_report(report)
        return report

    def undo_operation(self, operation_id: str, dry_run: bool = False) -> DiffReport:
        """对历史记录中可逆操作（NTFS 压缩 / 隔离清理 / 跨盘迁移联接）一键执行撤销还原."""
        original = self.diff_store.get_report(operation_id)
        if original is None:
            raise ValueError(f"未找到操作记录: {operation_id}")

        undo_targets: List[OptimizationTarget] = []
        for item in original.items:
            if item.status != "success" or item.undone:
                continue
            if item.strategy == "ntfs_compress":
                undo_targets.append(
                    OptimizationTarget(path=item.path, tool_id=item.tool_id, strategy="ntfs_decompress")
                )
            elif item.strategy == "safe_quarantine" and item.quarantine_path:
                undo_targets.append(
                    OptimizationTarget(
                        path=item.path,
                        tool_id=item.tool_id,
                        strategy="restore_quarantine",
                        destination=item.quarantine_path,
                        clear_children_only=item.clear_children_only,
                    )
                )
            elif item.strategy == "relocate_junction" and item.relocate_target:
                undo_targets.append(
                    OptimizationTarget(
                        path=item.path,
                        tool_id=item.tool_id,
                        strategy="restore_junction",
                        destination=item.relocate_target,
                    )
                )

        if not undo_targets:
            raise ValueError(f"操作 {operation_id} 中没有可撤销的记录（仅支持未撤销的压缩/隔离/迁移项）")

        undo_report = self.execute(undo_targets, dry_run=dry_run)
        if not dry_run:
            self.diff_store.mark_undone(operation_id)
        return undo_report

    def _measure_path(self, path: Path) -> Tuple[int, int]:
        if not path.exists():
            return 0, 0
        if is_reparse_point(path):
            # 目录联接自身在原盘不占实体数据块
            return 0, 0
        if path.is_file():
            info = get_file_size_info(path)
            return info.logical_bytes, info.disk_bytes
        logical, disk, _cnt, _comp = get_dir_size_info(path)
        return logical, disk

    def _execute_single(
        self,
        target: OptimizationTarget,
        op_id: str,
        idx: int,
        dry_run: bool,
    ) -> DiffItem:
        path = Path(target.path)
        b_log, b_disk = self._measure_path(path)
        t0 = time.perf_counter()
        reversible = target.strategy in (
            "ntfs_compress",
            "ntfs_decompress",
            "safe_quarantine",
            "restore_quarantine",
            "relocate_junction",
            "restore_junction",
        )

        if dry_run:
            est_after_disk = 0 if target.strategy in ("safe_quarantine", "relocate_junction") else b_disk
            est_saved = b_disk - est_after_disk
            est_pct = round((est_saved / b_disk) * 100.0, 2) if b_disk > 0 else 0.0
            return DiffItem(
                path=str(path),
                tool_id=target.tool_id,
                strategy=target.strategy,
                reversible=reversible,
                status="dry_run",
                before_logical_bytes=b_log,
                before_disk_bytes=b_disk,
                after_logical_bytes=b_log if target.strategy != "safe_quarantine" else 0,
                after_disk_bytes=est_after_disk,
                saved_disk_bytes=est_saved,
                saved_percent=est_pct,
                compression_ratio=round(b_log / b_disk, 3) if b_disk > 0 else 1.0,
                duration_seconds=round(time.perf_counter() - t0, 3),
                message="演练模式（Dry-Run）：未修改任何磁盘文件",
                clear_children_only=target.clear_children_only,
            )

        status = "success"
        message = ""
        quarantine_path: Optional[str] = None
        relocate_target: Optional[str] = None
        a_log_override: Optional[int] = None
        a_disk_override: Optional[int] = None

        try:
            if target.strategy == "ntfs_compress":
                ok, message = self._compact_runner(path, True)
                status = "success" if ok else "failed"
            elif target.strategy == "ntfs_decompress":
                ok, message = self._compact_runner(path, False)
                status = "success" if ok else "failed"
            elif target.strategy == "sqlite_vacuum":
                ok, message = self._run_sqlite_vacuum(path)
                status = "success" if ok else "failed"
            elif target.strategy == "safe_quarantine":
                q_dest, message = self._run_safe_quarantine(target, op_id=op_id, idx=idx)
                quarantine_path = str(q_dest)
            elif target.strategy == "restore_quarantine":
                message = self._run_restore_quarantine(target)
            elif target.strategy == "relocate_junction":
                dest, message = self._run_relocate_junction(target)
                relocate_target = str(dest)
                # 原盘空间已释放，逻辑数据仍完整保留在联接目标处
                a_log_override = b_log
                a_disk_override = 0
            elif target.strategy == "restore_junction":
                message = self._run_restore_junction(target)
            else:
                status = "failed"
                message = f"不支持的优化策略: {target.strategy}"
        except Exception as exc:
            status = "failed"
            message = f"执行异常: {exc}"

        if a_log_override is not None and a_disk_override is not None and status == "success":
            a_log, a_disk = a_log_override, a_disk_override
        else:
            a_log, a_disk = self._measure_path(path)
        saved = b_disk - a_disk
        saved_pct = round((saved / b_disk) * 100.0, 2) if b_disk > 0 else 0.0
        comp_ratio = round(a_log / a_disk, 3) if a_disk > 0 else 1.0
        duration = round(time.perf_counter() - t0, 3)

        return DiffItem(
            path=str(path),
            tool_id=target.tool_id,
            strategy=target.strategy,
            reversible=reversible,
            status=status,
            before_logical_bytes=b_log,
            before_disk_bytes=b_disk,
            after_logical_bytes=a_log,
            after_disk_bytes=a_disk,
            saved_disk_bytes=saved,
            saved_percent=saved_pct,
            compression_ratio=comp_ratio,
            duration_seconds=duration,
            message=message,
            quarantine_path=quarantine_path,
            relocate_target=relocate_target,
            clear_children_only=target.clear_children_only,
        )

    def _run_safe_quarantine(self, target: OptimizationTarget, op_id: str, idx: int) -> Tuple[Path, str]:
        src = Path(target.path)
        q_root = Path(target.destination).expanduser() if target.destination else self.config.resolved_quarantine_dir
        safe_name = f"{idx:02d}_{target.tool_id}_{src.name}".replace(":", "_")
        q_dest = q_root / op_id / safe_name

        if target.clear_children_only and src.is_dir():
            q_dest.mkdir(parents=True, exist_ok=True)
            moved = 0
            for child in list(src.iterdir()):
                if is_reparse_point(child):
                    continue
                move_path_cross_volume(child, q_dest / child.name)
                moved += 1
            return q_dest, f"已将目录内 {moved} 项安全移入隔离区: {q_dest}"

        move_path_cross_volume(src, q_dest)
        return q_dest, f"已安全移入隔离区: {q_dest}"

    def _run_restore_quarantine(self, target: OptimizationTarget) -> str:
        orig = Path(target.path)
        if not target.destination:
            raise ValueError("缺少隔离区源路径 (destination)")
        q_src = Path(target.destination)
        if not q_src.exists():
            raise FileNotFoundError(f"隔离区副本不存在: {q_src}")

        if target.clear_children_only and q_src.is_dir():
            orig.mkdir(parents=True, exist_ok=True)
            restored = 0
            for child in list(q_src.iterdir()):
                move_path_cross_volume(child, orig / child.name)
                restored += 1
            shutil.rmtree(q_src, ignore_errors=True)
            return f"已从隔离区还原 {restored} 项至: {orig}"

        move_path_cross_volume(q_src, orig)
        return f"已从隔离区完整还原至: {orig}"

    def _run_relocate_junction(self, target: OptimizationTarget) -> Tuple[Path, str]:
        src = Path(target.path)
        if not target.destination:
            raise ValueError("缺少跨盘迁移目标路径 (destination)")
        dest = Path(target.destination).expanduser().resolve()
        move_path_cross_volume(src, dest)
        try:
            create_directory_junction(src, dest)
        except Exception:
            # 若建立联接失败，立即尝试回滚原数据
            if not src.exists() and dest.exists():
                move_path_cross_volume(dest, src)
            raise
        return dest, f"已迁移至 {dest} 并在原路径建立透明目录联接"

    def _run_restore_junction(self, target: OptimizationTarget) -> str:
        link_path = Path(target.path)
        if not target.destination:
            raise ValueError("缺少迁移目标路径 (destination)")
        rel_src = Path(target.destination)
        remove_directory_junction(link_path)
        move_path_cross_volume(rel_src, link_path)
        return f"已卸载目录联接并将数据回迁至: {link_path}"

    @staticmethod
    def _run_windows_compact(path: Path, compress: bool) -> Tuple[bool, str]:
        if not is_windows():
            return False, "当前操作系统不支持 Windows NTFS compact 命令"
        flag = "/c" if compress else "/u"
        if path.is_dir():
            cmd = ["compact", flag, f"/s:{path}", "/i", "/q"]
        else:
            cmd = ["compact", flag, "/i", "/q", str(path)]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode == 0:
            action = "NTFS 压缩完成" if compress else "NTFS 解压还原完成"
            return True, f"{action}: {proc.stdout.strip()[:200]}"
        err = (proc.stderr or proc.stdout).strip()
        return False, f"compact 返回错误码 {proc.returncode}: {err[:200]}"

    @staticmethod
    def _run_sqlite_vacuum(db_path: Path) -> Tuple[bool, str]:
        con = sqlite3.connect(str(db_path), timeout=5.0)
        try:
            con.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            con.execute("VACUUM;")
            return True, "SQLite VACUUM 重组完成，空闲页已回收"
        finally:
            con.close()
