"""Phase 2/v2: 前置风控面板 (Pre-flight Guard).

执行空间优化（NTFS 压缩 / SQLite VACUUM / 安全隔离清理 / 跨盘迁移联接）前强制校验，
未通过硬性条件 (blocker) 时禁止执行：
  1. 进程占用检测：扫描全部 6 大工具活动进程
  2. 磁盘空间检测：VACUUM 同盘 1.2x、跨盘隔离/迁移目标盘空间校验
  3. 权限与路径安全校验：防止重复联接、迁入自身子目录、无写入权限
  4. SQLite 低空闲页预警：避免在 freelist=0 时盲目跑无效 VACUUM
  5. 副作用与可逆性明示
"""

from __future__ import annotations

import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, List, Optional, Set

from .adapters import get_adapter
from .config import AgentVaultConfig
from .models import (
    OptimizationTarget,
    PreflightCheckItem,
    PreflightReport,
    SideEffectNotice,
)
from .platform_fs import (
    check_write_permission,
    format_bytes,
    get_dir_size_info,
    get_free_disk_bytes,
    is_reparse_point,
    is_windows,
    same_volume,
)
from .sqlite_diag import diagnose_sqlite, is_sqlite_file

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None


def list_running_process_names() -> Set[str]:
    """返回当前系统运行中的进程名集合（小写）."""
    names: Set[str] = set()
    if psutil is not None:
        for proc in psutil.process_iter(["name"]):
            try:
                pname = proc.info.get("name")
                if pname:
                    names.add(str(pname).lower())
            except Exception:
                continue
        return names

    try:
        if os.name == "nt":
            out = subprocess.check_output(
                ["tasklist", "/FO", "CSV", "/NH"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            for line in out.splitlines():
                line = line.strip()
                if line.startswith('"'):
                    first = line.split('"', 2)[1]
                    if first:
                        names.add(first.lower())
        else:
            out = subprocess.check_output(
                ["ps", "-eo", "comm="],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            for line in out.splitlines():
                val = line.strip()
                if val:
                    names.add(Path(val).name.lower())
    except Exception:
        pass
    return names


def _estimate_target_bytes(path: Path) -> int:
    if not path.exists():
        return 0
    if path.is_file():
        try:
            return path.stat().st_size
        except OSError:
            return 0
    _log, disk, _cnt, _comp = get_dir_size_info(path)
    return disk


def _is_subpath(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


class PreflightGuard:
    """执行前风险与前置条件校验器."""

    def __init__(
        self,
        config: Optional[AgentVaultConfig] = None,
        process_provider: Optional[Callable[[], Set[str]]] = None,
        free_space_provider: Optional[Callable[[Path], int]] = None,
    ) -> None:
        self.config = config or AgentVaultConfig()
        self._process_provider = process_provider or list_running_process_names
        self._free_space_provider = free_space_provider or get_free_disk_bytes

    def check(self, targets: Iterable[OptimizationTarget]) -> PreflightReport:
        target_list = list(targets)
        checks: List[PreflightCheckItem] = []

        if not target_list:
            checks.append(
                PreflightCheckItem(
                    code="NO_TARGETS",
                    category="target",
                    severity="blocker",
                    passed=False,
                    title="未勾选任何优化目标",
                    detail="请至少勾选一个工具目录或数据库文件后再执行预检。",
                )
            )
            return self._finalize(checks, [], target_list)

        running_procs = self._process_provider()
        checked_tools: Set[str] = set()
        used_strategies: Set[str] = set()

        for item in target_list:
            tpath = Path(item.path)
            used_strategies.add(item.strategy)

            # 进程占用检测（同一工具只检查一次）
            if item.tool_id not in checked_tools:
                checked_tools.add(item.tool_id)
                adapter = get_adapter(item.tool_id)
                expected_procs = adapter.process_names if adapter else []
                seen_lower: Set[str] = set()
                matched: List[str] = []
                for p in expected_procs:
                    pl = p.lower()
                    if pl in running_procs and pl not in seen_lower:
                        seen_lower.add(pl)
                        matched.append(p)
                if matched:
                    checks.append(
                        PreflightCheckItem(
                            code="PROCESS_RUNNING",
                            category="process",
                            severity="blocker",
                            passed=False,
                            title=f"检测到 {adapter.display_name if adapter else item.tool_id} 正在运行",
                            detail=(
                                f"活动进程: {', '.join(matched)}。"
                                "为避免文件句柄锁定、移动中断或 SQLite 损坏，请先完全退出对应工具后再执行。"
                            ),
                            target_path=str(tpath),
                        )
                    )
                else:
                    checks.append(
                        PreflightCheckItem(
                            code="PROCESS_CLEAR",
                            category="process",
                            severity="ok",
                            passed=True,
                            title=f"{adapter.display_name if adapter else item.tool_id} 进程未占用",
                            detail="未检测到相关客户端活动进程，可安全操作。",
                            target_path=str(tpath),
                        )
                    )

            # 还原类策略的特殊校验
            if item.strategy == "restore_quarantine":
                q_src = Path(item.destination) if item.destination else None
                if q_src is None or not q_src.exists():
                    checks.append(
                        PreflightCheckItem(
                            code="QUARANTINE_MISSING",
                            category="target",
                            severity="blocker",
                            passed=False,
                            title=f"隔离区副本不存在: {tpath.name}",
                            detail=f"隔离路径 {q_src} 已不存在或已被手动清理，无法还原。",
                            target_path=str(tpath),
                        )
                    )
                continue

            if item.strategy == "restore_junction":
                rel_src = Path(item.destination) if item.destination else None
                if rel_src is None or not rel_src.exists():
                    checks.append(
                        PreflightCheckItem(
                            code="RELOCATE_SOURCE_MISSING",
                            category="target",
                            severity="blocker",
                            passed=False,
                            title=f"迁移目标目录不存在: {tpath.name}",
                            detail=f"迁移后的数据目录 {rel_src} 不存在，无法回迁。",
                            target_path=str(tpath),
                        )
                    )
                elif not is_reparse_point(tpath):
                    checks.append(
                        PreflightCheckItem(
                            code="NOT_A_JUNCTION",
                            category="target",
                            severity="blocker",
                            passed=False,
                            title=f"原路径并非目录联接: {tpath.name}",
                            detail=f"路径 {tpath} 不是 Junction/符号链接，拒绝自动覆盖。",
                            target_path=str(tpath),
                        )
                    )
                continue

            if not tpath.exists():
                checks.append(
                    PreflightCheckItem(
                        code="TARGET_MISSING",
                        category="target",
                        severity="blocker",
                        passed=False,
                        title=f"目标路径不存在: {tpath.name}",
                        detail=f"路径 {tpath} 不存在或已被移动。",
                        target_path=str(tpath),
                    )
                )
                continue

            if item.strategy == "sqlite_vacuum" and not is_sqlite_file(tpath):
                checks.append(
                    PreflightCheckItem(
                        code="NOT_SQLITE",
                        category="target",
                        severity="blocker",
                        passed=False,
                        title=f"非有效 SQLite 文件: {tpath.name}",
                        detail="SQLite VACUUM 仅适用于有效的 .sqlite / .db / .vscdb 数据库文件。",
                        target_path=str(tpath),
                    )
                )
                continue

            perm_ok, perm_msg = check_write_permission(tpath)
            checks.append(
                PreflightCheckItem(
                    code="PERMISSION_OK" if perm_ok else "PERMISSION_DENIED",
                    category="permission",
                    severity="ok" if perm_ok else "blocker",
                    passed=perm_ok,
                    title=f"权限校验: {tpath.name}",
                    detail=perm_msg,
                    target_path=str(tpath),
                )
            )

            if item.strategy == "sqlite_vacuum":
                db_size = tpath.stat().st_size
                required = int(db_size * self.config.vacuum_free_space_multiplier)
                free_bytes = self._free_space_provider(tpath)
                if free_bytes < required:
                    checks.append(
                        PreflightCheckItem(
                            code="DISK_SPACE_INSUFFICIENT",
                            category="disk_space",
                            severity="blocker",
                            passed=False,
                            title=f"同盘符剩余空间不足 ({tpath.name})",
                            detail=(
                                f"VACUUM 需预留数据库体积的 {self.config.vacuum_free_space_multiplier}x 空间"
                                f"（需 {format_bytes(required)}，当前剩余 {format_bytes(free_bytes)}）。"
                            ),
                            target_path=str(tpath),
                        )
                    )
                else:
                    checks.append(
                        PreflightCheckItem(
                            code="DISK_SPACE_OK",
                            category="disk_space",
                            severity="ok",
                            passed=True,
                            title=f"磁盘剩余空间充足 ({tpath.name})",
                            detail=(
                                f"当前剩余 {format_bytes(free_bytes)}，"
                                f"满足 VACUUM 所需的 {format_bytes(required)} (1.2x)。"
                            ),
                            target_path=str(tpath),
                        )
                    )

                health = diagnose_sqlite(tpath)
                if (
                    health.error is None
                    and health.logical_bytes >= 50 * 1024 * 1024
                    and health.reclaimable_ratio < 0.01
                ):
                    checks.append(
                        PreflightCheckItem(
                            code="SQLITE_LOW_FREELIST",
                            category="target",
                            severity="warning",
                            passed=True,
                            title=f"空闲页极少，直接 VACUUM 几乎无法缩容 ({tpath.name})",
                            detail=health.diagnosis_summary
                            or f"当前 freelist 仅 {format_bytes(health.reclaimable_bytes)}，建议先清理旧记录再执行 VACUUM。",
                            target_path=str(tpath),
                        )
                    )

            if item.strategy == "safe_quarantine":
                if is_reparse_point(tpath):
                    checks.append(
                        PreflightCheckItem(
                            code="TARGET_IS_JUNCTION",
                            category="target",
                            severity="blocker",
                            passed=False,
                            title=f"目标为目录联接，禁止直接隔离 ({tpath.name})",
                            detail="请先确认该联接指向的真实目录，避免误操作联接节点。",
                            target_path=str(tpath),
                        )
                    )
                    continue
                q_root = Path(item.destination).expanduser() if item.destination else self.config.resolved_quarantine_dir
                if not same_volume(tpath, q_root):
                    sz = item.estimated_bytes if item.estimated_bytes is not None else _estimate_target_bytes(tpath)
                    req = int(sz * 1.05)
                    free_q = self._free_space_provider(q_root)
                    if req > 0 and free_q < req:
                        checks.append(
                            PreflightCheckItem(
                                code="DISK_SPACE_INSUFFICIENT",
                                category="disk_space",
                                severity="blocker",
                                passed=False,
                                title=f"隔离区目标盘空间不足 ({tpath.name})",
                                detail=(
                                    f"跨盘移入隔离区 {q_root} 需至少 {format_bytes(req)}，"
                                    f"当前剩余 {format_bytes(free_q)}。"
                                ),
                                target_path=str(tpath),
                            )
                        )
                    else:
                        checks.append(
                            PreflightCheckItem(
                                code="QUARANTINE_SPACE_OK",
                                category="disk_space",
                                severity="ok",
                                passed=True,
                                title=f"隔离区空间校验通过 ({tpath.name})",
                                detail=f"将移入隔离区 {q_root}（目标盘剩余 {format_bytes(free_q)}）。",
                                target_path=str(tpath),
                            )
                        )

            if item.strategy == "relocate_junction":
                if not tpath.is_dir():
                    checks.append(
                        PreflightCheckItem(
                            code="NOT_A_DIRECTORY",
                            category="target",
                            severity="blocker",
                            passed=False,
                            title=f"跨盘联接仅支持目录 ({tpath.name})",
                            detail="NTFS Junction 只能作用于文件夹，请勾选目录节点而非单个文件。",
                            target_path=str(tpath),
                        )
                    )
                    continue
                if is_reparse_point(tpath):
                    checks.append(
                        PreflightCheckItem(
                            code="ALREADY_JUNCTION",
                            category="target",
                            severity="blocker",
                            passed=False,
                            title=f"目标已是目录联接 ({tpath.name})",
                            detail=f"目录 {tpath} 已经迁移并建立 Junction，无需重复迁移。",
                            target_path=str(tpath),
                        )
                    )
                    continue
                if not item.destination or not item.destination.strip():
                    checks.append(
                        PreflightCheckItem(
                            code="DEST_REQUIRED",
                            category="target",
                            severity="blocker",
                            passed=False,
                            title=f"缺少跨盘迁移目标路径 ({tpath.name})",
                            detail="请指定目标盘的新目录路径（如 E:\\AgentVault-Moved\\antigravity）。",
                            target_path=str(tpath),
                        )
                    )
                    continue
                dest = Path(item.destination).expanduser()
                if _is_subpath(dest, tpath):
                    checks.append(
                        PreflightCheckItem(
                            code="DEST_INSIDE_SOURCE",
                            category="target",
                            severity="blocker",
                            passed=False,
                            title=f"目标路径不能位于源目录内部 ({tpath.name})",
                            detail=f"禁止将 {tpath} 移动到其自身子目录 {dest}。",
                            target_path=str(tpath),
                        )
                    )
                    continue
                if dest.exists() and (dest.is_file() or any(dest.iterdir())):
                    checks.append(
                        PreflightCheckItem(
                            code="DEST_NOT_EMPTY",
                            category="target",
                            severity="blocker",
                            passed=False,
                            title=f"迁移目标路径已存在且非空 ({dest.name})",
                            detail=f"请指定一个新的空路径：{dest} 中已有文件。",
                            target_path=str(tpath),
                        )
                    )
                    continue
                if not same_volume(tpath, dest):
                    sz = item.estimated_bytes if item.estimated_bytes is not None else _estimate_target_bytes(tpath)
                    req = int(sz * 1.1)
                    free_d = self._free_space_provider(dest)
                    if req > 0 and free_d < req:
                        checks.append(
                            PreflightCheckItem(
                                code="DISK_SPACE_INSUFFICIENT",
                                category="disk_space",
                                severity="blocker",
                                passed=False,
                                title=f"目标盘剩余空间不足 ({tpath.name})",
                                detail=(
                                    f"迁移至 {dest} 需至少 {format_bytes(req)} (1.1x)，"
                                    f"当前剩余 {format_bytes(free_d)}。"
                                ),
                                target_path=str(tpath),
                            )
                        )
                    else:
                        checks.append(
                            PreflightCheckItem(
                                code="RELOCATE_SPACE_OK",
                                category="disk_space",
                                severity="ok",
                                passed=True,
                                title=f"迁移目标盘空间充足 ({tpath.name})",
                                detail=f"将迁至 {dest} 并建透明联接（目标盘剩余 {format_bytes(free_d)}）。",
                                target_path=str(tpath),
                            )
                        )

            if item.strategy in ("ntfs_compress", "ntfs_decompress") and not is_windows():
                checks.append(
                    PreflightCheckItem(
                        code="NON_WINDOWS_NTFS",
                        category="platform",
                        severity="warning",
                        passed=True,
                        title="当前为非 Windows 环境",
                        detail="NTFS 透明压缩 (compact.exe) 仅在 Windows NTFS 分区生效；非 Windows 环境仅支持 Dry-Run 演练。",
                        target_path=str(tpath),
                    )
                )

        side_effects = self._build_side_effects(used_strategies)
        return self._finalize(checks, side_effects, target_list)

    @staticmethod
    def _build_side_effects(strategies: Set[str]) -> List[SideEffectNotice]:
        notices: List[SideEffectNotice] = []
        if "ntfs_compress" in strategies:
            notices.append(
                SideEffectNotice(
                    strategy="ntfs_compress",
                    reversible=True,
                    reversibility_label="100% 可逆（支持一键 compact /u 解压还原）",
                    summary="原地启用 Windows NTFS 透明压缩，不修改路径、不删除任何数据。",
                    details=[
                        "对纯文本 JSONL / 日志 / SQLite 压缩比高（通常可省 50%–75%），对已压缩的 .zst / .jpg / .jar 收益较小。",
                        "对目录开启 NTFS 压缩后，后续新建文件会自动继承压缩属性。",
                        "任何时候均可在操作历史中点击“一键撤销”解压还原。",
                    ],
                )
            )
        if "ntfs_decompress" in strategies:
            notices.append(
                SideEffectNotice(
                    strategy="ntfs_decompress",
                    reversible=True,
                    reversibility_label="100% 可逆（可随时重新启用压缩）",
                    summary="移除目标文件/目录的 NTFS 压缩属性，恢复未压缩物理占用。",
                    details=["解压后磁盘实际占用将恢复至接近逻辑大小，请确认目标分区具备充足剩余空间。"],
                )
            )
        if "sqlite_vacuum" in strategies:
            notices.append(
                SideEffectNotice(
                    strategy="sqlite_vacuum",
                    reversible=False,
                    reversibility_label="不可逆（数据 100% 无损，仅回收空闲页）",
                    summary="执行 SQLite 原地 VACUUM 重组数据库文件，回收已删除记录留下的 freelist 空闲页。",
                    details=[
                        "不会删除任何表或对话记录，仅消除内部页碎片并收缩文件体积。",
                        "若数据库 freelist 接近 0，直接 VACUUM 无法缩小体积，需先在原工具中清理旧会话/GC。",
                        "执行期间会生成临时副本，必须保证同盘符可用空间 > 1.2x 数据库体积。",
                    ],
                )
            )
        if "safe_quarantine" in strategies:
            notices.append(
                SideEffectNotice(
                    strategy="safe_quarantine",
                    reversible=True,
                    reversibility_label="100% 可逆（移入隔离区，支持一键还原）",
                    summary="将目标缓存/快照/安装包/异常构建产物安全移入隔离区，立即释放原盘空间而不做永久删除。",
                    details=[
                        "默认仅针对安全清理项（缓存、快照、更新安装器、临时目录），不影响核心文字对话。",
                        "建议移入空闲盘（如 E:/H:）的隔离区观察 1–2 天，确认软件运行正常后再手动清空隔离区。",
                        "若发现任何异常，可在“优化历史”页面点击“一键撤销”完整移回原路径。",
                    ],
                )
            )
        if "restore_quarantine" in strategies:
            notices.append(
                SideEffectNotice(
                    strategy="restore_quarantine",
                    reversible=True,
                    reversibility_label="100% 可逆",
                    summary="将隔离区中保存的原始文件/目录完整移回原路径。",
                    details=["还原前请确保原工具已关闭，避免写冲突。"],
                )
            )
        if "relocate_junction" in strategies:
            notices.append(
                SideEffectNotice(
                    strategy="relocate_junction",
                    reversible=True,
                    reversibility_label="100% 可逆（支持一键回迁还原）",
                    summary="将整个目录迁移至目标盘并在原路径创建 NTFS Junction 透明联接，原软件零配置无感访问。",
                    details=[
                        "源盘（如 C 盘）占用会立即归零，数据完整保存在目标盘。",
                        "对 Codex 亦可选择官方环境变量 CODEX_HOME 指向目标盘。",
                        "随时可在“优化历史”中点击“一键撤销”卸载联接并把数据回迁至原路径。",
                    ],
                )
            )
        if "restore_junction" in strategies:
            notices.append(
                SideEffectNotice(
                    strategy="restore_junction",
                    reversible=True,
                    reversibility_label="100% 可逆",
                    summary="卸载原路径的目录联接，并将目标盘数据回迁至原位置。",
                    details=["回迁前请确认原盘剩余空间足够容纳完整目录。"],
                )
            )
        return notices

    @staticmethod
    def _finalize(
        checks: List[PreflightCheckItem],
        side_effects: List[SideEffectNotice],
        targets: List[OptimizationTarget],
    ) -> PreflightReport:
        blocker_count = sum(1 for c in checks if c.severity == "blocker" and not c.passed)
        warning_count = sum(1 for c in checks if c.severity == "warning")
        return PreflightReport(
            checked_at=datetime.now(tz=timezone.utc).isoformat(),
            can_execute=(blocker_count == 0),
            blocker_count=blocker_count,
            warning_count=warning_count,
            checks=checks,
            side_effects=side_effects,
            targets=[
                {
                    "path": t.path,
                    "tool_id": t.tool_id,
                    "strategy": t.strategy,
                    "destination": t.destination,
                    "clear_children_only": t.clear_children_only,
                }
                for t in targets
            ],
        )
