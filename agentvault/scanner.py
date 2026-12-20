"""Phase 1/v2: AI Agent 多根目录资产盘点与异常膨胀检测引擎 (Scanner).

按 工具 -> 主目录核心子目录 / 关联附加目录 -> 大文件 / SQLite 数据库 分层扫描，输出结构化 ScanReport：
  - 逻辑大小 (logical_bytes) 与磁盘实际占用 (disk_bytes) 双口径统计
  - NTFS 压缩属性状态识别 + ReparsePoint/Junction 安全跳过
  - SQLite 只读 PRAGMA 健康度 + 内部热点诊断
  - 单趟遍历同步统计扩展名分布与修改时间，自动标出异常膨胀告警与第一波可安全隔离释放空间
"""

from __future__ import annotations

import os
import platform
import re
import socket
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .adapters import BaseToolAdapter, ExtraRootSpec, SubdirSpec, list_adapters
from .config import AgentVaultConfig
from .models import AssetNode, ScanReport, SqliteHealth
from .platform_fs import (
    format_bytes,
    get_file_size_info,
    is_ntfs_compressed,
    iter_tree_entries,
)
from .sqlite_diag import SQLITE_EXTENSIONS, diagnose_sqlite, is_sqlite_file

_TRACKED_EXTS = {
    ".jar",
    ".o",
    ".pdb",
    ".rlib",
    ".jpg",
    ".jpeg",
    ".png",
    ".webp",
    ".exe",
    ".pack",
    ".zst",
}
_EXT_VER_RE = re.compile(r"^(.+?)-\d+\.\d+")


@dataclass
class _DirAgg:
    """遍历途中累积的目录统计、候选大文件与异常膨胀特征."""

    logical_bytes: int = 0
    disk_bytes: int = 0
    file_count: int = 0
    compressed: bool = False
    latest_mtime: float = 0.0
    ext_bytes: Dict[str, int] = field(default_factory=dict)
    brain_media_bytes: int = 0
    brain_scratch_bytes: int = 0
    candidates: List[Tuple[int, str]] = field(default_factory=list)


_SQLITE_SUFFIXES = tuple(SQLITE_EXTENSIONS)
_UNSET = object()
_ROOT_LEVEL = object()


def _looks_like_sqlite(name: str, size: int) -> bool:
    """廉价初筛：只对 SQLite 常见扩展名做文件头校验，避免逐文件 open()."""
    return size > 0 and name.lower().endswith(_SQLITE_SUFFIXES)


def _record_entry_features(agg: _DirAgg, entry_dir: str, name: str, size: int, mtime: float) -> None:
    if mtime > agg.latest_mtime:
        agg.latest_mtime = mtime
    dot = name.rfind(".")
    if dot != -1:
        ext = name[dot:].lower()
        if ext in _TRACKED_EXTS:
            agg.ext_bytes[ext] = agg.ext_bytes.get(ext, 0) + size
    lower_dir = entry_dir.lower()
    if f"{os.sep}logs{os.sep}media" in lower_dir:
        agg.brain_media_bytes += size
    elif f"{os.sep}scratch" in lower_dir:
        agg.brain_scratch_bytes += size


def _detect_duplicate_extensions(ext_dir: Path) -> List[str]:
    """检测 Cursor ~/.cursor/extensions 下同扩展多版本并存情况（仅 1 层目录枚举，瞬时完成）."""
    if not ext_dir.is_dir():
        return []
    counter: Counter[str] = Counter()
    try:
        with os.scandir(ext_dir) as it:
            for e in it:
                if not e.is_dir(follow_symlinks=False):
                    continue
                m = _EXT_VER_RE.match(e.name)
                if m:
                    counter[m.group(1)] += 1
    except OSError:
        return []
    return [f"{name} (x{cnt})" for name, cnt in counter.items() if cnt > 1]


def _evaluate_bloat_warnings(
    tool_id: str,
    name: str,
    sub_path: Path,
    root_path: Path,
    agg: _DirAgg,
    cleanup_tier: str,
) -> Tuple[List[str], str]:
    """根据单趟遍历收集的扩展名与时间特征生成异常膨胀告警，必要时升级 cleanup_tier."""
    warnings: List[str] = []
    ext = agg.ext_bytes
    lower_name = name.lower()

    jar_bytes = ext.get(".jar", 0)
    build_obj_bytes = ext.get(".o", 0) + ext.get(".pdb", 0) + ext.get(".rlib", 0)
    img_bytes = ext.get(".jpg", 0) + ext.get(".jpeg", 0) + ext.get(".png", 0) + ext.get(".webp", 0)
    exe_bytes = ext.get(".exe", 0)
    pack_bytes = ext.get(".pack", 0)

    if jar_bytes >= 100 * 1024 * 1024 and lower_name in ("visualizations", "brain", "sessions", "workspaces"):
        warnings.append(f"异常 JAR/Gradle 缓存堆积 ({format_bytes(jar_bytes)})")
    if build_obj_bytes >= 100 * 1024 * 1024 and lower_name in ("visualizations", "brain", "sessions", "workspaces"):
        warnings.append(f"异常编译产物堆积 ({format_bytes(build_obj_bytes)})")
    if lower_name == "brain":
        if agg.brain_media_bytes >= 100 * 1024 * 1024 or img_bytes >= 200 * 1024 * 1024:
            shown = max(agg.brain_media_bytes, img_bytes)
            warnings.append(f"海量截图/图片帧 ({format_bytes(shown)})")
        if agg.brain_scratch_bytes >= 100 * 1024 * 1024:
            warnings.append(f"会话 scratch/ 编译临时产物 ({format_bytes(agg.brain_scratch_bytes)})")
    if "updater" in lower_name and exe_bytes >= 50 * 1024 * 1024:
        warnings.append(f"更新残留安装包 ({format_bytes(exe_bytes)})")
    if "snapshot" in lower_name and pack_bytes >= 100 * 1024 * 1024:
        warnings.append(f"大型 Git 快照包 ({format_bytes(pack_bytes)})")

    # OpenCode storage/ 迁移遗留自动识别
    if tool_id == "opencode" and lower_name == "storage":
        oc_db = root_path / "opencode.db"
        if oc_db.is_file():
            try:
                db_mtime = oc_db.stat().st_mtime
                if agg.latest_mtime > 0 and (db_mtime - agg.latest_mtime) > 30 * 86400:
                    cleanup_tier = "safe"
                    warnings.append("opencode.db 已启用，本目录超过 30 天未更新（疑似迁移遗留副本）")
            except OSError:
                pass

    # Cursor 扩展多版本共存检测
    if tool_id == "cursor" and lower_name == "extensions":
        dups = _detect_duplicate_extensions(sub_path)
        if dups:
            warnings.append(f"同扩展多版本共存: {', '.join(dups[:3])}")

    return warnings, cleanup_tier


def _summarize_tool_metrics(node: AssetNode) -> Tuple[int, int]:
    """汇总工具节点下的安全可隔离字节数与异常告警节点数."""
    safe_bytes = 0
    alerts = 1 if node.bloat_warnings else 0
    for child in node.children:
        if child.node_type == "subdir" and child.exists and child.cleanup_tier == "safe":
            safe_bytes += child.disk_bytes
        if child.bloat_warnings:
            alerts += 1
        for grand in child.children:
            if grand.node_type == "subdir" and grand.exists and grand.cleanup_tier == "safe" and child.cleanup_tier != "safe":
                safe_bytes += grand.disk_bytes
            if grand.bloat_warnings:
                alerts += 1
    return safe_bytes, alerts


class AssetScanner:
    """多工具、多根目录本地存储资产盘点引擎."""

    def __init__(self, config: Optional[AgentVaultConfig] = None) -> None:
        self.config = config or AgentVaultConfig()

    def discover_skeleton(
        self,
        tool_ids: Optional[List[str]] = None,
        include_optional: bool = False,
    ) -> Dict[str, Any]:
        """毫秒级目录骨架探测：不递归遍历文件，仅检测各工具、核心子目录与附加目录是否存在."""
        adapters = list_adapters(include_optional=include_optional)
        if tool_ids:
            wanted = {t.lower() for t in tool_ids}
            adapters = [a for a in adapters if a.tool_id.lower() in wanted]

        tool_dicts: List[Dict[str, Any]] = []
        for adapter in adapters:
            root = adapter.resolve_root_path(self.config)
            extra_specs = adapter.resolve_extra_roots(self.config)
            root_exists = root.exists()
            any_extra_exists = any(es.path.exists() for es in extra_specs)
            tool_exists = root_exists or any_extra_exists

            children: List[Dict[str, Any]] = []
            if root_exists:
                for spec in adapter.core_subdirs_for(root):
                    sub_path = root / spec.rel_path
                    sub_exists = sub_path.exists()
                    sub_node = AssetNode(
                        id=f"subdir:{adapter.tool_id}:{spec.name}",
                        tool_id=adapter.tool_id,
                        name=spec.name,
                        path=str(sub_path),
                        node_type="subdir",
                        exists=sub_exists,
                        recommended_strategies=list(spec.recommended_strategies),
                        notes=spec.description,
                        cleanup_tier=spec.cleanup_tier,
                        clear_children_only=spec.clear_children_only,
                    ).to_dict()
                    sub_node["scanning"] = sub_exists
                    children.append(sub_node)

            for es in extra_specs:
                es_exists = es.path.exists()
                if not es_exists:
                    continue
                es_node = AssetNode(
                    id=f"subdir:{adapter.tool_id}:extra:{es.name}",
                    tool_id=adapter.tool_id,
                    name=es.name,
                    path=str(es.path),
                    node_type="subdir",
                    exists=True,
                    recommended_strategies=list(es.recommended_strategies),
                    notes=es.description,
                    cleanup_tier=es.cleanup_tier,
                    clear_children_only=es.clear_children_only,
                ).to_dict()
                es_node["scanning"] = True
                children.append(es_node)

            tool_node = AssetNode(
                id=f"tool:{adapter.tool_id}",
                tool_id=adapter.tool_id,
                name=adapter.display_name,
                path=str(root),
                node_type="tool",
                exists=tool_exists,
                recommended_strategies=["ntfs_compress"] if tool_exists else [],
                notes="" if tool_exists else "未检测到默认数据目录",
            ).to_dict()
            tool_node["children"] = children
            tool_node["scanning"] = tool_exists
            tool_dicts.append(tool_node)

        return {
            "scanned_at": datetime.now(tz=timezone.utc).isoformat(),
            "platform": f"{platform.system()} {platform.release()}",
            "hostname": socket.gethostname(),
            "total_logical_bytes": 0,
            "total_disk_bytes": 0,
            "total_reclaimable_sqlite_bytes": 0,
            "total_safe_cleanup_bytes": 0,
            "bloat_alert_count": 0,
            "tools": tool_dicts,
            "in_progress": any(t.get("scanning") for t in tool_dicts),
            "skeleton": True,
        }

    def scan_all(
        self,
        tool_ids: Optional[List[str]] = None,
        include_optional: bool = False,
        on_tool_done: Optional[Callable[[AssetNode, int], None]] = None,
    ) -> ScanReport:
        adapters = list_adapters(include_optional=include_optional)
        if tool_ids:
            wanted = {t.lower() for t in tool_ids}
            adapters = [a for a in adapters if a.tool_id.lower() in wanted]

        tool_nodes: List[AssetNode] = []
        total_logical = 0
        total_disk = 0
        total_reclaimable = 0
        total_safe = 0
        total_alerts = 0

        # 串行扫描避免多线程在 NTFS 元数据枚举下的磁盘抖动
        for adapter in adapters:
            node, reclaimable = self.scan_tool(adapter)
            tool_nodes.append(node)
            total_logical += node.logical_bytes
            total_disk += node.disk_bytes
            total_reclaimable += reclaimable
            s_bytes, alerts = _summarize_tool_metrics(node)
            total_safe += s_bytes
            total_alerts += alerts
            if on_tool_done is not None:
                on_tool_done(node, reclaimable)

        return ScanReport(
            scanned_at=datetime.now(tz=timezone.utc).isoformat(),
            platform=f"{platform.system()} {platform.release()}",
            hostname=socket.gethostname(),
            total_logical_bytes=total_logical,
            total_disk_bytes=total_disk,
            total_reclaimable_sqlite_bytes=total_reclaimable,
            total_safe_cleanup_bytes=total_safe,
            bloat_alert_count=total_alerts,
            tools=tool_nodes,
        )

    def _scan_root_tree(
        self,
        tool_id: str,
        root: Path,
        specs: List[SubdirSpec],
        id_prefix: str = "",
    ) -> Tuple[_DirAgg, List[AssetNode], int]:
        """单趟遍历单个根路径，聚合总量、核心子目录与根级大文件/SQLite."""
        threshold = self.config.large_file_threshold_bytes
        root_key = os.path.normcase(str(root))
        reclaimable_sum = 0

        buckets: Dict[str, _DirAgg] = {}
        prefixes: List[Tuple[str, str]] = []
        for spec in specs:
            key = os.path.normcase(str(root / spec.rel_path))
            buckets[key] = _DirAgg()
            prefixes.append((key + os.sep, key))
        prefixes.sort(key=lambda pair: len(pair[0]), reverse=True)

        totals = _DirAgg()
        root_candidates: List[Tuple[int, str]] = []
        bucket_of_dir: Dict[str, object] = {}

        for entry in iter_tree_entries(root):
            totals.logical_bytes += entry.size
            totals.disk_bytes += entry.disk_bytes
            totals.file_count += 1
            if entry.compressed:
                totals.compressed = True
            _record_entry_features(totals, entry.dir, entry.name, entry.size, entry.mtime)

            target = bucket_of_dir.get(entry.dir, _UNSET)
            if target is _UNSET:
                ndir = os.path.normcase(entry.dir)
                target = None
                for prefix, key in prefixes:
                    if ndir == key or ndir.startswith(prefix):
                        target = buckets[key]
                        break
                else:
                    if ndir == root_key:
                        target = _ROOT_LEVEL
                bucket_of_dir[entry.dir] = target
            if target is None:
                # 即使未归入命名子目录，若位于非细分附加根目录也记录大文件候选
                if not specs and (
                    entry.size >= threshold
                    or (_looks_like_sqlite(entry.name, entry.size) and is_sqlite_file(Path(entry.path)))
                ):
                    root_candidates.append((entry.size, entry.path))
                continue

            if entry.size >= threshold:
                notable = True
            elif _looks_like_sqlite(entry.name, entry.size):
                notable = is_sqlite_file(Path(entry.path))
            else:
                notable = False

            if target is _ROOT_LEVEL:
                if notable:
                    root_candidates.append((entry.size, entry.path))
                continue

            target.logical_bytes += entry.size
            target.disk_bytes += entry.disk_bytes
            target.file_count += 1
            if entry.compressed:
                target.compressed = True
            _record_entry_features(target, entry.dir, entry.name, entry.size, entry.mtime)
            if notable:
                target.candidates.append((entry.size, entry.path))

        children: List[AssetNode] = []
        for spec in specs:
            sub_path = root / spec.rel_path
            agg = buckets[os.path.normcase(str(sub_path))]
            node_id = f"subdir:{tool_id}:{id_prefix}{spec.name}"
            if not sub_path.exists():
                children.append(
                    AssetNode(
                        id=node_id,
                        tool_id=tool_id,
                        name=spec.name,
                        path=str(sub_path),
                        node_type="subdir",
                        exists=False,
                        recommended_strategies=list(spec.recommended_strategies),
                        notes=spec.description,
                        cleanup_tier=spec.cleanup_tier,
                        clear_children_only=spec.clear_children_only,
                    )
                )
                continue

            large_files, sub_reclaim = self._build_candidate_nodes(
                tool_id, agg.candidates, self.config.max_large_files_per_subdir
            )
            reclaimable_sum += sub_reclaim
            warnings, eff_tier = _evaluate_bloat_warnings(
                tool_id, spec.name, sub_path, root, agg, spec.cleanup_tier
            )
            strategies = list(spec.recommended_strategies)
            if eff_tier == "safe" and "safe_quarantine" not in strategies:
                strategies.insert(0, "safe_quarantine")

            children.append(
                AssetNode(
                    id=node_id,
                    tool_id=tool_id,
                    name=spec.name,
                    path=str(sub_path),
                    node_type="subdir",
                    exists=True,
                    logical_bytes=agg.logical_bytes,
                    disk_bytes=agg.disk_bytes,
                    ntfs_compressed=agg.compressed,
                    file_count=agg.file_count,
                    recommended_strategies=strategies,
                    children=large_files,
                    notes=spec.description,
                    cleanup_tier=eff_tier,
                    clear_children_only=spec.clear_children_only,
                    bloat_warnings=warnings,
                )
            )

        root_nodes, root_reclaim = self._build_candidate_nodes(
            tool_id, root_candidates, None if specs else self.config.max_large_files_per_subdir
        )
        children.extend(root_nodes)
        reclaimable_sum += root_reclaim
        return totals, children, reclaimable_sum

    def scan_tool(self, adapter: BaseToolAdapter) -> tuple[AssetNode, int]:
        root = adapter.resolve_root_path(self.config)
        extra_specs = adapter.resolve_extra_roots(self.config)
        root_exists = root.exists()
        existing_extras = [es for es in extra_specs if es.path.exists()]

        if not root_exists and not existing_extras:
            return (
                AssetNode(
                    id=f"tool:{adapter.tool_id}",
                    tool_id=adapter.tool_id,
                    name=adapter.display_name,
                    path=str(root),
                    node_type="tool",
                    exists=False,
                    notes="未检测到默认数据目录",
                ),
                0,
            )

        total_logical = 0
        total_disk = 0
        total_files = 0
        any_compressed = is_ntfs_compressed(root) if root_exists else False
        reclaimable_sum = 0
        children: List[AssetNode] = []

        if root_exists:
            specs = adapter.core_subdirs_for(root)
            totals, main_children, main_reclaim = self._scan_root_tree(adapter.tool_id, root, specs)
            total_logical += totals.logical_bytes
            total_disk += totals.disk_bytes
            total_files += totals.file_count
            any_compressed = any_compressed or totals.compressed
            reclaimable_sum += main_reclaim
            children.extend(main_children)

        for es in existing_extras:
            es_totals, es_children, es_reclaim = self._scan_root_tree(
                adapter.tool_id,
                es.path,
                es.subdirs,
                id_prefix=f"extra:{es.name}:",
            )
            total_logical += es_totals.logical_bytes
            total_disk += es_totals.disk_bytes
            total_files += es_totals.file_count
            any_compressed = any_compressed or es_totals.compressed
            reclaimable_sum += es_reclaim

            es_warnings, es_tier = _evaluate_bloat_warnings(
                adapter.tool_id, es.name, es.path, es.path, es_totals, es.cleanup_tier
            )
            es_children.sort(key=lambda c: c.disk_bytes, reverse=True)
            children.append(
                AssetNode(
                    id=f"subdir:{adapter.tool_id}:extra:{es.name}",
                    tool_id=adapter.tool_id,
                    name=es.name,
                    path=str(es.path),
                    node_type="subdir",
                    exists=True,
                    logical_bytes=es_totals.logical_bytes,
                    disk_bytes=es_totals.disk_bytes,
                    ntfs_compressed=es_totals.compressed or is_ntfs_compressed(es.path),
                    file_count=es_totals.file_count,
                    recommended_strategies=list(es.recommended_strategies),
                    children=es_children,
                    notes=es.description,
                    cleanup_tier=es_tier,
                    clear_children_only=es.clear_children_only,
                    bloat_warnings=es_warnings,
                )
            )

        children.sort(key=lambda c: c.disk_bytes, reverse=True)
        tool_node = AssetNode(
            id=f"tool:{adapter.tool_id}",
            tool_id=adapter.tool_id,
            name=adapter.display_name,
            path=str(root),
            node_type="tool",
            exists=True,
            logical_bytes=total_logical,
            disk_bytes=total_disk,
            ntfs_compressed=any_compressed,
            file_count=total_files,
            recommended_strategies=["ntfs_compress", "relocate_junction"],
            children=children,
        )
        return tool_node, reclaimable_sum

    def _build_candidate_nodes(
        self,
        tool_id: str,
        candidates: List[Tuple[int, str]],
        limit: Optional[int],
    ) -> tuple[List[AssetNode], int]:
        candidates.sort(key=lambda pair: pair[0], reverse=True)
        picked = candidates if limit is None else candidates[:limit]
        nodes: List[AssetNode] = []
        reclaimable_sum = 0
        for _size, path in picked:
            node, reclaim = self._build_file_node(tool_id, Path(path))
            nodes.append(node)
            reclaimable_sum += reclaim
        return nodes, reclaimable_sum

    def _build_file_node(self, tool_id: str, fpath: Path) -> tuple[AssetNode, int]:
        info = get_file_size_info(fpath)
        sqlite_flag = is_sqlite_file(fpath)
        health: Optional[SqliteHealth] = None
        reclaim = 0
        strategies = ["ntfs_compress"]
        warnings: List[str] = []

        if sqlite_flag:
            health = diagnose_sqlite(fpath)
            if health.error is None:
                if health.reclaimable_bytes > 0:
                    reclaim = health.reclaimable_bytes
                    strategies = ["sqlite_vacuum", "ntfs_compress"]
                if health.diagnosis_summary:
                    warnings.append(health.diagnosis_summary)

        node = AssetNode(
            id=f"file:{tool_id}:{fpath.name}:{abs(hash(str(fpath))) % 100000}",
            tool_id=tool_id,
            name=fpath.name,
            path=str(fpath),
            node_type="file",
            exists=True,
            logical_bytes=info.logical_bytes,
            disk_bytes=info.disk_bytes,
            ntfs_compressed=info.ntfs_compressed,
            file_count=1,
            is_sqlite=sqlite_flag,
            sqlite_health=health,
            recommended_strategies=strategies,
            bloat_warnings=warnings,
        )
        return node, reclaim
