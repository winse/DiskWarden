# AgentVault v2 (Rust Native) — AI Agent 本地存储诊断、可逆优化与可检索归档

**单文件原生桌面程序 (`agentvault.exe`) · 零运行时依赖 · 多线程极速盘点 · 前置风控 · 可逆隔离清理与跨盘联接 · Zstd + FTS5 全文归档。**

AgentVault 面向在 Windows 环境下高频使用 **Codex**、**Cursor**、**Antigravity**、**OpenCode**、**WorkBuddy**、**Claude Code**（并预留 Windsurf / Cline 扩展位）的开发者。双击 `agentvault.exe` 直接打开原生 `egui` 深色桌面窗（无需起本地 HTTP 服务或开浏览器），传入子命令亦可直接作为命令行工具运行。

*(旧版 Python v2 代码已完整保留在 Git 标签 `python-v2-archive`。)*

## 核心特性

1. **极速多根目录资产盘点与异常膨胀告警**
   - 原生 Rust + `rayon` 并行遍历 + Win32 `GetCompressedFileSizeW` / `GetFileAttributesW` 双口径体积统计，自动跳过 NTFS 目录联接（`ReparsePoint`）避免重复计数。
   - 覆盖 6 大工具主目录及伴生目录（Cursor `snapshots/` + `~/.cursor`、OpenCode `~/.cache/opencode` + 安装器残留、Antigravity `brain/` + `antigravity-backup` + Roaming、WorkBuddy 安装器残留 + Roaming 等）。
   - 自动检测异常 `.jar`/`.o`/`.pdb` 构建缓存、海量截图帧、大型 Git 快照包、更新安装包残留、Cursor 重复插件版本及 OpenCode 迁移遗留 `storage/`。
   - **SQLite 热点诊断**：只读剖析 Cursor `state.vscdb`（`agentKv:` / `bubbleId:` 分布）、Codex `thread_history_*.sqlite`（`sessions/` 投影线程数）与 OpenCode `opencode.db`（V1 `part` / V2 `session_message` 双表并存）。

2. **五大优化策略 + 前置风控**
   - **`safe_quarantine`（安全隔离清理，100% 可逆）**：将缓存、快照、安装包、异常构建产物移入空闲盘隔离区，不永久删除，支持一键还原或在验证后于历史页一键彻底清空隔离副本。
   - **`direct_delete`（直接清理删除，不可逆）**：无需目标盘中转空间，直接清空安全缓存目录内容（保留空父目录）或删除目标文件，立即释放原盘空间（执行前强制经过进程锁检查与二次确认）。
   - **`relocate_junction`（跨盘迁移 + NTFS Junction，100% 可逆）**：整目录迁移至其他盘并在原路径建透明联接，原软件零配置无感访问，支持一键回迁。
   - **`ntfs_compress`（NTFS 透明压缩，100% 可逆）**：原地压缩纯文本日志与 SQLite，支持一键解压还原。
   - **`sqlite_vacuum`（SQLite 无损重组）**：回收空闲页，并在 `freelist ≈ 0` 时主动预警。
   - 前置风控强制校验活动进程锁（原生 `sysinfo`）、目标盘/同盘余量与联接路径安全。

3. **SQLite + FTS5 + Zstd 跨工具全文归档**
   - 内置 `rusqlite` (bundled SQLite + FTS5 trigram) 与 `zstd`，支持解析 Codex `.jsonl.zst` / `thread_items`、Cursor 按索引流式读取 `bubbleId:*` 防 OOM、Antigravity `transcript.jsonl`、OpenCode V1/V2 SQLite 与 WorkBuddy / Claude Code 日志，并支持中文检索、正则搜索与导出 Markdown。

## 编译与运行

```powershell
# 开发调试（直接启动原生桌面窗口）
cargo run

# 编译单文件发布版（产物位于 target\release\agentvault.exe）
cargo build --release

# 运行单元测试与集成测试
cargo test
```

## 桌面端与 CLI 用法

- **桌面端**：直接双击 `target\release\agentvault.exe`（不带任何参数即启动原生窗口；顶部可一键勾选第一波安全隔离项、快捷选择 E:/H: 等空闲分区）。
- **命令行**（同一个 `agentvault.exe`）：

```powershell
# 盘点六大工具本地占用、异常膨胀与 SQLite 热点
.\target\release\agentvault.exe scan

# 查看各分区剩余空间
.\target\release\agentvault.exe drives

# 前置风控预检（安全隔离 / 跨盘联接 / NTFS 压缩 / VACUUM）
.\target\release\agentvault.exe --quarantine-dir "E:\AgentVault-Storage\quarantine" optimize `
  --tool codex --path "$env:USERPROFILE\.codex\visualizations" `
  --strategy safe_quarantine --clear-children-only --preflight-only

# 查看操作历史与一键撤销还原
.\target\release\agentvault.exe history
.\target\release\agentvault.exe undo <operation_id>

# 增量同步归档并跨工具检索
.\target\release\agentvault.exe archive sync
.\target\release\agentvault.exe archive search "SQLite VACUUM" --role assistant
```
