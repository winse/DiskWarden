# AgentVault v2 — AI Agent 本地存储诊断、可逆优化与可检索归档工具

**六大工具多根盘点 · SQLite 热点剖析 · 前置风控 · 可逆隔离清理与跨盘联接 · 高压缩全文归档。**

AgentVault 面向在 Windows 环境下高频使用 **Codex**、**Cursor**、**Antigravity**、**OpenCode**、**WorkBuddy**、**Claude Code**（并预留 Windsurf / Cline 扩展位）的开发者，解决会话目录动辄数十 GB 撑爆系统盘的痛点，并支持跨工具毫秒级全文检索。

## 核心功能模块

1. **模块一：多根目录资产盘点与异常膨胀诊断（Scanner）**
   - 采用多根目录 Adapter 模式，覆盖主目录及伴生缓存/安装残留目录（如 Cursor `snapshots/` + `~/.cursor`、OpenCode `~/.cache/opencode` + updater、Antigravity `brain/` + `antigravity-backup`、WorkBuddy updater 等）。
   - Windows 下通过 Win32 `GetCompressedFileSizeW` / `GetFileAttributesW` 精确统计**逻辑大小**与**磁盘实际占用**，自动跳过 NTFS 目录联接（`ReparsePoint`）避免重复计数。
   - **异常膨胀自动告警**：单趟扫描同步识别会话目录中的异常 `.jar`/`.o`/`.pdb` 构建缓存、海量截图帧、残留更新安装器、同插件多版本共存与 OpenCode 迁移遗留 `storage/`，并自动归类“第一波安全可隔离项”。
   - **SQLite 深度热点诊断**：除只读 `PRAGMA freelist_count` 外，自动识别 Cursor `state.vscdb`（`agentKv:` / `bubbleId:` 分布）、Codex `thread_history_*.sqlite`（`sessions/` 投影副本）及 OpenCode `opencode.db`（V1 `part` 与 V2 `session_message` 双表并存），避免在 `freelist ≈ 0` 时盲目执行无效 `VACUUM`。

2. **模块二：多策略可逆空间优化与前置风控（Optimizer & Pre-flight Guard）**
   - **`safe_quarantine`（安全隔离清理，100% 可逆）**：将缓存、快照、更新安装器、异常构建产物安全移入指定盘隔离区，不直接永久删除，支持一键完整还原。
   - **`relocate_junction`（跨盘迁移 + NTFS Junction，100% 可逆）**：将大型会话目录迁移至空闲盘（如 E:/H:）并在原路径建立透明目录联接，原软件零配置无感访问，支持一键回迁还原。
   - **`ntfs_compress`（NTFS 透明压缩，100% 可逆）**：调用 `compact /c` 原地压缩纯文本日志与 SQLite，支持一键解压还原。
   - **`sqlite_vacuum`（SQLite 无损重组）**：回收已删除记录留下的 freelist 空闲页，并在低空闲页时主动预警。
   - 执行前强制风控：活动进程锁检测、目标盘/同盘空间校验、路径防嵌套/防重复联接校验。

3. **模块三：量化对比报告与全链路一键撤销（Diff Report）**
   - 持久化保存每次操作前后双口径体积、释放空间与耗时，支持对 **NTFS 压缩、安全隔离清理、跨盘迁移联接** 一键撤销还原。

4. **模块四：高压缩可检索归档库（SQLite + FTS5 + Zstd）**
   - 只读流式解析六大工具异构格式（含 Codex `.jsonl.zst` / `thread_items`、Cursor 按 `composerId` 索引流式读取防 OOM、Antigravity `transcript.jsonl`、OpenCode V1/V2 SQLite），支持增量同步、跨工具关键词/正则检索与导出 Markdown。

## 快速开始（Windows）

### 1. 安装推荐依赖（可选，零依赖也可直接运行）

```bash
pip install -r requirements.txt
```

> 安装 `zstandard` 可启用 Zstd 高压缩比（8:1 ~ 12:1）并解析 Codex `.jsonl.zst`；安装 `psutil` 可提升进程检测速度。

### 2. 启动本地 Web 控制台

双击 `run.bat`，或在终端执行：

```bash
python -m agentvault serve --open
```

浏览器将自动打开 `http://127.0.0.1:18765`。

### 3. 命令行用法（CLI）

```bash
# 盘点六大 AI 工具的本地占用、异常膨胀与 SQLite 热点
python -m agentvault scan

# 将安全清理项移入 E 盘隔离区（支持 --dry-run 演练与 --preflight-only 预检）
python -m agentvault --quarantine-dir "E:\AgentVault-Storage\quarantine" optimize \
  --tool codex --path "C:\Users\P16\.codex\visualizations" --strategy safe_quarantine --clear-children-only --dry-run

# 将大型目录跨盘迁移至 E 盘并在原位置建立 NTFS Junction
python -m agentvault optimize --tool antigravity \
  --path "C:\Users\P16\.gemini\antigravity" --strategy relocate_junction \
  --destination "E:\AgentVault-Storage\relocated\antigravity" --preflight-only

# 查看操作历史并一键撤销（支持解压 / 还原隔离 / 回迁联接）
python -m agentvault history
python -m agentvault undo <operation_id>

# 增量同步归档并跨工具全文检索
python -m agentvault archive sync
python -m agentvault archive search "SQLite VACUUM" --role assistant
```

## 运行自动化测试

```bash
python -m unittest discover -s tests -v
```
