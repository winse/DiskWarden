# DiskWarden v3.1（磁盘守望者）— AI 时代的五环磁盘守护工具

**单文件纯绿色便携 Rust 原生程序 (`diskwarden.exe`) · 零外部运行时 · 零注册表自启污染 · 五环全景治理 · 自动直清 / 手动处理 / 核心保护三级自治 · 五维路径风控 · 内置 `stdio` MCP Server & Skill 导出器。**

> 项目原名 `AgentVault`（v2 聚焦 AI 对话归档与客户端存储优化）；自 v3.0 起正式演进并更名为 **DiskWarden（磁盘守望者）**，全面纳管 AI 研发时代的五环磁盘黑洞。

---

## 核心特性

### 1. 五环全景磁盘治理（Five-Ring Governance）
- **第一环 · AI 客户端状态与记忆（`agent_state`）**：覆盖 Codex、Cursor、Antigravity、OpenCode、WorkBuddy、Claude Code（并扩展 Windsurf / Cline），包含 SQLite 热点剖析（`state.vscdb` / `thread_history_*.sqlite` / `opencode.db`）、Cursor 僵尸 `workspaceStorage` 检测与 Zstd + FTS5 跨工具对话归档。
- **第二环 · Agent 并行派生现场（`agent_sprawl`）**：支持 `H:\run` / `CodexTemp` / `rm-p0-*` 多轮实验沙盒分桶热温冷着色与 NTFS 簇膨胀估算、跨脚本硬编码引用图、Git Worktree 孤儿工作树安全剪枝（脏状态/未合并提交强保护）、Playwright 多版本内核裁剪。
- **第三环 · 固定模式临时文件、工程构建与包缓存（`pattern_and_caches`）**：内嵌 `%TEMP%` 高频孤儿规则包（`flutter_tools*`、`mockitoboot*.jar`、`foundry-rm-smoke-*`、`scoped_dir*` 等）、`.dart_tool/flutter_build` 保留最新 1 项哈希裁剪、Kondo 式闲置项目 `target/`/`node_modules/`/`.gradle/`/`.venv/` 检测、全局包缓存透视（uv / pip / Cargo / Gradle / pnpm / npm / Yarn / NuGet）与自定义 `rules.toml` 规则中心。
- **第四环 · 本地大模型与多模态权重中心（`model_hub`）**：Ollama 孤儿/残片 blob 交叉核对、HuggingFace `.incomplete` 残片与非 `main` 历史快照裁剪、跨工具大权重三段 BLAKE3 极速查重 + 同盘 NTFS 硬链接去重 / 冷模型跨盘透明 Junction。
- **第五环 · 容器与虚拟磁盘黑洞（`container_vhdx`）**：Docker `system df` 空间透视、只读注册表 `Lxss` 跨全盘定位 WSL2 / Docker `.vhdx` 空洞诊断、`.wslconfig` `sparseVhd=true` 一键开启与按需单次 UAC 提权紧缩（`Optimize-VHD` / `diskpart`）。

### 2. 恢复成本三级自治矩阵（自动直清 / 手动处理 / 核心保护）与五维路径风控
- **自动直清（`L0` 零恢复成本）**：过冷却且无锁的孤儿临时文件、旧构建哈希、下载残片 -> 允许应用内守护自动 `fast_purge` / `retain_latest_n`。
- **手动处理（`L2` 含建议暂存备份项与重建缓存）**：绝不自动动刀，全部交由人工确认后处理。
  - 原过期沙盒、干净已合并 Worktree、Cursor 僵尸工作区、Ollama 孤儿权重、HuggingFace 旧快照等低成本项归入手动处理，并**推荐先采用「同盘暂存备份 (48h 可撤销)」作为备份**（毫秒级移入同盘 `.diskwarden-trash`，支持 1 秒原路撤销还原）。
  - 全局包缓存、闲置工程构建产物、Docker 缓存、`.vhdx` 同样在手动处理下，配套分步实施指南与可复制命令。
- **核心保护（`L3` 不可再生资产与活锁）**：核心对话库、正式模型权重、`.diskwardenkeep`、有效 `.diskwarden.toml` 租约、任何命中活锁目录 -> 永久保护禁删。
- **五维 `SafetyGuard`**：`sysinfo` 路径级命令行/CWD 锁 + Win32 `Rstrtmgr.dll` 文件句柄锁 + 僵尸孤儿进程识别（仅人工二次确认可收割）+ Docker Bind-Mount 容器锁 + Git 脏工作树锁 + 跨脚本引用图。

### 3. AI-Native 双向协同桥（MCP + Skill + 租约协议）
- 同一 `diskwarden.exe` 内置标准 JSON-RPC 2.0 `stdio` MCP Server（`diskwarden mcp`），提供 4 个受风控保护的守护工具：`disk_guardian_status`、`register_scratch_lease`、`reclaim_completed_scratch`、`inspect_reclaimable_bloat`。
- 支持一键将 `diskwarden` Skill 与 MCP 配置安装到 Codex / Claude Code / Antigravity / Cursor / WorkBuddy。
- 支持 `.diskwarden.toml`（带 TTL 与 `keep_globs` 交付物保留的沙盒租约）与 `.diskwardenkeep`（永久保护哨兵）。

---

## 编译与运行

```powershell
# 运行全部自动化测试（v2 回归 + v3 全架构）
cargo test

# 编译单文件发布版（产物位于 target\release\diskwarden.exe）
cargo build --release
```

## 桌面工作台与 CLI 用法

- **原生暗色桌面端**：直接双击 `target\release\diskwarden.exe` 启动（内置顶部多盘水位灯带、五环交互占比条、三级过滤与一键选择、建议实施步骤弹窗、应用内守护/规则/Skill 中心、独立操作审计日志与暂存备份站、归档阅读器）。
- **命令行**（同一个 `diskwarden.exe`）：

```powershell
# 查看本机各分区余量与水位状态
.\target\release\diskwarden.exe drives

# 五环全景治理扫描（可按 r1..r5 过滤，支持 --json）
.\target\release\diskwarden.exe scan --rings all
.\target\release\diskwarden.exe scan --rings r3 --json

# 应用内纯绿色守护：单次 L0 零成本巡检 / 演练 / 前台水位哨兵
.\target\release\diskwarden.exe guard --once --rings r3 --l0-only --dry-run
.\target\release\diskwarden.exe guard --once --rings r3 --l0-only
.\target\release\diskwarden.exe guard --daemon

# 沙盒租约与永久保护标记
.\target\release\diskwarden.exe lease register --path "H:\run\exp-01" --owner codex --purpose "smoke" --ttl-hours 24 --keep "report.md"
.\target\release\diskwarden.exe lease keep --path "H:\Foundry-Demos"

# 同盘暂存备份站管理（.diskwarden-trash）
.\target\release\diskwarden.exe trash list
.\target\release\diskwarden.exe trash restore <trash_id>

# WSL2 / Docker 虚拟磁盘诊断与按需 UAC 紧缩
.\target\release\diskwarden.exe vhdx list
.\target\release\diskwarden.exe vhdx enable-sparse
.\target\release\diskwarden.exe vhdx compact --vhdx "G:\Docker\DockerDesktopWSL\disk\docker_data.vhdx"

# 启动内置 stdio MCP Server & 一键安装本机 AI Agent Skill
.\target\release\diskwarden.exe mcp
.\target\release\diskwarden.exe skill install
.\target\release\diskwarden.exe skill install --with-mcp

# 跨工具对话归档与 FTS5 全文检索
.\target\release\diskwarden.exe archive sync
.\target\release\diskwarden.exe archive search "SQLite VACUUM" --role assistant
```

## 数据目录与环境变量

- 默认数据目录：`%LOCALAPPDATA%\DiskWarden`（存 `archive.db`、`operations.db`、`rules.toml`、`guardian.toml`）
- 可通过环境变量 `DISKWARDEN_DATA_DIR`、`DISKWARDEN_QUARANTINE_DIR` 或命令行 `--data-dir`、`--quarantine-dir` 自定义路径。
