# AgentVault v3.0 终版架构蓝图：AI 时代的磁盘守护工具（Disk Guardian for the AI Era）

> **更名说明**：v3.0 落地后项目已正式更名为 **DiskWarden（磁盘守望者 / `diskwarden.exe`）**，并全面启用全新数据目录 `%LOCALAPPDATA%\DiskWarden`、租约文件 `.diskwarden.toml`、保护哨兵 `.diskwardenkeep`、同盘暂存 `.diskwarden-trash` 与 `diskwarden` Skill / MCP 标识。

- **版本状态**：已落地并更名为 `DiskWarden v3.0`
- **更新日期**：2026-12-20
- **目标仓库**：`E:\winsegit\AgentVault`
- **交付形态**：**单文件纯绿色便携 Rust 原生程序 `agentvault.exe`**（内置暗色 `egui` 桌面工作台 + 结构化 CLI + 应用内水位/定时守护引擎 + 标准 `stdio` MCP Server + Skill 导出器，零外部运行时、零注册表自启污染、平时普通权限无弹窗启动）

---

## 一、产品定位：为什么 AI 时代需要全新的磁盘守护工具？

### 1.1 传统工具与现有开源方案的断层

通过全网开发者社区（GitHub / Reddit / HN）调研与本机多盘实况测绘，传统工具在 AI 辅助研发时代存在明显盲区：

| 工具类别 | 代表工具 | 核心盲区 |
|---|---|---|
| 传统系统清理 | CCleaner / BleachBit | 只懂浏览器与系统老旧缓存，完全不认识 AI 客户端 SQLite 状态库、大模型权重快照与 Agent 沙盒，极易误删核心资产或清了个寂寞 |
| 磁盘空间透视 | WizTree / DaisyDisk | 只管“看大小”不管“能不能删”：看不出哪个子目录被后台 Python/Dart/Docker 容器挂载，也无法先归档 AI 对话记忆再瘦身 |
| 开发者项目清理 | Kondo / npkill | 仅无脑扫描 `target/`、`node_modules`，无进程句柄锁与跨脚本引用分析，不支持按“保留最新 N 个构建哈希”精细裁剪 |
| 碎片化单点脚本 | Mole (偏 macOS) / cc-reaper / worktrunk | 分散在多个脚本工具中，Windows 原生支持弱（如 NTFS 簇膨胀、ReparsePoint 联接、僵尸句柄死锁、WSL2 `.vhdx` 只涨不缩黑洞） |

### 1.2 本机真实痛点映射（五环磁盘黑洞同时爆发）

1. **C 盘系统分区告急（仅剩 `4–5 GB`）**：6 大 AI 客户端占 `124.22 GB`（`104 万` 文件：Cursor `state.vscdb` `35.35 GB`、Codex `47.38 GB` 含 `17.63 GB` 异常 JAR/Gradle 堆积、Antigravity `brain` `14.13 GB`），叠加 `pip`（`2.0 GB`）、`ms-playwright`（`0.64 GB`）、`~/.gradle/caches`、`~/.cargo`、`.ollama` 与 `%LOCALAPPDATA%\Temp` 各类孤儿目录（`flutter_tools.*`、`mockitoboot*.jar`、`foundry-rm-smoke-*`、`scoped_dir*`）。
2. **H 盘 AI 运行盘逼近满盘（`898.5 GB / 931.5 GB`，`1,154 万` 文件）**：`H:\run\dl11` 单目录 `583 GB`，同时跑着 4 条活跃 AI 任务与 **6 个运行中 Docker 容器** Bind-Mount，且存在活跃脚本跨目录硬编码引用历史目录（`ocr899`、`oms2348`、`light17/18`、`round21/22`）及孤本交付物（`Foundry-Demos`、`DataHealth-*`），跨盘无空间可挪，资源管理器直删会卡死数小时。
3. **D 盘工程目录构建中间态静默膨胀**：如 `D:\frameworks\palantir\202510\foundry-client\foundry\.dart_tool\flutter_build` 每次环境微调即生成一个新的 `~605 MB` 32 位哈希目录且从不自动淘汰旧哈希，`.dart_tool` 下还堆积大量 AI 验证日志与测试 `.dill` 缓存。

### 1.3 `/grill-me` 已锁定的七大核心设计决策

1. **全景五环一步到位纳管**：**客户端状态与记忆** + **Agent 并行沙盒/Worktree/Playwright** + **临时/工程构建/全局包缓存** + **本地大模型与多模态权重** + **Docker & WSL2 `.vhdx` 虚拟磁盘紧缩** 全部作为 v3 一等公民。
2. **纯绿色应用内守护模式**：**不写注册表开机自启、不注册 Windows 系统计划任务**；仅在 AgentVault 窗口打开或最小化期间（或终端显式运行 `agentvault guard` 时）运行定时巡检与实时磁盘低水位哨兵。
3. **恢复成本四级自治矩阵（Restore-Cost Tiering: L0 / L1 / L2 / L3）**：自动守护严格按“恢复代价”划线——**L0 自动直删**，**L1 自动移入同盘暂存区（保留后悔期）**，**L2（重下/重编缓存、Docker、VHDX）与 L3（对话记忆、正式模型、孤本交付物）只预警绝不自动动刀**。
4. **AI-Native 双向协同（“以工具治 AI”）**：单 `.exe` 内置 `--json` CLI、轻量 **`stdio` MCP Server（`agentvault mcp`）**、**一键导出通用 Agent Skill** 以及 **沙盒租约标记协议（`.agentvault.toml` / `.agentvaultkeep`）**，让 Codex / Claude Code / Antigravity / Cursor 能查水位、申报沙盒 TTL、调用受风控保护的回收接口代替裸跑危险的 `rm -rf`。
5. **精确锁诊断 + 僵尸孤儿进程手动一键收割**：识别锁住目录的具体 PID/命令行，并自动甄别“父终端已销毁的僵尸孤儿进程”（残留 `dartaotruntime`、`gradle`、无头浏览器、孤儿 MCP），在界面提供**需人工二次确认**的「结束孤儿进程并清理」按钮（自动守护绝不杀进程）。
6. **平时普通权限 + VHDX 按需单次 UAC 提权 + 模型全周期治理**：主程序普通用户权限零弹窗启动；仅在执行 WSL2/Docker `.vhdx` 紧缩时按需发起单次 `runas` UAC 提权；模型侧覆盖 `.incomplete` 残片清理、HuggingFace 旧版本裁剪、冷模型跨盘联接与跨工具重复大权重指纹去重。
7. **智能零配置自动发现**：自动读取工具链环境变量、只读查询注册表定位跨盘 WSL2 `.vhdx`、从 `archive.db` 会话历史与活跃进程自动提取高频工作区根（如 `D:\frameworks`、`E:\winsegit`、`H:\run`），开箱即用。

---

## 二、总体架构图（“四擎基座 + 五环治理 + AI 协同桥”）

```mermaid
flowchart TD
    subgraph ENTRY["单文件交付层 (agentvault.exe — 零外部依赖)"]
        GUI["原生暗色桌面工作台 (eframe/egui)\n五环视图 · 守护仪表盘 · 规则中心 · 历史回收站 · 会话检索"]
        CLI["结构化命令行 (clap CLI)\n人类交互输出 & --json 机器可读输出"]
        BRIDGE["AI Agent 协同桥 (agent_bridge)\n内置 stdio MCP Server · 一键导出 Skill · 沙盒租约登记"]
    end

    subgraph RINGS["上层：五环治理业务域 (统一实现 CleanupDomainProvider)"]
        R1["第一环：AI 客户端状态与记忆 (agent_state)\nCodex / Cursor / Antigravity / OpenCode / WorkBuddy / Claude / Windsurf / Cline\n先增量归档会话再瘦身 · SQLite 热点剖析 · workspaceStorage/.pack 清理"]
        R2["第二环：Agent 并行派生现场 (agent_sprawl)\nH:\\run · CodexTemp · rm-p0-* 多轮实验沙盒\nGit Worktree 孤儿工作树安全剪枝 · Playwright 旧内核与无头会话残留"]
        R3["第三环：临时模式、工程构建与包缓存 (pattern_and_caches)\n%TEMP%\\flutter_tools.* · mockitoboot*.jar · foundry-rm-smoke-* · scoped_dir*\n.dart_tool/flutter_build 哈希保留裁剪 · target/node_modules · uv/pip/gradle/cargo/pnpm"]
        R4["第四环：本地大模型与多模态权重 (model_hub)\nOllama (孤儿 blob 检测) · HuggingFace (.incomplete & 多 revision) · LM Studio · PyTorch\n头中尾极速指纹查重 · 同盘硬链接去重 · 冷模型跨盘透明 Junction"]
        R5["第五环：容器与虚拟磁盘黑洞 (container_vhdx)\nDocker 悬空镜像 / 停止容器 / BuildKit 缓存透视\n跨盘定位 WSL2/Docker .vhdx · 宿主机物理大小 vs 真实占用空洞诊断 · 按需 UAC 紧缩"]
    end

    subgraph FOUNDATION["底层：四擎守护基座 (src/foundation/)"]
        DISCOVER["0. 零配置环境发现器 (AutoDiscovery)\n环境变量 · WSL 注册表 BasePath · 归档历史与活跃进程高频工程根"]
        SCAN["1. 多模极速扫描与指纹引擎 (ScanEngine)\nWin32 零额外 syscall · Rayon 并行 · globset DFA\n目录树深层 mtime / 多层沙盒分桶 / 剪枝模式匹配 / 大文件三段指纹"]
        GUARD["2. 路径级风控与孤儿进程守卫 (SafetyGuard)\n命令行&CWD路径锁 · Win32 Restart Manager 句柄锁 · 孤儿进程识别\nDocker Bind-Mount 探测 · Git 脏状态检查 · 跨脚本引用图 · 租约/白名单哨兵"]
        EXEC["3. 八策略空间治理执行器 (CleanupExecutor)\nfast_purge · same_volume_trash · retain_latest_n · safe_quarantine\nrelocate_junction · hardlink_dedup · compact/vacuum · vhdx_compact_elevated"]
        GUARDIAN["4. 应用内定时与水位守护引擎 (InAppGuardian)\n窗口打开/最小化期间后台运行 · 60s 零开销磁盘水位轮询\n严格执行 L0/L1/L2/L3 恢复成本四级自治契约 · 单次熔断与审计落库"]
    end

    GUI --> RINGS
    CLI --> RINGS
    BRIDGE --> RINGS
    GUI --> GUARDIAN
    CLI --> GUARDIAN
    BRIDGE --> GUARD
    BRIDGE --> EXEC
    RINGS --> DISCOVER
    RINGS --> SCAN
    SCAN --> GUARD
    GUARD --> EXEC
    GUARDIAN --> SCAN
    GUARDIAN --> GUARD
    GUARDIAN --> EXEC
```

---

## 三、核心创新机制详解

### 3.1 恢复成本四级自治矩阵（Restore-Cost 4-Level Matrix）

彻底改变按“体积大小”盲删的粗糙逻辑，所有扫描产出的 `GovernanceNode` 均由 `DomainProvider` 给出初始恢复成本等级，再经 `SafetyGuard` 动态校验升降级：

| 等级 | 定义与恢复成本 | 典型资产示例 | 应用内自动守护动作（定时 / 低水位触发） | 手动 GUI / CLI 推荐动作 |
|---|---|---|---|---|
| **L0：零恢复成本（纯孤儿垃圾）** | 崩溃残留或已被新构建取代的临时副产物，删后零副作用、无需重新下载 | 过冷却期且无锁的 `%TEMP%\flutter_tools.*`、`mockitoboot*.jar`、`hsperfdata_*`、`foundry-rm-smoke-*`、`scoped_dir*`、客户端更新安装包、`HF/*.incomplete` 残片、`.dart_tool/flutter_build` 淘汰的旧哈希（保留最新 1 项） | **允许自动 `fast_purge` 极速直删** | 一键安全直清 |
| **L1：低恢复成本（可瞬时回滚沙盒）** | 已停更的 AI 实验轮次或已合并干净的 Git Worktree，源码已在主仓，但保留短期后悔窗口更稳妥 | `H:\run\dl11` 超过 4 天无锁无引用的历史沙盒、`CodexTemp\s11-*`、`git status` 干净且分支已合并的孤儿 Worktree | **自动 `same_volume_trash` 移入同盘 `.agentvault-trash`**（保留默认 48h 后悔期） | 同盘瞬移暂存 / 确认后极速直删 |
| **L2：中/高重建成本（重下载/重编译/需停服务）** | 删后安全但下次构建需重新联网下载数 GB，或执行期间需中断 WSL/Docker | `uv` / `pip` / `Gradle` / `Cargo` / `pnpm` 全局缓存、`ms-playwright` 历史浏览器内核、闲置项目 `target/` 与 `node_modules`、Docker 缓存、WSL2 `.vhdx` 虚拟磁盘空洞 | **绝不自动执行**；仅在低水位时弹出高优可省空间提醒卡片 | 按需勾选直删 / 按需单次 UAC 提权紧缩 VHDX |
| **L3：不可再生资产（核心记忆/正式权重/孤本）** | 包含未备份的人类/AI 智慧结晶、几十 GB 正式大模型或正在被活跃进程/容器锁定的现场 | 6 大客户端核心对话记录与 `state.vscdb`、Ollama/HF 正式模型权重、`H:\Foundry-Demos` / `*-plan.md` 白名单、含 `.agentvaultkeep` 或未到期 `.agentvault.toml` 租约目录、**任何命中活锁的目录** | **永久保护禁删**（自动守护完全跳过） | 先增量同步至 `archive.db` -> NTFS 压缩 / 跨盘透明 Junction 迁移 / 同盘硬链接去重 |

---

### 3.2 路径级风控守卫与僵尸孤儿进程收割（`foundation::guard`）

1. **双引擎句柄与路径锁定位（`process_lock.rs`）**：
   - **全局进程命令行与 CWD 扫描（`sysinfo`）**：提取所有进程命令行参数与工作目录中引用的规范化路径（精确识别 `python.exe H:\run\sds-e15-1216\...`、`java.exe ...`、`dartaotruntime.exe ...flutter_tools.8f1df863...`），**仅锁定活跃子树及其祖先链**，同盘闲置兄弟目录照常清理。
   - **Win32 原生重启管理器句柄探测（`Rstrtmgr.dll`）**：对选中的待清理文件/目录调用 Windows 官方 `RmStartSession` / `RmRegisterResources` / `RmGetList` API，即使进程命令行里没写路径（例如通过环境变量或相对路径打开了文件句柄），也能精准揪出死锁该文件的具体 PID 与进程名！
2. **僵尸孤儿进程甄别与手动收割（`orphan_reaper.rs`）**：
   - **孤儿判定准则**：进程占用了待清理的临时/沙盒路径 **且** 其 `ParentProcessId` 已不存在（或父进程创建时间晚于子进程，即 PID 复用后的孤儿） **且** 属于已知开发/Agent 派生子进程白名单（`dartaotruntime.exe`、`dart.exe`、`java.exe` Gradle/Mockito 进程、带 `--headless`/`--user-data-dir=%TEMP%` 的 `chrome.exe`/`msedge.exe`、带 MCP 参数的 `node.exe`/`uv.exe`/`python.exe`）。
   - **严格安全边界**：应用内自动守护**绝不杀任何进程**；仅在预检弹窗与锁详情中醒目标注 `[僵尸孤儿进程 · 父终端已退出]`，提供需用户显式点击的 **「结束该孤儿进程并继续清理」** 按钮（绝不允许对系统关键进程、IDE 主进程或数据库主服务显示该按钮）。
3. **Docker 容器 Bind-Mount 锁（`docker_mount.rs`）**：
   - 静默调用 `docker inspect` 解析所有容器 `Mounts[].Source`（自动换算 Windows 盘符与 `/h/...`、`/mnt/h/...` 路径）：`running`/`restarting` 容器直接作为硬性 **Blocker** 保护目录（如挂载 `round23` 的 6 个容器）；`exited` 容器标为 **Warning** 提醒先移除旧容器。
4. **Git Worktree 干净度校验（`git_guard.rs`）**：
   - 对发现的 Git Worktree 目录执行只读 `git -C <path> status --porcelain` 与未推送提交检查：凡有未提交改动（Dirty）或独有未合并提交的 Worktree，一律强制保护为 `L3`，严禁一键误删。
5. **跨脚本硬编码引用图与租约哨兵（`ref_graph.rs` + `lease.rs`）**：
   - 自动扫描活跃沙盒与保护区内的 `.py`/`.ps1`/`.cmd`/`.gradle`/`.json`/`.md` 文本，凡被硬编码引用的兄弟目录（如 `ocr899`、`sdk791`、`oms2348`、`light17/18`、`round21/22`）自动升为保护/待审并展示引用代码行；
   - 原生识别目录内的 `.agentvaultkeep`（永久禁删）与 `.agentvault.toml`（AI 申报的沙盒租约）。

---

### 3.3 八大空间治理执行器（`foundation::executor`）

1. **`fast_purge`（Rayon 多线程极速直删）**：并发遍历解链百万小文件、自动清除 Windows `FILE_ATTRIBUTE_READONLY`（解决 `.git/objects/pack` 与 Gradle JAR 拒删）、遇到 NTFS `ReparsePoint` 仅断开联接绝不递归穿透。
2. **`same_volume_trash`（同盘毫秒级移入暂存回收站）**：同分区 `fs::rename` 瞬移至 `<盘符>:\.agentvault-trash\<op_id>\`，处理 H 盘 `500 GB` 目录仅需毫秒级且不占外盘一分钱空间；写入 `operations.db` 元数据，支持**1 秒原路撤销还原**，也支持到期（如 48h）后台多线程静默销毁。
3. **`retain_latest_n`（保留最新 N 项智能裁剪）**：按子项 `deep_latest_mtime` 排序，强制保留最新 `N` 个子目录及匹配 `keep_file_globs` 的文件（如 `.dart_tool\flutter_build` 保留最新 1 个 MD5 哈希目录 + `dart_plugin_registrant.dart`；HuggingFace `snapshots/` 保留最新 `main` 指向的 revision；`ms-playwright` 保留最新 1 套浏览器内核），精准削平历史堆积。
4. **`safe_quarantine`（跨盘安全隔离与还原）**：将 C 盘缓存移至空闲盘隔离区，支持一键还原与历史页一键清空副本。
5. **`relocate_junction`（跨盘透明迁移 + NTFS Junction）**：适用于把数十 GB 的客户端会话目录或本地冷大模型目录无感搬离 C 盘，原软件零配置照常读写，随时一键回迁。
6. **`hardlink_dedup`（大权重同盘硬链接去重 / 跨盘副本清理）**：基于“文件大小 + 头/中/尾各 4MB BLAKE3 快速指纹 + 全量复核”确认两个 `.gguf`/`.safetensors`/blob 完全一致后，同分区可替换为 NTFS 硬链接（`fs::hard_link`，两处工具同时可用但只占一份磁盘空间！），跨分区可安全清理冗余副本。
7. **`ntfs_compress` / `sqlite_vacuum`**：原地透明压缩纯文本日志与紧缩高 `freelist` SQLite（在 `freelist ≈ 0` 如 Cursor `state.vscdb` 未跑内部 `GC Agent KV Blobs` 前主动预警提示）。
8. **`vhdx_compact_elevated`（WSL2 / Docker 虚拟磁盘按需单次 UAC 提权紧缩）**：
   - 普通权限扫描诊断：通过注册表 `Lxss` 与 Docker 配置定位全盘所有 `.vhdx`，对比宿主机 `.vhdx` 文件体积与 `wsl -d <distro> -- df -B1 /` 内部真实已用字节，直观展示**“可回收虚拟磁盘空洞（例如物理占 68 GB / 实际仅用 19 GB -> 可回收 ~49 GB）”**；
   - 按需单次提权执行：用户点击「紧缩虚拟磁盘」并确认暂停 WSL/Docker 后，主程序调用 `ShellExecuteW("runas", "agentvault.exe", "internal-compact-vhdx --vhdx <path> --result-file <tmp>", ...)` 仅对该子进程弹一次 UAC：依次执行 `wsl --shutdown` -> 优先调 `Optimize-VHD -Mode Full`（若未装 Hyper-V 模块则自动回退 `diskpart` `attach vdisk readonly` + `compact vdisk` + `detach vdisk`），完成后回传压缩前后精确差值并记入 `operations.db`！同时支持一键写入 `%USERPROFILE%\.wslconfig` `sparseVhd=true`。

---

### 3.4 AI-Native 双向协同桥（`src/agent_bridge/` —— 让 AI 自己守规矩）

同一个 `agentvault.exe` 内置轻量零外部依赖的 **JSON-RPC 2.0 over `stdio` MCP Server**（`agentvault mcp`）与 **Skill 导出器**（`agentvault skill install` 或 GUI 内一键安装到 Codex / Claude Code / Antigravity / Cursor / WorkBuddy）：

#### A. 暴露给本机 AI Agent 的受控 MCP 工具集
1. `disk_guardian_status`：返回各盘实时剩余空间、水位告警状态（`Healthy` / `Warning` / `Critical`）以及推荐的临时构建输出盘（例如当 C 盘 `< 10 GB` 时引导 Agent 把临时构建指向剩余充裕的盘符）。
2. `register_scratch_lease`：Agent 创建临时实验目录（如 `H:\run\exp-20261220` 或独立 Git Worktree）时调用，传入 `path`、`owner_agent`、`purpose`、`ttl_hours`（如 `24`）及 `keep_deliverables`（如 `["report.md", "dist/*.zip"]`），自动在该目录生成 `.agentvault.toml` 租约文件：
   - 租约有效期内，AgentVault 自动将其作为 `L3` 保护，绝不误删；
   - 租约过期且无活跃进程/Docker 锁后，自动降级为 `L1` 可安全回收（且自动保留 `keep_deliverables` 匹配文件！）。
3. `reclaim_completed_scratch`：Agent 任务跑完收尾时调用，请求回收自己刚用完的临时沙盒或构建目录——**强制经过 `SafetyGuard` 全量校验**（禁止越权删除非工作区/系统目录/L3 白名单，默认优先移入 `same_volume_trash` 并落库 `operations.db`），彻底终结 AI Agent 乱写 `rm -rf` / `Remove-Item -Recurse -Force` 删库跑路或卡死终端的隐患！
4. `inspect_reclaimable_bloat`：只读查询当前机器五环可清理空间摘要，供 Agent 辅助用户做存储诊断。

#### B. 沙盒租约文件规范（`.agentvault.toml`）
```toml
schema_version = 1
owner = "codex"
purpose = "foundry-sds-integration-smoke"
created_at = "2026-12-20T13:30:00+08:00"
expires_at = "2026-12-21T13:30:00+08:00"
on_expire = "same_volume_trash"
keep_globs = ["evidence/**", "*.md", "final-*.zip"]
```

---

## 四、五环业务域与内置规则清单

### 第一环：AI 编码客户端状态与记忆（`domains::agent_state`）
- **覆盖工具**：`Codex`、`Cursor`、`Antigravity`、`OpenCode`、`WorkBuddy`、`Claude Code` + 扩展 `Windsurf`、`Cline`。
- **深度治理点**：
  - `Cursor`：`state.vscdb`（`agentKv:` / `bubbleId:` 热点剖析 + 引导 `GC Agent KV Blobs` 后 `VACUUM`）、`globalStorage/snapshots`（L0/L1）、**新增 `User/workspaceStorage` 僵尸工作区 `.pack` 历史包检测**（识别原项目路径已不存在或超 60 天未打开的工作区缓存）、重复旧版本插件目录清理；
  - `Codex`：`visualizations`（异常 JAR/Gradle 缓存 L0）、`.tmp`、`cache`、`codex-runtimes`、`sessions`（归档后压缩或迁移）、`thread_history_*.sqlite` 投影诊断；
  - `Antigravity`：`brain`（对话先增量归档，内部的编译产物/旧 `scratch/`/超期海量截图帧可独立瘦身）、`cache`、`html_artifacts`、`antigravity-browser-profile` 缓存；
  - `OpenCode` / `WorkBuddy` / `Claude Code`：V1/V2 双表 SQLite 剖析、遗留 `storage/`、客户端自动更新器安装包残留（L0）。

### 第二环：Agent 并行派生现场（`domains::agent_sprawl`）
- **多轮实验沙盒工作区**：自动发现 + 用户配置（如 `H:\run`、`H:\CodexTemp`、`H:\rm-p0-*`），支持分桶深层 `mtime` 热/温/冷着色、NTFS 小文件簇损耗计算、跨脚本引用图与孤本白名单保护。
- **Git Worktree 孤儿工作树扫描器**：
  - 扫描 `~/.codex/worktrees`、`~/.claude` 及已发现 Git 主仓的 `git worktree list --porcelain`；
  - 自动区分：`损坏/目录已失联 Worktree`（一键 `git worktree prune`）、`干净且已合并闲置 Worktree`（L1 可安全回收）、`含未提交代码 Dirty Worktree`（L3 强保护）。
- **浏览器自动化与 Computer-Use 残留**：
  - `%LOCALAPPDATA%\ms-playwright`（识别多套历史 `chromium-*`/`firefox-*`/`webkit-*` 版本，支持 `retain_latest_n(1)` 保留最新一套，L2）；
  - 无头浏览器崩溃遗留的临时 Profile 与录制帧批次（联动第三环 `%TEMP%\scoped_dir*`、`playwright-artifacts-*`）。

### 第三环：固定模式临时文件、工程构建与包缓存（`domains::pattern_and_caches`）
- **系统 `%TEMP%` 高频孤儿规则包（默认 L0，支持定时自动直删）**：
  - `flutter_tools*`（含嵌套 `flutter_test_compiler.*`，冷却期 `2h`，关联 `dart`/`dartaotruntime` 路径锁）
  - `mockitoboot*.jar`、`hsperfdata_*`、`jna-*`（冷却期 `6h`）
  - `foundry-rm-smoke-*`、`foundry-mcp-tools*`、`codex-index-*`（冷却期 `4h`）
  - `scoped_dir*`、`playwright*`、`puppeteer_dev_chrome_profile-*`（冷却期 `4h`）
  - `MSBuildTemp*`、`NuGetScratch*`、`cursor-inno-updater-*`、`rust_mozprofile*`（冷却期 `12h`）
- **工程工作区固定模式中间态（自动从归档历史/进程发现工程根，如 `D:\frameworks`、`E:\winsegit`）**：
  - **Flutter / Dart**：`**\.dart_tool\flutter_build` -> **`retain_latest_n(1)`**（保留最新 1 个 32 位哈希目录 + `dart_plugin_registrant.dart` 等非哈希文件，旧哈希过 `12h` 归为 L0！）；`**\build\test_cache`、`**\.dart_tool\*verify*`、`**\.dart_tool\*.log`（过 `24h` 归为 L0/L1）；
  - **闲置项目构建大户（Kondo 模式，归为 L2 仅提醒手动清）**：最后修改超 `14–30 天` 项目的 Rust `target/`、前端 `node_modules/`、Java/Android `.gradle/` 与 `build/`、Python `.venv/`。
- **全局包管理器缓存透视（全部归为 L2，清晰标注恢复成本）**：
  - `uv` (`%LOCALAPPDATA%\uv\cache`)、`pip` (`%LOCALAPPDATA%\pip\Cache`)、`Cargo` (`~/.cargo/registry/cache` & `git/db`)、`Gradle` (`~/.gradle/caches`)、`pnpm` (`%LOCALAPPDATA%\pnpm\store`)、`npm` (`%LOCALAPPDATA%\npm-cache`)。
- **用户自定义规则编辑器**：支持在 GUI 或 `%LOCALAPPDATA%\AgentVault\rules.toml` 随时增删改任意目录 + Glob 模式 + `min_age_hours` + `keep_latest_n` + `restore_cost_level`。

### 第四环：本地大模型与多模态权重中心（`domains::model_hub`）
- **自动扫描目录**（读取 `OLLAMA_MODELS`、`HF_HOME` 等环境变量 + 默认路径）：
  - **Ollama (`~/.ollama/models`)**：交叉比对 `manifests/**` JSON 中引用的 `digest` 与 `blobs/sha256-*` 物理大文件——**无任何 manifest 引用的孤儿下载残片 blob 直接标为 L0/L1 可清理**；正式在册模型按大小与最后访问时间列出（L3），支持整目录跨盘 Junction 迁出 C 盘。
  - **HuggingFace Hub (`~/.cache/huggingface/hub`)**：
    - `blobs/*.incomplete` 失败下载残片 -> **L0 立即可清**；
    - 同一 `models--<org>--<repo>` 下存在多个历史 `snapshots/<commit>` -> 支持 **`retain_latest_n(1)`**（保留 `refs/main` 指向的当前快照并回收未被硬链接引用的旧版孤儿 blob）；
  - **LM Studio (`~/.lmstudio/models`) / PyTorch (`~/.cache/torch`) / Whisper / ONNX**：体积透视与冷模型跨盘透明联接。
- **跨工具大权重极速查重**：对 `>= 256 MB` 的 `.gguf` / `.safetensors` / `.bin` / Ollama `sha256-*` 跑三段快速指纹，发现同一模型在多个工具重复存储时，提供同盘 `hardlink_dedup` 硬链接合并或冗余副本清理。

### 第五环：容器与虚拟磁盘黑洞（`domains::container_vhdx`）
- **Docker 空间透视与安全清理（L2）**：
  - 静默调用 `docker system df -v`（若 Docker 未启动则优雅降级仅做静态 `.vhdx` 磁盘扫描），分项展示悬空镜像（Dangling Images）、已停止容器（Stopped Containers）、未挂载卷（Unused Volumes）与 BuildKit 缓存，并高亮正在挂载本机工作目录（如 `H:\run`）的活动容器列表。
- **WSL2 / Docker `.vhdx` 虚拟磁盘紧缩器（L2，按需单次 UAC）**：
  - 通过注册表 `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss` + Docker Desktop 数据目录配置，自动跨全盘（`C:`~`H:`）找出所有 `ext4.vhdx` 与 `docker_data.vhdx`；
  - 计算宿主机 `.vhdx` 物理占用 vs 虚拟机内部真实文件占用，直观显示**可压出的空洞 GB 数**；
  - 提供一键「按需 UAC 提权紧缩」与 `.wslconfig` `sparseVhd=true` 状态检测/开启。

---

## 五、目标源码模块结构（`src/`）

```text
E:\winsegit\AgentVault\
├── Cargo.toml
├── plans\
│   └── 2026-12-20-v3-architecture-refactor-plan.md
├── rules\                              # 编译期 include_str! 内嵌的官方规则库（支持导出到用户目录覆写）
│   ├── builtin_temp_rules.toml
│   ├── builtin_workspace_rules.toml
│   └── builtin_runtime_sandboxes.toml
├── src\
│   ├── main.rs                         # 单文件多模入口：GUI (默认) / CLI / guard / mcp / internal-compact-vhdx
│   ├── lib.rs
│   ├── config.rs                       # 全局配置、rules.toml & guardian.toml 持久化管理
│   │
│   ├── foundation\                     # 【底层四擎守护基座】
│   │   ├── mod.rs
│   │   ├── types.rs                    # RingKind, RestoreCostTier (L0..L3), ThermalTier, GovernanceNode, RuleSpec
│   │   ├── discovery.rs                # 环境变量、WSL 注册表、archive.db 历史工程根自动发现
│   │   ├── platform_fs.rs              # Win32 FIND_DATAW 遍历、压缩大小、分区余量、Junction、UAC runas 启动器
│   │   ├── fingerprint.rs              # 大文件三段采样 + BLAKE3/SHA-256 快速内容指纹与硬链接检测
│   │   ├── scanner.rs                  # TreeAggregate / ShallowBucket / GlobPatternBatch 并行扫描算子
│   │   ├── guard\                      # 路径级多维安全守卫
│   │   │   ├── mod.rs
│   │   │   ├── process_lock.rs         # sysinfo 命令行&CWD路径锁 + Win32 Rstrtmgr.dll 文件句柄占用检测
│   │   │   ├── orphan_reaper.rs        # 父进程销毁判定、僵尸孤儿进程识别与手动受控终止
│   │   │   ├── docker_mount.rs         # Docker 容器 Bind-Mount 路径映射与 running/exited 分级
│   │   │   ├── git_guard.rs            # Git Worktree 脏状态与未合并分支只读保护
│   │   │   └── ref_and_lease.rs        # 跨脚本硬编码引用图、.agentvaultkeep 白名单与 .agentvault.toml 租约解析
│   │   ├── executor\                   # 八大空间治理执行器
│   │   │   ├── mod.rs
│   │   │   ├── fast_purge.rs           # Rayon 并行极速直删（去只读 + ReparsePoint 隔离）
│   │   │   ├── same_vol_trash.rs       # 同盘毫秒级移入 .agentvault-trash 与后悔期满自动清理
│   │   │   ├── retain_trimmer.rs       # 保留最新 N 个子目录/哈希/快照裁剪器
│   │   │   ├── quarantine_junction.rs  # 跨盘安全隔离、跨盘透明 Junction 迁移及一键还原
│   │   │   ├── dedup_hardlink.rs       # 同盘大文件硬链接去重
│   │   │   ├── inplace.rs              # NTFS compact 透明压缩 + SQLite VACUUM
│   │   │   └── vhdx_compact.rs         # WSL2/Docker VHDX 空洞估算与按需 UAC 提权紧缩子进程实现
│   │   ├── audit_store.rs              # operations.db 统一操作审计、撤销状态、守护日志（向后兼容 v2）
│   │   └── guardian.rs                 # 应用内定时巡检与 60s 低水位实时哨兵（严格执行 L0/L1 自治契约）
│   │
│   ├── domains\                        # 【上层五环治理业务域】
│   │   ├── mod.rs                      # RingRegistry 与五环并行编排
│   │   ├── agent_state\                # 第一环：6+2 AI 客户端状态、workspaceStorage/.pack、SQLite 热点剖析
│   │   ├── agent_sprawl\               # 第二环：H 盘多轮沙盒、Git Worktree 孤儿剪枝、Playwright 残留
│   │   ├── pattern_and_caches\         # 第三环：%TEMP% 批次聚合、.dart_tool/flutter_build 裁剪、全局包缓存
│   │   ├── model_hub\                  # 第四环：Ollama 孤儿 blob、HF 残片与旧快照、跨工具大权重指纹去重/迁移
│   │   └── container_vhdx\             # 第五环：Docker 空间透视与跨盘 WSL2/Docker .vhdx 紧缩
│   │
│   ├── archive\                        # 跨工具对话归档中心（SQLite FTS5 + Zstd 压缩同步、检索、Markdown 导出）
│   ├── agent_bridge\                   # 【AI-Native 协同桥】
│   │   ├── mod.rs
│   │   ├── mcp_stdio.rs                # 标准 JSON-RPC 2.0 stdio MCP Server (4 个受风控保护的守护工具)
│   │   └── skill_exporter.rs           # 一键生成/安装 Codex / Claude Code / Antigravity / Cursor 磁盘守护 Skill
│   │
│   ├── cli.rs                          # 完整 CLI（兼容原有命令 + 新增 guard / rules / lease / mcp / skill / vhdx）
│   └── gui\                            # 原生暗色桌面工作台（模块化拆分，延续深空暗黑配色 + Win11 暗色标题栏 + 矢量图标）
│       ├── mod.rs                      # 顶栏磁盘水位灯带、五环空间分布条、下划线导航与后台守护状态指示灯
│       ├── theme_icons.rs              # 统一色彩系统与 Painter 自绘矢量图标库
│       ├── tab_rings.rs                # 五环治理主工作台（支持按环/按 L0-L3 过滤、孤儿进程解锁、一键 L0 直清 / L1 同盘暂存）
│       ├── tab_guardian_rules.rs       # 应用内守护开关、低水位阈值、自定义 Glob 规则编辑器、AI Skill/MCP 一键接入面板
│       ├── tab_history_trash.rs        # 审计历史、一键撤销还原、各盘 .agentvault-trash 暂存区与跨盘隔离区管理
│       ├── tab_archive.rs              # 会话归档全文检索与阅读器
│       └── modal_preflight.rs          # 路径锁/孤儿进程收割确认/Docker 挂载/引用代码行/恢复成本可视化预检弹窗
└── tests\                              # 分层单元测试与端到端集成测试
```

---

## 六、桌面 GUI 体验升级设计（保持克制、高密、极速）

在刚刚精修验收通过的深空暗黑视觉体系（`#0B1120` 画布 + Win11 原生暗色标题栏 + 像素级锁定列宽 + 零 Emoji 纯矢量图标）基础上进化：

1. **顶部「多盘水位 + 五环占比」双仪表盘**：
   - 分区水位芯片实时显示各盘余量与守护状态灯（绿 `健康` / 黄 `关注` / 红 `低水位守护中`）；
   - 五环堆叠占比条直观展示 `客户端状态`、`Agent 沙盒/Worktree`、`临时与构建缓存`、`本地大模型`、`容器与 VHDX` 各自吃掉了多少空间，点击任意一环直接过滤表格。
2. **治理主表新增三大高价值视觉标识**：
   - **恢复成本角标**：`L0 零成本可直清`（青蓝）、`L1 建议同盘暂存`（翠绿）、`L2 重建缓存/手动`（琥珀）、`L3 核心保护/活锁`（紫/灰）；
   - **冷热与锁证据角标**：`Hot <24h` / `Warm 1-4d` / `Cold >4d`；若被占用则直接显示 `[PID 47776 dartaotruntime · 僵尸孤儿]` 或 `[Docker: 6 容器挂载中]` 或 `[被 oms2348 脚本引用]`；
   - **一键快捷动作栏**：`一键选 L0 安全直清`、`一键选 L1 同盘瞬移暂存`、`保留最新 1 项裁剪`。
3. **「守护策略 · 规则 · AI 协同」中心页**：
   - 应用内守护总开关（窗口最小化时按周期与磁盘水位自动执行 L0 直删 + L1 同盘暂存，顶部显示“上次自动守护已静默释放 X.XX GB”）；
   - 规则列表支持可视化开关与新增自定义固定目录/通配规则；
   - **「一键赋能本机 AI Agent」卡片**：一键把 `AgentVault Disk Guardian` Skill 与 MCP 配置写入本机 Claude Code / Codex / Antigravity / Cursor，让 AI 立刻学会查水位、登记沙盒 TTL 和安全自清理。

---

## 七、新增依赖评估（极简、纯静态编译、保持 ~9 MB 单文件体量）

仅增加 3 个成熟纯 Rust 库（无任何 C 动态库或外部运行时依赖）：
- `toml = "0.8"`：读写 `rules.toml`、`guardian.toml` 与沙盒 `.agentvault.toml` 租约文件；
- `globset = "0.4"`：编译期/运行期将数十条路径通配符编译为单一 DFA 高速匹配；
- `blake3 = "1.5"`：超高速（数 GB/s）计算大模型 `.gguf`/`.safetensors` 三段指纹以实现跨工具秒级查重；
- `windows-sys` 增开 `"Win32_System_RestartManager"` 与 `"Win32_UI_Shell"`（均为系统内置 DLL `Rstrtmgr.dll` / `Shell32.dll` 绑定，用于精确文件句柄占用查询与 VHDX 按需单次 `runas` UAC 提权，零体积膨胀）。

---

## 八、六阶段渐进式落地路线图（每阶段可独立编译、测试与本机实扫验证）

### Phase 0：保存 v2 稳定基线
- 将当前已通过 6/6 测试与实机 UI 验收的 Rust v2 代码提交 Git 基线（例如 `feat(v2): native dark Rust GUI and CLI with direct cleanup`），确保随时可回退。

### Phase 1：底层四擎守护基座（`src/foundation/`）与第一环平滑迁移
- 落地 `RestoreCostTier (L0..L3)`、零配置环境发现器（环境变量 + WSL 注册表 + 归档历史工程根）；
- 落地路径级进程命令行锁 + Win32 `RestartManager` 句柄锁 + 僵尸孤儿进程识别器 + Docker Bind-Mount 探测 + `.agentvaultkeep`/`.agentvault.toml` 租约守卫；
- 落地 `fast_purge`（Rayon 并行直删）、`same_volume_trash`（同盘毫秒级暂存与还原）、`retain_latest_n`（保留最新 N 项裁剪）；
- 将现有 6+2 AI 客户端平滑迁入第一环 `domains::agent_state`（并补齐 Cursor `workspaceStorage/*.pack` 僵尸历史包识别），保持原有全部测试零回归。

### Phase 2：落地第三环（`%TEMP%` 孤儿批次 + `.dart_tool/flutter_build` 工程裁剪 + 全局包缓存）
- 落地 `rules.toml` 规则引擎、`%TEMP%` 批次聚合器（`flutter_tools.*`、`mockitoboot*.jar`、`foundry-rm-smoke-*`、`scoped_dir*` 等）与工作区剪枝扫描器；
- 落地 `.dart_tool\flutter_build` 多哈希 `retain_latest_n(1)` 裁剪、Kondo 式闲置项目构建产物检测与 `uv`/`pip`/`Gradle`/`Cargo`/`pnpm`/`npm` 全局缓存透视。

### Phase 3：落地第二环（H 盘 AI 运行沙盒 + Git Worktree 孤儿剪枝 + Playwright 治理）
- 落地多层实验沙盒分桶深层 `mtime` 扫描器与跨脚本硬编码引用图（`ref_graph.rs`）；
- 落地 `git worktree` 孤儿工作树安全扫描与脏状态保护，以及 `ms-playwright` 多版本浏览器内核裁剪；
- 在本机 `H:\`、`C:\`、`D:\` 执行只读全景扫描校验，确保活跃进程、6 个 Docker 容器挂载、脚本引用项与孤本白名单 100% 精准保护。

### Phase 4：落地第四环（本地大模型权重中心）与第五环（Docker & WSL2 `.vhdx` 按需提权紧缩）
- 落地 Ollama 孤儿悬空 blob 检测、HuggingFace `.incomplete` 残片与历史 snapshot 裁剪、`blake3` 三段指纹跨工具大权重查重与 `hardlink_dedup` 同盘硬链接去重 / 冷模型跨盘 Junction；
- 落地 Docker 空间透视与跨盘 `.vhdx` 空洞诊断 + `internal-compact-vhdx` 按需单次 UAC 提权紧缩子任务。

### Phase 5：落地应用内守护引擎（`InAppGuardian`）与 AI-Native 协同桥（`MCP` + `Skill`）
- 落地窗口打开/最小化期间的后台定时巡检与 60s 低水位实时哨兵（严格执行 L0 自动直删 + L1 同盘暂存契约 + 熔断上限 + `operations.db` 审计）；
- 落地 `agentvault mcp`（4 个受风控保护的 stdio MCP 工具）、`agentvault lease` CLI 与一键安装 Codex / Claude Code / Antigravity / Cursor `disk-guardian` Skill。

### Phase 6：模块化升级原生暗色桌面工作台（`src/gui/`）与本机自举实战治理
- 拆分 `src/gui/*`，完成五环空间仪表盘、L0–L3 过滤与一键动作、孤儿进程手动收割确认、应用内守护/规则/Skill 接入中心、同盘暂存回收站管理；
- `cargo test` 全量自动化测试 + `cargo build --release` 零警告出包 + 实机窗口截图验收；
- **使用编译好的 `agentvault.exe` 直接为你实测解决本机 C 盘、D 盘（`flutter_build` 等）与 H 盘的真实空间告警**。
