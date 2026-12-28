# DiskWarden（磁盘守望者）

DiskWarden 是 Windows 上的磁盘分析与清理工具。双击 `DiskWarden.exe` 打开桌面工作台，同一个程序也提供命令行、MCP 服务和 Skill 导出。项目原名 AgentVault，保留了跨客户端对话归档和全文检索功能。

**新安装只监测磁盘水位。** 先运行演练，核对匹配路径、保留文件和预计空间。开启清理授权后，守护巡检会永久删除符合条件的 L0 文件，并销毁已到期且通过核验的暂存项。同盘暂存期间，文件仍占用原盘空间。

## v3.2.2 修订版升级提示

- 升级前退出旧版守护。保留原数据目录、暂存目录和备份。首次启动后核对清理授权和已启用的规则，再执行演练。
- 查看回收结果时，预计回收、已暂存与净释放分别显示。硬链接仍有其他引用时，不会把整份文件算作已释放。
- 如果换库或恢复中断，请先查看暂存站及候选路径。存在冲突时可用 `trash restore <id> --to <新路径>` 另存经核验的备份，目标必须不存在。
- 本修订版修复 Cursor 数据库恢复标记、SQLite 用户表识别、规则并发写入、保护 Glob 深层匹配、硬链接空间统计和沙盒 Junction 越界检查，并增加回归测试。升级后建议重新运行一次演练。
- 规则写回会保留未来版本字段，升级过程中不会丢弃未知的 `rules.toml` 设置。

## 先看哪些文件占用了空间

在解压目录中打开 PowerShell。以下命令可以在未授予清理权限时运行。

```powershell
.\DiskWarden.exe drives --json
.\DiskWarden.exe guard --status
.\DiskWarden.exe scan --rings all --history-first
.\DiskWarden.exe guard --once --history-only --dry-run --json
```

`--history-first` 在没有历史目标时可能扩大扫描范围。只想检查已知热点时用 `--history-only`。首次安装没有历史记录，演练结果可能为空。需要主动探索时可运行 `.\DiskWarden.exe guard --once --full-scan --dry-run`。

| 扫描范围 | 典型对象 |
|---|---|
| C1 · 客户端状态 `agent_state` | Codex、Cursor、Antigravity、OpenCode、WorkBuddy、Claude Code 等客户端的缓存、会话与 SQLite 数据库 |
| C2 · 任务与沙盒 `agent_sprawl` | 已配置的沙盒、Git 工作树、Playwright 浏览器版本。可以只处理内部构建缓存 |
| C3 · 临时文件与工程缓存 `pattern_and_caches` | `%TEMP%` 残片、Flutter 历史构建、闲置项目的 `target` 和 `node_modules`、全局包缓存 |
| C4 · 模型文件 `model_hub` | Ollama 残片、Hugging Face 历史快照与重复权重 |
| C5 · 容器和虚拟磁盘 `container_vhdx` | Docker 存储和 WSL2 虚拟磁盘。压缩虚拟磁盘需单独操作，可能停止运行中的工作负载 |

## 守护权限与演练

在「守护策略与规则」中勾选或取消「允许清理 L0 和销毁到期暂存」，然后保存。后台在下一轮轮询时读取策略。直接编辑数据目录中的 `guardian.toml` 也可以。

```toml
enabled = true
auto_purge_l0 = false
trash_retention_hours = 48
```

- `enabled` 控制定时和低水位后台巡检。桌面端在窗口存活期间监测，命令行 `guard --daemon` 运行到进程退出。程序不添加开机启动项或系统计划任务。
- `auto_purge_l0` 是守护清理授权。首次使用及旧配置缺此字段时默认为 `false`，旧文件中显式指定的值沿用。后台实清需要两个开关同时开启。手动 `guard --once` 也需要清理授权。关闭守护不会禁用用户单独选择的手动操作或 MCP 请求。
- `guard --daemon --dry-run` 在每次触发时演练，热加载配置无法将该进程切换为实清。演练可写带标记的审计记录，预计量不计入实际释放。`--json` 在持续监测模式下每轮输出一行 JSON。
- `guard --drive C:` 优先检查该盘历史热点，其他盘仍可能参与。`--rings c1 c3` 约束 L0 候选来源。到期暂存按暂存记录独立处理。`--history-only` 与 `--full-scan` 互斥。
- 配置读错或运行中丢失已加载的配置文件时，后台暂停清理并提示。先保存原件并修复配置，再检查运行状态和演练结果。

### 如何判断能不能清理

| 等级 | 处理方式 |
|---|---|
| L0 自动直清候选 | 如过冷却期的临时文件和旧构建产物。授权后仍须通过规则、占用和预算检查。直删和版本裁剪不可撤销 |
| L2 手动处理 | 如过期沙盒、旧模型快照和需要重新下载的缓存。先核对用途，支持暂存的项目可先暂存再验证 |
| L3 核心保护或占用 | 如核心会话库、未提交代码、有效租约、受保护路径或仍在使用的文件。检查占用原因，必要时先独立备份 |

旧版 L0 规则若声明仅手动或同盘暂存，守护会跳过该项。自定义规则的 `keep_file_globs` 可用文件名或相对规则根目录的模式，例如 `dist/*.zip`。清理父目录时保留含独立租约或永久保护标记的子树。

工具会按操作检查进程、句柄、容器挂载、Git 状态与脚本引用。扫描结果是当时的快照。重要文件应另存经验证的独立备份。

### 怎么读空间报告

| 指标 | 示例 |
|---|---|
| 预计回收 | 演练预计可清理 1 GiB，此时实际释放为 0 |
| 已暂存 | 1 GiB 同盘移入 `.diskwarden-trash`，已暂存增加 1 GiB，净释放为 0。销毁时才按实际移除结果计入 |
| 分盘变化和净释放 | 从 C 盘移走 1 GiB，D 盘新增相同物理占用，全机净释放为 0。净释放为负表示总占用增加 |

旧版记录可能仅有原路径大小差，界面以旧口径标注。无法可靠计量时，按估算或待核实处理。发生部分失败或审计异常时，核对已执行项和磁盘上的文件，避免重复删除。

## 暂存与恢复

新暂存默认保留 48 小时，可在守护设置中调整。更改保留期只影响后续暂存，已有记录沿用登记的到期时间。用户可以提前手动销毁。到期后，已授权的巡检或手动清理可以销毁通过校验的暂存项。

```powershell
.\DiskWarden.exe trash list --json
.\DiskWarden.exe trash purge-expired --dry-run
```

如果升级时某块盘离线，重新连接后运行 `.\DiskWarden.exe trash list --rediscover --json`。它会重新检查各盘的暂存清单，将未登记的备份列为待核对。重新发现不会移动或销毁文件。还原遇到离线或同名冲突时会暂停到期销毁，排除冲突后可以再次申请还原。

还原时在「暂存备份站」选择对应记录，或把 `.\DiskWarden.exe trash restore <trash_id>` 中的占位符替换为真实 ID。普通文件重名时先处理冲突，避免覆盖新文件。遇到 `needs_recovery` 时，保留原路径、暂存目录、清单和 `operations.db`，按提示核对双方内容。旧版程序可能无法识别新状态，请勿用旧版守护接管未完成的恢复。

对于 v3.1 的 `tr_` 旧暂存项，若状态为 `legacy_review` 或 `restore_conflict`，可用 `trash restore <id> --to <新路径>` 取回可核对来源的普通文件或目录。请在原目录及暂存区之外选择已存在的父目录。目标须尚不存在，不允许链接、覆盖或合并。另存不改变原件和记录状态。

接口报告 `needs_recovery=true` 时请先核对原路径、暂存路径和操作记录。即使外层返回错误，`staged_pending` 也表示已经移动，`restored_pending` 表示已还原。请勿直接重试。

### Cursor 数据库重建

1. 先核对需要的历史记录，退出 Cursor 和相关后台进程。重建会移除部分 `cursorDiskKV` 历史键，传统 IDE 可能无法再打开旧聊天。请实际核对 Agent Window 中需要的会话，无法确认时保留原库。
2. 用 `.\DiskWarden.exe cursor-prune-db --dry-run --json` 预览。可用 `--db` 指定完整文件路径。原盘需要空间容纳新库。默认保留原库到同盘暂存区，新旧库并存会增加占用。指定 `--backup-dir` 的外部备份不按暂存期自动过期。
3. 确认后去掉 `--dry-run` 才会重建。保存恢复 ID、备份和对应说明文件。需要回滚时先退出客户端，通过上面的暂存恢复入口操作。程序会检查备份和当前库，恢复成功后保留被换下的新库。
4. 发现后续写入、未合并的日志、占用或身份不一致时，保留两份库，按提示核对备份位置。不要强制覆盖正在使用或已更新的数据库。
5. 只想取出原库时，用 `.\DiskWarden.exe trash restore <id> --to <新文件>` 另存到尚不存在的路径。Cursor 备份需要通过完整性和身份核验，拒绝覆盖已有文件，原备份及其状态保持不变。
6. 换库或还原中断时，先退出 Cursor，保留数据目录的 `operations.db` 和 `cursor-recovery`。核对暂存站列出的原路径、备份路径和中断候选位置，也可查看 `trash list --json` 的 `recovery_paths`。候选位置可能尚未写入或已完成改名。程序不会自动重放换库，核验通过的中断备份可用 `--to` 另存。
7. 到期处理会检查现用数据库和旧备份的完整性及旧备份摘要。文件缺失、占用、损坏或仍有未合并日志时会跳过清理，先核对数据库再处理。


## 规则与旧版兼容

已有 `rules.toml` 优先，原有自定义规则和显式禁用状态继续有效。未导出旧配置的安装也保留旧版保护匹配项。默认规则不再主动接管 `H:\run`、`H:\CodexTemp`、`H:\rm-p0-*` 或 Foundry 临时文件。需要这些规则时可导入内嵌的 [旧版示例](rules/examples/legacy_sandboxes.toml)。

```powershell
.\DiskWarden.exe rules import-legacy-examples
.\DiskWarden.exe rules import-legacy-examples --apply
.\DiskWarden.exe rules list --json
```

第一条仅预览要添加的 ID。第二条合并缺失项，已有同名 ID 保持原样。新导入的示例默认停用，核对路径与匹配范围后再用 `rules enable <id>` 逐项开启。`rules export --force` 会覆盖现有规则，导入示例时无需使用。

## MCP 与 Skill

`diskwarden mcp` 启动 stdio 服务。可为 Codex、Antigravity、OpenCode、Claude Code、Cursor 和 WorkBuddy 安装 Skill 及 MCP 配置。修改客户端配置前请先检查现有设置。

- 查询磁盘和候选项用 `disk_guardian_status`、`inspect_reclaimable_bloat`。
- 用 `register_scratch_lease` 登记临时目录，把 `report.md`、`dist/*.zip` 等相对路径写入 MCP 参数 `keep_deliverables`（租约文件中为 `keep_globs`）。`.diskwardenkeep` 可用于持久保护。结束任务时，先用 `reclaim_completed_scratch` 的 `dry_run=true` 核对范围，可选 `caches_only=true` 仅处理构建缓存。实际请求后检查逐项报告，已暂存的字节不能当作已释放。
- 用 `list_cleanup_rules` 和 `preview_cleanup_rule` 查询、试扫规则。写入、启停及移除分别使用 `add_cleanup_rule`、`set_cleanup_rule_enabled`、`remove_cleanup_rule`。

## 其他命令示例

以下命令按需单独运行。请先替换示例目录和规则 ID。租约、设置、规则及安装命令会写入本地文件。

```powershell
# 沙盒租约与永久保护标记
.\DiskWarden.exe lease register --path "D:\scratch\exp-01" --owner codex --purpose "smoke" --ttl-hours 24 --keep "report.md" --keep "dist/*.zip"
.\DiskWarden.exe lease keep --path "D:\projects\important"

# WSL2 / Docker 虚拟磁盘诊断。确认工作负载已停止后再考虑更改设置或紧缩。
.\DiskWarden.exe vhdx list
# .\DiskWarden.exe vhdx enable-sparse
# .\DiskWarden.exe vhdx compact --vhdx "G:\Docker\DockerDesktopWSL\disk\docker_data.vhdx"

# 启动内置 stdio MCP Server & 一键安装本机 AI Agent Skill（覆盖 Codex/Antigravity/OpenCode/Claude Code/Cursor/WorkBuddy）
.\DiskWarden.exe mcp
.\DiskWarden.exe skill install
.\DiskWarden.exe skill install --with-mcp

# 通过 CLI 直接让 Agent / 脚本查询、试扫预览、增删或启停规则（支持 --json-spec 与 --from-file）
.\DiskWarden.exe rules list --json
.\DiskWarden.exe rules preview --category custom --name "构建日志" --root-dir "D:\tmp\logs" --glob "*.log" --min-age-hours 24 --json
.\DiskWarden.exe rules add --category custom --name "构建日志" --root-dir "D:\tmp\logs" --glob "*.log" --min-age-hours 24 --tier L2 --agent codex --json
.\DiskWarden.exe rules add --json-spec '{"category":"temp","name":"My Tool Temp","globs":["mytool-*"],"min_age_hours":4,"restore_cost":"L2","owner_agent":"opencode"}' --json
.\DiskWarden.exe rules disable "示例规则ID" --agent antigravity
.\DiskWarden.exe rules remove "示例规则ID" --agent opencode

# 跨工具对话归档与 FTS5 全文检索
.\DiskWarden.exe archive sync
.\DiskWarden.exe archive search "SQLite VACUUM" --role assistant
```

## 数据目录与环境变量

- 默认数据目录：`%LOCALAPPDATA%\DiskWarden`（存 `archive.db`、`operations.db`、`rules.toml`、`guardian.toml`）
- 可通过环境变量 `DISKWARDEN_DATA_DIR`、`DISKWARDEN_QUARANTINE_DIR` 或命令行 `--data-dir`、`--quarantine-dir` 自定义路径。

## 构建和验证

在 Windows 上使用 Rust 工具链构建。测试会在临时目录内实际创建、移动、压缩、恢复和删除样本，请在隔离的测试环境中运行。

```powershell
cargo test --locked --no-fail-fast
cargo build --release --locked
.\target\release\diskwarden.exe --help
```

工作流对 PR、主分支推送和手动触发执行验证，工作流先检查测试卷是否支持 LZX 压缩，使用独立的测试暂存目录。构建后解压 ZIP，核对程序版本、帮助、分区和默认规则。只有推送与 `Cargo.toml` 版本一致的 `v主版本.次版本.修订号` 正式标签且验证通过时，才发布对应的 GitHub Release。
