use crate::domains::agent_sprawl::sandbox_caches::{
    is_sandbox_cache_node, sandbox_cache_stats, META_SANDBOX_NAME, META_SANDBOX_ROOT,
};
use crate::foundation::platform_fs::format_bytes;
use crate::foundation::types::{
    GovernanceAction, GovernanceNode, LockKind, RestoreCostTier, RingKind, ThermalTier,
};
use serde::{Deserialize, Serialize};

/// 单条可落地的建议实施步骤
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionStep {
    pub step_number: usize,
    pub title: String,
    pub description: String,
    /// 可直接复制执行的 CLI 命令（逐条展示）
    #[serde(default)]
    pub commands: Vec<String>,
    /// 该步骤的风险或注意事项
    #[serde(default)]
    pub caution: Option<String>,
}

/// 面向人工执行 / L2 缓存 / L3 保护 / 活锁资产的结构化实施指南
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionPlaybook {
    pub headline: String,
    pub risk_summary: String,
    pub estimated_effect: String,
    pub steps: Vec<ActionStep>,
    /// 完成后是否建议联动紧缩 docker_data.vhdx
    pub suggest_vhdx_followup: bool,
    /// 是否建议开启 WSL .wslconfig sparseVhd=true
    pub suggest_enable_sparse_vhd: bool,
}

impl ActionPlaybook {
    /// 导出为结构化 Markdown 清单，便于复制到终端或记录工单
    pub fn render_markdown(&self, node: &GovernanceNode, action: GovernanceAction) -> String {
        let mut out = String::new();
        out.push_str(&format!("# {}\n\n", self.headline));
        out.push_str(&format!("- **资产名称**: {}\n", node.name));
        out.push_str(&format!("- **目标路径**: `{}`\n", node.path));
        out.push_str(&format!(
            "- **恢复成本 / 策略**: {} / {}\n",
            node.effective_tier.label(),
            action.label()
        ));
        out.push_str(&format!("- **预期效果**: {}\n", self.estimated_effect));
        out.push_str(&format!("- **风险评估**: {}\n\n", self.risk_summary));

        if !node.lock_evidence.is_empty() {
            out.push_str("## 当前风控锁证据\n\n");
            for lk in &node.lock_evidence {
                out.push_str(&format!("- **{}**: {}\n", lk.summary, lk.detail));
            }
            out.push('\n');
        }

        out.push_str("## 建议实施步骤\n\n");
        for step in &self.steps {
            out.push_str(&format!("### {}. {}\n\n", step.step_number, step.title));
            out.push_str(&format!("{}\n\n", step.description));
            if let Some(caution) = &step.caution {
                out.push_str(&format!("> 注意：{caution}\n\n"));
            }
            for cmd in &step.commands {
                out.push_str(&format!("```powershell\n{cmd}\n```\n\n"));
            }
        }
        out
    }
}

/// 根据治理节点上下文与当前选定策略生成具体可落地的建议实施步骤
pub fn build_action_playbook(node: &GovernanceNode, action: GovernanceAction) -> ActionPlaybook {
    let mut guide = build_context_playbook(node, action);
    if node.has_hard_blocker() {
        guide.estimated_effect = "当前操作已阻断。请核对原因后重新评估。".into();
    } else {
        let occupied = format_bytes(node.disk_bytes);
        match action {
            GovernanceAction::SameVolumeTrash => {
                guide.estimated_effect = format!(
                    "当前占用 {occupied}。同盘暂存期间净释放为 0，销毁时再核算实际释放。"
                );
            }
            GovernanceAction::CursorKvPruneRebuild => {
                guide.estimated_effect = format!(
                    "原库占用 {occupied}。保留备份时新旧库并存，净释放可能为负。"
                );
            }
            GovernanceAction::SafeQuarantine | GovernanceAction::RelocateJunction => {
                guide.estimated_effect = format!(
                    "当前占用 {occupied}。目标盘需要容纳副本，全机净释放须扣除新增占用。"
                );
            }
            _ => {}
        }
    }
    guide
}

fn build_context_playbook(node: &GovernanceNode, action: GovernanceAction) -> ActionPlaybook {
    // 1. 优先处理存在硬性风控阻断的节点：先给出针对性解锁步骤
    if node.has_hard_blocker() {
        return build_locked_playbook(node);
    }

    // 2. 第五环：Docker 引擎存储项
    if node.provider_id == "docker_engine" || node.path.starts_with("docker://") {
        return build_docker_playbook(node);
    }

    // 3. 第五环：WSL2 / Docker .vhdx 虚拟磁盘
    if node.provider_id == "wsl_vhdx"
        || node.path.to_ascii_lowercase().ends_with(".vhdx")
    {
        return build_vhdx_playbook(node);
    }

    // 4. 第四环：本地大模型与多模态权重
    if node.ring == RingKind::ModelHub {
        return build_model_hub_playbook(node, action);
    }

    // 5. 第三环：全局包管理器缓存 / 工程构建产物 / 保留裁剪
    if node.ring == RingKind::PatternAndCaches {
        return build_pattern_caches_playbook(node, action);
    }

    // 6. 第二环：Playwright / Git Worktree / Agent 沙盒
    if node.ring == RingKind::AgentSprawl {
        return build_agent_sprawl_playbook(node, action);
    }

    // 7. 第一环：AI 客户端状态与 SQLite
    if node.ring == RingKind::AgentState {
        return build_agent_state_playbook(node, action);
    }

    build_generic_playbook(node, action)
}

fn estimated_effect_text(node: &GovernanceNode) -> String {
    if node.reclaimable_bytes > 0 {
        format!(
            "当前总占用 {}，预计可回收约 {}",
            format_bytes(node.disk_bytes),
            format_bytes(node.reclaimable_bytes)
        )
    } else if node.disk_bytes > 0 {
        format!(
            "当前物理占用 {}（建议先评估后再压缩、迁移或精准清理）",
            format_bytes(node.disk_bytes)
        )
    } else {
        "主要为元数据/轻量清理，不占用显著磁盘空间".into()
    }
}

fn build_docker_playbook(node: &GovernanceNode) -> ActionPlaybook {
    let kind = node
        .metadata
        .get("docker_kind")
        .map(String::as_str)
        .or_else(|| node.path.strip_prefix("docker://"))
        .unwrap_or("Docker");

    let running_mounts: usize = node
        .metadata
        .get("docker_running_mounts")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let mut steps = Vec::new();
    let (headline, risk_summary) = match kind {
        "Images" => {
            steps.push(ActionStep {
                step_number: 1,
                title: "先核对悬空镜像与未用镜像清单（只读）".into(),
                description: "在终端检查即将被回收的 `<none>` 悬空层以及各镜像占用明细，确认没有需要离线保留的基础镜像。".into(),
                commands: vec![
                    "docker images -f \"dangling=true\"".into(),
                    "docker system df -v".into(),
                ],
                caution: None,
            });
            steps.push(ActionStep {
                step_number: 2,
                title: "执行分级清理：先清悬空层，再按时间清理长期未用镜像".into(),
                description: "优先仅删除构建产生的悬空层；若需进一步释放空间，再清理超过 7 天（168h）未被任何容器引用的历史镜像。".into(),
                commands: vec![
                    "docker image prune".into(),
                    "docker image prune -a --filter \"until=168h\"".into(),
                ],
                caution: Some(
                    "加上 `-a` 会删除所有当前没有容器引用的镜像（含基础镜像），下次 `docker run`/`build` 时需重新拉取或构建。".into(),
                ),
            });
            steps.push(ActionStep {
                step_number: 3,
                title: "紧缩 docker_data.vhdx 将空间真正归还宿主机磁盘".into(),
                description: "Windows Docker Desktop（WSL2 后端）在容器内 prune 后，宿主机上的 `docker_data.vhdx` 物理文件不会自动缩小。请回到五环列表勾选「Docker Desktop 虚拟磁盘 (docker_data.vhdx)」执行「VHDX 按需 UAC 紧缩」，或直接点击下方快捷按钮。".into(),
                commands: Vec::new(),
                caution: Some("紧缩 VHDX 期间会执行 `wsl --shutdown` 短暂暂停 Docker 与 WSL2。".into()),
            });
            steps.push(ActionStep {
                step_number: 4,
                title: "复核 Docker 与宿主机空间回收结果".into(),
                description: "确认镜像层占用下降，再点击 DiskWarden 右上角「全景五环扫描」刷新分区水位。".into(),
                commands: vec!["docker system df".into()],
                caution: None,
            });
            (
                "Docker 镜像层清理步骤".into(),
                "L2 镜像可能需要重新拉取或构建。先保留尚未推送、无法重建的本地镜像。".into(),
            )
        }
        "Build Cache" => {
            steps.push(ActionStep {
                step_number: 1,
                title: "查看 BuildKit 构建缓存占用明细（只读）".into(),
                description: "了解哪些历史构建层占用最多空间以及最后使用时间。".into(),
                commands: vec!["docker builder du".into()],
                caution: None,
            });
            steps.push(ActionStep {
                step_number: 2,
                title: "保守清理旧构建缓存（推荐：按时间或保留近期配额）".into(),
                description: "清理 7 天前的构建缓存，或仅保留最近 10GB 热缓存，兼顾空间回收与日常增量构建速度。".into(),
                commands: vec![
                    "docker builder prune --filter \"until=168h\"".into(),
                    "docker builder prune --keep-storage 10GB".into(),
                ],
                caution: None,
            });
            steps.push(ActionStep {
                step_number: 3,
                title: "（可选）彻底清空全部未用 BuildKit 缓存".into(),
                description: "若磁盘极度紧张且近期无需依赖旧镜像层缓存，可清空全部未用构建缓存。".into(),
                commands: vec!["docker builder prune -a".into()],
                caution: Some("清空全部构建缓存后，下次 `docker build` 需要从头执行依赖安装与编译层。".into()),
            });
            steps.push(ActionStep {
                step_number: 4,
                title: "紧缩 docker_data.vhdx 回收宿主机物理空间".into(),
                description: "构建缓存清理后空间仍在虚拟磁盘内部空洞中，请紧接着在五环表格对 `docker_data.vhdx` 执行「VHDX 按需 UAC 紧缩」，再运行 `docker system df` 核对。".into(),
                commands: vec!["docker system df".into()],
                caution: None,
            });
            (
                "Docker BuildKit 构建缓存清理实施步骤".into(),
                "L2 构建缓存。清理可能使后续构建变慢或需要重新下载依赖，先等当前构建结束。".into(),
            )
        }
        "Containers" => {
            let mount_note = if running_mounts > 0 {
                format!("（当前检测到 {running_mounts} 处运行中容器 Bind-Mount，已自动保护宿主机挂载目录）")
            } else {
                String::new()
            };
            steps.push(ActionStep {
                step_number: 1,
                title: "核对已停止容器列表及退出时间（只读）".into(),
                description: format!(
                    "先列出所有已退出的容器，确认其中没有尚未导出日志或临时调试文件的容器{mount_note}。"
                ),
                commands: vec![
                    "docker ps -a --filter \"status=exited\" --format \"table {{.ID}}\\t{{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Size}}\"".into(),
                ],
                caution: None,
            });
            steps.push(ActionStep {
                step_number: 2,
                title: "按需删除确认废弃的已停止容器".into(),
                description: "可先逐个删除单个废弃容器，或批量回收超过 72 小时未运行的已停止容器；不会影响正在运行中的容器。".into(),
                commands: vec![
                    "docker container prune --filter \"until=72h\"".into(),
                    "docker container prune".into(),
                ],
                caution: Some(
                    "容器内未挂载到 Volume/Bind-Mount 的可写层修改会随容器一并删除；宿主机 Bind-Mount 原始文件不受影响。".into(),
                ),
            });
            steps.push(ActionStep {
                step_number: 3,
                title: "清理后紧缩 docker_data.vhdx 并复核".into(),
                description: "对 `docker_data.vhdx` 执行「VHDX 按需 UAC 紧缩」释放宿主机物理空间，然后刷新扫描结果。".into(),
                commands: vec!["docker system df".into()],
                caution: None,
            });
            (
                "Docker 已停止容器可写层清理实施步骤".into(),
                "L2 容器可写层：仅清理已停止容器，但请先确认无未保存的容器内临时调试文件或日志。".into(),
            )
        }
        "Local Volumes" => {
            steps.push(ActionStep {
                step_number: 1,
                title: "列出所有未被任何容器挂载的悬空数据卷（只读）".into(),
                description: "本地数据卷常承载 PostgreSQL / MySQL / Redis / 向量库等持久化业务数据，切忌直接批量清空。先列出未挂载卷清单。".into(),
                commands: vec![
                    "docker volume ls -f \"dangling=true\"".into(),
                    "docker system df -v".into(),
                ],
                caution: Some("高危数据资产：删除数据卷不可撤销！请逐个确认卷归属项目后再操作。".into()),
            });
            steps.push(ActionStep {
                step_number: 2,
                title: "检查目标数据卷详情与挂载标签".into(),
                description: "通过 `inspect` 核实数据卷创建时间、标签（如 compose project）及挂载点，确认不是处于停止状态的数据库容器卷。".into(),
                commands: vec!["docker volume inspect <volume_name>".into()],
                caution: None,
            });
            steps.push(ActionStep {
                step_number: 3,
                title: "优先逐个精准删除确认废弃的数据卷".into(),
                description: "强烈建议逐个执行 `docker volume rm`；仅在逐一核对全部匿名悬空卷均可丢弃后，再执行 `docker volume prune`。".into(),
                commands: vec![
                    "docker volume rm <volume_name>".into(),
                    "docker volume prune".into(),
                ],
                caution: Some("切勿随意附加 `-a` / `--all` 参数，否则会连带清理所有已停止容器依赖的具名数据卷！".into()),
            });
            steps.push(ActionStep {
                step_number: 4,
                title: "紧缩 docker_data.vhdx 回收宿主机物理空间".into(),
                description: "数据卷移除后，对 `docker_data.vhdx` 执行「VHDX 按需 UAC 紧缩」把空洞归还给宿主机磁盘。".into(),
                commands: vec!["docker system df".into()],
                caution: None,
            });
            (
                "Docker 本地数据卷（Local Volumes）审慎清理步骤".into(),
                "L2 高谨慎手动项：数据卷可能存放不可再生的本地数据库或业务状态，务必逐个核验后再删！".into(),
            )
        }
        _ => {
            let hint = node
                .metadata
                .get("docker_cli_hint")
                .cloned()
                .unwrap_or_else(|| "docker system prune".into());
            steps.push(ActionStep {
                step_number: 1,
                title: "查看 Docker 空间分布明细（只读）".into(),
                description: "确认镜像、容器、数据卷与构建缓存各自的占用与可回收比例。".into(),
                commands: vec!["docker system df -v".into()],
                caution: None,
            });
            steps.push(ActionStep {
                step_number: 2,
                title: "按需执行清理命令".into(),
                description: "根据核对结果在终端手动执行清理。".into(),
                commands: vec![hint],
                caution: Some("请先确认无正在进行的构建任务或未保存的停止容器数据。".into()),
            });
            steps.push(ActionStep {
                step_number: 3,
                title: "紧缩 docker_data.vhdx 释放宿主机磁盘".into(),
                description: "Docker 内部清理完成后，请对 `docker_data.vhdx` 执行「VHDX 按需 UAC 紧缩」。".into(),
                commands: vec!["docker system df".into()],
                caution: None,
            });
            (
                "Docker 存储项手动清理步骤".into(),
                "L2 容器存储项：建议先通过只读命令核对明细，清理后再紧缩虚拟磁盘。".into(),
            )
        }
    };

    ActionPlaybook {
        headline,
        risk_summary,
        estimated_effect: estimated_effect_text(node),
        steps,
        suggest_vhdx_followup: true,
        suggest_enable_sparse_vhd: true,
    }
}

fn build_vhdx_playbook(node: &GovernanceNode) -> ActionPlaybook {
    let is_docker_vhdx = node.path.to_ascii_lowercase().contains("docker_data.vhdx")
        || node.name.to_ascii_lowercase().contains("docker");
    let sparse_enabled = node
        .metadata
        .get("sparse_vhd_enabled")
        .map(|v| v == "true")
        .unwrap_or(false);
    let distro = node.metadata.get("distro_name").cloned();
    let escaped_ps_path = node.path.replace('\'', "''");

    let mut steps = Vec::new();
    if is_docker_vhdx {
        steps.push(ActionStep {
            step_number: 1,
            title: "先清理 Docker 内部无用镜像 / 构建缓存 / 停止容器".into(),
            description: "VHDX 紧缩只能回收虚拟磁盘内部“已释放但未归还宿主机”的空闲块。若尚未清理 Docker 内部冗余，请先按上方 Docker 项的步骤执行 `docker image/builder/container prune`。".into(),
            commands: vec!["docker system df".into()],
            caution: None,
        });
    } else {
        let cmd = match &distro {
            Some(dn) => vec![format!("wsl -d \"{dn}\" -- df -h /")],
            None => vec!["wsl --list --verbose".into()],
        };
        steps.push(ActionStep {
            step_number: 1,
            title: "（可选）先检查并清理 WSL 发行版内部临时文件".into(),
            description: "先清理 Linux 内部不再需要的 `/tmp`、`~/.cache`、apt/pip/cargo 缓存，可最大化后续 VHDX 紧缩回收量。".into(),
            commands: cmd,
            caution: None,
        });
    }

    steps.push(ActionStep {
        step_number: 2,
        title: "保存并暂停当前运行中的 WSL / Docker 任务".into(),
        description: "紧缩 VHDX 需要独占访问虚拟磁盘文件，执行前会调用 `wsl --shutdown` 关闭所有 WSL2 发行版与 Docker 后端。".into(),
        commands: vec!["wsl --shutdown".into()],
        caution: Some("请先保存 WSL 终端与容器内未落盘的编辑或数据库事务。".into()),
    });

    steps.push(ActionStep {
        step_number: 3,
        title: "方式 A（推荐）：在 DiskWarden 内一键按需 UAC 紧缩".into(),
        description: "确认可以中断 WSL 和 Docker 后执行 VHDX 紧缩。可能需要 UAC 提权。完成后核对紧缩结果和前后差值。".into(),
        commands: Vec::new(),
        caution: None,
    });

    steps.push(ActionStep {
        step_number: 4,
        title: "方式 B（手动命令行）：管理员 PowerShell 执行紧缩".into(),
        description: "若你希望手动观察每一步输出，可在管理员 PowerShell 中先尝试 Hyper-V `Optimize-VHD`；若系统未安装 Hyper-V 管理模块，使用内置 `diskpart` 交互脚本等效紧缩。".into(),
        commands: vec![
            format!("Optimize-VHD -Path '{escaped_ps_path}' -Mode Full"),
            format!(
                r#""select vdisk file=`"{}`"`nattach vdisk readonly`ncompact vdisk`ndetach vdisk`nexit" | diskpart"#,
                node.path
            ),
        ],
        caution: Some("手动执行 `diskpart` 或 `Optimize-VHD` 必须以管理员身份运行，且确保 Docker Desktop 已完全退出、WSL 已 shutdown。".into()),
    });

    steps.push(ActionStep {
        step_number: 5,
        title: if sparse_enabled {
            "长效防膨胀状态：.wslconfig 已开启 sparseVhd=true".into()
        } else {
            "开启 .wslconfig sparseVhd=true 防止虚拟磁盘只涨不缩".into()
        },
        description: if sparse_enabled {
            "当前 `%USERPROFILE%\\.wslconfig` 已启用 `sparseVhd=true`，未来 WSL2 内部删文件后将更积极地自动归还空间。".into()
        } else {
            "检测到 `%USERPROFILE%\\.wslconfig` 尚未开启 `sparseVhd=true`。先核对 WSL 版本和备份，再按需开启并重启 WSL。".into()
        },
        commands: Vec::new(),
        caution: None,
    });

    ActionPlaybook {
        headline: format!("{} 虚拟磁盘紧缩实施步骤", node.name),
        risk_summary: "L2 需停服务手动项：紧缩不会删除任何虚拟机内文件，仅压缩未使用的空洞块，但期间会中断 WSL2 与 Docker 运行。".into(),
        estimated_effect: estimated_effect_text(node),
        steps,
        suggest_vhdx_followup: false,
        suggest_enable_sparse_vhd: !sparse_enabled,
    }
}

fn build_model_hub_playbook(node: &GovernanceNode, action: GovernanceAction) -> ActionPlaybook {
    if node.provider_id == "model_dedup" {
        let is_cross = node.id.contains("crossvol") || action == GovernanceAction::ManualOnly;
        if is_cross {
            let mut steps = vec![
                ActionStep {
                    step_number: 1,
                    title: "核对主副本与跨盘冗余副本路径".into(),
                    description: format!(
                        "主副本位于 `{}`，另检测到 {} 份跨分区完全相同的大模型权重文件（已在上方成员路径列出）。由于跨分区无法建立 NTFS 硬链接，请先确认哪些本地工具正在使用哪一份路径。",
                        node.path,
                        node.member_paths.len()
                    ),
                    commands: Vec::new(),
                    caution: None,
                },
                ActionStep {
                    step_number: 2,
                    title: "先同盘暂存冗余副本作为备份".into(),
                    description: "核对各工具依赖的路径，确认主副本不在待处理清单中。切换为「同盘暂存备份」后执行预检，再验证各工具能否正常加载模型。".into(),
                    commands: Vec::new(),
                    caution: Some("如某些推理工具（LM Studio / Ollama）指向的是冗余副本路径，请先改指向主副本或通过环境变量统一目录。".into()),
                },
                ActionStep {
                    step_number: 3,
                    title: "方式 B（长效治本）：将多个工具模型库统一至同一大空间数据盘".into(),
                    description: "确认模型兼容后，可用 `OLLAMA_MODELS`、`HF_HOME` 等配置集中存储。仅对无需独立写入的同盘副本考虑硬链接。".into(),
                    commands: vec![
                        "setx OLLAMA_MODELS \"H:\\Models\\ollama\"".into(),
                        "setx HF_HOME \"H:\\Models\\huggingface\"".into(),
                    ],
                    caution: None,
                },
            ];
            if let Some(first_dup) = node.member_paths.first() {
                steps[0].commands.push(format!("dir \"{}\"", first_dup));
            }
            return ActionPlaybook {
                headline: "跨盘重复大模型权重治理步骤".into(),
                risk_summary: "手动处理。分段指纹仅用于筛选候选，先核对完整内容、主副本和依赖路径，再暂存冗余副本作为备份。".into(),
                estimated_effect: estimated_effect_text(node),
                steps,
                suggest_vhdx_followup: false,
                suggest_enable_sparse_vhd: false,
            };
        } else {
            let steps = vec![
                ActionStep {
                    step_number: 1,
                    title: "核对同盘重复权重路径清单".into(),
                    description: format!(
                        "主副本位于 `{}`，同盘共检测到 {} 份完全相同的大模型权重文件（已在上方成员路径列出）。",
                        node.path,
                        node.member_paths.len()
                    ),
                    commands: Vec::new(),
                    caution: None,
                },
                ActionStep {
                    step_number: 2,
                    title: "推荐执行「同盘硬链接去重」，或先「同盘暂存备份」".into(),
                    description: "硬链接使不同路径指向同一文件。若有程序会原地修改权重，请保留独立副本。仅打算移出冗余副本时，可先同盘暂存备份。".into(),
                    commands: Vec::new(),
                    caution: Some("执行前请先停止正在加载该权重的本地推理服务，避免文件句柄占用。".into()),
                },
            ];
            return ActionPlaybook {
                headline: "同盘重复大模型权重治理步骤".into(),
                risk_summary: "手动处理。硬链接可能使多处文件同时受一次写入影响。也可选择同盘暂存冗余副本作为备份。".into(),
                estimated_effect: estimated_effect_text(node),
                steps,
                suggest_vhdx_followup: false,
                suggest_enable_sparse_vhd: false,
            };
        }
    }

    // Ollama 悬空孤儿权重 Blob（手动处理，建议先暂存作为备份）
    if node.provider_id == "ollama" && node.id.contains(":orphan_blobs:") {
        let steps = vec![
            ActionStep {
                step_number: 1,
                title: "核对当前 Ollama 在册模型清单（只读）".into(),
                description: format!(
                    "DiskWarden 交叉比对 manifests 后发现 {} 个未被任何在册模型引用的 sha256 blob。先确认没有外部脚本直接读取这些 blob 文件。",
                    node.member_paths.len()
                ),
                commands: vec!["ollama list".into()],
                caution: None,
            },
            ActionStep {
                step_number: 2,
                title: "确认引用关系后暂存备份".into(),
                description: "把选中的 blob 移入同盘 `.diskwarden-trash`。在到期前试跑常用模型，如有缺失，先停止写入再尝试还原。".into(),
                commands: Vec::new(),
                caution: Some("若确认完全无需保留备份，也可在策略下拉中切换为「极速直删」。".into()),
            },
        ];
        return ActionPlaybook {
            headline: "Ollama 悬空孤儿权重 Blob 手动处理步骤".into(),
            risk_summary: "手动处理。建议先暂存备份，验证模型可用后再决定是否永久销毁。".into(),
            estimated_effect: estimated_effect_text(node),
            steps,
            suggest_vhdx_followup: false,
            suggest_enable_sparse_vhd: false,
        };
    }

    // HuggingFace 历史旧版 Snapshot（手动处理，建议先暂存作为备份）
    if node.provider_id == "huggingface" && node.id.contains(":old_snapshots:") {
        let steps = vec![
            ActionStep {
                step_number: 1,
                title: "核对各模型当前生效的 refs/main 与历史旧快照".into(),
                description: format!(
                    "已自动排除各仓库 `refs/main` 指向的当前快照，待处理项为 {} 个历史旧版 revision（已在上方成员路径列出）。请确认无脚本硬编码了旧 commit 哈希路径。",
                    node.member_paths.len()
                ),
                commands: vec!["hf cache scan".into()],
                caution: None,
            },
            ActionStep {
                step_number: 2,
                title: "先暂存旧版快照作为备份".into(),
                description: "将旧快照移入同盘 `.diskwarden-trash`，在到期前检查依赖旧版的推理任务，确认无遗漏再决定是否永久销毁。".into(),
                commands: Vec::new(),
                caution: None,
            },
        ];
        return ActionPlaybook {
            headline: "HuggingFace 历史旧版 Snapshot 手动处理步骤".into(),
            risk_summary: "手动处理。建议先暂存备份，验证依赖脚本后再处理旧版快照。".into(),
            estimated_effect: estimated_effect_text(node),
            steps,
            suggest_vhdx_followup: false,
            suggest_enable_sparse_vhd: false,
        };
    }

    // 正式大模型仓库（Ollama / HuggingFace / LM Studio 等 L3）
    let mut steps = Vec::new();
    match node.provider_id.as_str() {
        "ollama" if node.id.contains(":repo:") => {
            steps.push(ActionStep {
                step_number: 1,
                title: "使用 Ollama CLI 盘点并按需移除不再使用的模型".into(),
                description: "用 `ollama rm` 移除不再需要的模型，避免直接删除 `blobs/` 中仍可能被引用的文件。".into(),
                commands: vec!["ollama list".into(), "ollama rm <model_name:tag>".into()],
                caution: None,
            });
            steps.push(ActionStep {
                step_number: 2,
                title: "保留模型但释放系统盘：跨盘迁移 + NTFS Junction".into(),
                description: "退出 Ollama 并确认目标盘有足够空间。选择「跨盘迁移 + Junction」前核对源目录和目标路径，完成后验证各模型能否加载。".into(),
                commands: Vec::new(),
                caution: Some("跨盘迁移前请确保目标盘剩余空间大于当前模型库体积，且已暂停正在推理的模型。".into()),
            });
        }
        "huggingface" if node.id.contains(":repo:") => {
            steps.push(ActionStep {
                step_number: 1,
                title: "优先清理残片与历史旧 Snapshot".into(),
                description: "先在五环表格筛选查看是否存在 `HuggingFace 下载失败残片 (*.incomplete)`（自动直清）或 `历史旧版 Snapshot`（手动处理·建议先暂存作为备份），可优先回收冗余体积。".into(),
                commands: Vec::new(),
                caution: None,
            });
            steps.push(ActionStep {
                step_number: 2,
                title: "按需使用 huggingface-cli 交互式删除旧模型或跨盘迁移".into(),
                description: "若需删除不再使用的模型仓库，可用官方扫描工具交互删除；若需保留权重但腾出 C 盘，使用 DiskWarden「跨盘迁移 + Junction」或设置 `HF_HOME`。".into(),
                commands: vec!["hf cache scan".into(), "setx HF_HOME \"H:\\Models\\huggingface\"".into()],
                caution: None,
            });
        }
        _ => {
            return build_generic_playbook(node, action);
        }
    }

    ActionPlaybook {
        headline: format!("{} 空间治理实施步骤", node.name),
        risk_summary: "L3 正式模型权重。优先保留或核对后用原生 CLI 移除。若跨盘迁移，请先确认应用支持目录联接。".into(),
        estimated_effect: estimated_effect_text(node),
        steps,
        suggest_vhdx_followup: false,
        suggest_enable_sparse_vhd: false,
    }
}

fn build_pattern_caches_playbook(node: &GovernanceNode, action: GovernanceAction) -> ActionPlaybook {
    if node.id.starts_with("r3:pkg:") {
        let pid = node.provider_id.to_ascii_lowercase();
        let (native_cmd, rebuild_note) = if pid.contains("uv") {
            (
                Some("uv cache prune"),
                "清理后下次 `uv sync`/`uv pip install` 将重新下载缺失 wheel，但不会影响已创建的虚拟环境。",
            )
        } else if pid.contains("pip") {
            (
                Some("pip cache purge"),
                "清理后已安装的 Python 包完全不受影响，仅下次 `pip install` 需联网下载。",
            )
        } else if pid.contains("pnpm") {
            (
                Some("pnpm store prune"),
                "先核对当前依赖和离线安装需求。可使用 `pnpm store prune` 清理不再使用的包。",
            )
        } else if pid.contains("npm") {
            (
                Some("npm cache clean --force"),
                "清理后不影响任何项目 `node_modules`，下次安装新包时重新拉取。",
            )
        } else if pid.contains("yarn") {
            (
                Some("yarn cache clean"),
                "清理全局离线包缓存，不影响现有项目依赖。",
            )
        } else if pid.contains("nuget") {
            (
                Some("dotnet nuget locals all --clear"),
                "清理 NuGet 全局包与 HTTP 缓存，下次 `dotnet restore` 会重新恢复。",
            )
        } else if pid.contains("gradle") {
            (
                Some("gradle --stop"),
                "建议先执行 `gradle --stop` 释放后台 Daemon 锁，再清理缓存或迁移至数据盘（`GRADLE_USER_HOME`）。",
            )
        } else if pid.contains("cargo") {
            (
                Some("cargo cache -a"),
                "若未安装 `cargo-cache`，可直接通过 DiskWarden 清理或使用「跨盘迁移 + Junction」迁出系统盘。",
            )
        } else {
            (
                None,
                "包缓存通常可以重建，清理后安装依赖可能需要重新下载。",
            )
        };

        let mut steps = Vec::new();
        if let Some(cmd) = native_cmd {
            steps.push(ActionStep {
                step_number: 1,
                title: "方式 A（最稳妥）：优先使用包管理器原生清理命令".into(),
                description: rebuild_note.into(),
                commands: vec![cmd.into()],
                caution: None,
            });
        }
        steps.push(ActionStep {
            step_number: steps.len() + 1,
            title: "方式 B：在 DiskWarden 中直接清理或跨盘 Junction 迁出".into(),
            description: "若想彻底释放空间，可直接勾选本行执行「极速直删」；若希望保留热缓存加速构建同时解放 C 盘，请在顶部「跨盘迁往/隔离」填入目标盘目录并切换策略为「跨盘迁移 + Junction」。".into(),
            commands: Vec::new(),
            caution: Some("执行前请确认当前没有正在运行的构建/包安装命令，避免句柄锁冲突。".into()),
        });

        return ActionPlaybook {
            headline: format!("{} 清理与迁移实施步骤", node.name),
            risk_summary: format!("L2 重下载成本缓存：{rebuild_note}"),
            estimated_effect: estimated_effect_text(node),
            steps,
            suggest_vhdx_followup: false,
            suggest_enable_sparse_vhd: false,
        };
    }

    if is_sandbox_cache_node(node) {
        let sb_name = node
            .metadata
            .get(META_SANDBOX_NAME)
            .map(String::as_str)
            .unwrap_or("Agent 沙盒");
        let sb_root = node
            .metadata
            .get(META_SANDBOX_ROOT)
            .map(String::as_str)
            .unwrap_or(&node.path);
        let low_path = node.path.to_ascii_lowercase();
        let mut native_cmds = Vec::new();
        if low_path.ends_with("\\target") || low_path.ends_with("/target") {
            if let Some(parent) = std::path::Path::new(&node.path).parent() {
                let cargo_toml = parent.join("Cargo.toml");
                if cargo_toml.is_file() {
                    native_cmds.push(format!(
                        "cargo clean --manifest-path \"{}\"",
                        cargo_toml.display()
                    ));
                }
            }
        }
        let steps = vec![
            ActionStep {
                step_number: 1,
                title: format!("仅清理沙盒「{sb_name}」内部构建缓存（完整保留沙盒本身）"),
                description: format!(
                    "目标缓存路径为 `{}`，位于沙盒 `{}` 内。先检查缓存目录是否混入源码、交付物或尚未归档的实验结果。",
                    node.path, sb_root
                ),
                commands: Vec::new(),
                caution: None,
            },
            ActionStep {
                step_number: 2,
                title: format!("通过五维风控预检执行「{}」", action.label()),
                description: if action == GovernanceAction::RetainLatestN {
                    "查看最新构建哈希的保留规则与旧副本清单，再执行裁剪。需要留存时可改用同盘暂存备份。".into()
                } else {
                    "先核对缓存路径与重建条件，再执行预检。如希望保留副本，可选择「同盘暂存备份」。".into()
                },
                commands: native_cmds,
                caution: Some("先停止使用该缓存的构建任务。遇到句柄锁，请核对占用进程后再试。".into()),
            },
        ];
        return ActionPlaybook {
            headline: format!("{} 沙盒构建缓存清理步骤", node.name),
            risk_summary: if node.effective_tier == RestoreCostTier::L0 {
                "L0 构建缓存候选。守护默认只监测，授权后仅对通过检查的候选执行清理。".into()
            } else {
                "手动处理 L2 沙盒构建缓存。核对范围后操作，后续可能需要重新构建。".into()
            },
            estimated_effect: estimated_effect_text(node),
            steps,
            suggest_vhdx_followup: false,
            suggest_enable_sparse_vhd: false,
        };
    }

    if node.id.starts_with("r3:ws:") {
        let low_path = node.path.to_ascii_lowercase();
        let mut native_cmds = Vec::new();
        if low_path.ends_with("\\target") || low_path.ends_with("/target") {
            if let Some(parent) = std::path::Path::new(&node.path).parent() {
                native_cmds.push(format!(
                    "cargo clean --manifest-path \"{}\"",
                    parent.join("Cargo.toml").display()
                ));
            }
        }
        let steps = vec![
            ActionStep {
                step_number: 1,
                title: "确认该工程近期不处于高频编译期".into(),
                description: format!("目标构建产物目录：`{}`。{}", node.path, node.notes),
                commands: Vec::new(),
                caution: None,
            },
            ActionStep {
                step_number: 2,
                title: "选择回收方式（直接清理或先暂存作为备份）".into(),
                description: "若确认可以重新构建，可在预检后删除。需要验证依赖时，请先选择「同盘暂存备份」。".into(),
                commands: native_cmds,
                caution: Some("删除 `target/` / `node_modules/` / `.venv/` 不会影响源码，但下次开发需重新执行构建或依赖安装。".into()),
            },
        ];
        return ActionPlaybook {
            headline: format!("{} 闲置构建产物清理步骤", node.name),
            risk_summary: "L2 资产。恢复时可能需要重新编译或重新安装依赖。".into(),
            estimated_effect: estimated_effect_text(node),
            steps,
            suggest_vhdx_followup: false,
            suggest_enable_sparse_vhd: false,
        };
    }

    build_generic_playbook(node, action)
}

fn build_agent_sprawl_playbook(node: &GovernanceNode, action: GovernanceAction) -> ActionPlaybook {
    if node.provider_id == "ms_playwright" {
        let has_old = !node.member_paths.is_empty();
        let steps = vec![
            ActionStep {
                step_number: 1,
                title: if has_old {
                    format!("一键裁剪 {} 套历史旧版内核（自动保留各浏览器最新 1 套）", node.member_paths.len())
                } else {
                    "当前仅保留最新 1 套浏览器内核，按需决定是否迁移出 C 盘".into()
                },
                description: if has_old {
                    "核对旧版本号和项目锁定的浏览器版本，先停止相关测试，再处理不再使用的旧版本。".into()
                } else {
                    "未检测到冗余旧版本。若 C 盘吃紧，可在顶部填写数据盘目录并将策略切换为「跨盘迁移 + Junction」迁出 `ms-playwright`。".into()
                },
                commands: Vec::new(),
                caution: None,
            },
            ActionStep {
                step_number: 2,
                title: "（如需恢复或改目录）Playwright 环境变量与重装命令".into(),
                description: "日后若某旧项目需要特定版本浏览器内核，随时运行以下命令重新拉取，或通过环境变量将浏览器缓存默认指向数据盘。".into(),
                commands: vec![
                    "npx playwright install".into(),
                    "setx PLAYWRIGHT_BROWSERS_PATH \"H:\\Caches\\ms-playwright\"".into(),
                ],
                caution: None,
            },
        ];
        return ActionPlaybook {
            headline: "Playwright 浏览器内核治理实施步骤".into(),
            risk_summary: "L2 重下载缓存：删除旧版内核不影响最新版本测试；全清后需重新联网下载数百 MB 浏览器二进制。".into(),
            estimated_effect: estimated_effect_text(node),
            steps,
            suggest_vhdx_followup: false,
            suggest_enable_sparse_vhd: false,
        };
    }

    if node.provider_id == "git_worktree" {
        let (cache_cnt, _, cache_rec, _) = sandbox_cache_stats(node);
        let mut steps = Vec::new();
        if cache_cnt > 0 && cache_rec > 0 {
            steps.push(ActionStep {
                step_number: 1,
                title: format!(
                    "方案 A（保留 Worktree、仅清内部构建缓存）预计回收 {}",
                    format_bytes(cache_rec)
                ),
                description: format!(
                    "检测到该 Worktree 内有 {cache_cnt} 处构建缓存。选择「仅选内部构建缓存」后，核对路径和其中需保留的文件。"
                ),
                commands: Vec::new(),
                caution: None,
            });
        }
        steps.push(ActionStep {
            step_number: steps.len() + 1,
            title: "方案 B（整 Worktree 清理）：先检查 Git 状态与未合并提交（只读）".into(),
            description: "确认该工作树内是否还存在尚未提交或推送的代码改动。".into(),
            commands: vec![
                format!("git -C \"{}\" status", node.path),
                format!(
                    "git -C \"{}\" log --branches --not --remotes --oneline -n 10",
                    node.path
                ),
            ],
            caution: None,
        });
        steps.push(ActionStep {
            step_number: steps.len() + 1,
            title: "先暂存工作树作为备份，或用原生 git worktree remove".into(),
            description: "核对未提交和未跟踪的文件，再决定是否使用「同盘暂存备份」。暂存会改变工作树的位置。若分支已合并且无需保留，可用 `git worktree remove`。".into(),
            commands: vec![
                format!("git worktree remove \"{}\"", node.path),
                "git worktree prune".into(),
            ],
            caution: Some("如存在未提交修改，务必先 `git stash` 或 `git commit` 备份后再移除。".into()),
        });
        return ActionPlaybook {
            headline: format!("{} 手动清理与构建缓存瘦身步骤", node.name),
            risk_summary: "手动处理。可保留工作树仅处理构建缓存，也可对整棵工作树暂存备份或移除。".into(),
            estimated_effect: estimated_effect_text(node),
            steps,
            suggest_vhdx_followup: false,
            suggest_enable_sparse_vhd: false,
        };
    }

    let (cache_cnt, _, cache_rec, _) = sandbox_cache_stats(node);
    if cache_cnt > 0
        || node.effective_tier == RestoreCostTier::L2
        || matches!(node.thermal, ThermalTier::Warm | ThermalTier::Cold)
    {
        let mut steps = Vec::new();
        if cache_cnt > 0 && cache_rec > 0 {
            steps.push(ActionStep {
                step_number: 1,
                title: format!(
                    "方案 A（保留沙盒、仅清内部构建缓存）预计回收 {}",
                    format_bytes(cache_rec)
                ),
                description: format!(
                    "该沙盒内部已检出 {cache_cnt} 处构建/临时缓存。若希望继续保留沙盒中的源码、脚本与实验交付物，请展开本行点击「仅选内部构建缓存」，或在顶部切换到「临时与构建缓存」环单独清理这些缓存。"
                ),
                commands: Vec::new(),
                caution: None,
            });
        }
        steps.push(ActionStep {
            step_number: steps.len() + 1,
            title: "方案 B（整沙盒处理）：人工确认实验沙盒已结束且无交付物遗漏".into(),
            description: format!(
                "整沙盒诊断：{}。若其中包含需要永久保留的报告或成品文件，可先在目录内放入 `.diskwardenkeep` 或通过 `diskwarden lease register` 声明保留规则。",
                node.notes
            ),
            commands: vec![format!("dir \"{}\"", node.path)],
            caution: None,
        });
        steps.push(ActionStep {
            step_number: steps.len() + 1,
            title: "整沙盒建议先同盘暂存备份".into(),
            description: "核对租约、交付物和保留规则。确认无需使用原路径后，选择「同盘暂存备份」，并在到期前核对暂存结果。".into(),
            commands: Vec::new(),
            caution: Some("如确认完全无需备份，可在策略下拉中切换为「极速直删」；若只想瘦身保留沙盒请使用上方方案 A。".into()),
        });
        return ActionPlaybook {
            headline: format!("{} 沙盒双模式治理步骤（内部缓存 / 整沙盒）", node.name),
            risk_summary: "双模式手动治理：既可保留沙盒仅清理内部构建缓存，也可在确认无遗漏后对整个沙盒执行暂存备份或清理。".into(),
            estimated_effect: estimated_effect_text(node),
            steps,
            suggest_vhdx_followup: false,
            suggest_enable_sparse_vhd: false,
        };
    }

    build_generic_playbook(node, action)
}

fn build_agent_state_playbook(node: &GovernanceNode, action: GovernanceAction) -> ActionPlaybook {
    let low = node.name.to_ascii_lowercase();
    let is_sqlite = low.ends_with(".vscdb")
        || low.ends_with(".sqlite")
        || low.ends_with(".db")
        || action == GovernanceAction::SqliteVacuum
        || node.available_actions.contains(&GovernanceAction::SqliteVacuum);

    if action == GovernanceAction::NtfsLzxCompress {
        let is_grok = node.id == "r1:cursor:grok_migrated_sessions";
        let steps = vec![
            ActionStep {
                step_number: 1,
                title: "完全退出对应 AI 客户端解除文件句柄锁".into(),
                description: if is_grok {
                    "先退出 Cursor 和后台 `grok-agents` 进程，避免占用 `session.sqlite`。请检查跳过和失败的文件。".into()
                } else {
                    "请先退出正在读写目标目录的 AI 客户端，确保历史会话与数据库文件无活跃写入句柄。".into()
                },
                commands: Vec::new(),
                caution: None,
            },
            ActionStep {
                step_number: 2,
                title: "先演练，再按需执行 NTFS LZX 冷压缩".into(),
                description: "对符合冷却条件的文件尝试 WOF LZX 压缩，跳过 WAL 和 SHM。若需处理活跃文件，请先核对命令选项和当前写入状态。".into(),
                commands: vec![
                    format!("diskwarden lzx-compress --path \"{}\" --dry-run", node.path),
                    format!("diskwarden lzx-compress --path \"{}\"", node.path),
                ],
                caution: Some("重新写入可能使文件占用回升。完成后请核对客户端读取情况。".into()),
            },
            ActionStep {
                step_number: 3,
                title: "按需解压".into(),
                description: "先确认有足够的解压空间，再用 `--undo` 尝试解压。解压无法找回已删除或修改的内容。".into(),
                commands: vec![format!("diskwarden lzx-compress --path \"{}\" --undo", node.path)],
                caution: None,
            },
        ];
        return ActionPlaybook {
            headline: format!("{} NTFS LZX 高压冷压缩实施步骤", node.name),
            risk_summary: "压缩效果因文件内容和系统支持而异。先备份重要会话、关闭写入程序，再核对实际净释放。".into(),
            estimated_effect: estimated_effect_text(node),
            steps,
            suggest_vhdx_followup: false,
            suggest_enable_sparse_vhd: false,
        };
    }

    if action == GovernanceAction::CursorKvPruneRebuild
        || node.id == "r1:cursor:state_vscdb_kv_prune"
    {
        let steps = vec![
            ActionStep {
                step_number: 1,
                title: "完全退出 Cursor 与后台 grok-agents 守护进程".into(),
                description: "请先核对所需历史并退出 Cursor 和后台写入进程。重建需要读取并替换 state.vscdb。若仍有占用或未合并的日志，请暂停操作。".into(),
                commands: Vec::new(),
                caution: None,
            },
            ActionStep {
                step_number: 2,
                title: "演练并选择原库备份位置".into(),
                description: "原盘需要空间容纳新库。默认将原库同盘暂存，请核对到期时间。指定 `--backup-dir` 的外部备份不会自动过期。确认演练结果后，去掉 `--dry-run` 才会执行重建。".into(),
                commands: vec![
                    format!("diskwarden cursor-prune-db --db \"{}\" --dry-run --json", node.path),
                ],
                caution: Some(
                    "重建移除部分 cursorDiskKV 历史键。传统 IDE 可能无法加载旧聊天，Agent Window 也可能缺少对应内容。需要这些记录时请保留原库。".into(),
                ),
            },
            ActionStep {
                step_number: 3,
                title: "保存恢复编号并核对备份".into(),
                description: "妥善保存原库、备份元数据和恢复编号。退出客户端后可用 `diskwarden trash restore <id>` 尝试恢复。如有后续写入，请保留新旧两份库，可用 `--to <新文件>` 另存已核验的原库备份。".into(),
                commands: Vec::new(),
                caution: None,
            },
        ];
        return ActionPlaybook {
            headline: "Cursor state.vscdb 历史 KV 重建步骤".into(),
            risk_summary: "传统 IDE 可能无法加载旧聊天。请提前核对 Agent Window 中需要的会话，保留原库备份。恢复会检查当前库，遇到冲突时请勿覆盖。".into(),
            estimated_effect: estimated_effect_text(node),
            steps,
            suggest_vhdx_followup: false,
            suggest_enable_sparse_vhd: false,
        };
    }

    if is_sqlite {
        let is_cursor_vscdb = node.provider_id == "cursor" && low.contains("state.vscdb");
        let is_opencode_db = node.provider_id == "opencode" && low.contains("opencode.db");
        let is_codex_thread_db = node.provider_id == "codex" && low.contains("thread_history");
        let mut steps = vec![ActionStep {
            step_number: 1,
            title: "第一步：先点击右上角「增量同步归档」永久备份对话记忆".into(),
            description: "先同步对话并核对导出结果。对客户端状态库执行 VACUUM、压缩或迁移前，请另行备份原库和相关日志。".into(),
            commands: Vec::new(),
            caution: None,
        }];
        if is_cursor_vscdb {
            steps.push(ActionStep {
                step_number: 2,
                title: "切勿整文件删除 state.vscdb，仅清理旧 cursorDiskKV 后再 VACUUM".into(),
                description: "`state.vscdb` 的 `ItemTable` 含登录态和窗口配置。发现 `~/.grok` 目录不能证明所有会话都已迁移。先在 Cursor 中核对历史和保留范围，清除不需要的会话后再评估 VACUUM。".into(),
                commands: Vec::new(),
                caution: Some("未清理内部 KV 前直接跑 SQLite VACUUM 往往只能省下少量空间。".into()),
            });
        } else if is_opencode_db {
            steps.push(ActionStep {
                step_number: 2,
                title: "切勿整文件删除 opencode.db（内含凭据与密钥表）".into(),
                description: "`opencode.db` 同时包含 `account`、`credential`、`env_secret` 等核心凭据表，严禁直接删文件！如需瘦身，请先退出 OpenCode 并备份数据库，仅清理陈旧的 `session`/`message`/`part`（或确认不再回退旧版后清理 V1 `part`）表数据，再执行 SQLite VACUUM。".into(),
                commands: Vec::new(),
                caution: Some("直接删除 opencode.db 会导致 OpenCode 账号、凭据与环境变量密钥全部丢失！".into()),
            });
        } else if is_codex_thread_db {
            steps.push(ActionStep {
                step_number: 2,
                title: "先按月清理 sessions/YYYY/MM 旧会话，再重建投影库".into(),
                description: "`thread_history_*.sqlite` 是 `~/.codex/sessions` 的 SQLite 投影副本（空闲页通常为 0%，直接 VACUUM 收益极小）。建议先按月归档/移走不需要的 `sessions/YYYY/MM` 旧会话目录，再退出 Codex 后备份并移走本文件让 Codex 自动按剩余会话重建。".into(),
                commands: Vec::new(),
                caution: None,
            });
        }
        steps.push(ActionStep {
            step_number: steps.len() + 1,
            title: "完全退出对应 AI 客户端解除文件句柄锁".into(),
            description: "确保对应客户端（及其后台托盘/辅助进程）完全退出，避免 SQLite 锁冲突或 WAL 文件损坏。".into(),
            commands: Vec::new(),
            caution: None,
        });
        steps.push(ActionStep {
            step_number: steps.len() + 1,
            title: "在 DiskWarden 勾选执行「SQLite 原地 VACUUM」或「NTFS 透明压缩」".into(),
            description: "退出客户端，确认备份可读取，并留足临时空间。预检后执行，核对实际占用变化。".into(),
            commands: Vec::new(),
            caution: None,
        });
        return ActionPlaybook {
            headline: format!("{} SQLite 状态库整理步骤", node.name),
            risk_summary: "L3 核心对话与状态库：务必先归档并退出客户端后再执行 VACUUM 或压缩。".into(),
            estimated_effect: estimated_effect_text(node),
            steps,
            suggest_vhdx_followup: false,
            suggest_enable_sparse_vhd: false,
        };
    }

    if node.id.starts_with("r1:antigravity:brain_") {
        let steps = vec![
            ActionStep {
                step_number: 1,
                title: "确认清理边界：主对话、transcript.jsonl 与工件文档全部保留".into(),
                description: format!(
                    "共 {} 项会话衍生文件。预检前请核对路径，确认未选中需要保留的 `conversations/*.pb`、`transcript.jsonl`、`.user_uploaded` 或会话根目录工件。",
                    node.member_paths.len()
                ),
                commands: Vec::new(),
                caution: Some("如当前 Antigravity 正在运行，请先退出 Antigravity 解除宿主进程锁后再执行清理。".into()),
            },
            ActionStep {
                step_number: 2,
                title: "先暂存备份，再决定是否永久销毁".into(),
                description: "将目标移入同盘 `.diskwarden-trash`，在到期前重启 Antigravity 并核对历史对话和工件。".into(),
                commands: Vec::new(),
                caution: None,
            },
        ];
        return ActionPlaybook {
            headline: format!("{} 清理实施步骤", node.name),
            risk_summary: "手动处理（L2 衍生缓存）：仅删过程截图/截断输出/沙箱/草稿，不删对话主记录与工件。".into(),
            estimated_effect: estimated_effect_text(node),
            steps,
            suggest_vhdx_followup: false,
            suggest_enable_sparse_vhd: false,
        };
    }

    if node.id == "r1:cursor:grok_migrated_sessions" {
        let steps = vec![
            ActionStep {
                step_number: 1,
                title: "希望继续查阅旧会话时，可先演练 NTFS LZX 冷压缩".into(),
                description: format!(
                    "已筛选出 {} 个历史会话候选。核对实际路径和写入状态后，可选择 LZX 压缩，完成后请检查 Agent Window 能否读取所需会话。",
                    node.member_paths.len()
                ),
                commands: vec![
                    format!("diskwarden lzx-compress --path \"{}\" --dry-run", node.path),
                    format!("diskwarden lzx-compress --path \"{}\"", node.path),
                ],
                caution: Some(
                    "此目录可能是 Agent Window 历史对话的唯一副本，尤其是在重建 state.vscdb 后。暂存或删除可能使旧对话不可用。先退出 Cursor 和 grok-agents。".into(),
                ),
            },
            ActionStep {
                step_number: 2,
                title: "若不再需要旧对话，可先归档并暂存备份".into(),
                description: "请先同步归档并检查内容，另外保留需要的原始会话文件。选择「同盘暂存备份」后，请在到期前验证结果。".into(),
                commands: Vec::new(),
                caution: None,
            },
        ];
        return ActionPlaybook {
            headline: "Cursor Agent Host (.grok) 历史会话压缩与清理步骤".into(),
            risk_summary: "可先评估 LZX 压缩。删除或暂存可能影响 Agent Window 历史，务必先核对是否为唯一副本。".into(),
            estimated_effect: estimated_effect_text(node),
            steps,
            suggest_vhdx_followup: false,
            suggest_enable_sparse_vhd: false,
        };
    }

    if matches!(
        node.id.as_str(),
        "r1:claude_code:old_local_versions" | "r1:codex:old_sandbox_runners"
    ) {
        let steps = vec![
            ActionStep {
                step_number: 1,
                title: "确认裁剪策略：仅保留最新 1 份，仅删除历史旧版二进制".into(),
                description: format!("{}。无需手动挑选文件，DiskWarden 将按修改时间自动保留最新 1 份并跳过被进程锁定的活跃文件。", node.notes),
                commands: Vec::new(),
                caution: None,
            },
            ActionStep {
                step_number: 2,
                title: "退出对应 CLI 工具后执行「保留最新 N 项裁剪」".into(),
                description: "点击下方「进入风控预检执行」即可精准移除冗余旧版本并写入审计日志。".into(),
                commands: Vec::new(),
                caution: None,
            },
        ];
        return ActionPlaybook {
            headline: format!("{} 实施步骤", node.name),
            risk_summary: "手动处理（L2 旧版二进制裁剪）：仅删除历史版本残留，完整保留最新版本与活跃程序。".into(),
            estimated_effect: estimated_effect_text(node),
            steps,
            suggest_vhdx_followup: false,
            suggest_enable_sparse_vhd: false,
        };
    }

    if node.id == "r1:cursor:zombie_workspace_storage" {
        let steps = vec![
            ActionStep {
                step_number: 1,
                title: "先同步归档并退出 Cursor，核对失联/超期工作区清单".into(),
                description: format!(
                    "检测到 {} 个原项目已删除或超 60 天未打开的 `workspaceStorage` 缓存目录。如有重要历史对话，建议先点击右上角「增量同步归档」备份，并关闭 Cursor 避免锁冲突。",
                    node.member_paths.len()
                ),
                commands: Vec::new(),
                caution: None,
            },
            ActionStep {
                step_number: 2,
                title: "建议先同盘暂存备份".into(),
                description: "将确认闲置的工作区移入同盘 `.diskwarden-trash`，在到期前打开 Cursor 并核对当前项目与历史记录。".into(),
                commands: Vec::new(),
                caution: None,
            },
        ];
        return ActionPlaybook {
            headline: "Cursor 僵尸/超期工作区缓存手动处理步骤".into(),
            risk_summary: "手动处理。建议先暂存备份，检查 Cursor 能否正常读取历史，再决定是否销毁。".into(),
            estimated_effect: estimated_effect_text(node),
            steps,
            suggest_vhdx_followup: false,
            suggest_enable_sparse_vhd: false,
        };
    }

    if node.effective_tier == RestoreCostTier::L2
        && (action == GovernanceAction::SameVolumeTrash
            || node.recommended_action == GovernanceAction::SameVolumeTrash)
    {
        let steps = vec![
            ActionStep {
                step_number: 1,
                title: "先点击右上角「增量同步归档」并退出对应 AI 客户端".into(),
                description: format!(
                    "目标路径：`{}`。清理客户端历史快照或缓存前，建议先归档对话并关闭对应客户端解除句柄占用。",
                    node.path
                ),
                commands: Vec::new(),
                caution: None,
            },
            ActionStep {
                step_number: 2,
                title: "建议先同盘暂存备份".into(),
                description: "预检后将目标移入同盘 `.diskwarden-trash`，在到期前重启客户端并检查历史状态。如需还原，请先停用原路径。".into(),
                commands: Vec::new(),
                caution: None,
            },
        ];
        return ActionPlaybook {
            headline: format!("{} 手动清理与暂存备份步骤", node.name),
            risk_summary: "手动处理。建议先暂存备份，核对依赖后再决定是否销毁。".into(),
            estimated_effect: estimated_effect_text(node),
            steps,
            suggest_vhdx_followup: false,
            suggest_enable_sparse_vhd: false,
        };
    }

    build_generic_playbook(node, action)
}

fn build_locked_playbook(node: &GovernanceNode) -> ActionPlaybook {
    let mut steps = Vec::new();
    let mut step_idx = 1usize;

    // 若整个沙盒/Worktree 被保护锁定，但内部检测到可清理的构建缓存，优先提示可不删沙盒仅清构建缓存！
    if node.ring == RingKind::AgentSprawl {
        let (cache_cnt, _, cache_rec, _) = sandbox_cache_stats(node);
        if cache_cnt > 0 && cache_rec > 0 {
            steps.push(ActionStep {
                step_number: step_idx,
                title: format!(
                    "无需解锁整沙盒：可先单独清理内部 {cache_cnt} 处构建缓存（省 {}）",
                    format_bytes(cache_rec)
                ),
                description: "虽然整个沙盒/Worktree 目录当前命中风控锁（禁止整目录删除），但您可以直接展开本行点击「仅选内部构建缓存」，或切到「临时与构建缓存」环仅清理其内部构建缓存，完整保留沙盒源码、脚本与交付物。".into(),
                commands: Vec::new(),
                caution: None,
            });
            step_idx += 1;
        }
    }

    let has_orphan = node.lock_evidence.iter().any(|e| e.is_orphan_reapable);
    if has_orphan {
        steps.push(ActionStep {
            step_number: step_idx,
            title: "在风控预检弹窗中手动收割「僵尸孤儿进程」".into(),
            description: "DiskWarden 已确认占用此路径的是父终端已退出的僵尸子进程。勾选本行点击「五维风控预检并执行」（或下方按钮），在预检弹窗内二次确认「结束僵尸孤儿进程并解锁」。".into(),
            commands: Vec::new(),
            caution: Some("终止进程可能丢失尚未保存的数据。优先正常退出应用，再核对进程身份。".into()),
        });
        step_idx += 1;
    }

    for lk in &node.lock_evidence {
        if !lk.is_hard_blocker || lk.is_orphan_reapable {
            continue;
        }
        match lk.kind {
            LockKind::ProcessCmdline | LockKind::RestartManagerHandle => {
                let pname = lk.process_name.as_deref().unwrap_or("占用进程");
                let pid_str = lk.pid.map(|p| format!("PID {p}")).unwrap_or_default();
                steps.push(ActionStep {
                    step_number: step_idx,
                    title: format!("先正常关闭占用进程（{pid_str} {pname}）"),
                    description: format!("锁证据：{}。请先正常保存工作并退出该程序，防止强制删除导致数据损坏。", lk.detail),
                    commands: lk
                        .pid
                        .map(|p| vec![format!("Get-Process -Id {p} | Format-List Id,ProcessName,Path")])
                        .unwrap_or_default(),
                    caution: None,
                });
                step_idx += 1;
            }
            LockKind::OwningProcessRunning => {
                let pname = lk.process_name.as_deref().unwrap_or("宿主应用/关联进程");
                let pid_str = lk.pid.map(|p| format!("PID {p} ")).unwrap_or_default();
                steps.push(ActionStep {
                    step_number: step_idx,
                    title: format!("先正常退出正在运行的宿主或关联进程（{pid_str}{pname}）"),
                    description: format!(
                        "锁证据：{}。第0档严格准入规则禁止清理仍在运行中进程可能引用的缓存或临时目录，请先完全退出对应客户端/程序并刷新扫描。",
                        lk.detail
                    ),
                    commands: lk
                        .pid
                        .map(|p| vec![format!("Get-Process -Id {p} | Format-List Id,ProcessName,Path")])
                        .unwrap_or_default(),
                    caution: Some("宿主应用后台托盘或子进程未完全退出时，缓存仍可能被实时引用，切勿强删！".into()),
                });
                step_idx += 1;
            }
            LockKind::ActiveFileHandle => {
                let locked_target = lk.ref_file.as_deref().unwrap_or(&node.path);
                steps.push(ActionStep {
                    step_number: step_idx,
                    title: "关闭持有该缓存文件或目录句柄的运行中程序/终端".into(),
                    description: format!(
                        "锁证据：{}。操作系统内核检测到 `{locked_target}` 当前仍存在未释放的活跃句柄（如内存映射缓存、只读句柄、提权进程或终端工作目录），请先关闭相关程序、构建任务或终端后再刷新扫描。",
                        lk.detail
                    ),
                    commands: Vec::new(),
                    caution: Some("即使命令行未直接包含该路径，内核活跃句柄仍表明该缓存正被运行态引用，严禁绕过直接删除！".into()),
                });
                step_idx += 1;
            }
            LockKind::DockerBindMount => {
                let cname = lk.container_name.as_deref().unwrap_or("<container>");
                steps.push(ActionStep {
                    step_number: step_idx,
                    title: format!("停止或移除正在挂载此目录的 Docker 容器（{cname}）"),
                    description: format!("{}。确认业务允许停机后再停止对应容器。", lk.detail),
                    commands: vec![
                        "docker ps --format \"table {{.ID}}\\t{{.Names}}\\t{{.Status}}\"".into(),
                        format!("docker stop {}", cname.split(',').next().unwrap_or(cname).trim()),
                    ],
                    caution: Some("请勿在容器运行期间绕过保护直接删除宿主机 Bind-Mount 目录！".into()),
                });
                step_idx += 1;
            }
            LockKind::GitDirtyWorktree => {
                steps.push(ActionStep {
                    step_number: step_idx,
                    title: "先提交或暂存 Git Worktree 内的未保存改动".into(),
                    description: format!("{}。请先检查并保留有价值的代码改动，再清理该工作树。", lk.detail),
                    commands: vec![
                        format!("git -C \"{}\" status", node.path),
                        format!("git -C \"{}\" stash -u", node.path),
                    ],
                    caution: None,
                });
                step_idx += 1;
            }
            LockKind::CrossScriptRef => {
                let ref_hint = match (&lk.ref_file, lk.ref_line) {
                    (Some(rf), Some(rl)) => format!("引用位置：`{rf}:{rl}`"),
                    _ => lk.detail.clone(),
                };
                steps.push(ActionStep {
                    step_number: step_idx,
                    title: format!("排查并解除跨脚本硬编码引用（{}）", lk.summary),
                    description: format!("{ref_hint}。请确认对应活跃脚本不再依赖此目录，并更新路径引用后再执行清理。"),
                    commands: Vec::new(),
                    caution: Some("直接删除被其他活跃流水线硬编码引用的兄弟目录会导致任务报错！".into()),
                });
                step_idx += 1;
            }
            LockKind::KeepMarker => {
                let marker = lk.ref_file.as_deref().unwrap_or(".diskwardenkeep");
                steps.push(ActionStep {
                    step_number: step_idx,
                    title: "核实 .diskwardenkeep 永久保护标记".into(),
                    description: format!("检测到永久哨兵文件 `{marker}`。如确认不再需要保护，请先手动移除该标记文件再刷新扫描。"),
                    commands: Vec::new(),
                    caution: None,
                });
                step_idx += 1;
            }
            LockKind::ActiveLease => {
                let lease = lk.ref_file.as_deref().unwrap_or(".diskwarden.toml");
                steps.push(ActionStep {
                    step_number: step_idx,
                    title: "等待 AI 沙盒租约到期或由任务端主动回收".into(),
                    description: format!("{}（租约文件 `{lease}`）。保留租约与交付物规则。任务结束后可用 MCP `reclaim_completed_scratch` 和 `dry_run=true` 预览范围，再核对操作结果。", lk.detail),
                    commands: Vec::new(),
                    caution: None,
                });
                step_idx += 1;
            }
            LockKind::ProtectedWhitelist => {
                steps.push(ActionStep {
                    step_number: step_idx,
                    title: "命中永久白名单（孤本/核心资产保护）".into(),
                    description: format!("{}。默认严禁删除；如确需释放空间，建议先备份或采用 NTFS 透明压缩/跨盘迁移。", lk.detail),
                    commands: Vec::new(),
                    caution: None,
                });
                step_idx += 1;
            }
            LockKind::OrphanProcess => {}
        }
    }

    steps.push(ActionStep {
        step_number: step_idx,
        title: "解锁完成后刷新扫描并复检".into(),
        description: "解除上方阻断锁后，点击右上角「全景五环扫描」或预检弹窗的「重新检测锁」，确认无硬性阻断再执行治理策略。".into(),
        commands: Vec::new(),
        caution: None,
    });

    ActionPlaybook {
        headline: format!("{} 风控锁解除与实施步骤", node.name),
        risk_summary: "当前存在硬性风控阻断（已自动升为 L3 保护），必须先按步骤核实并解除锁定后再清理。".into(),
        estimated_effect: estimated_effect_text(node),
        steps,
        suggest_vhdx_followup: false,
        suggest_enable_sparse_vhd: false,
    }
}

fn build_generic_playbook(node: &GovernanceNode, action: GovernanceAction) -> ActionPlaybook {
    let mut steps = Vec::new();
    match (node.effective_tier, action) {
        (_, GovernanceAction::ManualOnly) => {
            steps.push(ActionStep {
                step_number: 1,
                title: "人工核查目标目录内容与近期使用情况".into(),
                description: if node.notes.is_empty() {
                    format!("请先打开并确认 `{}` 中的内容是否仍需保留。", node.path)
                } else {
                    format!("诊断说明：{}", node.notes)
                },
                commands: Vec::new(),
                caution: None,
            });
            steps.push(ActionStep {
                step_number: 2,
                title: "决定处理方式（保留 / 跨盘迁移 / 暂存作为备份）".into(),
                description: "若当前项支持，可选择「同盘暂存备份」保留副本，或评估「跨盘迁移 + Junction」对应用路径的影响。".into(),
                commands: Vec::new(),
                caution: None,
            });
        }
        (RestoreCostTier::L3, _) => {
            steps.push(ActionStep {
                step_number: 1,
                title: "核心保护资产应先归档或备份".into(),
                description: format!(
                    "该资产属于 L3 不可再生/核心资产，当前推荐策略为「{}」。若是 AI 客户端目录，请先点击右上角「增量同步归档」。",
                    action.label()
                ),
                commands: Vec::new(),
                caution: None,
            });
            steps.push(ActionStep {
                step_number: 2,
                title: format!("在风控预检后执行「{}」", action.label()),
                description: if action == GovernanceAction::RelocateJunction {
                    "请先在五环治理页上方「跨盘迁往/隔离」输入框填入目标空闲盘目录（如 `E:\\DiskWarden-Storage`），再点击下方「进入风控预检执行」。".into()
                } else {
                    "请先关闭相关客户端程序解除文件锁，再点击下方「进入风控预检执行」（建议先跑一次 Dry-Run 演练）。".into()
                },
                commands: Vec::new(),
                caution: None,
            });
        }
        _ => {
            let suggest_backup = action == GovernanceAction::SameVolumeTrash
                || node.recommended_action == GovernanceAction::SameVolumeTrash;
            steps.push(ActionStep {
                step_number: 1,
                title: format!("核对目标路径与推荐策略（{}）", action.label()),
                description: if node.notes.is_empty() {
                    format!("目标路径：`{}`。", node.path)
                } else {
                    format!("诊断说明：{}", node.notes)
                },
                commands: Vec::new(),
                caution: None,
            });
            steps.push(ActionStep {
                step_number: 2,
                title: if suggest_backup {
                    "先演练，再按需执行「同盘暂存备份」".into()
                } else {
                    "先演练并核对预检结果".into()
                },
                description: if suggest_backup {
                    "核对占用进程和保留规则。暂存后文件仍占用原盘，请在到期前验证并按需还原。若原路径已有新文件，请保留双方数据。".into()
                } else {
                    "点击下方「进入风控预检执行」，DiskWarden 将实时复核进程句柄锁、Docker 挂载与保留规则后再落地执行并写入审计日志。".into()
                },
                commands: Vec::new(),
                caution: if action == GovernanceAction::FastPurge {
                    Some("`fast_purge` 直接删除且无法撤销。如需保留副本，请先选择「同盘暂存备份」。".into())
                } else {
                    None
                },
            });
        }
    }

    let risk_summary = match node.effective_tier {
        RestoreCostTier::L0 => "L0 恢复成本较低。新安装默认只监测，启用清理授权后，守护可永久删除通过检查的候选。".into(),
        RestoreCostTier::L2 => {
            if action == GovernanceAction::SameVolumeTrash
                || node.recommended_action == GovernanceAction::SameVolumeTrash
            {
                "L2 手动处理。建议先同盘暂存备份。已授权的守护可销毁到期暂存，请在到期前核对。".into()
            } else {
                "L2 手动处理。可能需要重新构建或下载，请人工核对后操作。".into()
            }
        }
        RestoreCostTier::L3 => "L3 核心保护资产。先备份，再评估压缩或跨盘迁移。".into(),
    };

    ActionPlaybook {
        headline: format!("{} 建议实施步骤", node.name),
        risk_summary,
        estimated_effect: estimated_effect_text(node),
        steps,
        suggest_vhdx_followup: false,
        suggest_enable_sparse_vhd: false,
    }
}
