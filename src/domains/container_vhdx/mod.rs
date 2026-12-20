use crate::config::DiskWardenConfig;
use crate::domains::CleanupDomainProvider;
use crate::foundation::discovery::DiscoveredEnvironment;
use crate::foundation::executor::vhdx_compact::{
    is_wsl_sparse_vhd_enabled, list_running_wsl_distros, query_running_wsl_used_bytes,
};
use crate::foundation::guard::docker_mount::{run_docker_silent, DockerMountRecord};
use crate::foundation::guard::SafetyGuard;
use crate::foundation::platform_fs::{format_bytes, normalize_path_key};
use crate::foundation::scanner::shallow_mtime;
use crate::foundation::types::{
    GovernanceAction, GovernanceNode, RestoreCostTier, RingKind, RulesConfig, ThermalTier,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// 第五环：容器与虚拟磁盘黑洞（Docker 空间透视 + 跨盘 WSL2/Docker .vhdx 空洞诊断与按需单次 UAC 紧缩）
pub struct ContainerVhdxDomain {
    pub query_docker_cli: bool,
    pub extra_vhdx_override: Option<Vec<(String, PathBuf)>>,
}

impl Default for ContainerVhdxDomain {
    fn default() -> Self {
        Self {
            query_docker_cli: true,
            extra_vhdx_override: None,
        }
    }
}

impl CleanupDomainProvider for ContainerVhdxDomain {
    fn ring(&self) -> RingKind {
        RingKind::ContainerVhdx
    }

    fn scan(
        &self,
        _config: &DiskWardenConfig,
        _rules: &RulesConfig,
        env: &DiscoveredEnvironment,
        guard: &SafetyGuard,
    ) -> Vec<GovernanceNode> {
        let mut nodes = Vec::new();

        // 1. Docker system df 空间透视（若 Docker 未启动则优雅跳过）
        let docker_vhdx_hint = env
            .docker_vhdx_paths
            .iter()
            .find(|p| p.is_file())
            .map(|p| p.to_string_lossy().into_owned());
        if self.query_docker_cli {
            nodes.extend(scan_docker_system_df(guard, docker_vhdx_hint.as_deref()));
        }

        // 2. 跨全盘 WSL2 / Docker .vhdx 虚拟磁盘空洞诊断（普通权限零弹窗只读探测）
        let (sparse_enabled, wslcfg_path) = is_wsl_sparse_vhd_enabled();
        let running_wsl = list_running_wsl_distros();
        let mut seen_vhdx = HashSet::new();

        let mut vhdx_targets: Vec<(String, Option<String>, PathBuf)> = Vec::new();
        if let Some(custom) = &self.extra_vhdx_override {
            for (label, path) in custom {
                vhdx_targets.push((label.clone(), None, path.clone()));
            }
        } else {
            for d in &env.wsl_distros {
                if d.vhdx_path.is_file() {
                    vhdx_targets.push((
                        format!("WSL2 虚拟磁盘 ({})", d.distro_name),
                        Some(d.distro_name.clone()),
                        d.vhdx_path.clone(),
                    ));
                }
            }
            for dp in &env.docker_vhdx_paths {
                if dp.is_file() {
                    vhdx_targets.push((
                        "Docker Desktop 虚拟磁盘 (docker_data.vhdx)".into(),
                        None,
                        dp.clone(),
                    ));
                }
            }
        }

        for (label, distro_opt, vhdx_path) in vhdx_targets {
            let key = normalize_path_key(&vhdx_path);
            if !seen_vhdx.insert(key) {
                continue;
            }
            let Ok(meta) = fs::metadata(&vhdx_path) else {
                continue;
            };
            let phys_bytes = meta.len();
            if phys_bytes == 0 {
                continue;
            }

            // 仅对已在运行中的 WSL 发行版调用 df -B1 /，绝不意外唤醒休眠中的 VM
            let internal_used = distro_opt.as_deref().and_then(|dn| {
                if running_wsl.contains(&dn.to_ascii_lowercase()) {
                    query_running_wsl_used_bytes(dn)
                } else {
                    None
                }
            });

            let (reclaimable_est, hole_note) = match internal_used {
                Some(used) if phys_bytes > used => {
                    let hole = phys_bytes - used;
                    (
                        hole,
                        format!(
                            "宿主机物理占 {} / 内部真实已用 {} -> 可回收虚拟磁盘空洞约 {}",
                            format_bytes(phys_bytes),
                            format_bytes(used),
                            format_bytes(hole)
                        ),
                    )
                }
                Some(used) => (
                    0,
                    format!(
                        "宿主机物理占 {} / 内部已用 {}（空洞极小）",
                        format_bytes(phys_bytes),
                        format_bytes(used)
                    ),
                ),
                None => (
                    0,
                    format!(
                        "宿主机物理占 {}（发行版当前未运行，跳过在线 df；可按需单次 UAC 提权执行 Optimize-VHD/diskpart 紧缩）",
                        format_bytes(phys_bytes)
                    ),
                ),
            };

            let mut warnings = Vec::new();
            if !sparse_enabled {
                warnings.push(format!(
                    "{} 未开启 sparseVhd=true（建议开启以便未来自动回收空洞）",
                    wslcfg_path.display()
                ));
            }
            if reclaimable_est >= 5 * 1024 * 1024 * 1024 {
                warnings.push(format!(
                    "检测到大型 .vhdx 空洞（约可压缩 {}）",
                    format_bytes(reclaimable_est)
                ));
            }

            let mut meta_map = HashMap::new();
            meta_map.insert("sparse_vhd_enabled".into(), sparse_enabled.to_string());
            if let Some(dn) = &distro_opt {
                meta_map.insert("distro_name".into(), dn.clone());
            }
            if let Some(used) = internal_used {
                meta_map.insert("internal_used_bytes".into(), used.to_string());
            }

            let node = GovernanceNode {
                id: format!("r5:vhdx:{}", vhdx_path.display()),
                ring: RingKind::ContainerVhdx,
                provider_id: "wsl_vhdx".into(),
                name: label,
                path: vhdx_path.to_string_lossy().into_owned(),
                logical_bytes: phys_bytes,
                disk_bytes: phys_bytes,
                reclaimable_bytes: reclaimable_est,
                cluster_waste_bytes: 0,
                file_count: 1,
                ntfs_compressed: false,
                deep_latest_mtime: shallow_mtime(&vhdx_path),
                thermal: ThermalTier::Unknown,
                initial_tier: RestoreCostTier::L2,
                effective_tier: RestoreCostTier::L2,
                recommended_action: GovernanceAction::VhdxCompactElevated,
                available_actions: vec![
                    GovernanceAction::VhdxCompactElevated,
                    GovernanceAction::ManualOnly,
                ],
                clear_children_only: false,
                retain_keep_n: None,
                retain_hash_dirs_only: false,
                min_age_hours: 0,
                keep_file_globs: Vec::new(),
                member_paths: Vec::new(),
                lock_evidence: Vec::new(),
                notes: format!(
                    "{hole_note} · L2 需暂停 WSL/Docker，点击紧缩时仅按需发起单次 UAC 提权。"
                ),
                warnings,
                children: Vec::new(),
                metadata: meta_map,
            };
            nodes.push(node);
        }

        nodes.sort_by(|a, b| b.disk_bytes.cmp(&a.disk_bytes));
        nodes
    }
}

fn scan_docker_system_df(
    guard: &SafetyGuard,
    docker_vhdx_path: Option<&str>,
) -> Vec<GovernanceNode> {
    let Some(raw) = run_docker_silent(&["system", "df", "--format", "{{json .}}"]) else {
        return Vec::new();
    };
    let mut nodes = Vec::new();
    let running_mounts = guard
        .docker
        .mounts
        .iter()
        .filter(|m| m.is_running)
        .count();
    let bind_mounts_json = serialize_docker_bind_mounts(&guard.docker.mounts);

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        let kind = val.get("Type").and_then(|v| v.as_str()).unwrap_or("Docker");
        let total_cnt = val.get("TotalCount").and_then(|v| v.as_str()).unwrap_or("0");
        let active_cnt = val.get("Active").and_then(|v| v.as_str()).unwrap_or("0");
        let size_str = val.get("Size").and_then(|v| v.as_str()).unwrap_or("0B");
        let reclaim_str = val
            .get("Reclaimable")
            .and_then(|v| v.as_str())
            .unwrap_or("0B");

        let size_bytes = parse_docker_size(size_str);
        let reclaim_bytes = parse_docker_size(reclaim_str);
        if size_bytes == 0 && reclaim_bytes == 0 {
            continue;
        }

        let (cn_label, cli_hint) = match kind {
            "Images" => ("Docker 镜像层 (悬空与未用镜像)", "docker image prune"),
            "Containers" => ("Docker 容器可写层", "docker container prune"),
            "Local Volumes" => ("Docker 本地数据卷 (Local Volumes)", "docker volume prune"),
            "Build Cache" => ("Docker BuildKit 构建缓存", "docker builder prune"),
            _ => ("Docker 存储项", "docker system prune"),
        };

        let mut warnings = Vec::new();
        if kind == "Containers" && running_mounts > 0 {
            warnings.push(format!(
                "当前有 {running_mounts} 处运行中容器 Bind-Mount 本机工作目录，已自动保护对应宿主机路径"
            ));
        }
        if reclaim_bytes >= 1024 * 1024 * 1024 {
            warnings.push(format!("Docker 可回收空间约 {}", format_bytes(reclaim_bytes)));
        }

        let mut meta = HashMap::from([
            ("docker_cli_hint".into(), cli_hint.into()),
            ("docker_kind".into(), kind.into()),
            ("docker_running_mounts".into(), running_mounts.to_string()),
            ("docker_total_count".into(), total_cnt.into()),
            ("docker_active_count".into(), active_cnt.into()),
            ("docker_size_raw".into(), size_str.into()),
            ("docker_reclaimable_raw".into(), reclaim_str.into()),
        ]);
        if let Some(vhdx) = docker_vhdx_path {
            meta.insert("docker_vhdx_path".into(), vhdx.to_string());
        }
        if kind == "Containers" && !bind_mounts_json.is_empty() {
            meta.insert("docker_bind_mounts_json".into(), bind_mounts_json.clone());
        }

        nodes.push(GovernanceNode {
            id: format!("r5:docker:{}", kind.to_ascii_lowercase().replace(' ', "_")),
            ring: RingKind::ContainerVhdx,
            provider_id: "docker_engine".into(),
            name: format!("{cn_label} (总 {total_cnt} / 活跃 {active_cnt})"),
            path: format!("docker://{kind}"),
            logical_bytes: size_bytes,
            disk_bytes: size_bytes,
            reclaimable_bytes: reclaim_bytes,
            cluster_waste_bytes: 0,
            file_count: total_cnt.parse::<u64>().unwrap_or(0),
            ntfs_compressed: false,
            deep_latest_mtime: 0.0,
            thermal: ThermalTier::Unknown,
            initial_tier: RestoreCostTier::L2,
            effective_tier: RestoreCostTier::L2,
            recommended_action: GovernanceAction::ManualOnly,
            available_actions: vec![GovernanceAction::ManualOnly],
            clear_children_only: false,
            retain_keep_n: None,
            retain_hash_dirs_only: false,
            min_age_hours: 0,
            keep_file_globs: Vec::new(),
            member_paths: Vec::new(),
            lock_evidence: Vec::new(),
            notes: format!(
                "L2 容器缓存（总计 {size_str}，可回收 {reclaim_str}）。清理后建议再紧缩 docker_data.vhdx；参考命令: `{cli_hint}`"
            ),
            warnings,
            children: Vec::new(),
            metadata: meta,
        });
    }

    nodes
}

/// 将 Docker 容器 Bind-Mount 快照序列化为去重、按运行态优先排序的紧凑 JSON（供前端展开详情展示宿主机路径）
pub fn serialize_docker_bind_mounts(mounts: &[DockerMountRecord]) -> String {
    if mounts.is_empty() {
        return String::new();
    }
    let mut rows: Vec<&DockerMountRecord> = mounts.iter().collect();
    rows.sort_by(|a, b| {
        b.is_running
            .cmp(&a.is_running)
            .then_with(|| a.container_name.cmp(&b.container_name))
            .then_with(|| a.host_source.cmp(&b.host_source))
            .then_with(|| a.destination.cmp(&b.destination))
    });
    let mut seen = HashSet::new();
    let mut arr = Vec::new();
    for m in rows {
        let host = m.host_source.to_string_lossy().into_owned();
        let dedup_key = (
            m.container_name.clone(),
            normalize_path_key(&m.host_source),
            m.destination.clone(),
        );
        if !seen.insert(dedup_key) {
            continue;
        }
        arr.push(serde_json::json!({
            "container": m.container_name,
            "state": m.state,
            "running": m.is_running,
            "host": host,
            "dest": m.destination,
        }));
    }
    if arr.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&arr).unwrap_or_default()
    }
}

/// 解析 Docker `Size` / `Reclaimable` 字符串（如 `"14.2GB"`, `"832MB (76%)"`, `"1.5kB"`）
pub fn parse_docker_size(raw: &str) -> u64 {
    let token = raw.split_whitespace().next().unwrap_or("").trim();
    if token.is_empty() {
        return 0;
    }
    let split_idx = token
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(token.len());
    let num: f64 = token[..split_idx].parse().unwrap_or(0.0);
    let unit = token[split_idx..].trim().to_ascii_lowercase();
    let mult: f64 = match unit.as_str() {
        "b" | "" => 1.0,
        "kb" | "kib" => 1024.0,
        "mb" | "mib" => 1024.0 * 1024.0,
        "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "tb" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };
    (num * mult).max(0.0) as u64
}

/// 辅助：检查路径是否为 .vhdx 文件
pub fn is_vhdx_path(p: &Path) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("vhdx"))
        .unwrap_or(false)
}
