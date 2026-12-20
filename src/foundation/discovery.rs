use crate::adapters::{appdata_local, appdata_roaming, home_dir};
use crate::config::DiskWardenConfig;
use crate::foundation::platform_fs::{
    normalize_path_key, query_wsl_registry_distros, WslRegistryDistro,
};
use crate::foundation::types::RulesConfig;
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// 零配置自动发现结果
#[derive(Debug, Clone, Default)]
pub struct DiscoveredEnvironment {
    pub temp_dir: PathBuf,
    pub workspace_roots: Vec<PathBuf>,
    pub package_caches: Vec<PackageCacheLocation>,
    pub model_hubs: Vec<ModelHubLocation>,
    pub playwright_dir: Option<PathBuf>,
    pub wsl_distros: Vec<WslRegistryDistro>,
    pub docker_vhdx_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct PackageCacheLocation {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub env_var: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct ModelHubLocation {
    pub id: String,
    pub kind: String, // "ollama" | "huggingface" | "lmstudio" | "torch" | "whisper" | "onnx"
    pub name: String,
    pub path: PathBuf,
    pub description: String,
}

pub struct AutoDiscovery;

impl AutoDiscovery {
    pub fn discover(config: &DiskWardenConfig, rules: &RulesConfig) -> DiscoveredEnvironment {
        let temp_dir = env::temp_dir();
        let workspace_roots = Self::discover_workspace_roots(config, rules);
        let package_caches = Self::discover_package_caches();
        let model_hubs = Self::discover_model_hubs();
        let playwright_dir = Self::discover_playwright_dir();
        let wsl_distros = query_wsl_registry_distros();
        let docker_vhdx_paths = Self::discover_docker_vhdx(&wsl_distros);

        DiscoveredEnvironment {
            temp_dir,
            workspace_roots,
            package_caches,
            model_hubs,
            playwright_dir,
            wsl_distros,
            docker_vhdx_paths,
        }
    }

    pub fn discover_package_caches() -> Vec<PackageCacheLocation> {
        let local = appdata_local();
        let roaming = appdata_roaming();
        let home = home_dir();

        let uv_dir = env_path("UV_CACHE_DIR").unwrap_or_else(|| local.join("uv").join("cache"));
        let pip_dir = env_path("PIP_CACHE_DIR").unwrap_or_else(|| local.join("pip").join("Cache"));
        let cargo_home = env_path("CARGO_HOME").unwrap_or_else(|| home.join(".cargo"));
        let gradle_home = env_path("GRADLE_USER_HOME").unwrap_or_else(|| home.join(".gradle"));
        let pnpm_dir = env_path("PNPM_HOME")
            .map(|p| p.join("store"))
            .unwrap_or_else(|| local.join("pnpm").join("store"));
        let npm_dir = env_path("NPM_CONFIG_CACHE").unwrap_or_else(|| local.join("npm-cache"));
        let npm_roam = roaming.join("npm-cache");
        let yarn_dir = local.join("Yarn").join("Cache");
        let nuget_dir = env_path("NUGET_PACKAGES")
            .unwrap_or_else(|| home.join(".nuget").join("packages"));

        let mut list = vec![
            PackageCacheLocation {
                id: "pkg_uv".into(),
                name: "uv Python 全局缓存".into(),
                path: uv_dir,
                env_var: Some("UV_CACHE_DIR".into()),
                description: "uv 包管理器下载的 Wheel 与虚拟环境硬链接缓存（L2：删除后需重新下载）。".into(),
            },
            PackageCacheLocation {
                id: "pkg_pip".into(),
                name: "pip Python 全局缓存".into(),
                path: pip_dir,
                env_var: Some("PIP_CACHE_DIR".into()),
                description: "pip 下载的源码包与 Wheel 缓存（L2：删除后下次 pip install 将重新下载）。".into(),
            },
            PackageCacheLocation {
                id: "pkg_cargo_registry".into(),
                name: "Cargo Registry 源码缓存".into(),
                path: cargo_home.join("registry").join("cache"),
                env_var: Some("CARGO_HOME".into()),
                description: "Rust crate 压缩包缓存（L2：重建需重新从 crates.io/镜像拉取）。".into(),
            },
            PackageCacheLocation {
                id: "pkg_cargo_git".into(),
                name: "Cargo Git 依赖缓存".into(),
                path: cargo_home.join("git").join("db"),
                env_var: Some("CARGO_HOME".into()),
                description: "Rust git 依赖镜像仓库（L2：删除后下次构建将重新 clone）。".into(),
            },
            PackageCacheLocation {
                id: "pkg_gradle".into(),
                name: "Gradle 全局依赖缓存".into(),
                path: gradle_home.join("caches"),
                env_var: Some("GRADLE_USER_HOME".into()),
                description: "Gradle 下载的 JAR/AAR 与模块元数据缓存（L2：重下可能消耗数 GB 流量）。".into(),
            },
            PackageCacheLocation {
                id: "pkg_pnpm".into(),
                name: "pnpm 全局内容寻址 Store".into(),
                path: pnpm_dir,
                env_var: Some("PNPM_HOME".into()),
                description: "pnpm 硬链接包存储库（L2：建议优先运行 pnpm store prune）。".into(),
            },
            PackageCacheLocation {
                id: "pkg_npm".into(),
                name: "npm 全局缓存".into(),
                path: if npm_dir.exists() { npm_dir } else { npm_roam },
                env_var: Some("NPM_CONFIG_CACHE".into()),
                description: "npm tarball 缓存目录（L2：删除后重新 npm install 将联网拉取）。".into(),
            },
            PackageCacheLocation {
                id: "pkg_yarn".into(),
                name: "Yarn 全局缓存".into(),
                path: yarn_dir,
                env_var: None,
                description: "Yarn 历史包缓存目录（L2）。".into(),
            },
            PackageCacheLocation {
                id: "pkg_nuget".into(),
                name: "NuGet .NET 全局包缓存".into(),
                path: nuget_dir,
                env_var: Some("NUGET_PACKAGES".into()),
                description: ".NET NuGet 包缓存目录（L2）。".into(),
            },
        ];

        list.retain(|item| item.path.exists());
        list
    }

    pub fn discover_model_hubs() -> Vec<ModelHubLocation> {
        let home = home_dir();
        let local = appdata_local();
        let ollama = env_path("OLLAMA_MODELS")
            .unwrap_or_else(|| home.join(".ollama").join("models"));
        let hf_hub = env_path("HUGGINGFACE_HUB_CACHE")
            .or_else(|| env_path("HF_HOME").map(|p| p.join("hub")))
            .unwrap_or_else(|| home.join(".cache").join("huggingface").join("hub"));
        let lmstudio = env_path("LMSTUDIO_MODELS")
            .unwrap_or_else(|| home.join(".lmstudio").join("models"));
        let lmstudio_alt = home.join(".cache").join("lm-studio").join("models");
        let torch_dir = env_path("TORCH_HOME")
            .unwrap_or_else(|| home.join(".cache").join("torch"));
        let whisper_dir = home.join(".cache").join("whisper");
        let onnx_dir = local.join("onnxruntime");

        let mut hubs = vec![
            ModelHubLocation {
                id: "model_ollama".into(),
                kind: "ollama".into(),
                name: "Ollama 本地模型仓库".into(),
                path: ollama,
                description: "Ollama manifests 与 sha256 blobs 大模型权重存储。".into(),
            },
            ModelHubLocation {
                id: "model_huggingface".into(),
                kind: "huggingface".into(),
                name: "HuggingFace Hub 权重缓存".into(),
                path: hf_hub,
                description: "HuggingFace 模型快照、blobs 及下载中断残片。".into(),
            },
            ModelHubLocation {
                id: "model_lmstudio".into(),
                kind: "lmstudio".into(),
                name: "LM Studio GGUF 模型库".into(),
                path: if lmstudio.exists() { lmstudio } else { lmstudio_alt },
                description: "LM Studio 本地下载的 GGUF / MLX 大模型权重。".into(),
            },
            ModelHubLocation {
                id: "model_torch".into(),
                kind: "torch".into(),
                name: "PyTorch 预训练权重缓存".into(),
                path: torch_dir,
                description: "PyTorch Hub 预训练检查点权重。".into(),
            },
            ModelHubLocation {
                id: "model_whisper".into(),
                kind: "whisper".into(),
                name: "Whisper 语音模型缓存".into(),
                path: whisper_dir,
                description: "OpenAI Whisper 语音识别权重文件。".into(),
            },
            ModelHubLocation {
                id: "model_onnx".into(),
                kind: "onnx".into(),
                name: "ONNX Runtime 模型缓存".into(),
                path: onnx_dir,
                description: "本地 ONNX 多模态推理模型文件。".into(),
            },
        ];

        hubs.retain(|h| h.path.exists());
        hubs
    }

    pub fn discover_playwright_dir() -> Option<PathBuf> {
        if let Some(p) = env_path("PLAYWRIGHT_BROWSERS_PATH") {
            if p.exists() {
                return Some(p);
            }
        }
        let default = appdata_local().join("ms-playwright");
        if default.exists() {
            Some(default)
        } else {
            None
        }
    }

    pub fn discover_docker_vhdx(wsl_distros: &[WslRegistryDistro]) -> Vec<PathBuf> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut push_if = |p: PathBuf| {
            if p.is_file() {
                let k = normalize_path_key(&p);
                if seen.insert(k) {
                    out.push(p);
                }
            }
        };

        // 1. Docker Desktop settings.json / settings-store.json 中的 dataFolder
        let roaming_docker = appdata_roaming().join("Docker");
        for fname in ["settings-store.json", "settings.json"] {
            let cfg_path = roaming_docker.join(fname);
            if let Ok(raw) = fs::read_to_string(&cfg_path) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    for key in ["dataFolder", "DataFolder"] {
                        if let Some(folder) = val.get(key).and_then(|v| v.as_str()) {
                            let base = PathBuf::from(folder);
                            for rel in [
                                "disk/docker_data.vhdx",
                                "data/ext4.vhdx",
                                "ext4.vhdx",
                                "docker_data.vhdx",
                            ] {
                                push_if(base.join(rel));
                            }
                        }
                    }
                }
            }
        }

        // 2. 默认 %LOCALAPPDATA%\Docker\wsl 下常见路径
        let local_docker = appdata_local().join("Docker").join("wsl");
        for rel in [
            ["disk", "docker_data.vhdx"].as_slice(),
            ["data", "ext4.vhdx"].as_slice(),
            ["distro", "ext4.vhdx"].as_slice(),
            ["main", "ext4.vhdx"].as_slice(),
        ] {
            let mut p = local_docker.clone();
            for seg in rel {
                p.push(seg);
            }
            push_if(p);
        }

        // 3. 来自 Lxss 注册表中名称含 docker 的发行版（同时探测兄弟目录 disk\docker_data.vhdx 与 data\ext4.vhdx）
        for d in wsl_distros {
            if d.distro_name.to_ascii_lowercase().contains("docker") {
                push_if(d.vhdx_path.clone());
                if let Some(parent) = d.base_path.parent() {
                    for rel in [
                        ["disk", "docker_data.vhdx"].as_slice(),
                        ["data", "ext4.vhdx"].as_slice(),
                        ["docker_data.vhdx"].as_slice(),
                    ] {
                        let mut p = parent.to_path_buf();
                        for seg in rel {
                            p.push(seg);
                        }
                        push_if(p);
                    }
                }
            }
        }

        out
    }

    /// 从配置、archive.db 历史会话 project_path 以及活跃进程 CWD 自动提取高频工程根
    pub fn discover_workspace_roots(config: &DiskWardenConfig, rules: &RulesConfig) -> Vec<PathBuf> {
        let mut counts: HashMap<String, (PathBuf, usize)> = HashMap::new();
        let mut explicit: Vec<PathBuf> = Vec::new();

        // 1. 用户显式配置的额外工程根（始终保留）
        for r in &rules.extra_workspace_roots {
            let p = PathBuf::from(r.trim());
            if p.is_dir() {
                explicit.push(p);
            }
        }

        // 2. 当前工作目录向上提取工程根
        if let Ok(cwd) = env::current_dir() {
            if let Some(root) = collapse_to_workspace_root(&cwd) {
                record_root(&mut counts, root, 3);
            }
        }

        // 3. 从 archive.db 会话表读取历史 project_path
        let archive_db = config.archive_db_path();
        if archive_db.is_file() {
            if let Ok(con) = Connection::open_with_flags(
                &archive_db,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            ) {
                if let Ok(mut stmt) = con.prepare(
                    "SELECT project_path, COUNT(*) FROM sessions WHERE project_path != '' GROUP BY project_path LIMIT 300;",
                ) {
                    if let Ok(rows) = stmt.query_map([], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                    }) {
                        for row in rows.flatten() {
                            let p = PathBuf::from(row.0.trim());
                            if p.is_dir() {
                                if let Some(root) = collapse_to_workspace_root(&p) {
                                    record_root(&mut counts, root, row.1.max(1) as usize);
                                }
                            }
                        }
                    }
                }
            }
        }

        // 4. 从活跃进程的 CWD 提取高频工作区根
        let mut sys = System::new();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::new().with_cwd(UpdateKind::Always),
        );
        for proc_info in sys.processes().values() {
            if let Some(cwd) = proc_info.cwd() {
                if cwd.is_dir() && !is_system_or_noise_dir(cwd) {
                    if let Some(root) = collapse_to_workspace_root(cwd) {
                        record_root(&mut counts, root, 1);
                    }
                }
            }
        }

        // 5. 常见开发盘符根目录下的经典开发根名探测（仅当存在且非空）
        let common_names = ["frameworks", "winsegit", "projects", "repos", "workspace", "workspaces", "src", "dev"];
        for drive in crate::foundation::platform_fs::list_disk_drives() {
            let root = PathBuf::from(&drive.root);
            for name in common_names {
                let cand = root.join(name);
                if cand.is_dir() {
                    record_root(&mut counts, cand, 2);
                }
            }
        }

        // 排除已被第二环沙盒根纳管的路径（避免第三环重复深扫百万文件实验沙盒如 H:\run）
        let sandbox_keys: Vec<String> = rules
            .sandbox_roots
            .iter()
            .filter(|s| s.enabled && s.entry_glob.is_none())
            .map(|s| normalize_path_key(Path::new(s.path.trim())))
            .collect();

        // 合并去重：排除被更浅有效根包含的重复子路径，最多取前 10 个
        let mut ranked: Vec<(PathBuf, usize)> = counts.into_values().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let mut merged: Vec<PathBuf> = Vec::new();
        let mut seen = HashSet::new();
        for p in explicit.into_iter().chain(ranked.into_iter().map(|(p, _)| p)) {
            if is_system_or_noise_dir(&p) || !p.is_dir() {
                continue;
            }
            let key = normalize_path_key(&p);
            if seen.contains(&key) {
                continue;
            }
            if sandbox_keys.iter().any(|sk| {
                key == *sk || key.starts_with(&format!("{sk}\\"))
            }) {
                continue;
            }
            // 若已被某个父目录覆盖则跳过
            if merged.iter().any(|existing| {
                crate::foundation::platform_fs::is_path_same_or_descendant(&p, existing)
            }) {
                continue;
            }
            seen.insert(key);
            merged.push(p);
            if merged.len() >= 10 {
                break;
            }
        }
        merged
    }
}

fn env_path(key: &str) -> Option<PathBuf> {
    env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn record_root(map: &mut HashMap<String, (PathBuf, usize)>, path: PathBuf, weight: usize) {
    if is_system_or_noise_dir(&path) || !path.is_dir() {
        return;
    }
    let key = normalize_path_key(&path);
    map.entry(key)
        .and_modify(|e| e.1 += weight)
        .or_insert((path, weight));
}

fn is_system_or_noise_dir(p: &Path) -> bool {
    let low = normalize_path_key(p);
    if low.len() <= 3 {
        // 避免把裸盘符根目录如 C:\ 当作工程扫描根
        return true;
    }
    if let Some(home) = dirs::home_dir() {
        let hk = normalize_path_key(&home);
        if low == hk {
            return true;
        }
        for noisy_home_child in [
            "appdata",
            "documents",
            "desktop",
            "downloads",
            "pictures",
            "videos",
            "music",
            "onedrive",
            "workbuddy",
            ".codex",
            ".cursor",
            ".gemini",
            ".claude",
            ".gradle",
            ".cargo",
            ".ollama",
            ".cache",
            ".local",
        ] {
            let full = format!("{hk}\\{noisy_home_child}");
            if low == full || low.starts_with(&format!("{full}\\")) {
                return true;
            }
        }
    }
    let blocked = [
        r"\windows",
        r"\program files",
        r"\program files (x86)",
        r"\programdata",
        r"\appdata\",
        r"\$recycle.bin",
        r"\system volume information",
    ];
    blocked.iter().any(|b| low.contains(b))
}

/// 将深层项目路径（如 D:\frameworks\palantir\202510\foundry-client）收敛到合理的工程根目录（如 D:\frameworks 或 E:\winsegit）
fn collapse_to_workspace_root(path: &Path) -> Option<PathBuf> {
    let mut parts = Vec::new();
    let mut prefix_root = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => prefix_root.push(p.as_os_str()),
            Component::RootDir => prefix_root.push(comp.as_os_str()),
            Component::Normal(s) => parts.push(s.to_os_string()),
            _ => {}
        }
    }
    if parts.is_empty() {
        return None;
    }
    // 对 C:\Users\<user>\<folder> 必须至少 3 层（绝不收敛到 C:\Users\<user> 整个家目录）；其它盘（D:\frameworks、E:\winsegit）保留 1 层
    let keep = if parts[0].to_string_lossy().eq_ignore_ascii_case("users") {
        if parts.len() < 3 {
            return None;
        }
        3
    } else {
        1
    };
    let mut out = prefix_root;
    for seg in &parts[..keep] {
        out.push(seg);
    }
    if out.is_dir() && !is_system_or_noise_dir(&out) {
        Some(out)
    } else {
        None
    }
}
