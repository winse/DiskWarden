use crate::foundation::platform_fs::{decode_utf8_or_oem_output, is_path_same_or_descendant};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct DockerMountRecord {
    pub container_id: String,
    pub container_name: String,
    pub state: String, // "running" | "restarting" | "exited" | "created" | "paused"
    pub is_running: bool,
    pub host_source: PathBuf,
    pub destination: String,
}

#[derive(Debug, Clone, Default)]
pub struct DockerMountSnapshot {
    pub docker_available: bool,
    pub mounts: Vec<DockerMountRecord>,
}

impl DockerMountSnapshot {
    /// 静默调用 `docker ps -a` + `docker inspect` 提取所有容器 Bind-Mount（若 Docker 未启动则优雅降级返回空）
    pub fn capture() -> Self {
        let Some(ids_raw) = run_docker_silent(&["ps", "-aq"]) else {
            return Self::default();
        };
        let ids: Vec<&str> = ids_raw
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if ids.is_empty() {
            return Self {
                docker_available: true,
                mounts: Vec::new(),
            };
        }

        let mut args = vec!["inspect"];
        args.extend(ids.iter().copied());
        let Some(inspect_json) = run_docker_silent(&args) else {
            return Self {
                docker_available: true,
                mounts: Vec::new(),
            };
        };

        let mounts = parse_docker_inspect_mounts(&inspect_json);
        Self {
            docker_available: true,
            mounts,
        }
    }

    pub fn from_mounts(mounts: Vec<DockerMountRecord>) -> Self {
        Self {
            docker_available: true,
            mounts,
        }
    }

    /// 查找挂载了目标目录（或目标目录子路径/祖先路径）的 Docker 容器
    pub fn find_mounts_for(&self, target: &Path) -> Vec<&DockerMountRecord> {
        self.mounts
            .iter()
            .filter(|m| {
                is_path_same_or_descendant(&m.host_source, target)
                    || is_path_same_or_descendant(target, &m.host_source)
            })
            .collect()
    }
}

pub fn parse_docker_inspect_mounts(json_str: &str) -> Vec<DockerMountRecord> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return Vec::new();
    };
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let cid = item
            .get("Id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .chars()
            .take(12)
            .collect::<String>();
        let cname = item
            .get("Name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim_start_matches('/')
            .to_string();
        let state = item
            .pointer("/State/Status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_ascii_lowercase();
        let is_running = matches!(state.as_str(), "running" | "restarting");

        if let Some(mounts) = item.get("Mounts").and_then(|v| v.as_array()) {
            for m in mounts {
                let mtype = m.get("Type").and_then(|v| v.as_str()).unwrap_or("");
                if !mtype.eq_ignore_ascii_case("bind") {
                    continue;
                }
                let src = m.get("Source").and_then(|v| v.as_str()).unwrap_or("");
                let dst = m.get("Destination").and_then(|v| v.as_str()).unwrap_or("");
                if let Some(host_path) = normalize_docker_host_path(src) {
                    out.push(DockerMountRecord {
                        container_id: cid.clone(),
                        container_name: if cname.is_empty() { cid.clone() } else { cname.clone() },
                        state: state.clone(),
                        is_running,
                        host_source: host_path,
                        destination: dst.to_string(),
                    });
                }
            }
        }
    }
    out
}

/// 将 Docker Desktop / WSL2 / Git Bash 各种 Bind-Mount 宿主机路径格式换算为规范 Windows 路径
/// 支持：`/host_mnt/h/run/round23`、`/run/desktop/mnt/host/h/run/round23`、`/mnt/h/run/round23`、`/h/run/round23`、`H:/run/round23`
pub fn normalize_docker_host_path(raw: &str) -> Option<PathBuf> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let prefixes = [
        "/run/desktop/mnt/host/",
        "/host_mnt/",
        "/mnt/",
    ];
    for pfx in prefixes {
        if let Some(rest) = s.strip_prefix(pfx) {
            let bytes = rest.as_bytes();
            if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b'/' {
                let drive = (bytes[0] as char).to_ascii_uppercase();
                let tail = rest[2..].replace('/', "\\");
                return Some(PathBuf::from(format!("{drive}:\\{tail}")));
            }
        }
    }
    // 匹配 `/h/run/...` 单字母盘符风格
    let b = s.as_bytes();
    if b.len() >= 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b'/' {
        let drive = (b[1] as char).to_ascii_uppercase();
        let tail = s[3..].replace('/', "\\");
        return Some(PathBuf::from(format!("{drive}:\\{tail}")));
    }
    // 标准 Windows 盘符 `H:/run/...` 或 `H:\run\...`
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'/' || b[2] == b'\\')
    {
        let drive = (b[0] as char).to_ascii_uppercase();
        let tail = s[3..].replace('/', "\\");
        return Some(PathBuf::from(format!("{drive}:\\{tail}")));
    }
    Some(PathBuf::from(s))
}

pub fn run_docker_silent(args: &[&str]) -> Option<String> {
    let mut cmd = Command::new("docker");
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(decode_utf8_or_oem_output(&out.stdout))
}
