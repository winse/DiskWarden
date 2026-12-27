use crate::foundation::platform_fs::decode_utf8_or_oem_output;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Default)]
pub struct GitWorktreeHealth {
    pub is_git_dir: bool,
    pub path_exists: bool,
    pub is_dirty: bool,
    pub dirty_file_count: usize,
    pub unpushed_commit_count: usize,
    pub branch: String,
    pub summary: String,
}

impl GitWorktreeHealth {
    pub fn is_safe_to_reclaim(&self) -> bool {
        !self.is_dirty && self.unpushed_commit_count == 0
    }
}

/// 对指定 Git 仓库或 Git Worktree 执行只读干净度与未推送/未合并提交校验
pub fn inspect_git_worktree_health(path: &Path) -> GitWorktreeHealth {
    if !path.exists() {
        return GitWorktreeHealth {
            is_git_dir: false,
            path_exists: false,
            summary: "目录已失联（可安全执行 git worktree prune）".into(),
            ..Default::default()
        };
    }

    let has_git = path.join(".git").exists();
    if !has_git {
        return GitWorktreeHealth {
            is_git_dir: false,
            path_exists: true,
            ..Default::default()
        };
    }

    let status_out = run_git_silent(path, &["status", "--porcelain"]);
    let dirty_lines: Vec<String> = status_out
        .as_deref()
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect();
    let is_dirty = !dirty_lines.is_empty();

    let branch = run_git_silent(path, &["rev-parse", "--abbrev-ref", "HEAD"])
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "detached".into());

    // 检查是否存在尚未推送到任何远程且未合入 main/master 的独有提交
    let unpushed_commit_count = count_unmerged_unique_commits(path);

    let summary = if is_dirty {
        format!(
            "Git 工作区存在 {} 处未提交改动（分支 {}），强制保护为 L3",
            dirty_lines.len(),
            branch
        )
    } else if unpushed_commit_count > 0 {
        format!(
            "分支 {} 含 {} 个未推送/未合并提交，强制保护为 L3",
            branch, unpushed_commit_count
        )
    } else {
        format!("Git 工作区干净且无未合并提交（分支 {}）", branch)
    };

    GitWorktreeHealth {
        is_git_dir: true,
        path_exists: true,
        is_dirty,
        dirty_file_count: dirty_lines.len(),
        unpushed_commit_count,
        branch,
        summary,
    }
}

fn count_unmerged_unique_commits(path: &Path) -> usize {
    // 优先检查 HEAD 相对所有远程跟踪分支是否已有同步
    if let Some(out) = run_git_silent(path, &["rev-list", "--count", "HEAD", "--not", "--remotes"]) {
        if let Ok(n) = out.trim().parse::<usize>() {
            if n == 0 {
                return 0;
            }
            // 若无远程或有本地提交，再检查是否已合入本地 main / master
            for base in ["main", "master"] {
                if let Some(m) = run_git_silent(path, &["rev-list", "--count", &format!("{base}..HEAD")])
                {
                    if let Ok(unmerged) = m.trim().parse::<usize>() {
                        return unmerged;
                    }
                }
            }
            return n;
        }
    }
    0
}

pub fn run_git_silent(cwd: &Path, args: &[&str]) -> Option<String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(cwd).args(args);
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
