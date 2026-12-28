//! 统一规划可整体处理的、不重叠的子树。预览和实际操作都先完成遍历。
use crate::foundation::guard::ref_and_lease::{KEEP_MARKER_FILE, LEASE_FILE};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Default)]
pub(crate) struct Selection {
    pub removable: Vec<PathBuf>,
    pub kept: Vec<PathBuf>,
}

/// 返回可处理的路径。空列表表示应全部保留。
pub fn plan_kept_paths(target: &Path, keep_globs: &[String]) -> Result<Vec<PathBuf>, String> {
    Ok(select(target, target, keep_globs)?.removable)
}

pub fn strict_globs(globs: &[String]) -> Result<GlobSet, String> {
    let mut builder = GlobSetBuilder::new();
    for raw in globs {
        let pattern = raw.trim().replace('\\', "/");
        let pattern = pattern.trim_start_matches("./").trim_end_matches('/');
        if pattern.is_empty() || pattern.starts_with('/') || pattern.contains(':')
            || pattern.split('/').any(|s| matches!(s, "" | "." | ".."))
        {
            return Err(format!("无效的保留规则 {raw:?}，应使用非空相对路径"));
        }
        let g = GlobBuilder::new(pattern)
            .case_insensitive(true)
            .build()
            .map_err(|e| format!("无效的保留规则 {raw:?}: {e}"))?;
        builder.add(g);
    }
    builder.build().map_err(|e| format!("编译保留规则失败: {e}"))
}

#[cfg(test)]
mod tests {
    use super::strict_globs;

    #[test]
    fn legacy_keep_glob_star_matches_nested_path() {
        let globs = strict_globs(&["dist/*.zip".into()]).expect("valid glob");
        assert!(globs.is_match("dist/app.zip"));
        assert!(globs.is_match("dist/win/app.zip"));
    }
}

pub(crate) fn select(root: &Path, target: &Path, globs: &[String]) -> Result<Selection, String> {
    let rules = strict_globs(globs)?;
    let mut out = Selection::default();
    // 缓存子项仍按其租约目录的相对路径匹配，额外保留节点自身的规则语义。
    let lease_root = if globs.is_empty() {
        None
    } else {
        root.ancestors().find(|p| p.join(LEASE_FILE).is_file())
    };
    // 聚合成员与租约子目录的保留模式分别以规则根、租约根为准。
    for base in lease_root.into_iter().chain((target != root && !rules.is_empty()).then_some(root)) {
        // 独立处理一个缓存成员时，父目录本身也可能是应整体保留的交付物。
        for parent in target.ancestors().take_while(|p| *p != base) {
            let rel = parent.strip_prefix(base).map_err(|e| e.to_string())?;
            if rules.is_match(rel) || parent.file_name().is_some_and(|n| rules.is_match(n)) {
                out.kept.push(target.to_owned());
                return Ok(out);
            }
        }
    }
    let md = fs::symlink_metadata(target)
        .map_err(|e| format!("无法检查 {}: {e}", target.display()))?;
    visit(root, lease_root, target, &md, &rules, &mut out)?;
    Ok(out)
}

// 不能用 exists() 把权限错误或失效链接当作没有保护声明。
pub(crate) fn has_declaration(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("无法核验保护声明 {}: {e}", path.display())),
    }
}

fn is_link(md: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        md.is_symlink()
    }
}

fn visit(
    root: &Path,
    lease_root: Option<&Path>,
    path: &Path,
    md: &fs::Metadata,
    rules: &GlobSet,
    out: &mut Selection,
) -> Result<(), String> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let matches_from = |base: &Path| {
        path.strip_prefix(base).is_ok_and(|rel| {
            !rel.as_os_str().is_empty() && rules.is_match(rel.to_string_lossy().replace('\\', "/"))
        })
    };
    if name.eq_ignore_ascii_case(LEASE_FILE) || name.eq_ignore_ascii_case(KEEP_MARKER_FILE)
        || is_link(md)
        || (!rules.is_empty() && (
            (path != root || !md.is_dir()) && rules.is_match(name.as_ref())
            || matches_from(root) || lease_root.is_some_and(matches_from)
        ))
        // 父目录没有保留 glob 也不能代替其他任务结束子租约。包括已损坏的声明。
        || (md.is_dir() && (has_declaration(&path.join(KEEP_MARKER_FILE))?
            || (path != root && has_declaration(&path.join(LEASE_FILE))?)))
    {
        out.kept.push(path.to_owned());
        return Ok(());
    }

    let start_move = out.removable.len();
    let start_keep = out.kept.len();
    if md.is_dir() {
        let entries = fs::read_dir(path).map_err(|e| format!("无法读取 {}: {e}", path.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("无法列出 {}: {e}", path.display()))?;
            let child = entry.path();
            let child_md = entry.metadata().map_err(|e| format!("无法检查 {}: {e}", child.display()))?;
            // 允许显式完成自身的无保留租约。只有整树都可处理时，声明才随根一起移走。
            if path == root && rules.is_empty() && child_md.is_file() && !is_link(&child_md)
                && entry.file_name().to_string_lossy().eq_ignore_ascii_case(LEASE_FILE)
            {
                continue;
            }
            visit(root, lease_root, &child, &child_md, rules, out)?;
        }
    }
    if out.kept.len() == start_keep {
        // 该子树内没有保留项，可以整体改名或清理，空目录也保留在计划中。
        out.removable.truncate(start_move);
        out.removable.push(path.to_owned());
    }
    Ok(())
}
